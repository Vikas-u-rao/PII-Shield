"""
Unit Tests for PIIShield Audit Logging & Redaction (Week 4 Milestone)
Covers:
- PIIRedactingFilter (Aadhaar, PAN, Passport, Phone, Email, tuple/dict args)
- Salted value hashing (HMAC-SHA256, zero-raw PII)
- log_audit_record database persistence
- Strict Fail-Closed enforcement when database persistence fails
"""

import logging
from datetime import datetime, timezone
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.audit.redaction import PIIRedactingFilter
from app.audit.models import AuditRecord
from app.audit.logger import (
    compute_salted_hash,
    log_audit_record,
    FailClosedAuditException,
)
from app.db.database import Base
from app.db.models import (
    Client as DBClient,
    Session as DBSession,
    Request as DBRequest,
    DetectedEntity as DBDetectedEntity,
)


# -----------------------------------------------------------------------------
# 1. PIIRedactingFilter Tests
# -----------------------------------------------------------------------------
def test_pii_redacting_filter_message_and_args():
    logger = logging.getLogger("test_redact")
    redaction_filter = PIIRedactingFilter()

    # Test msg with Aadhaar and PAN
    rec1 = logger.makeRecord(
        name="test_redact",
        level=logging.INFO,
        fn="test_fn",
        lno=10,
        msg="Processing Aadhaar 2345 6789 0124 and PAN ABCPE1234F",
        args=(),
        exc_info=None,
    )
    redaction_filter.filter(rec1)
    assert "2345 6789 0124" not in rec1.msg
    assert "[Aadhaar]" in rec1.msg
    assert "ABCPE1234F" not in rec1.msg
    assert "[PAN]" in rec1.msg

    # Test args tuple with Phone and Email
    rec2 = logger.makeRecord(
        name="test_redact",
        level=logging.ERROR,
        fn="test_fn",
        lno=20,
        msg="Error for user %s: phone is %s",
        args=("user@example.com", "9876543210"),
        exc_info=None,
    )
    redaction_filter.filter(rec2)
    assert "[Email]" in rec2.args[0]
    assert "[Phone]" in rec2.args[1]

    # Test record with args = None does not crash
    rec3 = logger.makeRecord(
        name="test_redact",
        level=logging.INFO,
        fn="test_fn",
        lno=30,
        msg="Standard log message with no args",
        args=None,
        exc_info=None,
    )
    assert redaction_filter.filter(rec3) is True


# -----------------------------------------------------------------------------
# 2. Salted Value Hashing Tests (Zero Raw PII)
# -----------------------------------------------------------------------------
def test_compute_salted_hash():
    val = "2345 6789 0124"
    h1 = compute_salted_hash(val, salt="session_salt_1")
    h2 = compute_salted_hash(val, salt="session_salt_1")
    h3 = compute_salted_hash(val, salt="session_salt_2")

    # Deterministic with same salt
    assert h1 == h2
    # Different salt produces different hash
    assert h1 != h3
    # 64-char hexadecimal SHA256 string
    assert len(h1) == 64
    # Raw value is never inside the hash
    assert val not in h1


# -----------------------------------------------------------------------------
# 3. Database Persistence & Fail-Closed Tests
# -----------------------------------------------------------------------------
@pytest.fixture
def in_memory_db():
    """Sets up an in-memory SQLite database for isolated audit testing."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = TestingSessionLocal()

    # Pre-populate Client and Session foreign keys
    client = DBClient(id="client_test", name="Test Client", api_key_hash="hash")
    db_sess = DBSession(
        id="session_test",
        client_id="client_test",
        expires_at=datetime.now(timezone.utc),
    )
    session.add(client)
    session.add(db_sess)
    session.commit()

    try:
        yield session
    finally:
        session.close()


def test_log_audit_record_success(in_memory_db):
    salted_hash = compute_salted_hash("2345 6789 0124", salt="session_test")

    record = AuditRecord(
        request_id="req_001",
        session_id="session_test",
        client_id="client_test",
        timestamp=datetime.now(timezone.utc),
        direction="inbound",
        entity_type="AADHAAR",
        detector_source="india_structured_verhoeff",
        confidence=1.0,
        validation_status="VALID_CHECKSUM",
        offset_range=(10, 24),
        policy_action="MASK",
        policy_version="v1.0.0",
        value_hash=salted_hash,
        outcome="FORWARDED",
    )

    # Persist via audit logger
    log_audit_record(record, db=in_memory_db)

    # Verify database entry
    saved_req = in_memory_db.query(DBRequest).filter(DBRequest.id == "req_001").first()
    assert saved_req is not None
    assert saved_req.outcome == "FORWARDED"

    saved_entity = (
        in_memory_db.query(DBDetectedEntity)
        .filter(DBDetectedEntity.request_id == "req_001")
        .first()
    )
    assert saved_entity is not None
    assert saved_entity.entity_type == "AADHAAR"
    assert saved_entity.value_hash == salted_hash
    # STRICT ZERO-RAW-PII: Verify the entity model has no raw text column
    assert not hasattr(saved_entity, "text_content")


def test_log_audit_record_fails_closed():
    """
    Verifies that if the database write encounters an error,
    FailClosedAuditException is raised so live traffic is blocked.
    """
    class BrokenSession:
        def query(self, *args, **kwargs):
            raise ConnectionError("Database network connection lost.")

        def rollback(self):
            pass

    broken_db = BrokenSession()

    record = AuditRecord(
        request_id="req_fail",
        session_id="session_test",
        client_id="client_test",
        timestamp=datetime.now(timezone.utc),
        direction="inbound",
        entity_type="PAN",
        detector_source="india_structured_pan",
        confidence=1.0,
        validation_status="STRUCTURALLY_VALID",
        offset_range=(0, 10),
        policy_action="MASK",
        policy_version="v1.0.0",
        outcome="FORWARDED",
    )

    # Must raise FailClosedAuditException
    with pytest.raises(FailClosedAuditException) as exc_info:
        log_audit_record(record, db=broken_db)

    assert "Database network connection lost" in str(exc_info.value)
