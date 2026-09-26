"""
Audit Logger
Persists audit records into database fail-closed (PIIShield_Spec_v2.md §2).
Enforces zero raw PII in persistent audit tables.
"""

import hmac
import hashlib
from typing import Optional
from sqlalchemy.orm import Session

from app.audit.models import AuditRecord
from app.db.database import SessionLocal
from app.db.models import Request as DBRequest, DetectedEntity as DBDetectedEntity


class FailClosedAuditException(Exception):
    """Raised when audit persistence fails, triggering fail-closed request blocking."""
    pass


def compute_salted_hash(raw_value: str, salt: str = "piishield_default_salt") -> str:
    """
    Computes HMAC-SHA256 hash over canonicalized entity value (PIIShield_Spec_v2.md §26.1).
    Ensures zero raw PII is written to the database.
    """
    canonical_val = raw_value.strip().lower()
    return hmac.new(
        salt.encode("utf-8"),
        canonical_val.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def log_audit_record(record: AuditRecord, db: Optional[Session] = None) -> None:
    """
    Persists decision and outcome to database.
    Fails closed: if audit cannot be persisted, request is rejected.
    """
    session = db or SessionLocal()
    try:
        # 1. Ensure Request record exists (or insert if first entity in this request)
        db_request = session.query(DBRequest).filter(DBRequest.id == record.request_id).first()
        if not db_request:
            db_request = DBRequest(
                id=record.request_id,
                session_id=record.session_id,
                client_id=record.client_id,
                direction=record.direction,
                timestamp=record.timestamp,
                latency_ms=record.latency_ms,
                outcome=record.outcome,
            )
            session.add(db_request)
            session.flush()

        # 2. Insert DetectedEntity record (NO raw text_content, only value_hash)
        db_entity = DBDetectedEntity(
            request_id=record.request_id,
            entity_type=record.entity_type,
            start_offset=record.offset_range[0],
            end_offset=record.offset_range[1],
            detector_source=record.detector_source,
            confidence=record.confidence,
            validation_status=record.validation_status,
            value_hash=record.value_hash or "unhashed_redacted",
        )
        session.add(db_entity)

        # 3. Commit transaction
        session.commit()

    except Exception as exc:
        # Strict Fail-Closed: rollback transaction and raise error
        session.rollback()
        raise FailClosedAuditException(
            f"Audit persistence failed closed: {str(exc)}"
        ) from exc
    finally:
        # Close session if we created it locally
        if db is None:
            session.close()
