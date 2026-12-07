"""
Unit Tests for Upstream LLM Client & Response PII Scanning (Phase 5 Milestone)
Covers:
- LLMClient provider execution (mock & reflection)
- ResponseScanner pre-restoration entity detection
- ResponseClassifier 5-category classification (PIIShield_Spec_v2.md §1)
- Token Integrity Rule on unrestorable tokens
"""

import pytest
from app.gateway.llm_client import LLMClient
from app.response.classifier import (
    ResponseClassifier,
    ResponsePIICategory,
    canonicalize_for_comparison,
)
from app.response.response_scanner import ResponseScanner
from app.detection.models import RawDetectedEntity, DetectorTier, ValidationStatus


import asyncio


# -----------------------------------------------------------------------------
# 1. LLM Client Tests
# -----------------------------------------------------------------------------
def test_llm_client_mock_reflection():
    async def _test():
        client = LLMClient(provider="mock")
        messages = [
            {"role": "user", "content": "Here is token ⟦PII_PHONE_NUMBER_01⟧"}
        ]
        reply = await client.generate_completion(messages)
        assert "⟦PII_PHONE_NUMBER_01⟧" in reply
        assert "verified and processed securely" in reply

    asyncio.run(_test())


# -----------------------------------------------------------------------------
# 2. Canonicalization for Comparison Tests (§26.1)
# -----------------------------------------------------------------------------
def test_canonicalize_for_comparison():
    # Phone digits stripped
    assert canonicalize_for_comparison("PHONE_NUMBER", "+91 98765-43210") == "9876543210"
    # Email lowercase
    assert canonicalize_for_comparison("EMAIL_ADDRESS", "User@EXAMPLE.COM") == "user@example.com"
    # PAN uppercase
    assert canonicalize_for_comparison("PAN", "abcpe1234f") == "ABCPE1234F"


# -----------------------------------------------------------------------------
# 3. Response Classifier 5-Category Tests (§1)
# -----------------------------------------------------------------------------
def test_response_classifier_categories():
    classifier = ResponseClassifier(session_id="session_test_5")

    # 1. Reflected pseudonym
    token_entity = RawDetectedEntity(
        entity_type="PERSON",
        start_offset=0,
        end_offset=19,
        text_content="⟦PII_PERSON_01⟧",
        detector_source="token",
        confidence=1.0,
        tier=DetectorTier.TIER_1_VALIDATED_STRUCTURED,
    )
    cat1 = classifier.classify_entity(
        entity=token_entity,
        request_allowed_hashes=[],
        request_masked_hashes=[],
        active_tokens=["⟦PII_PERSON_01⟧"],
    )
    assert cat1 == ResponsePIICategory.REFLECTED_PSEUDONYM

    # 2. Unrestorable fake token
    cat_fake = classifier.classify_entity(
        entity=token_entity,
        request_allowed_hashes=[],
        request_masked_hashes=[],
        active_tokens=["⟦PII_OTHER_99⟧"],  # Not in active tokens
    )
    assert cat_fake == ResponsePIICategory.UNRESTORABLE_TOKEN

    # 3. Hallucinated Aadhaar (structural match not in request)
    aadhaar_entity = RawDetectedEntity(
        entity_type="AADHAAR",
        start_offset=0,
        end_offset=12,
        text_content="234567890124",
        detector_source="verhoeff",
        confidence=1.0,
        tier=DetectorTier.TIER_1_VALIDATED_STRUCTURED,
    )
    cat_hallucinated = classifier.classify_entity(
        entity=aadhaar_entity,
        request_allowed_hashes=[],
        request_masked_hashes=[],
        active_tokens=[],
    )
    assert cat_hallucinated == ResponsePIICategory.RESPONSE_GENERATED_HALLUCINATED


# -----------------------------------------------------------------------------
# 4. Response Scanner Tests (§7)
# -----------------------------------------------------------------------------
def test_response_scanner_detects_entities():
    scanner = ResponseScanner()
    response_text = "The user with PAN ABCPE1234F has been verified."
    entities = scanner.scan_response(response_text)

    types = {e.entity_type for e in entities}
    assert "PAN" in types


# -----------------------------------------------------------------------------
# 4b. Reserved Token Restoration Regression (§7)
# -----------------------------------------------------------------------------
def test_outbound_restores_reserved_token_instead_of_masking_it():
    """
    The NER pass can detect a sub-span inside a reserved token
    (e.g. "PII_PERSON_01⟧" as PERSON). That must not be treated as newly
    generated PII, otherwise the token is masked before restoration and the
    client receives ⟦[MASKED_PERSON] instead of the real value.
    """
    from datetime import datetime, timedelta, timezone
    from app.gateway.proxy import GatewayProxy
    from app.anonymization.pseudonymizer import _GLOBAL_STORE

    session_id = "session_token_restore_regression"
    token = "⟦PII_PERSON_01⟧"
    _GLOBAL_STORE.store_mapping(
        session_id=session_id,
        token=token,
        entity_type="PERSON",
        raw_value="Rohan Sharma",
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )

    gateway = GatewayProxy()
    result = asyncio.run(
        gateway.process_outbound(
            session_id=session_id,
            client_id="client_regression",
            llm_response_text=f"Regarding {token}, the request is verified.",
        )
    )

    assert result == "Regarding Rohan Sharma, the request is verified."


# -----------------------------------------------------------------------------
# 5. Response-Side Policy Enforcement for Generated PII (§1)
# -----------------------------------------------------------------------------
def test_response_generated_pii_classified_correctly():
    """Newly generated PII in response must be detected, classified, and policed."""
    classifier = ResponseClassifier(session_id="session_resp_policy")

    # A phone number that was NOT in the original request
    new_phone = RawDetectedEntity(
        entity_type="PHONE_NUMBER",
        start_offset=0,
        end_offset=10,
        text_content="9123456789",
        detector_source="regex",
        confidence=0.9,
        tier=DetectorTier.TIER_2_HIGH_CONF_STRUCTURED,
    )
    category = classifier.classify_entity(
        entity=new_phone,
        request_allowed_hashes=[],
        request_masked_hashes=[],
        active_tokens=[],
    )
    # Should be classified as RESPONSE_GENERATED (not reflected, not hallucinated)
    assert category == ResponsePIICategory.RESPONSE_GENERATED


def test_outbound_blocks_generated_passport():
    """Gateway outbound must block response containing newly generated PASSPORT (BLOCK policy)."""
    from app.gateway.proxy import GatewayProxy
    from app.anonymization.pseudonymizer import PIIPolicyBlockedException

    gateway = GatewayProxy()

    # Response contains a passport-format string not in the original request
    async def _test():
        with pytest.raises((PIIPolicyBlockedException, RuntimeError)):
            await gateway.process_outbound(
                session_id="outbound_test_session",
                client_id="test_client",
                llm_response_text="Please send your passport A1234567 for verification.",
            )

    asyncio.run(_test())

