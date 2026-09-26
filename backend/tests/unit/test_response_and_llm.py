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
