"""
Response PII Classification (PIIShield_Spec_v2.md §1 & §26.1)
Classifies detected entities in LLM responses into operational categories.
"""

import re
from enum import Enum
from typing import List, Optional
from app.detection.models import RawDetectedEntity
from app.audit.logger import compute_salted_hash


class ResponsePIICategory(str, Enum):
    REFLECTED_PSEUDONYM = "reflected_pseudonym"
    REFLECTED_ORIGINAL_ALLOWED = "reflected_original_allowed"
    UNEXPECTED_ORIGINAL_REFLECTION = "unexpected_original_reflection"
    RESPONSE_GENERATED = "response_generated"
    RESPONSE_GENERATED_HALLUCINATED = "response_generated_hallucinated"
    UNRESTORABLE_TOKEN = "unrestorable_token"


def canonicalize_for_comparison(entity_type: str, value: str) -> str:
    """
    Applies type-specific canonicalization before hashing for comparison (PIIShield_Spec_v2.md §26.1).
    Does NOT affect offsets or transformation.
    """
    cleaned = value.strip()
    if entity_type in ("PHONE_NUMBER", "AADHAAR", "CREDIT_CARD"):
        # Strip spaces and hyphens to compare raw digit sequence
        digits = re.sub(r"\D", "", cleaned)
        if entity_type == "PHONE_NUMBER" and len(digits) > 10:
            digits = digits[-10:]
        return digits
    elif entity_type == "EMAIL_ADDRESS":
        return cleaned.lower()
    elif entity_type == "PAN":
        return cleaned.upper()
    return cleaned.lower()


class ResponseClassifier:
    """Classifies detected entities in LLM responses per PIIShield_Spec_v2.md §1."""

    def __init__(self, session_id: str):
        self.session_id = session_id

    def classify_entity(
        self,
        entity: RawDetectedEntity,
        request_allowed_hashes: List[str],
        request_masked_hashes: List[str],
        active_tokens: List[str],
    ) -> ResponsePIICategory:
        """
        Classifies response entity into operational categories:
        1. Reflected pseudonym -> exact match against active tokens in session lookup
        2. Reflected original allowed -> matches entity legitimately sent unmasked (LOCATION, ORG)
        3. Unexpected original reflection -> matches entity that should have been masked/blocked
        4. Newly generated PII / Hallucinated PII -> new structural entity
        """
        raw_val = entity.text_content

        # 1. Token Check
        if raw_val.startswith("⟦PII_") and raw_val.endswith("⟧"):
            if raw_val in active_tokens:
                return ResponsePIICategory.REFLECTED_PSEUDONYM
            # Fails token lookup: treat as unrestorable token
            return ResponsePIICategory.UNRESTORABLE_TOKEN

        # 2. Hash comparison against request entities
        canonical_val = canonicalize_for_comparison(entity.entity_type, raw_val)
        val_hash = compute_salted_hash(canonical_val, salt=self.session_id)

        # 3. Check if reflection of unmasked/allowed original
        if val_hash in request_allowed_hashes:
            return ResponsePIICategory.REFLECTED_ORIGINAL_ALLOWED

        # 4. Check if unexpected reflection of a masked/blocked original
        if val_hash in request_masked_hashes:
            return ResponsePIICategory.UNEXPECTED_ORIGINAL_REFLECTION

        # 5. Check if hallucinated Aadhaar or Card (structural match not in request)
        if entity.entity_type in ("AADHAAR", "CREDIT_CARD", "PAN"):
            return ResponsePIICategory.RESPONSE_GENERATED_HALLUCINATED

        # 6. General newly generated PII
        return ResponsePIICategory.RESPONSE_GENERATED
