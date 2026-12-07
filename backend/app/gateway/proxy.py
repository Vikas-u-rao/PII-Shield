"""
Gateway Proxy Orchestrator
Coordinates request/response lifecycle with fail-closed error boundaries.
Follows PIIShield_Spec_v2.md §2, §5, §6, §7.
"""

import uuid
from typing import List, Tuple, Optional
from datetime import datetime, timezone

from app.detection.normalizer import normalize_text, map_span_to_original
from app.detection.structured import detect_structured_entities
from app.detection.presidio_pipeline import PresidioPipeline
from app.detection.models import RawDetectedEntity
from app.consolidation.precedence import consolidate_entities
from app.policy.engine import PolicyEngine
from app.policy.models import PolicyAction
from app.anonymization.pseudonymizer import Pseudonymizer, PIIPolicyBlockedException
from app.response.depseudonymizer import DePseudonymizer, TOKEN_PATTERN
from app.response.response_scanner import ResponseScanner
from app.response.classifier import ResponseClassifier, ResponsePIICategory
from app.audit.models import AuditRecord
from app.audit.logger import log_audit_record, compute_salted_hash


class GatewayProxy:
    """Orchestrates end-to-end request protection and response de-pseudonymization."""

    def __init__(self):
        self.presidio = PresidioPipeline()
        self.policy_engine = PolicyEngine()
        self.response_scanner = ResponseScanner()

    async def process_inbound(self, session_id: str, client_id: str, prompt: str) -> str:
        """
        Executes inbound pipeline:
        Normalization -> Detection -> Span Mapping -> Consolidation -> Policy -> Pseudonymization.
        Strictly fails closed on any exception (PIIShield_Spec_v2.md §2).
        """
        if not prompt:
            return prompt

        try:
            # 1. Normalization & Offset Mapping (§5)
            norm_res = normalize_text(prompt)

            # 2. Multi-Tier Detection on Normalized Text
            structured_entities = detect_structured_entities(norm_res.normalized_text)
            presidio_entities = self.presidio.analyze(norm_res.normalized_text)
            all_raw = structured_entities + presidio_entities

            # 3. Project normalized spans back to original offsets
            mapped_entities: List[RawDetectedEntity] = []
            for entity in all_raw:
                orig_start, orig_end = map_span_to_original(
                    entity.start_offset, entity.end_offset, norm_res.offset_map
                )
                mapped_entities.append(
                    RawDetectedEntity(
                        entity_type=entity.entity_type,
                        start_offset=orig_start,
                        end_offset=orig_end,
                        text_content=prompt[orig_start:orig_end],
                        detector_source=entity.detector_source,
                        confidence=entity.confidence,
                        tier=entity.tier,
                        validation_status=entity.validation_status,
                    )
                )

            # 4. Deterministic Tier-Precedence Consolidation (§3)
            consolidated = consolidate_entities(mapped_entities)

            # 5. Policy Engine Evaluation (§2)
            entities_with_actions: List[Tuple[RawDetectedEntity, PolicyAction]] = []
            for entity in consolidated:
                action = self.policy_engine.evaluate(entity)
                entities_with_actions.append((entity, action))
            # 6. Audit Logging (Zero-PII & Fail-Closed) (§2, §8)
            request_id = f"req_{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc)
            for entity, action in entities_with_actions:
                val_hash = compute_salted_hash(entity.text_content, salt=session_id)
                outcome = "BLOCKED" if action == PolicyAction.BLOCK else "FORWARDED"

                audit_record = AuditRecord(
                    request_id=request_id,
                    session_id=session_id,
                    client_id=client_id,
                    timestamp=now,
                    direction="inbound",
                    entity_type=entity.entity_type,
                    detector_source=entity.detector_source,
                    confidence=entity.confidence,
                    validation_status=getattr(entity.validation_status, "value", str(entity.validation_status)),
                    offset_range=(entity.start_offset, entity.end_offset),
                    policy_action=action.value,
                    policy_version="v1.0.0",
                    value_hash=val_hash,
                    outcome=outcome,
                )
                log_audit_record(audit_record)


            # 7. Reversible Pseudonymization & Masking (§6)
            pseudonymizer = Pseudonymizer(session_id=session_id)
            transformed_prompt = pseudonymizer.transform(prompt, entities_with_actions)

            return transformed_prompt

        except PIIPolicyBlockedException:
            # Policy blocked: re-raise for API layer to return 403 Forbidden
            raise
        except Exception as exc:
            # Fail closed on any detection or transformation failure (§2)
            raise RuntimeError(f"Gateway inbound fail-closed triggered: {str(exc)}") from exc

    async def process_outbound(
        self,
        session_id: str,
        client_id: str,
        llm_response_text: str,
        request_allowed_hashes: Optional[List[str]] = None,
        request_masked_hashes: Optional[List[str]] = None,
    ) -> str:
        """
        Executes outbound pipeline:
        Response Scanning -> Classification -> Response Policy -> De-pseudonymization.
        Fails closed on any exception (PIIShield_Spec_v2.md §1, §2, §7).
        """
        if not llm_response_text:
            return llm_response_text

        try:
            # 1. Response Detection & Scanning (§7: must happen BEFORE restoration)
            # Reserved tokens are placeholders, not raw PII. Blank them with a
            # same-length, non-whitespace filler before scanning so the NER pass
            # cannot misclassify part of a token (e.g. "PII_PERSON_01⟧") as newly
            # generated PII and mask over it before restoration. Length is
            # preserved, so every detected offset still maps to the original text.
            token_matches = list(TOKEN_PATTERN.finditer(llm_response_text))
            active_tokens = [match.group(0) for match in token_matches]
            scan_text = TOKEN_PATTERN.sub(
                lambda match: "#" * (match.end() - match.start()),
                llm_response_text,
            )
            detected_in_response = self.response_scanner.scan_response(scan_text)

            # 2. Response PII Classification (§1)
            classifier = ResponseClassifier(session_id=session_id)

            # Collect entities that need response-side policy enforcement (§1)
            entities_to_mask: List[Tuple[RawDetectedEntity, PolicyAction]] = []

            for entity in detected_in_response:
                category = classifier.classify_entity(
                    entity=entity,
                    request_allowed_hashes=request_allowed_hashes or [],
                    request_masked_hashes=request_masked_hashes or [],
                    active_tokens=active_tokens,
                )

                if category == ResponsePIICategory.UNEXPECTED_ORIGINAL_REFLECTION:
                    # Unexpected reflection of sensitive entity — block entire response
                    raise PIIPolicyBlockedException(
                        f"Outbound leak detected: unexpected reflection of sensitive entity '{entity.entity_type}'."
                    )
                elif category in (
                    ResponsePIICategory.RESPONSE_GENERATED,
                    ResponsePIICategory.RESPONSE_GENERATED_HALLUCINATED,
                ):
                    # §1: "Apply the same policy the entity type would get on request-side"
                    # Hallucinated PII: "Treat conservatively — mask/block as if real"
                    response_action = self.policy_engine.evaluate(entity)
                    if response_action == PolicyAction.BLOCK:
                        raise PIIPolicyBlockedException(
                            f"Outbound block: response contains newly generated '{entity.entity_type}' "
                            f"with BLOCK policy."
                        )
                    elif response_action in (PolicyAction.MASK, PolicyAction.PSEUDONYMIZE):
                        # Mask in response (pseudonymization is not meaningful on the response side
                        # since there is no session mapping to create — treat as MASK)
                        entities_to_mask.append((entity, PolicyAction.MASK))

            # 3. Apply response-side masking to newly-generated / hallucinated PII
            response_text = llm_response_text
            if entities_to_mask:
                from app.anonymization.pseudonymizer import mask_entity_value
                # Sort by start_offset descending to avoid offset shifts
                sorted_masks = sorted(
                    entities_to_mask,
                    key=lambda x: x[0].start_offset,
                    reverse=True,
                )
                for entity, _action in sorted_masks:
                    start = entity.start_offset
                    end = entity.end_offset
                    raw_val = response_text[start:end]
                    masked = mask_entity_value(entity.entity_type, raw_val)
                    response_text = response_text[:start] + masked + response_text[end:]

            # 4. Known Pseudonym Restoration (§7: Restore verified pseudonyms last)
            depseudonymizer = DePseudonymizer(session_id=session_id)
            restored_text = depseudonymizer.restore_pseudonyms(response_text)
            return restored_text

        except PIIPolicyBlockedException:
            raise
        except Exception as exc:
            raise RuntimeError(f"Gateway outbound fail-closed triggered: {str(exc)}") from exc
