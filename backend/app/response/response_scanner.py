"""
Response Scanner
Scans raw LLM responses before any de-pseudonymization occurs (PIIShield_Spec_v2.md §7).
Fails closed on any error (§2).
"""

from typing import List
from app.detection.normalizer import normalize_text, map_span_to_original
from app.detection.structured import detect_structured_entities
from app.detection.presidio_pipeline import PresidioPipeline
from app.detection.models import RawDetectedEntity
from app.consolidation.precedence import consolidate_entities


class ResponseScanner:
    """Runs detection passes on raw LLM responses before restoration."""

    def __init__(self):
        self.presidio = PresidioPipeline()

    def scan_response(self, response_text: str) -> List[RawDetectedEntity]:
        """
        Detects entities present in response text before placeholder restoration.
        Strictly fails closed on scanning errors (PIIShield_Spec_v2.md §2, §7).
        """
        if not response_text:
            return []

        try:
            # 1. Normalization
            norm_res = normalize_text(response_text)

            # 2. Multi-tier detection on normalized response text
            structured = detect_structured_entities(norm_res.normalized_text)
            presidio_res = self.presidio.analyze(norm_res.normalized_text)
            all_raw = structured + presidio_res

            # 3. Project spans back to raw response text offsets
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
                        text_content=response_text[orig_start:orig_end],
                        detector_source=entity.detector_source,
                        confidence=entity.confidence,
                        tier=entity.tier,
                        validation_status=entity.validation_status,
                    )
                )

            # 4. Consolidate overlapping entities
            return consolidate_entities(mapped_entities)

        except Exception as exc:
            # Fail closed on response scan error (§2)
            raise RuntimeError(f"Response scanning failed closed: {str(exc)}") from exc
