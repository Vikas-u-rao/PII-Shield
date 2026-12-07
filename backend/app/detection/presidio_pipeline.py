"""
Microsoft Presidio & spaCy NER Pipeline Wrapper
Integrates AnalyzerEngine with customized confidence thresholds and India-specific recognizers.
Follows PIIShield_Spec_v2.md §3.
"""

from typing import List
import os

from app.detection.models import RawDetectedEntity, DetectorTier, ValidationStatus
from app.detection.india_recognizers import get_india_pattern_recognizers

try:
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    HAS_PRESIDIO = True
except ImportError:
    HAS_PRESIDIO = False
    AnalyzerEngine = None
    NlpEngineProvider = None


class PresidioPipeline:
    """Wraps Presidio AnalyzerEngine with custom India pattern recognizers."""

    def __init__(self, confidence_threshold: float = 0.6):
        self.confidence_threshold = confidence_threshold
        self.analyzer = None

        if HAS_PRESIDIO:
            # Presidio's default model is en_core_web_lg, which would trigger a
            # ~560 MB download on first startup if it is not installed. Pin the
            # model that the image/local setup actually installs (en_core_web_sm)
            # so container startup stays fast and offline-friendly.
            model_name = os.getenv("SPACY_MODEL", "en_core_web_sm")
            nlp_engine = NlpEngineProvider(
                nlp_configuration={
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": "en", "model_name": model_name}],
                }
            ).create_engine()
            self.analyzer = AnalyzerEngine(
                nlp_engine=nlp_engine,
                supported_languages=["en"],
            )
            # Register Indian recognizers
            for recognizer in get_india_pattern_recognizers():
                self.analyzer.registry.add_recognizer(recognizer)

    def analyze(self, text: str) -> List[RawDetectedEntity]:
        """
        Runs Presidio analysis and converts findings to RawDetectedEntity instances.
        Maps recognizers to Tier 3 (Pattern recognizers) or Tier 4 (Statistical NER).
        """
        if not text:
            return []

        if not self.analyzer:
            # Graceful fallback when Presidio is not yet installed in local environment
            return []

        results = self.analyzer.analyze(
            text=text,
            language="en",
            score_threshold=self.confidence_threshold,
        )

        entities: List[RawDetectedEntity] = []
        for res in results:
            # Map detector source to appropriate Tier per PIIShield_Spec_v2.md §3
            is_ner = "spacy" in str(res.recognition_metadata.get("recognizer_name", "")).lower()
            tier = DetectorTier.TIER_4_NER_ONLY if is_ner else DetectorTier.TIER_3_GENERAL_RECOGNIZER

            entities.append(
                RawDetectedEntity(
                    entity_type=res.entity_type,
                    start_offset=res.start,
                    end_offset=res.end,
                    text_content=text[res.start:res.end],
                    detector_source=res.recognition_metadata.get("recognizer_name", "presidio"),
                    confidence=float(res.score),
                    tier=tier,
                    validation_status=ValidationStatus.UNVALIDATED,
                )
            )

        return entities
