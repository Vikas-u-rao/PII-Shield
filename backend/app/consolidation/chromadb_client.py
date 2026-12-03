"""
ChromaDB Disambiguation Client
Used strictly inline to resolve genuine same-tier conflicts against offline synthetic exemplars.
Never ingests live traffic or raw PII (PIIShield_Spec_v2.md §3, §8, §20, §24).

The collection queried here is built by offline/chromadb_builder.py and contains
ONLY synthetic exemplars. This client is invoked during consolidation ONLY when
deterministic rules (a)–(c) cannot resolve a tie — it never overrides those rules.
"""

import logging
from typing import Optional

try:
    import chromadb
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False

from app.detection.models import RawDetectedEntity

logger = logging.getLogger(__name__)

COLLECTION_NAME = "piishield_disambiguation_exemplars"


class ChromaDisambiguationClient:
    """
    Client for querying offline exemplar vectors to resolve ambiguous entity types.

    Invoked ONLY for genuine same-tier type conflicts (§3 rule d).
    Falls back safely (returns None) if ChromaDB is unavailable, which causes the
    consolidation engine to choose the more restrictive policy action — a defined,
    safe default, not a guess.
    """

    def __init__(self, host: str = "localhost", port: int = 8000, persist_directory: Optional[str] = None):
        self.host = host
        self.port = port
        self._collection = None
        self._available = False

        if not CHROMADB_AVAILABLE:
            logger.info("ChromaDB not installed — disambiguation will use safe fallback.")
            return

        try:
            if persist_directory:
                client = chromadb.PersistentClient(path=persist_directory)
            else:
                client = chromadb.Client()

            self._collection = client.get_collection(name=COLLECTION_NAME)
            self._available = True
            logger.info("ChromaDB disambiguation client connected to collection '%s'.", COLLECTION_NAME)
        except Exception as exc:
            logger.warning(
                "ChromaDB collection '%s' unavailable: %s. Using safe fallback.",
                COLLECTION_NAME, str(exc)
            )

    @property
    def is_available(self) -> bool:
        return self._available and self._collection is not None

    def resolve_tie(
        self,
        candidate_a: RawDetectedEntity,
        candidate_b: RawDetectedEntity,
        context_text: str,
    ) -> Optional[RawDetectedEntity]:
        """
        Queries nearest synthetic exemplar neighbors to break type tie between
        two same-tier candidates.

        This is the ONLY case ChromaDB is consulted (§3 rule d). It chooses
        between the specific candidates that survived rules (a)–(c), never
        overriding a result those rules already settled.

        Args:
            candidate_a: First tied candidate entity.
            candidate_b: Second tied candidate entity.
            context_text: Surrounding text context for the ambiguous span.

        Returns:
            The winning candidate, or None if ChromaDB query fails or is
            unavailable (triggering safe fallback to more restrictive action).
        """
        if not self.is_available:
            return None

        try:
            # Build query string from the ambiguous span and surrounding context
            query_text = f"{context_text} [Entity: {candidate_a.text_content}]"

            # Query top 3 nearest exemplars
            results = self._collection.query(
                query_texts=[query_text],
                n_results=3,
            )

            if not results or not results.get("metadatas") or not results["metadatas"][0]:
                return None

            # Count votes: which correct_type appears most among nearest neighbors?
            type_votes = {}
            for metadata in results["metadatas"][0]:
                correct_type = metadata.get("correct_type", "")
                if correct_type:
                    type_votes[correct_type] = type_votes.get(correct_type, 0) + 1

            if not type_votes:
                return None

            # Determine winner
            winning_type = max(type_votes, key=type_votes.get)

            if winning_type == candidate_a.entity_type:
                logger.debug(
                    "ChromaDB resolved tie: %s beats %s (votes: %s)",
                    candidate_a.entity_type, candidate_b.entity_type, type_votes
                )
                return candidate_a
            elif winning_type == candidate_b.entity_type:
                logger.debug(
                    "ChromaDB resolved tie: %s beats %s (votes: %s)",
                    candidate_b.entity_type, candidate_a.entity_type, type_votes
                )
                return candidate_b
            else:
                # Nearest neighbors suggest a type that matches neither candidate
                # Return None to trigger safe fallback
                return None

        except Exception as exc:
            logger.warning("ChromaDB disambiguation query failed: %s. Using safe fallback.", str(exc))
            return None
