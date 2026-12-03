"""
Response De-pseudonymization (Final Pipeline Step)
Restores verified session pseudonyms immediately before returning to client (PIIShield_Spec_v2.md §1, §7).
Strictly enforces token integrity: token must exist in active session lookup table.
"""

import re
from typing import Optional
from app.anonymization.session_store import EncryptedSessionStore
from app.anonymization.pseudonymizer import _GLOBAL_STORE

# Regex to detect reserved namespace placeholder tokens
TOKEN_PATTERN = re.compile(r"⟦PII_[A-Z_]+_\d{2}⟧")


class DePseudonymizer:
    """Restores reserved tokens to real values via session store lookup."""

    def __init__(self, session_id: str, session_store: Optional[EncryptedSessionStore] = None):
        self.session_id = session_id
        self.store = session_store or _GLOBAL_STORE

    def restore_pseudonyms(self, response_text: str) -> str:
        """
        Validates placeholder exact match against active session lookup table.
        Restores raw PII values.
        Fails closed on lookup read failure or expired session (PIIShield_Spec_v2.md §2, §26.3).
        Blocks the ENTIRE response if any token fails lookup — partial restoration is not allowed.
        """
        if not response_text:
            return response_text

        try:
            # First pass: verify ALL tokens can be restored before modifying anything.
            # §26.3: "Returning a response with some tokens restored and others silently
            # left as placeholders is a worse failure mode than a clean retry."
            tokens_found = TOKEN_PATTERN.findall(response_text)
            resolutions: dict[str, str] = {}
            for token in tokens_found:
                raw_value = self.store.retrieve_raw_value(self.session_id, token)
                if raw_value is None:
                    # §26.3: Block entire response on any lookup failure
                    raise RuntimeError(
                        f"De-pseudonymization lookup failed for token '{token}' in session "
                        f"'{self.session_id}' — blocking entire response per §26.3. "
                        f"Token may be expired, from a different session, or mangled by the LLM."
                    )
                resolutions[token] = raw_value

            # Second pass: all tokens verified — perform atomic replacement
            def replace_token(match: re.Match) -> str:
                return resolutions[match.group(0)]

            return TOKEN_PATTERN.sub(replace_token, response_text)

        except Exception as exc:
            # Fail closed on any restoration failure (§2, §26.3)
            raise RuntimeError(f"De-pseudonymization failed closed: {str(exc)}") from exc
