"""
Logging Redaction Filter
Enforces strict invariant: NO raw PII values in logs or exception traces (PIIShield.md §8).
"""

import logging
import re


class PIIRedactingFilter(logging.Filter):
    """Filter that sanitizes known PII formats from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.msg is not None:
            record.msg = self._redact_patterns(str(record.msg))
        
        # record.args is usually a tuple, or None
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    self._redact_patterns(str(arg)) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: self._redact_patterns(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        
        return True

    def _redact_patterns(self, text: str) -> str:
        """Redact known PII patterns in text."""
        # Aadhaar: 12-digit number
        text = re.sub(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b", "[Aadhaar]", text)
        
        # PAN: [A-Z]{5}[0-9]{4}[A-Z]
        text = re.sub(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "[PAN]", text)
        
        # Passport: 10-character format (e.g., A1234567)
        text = re.sub(r"\b[A-PR-WY][1-9]\d{6}\b", "[Passport]", text)
        
        # Voter ID: [A-Z]{3}[0-9]{7}
        text = re.sub(r"\b[A-Z]{3}[0-9]{7}\b", "[VoterID]", text)
        
        # Phone: +91/0 followed by 10 digits
        text = re.sub(r"(?:\+91[\-\s]?|0)?[6-9]\d{9}\b", "[Phone]", text)
        
        # Driving License: e.g., DL-MH-12-2024-1234567
        text = re.sub(r"\bDL-[A-Z]{2}-\d{2}-\d{4}-\d{7}\b", "[DL]", text)

        # Email
        text = re.sub(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b", "[Email]", text)

        
        return text
