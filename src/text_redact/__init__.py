"""Redact secrets in text and count each kind."""

from text_redact.redaction import KINDS, PLACEHOLDER, redact, redact_id, redact_text_fields

__version__ = "0.1.1"

__all__ = ["KINDS", "PLACEHOLDER", "redact", "redact_id", "redact_text_fields"]
