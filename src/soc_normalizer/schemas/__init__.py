"""Versioned internal schemas used by parsers, normalizers, and exporters."""

from soc_normalizer.schemas.errors import ErrorCategory, ProcessingError
from soc_normalizer.schemas.events import (
    Actor,
    Endpoint,
    NormalizationWarning,
    NormalizedEvent,
)

__all__ = [
    "Actor",
    "Endpoint",
    "ErrorCategory",
    "NormalizationWarning",
    "NormalizedEvent",
    "ProcessingError",
]
