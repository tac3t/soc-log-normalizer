"""Versioned internal security-event model.

The shape is inspired by OCSF concepts (event time, category/activity,
severity, actor, endpoints, device, raw data, observables) but is a small
project-specific schema. This project does **not** implement or claim OCSF
compliance. See ``docs/event-schema.md`` for field mappings and rules.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from soc_normalizer.config import EVENT_ID_HEX_LENGTH, EVENT_ID_PREFIX, SCHEMA_VERSION

EVENT_ID_PATTERN: Final = rf"^{EVENT_ID_PREFIX}[0-9a-f]{{{EVENT_ID_HEX_LENGTH}}}$"


class _SchemaModel(BaseModel):
    """Base policy for internal schema objects: reject unknown fields, immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Endpoint(_SchemaModel):
    """A network endpoint known only by its validated IP address in this MVP."""

    ip: str | None = Field(
        default=None,
        description="Canonical IPv4 or IPv6 address, or null when absent or invalid.",
    )

    @field_validator("ip")
    @classmethod
    def _canonicalize_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("endpoint IP must be a valid IPv4 or IPv6 address") from exc


class Actor(_SchemaModel):
    """The identity associated with an event, when one can be mapped explicitly."""

    user_name: str | None = Field(
        default=None,
        description="User name as reported by the source (not authenticated or verified).",
    )


class NormalizationWarning(_SchemaModel):
    """A non-fatal data-quality problem encountered while normalizing a record."""

    code: str = Field(description="Stable machine-readable warning code.")
    field: str = Field(description="Normalized field affected by the warning.")
    message: str = Field(description="Safe explanation that does not echo source values.")
    source_field: str | None = Field(
        default=None,
        description="Alias or dotted path from which the value was taken, when applicable.",
    )


class NormalizedEvent(_SchemaModel):
    """One validated, normalized security event.

    Fields that cannot be mapped confidently are null. The complete parsed
    source object is retained in ``raw_event``. Ambiguous or invalid values
    produce entries in ``normalization_warnings``; they are never guessed.
    """

    event_id: str = Field(
        pattern=EVENT_ID_PATTERN,
        description=(
            "Deterministic ID derived from the record's 1-based position and the "
            "canonical JSON of raw_event. See docs/event-schema.md."
        ),
    )
    schema_version: str = Field(
        default=SCHEMA_VERSION,
        pattern=r"^\d+\.\d+$",
        description="Version of this normalized-event schema.",
    )
    timestamp: datetime | None = Field(
        default=None,
        description=(
            "UTC-normalized, timezone-aware event time; null if unknown or unsafe to infer."
        ),
    )
    timestamp_original: str | None = Field(
        default=None,
        description="Original timestamp string selected from the source, retained for provenance.",
    )
    event_source: str | None = Field(
        default=None,
        description="Source product or log family as reported by the input.",
    )
    category: str | None = Field(
        default=None,
        description="Event category/type string reported by the input (not an OCSF enum).",
    )
    activity: str | None = Field(
        default=None,
        description="Action/activity string reported by the input (not an OCSF enum).",
    )
    outcome: str | None = Field(
        default=None,
        description="Outcome string reported by the input (verbatim, not semantically mapped).",
    )
    severity: str | None = Field(
        default=None,
        description="Severity string reported by the input (verbatim, not semantically mapped).",
    )
    actor: Actor | None = Field(default=None, description="Actor identity, when explicitly mapped.")
    source_endpoint: Endpoint | None = Field(
        default=None,
        description="Source network endpoint, when a valid source IP is present.",
    )
    destination_endpoint: Endpoint | None = Field(
        default=None,
        description="Destination network endpoint, when a valid destination IP is present.",
    )
    host: str | None = Field(
        default=None,
        description="Host name as reported by the input; not resolved or verified.",
    )
    message: str | None = Field(default=None, description="Human-readable event message.")
    raw_event: dict[str, Any] = Field(
        description="Parsed source object preserved in full (semantic, not byte-for-byte).",
    )
    normalization_warnings: list[NormalizationWarning] = Field(
        default_factory=list,
        description="Non-fatal issues found while mapping source fields.",
    )

    @field_validator("timestamp")
    @classmethod
    def _require_timezone_aware_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        try:
            return value.astimezone(UTC)
        except (ValueError, OverflowError) as exc:
            raise ValueError("timestamp cannot be converted to UTC") from exc

    @field_serializer("timestamp")
    def _serialize_timestamp(self, value: datetime | None) -> str | None:
        if value is None:
            return None
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
