"""Deterministic field mapping into the normalized event schema.

Design rules:

* Only documented, explicit aliases are mapped. There is no inference engine.
* The first usable alias in priority order wins; conflicting values produce a
  warning instead of a silent choice.
* Missing optional fields remain null. The original parsed record is retained
  in full as ``raw_event``.
* Timestamps without an explicit UTC offset are never assumed to be UTC; they
  are left null with a warning while their original text is retained.
* Nothing in the input is executed, evaluated, or fetched.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime
from typing import Any, Final, NamedTuple

from soc_normalizer.config import EVENT_ID_HEX_LENGTH, EVENT_ID_PREFIX, SCHEMA_VERSION
from soc_normalizer.normalizers.timestamps import (
    InvalidTimestampFormatError,
    NaiveTimestampError,
    parse_iso8601_timestamp,
)
from soc_normalizer.parsers.json_utils import json_type_name
from soc_normalizer.schemas.events import (
    Actor,
    Endpoint,
    NormalizationWarning,
    NormalizedEvent,
)

TIMESTAMP_ALIASES: Final = ("timestamp", "@timestamp", "event_time")
EVENT_SOURCE_ALIASES: Final = ("source", "log_source", "product")
CATEGORY_ALIASES: Final = ("category", "event_category", "event_type")
ACTIVITY_ALIASES: Final = ("action", "event_action")
OUTCOME_ALIASES: Final = ("outcome", "result")
SEVERITY_ALIASES: Final = ("severity", "level")
ACTOR_ALIASES: Final = ("username", "user", "user.name")
SOURCE_IP_ALIASES: Final = ("source_ip", "src_ip", "src.ip")
DESTINATION_IP_ALIASES: Final = ("destination_ip", "dst_ip", "dst.ip")
HOST_ALIASES: Final = ("hostname", "host", "host.name")
MESSAGE_ALIASES: Final = ("message", "msg")

_MISSING: Final = object()


class EventNormalizationError(ValueError):
    """A raw record cannot be represented safely in the normalized output."""


class _ResolvedString(NamedTuple):
    value: str
    source_field: str


def normalize_event(raw_event: dict[str, Any], *, record_number: int) -> NormalizedEvent:
    """Normalize one object record.

    Field-level problems are appended to ``normalization_warnings``. Only a
    record that cannot be encoded deterministically (for example, one
    containing unpaired Unicode surrogates) raises :class:`EventNormalizationError`.
    """

    warnings: list[NormalizationWarning] = []

    timestamp, timestamp_original = _normalize_timestamp(raw_event, warnings)

    event_source = _resolve_string(raw_event, "event_source", EVENT_SOURCE_ALIASES, warnings)
    category = _resolve_string(raw_event, "category", CATEGORY_ALIASES, warnings)
    activity = _resolve_string(raw_event, "activity", ACTIVITY_ALIASES, warnings)
    outcome = _resolve_string(raw_event, "outcome", OUTCOME_ALIASES, warnings)
    severity = _resolve_string(raw_event, "severity", SEVERITY_ALIASES, warnings)
    actor = _resolve_string(raw_event, "actor.user_name", ACTOR_ALIASES, warnings)
    source_endpoint = _normalize_endpoint(
        raw_event,
        field="source_endpoint.ip",
        aliases=SOURCE_IP_ALIASES,
        warnings=warnings,
    )
    destination_endpoint = _normalize_endpoint(
        raw_event,
        field="destination_endpoint.ip",
        aliases=DESTINATION_IP_ALIASES,
        warnings=warnings,
    )
    host = _resolve_string(raw_event, "host", HOST_ALIASES, warnings)
    message = _resolve_string(raw_event, "message", MESSAGE_ALIASES, warnings)

    return NormalizedEvent(
        event_id=generate_event_id(raw_event, record_number),
        schema_version=SCHEMA_VERSION,
        timestamp=timestamp,
        timestamp_original=timestamp_original,
        event_source=event_source.value if event_source else None,
        category=category.value if category else None,
        activity=activity.value if activity else None,
        outcome=outcome.value if outcome else None,
        severity=severity.value if severity else None,
        actor=Actor(user_name=actor.value) if actor else None,
        source_endpoint=source_endpoint,
        destination_endpoint=destination_endpoint,
        host=host.value if host else None,
        message=message.value if message else None,
        raw_event=raw_event,
        normalization_warnings=warnings,
    )


def generate_event_id(raw_event: dict[str, Any], record_number: int) -> str:
    """Derive a deterministic event ID from record position and canonical raw JSON.

    Algorithm (version 1): SHA-256 over the UTF-8 encoding of the canonical JSON
    object ``{"event_id_version": 1, "record_number": n, "raw_event": ...}``,
    with recursively sorted keys and no insignificant whitespace. The first
    128 bits are rendered as 32 lowercase hex characters and prefixed with
    ``evt_``. IDs are stable for identical file content and are not derived
    from untrusted source-provided event IDs.
    """

    material = {
        "event_id_version": 1,
        "record_number": record_number,
        "raw_event": raw_event,
    }
    try:
        canonical = json.dumps(
            material,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except (TypeError, ValueError, RecursionError) as exc:
        raise EventNormalizationError(
            "record contains data that cannot be encoded deterministically as UTF-8 JSON"
        ) from exc
    return f"{EVENT_ID_PREFIX}{digest[:EVENT_ID_HEX_LENGTH]}"


def _lookup(record: dict[str, Any], alias: str) -> Any:
    """Resolve a documented alias.

    A literal key containing dots (for example ``"src.ip"``) takes precedence.
    Otherwise a dotted alias is traversed as nested objects (``{"src": {"ip": ...}}``).
    Arrays are never traversed.
    """

    if alias in record:
        return record[alias]

    current: Any = record
    for part in alias.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _present_values(record: dict[str, Any], aliases: tuple[str, ...]) -> list[tuple[str, Any]]:
    present: list[tuple[str, Any]] = []
    for alias in aliases:
        value = _lookup(record, alias)
        if value is not _MISSING:
            present.append((alias, value))
    return present


def _add_warning(
    warnings: list[NormalizationWarning],
    *,
    code: str,
    field: str,
    message: str,
    source_field: str | None = None,
) -> None:
    warnings.append(
        NormalizationWarning(
            code=code,
            field=field,
            message=message,
            source_field=source_field,
        )
    )


def _warn_on_conflicting_strings(
    present: list[tuple[str, Any]],
    *,
    field: str,
    aliases: tuple[str, ...],
    warnings: list[NormalizationWarning],
) -> None:
    usable = [
        (alias, value.strip())
        for alias, value in present
        if isinstance(value, str) and value.strip()
    ]
    if len({value for _alias, value in usable}) <= 1:
        return

    priority = ", ".join(aliases)
    _add_warning(
        warnings,
        code="multiple_source_fields",
        field=field,
        message=(
            f"Multiple source fields contain different values for {field}; "
            f"the first usable field in priority order was used ({priority})."
        ),
        source_field=usable[0][0],
    )


def _resolve_string(
    record: dict[str, Any],
    field: str,
    aliases: tuple[str, ...],
    warnings: list[NormalizationWarning],
) -> _ResolvedString | None:
    present = _present_values(record, aliases)
    if not present:
        return None

    _warn_on_conflicting_strings(present, field=field, aliases=aliases, warnings=warnings)

    usable: list[_ResolvedString] = []
    invalid_types: list[tuple[str, Any]] = []
    for alias, value in present:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped:
                usable.append(_ResolvedString(value=stripped, source_field=alias))
            continue
        if value is not None:
            invalid_types.append((alias, value))

    # ``usable`` preserves alias priority because ``present`` does.
    if usable:
        # Broader aliases are commonly objects (for example ``"user"`` when
        # ``"user.name"`` supplied the usable value). Do not warn about those
        # when a confident mapping already exists; raw_event retains them.
        return usable[0]

    for alias, value in invalid_types:
        _add_warning(
            warnings,
            code="invalid_field_type",
            field=field,
            message=(
                f"{field} must be a JSON string; ignored a value of type {json_type_name(value)}."
            ),
            source_field=alias,
        )
    return None


def _normalize_endpoint(
    record: dict[str, Any],
    *,
    field: str,
    aliases: tuple[str, ...],
    warnings: list[NormalizationWarning],
) -> Endpoint | None:
    resolved = _resolve_string(record, field, aliases, warnings)
    if resolved is None:
        return None

    try:
        canonical_ip = str(ipaddress.ip_address(resolved.value))
    except ValueError:
        _add_warning(
            warnings,
            code="invalid_ip_address",
            field=field,
            message=(
                f"{field} is not a valid IPv4 or IPv6 address; the endpoint was not populated."
            ),
            source_field=resolved.source_field,
        )
        return None

    return Endpoint(ip=canonical_ip)


def _normalize_timestamp(
    record: dict[str, Any],
    warnings: list[NormalizationWarning],
) -> tuple[datetime | None, str | None]:
    present = _present_values(record, TIMESTAMP_ALIASES)
    if not present:
        _add_warning(
            warnings,
            code="timestamp_missing",
            field="timestamp",
            message="No timestamp field was found; normalized timestamp is null.",
        )
        return None, None

    _warn_on_conflicting_strings(
        present,
        field="timestamp",
        aliases=TIMESTAMP_ALIASES,
        warnings=warnings,
    )

    chosen: tuple[str, str] | None = None
    first_missing_alias: str | None = None
    invalid_types: list[tuple[str, Any]] = []

    for alias, value in present:
        if value is None:
            if first_missing_alias is None:
                first_missing_alias = alias
            continue
        if isinstance(value, str):
            if not value.strip():
                if first_missing_alias is None:
                    first_missing_alias = alias
                continue
            if chosen is None:
                chosen = (alias, value)
            continue
        invalid_types.append((alias, value))

    if chosen is None:
        for alias, value in invalid_types:
            _add_warning(
                warnings,
                code="timestamp_invalid_type",
                field="timestamp",
                message=(
                    "Timestamp must be an ISO 8601 string; ignored a value of type "
                    f"{json_type_name(value)}."
                ),
                source_field=alias,
            )
        if first_missing_alias is not None:
            _add_warning(
                warnings,
                code="timestamp_missing",
                field="timestamp",
                message="The timestamp field is null or empty; normalized timestamp is null.",
                source_field=first_missing_alias,
            )
        return None, None

    alias, original = chosen
    try:
        parsed = parse_iso8601_timestamp(original)
    except NaiveTimestampError:
        _add_warning(
            warnings,
            code="timestamp_missing_timezone",
            field="timestamp",
            message=(
                "Timestamp has no UTC offset; refusing to assume a timezone, "
                "so normalized timestamp is null."
            ),
            source_field=alias,
        )
        return None, original
    except InvalidTimestampFormatError:
        _add_warning(
            warnings,
            code="timestamp_invalid_format",
            field="timestamp",
            message="Timestamp is not valid ISO 8601 and was not normalized.",
            source_field=alias,
        )
        return None, original

    return parsed, original
