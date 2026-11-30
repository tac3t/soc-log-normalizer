"""Shared ISO 8601 timestamp parsing with an explicit no-guess timezone policy.

Callers that have an explicitly configured timezone (for example, the Linux
SSH adapter with ``--timezone``) may pass it for naive source timestamps. The
generic JSON normalizer never does: naive values remain unnormalized.
"""

from __future__ import annotations

from datetime import UTC, datetime, tzinfo


class InvalidTimestampFormatError(ValueError):
    """The string is not accepted ISO 8601."""


class NaiveTimestampError(ValueError):
    """The timestamp has no UTC offset and no explicit timezone was configured."""


def parse_iso8601_timestamp(
    value: str,
    *,
    assumed_timezone: tzinfo | None = None,
) -> datetime:
    """Parse an ISO 8601 string into an aware UTC datetime.

    A trailing ``Z``/``z`` is accepted as UTC and numeric offsets are honored.
    A naive value raises :class:`NaiveTimestampError` unless the caller supplied
    an explicit ``assumed_timezone``. An aware value always wins over the
    configured fallback.
    """

    normalized = value.strip()
    if normalized.endswith(("Z", "z")):
        normalized = f"{normalized[:-1]}+00:00"

    try:
        parsed = datetime.fromisoformat(normalized)
    except (ValueError, OverflowError) as exc:
        raise InvalidTimestampFormatError from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        if assumed_timezone is None:
            raise NaiveTimestampError
        parsed = parsed.replace(tzinfo=assumed_timezone)

    try:
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        # Extreme offsets near datetime.min/max can overflow when converted.
        raise InvalidTimestampFormatError from exc
