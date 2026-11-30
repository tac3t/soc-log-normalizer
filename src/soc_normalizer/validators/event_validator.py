"""Raw-record validation.

At this stage the only structural requirement is that a record is a JSON
object. Field-level data-quality problems belong to normalization, where they
can be reported as warnings without discarding an otherwise usable event.
"""

from typing import Any, cast

from soc_normalizer.parsers.json_utils import json_type_name
from soc_normalizer.schemas.errors import ErrorCategory


class InvalidRecordError(ValueError):
    """A parsed JSON value is not a valid record object."""

    def __init__(self, payload: object) -> None:
        record_type = json_type_name(payload)
        self.category = ErrorCategory.INVALID_RECORD_TYPE
        self.message = f"expected a JSON object record, got {record_type}"
        self.context: dict[str, Any] = {"record_type": record_type}
        super().__init__(self.message)


def validate_record_object(payload: object) -> dict[str, Any]:
    """Return ``payload`` as an object record or raise :class:`InvalidRecordError`."""

    if not isinstance(payload, dict):
        raise InvalidRecordError(payload)
    return cast(dict[str, Any], payload)
