"""Tests for raw-record object validation."""

from __future__ import annotations

import pytest

from soc_normalizer.schemas.errors import ErrorCategory
from soc_normalizer.validators.event_validator import InvalidRecordError, validate_record_object


@pytest.mark.parametrize(
    ("payload", "expected_type"),
    [
        ([], "array"),
        ("value", "string"),
        (1, "number"),
        (1.5, "number"),
        (True, "boolean"),
        (None, "null"),
    ],
)
def test_non_object_records_are_rejected(payload: object, expected_type: str) -> None:
    with pytest.raises(InvalidRecordError) as exc_info:
        validate_record_object(payload)

    error = exc_info.value
    assert error.category is ErrorCategory.INVALID_RECORD_TYPE
    assert error.context == {"record_type": expected_type}
    assert expected_type in error.message


def test_object_record_is_returned_unchanged() -> None:
    payload = {"message": "hello", "nested": {"a": [1, 2]}}

    result = validate_record_object(payload)

    assert result is payload
    assert result == payload


def test_empty_object_is_a_valid_record() -> None:
    payload: dict[str, object] = {}

    assert validate_record_object(payload) is payload
