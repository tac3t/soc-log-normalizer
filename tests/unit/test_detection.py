"""Tests for input-format detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_normalizer.config import InputFormat
from soc_normalizer.parsers.detection import detect_input_format
from soc_normalizer.parsers.types import InputFileError
from soc_normalizer.schemas.errors import ErrorCategory


def _write(path: Path, content: str | bytes) -> Path:
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("events.jsonl", InputFormat.JSONL),
        ("events.ndjson", InputFormat.JSONL),
        ("events.JSONL", InputFormat.JSONL),
        ("event.json", InputFormat.JSON),
        ("event.JSON", InputFormat.JSON),
    ],
)
def test_recognized_suffixes(tmp_path: Path, name: str, expected: InputFormat) -> None:
    path = _write(tmp_path / name, "{}")

    assert detect_input_format(path, InputFormat.AUTO) is expected


def test_explicit_format_overrides_suffix(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.json", '{"n": 1}\n{"n": 2}\n')

    assert detect_input_format(path, InputFormat.JSONL) is InputFormat.JSONL


def test_unknown_suffix_single_object_is_json(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", json.dumps({"message": "hello"}))

    assert detect_input_format(path, InputFormat.AUTO) is InputFormat.JSON


def test_unknown_suffix_multiline_objects_are_jsonl(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", '{"n": 1}\n{"n": 2}\n')

    assert detect_input_format(path, InputFormat.AUTO) is InputFormat.JSONL


def test_unknown_suffix_pretty_json_is_json(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", '{\n  "message": "hello"\n}\n')

    assert detect_input_format(path, InputFormat.AUTO) is InputFormat.JSON


def test_unknown_suffix_array_is_json(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", '[{"n": 1}, {"n": 2}]')

    assert detect_input_format(path, InputFormat.AUTO) is InputFormat.JSON


def test_unknown_suffix_scalar_defaults_to_json(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", '"hello"')

    assert detect_input_format(path, InputFormat.AUTO) is InputFormat.JSON


def test_unknown_suffix_bom_single_object_is_json(tmp_path: Path) -> None:
    content = b'\xef\xbb\xbf{"message": "hello"}'
    path = _write(tmp_path / "events.data", content)

    assert detect_input_format(path, InputFormat.AUTO) is InputFormat.JSON


def test_unknown_suffix_empty_file_is_fatal(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", " \n\t\n")

    with pytest.raises(InputFileError) as exc_info:
        detect_input_format(path, InputFormat.AUTO)

    assert exc_info.value.category is ErrorCategory.EMPTY_INPUT


def test_unknown_suffix_missing_file_is_unreadable(tmp_path: Path) -> None:
    with pytest.raises(InputFileError) as exc_info:
        detect_input_format(tmp_path / "missing.data", InputFormat.AUTO)

    assert exc_info.value.category is ErrorCategory.UNREADABLE_INPUT


def test_oversized_first_line_is_a_fatal_detection_error(tmp_path: Path) -> None:
    path = _write(tmp_path / "events.data", b"x" * 100 + b"\n")

    with pytest.raises(InputFileError) as exc_info:
        detect_input_format(path, InputFormat.AUTO, max_record_bytes=20)

    error = exc_info.value
    assert error.category is ErrorCategory.RECORD_TOO_LARGE
    assert error.line_number == 1
    assert error.context["limit_bytes"] == 20
    assert error.context["observed_bytes"] == 100


def test_oversized_second_line_after_object_means_jsonl(tmp_path: Path) -> None:
    data = b'{"n": 1}\n' + b"x" * 100 + b"\n"
    path = _write(tmp_path / "events.data", data)

    assert detect_input_format(path, InputFormat.AUTO, max_record_bytes=20) is InputFormat.JSONL
