"""End-to-end CLI tests for normalization, errors, and exit codes."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, NamedTuple

from typer.testing import CliRunner

from soc_normalizer.cli import app

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class _CliResult(NamedTuple):
    """Decoded CLI result with terminal color codes removed for assertions."""

    exit_code: int
    stdout: str
    stderr: str


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE.sub("", text)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _summary_value(stdout: str, key: str) -> str:
    prefix = f"  {key}:"
    line = next(line for line in stdout.splitlines() if line.startswith(prefix))
    return line[len(prefix) :].strip()


def _invoke(runner: CliRunner, *args: str) -> _CliResult:
    result = runner.invoke(app, list(args))
    return _CliResult(
        exit_code=result.exit_code,
        stdout=_strip_ansi(result.stdout),
        stderr=_strip_ansi(result.stderr),
    )


def test_help_lists_normalize_command(cli_runner: CliRunner) -> None:
    result = _invoke(cli_runner, "--help")
    normalize_help = _invoke(cli_runner, "normalize", "--help")

    assert result.exit_code == 0
    assert "normalize" in result.stdout
    assert "Usage: soc-log-normalizer" in result.stdout
    assert normalize_help.exit_code == 0
    assert "linux-ssh" in normalize_help.stdout
    assert "--max-record-bytes" in normalize_help.stdout


def test_version_flag(cli_runner: CliRunner) -> None:
    result = _invoke(cli_runner, "--version")

    assert result.exit_code == 0
    assert result.stdout.startswith("soc-log-normalizer ")


def test_jsonl_normalization_writes_summary_and_output(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--format",
        "jsonl",
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Total records") == "4"
    assert _summary_value(result.stdout, "Parsed records") == "4"
    assert _summary_value(result.stdout, "Normalized events") == "4"
    assert _summary_value(result.stdout, "Failed records") == "0"
    assert _summary_value(result.stdout, "Warnings") == "0"
    assert _summary_value(result.stdout, "Status") == "completed"

    events = _read_jsonl(output_path)
    assert len(events) == 4
    assert events[0]["event_source"] == "auth-service"
    assert events[0]["actor"] == {"user_name": "alice"}
    assert events[0]["timestamp"] == "2026-05-01T12:00:00Z"
    assert events[3]["destination_endpoint"] == {"ip": "192.0.2.80"}


def test_single_json_object_normalizes_mapped_fields(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "single_event.json"),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Total records") == "1"
    assert _summary_value(result.stdout, "Warnings") == "0"
    event = _read_jsonl(output_path)[0]
    assert event["timestamp"] == "2026-05-01T12:30:00Z"
    assert event["timestamp_original"] == "2026-05-01T14:30:00+02:00"
    assert event["actor"] == {"user_name": "alice"}
    assert event["source_endpoint"] == {"ip": "192.0.2.10"}
    assert event["host"] == "web-01"
    assert event["raw_event"]["custom_field"] == {
        "retention_days": 30,
        "tags": ["synthetic", "auth"],
    }


def test_alias_fixtures_normalize_flat_and_nested_forms(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "aliases.jsonl"),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Total records") == "2"
    assert _summary_value(result.stdout, "Warnings") == "0"
    flat, nested = _read_jsonl(output_path)
    assert flat["event_source"] == "auth-service"
    assert flat["actor"] == {"user_name": "alice"}
    assert flat["destination_endpoint"] == {"ip": "2001:db8::1"}
    assert flat["timestamp"] == "2026-05-01T12:00:00Z"
    assert nested["actor"] == {"user_name": "bob"}
    assert nested["source_endpoint"] == {"ip": "198.51.100.23"}
    assert nested["host"] == "web-02"


def test_partial_success_writes_valid_events_and_structured_errors(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "partial_failures.jsonl"),
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert _summary_value(result.stdout, "Total records") == "5"
    assert _summary_value(result.stdout, "Parsed records") == "3"
    assert _summary_value(result.stdout, "Normalized events") == "3"
    assert _summary_value(result.stdout, "Failed records") == "2"
    assert _summary_value(result.stdout, "Warnings") == "1"
    assert _summary_value(result.stdout, "Status") == "completed with record errors"

    events = _read_jsonl(output_path)
    assert len(events) == 3
    assert events[0]["message"] == "Synthetic valid record before errors"
    assert events[-1]["message"] == "Synthetic valid record after errors"
    assert events[1]["timestamp"] is None
    assert events[1]["timestamp_original"] == "not-a-timestamp"

    errors = _read_jsonl(error_path)
    assert [error["category"] for error in errors] == [
        "malformed_json",
        "invalid_record_type",
    ]
    assert [error["record_number"] for error in errors] == [2, 3]
    assert [error["line_number"] for error in errors] == [2, 3]
    assert "synthetic-do-not-leak-marker" not in result.stderr
    assert "synthetic-do-not-leak-marker" not in error_path.read_text(encoding="utf-8")
    assert "error:" in result.stderr


def test_wholly_malformed_json_is_fatal(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "malformed.json"),
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 3
    assert _summary_value(result.stdout, "Total records") == "0"
    assert _summary_value(result.stdout, "Status") == "failed (fatal input error)"
    assert "malformed_json" in result.stderr
    assert output_path.exists()
    assert output_path.read_text(encoding="utf-8") == ""

    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "malformed_json"
    assert errors[0]["record_number"] is None
    assert errors[0]["line_number"] == 2


def test_empty_input_is_fatal(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    result = _invoke(cli_runner, "normalize", str(fixtures_dir / "empty.jsonl"))

    assert result.exit_code == 3
    assert "empty_input" in result.stderr
    assert "Status:            failed (fatal input error)" in result.stderr


def test_empty_array_is_valid_and_produces_empty_output(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "empty_array.json"),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Total records") == "0"
    assert _summary_value(result.stdout, "Status") == "completed"
    assert output_path.exists()
    assert output_path.read_text(encoding="utf-8") == ""


def test_invalid_record_types_in_json_array_are_record_errors(
    cli_runner: CliRunner, tmp_path: Path
) -> None:
    input_path = tmp_path / "mixed.json"
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"
    input_path.write_text(
        json.dumps(
            [
                {"timestamp": "2026-05-01T12:00:00Z", "message": "one"},
                42,
                {"timestamp": "2026-05-01T12:00:01Z", "message": "two"},
            ]
        ),
        encoding="utf-8",
    )

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert _summary_value(result.stdout, "Total records") == "3"
    assert _summary_value(result.stdout, "Parsed records") == "2"
    assert _summary_value(result.stdout, "Normalized events") == "2"
    assert _summary_value(result.stdout, "Failed records") == "1"
    events = _read_jsonl(output_path)
    assert [event["message"] for event in events] == ["one", "two"]
    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "invalid_record_type"
    assert errors[0]["record_number"] == 2
    assert errors[0]["line_number"] is None
    assert errors[0]["context"] == {"record_type": "number"}


def test_scalar_json_root_is_a_record_error(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "invalid_root.json"),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 1
    assert _summary_value(result.stdout, "Total records") == "1"
    assert _summary_value(result.stdout, "Failed records") == "1"
    assert "invalid_record_type" in result.stderr
    assert output_path.read_text(encoding="utf-8") == ""


def test_auto_detection_of_jsonl_and_json(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    jsonl_output = tmp_path / "jsonl.jsonl"
    json_output = tmp_path / "json.jsonl"

    jsonl_result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--output",
        str(jsonl_output),
    )
    json_result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "event_array.json"),
        "--output",
        str(json_output),
    )

    assert jsonl_result.exit_code == 0
    assert len(_read_jsonl(jsonl_output)) == 4
    assert json_result.exit_code == 0
    assert len(_read_jsonl(json_output)) == 3
    assert _summary_value(json_result.stdout, "Warnings") == "1"


def test_auto_detection_with_unknown_extension(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.data"
    input_path.write_text(
        '{"timestamp":"2026-05-01T12:00:00Z","message":"one"}\n'
        '{"timestamp":"2026-05-01T12:00:01Z","message":"two"}\n',
        encoding="utf-8",
    )
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Total records") == "2"
    assert len(_read_jsonl(output_path)) == 2


def test_explicit_format_overrides_suffix(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    input_path = tmp_path / "events.json"
    input_path.write_text(
        (fixtures_dir / "events.jsonl").read_text(encoding="utf-8"), encoding="utf-8"
    )
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--format",
        "jsonl",
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert len(_read_jsonl(output_path)) == 4


def test_stdout_mode_keeps_jsonl_clean_and_summary_on_stderr(
    cli_runner: CliRunner, fixtures_dir: Path
) -> None:
    result = _invoke(cli_runner, "normalize", str(fixtures_dir / "events.jsonl"))

    assert result.exit_code == 0
    stdout_lines = result.stdout.splitlines()
    assert len(stdout_lines) == 4
    assert all(json.loads(line)["event_id"].startswith("evt_") for line in stdout_lines)
    assert "Normalization summary" not in result.stdout
    assert "Normalization summary" in result.stderr
    assert _summary_value(result.stderr, "Output") == "<stdout>"


def test_verbose_prints_safe_warning_details(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.jsonl"
    input_path.write_text('{"message": "hello"}\n', encoding="utf-8")
    output_path = tmp_path / "normalized.jsonl"

    verbose_result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
        "--verbose",
    )
    quiet_result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(tmp_path / "normalized-quiet.jsonl"),
    )

    assert verbose_result.exit_code == 0
    assert "timestamp_missing" in verbose_result.stderr
    assert "warning: record 1" in verbose_result.stderr
    assert _summary_value(verbose_result.stdout, "Warnings") == "1"
    assert quiet_result.exit_code == 0
    assert "warning:" not in quiet_result.stderr


def test_warnings_do_not_change_exit_code(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.jsonl"
    input_path.write_text('{"timestamp":"not-a-timestamp","message":"hello"}\n', encoding="utf-8")
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Warnings") == "1"
    event = _read_jsonl(output_path)[0]
    assert event["timestamp"] is None
    assert event["timestamp_original"] == "not-a-timestamp"
    assert event["raw_event"]["timestamp"] == "not-a-timestamp"


def test_missing_input_file_is_fatal(cli_runner: CliRunner, tmp_path: Path) -> None:
    result = _invoke(cli_runner, "normalize", str(tmp_path / "missing.jsonl"))

    assert result.exit_code == 3
    assert "does not exist" in result.stderr


def test_input_directory_is_fatal(cli_runner: CliRunner, tmp_path: Path) -> None:
    result = _invoke(cli_runner, "normalize", str(tmp_path))

    assert result.exit_code == 3
    assert "not a regular file" in result.stderr


def test_output_path_cannot_equal_input(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    input_path = fixtures_dir / "events.jsonl"
    original = input_path.read_bytes()

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(input_path),
    )

    assert result.exit_code == 2
    assert "must not be the input file" in result.stderr
    assert input_path.read_bytes() == original


def test_symlinked_output_cannot_alias_input(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    input_path = fixtures_dir / "events.jsonl"
    original = input_path.read_bytes()
    output_link = tmp_path / "output-link.jsonl"
    output_link.symlink_to(input_path.resolve())

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_link),
    )

    assert result.exit_code == 2
    assert "must not be the input file" in result.stderr
    assert input_path.read_bytes() == original


def test_hardlinked_output_cannot_alias_input(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "input.jsonl"
    input_path.write_text('{"message": "hello"}\n', encoding="utf-8")
    original = input_path.read_bytes()
    hardlink_path = tmp_path / "hardlink.jsonl"
    os.link(input_path, hardlink_path)

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(hardlink_path),
    )

    assert result.exit_code == 2
    assert "must not be the input file" in result.stderr
    assert input_path.read_bytes() == original


def test_output_and_error_report_paths_must_differ(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    same_path = tmp_path / "same.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--output",
        str(same_path),
        "--errors",
        str(same_path),
    )

    assert result.exit_code == 2
    assert "must be different" in result.stderr
    assert not same_path.exists()


def test_error_report_cannot_equal_input(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.jsonl"
    input_path.write_text('{"message": "hello"}\n', encoding="utf-8")
    original = input_path.read_bytes()

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--errors",
        str(input_path),
    )

    assert result.exit_code == 2
    assert input_path.read_bytes() == original


def test_output_parent_directories_are_created(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "nested" / "results" / "normalized.jsonl"
    error_path = tmp_path / "other" / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 0
    assert output_path.exists()
    assert error_path.exists()
    assert error_path.read_text(encoding="utf-8") == ""


def test_invalid_utf8_line_is_reported_and_processing_continues(
    cli_runner: CliRunner, tmp_path: Path
) -> None:
    input_path = tmp_path / "events.jsonl"
    input_path.write_bytes(
        b'{"timestamp":"2026-05-01T12:00:00Z","message":"one"}\n'
        b'{"message": "\xff"}\n'
        b'{"timestamp":"2026-05-01T12:00:02Z","message":"three"}\n'
    )
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    events = _read_jsonl(output_path)
    assert [event["message"] for event in events] == ["one", "three"]
    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "invalid_encoding"
    assert errors[0]["line_number"] == 2
    assert errors[0]["record_number"] == 2


def test_duplicate_keys_are_rejected_without_echoing_values(
    cli_runner: CliRunner, tmp_path: Path
) -> None:
    duplicate_value_marker = "synthetic-duplicate-value-marker"
    input_path = tmp_path / "events.jsonl"
    input_path.write_text(
        f'{{"message": "{duplicate_value_marker}", "message": "last"}}\n', encoding="utf-8"
    )
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert "duplicate JSON object key" in result.stderr
    assert duplicate_value_marker not in result.stderr
    assert duplicate_value_marker not in error_path.read_text(encoding="utf-8")
    assert output_path.read_text(encoding="utf-8") == ""


def test_non_finite_json_numbers_are_rejected(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.jsonl"
    input_path.write_text('{"timestamp":"2026-05-01T12:00:00Z","value":NaN}\n', encoding="utf-8")
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 1
    assert "malformed_json" in result.stderr
    assert output_path.read_text(encoding="utf-8") == ""


def test_utf8_bom_is_accepted(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.jsonl"
    input_path.write_bytes(b'\xef\xbb\xbf{"timestamp":"2026-05-01T12:00:00Z","message":"bom"}\n')
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _read_jsonl(output_path)[0]["message"] == "bom"


def test_unicode_is_preserved_in_output(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "unicode.jsonl"),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    text = output_path.read_text(encoding="utf-8")
    assert "café, 日本語, 🔐, Ω" in text
    assert _read_jsonl(output_path)[0]["message"] == "Synthetic Unicode: café, 日本語, 🔐, Ω"


def test_output_is_deterministic_across_runs(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    args = [
        "normalize",
        str(fixtures_dir / "partial_failures.jsonl"),
        "--output",
    ]

    first_result = _invoke(cli_runner, *args, str(first))
    second_result = _invoke(cli_runner, *args, str(second))

    assert first_result.exit_code == 1
    assert second_result.exit_code == 1
    assert first.read_bytes() == second.read_bytes()


def test_invalid_format_is_a_usage_error(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--format",
        "xml",
    )

    assert result.exit_code == 2
    assert "Invalid value for '--format'" in result.stderr


def test_output_directory_is_a_usage_error(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--output",
        str(tmp_path),
    )

    assert result.exit_code == 2
    assert "is a directory" in result.stderr


def test_errors_are_printed_even_without_error_report(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "normalized.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "partial_failures.jsonl"),
        "--output",
        str(output_path),
    )

    assert result.exit_code == 1
    assert "malformed_json" in result.stderr
    assert "invalid_record_type" in result.stderr
    assert len(_read_jsonl(output_path)) == 3


def test_linux_ssh_with_explicit_year_and_timezone(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "linux-ssh.jsonl"
    error_path = tmp_path / "linux-ssh-errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_auth.log"),
        "--format",
        "linux-ssh",
        "--year",
        "2026",
        "--timezone",
        "UTC",
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Total records") == "4"
    assert _summary_value(result.stdout, "Parsed records") == "4"
    assert _summary_value(result.stdout, "Normalized events") == "4"
    assert _summary_value(result.stdout, "Warnings") == "0"
    assert _summary_value(result.stdout, "Status") == "completed"
    assert _summary_value(result.stdout, "Input").endswith("(linux-ssh)")

    events = _read_jsonl(output_path)
    assert len(events) == 4
    assert events[0]["event_source"] == "linux-ssh"
    assert events[0]["category"] == "authentication"
    assert events[0]["activity"] == "ssh_login"
    assert events[0]["outcome"] == "success"
    assert events[0]["actor"] == {"user_name": "alice"}
    assert events[0]["source_endpoint"] == {"ip": "192.0.2.10"}
    assert events[0]["timestamp"] == "2026-05-01T12:00:00Z"
    assert events[1]["outcome"] == "failure"
    assert events[3]["activity"] == "ssh_session_end"
    assert events[3]["outcome"] is None
    assert error_path.read_text(encoding="utf-8") == ""


def test_linux_ssh_without_year_or_timezone_warns(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "linux-ssh.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_auth.log"),
        "--format",
        "linux-ssh",
        "--output",
        str(output_path),
    )

    assert result.exit_code == 0
    assert _summary_value(result.stdout, "Warnings") == "8"
    events = _read_jsonl(output_path)
    assert len(events) == 4
    assert all(event["timestamp"] is None for event in events)
    assert events[0]["timestamp_original"] == "May  1 12:00:00"
    assert [warning["code"] for warning in events[0]["normalization_warnings"]] == [
        "timestamp_missing_year",
        "timestamp_missing_timezone",
    ]


def test_linux_ssh_iso_timestamps_use_offset_then_configured_timezone(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    default_output = tmp_path / "default.jsonl"
    configured_output = tmp_path / "configured.jsonl"

    default_result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_iso.log"),
        "--format",
        "linux-ssh",
        "--output",
        str(default_output),
    )
    configured_result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_iso.log"),
        "--format",
        "linux-ssh",
        "--timezone",
        "UTC",
        "--output",
        str(configured_output),
    )

    assert default_result.exit_code == 0
    assert _summary_value(default_result.stdout, "Warnings") == "1"
    default_events = _read_jsonl(default_output)
    assert [event["timestamp"] for event in default_events] == [
        "2026-05-01T12:00:00Z",
        "2026-05-01T12:00:05Z",
        None,
    ]

    assert configured_result.exit_code == 0
    assert _summary_value(configured_result.stdout, "Warnings") == "0"
    configured_events = _read_jsonl(configured_output)
    assert [event["timestamp"] for event in configured_events] == [
        "2026-05-01T12:00:00Z",
        "2026-05-01T12:00:05Z",
        "2026-05-01T12:00:10Z",
    ]


def test_linux_ssh_partial_success_and_safe_errors(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "linux-ssh.jsonl"
    error_path = tmp_path / "linux-ssh-errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_mixed.log"),
        "--format",
        "linux-ssh",
        "--year",
        "2026",
        "--timezone",
        "UTC",
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert _summary_value(result.stdout, "Total records") == "6"
    assert _summary_value(result.stdout, "Parsed records") == "4"
    assert _summary_value(result.stdout, "Normalized events") == "4"
    assert _summary_value(result.stdout, "Failed records") == "2"
    assert _summary_value(result.stdout, "Warnings") == "2"
    assert _summary_value(result.stdout, "Status") == "completed with record errors"

    events = _read_jsonl(output_path)
    assert len(events) == 4
    assert events[1]["source_endpoint"] is None
    assert [warning["code"] for warning in events[1]["normalization_warnings"]] == [
        "invalid_ip_address"
    ]
    assert events[2]["activity"] is None
    assert [warning["code"] for warning in events[2]["normalization_warnings"]] == [
        "unrecognized_sshd_event"
    ]

    errors = _read_jsonl(error_path)
    assert [error["category"] for error in errors] == [
        "unsupported_event",
        "malformed_log_line",
    ]
    assert [error["line_number"] for error in errors] == [2, 3]
    assert errors[0]["context"] == {"program": "cron"}
    assert "this is not a syslog auth line" not in error_path.read_text(encoding="utf-8")
    assert "this is not a syslog auth line" not in result.stderr


def test_linux_ssh_options_require_explicit_format(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "should-not-exist.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--year",
        "2026",
        "--output",
        str(output_path),
    )

    assert result.exit_code == 2
    assert "--year and --timezone require --format linux-ssh" in result.stderr
    assert not output_path.exists()


def test_linux_ssh_invalid_timezone_is_a_usage_error(
    cli_runner: CliRunner, fixtures_dir: Path, tmp_path: Path
) -> None:
    output_path = tmp_path / "should-not-exist.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_auth.log"),
        "--format",
        "linux-ssh",
        "--timezone",
        "Not/AZone",
        "--output",
        str(output_path),
    )

    assert result.exit_code == 2
    assert "invalid --timezone" in result.stderr
    assert not output_path.exists()


def test_linux_ssh_invalid_year_is_a_usage_error(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_auth.log"),
        "--format",
        "linux-ssh",
        "--year",
        "0",
    )

    assert result.exit_code == 2
    assert "Invalid value for '--year'" in result.stderr


def test_linux_ssh_empty_input_is_fatal(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "empty.jsonl"),
        "--format",
        "linux-ssh",
    )

    assert result.exit_code == 3
    assert "empty_input" in result.stderr


def test_linux_ssh_requires_explicit_format(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "linux_ssh_auth.log"),
    )

    assert result.exit_code == 3
    assert "malformed_json" in result.stderr


def test_max_record_bytes_jsonl_partial_success(cli_runner: CliRunner, tmp_path: Path) -> None:
    marker = "synthetic-oversize-value-marker"
    first = json.dumps(
        {"timestamp": "2026-05-01T12:00:00Z", "message": "one"},
        separators=(",", ":"),
    )
    oversized = json.dumps(
        {"timestamp": "2026-05-01T12:00:01Z", "message": marker * 10},
        separators=(",", ":"),
    )
    last = json.dumps(
        {"timestamp": "2026-05-01T12:00:02Z", "message": "three"},
        separators=(",", ":"),
    )
    input_path = tmp_path / "events.jsonl"
    input_path.write_text(f"{first}\n{oversized}\n{last}\n", encoding="utf-8")
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--format",
        "jsonl",
        "--max-record-bytes",
        "80",
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert _summary_value(result.stdout, "Total records") == "3"
    assert _summary_value(result.stdout, "Parsed records") == "2"
    assert _summary_value(result.stdout, "Normalized events") == "2"
    assert _summary_value(result.stdout, "Failed records") == "1"
    assert [event["message"] for event in _read_jsonl(output_path)] == ["one", "three"]

    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "record_too_large"
    assert errors[0]["record_number"] == 2
    assert errors[0]["line_number"] == 2
    assert errors[0]["context"]["limit_bytes"] == 80
    assert errors[0]["context"]["observed_bytes"] > 80
    assert marker not in error_path.read_text(encoding="utf-8")
    assert marker not in result.stderr


def test_max_record_bytes_linux_ssh_partial_success(cli_runner: CliRunner, tmp_path: Path) -> None:
    marker = "synthetic-oversize-user-marker"
    first = "May  1 12:00:00 h sshd[1]: Invalid user a from 192.0.2.1"
    oversized = "May  1 12:00:05 h sshd[2]: Invalid user " + marker * 5 + " from 192.0.2.2"
    last = "May  1 12:00:10 h sshd[3]: Invalid user c from 192.0.2.3"
    input_path = tmp_path / "auth.log"
    input_path.write_text(f"{first}\n{oversized}\n{last}\n", encoding="utf-8")
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--format",
        "linux-ssh",
        "--year",
        "2026",
        "--timezone",
        "UTC",
        "--max-record-bytes",
        "80",
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert _summary_value(result.stdout, "Total records") == "3"
    assert _summary_value(result.stdout, "Parsed records") == "2"
    assert _summary_value(result.stdout, "Normalized events") == "2"
    assert _summary_value(result.stdout, "Failed records") == "1"
    assert len(_read_jsonl(output_path)) == 2
    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "record_too_large"
    assert errors[0]["line_number"] == 2
    assert marker not in error_path.read_text(encoding="utf-8")
    assert marker not in result.stderr


def test_max_record_bytes_auto_detection_is_fatal(cli_runner: CliRunner, tmp_path: Path) -> None:
    input_path = tmp_path / "events.data"
    input_path.write_bytes(b"x" * 100 + b"\n")
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--max-record-bytes",
        "20",
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 3
    assert "record_too_large" in result.stderr
    assert output_path.read_text(encoding="utf-8") == ""
    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "record_too_large"
    assert errors[0]["record_number"] is None
    assert errors[0]["line_number"] == 1
    assert errors[0]["context"]["limit_bytes"] == 20


def test_max_record_bytes_must_be_positive(cli_runner: CliRunner, fixtures_dir: Path) -> None:
    result = _invoke(
        cli_runner,
        "normalize",
        str(fixtures_dir / "events.jsonl"),
        "--max-record-bytes",
        "0",
    )

    assert result.exit_code == 2
    assert "Invalid value for '--max-record-bytes'" in result.stderr


def test_default_max_record_bytes_rejects_line_over_one_mib(
    cli_runner: CliRunner, tmp_path: Path
) -> None:
    oversized = '{"message":"' + "x" * 1_048_600 + '"}\n'
    input_path = tmp_path / "events.jsonl"
    input_path.write_text(oversized, encoding="utf-8")
    output_path = tmp_path / "normalized.jsonl"
    error_path = tmp_path / "errors.jsonl"

    result = _invoke(
        cli_runner,
        "normalize",
        str(input_path),
        "--format",
        "jsonl",
        "--output",
        str(output_path),
        "--errors",
        str(error_path),
    )

    assert result.exit_code == 1
    assert output_path.read_text(encoding="utf-8") == ""
    errors = _read_jsonl(error_path)
    assert len(errors) == 1
    assert errors[0]["category"] == "record_too_large"
    assert errors[0]["context"]["limit_bytes"] == 1_048_576
