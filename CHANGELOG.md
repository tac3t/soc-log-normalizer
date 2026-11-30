# Changelog

All notable changes to this project are documented here. The project is pre-1.0;
interfaces may change between minor versions until a stable release.

## [0.1.0] - 2026-11-30

First release of `soc-log-normalizer`.

### Added

- Deterministic, offline CLI for validating and normalizing JSON and JSONL
  security events into versioned normalized JSONL.
- Strict JSON handling: duplicate keys, non-finite numbers, invalid UTF-8, and
  malformed records are reported explicitly.
- Pydantic v2 normalized event schema (`schema_version` `1.0`) with nullable
  optional fields, explicit alias mappings, structured warnings, and full
  source-evidence preservation in `raw_event`.
- UTC timestamp policy: no implicit timezone for naive values, ISO 8601 offsets
  converted to UTC, explicit warnings for missing/invalid timestamps, and
  overflow-boundary handling.
- Deterministic event IDs derived from logical record position and canonical
  raw JSON.
- Structured error reports with record/line provenance, partial success, and
  documented exit codes `0`–`3`.
- Linux OpenSSH auth-log adapter via `--format linux-ssh`, supporting classic
  syslog and ISO 8601-prefixed envelopes for `sshd`/`sshd-session`, with
  explicit `--year`/`--timezone` configuration and documented SSH
  activity/outcome mappings.
- Explicit `unsupported_event` errors for non-SSH programs and
  `malformed_log_line` errors for unsupported envelopes, without halting later
  valid records.
- Bounded line-oriented input with `--max-record-bytes` (default 1 MiB, maximum
  1 GiB), structured `record_too_large` errors, and bounded resynchronization
  for oversized lines.
- Synthetic examples and fixtures using documentation-reserved IP ranges.
- Unit and CLI integration tests, Ruff/mypy quality gates, GitHub Actions CI,
  documentation, security/contribution policies, and an external-agent testing
  contract.
