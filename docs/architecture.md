# Architecture

## Scope

`soc-log-normalizer` is a deterministic, offline file transformer. It converts JSON, JSONL, and Linux OpenSSH auth-log security events into one versioned internal representation and writes normalized JSONL plus optional structured errors. It is not a service, queue, database, detection engine, or AI pipeline.

The design optimizes for:

1. correctness and explicit behavior;
2. separation of concerns;
3. deterministic output;
4. safe handling of untrusted data;
5. small modules that are individually testable.

## Component map

| Component | Responsibility | Does not do |
| --- | --- | --- |
| `cli.py` | Argument handling, path checks, I/O streams, orchestration, summaries, exit codes. | Parse JSON, interpret security fields, or serialize event details. |
| `parsers/detection.py` | Choose JSON vs JSONL from an explicit option, suffix, or a small content sniff. `linux-ssh` is explicit-only. | Trust the extension or interpret field semantics. |
| `parsers/json_parser.py` | Decode a whole JSON document and emit logical records. | Normalize fields or validate record semantics. |
| `parsers/jsonl_parser.py` | Stream non-empty lines, decode each line independently, and emit records/errors with physical line numbers. | Stop on one bad line or normalize fields. |
| `parsers/linux_ssh_parser.py` | Parse classic syslog/ISO auth-log envelopes, enforce the supported-program scope, and emit `LinuxSSHRecord` values or record errors. | Interpret SSH message semantics or guessed timestamps. |
| `parsers/lines.py` | Iterate physical lines with a hard byte cap, discarding oversized remainders in bounded chunks and resynchronizing at the next newline. | Decode content, interpret records, or retain oversized data. |
| `parsers/json_utils.py` | Strict JSON decoding: no duplicate keys, no non-finite numbers, safe error descriptions. | Decide what a record means. |
| `validators/event_validator.py` | Require each JSON record to be an object. | Reject records for missing optional fields or validate text records. |
| `normalizers/event_normalizer.py` | Resolve explicit JSON aliases, parse timestamps, validate IPs, collect warnings, generate deterministic IDs. | Execute values, infer unlisted fields, or contact services. |
| `normalizers/linux_ssh.py` | Apply the explicit SSH message→activity/outcome mapping, actor/IP extraction, and Linux timestamp policy. | Infer severity, resolve hosts, or interpret unsupported message families. |
| `normalizers/timestamps.py` | Shared ISO 8601 parsing with optional explicitly configured timezone fallback and overflow handling. | Read the system clock or locale. |
| `normalizers/timezones.py` | Parse operator-supplied `UTC`, fixed offsets, or IANA zones. | Discover a timezone automatically. |
| `schemas/events.py` | Pydantic v2 event model and invariants (UTC-aware timestamps, canonical IPs, no unknown fields). | Interpret source semantics beyond storing strings. |
| `schemas/errors.py` | Structured, safe error report model and stable categories. | Store raw malformed payloads. |
| `exporters/jsonl_exporter.py` | Deterministic compact JSONL serialization, with non-finite values refused. | Add processing logic. |
| `config.py` | Schema version, input-format enum, exit-code enum, ID constants. | Read environment variables or remote configuration. |

## Data flow

```text
CLI invocation
  │
  ├─ validate input exists and is a regular file
  ├─ reject output/error paths that alias the input or each other
  ├─ open error report (optional) and output (file or stdout)
  │
  ├─ detect input format
  │    explicit --format → JSON/JSONL suffix → content sniff
  │    linux-ssh is explicit-only and never auto-selected
  │    sniffing uses the bounded line reader
  │
  ├─ source parser/normalization path
  │    JSON:      whole document → single object or array elements
  │    JSONL:     bounded stream of non-empty lines
  │    linux-ssh: bounded stream of auth-log lines
  │                 → LinuxSSHRecord | ProcessingError
  │    JSON paths:  ParsedRecord | ProcessingError
  │    oversized lines → record_too_large, remainder discarded
  │    fatal file problems raise InputFileError
  │
  ├─ validator (JSON/JSONL only)
  │    non-object records → structured invalid_record_type error
  │
  ├─ normalizer
  │    JSON/JSONL: explicit aliases → nullable normalized fields
  │    linux-ssh: explicit SSH message mapping → activity/outcome/actor/IP
  │    UTC timestamp policy → warnings instead of assumptions
  │    raw source evidence retained in raw_event
  │    deterministic event_id generated
  │
  ├─ exporter
  │    sorted, compact, UTF-8 JSONL, one line per event
  │
  ├─ counters + summary
  └─ exit code determined by record/file outcomes
```

## Why parsing and normalization are separate

Parsing answers a syntactic and source-envelope question: *what records exist, where are they, and what envelope fields can be extracted?* Normalization answers a semantic and product-specific question: *which source fields or message patterns mean timestamp, source, user, host, activity, outcome, or endpoint, and how should they be represented?*

Keeping them separate has concrete benefits:

- A parser can be tested without constructing security events and vice versa.
- Adding a new source adapter does not require changing JSON/JSONL container handling.
- Container/envelope errors (`malformed_json`, `malformed_log_line`, `invalid_encoding`, `unsupported_event`) and semantic warnings (missing timezone, invalid IP) have different severities and fixes.
- Source parsers can reuse the same error model and output contract without inheriting alias logic that does not apply to them.
- Fuzzing or hardening one parser does not risk changing another source's normalization rules.

The JSON parser deliberately emits any JSON value as `ParsedRecord.payload`; the validator narrows object records. This makes invalid record types (a JSONL line containing `null`, or an array element that is a string) a first-class, testable case instead of an accidental crash. The Linux SSH parser instead emits a typed `LinuxSSHRecord` after verifying the syslog envelope and supported program; message semantics are handled by the SSH normalization profile. See `docs/linux-ssh.md`.

## Record-level versus file-level errors

The system has two failure levels:

- **Record-level** (`ProcessingError`): a logical record is malformed, is the wrong JSON type, comes from an unsupported Linux SSH program, exceeds the line-size cap, or cannot be normalized. Processing continues. The CLI increments the failure count, prints the error to stderr, and appends it to the optional error report.
- **File-level** (`InputFileError`): the file is missing/unreadable/empty, a whole JSON document cannot be parsed, the first non-empty line of an auto-detected file is too large to classify, or an output write fails. Processing stops with exit code `3`. When an error report is open, a structured entry with `record_number: null` is written for input-level failures.

JSONL malformed/oversized lines and Linux SSH malformed/oversized/unsupported lines are record-level because line boundaries make recovery safe. A malformed JSON array cannot be safely split into records and is therefore file-level. An oversized later line during auto-detection still identifies the input as JSONL; an oversized first line prevents safe format selection and is file-level.

## Error report design

`ProcessingError` fields:

- `source` — input path as supplied;
- `category` — stable machine-readable category;
- `message` — safe explanation without raw values;
- `record_number` — 1-based logical record position, when applicable;
- `line_number` — 1-based physical line for line-oriented input, or decoder position for whole-document JSON;
- `context` — small non-sensitive details such as JSON decoder column, byte offset, JSON type name, unsupported program name, or record-size limit/observed bytes.

Raw malformed or non-object payloads are intentionally not copied into errors. They are untrusted and may contain secrets; the input file remains the authoritative copy. Successfully normalized events retain their source evidence in `raw_event` (the full parsed JSON object, or the Linux SSH evidence object with `raw_line`). Warnings and errors use fixed codes, field names, alias names, type names, and sanitized structural metadata only.

Error reports are never silently optional: record errors are printed to stderr even when `--errors` is not supplied.

## Determinism

For the same input bytes, version, and options, output bytes are stable:

- JSON objects are serialized with sorted keys and compact separators.
- Timestamps are converted to UTC and serialized with a `Z` suffix.
- Event IDs are SHA-256-derived from the canonical raw event plus logical record position.
- Iteration preserves source order (JSON array order; JSONL/auth-log line order).
- No randomness, clocks, environment-discovered timezones, locale, network state, or AI output affect normalization. Timezones are used only when the operator passes an explicit `--timezone`; IANA zone behavior depends on the host's tzdata version.
- Output uses explicit UTF-8 and `\n` newlines for files.

Output is not *content-deduplicated*: two identical raw events at different positions get different IDs. This is documented in `docs/event-schema.md`.

## Partial success and output files

Output and error-report files are opened before parsing. Consequences:

- A fatal error can leave an empty or partially written output file.
- A record-level failure does not prevent later or earlier valid events from being written.
- Existing files are overwritten; the CLI does not append.
- Parent directories are created.
- Output equal to the input (including symlink/hardlink aliases) is refused, as are identical output/error paths.

Exit code `1` means "processing completed with record errors"; `3` means "fatal failure". Warnings never change the exit code.

## Security boundaries

- Input is data, never code. Nothing is executed, evaluated, imported, resolved, or fetched.
- No network APIs or sockets are used at runtime.
- Strict JSON decoding rejects duplicate keys and non-finite numbers.
- Linux SSH text is parsed only through anchored, documented envelopes and message families; other programs are explicit errors, and unrecognized messages get warnings rather than inferred semantics.
- Line-oriented input, including auto-detection sniffing, is read through a bounded reader. The initial allocation is capped at the configured limit plus two bytes; oversized remainders are discarded in fixed 64 KiB chunks, never retained, parsed, or echoed.
- Output is JSON-escaped, so embedded newlines/control characters cannot inject additional JSONL lines.
- Inputs and outputs use local filesystem paths; path aliasing is checked before opening output.
- Error display avoids raw content.
- The application is entirely offline and has no AI/LLM dependency.

Resource limits are explicit but not complete: JSON remains whole-file and can consume memory proportional to document size, while JSONL/Linux SSH lines are capped by default at 1 MiB (`--max-record-bytes`, maximum 1 GiB). Total file size, processing time, and depth budgets beyond the JSON decoder remain unbounded. See `SECURITY.md`.

## Adding further log-source adapters

The Linux SSH adapter is the reference implementation for extending the system. Follow the existing boundaries rather than adding source-specific branching to the JSON parser or the generic alias normalizer:

1. **Add a parser module** with a source-specific record type and `ProcessingError` values with meaningful record/line provenance. For text sources, use the shared bounded line reader, decode each line independently where recovery is safe, and enforce an explicit program/format scope.
2. **Add a dedicated normalization profile** that maps the source record to the existing `NormalizedEvent` model. Keep mappings explicit, narrow, and documented; do not guess missing semantics or severity. Reuse shared timestamp utilities where the policy is the same.
3. **Reuse** `NormalizedEvent`, `ProcessingError`, the JSONL exporter, the error report, CLI counters, and exit-code contract. Factor shared export/error handling instead of duplicating it.
4. **Extend the explicit format selector** (for example, `InputFormat`) rather than auto-detecting text formats. Do not introduce a plugin framework or dynamic import mechanism without a concrete requirement.
5. **Add synthetic fixtures and golden tests** for valid records, every mapping family, missing optional data, bad timestamps, unsupported/malformed lines, Unicode, encoding failures, boundary values, partial success, and hostile input.
6. **Document** supported envelopes, exact mappings, warnings/errors, options, raw-event shape, and limitations in a dedicated adapter document.

Detection/correlation logic belongs in a later, separate layer; normalization must not depend on it. Future adapters such as Wazuh JSON alerts or Windows Security Events should follow this pattern rather than extending the generic JSON alias table with source-specific heuristics.

## Testing strategy

- Parser tests use real files in temporary directories, including invalid UTF-8, BOM, duplicate keys, non-finite numbers, blank lines, unsupported programs, malformed envelopes, and continuation after errors.
- Bounded-reader tests cover exact byte limits for LF/CRLF, one-byte overflow, EOF without newline, multi-byte UTF-8, huge-line resynchronization across discard chunks, and physical line numbering.
- Parser/detection tests cover oversized records, partial success, file-level first-line detection failure, and error-report safety.
- Normalizer tests assert exact fields, warning codes, timestamp policy, alias/message priority, raw preservation, and deterministic ID vectors.
- Linux SSH tests cover every documented message family, year/timezone combinations, invalid dates, sender IP validation, unrecognized messages, and UTC overflow boundaries.
- Exporter tests validate that every output is one valid JSON value per line and that embedded newlines are escaped.
- CLI integration tests assert exit codes and stdout/stderr separation for success, partial success, usage errors, and fatal errors, including adapter-specific option validation.
- Security-oriented tests assert that malformed content, duplicate-key values, and raw Linux SSH lines are not echoed into diagnostics or error reports.
- All example/test data is synthetic and uses documentation-reserved IP ranges.
