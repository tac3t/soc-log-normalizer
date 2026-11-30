# Linux OpenSSH Auth-Log Adapter (`linux-ssh`)

This document defines the first source-specific adapter in `soc-log-normalizer`.
It converts a narrow, documented subset of Linux OpenSSH authentication logs
into the normalized event schema (`schema_version` `1.0`).

The adapter is explicit: it is selected only with `--format linux-ssh`. Auto
detection continues to mean JSON/JSONL only.

## Why an adapter, not more aliases

Raw auth-log lines are not JSON and have no field names. A separate parser
recognizes the syslog envelope; a separate normalizer applies an explicit
message-mapping table. This keeps the generic JSON alias engine independent of
Linux text formats and makes the SSH semantics testable and reviewable.

## CLI

```bash
soc-normalizer normalize examples/linux-ssh-auth.log \
  --format linux-ssh \
  --year 2026 \
  --timezone UTC \
  --output output/linux-ssh.jsonl \
  --errors output/linux-ssh-errors.jsonl
```

| Option | Applies to | Meaning |
| --- | --- | --- |
| `--format linux-ssh` | required | Select the OpenSSH auth-log adapter. |
| `--year YYYY` | classic syslog timestamps | Calendar year, `1..9999`. |
| `--timezone TZ` | naive timestamps | `UTC`, `Z`, fixed `±HH:MM`, or an IANA zone name. |
| `--max-record-bytes N` | all line-oriented input | Content bytes per physical line; default 1 MiB, range 1 byte–1 GiB. |

`--year` and `--timezone` are rejected unless `--format linux-ssh` is explicit.
Invalid values exit with code `2`.

## Supported envelopes

### Classic syslog-style

```text
May  1 12:00:00 web-01 sshd[1001]: Accepted publickey for alice from 192.0.2.10 port 54321 ssh2
```

Envelope fields:

- English month abbreviation, space-padded day, `HH:MM:SS`;
- hostname;
- program name with optional numeric PID;
- message after `": "`.

### ISO 8601-prefixed

```text
2026-05-01T12:00:00Z web-01 sshd[1001]: Accepted password for alice from 192.0.2.10 port 22 ssh2
2026-05-01 12:00:00+02:00 web-01 sshd[1002]: Failed password for bob from 198.51.100.23 port 22 ssh2
2026-05-01T12:00:03.123Z web-01 sshd[1003]: Invalid user eve from 203.0.113.9 port 22
```

The ISO prefix supports `T` or a space between date and time, 1–6 fractional
digits, and `Z`, `±HH:MM`, or `±HHMM` offsets.

### Program scope

Only these programs are normalized:

- `sshd`
- `sshd-session`

A line from any other program (for example `cron`, `sudo`, `systemd`, or a PAM
helper logged under another program) produces a record-level
`unsupported_event` error. It is not silently ignored or mislabeled as SSH.

Lines that match neither envelope produce `malformed_log_line`.

### Decoding and blank lines

- Input must be UTF-8; a leading UTF-8 BOM is tolerated.
- CRLF and LF line endings are accepted.
- Blank/whitespace-only lines are ignored.
- Each non-empty line increments the logical record number; physical line
  numbers include blank lines.
- Each line is decoded independently, so one invalid-UTF-8 line does not stop
  later lines.
- Physical line content is capped by `--max-record-bytes` (default 1 MiB,
  excluding CR/LF). An oversized line becomes a `record_too_large` error; its
  excess bytes are discarded in bounded chunks and later lines continue. Its
  content is never retained or echoed.
- An empty file is fatal (`empty_input`, exit `3`).

## Record accounting and partial success

| Counter | Meaning for this adapter |
| --- | --- |
| Total records | Non-empty lines encountered. |
| Parsed records | Lines with a valid envelope and supported program. |
| Normalized events | Parsed records successfully normalized and written. |
| Failed records | Envelope/program errors plus any normalization failures. |

Unsupported programs and malformed envelopes are record-level failures and do
not stop later lines. Exit code `1` indicates completed processing with record
errors; malformed individual lines do not make the file fatal.

## Activity and outcome mapping

Recognition is anchored and explicit. The mapping covers selected OpenSSH
message families; everything else from `sshd` is still normalized with a
warning but no activity/outcome.

| Message family (prefix) | `activity` | `outcome` | Actor | Source IP |
| --- | --- | --- | --- | --- |
| `Accepted <method> for <user> from <ip> …` | `ssh_login` | `success` | yes | yes |
| `Failed <method> for invalid user <user> from <ip> …` | `ssh_login` | `failure` | yes | yes |
| `Failed <method> for <user> from <ip> …` | `ssh_login` | `failure` | yes | yes |
| `Invalid user <user> from <ip> …` | `ssh_login` | `failure` | yes | yes |
| `error: maximum authentication attempts exceeded for <user> from <ip> …` | `ssh_login` | `failure` | yes | yes |
| `Connection closed by authenticating user <user> <ip> port …` | `ssh_session_end` | `null` | yes | yes |
| `Connection closed by user <user> <ip> port …` | `ssh_session_end` | `null` | yes | yes |
| `Connection closed by <ip> port …` | `ssh_session_end` | `null` | no | yes |
| `Disconnected from user <user> <ip> port …` | `ssh_session_end` | `null` | yes | yes |
| `Disconnected from <ip> port …` | `ssh_session_end` | `null` | no | yes |
| `Received disconnect from <ip> port …` | `ssh_session_end` | `null` | no | yes |
| Any other `sshd` message | `null` | `null` | no | no |

Notes:

- `ssh_session_end` deliberately has no outcome. The line records a closing
  session but does not establish success or failure.
- The authentication method (`password`, `publickey`, etc.) and ports are not
  separate normalized fields; they remain in the message and `raw_event`.
- An “invalid user” name is a claimed, untrusted username. It is stored in
  `actor.user_name` but is not authenticated or verified.
- Non-`sshd` programs are errors, not events.
- Severity is never inferred from the message or event type.

## Normalized field mapping

| Normalized field | Source |
| --- | --- |
| `event_source` | Constant `"linux-ssh"`. |
| `category` | Constant `"authentication"`. |
| `activity` | Table above; `null` if unrecognized. |
| `outcome` | Table above; `null` for session ends/unrecognized. |
| `severity` | Always `null`; no inference. |
| `actor.user_name` | Extracted only from recognized message families. |
| `source_endpoint.ip` | Extracted `from`/sender IP, validated with `ipaddress`, canonicalized. |
| `destination_endpoint` | Always `null`; the server side is not provided by these lines. |
| `host` | Hostname from the syslog envelope. |
| `message` | The SSH message portion after `": "`. |
| `timestamp` | See timestamp section. |
| `timestamp_original` | Envelope timestamp text exactly as matched. |
| `raw_event` | Adapter evidence object, described below. |
| `normalization_warnings` | Timestamp/IP/unrecognized-message warnings. |

An extracted value that is not a valid IPv4/IPv6 address produces
`invalid_ip_address` and leaves `source_endpoint` null. There is no DNS
resolution and no fallback to another address.

## Raw event shape

`raw_event` is not a JSON log object; it is a deterministic evidence object:

```json
{
  "log_format": "linux-ssh-auth-v1",
  "raw_line": "May  1 12:00:00 web-01 sshd[1001]: Accepted publickey for alice from 192.0.2.10 port 54321 ssh2",
  "timestamp": "May  1 12:00:00",
  "timestamp_style": "syslog",
  "hostname": "web-01",
  "program": "sshd",
  "pid": 1001,
  "message": "Accepted publickey for alice from 192.0.2.10 port 54321 ssh2"
}
```

- `raw_line` retains the original line text without its line terminator.
- Unrecognized messages are retained in full.
- The event ID is generated from this object plus the logical record number, so
  IDs remain deterministic and position-dependent.
- Error reports do **not** include `raw_line` or any raw malformed line.

## Timestamp policy

The adapter never reads the system clock and never silently chooses a year or
timezone.

### Classic syslog timestamps

Example: `May  1 12:00:00`.

- `--year` supplies the missing year.
- `--timezone` supplies the missing offset/IANA zone.
- If either is missing, `timestamp` is null and the corresponding warning is
  emitted:
  - `timestamp_missing_year`
  - `timestamp_missing_timezone`
- If both are missing, both warnings are emitted.
- With both supplied, the local timestamp is attached to the configured
  timezone and converted to UTC.
- An invalid calendar date/time (for example `Feb 30`) or a UTC conversion that
  overflows the datetime range produces `timestamp_invalid_format`.
- One `--year` applies to the entire file. December→January rollover is not
  inferred. Supply the year matching the log window.
- Month names are English abbreviations only.
- Leap seconds are not accepted.

### ISO 8601 timestamps

- An explicit `Z` or numeric offset is honored and wins over `--timezone`.
- A naive ISO timestamp uses `--timezone` when supplied; otherwise it is null
  with `timestamp_missing_timezone`.
- `--year` is irrelevant when the ISO text already contains a year.
- Invalid ISO values produce `timestamp_invalid_format`.
- More than six fractional-second digits are rejected by the envelope parser as
  `malformed_log_line`.

### IANA timezones

`--timezone` accepts IANA names when the host provides tzdata. Ambiguous
daylight-saving local times use Python's default `fold=0` policy. Timezone
rules can vary with the host's tzdata version; fixed offsets or `UTC` are the
most reproducible choices.

## Warnings

| Code | Meaning |
| --- | --- |
| `timestamp_missing_year` | Classic timestamp has no year and `--year` was not supplied. |
| `timestamp_missing_timezone` | Naive timestamp has no offset and `--timezone` was not supplied. |
| `timestamp_invalid_format` | Timestamp is invalid or cannot be converted to UTC. |
| `invalid_ip_address` | Extracted sender is not a valid IPv4/IPv6 address. |
| `unrecognized_sshd_event` | Message from `sshd` did not match a supported mapping; activity/outcome remain null. |

Warnings are non-fatal and never include source values. `raw_event` is the
evidence.

## Errors

| Category | Scope | Meaning |
| --- | --- | --- |
| `malformed_log_line` | record | Line does not match a supported envelope. |
| `unsupported_event` | record | Program is not `sshd`/`sshd-session`. |
| `invalid_encoding` | record | Line is not valid UTF-8. |
| `record_too_large` | record | Line exceeds `--max-record-bytes`; content is not retained. |
| `normalization_error` | record | Internal normalized-schema/serialization failure. |
| `empty_input` | file | No non-empty lines. |
| `unreadable_input` | file | File could not be read. |

Errors contain source path, record number, physical line number, category, a
safe message, and narrow context (for example the unsupported program name).
They never contain the raw line, usernames, addresses, or message text.

## Example output

For this input:

```text
May  1 12:00:00 web-01 sshd[1001]: Accepted publickey for alice from 192.0.2.10 port 54321 ssh2
```

with `--year 2026 --timezone UTC`, the normalized event includes:

```json
{
  "activity": "ssh_login",
  "actor": {"user_name": "alice"},
  "category": "authentication",
  "event_source": "linux-ssh",
  "host": "web-01",
  "outcome": "success",
  "source_endpoint": {"ip": "192.0.2.10"},
  "timestamp": "2026-05-01T12:00:00Z",
  "timestamp_original": "May  1 12:00:00"
}
```

The full output also contains the deterministic `event_id`, `schema_version`,
`message`, `raw_event`, and `normalization_warnings` fields defined by the
event schema.

## Security and limits

- Every line is untrusted input. No value is executed, evaluated, resolved, or
  fetched.
- The adapter works offline and has no AI/network dependency.
- Raw lines are preserved only in output for successfully normalized records;
  record errors omit them.
- Input is read line by line through a bounded reader. The default per-line
  content cap is 1 MiB, configurable with `--max-record-bytes` up to 1 GiB.
  Oversized content is discarded in bounded chunks and never parsed, retained,
  or echoed. Total file size and processing time are still unbounded.
- Regexes are anchored and based on fixed OpenSSH prefixes. Unrecognized
  messages fall back to a warning, not arbitrary inference.
- The adapter is not a general syslog parser and is not an IDS. It does not
  correlate failures, detect brute force, or assign severity.

## Known limitations

- No RFC 5424 `<PRI>version` parsing, journald JSON, Wazuh, Windows, or general
  syslog support.
- No PRI/severity facility mapping.
- No SSH message families beyond those documented above; other `sshd` lines
  are preserved with `unrecognized_sshd_event`.
- No year-rollover inference, localized month names, leap-second support, or
  timezone auto-detection.
- No normalized port, fingerprint, authentication-method, or session-ID fields.
- No deduplication or correlation.
- Auto-detection never selects this adapter.

## Tests and fixtures

- `tests/fixtures/linux_ssh_auth.log` — classic success/failure/invalid-user/
  disconnect lines, including a blank line and `sshd-session`.
- `tests/fixtures/linux_ssh_iso.log` — `Z`, offset, and naive ISO variants.
- `tests/fixtures/linux_ssh_mixed.log` — partial success with a non-SSH
  program, a malformed line, an invalid sender, and an unrecognized `sshd`
  message.
- Unit tests cover envelope parsing, encoding/BOM/CRLF, timestamp policy,
  activity/outcome mapping, IP validation, warnings, deterministic IDs, raw
  preservation, boundary overflow, and exact/oversized line byte limits. CLI
  tests cover options, partial success, error reports, and exit codes.
