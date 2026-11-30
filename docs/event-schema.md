# Event Schema v1.0

This document defines the internal normalized event emitted by `soc-log-normalizer`. It is **OCSF-inspired**, not OCSF-compliant. No OCSF class UID, category UID, type UID, or official enumerated field set is claimed.

Schema version: `1.0`

Status: MVP, versioned and subject to change before a stable release.

## Design rules

1. **No invented facts.** Missing data is `null`. Values are never inferred from unrelated fields.
2. **Raw preservation.** Every successfully normalized event retains its source evidence in `raw_event`: the complete parsed JSON object for JSON/JSONL, or a documented adapter evidence object (including the original line) for Linux SSH.
3. **Explicit mapping only.** JSON/JSONL use a fixed alias table; Linux SSH uses a fixed, documented message-pattern table. There is no automatic field-discovery engine.
4. **Warnings over guesses.** Ambiguous, malformed, or unsafe values produce structured warnings and a null normalized field where appropriate.
5. **Determinism.** The same input and options produce the same event fields and IDs.
6. **Untrusted source values.** Strings are treated as data. Nothing is executed, resolved, or fetched.

## Model

### `NormalizedEvent`

| Field | Type | Nullable | Description |
| --- | --- | --- | --- |
| `event_id` | string, `^evt_[0-9a-f]{32}$` | no | Deterministic ID; see below. |
| `schema_version` | string | no | Internal schema version; currently `"1.0"`. |
| `timestamp` | UTC datetime serialized as ISO 8601 `…Z` | yes | Event time after explicit-offset parsing and UTC conversion. |
| `timestamp_original` | string | yes | Source timestamp text selected by the adapter/alias policy, retained even when parsing fails or the value is naive. |
| `event_source` | string | yes | Source product/log family as reported, or the adapter name (`linux-ssh`). |
| `category` | string | yes | Source category/type string, or the adapter constant (`authentication`). Not an OCSF enum. |
| `activity` | string | yes | Source action/activity string or adapter mapping (`ssh_login`, `ssh_session_end`). Not an OCSF enum. |
| `outcome` | string | yes | Source outcome/result string, or adapter mapping (`success`/`failure`). Preserved verbatim for JSON/JSONL; `null` where the source does not establish an outcome. |
| `severity` | string | yes | Source severity/level string for JSON/JSONL. Always `null` for Linux SSH; never inferred. |
| `actor` | `Actor` | yes | Actor identity, when a usable alias or recognized SSH message supplies it. |
| `source_endpoint` | `Endpoint` | yes | Source endpoint, when a valid source IP is present. |
| `destination_endpoint` | `Endpoint` | yes | Destination endpoint, when a valid destination IP is present. |
| `host` | string | yes | Host name as reported; not resolved or verified. |
| `message` | string | yes | Human-readable event message. |
| `raw_event` | object | no | Complete parsed JSON source object or documented adapter evidence object. |
| `normalization_warnings` | array of `NormalizationWarning` | no | Non-fatal data-quality findings. |

### `Actor`

| Field | Type | Nullable | Description |
| --- | --- | --- | --- |
| `user_name` | string | yes | User name claimed by the source. Not authenticated or verified. |

### `Endpoint`

| Field | Type | Nullable | Description |
| --- | --- | --- | --- |
| `ip` | string | yes | Canonical IPv4 or IPv6 address, validated with Python's `ipaddress`. |

Only IP addresses are mapped in this MVP. Ports, domains, MAC addresses, and NAT details remain in `raw_event`.

### `NormalizationWarning`

| Field | Type | Nullable | Description |
| --- | --- | --- | --- |
| `code` | string | no | Stable warning code. |
| `field` | string | no | Normalized field affected. |
| `message` | string | no | Safe explanation; never echoes source values. |
| `source_field` | string | yes | Alias/path used, when applicable. |

Unknown fields are forbidden inside schema models (`extra="forbid"`) and models are frozen. These invariants apply to internally constructed events; source fields are preserved only under `raw_event`.

## Source alias table

This table applies to the generic JSON/JSONL adapter. Linux SSH records use the explicit message mappings in `docs/linux-ssh.md` instead.

| Normalized field | Aliases (priority order) |
| --- | --- |
| `timestamp` | `timestamp`, `@timestamp`, `event_time` |
| `event_source` | `source`, `log_source`, `product` |
| `category` | `category`, `event_category`, `event_type` |
| `activity` | `action`, `event_action` |
| `outcome` | `outcome`, `result` |
| `severity` | `severity`, `level` |
| `actor.user_name` | `username`, `user`, `user.name` |
| `source_endpoint.ip` | `source_ip`, `src_ip`, `src.ip` |
| `destination_endpoint.ip` | `destination_ip`, `dst_ip`, `dst.ip` |
| `host` | `hostname`, `host`, `host.name` |
| `message` | `message`, `msg` |

### Lookup rules

- A literal key containing dots wins over traversal. For example, a record with top-level `"src.ip": "192.0.2.10"` resolves that key before looking inside `{"src": {"ip": ...}}`.
- Otherwise, a dotted alias traverses nested objects only. Arrays are never indexed or traversed.
- `null`, absent, and empty/whitespace-only string values are treated as missing.
- Scalar strings are stripped. `raw_event` keeps the original text.
- For each field, usable string values are resolved in alias priority order. If two or more usable strings disagree, a `multiple_source_fields` warning is emitted and the highest-priority value is used.
- Non-string values produce `invalid_field_type` only when no usable string exists for that field. This avoids noise when a broader alias such as `"user"` is an object while the documented `"user.name"` alias supplies the value. `raw_event` retains everything.
- IP values are validated after selection. An invalid IP produces `invalid_ip_address` and leaves the endpoint null. There is no fallback to a lower-priority IP alias if the highest-priority usable string is not a valid address.

## Timestamp policy

For the generic JSON/JSONL adapter, only ISO 8601 timestamp **strings** are supported. The Linux SSH adapter also accepts classic syslog timestamps when the operator explicitly supplies `--year` and `--timezone`; see `docs/linux-ssh.md`.

Accepted and normalized to UTC:

- `2026-05-01T12:00:00Z`
- `2026-05-01T14:00:00+02:00`
- `2026-05-01T07:00:00-05:00`
- `2026-05-01T12:00:00.123456Z`
- `2026-05-01T12:00:00+00:00`

Rules:

- A trailing `Z`/`z` is interpreted as UTC, then the value is converted to UTC.
- A numeric offset is honored and converted to UTC.
- A value with no UTC offset is **naive** and never assigned a timezone. `timestamp` is null; `timestamp_original` and `raw_event` retain the text; a `timestamp_missing_timezone` warning is emitted.
- An invalid string produces `timestamp_invalid_format` and leaves `timestamp` null.
- A non-string value (including a Unix epoch number) produces `timestamp_invalid_type` and leaves `timestamp` null. Epoch units are not inferred.
- Missing, `null`, or empty/whitespace timestamps produce `timestamp_missing`.
- The first usable alias is authoritative. If its string is invalid, the field is not silently filled from a lower-priority alias; a warning is emitted.
- If multiple usable timestamp aliases disagree textually (even if they represent the same instant), `multiple_source_fields` is emitted.
- Output serialization is ISO 8601 UTC with a `Z` suffix. Microseconds are preserved when present; trailing zero microseconds are not added.
- Linux SSH uses the same output policy. Classic syslog values require explicit `--year`/`--timezone`; ISO values with an offset are self-contained, and naive ISO values use an explicit `--timezone`. Missing context produces warnings and a null timestamp.

No clock is read and no local timezone is discovered. A timezone is used only when explicitly supplied by the operator.

## Warning codes

| Code | Field(s) | Meaning |
| --- | --- | --- |
| `timestamp_missing` | `timestamp` | JSON/JSONL: no timestamp alias, or the selected value is null/empty. |
| `timestamp_missing_year` | `timestamp` | Linux SSH: classic syslog timestamp has no year and `--year` was not supplied. |
| `timestamp_missing_timezone` | `timestamp` | A timestamp has no UTC offset and no explicit timezone was configured. |
| `timestamp_invalid_format` | `timestamp` | The timestamp string is invalid, the calendar date is invalid, or UTC conversion overflows. |
| `timestamp_invalid_type` | `timestamp` | JSON/JSONL: a timestamp value is not a JSON string. |
| `multiple_source_fields` | any mapped JSON field | Multiple usable string aliases disagree; priority order selected one. |
| `invalid_field_type` | any JSON string-mapped field | No usable string exists and a present value has the wrong JSON type. |
| `invalid_ip_address` | `source_endpoint.ip`, `destination_endpoint.ip` | A string value is not a valid IPv4/IPv6 address. |
| `unrecognized_sshd_event` | `activity` | Linux SSH: the `sshd` message did not match a supported mapping; activity/outcome remain null. |

Warnings are non-fatal and do not affect the exit code. A warning never contains the source value; `raw_event` is the evidence. Adapter-specific warning and error rules are documented in `docs/linux-ssh.md`.

## Event ID algorithm (v1)

For a record at 1-based logical position `n`:

1. Build the material object:

   ```json
   {
     "event_id_version": 1,
     "record_number": n,
     "raw_event": { ... complete parsed object or adapter evidence object ... }
   }
   ```

   The `record_number` is the single record position for a JSON object, the 1-based array index for JSON arrays, or the 1-based non-empty-line ordinal for JSONL and Linux SSH text input. For Linux SSH, `raw_event` is the documented evidence object; the algorithm still hashes its canonical JSON exactly as described.

2. Serialize it as canonical JSON: recursively sorted keys, compact separators (`,` and `:`), UTF-8, no non-finite numbers.
3. Compute SHA-256 over the UTF-8 bytes.
4. Take the first 32 lowercase hexadecimal characters (128 bits) and prefix `evt_`.

Known vector, covered by a test:

```text
record_number = 1
raw_event     = {"message": "hello"}
event_id      = evt_ad5726b886c1c868aa571a7c6081b943
```

Properties and limitations:

- Source-provided `event_id` values are untrusted and are not used. They remain visible in `raw_event`.
- IDs are deterministic for identical file content and options.
- IDs are position-dependent: reordering JSON array elements or adding/removing earlier JSONL records changes later IDs.
- Identical raw payloads at different positions receive different IDs; no content-based deduplication is performed.
- The algorithm version is part of the hashed material. A future algorithm change requires explicit documentation and tests; consumers should not assume event IDs are stable across major schema versions.
- Truncation to 128 bits gives a negligible collision probability for the intended event volumes; this is not a cryptographic authenticity mechanism.

## Raw event semantics

`raw_event` depends on the source adapter.

### JSON/JSONL

`raw_event` is the complete parsed JSON object:

- All source fields, including unknown fields, are present.
- Whitespace, key order, and exact lexical forms (for example `1.0` vs `1e0`, or escaped vs literal Unicode) are not preserved because the file is parsed into Python values.
- Duplicate keys are rejected before normalization, so there is no last-key-wins ambiguity.
- Non-finite numbers are rejected.
- JSON object keys are strings.
- Successfully parsed data is re-serialized deterministically, with sorted keys, in the output.

### Linux SSH (`linux-ssh`)

`raw_event` is a project-defined evidence object:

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

It preserves the original line text (without the line terminator) and the parsed envelope. It is not a byte-for-byte file fragment and does not include normalized activity/outcome fields, which are derived. See `docs/linux-ssh.md` for the complete mapping.

Across adapters, `raw_event` is parsed/semantic evidence rather than an exact source byte copy. Retain the original file when exact evidence bytes are required.

## OCSF-inspired mapping notes

OCSF is used as a conceptual reference only. This MVP does not implement OCSF classes, profiles, mandatory fields, numeric category/activity/severity IDs, or validation against the OCSF schema.

| Internal concept | Informal OCSF concept | Difference in this MVP |
| --- | --- | --- |
| `timestamp` | `time` | UTC-normalized internally; output is a string. |
| `event_source` | `metadata.product.name` (conceptually) | Free text; no product/vendor object. |
| `category` | category name/UID concept | Free text; no numeric category UID. |
| `activity` | activity name/ID concept | Free text; no numeric activity ID. |
| `outcome` | security-event status concept | Free text; no status ID/enum. |
| `severity` | severity concept | Free text; no numeric severity ID. |
| `actor.user_name` | `actor.user.name` (conceptually) | Only a name; no user object/type/credential fields. |
| `source_endpoint.ip` | `src_endpoint.ip` (conceptually) | Only canonical IP; no ports/services. |
| `destination_endpoint.ip` | `dst_endpoint.ip` (conceptually) | Only canonical IP; no ports/services. |
| `host` | `device.hostname` (conceptually) | Free text; no device object. |
| `message` | `message` | Free text. |
| `raw_event` | `raw_data` (conceptually) | Parsed object or adapter evidence object, not original raw bytes. |
| `normalization_warnings` | project-specific | No OCSF equivalent. |

Any future claim of OCSF compatibility would require selecting classes, implementing required fields and enums, validating against the published schema, and documenting deviations. That is explicitly out of scope for schema `1.0`.

## Versioning

`schema_version` identifies the internal structure. It should be bumped for incompatible field/meaning changes. There is no migration tool in this MVP. Event ID material also contains its own algorithm version so a future ID change is visible in the code and tests.

Consumers of the output should tolerate additional fields within a minor schema evolution. The internal Pydantic model currently sets `extra="forbid"` so implementation mistakes fail loudly, but producer-side strictness does not obligate consumers to reject additive future fields. Any future model extension must update this document and add tests.
