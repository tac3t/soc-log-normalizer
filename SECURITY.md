# Security Policy

## Supported versions

This is a pre-1.0 project. Security fixes target the latest `0.1.x` release or the current `main` branch. Older snapshots are not supported.

## Reporting a vulnerability

Do not open a public issue containing exploit details, credentials, real log data, or other sensitive material.

Use the repository hosting provider's private vulnerability reporting or security-advisory feature when available. If that is unavailable, contact the maintainer through the private channel by which this repository was shared. Include:

- affected version/commit;
- a minimal reproduction using synthetic data;
- impact and required preconditions;
- any suggested fix or mitigation.

You will receive an acknowledgment when practical. This is a small open-source project; no bug-bounty or response-time guarantee is made.

## Security model

`soc-log-normalizer` processes untrusted local files and is designed to fail safely:

- Input is always data. The tool never executes commands or code found in logs, imports modules named by input, evaluates expressions, resolves claimed identities/hostnames, or performs network requests.
- The application is fully offline and uses no AI/LLM/external API. No API keys are required.
- Logs and every field are untrusted. Claimed source identities, usernames, hostnames, and IPs are recorded as reported; they are not authenticated or verified.
- Strict JSON parsing rejects duplicate object keys and non-finite numbers. Invalid UTF-8 is reported rather than silently replaced.
- Line-oriented input uses a bounded reader with a configurable per-line byte limit; oversized content is discarded in bounded chunks and reported as `record_too_large` without echoing it.
- The Linux SSH adapter recognizes only documented syslog/ISO envelopes and `sshd`/`sshd-session` programs. Other programs are explicit errors; unrecognized SSH messages keep null activity/outcome and receive a warning. No hostnames are resolved, no severity is inferred, and no year is read from the clock.
- Timestamps without an offset use a timezone only when the operator supplies `--timezone`; classic SSH timestamps without `--year`/`--timezone` remain null with warnings.
- Output is JSON-escaped. Embedded newlines/control characters in input strings cannot create extra JSONL lines.
- Error messages, warnings, and terminal diagnostics avoid raw malformed content. Error reports identify location, category, a safe message, and narrow context only.
- Successfully normalized events preserve source evidence in `raw_event`: the complete parsed JSON object, or the Linux SSH evidence object including the original line. This is intentional evidence preservation.
- Source-provided event IDs are not trusted. Internal event IDs are generated deterministically.
- The CLI refuses output/error paths that alias the input file, including resolved paths, symlinks, and hardlinks.

## Data handling and sensitive logs

- Security events often contain personal data, credentials, tokens, or internal addresses. Use synthetic data in issues, tests, examples, and documentation.
- The normalized output contains `raw_event`, so it can contain the same sensitive fields as the input, including full Linux SSH lines. Protect output files with appropriate filesystem permissions and retention controls. The CLI writes with normal process umask; it does not encrypt or redact output.
- The optional error report deliberately omits raw payloads and raw SSH lines, but it still includes the input path, record/line numbers, categories, and non-sensitive structural context (for example an unsupported program name). Review an error report before sharing it.
- The tool does not redact secrets. It avoids *adding* them to diagnostics; it cannot remove them from successfully preserved raw events.

## Resource limits and denial of service

This MVP is a local batch tool, not a hardened multi-tenant service. Its limits are documented honestly:

- JSON documents are read and parsed in full; memory use is roughly proportional to file size plus decoded/parsed structures. The per-line limit does not apply to JSON documents or individual array elements.
- JSONL and Linux SSH use a bounded binary line reader. The default cap is 1 MiB of content per physical line (`--max-record-bytes`), configurable from 1 byte to 1 GiB. The initial allocation is capped at the limit plus two bytes; an oversized remainder is discarded in fixed 64 KiB chunks until the next newline or EOF. Oversized content is never retained, parsed, or echoed.
- An oversized record produces a `record_too_large` error and later records continue. If the first non-empty line of an auto-detected unknown-suffix file is oversized, format detection is fatal because the format cannot be determined safely.
- Linux SSH message matching uses anchored regular expressions against a bounded set of documented prefixes; unrecognized messages fall back to a warning rather than open-ended inference.
- Auto-detection reads at most the first non-empty line (and, for JSON-object first lines, checks for another non-empty line); all such reads are bounded by the same line cap. It does not auto-detect Linux SSH text.
- There is no total file-size limit, per-file processing timeout, or configurable recursion/depth budget beyond Python's decoder limits. Excessively nested JSON is rejected as malformed. JSON arrays remain whole-file.
- IANA timezone validation depends on the host's tzdata. An absent or differing tzdata set can reject a zone or produce different historical/DST offsets; prefer `UTC` or a fixed offset when cross-host reproducibility matters.
- No compression is supported, so compressed-input bombs are not accepted (and not decompressed).
- There is no rate limiting; use operating-system resource controls for untrusted bulk input.

These choices are acceptable for local files selected by the operator but are not a defense against an adversary who can supply arbitrarily large files or starve the host. A future milestone should add explicit bounded streaming and configurable limits.

## Filesystem assumptions

- Input/output paths are local and selected by the operator. The tool is not a privileged service and is not designed to be run against a hostile multi-user filesystem.
- Path-alias checks reduce the risk of truncating the input accidentally. They do not eliminate time-of-check/time-of-use races or defend against a malicious process with filesystem access to the same directories.
- Existing output files are overwritten. Do not point the tool at an important existing file unless that is intended.
- Parent directories for output and error reports are created automatically.

## Dependencies and supply chain

The runtime dependencies are intentionally limited to Pydantic v2 and Typer (with their transitive dependencies). Development uses pytest, Ruff, and mypy. There are no AI, HTTP, database, cloud, or telemetry dependencies in this milestone.

Dependency versions are constrained in `pyproject.toml`, and CI is configured to exercise them. New dependencies require a concrete justification and security review; see `CONTRIBUTING.md`.

## AI boundary

No LLM or external AI service is used, required, or contacted. The normalizer must remain usable offline and deterministic. Future AI-assisted analysis, if pursued, must be a separate modular component that consumes evidence produced by this normalizer and never makes ingestion depend on an API key or non-deterministic model output. Credentials must never be hardcoded or committed.

## Explicit non-goals

This tool does not provide:

- authentication, authorization, or tenant isolation;
- tamper-evident storage, chain of custody, or cryptographic signatures;
- redaction/DLP of sensitive fields;
- sandboxing of the host process;
- protection against a compromised Python runtime, dependencies, or local operator account;
- SIEM, detection, correlation, response, or compliance functionality.

Do not describe this MVP as production-hardened. Review `README.md` for known limitations before deployment.
