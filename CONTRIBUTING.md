# Contributing to soc-log-normalizer

Thanks for considering a contribution. This project is a security-engineering tool, so correctness, explicit behavior, and evidence matter more than feature volume.

## Scope

The current milestone is deliberately narrow:

- JSON and JSONL ingestion.
- Linux OpenSSH auth-log ingestion through the explicit `linux-ssh` adapter.
- Explicit, documented field/message normalization.
- Structured errors, bounded line-oriented input, partial success, and deterministic JSONL export.
- Offline operation with no AI or network dependency.

Do not add detection engines, servers, databases, queues, cloud services, AI providers, or speculative abstractions. Add one vertical slice at a time and keep parsing, validation, normalization, and export separate.

## Development setup

Python 3.11+ is required. Local verification used Python 3.12 with both pip and a temporary uv 0.13.10 bootstrap; the original development environment did not have uv preinstalled.

### pip

```bash
cd soc-log-normalizer
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### uv

```bash
cd soc-log-normalizer
uv venv --python 3.12
source .venv/bin/activate
uv pip install -e ".[dev]"
```

Do not install project dependencies globally. Do not commit `.venv/`, build artifacts, generated `output/`, or cache directories.

## Required checks

Run all of these before proposing a change:

```bash
pytest
ruff check .
ruff format --check .
mypy
```

Useful during development:

```bash
ruff format .          # apply formatting
pytest tests/unit -q   # focused unit tests
pytest -q              # full suite
```

To inspect partial-success behavior (this command is expected to exit `1` because the example contains two bad records):

```bash
soc-normalizer normalize examples/invalid.jsonl \
  --format jsonl \
  --output /tmp/invalid-normalized.jsonl \
  --errors /tmp/errors.jsonl
```

Report actual results. Do not claim a check passed without running it. If a tool or dependency is unavailable, say so and explain the workaround.

## Testing expectations

- Add tests for behavior changes, not just line coverage.
- Use synthetic data only. Never commit real logs, customer data, credentials, tokens, hostnames, personal data, or private IPs from real environments.
- Use the documentation-reserved IP ranges `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`.
- Cover the success path, malformed input, missing optional data, boundary/type errors, and safe error behavior where relevant.
- Assert deterministic observable behavior (fields, warning codes, exit codes, output bytes), not incidental Rich formatting.
- Security-relevant tests should verify that raw malformed content and duplicate-key values are not leaked into stderr or error reports.
- Source-adapter tests should cover supported envelopes, every documented message mapping, unsupported/malformed lines, encoding/BOM/CRLF behavior, partial success, timestamp options, warnings, and boundary/overflow cases.
- Bounded-input changes must cover exact byte limits for LF and CRLF, one-byte overflow, EOF without a newline, multi-byte UTF-8, huge-line resynchronization, record-level continuation, and file-level auto-detection limits.
- Prefer small, focused fixtures in `tests/fixtures/` or temporary files created by the test.

## Code and design conventions

- Use explicit types, small functions, and clear module boundaries.
- Keep JSON syntax/container handling in `parsers/`, record-shape checks in `validators/`, field semantics in `normalizers/`, and serialization in `exporters/`.
- Keep source adapters similarly split: a parser emits typed source records or explicit errors; a dedicated normalization profile applies documented mappings. Reuse the bounded line reader, shared timestamp utilities, and the shared event/error models rather than duplicating CLI/export behavior.
- Do not use `eval`, `exec`, shell execution, dynamic imports of input data, network calls, or unsafe deserialization.
- Do not silently guess missing or ambiguous values. Emit a documented warning or error.
- Treat every input value and field name as untrusted. Never echo raw malformed records into logs or shared error output.
- Preserve `raw_event` for successfully normalized records.
- Avoid generic catch-all exception handling. Catch the failure types you can safely recover from and explain the boundary.
- Comments should explain non-obvious decisions; do not narrate straightforward code.
- Keep CLI exit codes, warning codes, error categories, and schema fields stable unless a change is explicitly documented and tested.

### Dependencies

Runtime dependencies must be justified. The current runtime dependencies are Pydantic v2 (schema validation) and Typer (CLI). Do not add an AI SDK, HTTP client, detection framework, database driver, or cloud SDK to this milestone.

### Compatibility

- The project targets Python 3.11+.
- Bump `schema_version` and update `docs/event-schema.md` for incompatible event model changes.
- Update `README.md`, `docs/architecture.md`, `CHANGELOG.md`, and exit-code documentation when behavior changes.
- Source-adapter changes must update the adapter document (`docs/linux-ssh.md` for the current adapter) and its fixtures/tests.
- Event ID changes must update the algorithm documentation and the known-vector test.

## Security reports

Do not open a public issue for a sensitive vulnerability. Follow [`SECURITY.md`](SECURITY.md).

## Submitting changes

When the repository is hosted with pull requests:

1. Fork or branch from `main`.
2. Keep the diff focused; avoid unrelated formatting or dependency churn.
3. Add/update tests and documentation.
4. Run the required checks.
5. Open a pull request describing:
   - the problem and the smallest change that solves it;
   - security/behavior trade-offs;
   - commands run and exact results;
   - known limitations or follow-up work.

Do not commit generated output, virtual environments, IDE state, secrets, or real log data. Do not claim OCSF compliance or production readiness without the supporting implementation and evidence.

By contributing, you agree that your contribution is licensed under the repository's MIT license.
