# Agent instructions

## Project overview

Groundcontrol is a Python MCP server and HTTP relay for time-boxed, locally
approved access to a user's machine. The satellite runs in a foreground
terminal, initiates outbound connections, and requires local approval according
to its policy. See [README.md](README.md), [docs/design.md](docs/design.md),
[docs/protocol.md](docs/protocol.md), and [docs/satellite.md](docs/satellite.md)
before making changes to the corresponding behavior.

## Repository layout

- `server/groundcontrol/`: MCP server, relay routes, session hub, and server-side
  cryptography.
- `satellite/satellite.py`: standalone satellite client; it must remain a
  single file using only the Python standard library.
- `tests/`: pytest unit and end-to-end coverage.
- `docs/`: user documentation, architecture/security design, and HTTP protocol.

The server package requires Python 3.10 or newer. The satellite is intended to
support Python 3.9 or newer; avoid using newer language or standard-library
features in that file unless its supported minimum is deliberately changed.

## Security and behavior invariants

- Local approval is authoritative. The relay and agent must never approve
  requests on the satellite's behalf; default behavior is deny unless local
  policy or a locally selected mode allows otherwise.
- Preserve the satellite's foreground, human-present lifecycle and local
  kill/revoke controls. Do not introduce an unattended or inbound-access path.
- Keep file operations confined to the configured work directory and the
  private session temporary directory, including after resolving symlinks.
  Remove the temporary directory on normal session shutdown. The local
  Groundcontrol configuration remains inaccessible through agent file tools;
  `get_policy` separately shares the parsed effective rules.
- `exec` uses an argument vector without a shell. `shell` is a distinct,
  explicitly displayed request and must not become pattern-auto-approved.
- An agent-provided `reason` is an unverified claim for display only, never an
  authorization or policy input.
- The protocol provides message authentication and replay protection, not
  confidentiality. Do not describe plain HTTP as encrypted or expose secrets
  in logs.
- If changing protocol or security behavior, update the protocol/design docs
  and relevant tests alongside the implementation.

## Development and validation

Install development dependencies and run the test suite with:

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

For focused changes, run the relevant test file, for example:

```bash
.venv/bin/pytest tests/test_crypto.py
```

Pytest is the test runner configured in `pyproject.toml`. No separate linter or
type checker is configured; do not assume one is part of the project's checks.
