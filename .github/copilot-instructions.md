# Copilot instructions

Follow the repository-wide guidance in [`AGENTS.md`](../AGENTS.md). Before
changing behavior, consult the relevant documentation, especially
[`docs/design.md`](../docs/design.md) for architecture and security invariants
and [`docs/protocol.md`](../docs/protocol.md) for HTTP behavior.

Groundcontrol's key invariant is that the satellite's human operator controls
approval. Preserve default-deny policy, foreground operation, confinement to
the work directory and private session temporary directory, and the separation
between `exec` (argv, no shell) and `shell` (explicitly displayed, never
pattern-auto-approved). An agent-supplied
`reason` is untrusted display text, not an authorization signal. The protocol
authenticates messages but does not encrypt them.

Keep `satellite/satellite.py` a single standard-library-only file and preserve
its Python 3.9+ compatibility. The server requires Python 3.10+. When changing
protocol or security behavior, update its docs and tests in the same change.

Run focused tests for the change and, when practical, the full suite with
`.venv/bin/pytest`. Pytest is the only test/lint tool configured by the
repository.
