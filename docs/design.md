# Design summary

## Architecture

```
target machine                         Groundcontrol (one Python process)
+---------------------+   outbound     +-----------------------------+
| satellite.py (TTY)  | -------------> | HTTP relay  <->  MCP tools  | <-> LLM agent
| workdir             |  HTTP via VPN, +-----------------------------+
+---------------------+  SSH or Netbird tunnel
```

- MCP server (FastMCP) and relay are one process and one port; the relay is a set of HTTP routes next to the MCP endpoint, with a configurable base path.
- The satellite uses only the Python standard library (3.9+, Linux and macOS).
- Transport is HTTP long-polling, so it works through any tunnel or proxy.
- For manual testing, `groundcontrol --terminal` serves the relay and a local
  terminal console without exposing an MCP endpoint; satellite policy and
  local approval still apply.

## Security model

- Human presence: foreground terminal; exiting ends access.
- Local approval only; default deny; the prompt shows the exact argv or command string, cwd and user.
- Optional remote approval (`--remote-approval on`, off by default): the terminal enrols a phone by showing a secret in a QR code; the phone signs each answer over a digest of the text it displays, and the satellite verifies it against its own rendering. The relay only carries signed messages and cannot approve. See [remote-approval.md](remote-approval.md).
- Time-boxed sessions: an inactivity timeout (default 2 h) reset only by human approvals, and a hard maximum lifetime (default 12 h); extendable only locally and never past the cap.
- Path scope: file access and cwd confined to the workdir and a private session temporary directory (symlinks resolved before checking). Not a sandbox. The satellite removes the temporary directory and its contents on normal session shutdown; an uncatchable termination may leave it behind.
- Unprivileged: no `sudo` support in v1.
- Kill switch: Ctrl-C or `/revoke`.

## Approval

- `exec` (argv, `shell=False`): structural policy matching, auto-allow possible.
- `shell` (string, `sh -c`): shown in full, never pattern-auto-allowed, only exact-string "always" or explicit approval.
- Local policy file `~/.groundcontrol/policy.toml` with allow, ask and deny rules; not reachable through the agent's file tools (the whole config directory is denied in path checks, even when the workdir contains it). The `get_policy` tool automatically shares the parsed effective rules and current mode with a paired agent, including session-only rules, but not file comments or the policy file itself.
- Modes (`--mode`): `ask` follows the policy and asks about everything else; `readonly-auto` also approves `read_file` and `list_dir` in the workdir or session temporary directory; `timed-auto` additionally approves other non-denied requests (never `shell`) during a window (`--auto-for`, default 15 minutes), then behaves like `ask`. Deny rules always win; the agent's `reason` is never used for a decision.
- Prompt options: yes, no (with a reason for the agent), always this exact request (saved to the policy), pattern for this session or saved to the selected policy file (argv only), deny always, view detail.
- The agent's free-text `reason` is displayed as "Agent says (unverified claim)" below the verbatim command, in a different style, sanitised and limited to 200 characters.
- Audit log: `~/.groundcontrol/audit/YYYYMMDD-HHMMSS-<name>.jsonl`, append-only, one file per session, requests and decisions but never output or file contents. View with `satellite.py log`.
- Lifetime: the session ends after 2 hours without a human approval by default (`--ttl`) and after 12 hours at most (`--max-lifetime`); the satellite warns before expiry and exits when the session ends. A network outage ends the session only after `--offline-grace` (default 30 minutes); until then the satellite reconnects and resumes, and authentication failures still stop it at once.
- Remote approval: the first answer wins, from the terminal or the phone. A phone approval can only turn an `ask` into an allow, never override a deny. With `--remote-admin` the phone may also add session-only rules (deny rules still win, shell strings only by exact command) and start a `timed-auto` window of at most `--remote-auto-max` (default 1 hour).
- `write_file` shows a unified diff before approval.

## Pairing

1. The user starts `satellite.py --relay <url> --name <name>`. It registers a pairing request that expires after two minutes by default (server option `--pairing-timeout` or `GC_PAIRING_TIMEOUT`).
2. The agent lists pending requests, confirms the name with the user, and calls `request_pairing(name)` to generate an 8-character OTP (`XXXX-XXXX`, Crockford base32).
3. The agent tells the user the OTP, which the user types at the satellite before the original request expires.
4. The satellite sends a proof derived from the OTP (HMAC over a nonce), never the OTP itself. If it matches, the request is burned and both sides derive a per-session key from the OTP and both nonces.
5. Both sides show a short session fingerprint for optional comparison.
6. Every later request carries session id, a monotonic `seq` and an HMAC, so injected, altered or replayed messages are rejected.
7. Failed pairing attempts are rate limited, and the OTP is invalidated after a few failures.

Registrations are unauthenticated and names are unverified until pairing succeeds. Duplicate names are rejected and pending registrations are bounded; they are not proof of identity. An expired request requires restarting the satellite.

## MCP tools

`list_pairing_requests`, `request_pairing`, `list_satellites`, `satellite_info`, `get_policy`, `exec`, `shell`, `exec_status`, `cancel`, `read_file`, `write_file`, `list_dir`, `session_log`, `end_session` (ends the session and makes the satellite exit), `install_instructions`.

## Serving

One port (default 5467, configurable) with an optional URL prefix. The satellite download is served from the same port. See `docs/protocol.md`.

## Phases

1. MVP (implemented): pairing, `exec` and `shell` with local approval, polling, output chunks, TTL, audit log, policy rules, file verbs with diffs, path checks.
   - Remote approval R1 and R2 (implemented): signed phone approvals, approval page, QR enrolment, remote admin, Web Push, inactivity TTL with maximum lifetime. Follow-ups: R3 WebAuthn gate before signing, R4 the converse web app as a second approver client.
2. Policy refinements.
3. Hardening: HMAC everywhere, reconnect and resume, compose risk checks, redaction.
4. Integration with the converse web app.
