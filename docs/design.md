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
- Time-boxed sessions (default 2 h), extendable only locally.
- Path scope: file access and cwd confined to the workdir (symlinks resolved before checking). Not a sandbox.
- Unprivileged: no `sudo` support in v1.
- Kill switch: Ctrl-C or `/revoke`.

## Approval

- `exec` (argv, `shell=False`): structural policy matching, auto-allow possible.
- `shell` (string, `sh -c`): shown in full, never pattern-auto-allowed, only exact-string "always" or explicit approval.
- Local policy file `~/.groundcontrol/policy.toml` with allow, ask and deny rules; not reachable through the agent's file tools (the whole config directory is denied in path checks, even when the workdir contains it).
- Modes (`--mode`): `ask` follows the policy and asks about everything else; `readonly-auto` also approves `read_file` and `list_dir` inside the workdir; `timed-auto` additionally approves other non-denied requests (never `shell`) during a window (`--auto-for`, default 15 minutes), then behaves like `ask`. Deny rules always win; the agent's `reason` is never used for a decision.
- Prompt options: yes, no (with a reason for the agent), always this exact request (saved to the policy), pattern for this session (argv only), deny always, view detail.
- The agent's free-text `reason` is displayed as "Agent says (unverified claim)" below the verbatim command, in a different style, sanitised and limited to 200 characters.
- Audit log: `~/.groundcontrol/audit/YYYYMMDD-HHMMSS-<name>.jsonl`, append-only, one file per session, requests and decisions but never output or file contents. View with `satellite.py log`.
- Lifetime: the satellite lives 2 hours by default (`--ttl`), warns before expiry, and exits when the session ends.
- `write_file` shows a unified diff before approval.

## Pairing

1. The agent calls the MCP tool `request_pairing(name)`. Groundcontrol returns a one-time password (OTP): 8 characters (`XXXX-XXXX`, Crockford base32), valid for 5 minutes, single use, bound to the satellite name.
2. The agent tells the user the OTP.
3. The user starts `satellite.py --relay <url> --name <name>` and types the OTP at the prompt.
4. The satellite sends a proof derived from the OTP (HMAC over a nonce), never the OTP itself. If it matches, the invite is burned and both sides derive a per-session key from the OTP and both nonces.
5. Both sides show a short session fingerprint for optional comparison.
6. Every later request carries session id, a monotonic `seq` and an HMAC, so injected, altered or replayed messages are rejected.
7. Failed pairing attempts are rate limited, and the OTP is invalidated after a few failures.

## MCP tools

`request_pairing`, `list_satellites`, `satellite_info`, `exec`, `shell`, `exec_status`, `cancel`, `read_file`, `write_file`, `list_dir`, `session_log`, `end_session` (ends the session and makes the satellite exit), `install_instructions`.

## Serving

One port (default 5467, configurable) with an optional URL prefix. The satellite download is served from the same port. See `docs/protocol.md`.

## Phases

1. MVP (implemented): pairing, `exec` and `shell` with local approval, polling, output chunks, TTL, audit log, policy rules, file verbs with diffs, path checks.
2. Policy refinements.
3. Hardening: HMAC everywhere, reconnect and resume, compose risk checks, redaction.
4. Integration with the converse web app.
