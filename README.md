# Groundcontrol

Time-boxed, locally approved remote access for LLM agents.

A human starts a lean **satellite** script (single Python file, standard library only) on a machine they own. The satellite makes outbound HTTP requests to **Groundcontrol**, an MCP server that also hosts the relay. The agent asks for work through MCP tools; **every request is approved at the satellite's terminal**, subject to a local policy. When the satellite stops, the agent has no access.

Status: MVP. Pairing, `exec`, `shell`, file verbs, policy, audit log, TTL and the MCP tools and resources work and are tested end to end.

## Principles

- Outbound only: no inbound ports on the target machine.
- Human present: the satellite refuses to start without an interactive terminal; ending it ends all access.
- Local approval only: Groundcontrol cannot approve anything. Default deny.
- Active pairing: the agent requests a one-time password (OTP) through MCP and shares it with the user, who types it at the satellite. No pairing, no commands.
- Time-boxed (2 hours by default), path-scoped, unprivileged sessions with a local audit log.
- Authenticated, not encrypted: every message carries an HMAC; confidentiality comes from https or a tunnel (VPN, SSH, Netbird).
- Minimal install: one Python file, no dependencies. Groundcontrol serves it and explains how to install it.

## Quick start

Server (Python 3.10 or newer):

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/groundcontrol --port 5467 --public-url https://example.org/groundcontrol
```

Options: `--host` (default `127.0.0.1`), `--port` (default `5467`), `--base-path` (URL prefix, routes also work without it), `--public-url` (used in the install instructions, otherwise taken from `Host` and `X-Forwarded-*`), `--mcp-token` (require `Authorization: Bearer ...` on the MCP endpoint). The MCP endpoint is `<base>/mcp` (streamable HTTP).

Point your MCP client at it, then ask the agent for `install_instructions`. On the target machine:

```bash
curl -fsSO https://example.org/groundcontrol/satellite.py
sha256sum satellite.py            # compare with the value the agent shows
python3 satellite.py --relay https://example.org/groundcontrol --name devbox --workdir ~/project
```

The agent calls `request_pairing("devbox")` and tells you the password (`XXXX-XXXX`); type it at the satellite. From then on each request appears in your terminal. See [docs/satellite.md](docs/satellite.md) for all options.

## MCP interface

Tools: `request_pairing`, `list_satellites`, `satellite_info`, `exec`, `shell`, `exec_status`, `cancel`, `read_file`, `write_file`, `list_dir`, `session_log`, `end_session`, `install_instructions`. The verbs that touch the machine require a short `reason` (max 200 characters) that the user sees labelled as the agent's claim.

Resources: `groundcontrol://satellites`, `groundcontrol://satellites/{name}`, `groundcontrol://sessions/{name}/log`, `groundcontrol://install`.

## Layout

| Path | Content |
|---|---|
| `satellite/satellite.py` | the single-file client for target machines |
| `server/groundcontrol/` | FastMCP server and HTTP relay |
| `docs/satellite.md` | satellite user documentation |
| `docs/design.md` | architecture, security model, pairing, approval policy |
| `docs/protocol.md` | HTTP protocol v1 |
| `tests/` | unit and end-to-end tests |

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

## Licence

Apache 2.0, see `LICENSE`.
