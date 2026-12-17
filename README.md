# Groundcontrol

Time-boxed, locally approved remote access for LLM agents.

A human starts a lean **satellite** script (single Python file, standard library only) on a machine they own. The satellite makes outbound HTTP requests to **Groundcontrol**, an MCP server that also hosts the relay. The agent asks for work through MCP tools; **every request is approved at the satellite's terminal**, subject to a local policy. When the satellite stops, the agent has no access.

Status: design phase, no working code yet.

## Principles

- Outbound only: no inbound ports on the target machine.
- Human present: the satellite runs in a foreground terminal; ending it ends all access.
- Local approval only: Groundcontrol cannot approve anything.
- Active pairing: the agent requests a one-time password (OTP) through MCP and shares it with the user, who types it at the satellite. No pairing, no commands.
- Time-boxed, path-scoped, unprivileged sessions with a local audit log.
- Minimal install: one Python file, no dependencies. Groundcontrol can explain how to install it.

## Layout

| Path | Content |
|---|---|
| `satellite/` | `satellite.py`, the single-file client for target machines |
| `server/` | FastMCP server and HTTP relay |
| `docs/design.md` | Architecture, security model, pairing, approval policy |
| `docs/protocol.md` | HTTP protocol v1 (skeleton) |
| `tests/` | Tests |

## Licence

Apache 2.0, see `LICENSE`.
