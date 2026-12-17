# Groundcontrol

Time-boxed, locally approved remote access for LLM agents.

A human starts a lean **satellite** script (single Python file, standard library only) on a machine they own. The satellite makes outbound HTTP requests to **Groundcontrol**, an MCP server that also hosts the relay. The agent asks for work through MCP tools; **every request is approved at the satellite's terminal**, subject to a local policy. When the satellite stops, the agent has no access.

Status: MVP. Pairing, `exec`, `shell`, file verbs, policy, audit log, TTL and the MCP tools and resources work and are tested end to end. Optional remote approval from a phone (signed approvals, approval page, Web Push, QR enrolment) is available with `--remote-approval on`; see [docs/remote-approval.md](docs/remote-approval.md).

## Principles

- Outbound only: no inbound ports on the target machine.
- Human present: the satellite refuses to start without an interactive terminal; ending it ends all access.
- Local approval only: Groundcontrol cannot approve anything. Default deny. An optional enrolled phone can answer too, but only with signatures the relay cannot forge.
- Satellite-first pairing: the satellite registers, then the agent shares a one-time password (OTP) with the user, who types it at the satellite. No pairing, no commands.
- Time-boxed (2 hours of inactivity and 12 hours in total by default), path-scoped, unprivileged sessions with a local audit log and a private session temporary directory.
- Authenticated, not encrypted: session messages carry an HMAC; confidentiality comes from https or a tunnel (VPN, SSH, Netbird). Pairing registrations are unauthenticated.
- Minimal install: one Python file, no dependencies. Groundcontrol serves it and explains how to install it.

## Quick start

Server (Python 3.10 or newer):

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/groundcontrol --port 5467 --public-url https://example.org/groundcontrol
```

Options: `--host` (default `127.0.0.1`), `--port` (default `5467`), `--base-path` (URL prefix, routes also work without it), `--public-url` (used in the install instructions, otherwise taken from `Host` and `X-Forwarded-*`), `--mcp-token` (require `Authorization: Bearer ...` on the MCP endpoint). The MCP endpoint is `<base>/mcp` (streamable HTTP).

Server configuration can also be set with environment variables: `GC_HOST`, `GC_PORT`, `GC_BASE_PATH`, `GC_PUBLIC_URL`, `GC_MCP_TOKEN`, `GC_SATELLITE_FILE`, `GC_POLL_WAIT`, `GC_TOOL_WAIT`, `GC_PAIRING_TIMEOUT`, `GC_CONFIG_DIR` (server state such as the Web Push keys; default `~/.config/groundcontrol`), `GC_VAPID_SUBJECT` (contact for push services), and `GC_LOG_LEVEL`. Command-line options take precedence.

Point your MCP client at it, then ask the agent for `install_instructions`. On the target machine:

```bash
curl -fsSO https://example.org/groundcontrol/satellite.py
sha256sum satellite.py            # compare with the value the agent shows
python3 satellite.py --relay https://example.org/groundcontrol --name devbox --workdir ~/project
```

The satellite registers a pairing request. Ask the agent to check `list_pairing_requests`, confirm the name, call `request_pairing("devbox")` and tell you the password (`XXXX-XXXX`); type it at the satellite. The entire pairing must finish within two minutes by default (server option `--pairing-timeout`, seconds). If it expires, restart the satellite. Requests are unverified until the OTP exchange, so confirm the name with the user. Existing satellite scripts must be downloaded again for this pairing protocol. See [docs/satellite.md](docs/satellite.md) for all options.

## Terminal test mode

Run `.venv/bin/groundcontrol --terminal` to start the relay and a local console without an MCP endpoint. Enter `help` for commands. Start the satellite as above, enter `pairings` to see its request, then `pair devbox` and type the displayed password at the satellite. Use `list`, `info devbox`, or `exec devbox echo hello` after pairing. `exec` and `shell` prompt for a reason; the satellite's usual policy and local approval still apply. Use `status ID` or `cancel ID` for a pending request, `end devbox` to end a session, and `quit` to stop the server. If the satellite runs on another machine, set `--host` and use a reachable relay URL over HTTPS or a tunnel.

## Docker

The GitHub workflow builds pull requests and publishes `ghcr.io/marc-hanheide/groundcontrol:latest`
and a `sha-<commit>` tag on pushes to `main`. Pushes of `v*` tags publish the
matching image tag and a commit tag. GHCR package visibility is configured
separately in GitHub; authenticate to pull if the package is private.

The image includes the approval page and its static assets; the build checks that
all approval assets are readable from the installed package.

```bash
docker build -t groundcontrol .
docker run --rm -p 127.0.0.1:5467:5467 \
  -e GC_MCP_TOKEN -e GC_PUBLIC_URL=http://127.0.0.1:5467 groundcontrol
```

Set `GC_MCP_TOKEN` in the host environment before running this example to protect the MCP endpoint. Without a token, the endpoint is unauthenticated and the server warns on startup. The image listens on `0.0.0.0:5467` inside the container and runs as an unprivileged user. Publish the port only on an appropriate interface, and configure HTTPS or a trusted tunnel for remote access: HMAC does not encrypt traffic. `GC_PUBLIC_URL` must be reachable by the satellite and should include any reverse-proxy prefix. Adjust the published port and `GC_PORT` together if changing the container port. The environment variables listed above configure the image; CLI arguments after the image name override them. The image keeps its server state (the Web Push keys) in `/data`; mount a volume there (`-v groundcontrol-data:/data`) so the key survives container restarts.

## MCP interface

Tools: `list_pairing_requests`, `request_pairing`, `list_satellites`, `satellite_info`, `get_policy`, `exec`, `shell`, `exec_status`, `cancel`, `read_file`, `write_file`, `list_dir`, `session_log`, `end_session`, `install_instructions`. The verbs that touch the machine require a short `reason` (max 200 characters) that the user sees labelled as the agent's claim. After pairing, `get_policy` automatically shares the effective rules and mode, but not the policy file; local decisions remain authoritative. `satellite_info` exposes a private temporary directory that is usable alongside the workdir only for the session and is removed on normal shutdown.

Resources: `groundcontrol://pairing-requests`, `groundcontrol://satellites`, `groundcontrol://satellites/{name}`, `groundcontrol://sessions/{name}/log`, `groundcontrol://install`.

## Layout

| Path | Content |
|---|---|
| `satellite/satellite.py` | the single-file client for target machines |
| `server/groundcontrol/` | FastMCP server and HTTP relay |
| `docs/satellite.md` | satellite user documentation |
| `docs/design.md` | architecture, security model, pairing, approval policy |
| `docs/protocol.md` | HTTP protocol v1 |
| `docs/remote-approval.md` | remote approval from a phone: security model and user guide |
| `tests/` | unit and end-to-end tests |

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

## Licence

Apache 2.0, see `LICENSE`.
