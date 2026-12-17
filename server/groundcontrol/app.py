"""FastMCP server (tools and resources) plus the relay routes, in one ASGI app on one port."""
import base64
import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from . import crypto
from .hub import (DEFAULT_TIMEOUT, MAX_TIMEOUT, MAX_WRITE_BYTES, PAIRING_TIMEOUT, Busy, Hub, HubError, Req)
from .approver import Approver
from .push import Pusher
from .relay import Relay

RESPONSE_TEXT_CAP = 100_000    # characters of stdout/stderr returned to the agent per call


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 5467
    base_path: str = ""
    public_url: Optional[str] = None
    mcp_token: Optional[str] = None
    satellite_file: Optional[Path] = None
    poll_wait: float = 25.0
    tool_wait: float = 45.0          # how long exec & co. wait for approval and completion
    pairing_timeout: float = PAIRING_TIMEOUT
    config_dir: Optional[Path] = None   # server state such as the VAPID key; None disables web push
    vapid_subject: str = "mailto:groundcontrol@localhost"
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        if not math.isfinite(self.pairing_timeout) or self.pairing_timeout <= 0:
            raise ValueError("pairing timeout must be a positive finite number")
        self.base_path = "/" + self.base_path.strip("/") if self.base_path.strip("/") else ""
        if self.satellite_file is None:
            self.satellite_file = Path(__file__).resolve().parents[2] / "satellite" / "satellite.py"


class _TokenMiddleware:
    """Pure ASGI bearer-token check for the MCP endpoint only (the relay uses its own MACs)."""

    def __init__(self, app, token: str, paths: tuple):
        self.app, self.token, self.paths = app, token, paths

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].rstrip("/") in self.paths:
            got = dict(scope["headers"]).get(b"authorization", b"").decode()
            if not crypto.macs_equal(got, "Bearer " + self.token):
                resp = Response('{"error":"unauthorized"}', status_code=401, media_type="application/json",
                                headers={"WWW-Authenticate": "Bearer"})
                return await resp(scope, receive, send)
        return await self.app(scope, receive, send)


def install_text(url: str, sha: Optional[str], platform: Optional[str] = None, name: str = "NAME") -> str:
    """Markdown install instructions.  Used by both the tool and the groundcontrol://install resource."""
    p = (platform or "").lower()
    sha_cmds = []
    if p in ("", "linux"):
        sha_cmds.append("Linux:  `sha256sum satellite.py`")
    if p in ("", "macos", "mac", "darwin", "osx"):
        sha_cmds.append("macOS:  `shasum -a 256 satellite.py`")
    expected = sha or "(unavailable: this server has no satellite.py)"
    return f"""# Install the Groundcontrol satellite

The satellite is one Python file (standard library only, Python 3.9 or newer, Linux or macOS). It only
makes outbound HTTP requests to this server. Run it as an unprivileged user in a foreground terminal.

## 1. Download and verify

```
curl -fsSO {url}/satellite.py
```

Check the SHA256 (expected: `{expected}`):
{chr(10).join('- ' + c for c in sha_cmds)}

The checksum is also served at `{url}/satellite.py.sha256`, but that comes from the same server: compare
it with the value above, which you received through this separate channel. Read the file if you like; it is
about 2000 lines, commented where it matters for security.

## 2. Start it

```
python3 satellite.py --relay {url} --name {name} --workdir ~/project
```

Useful options: `--ttl 30m` (default 2h, `inf` for no limit), `--mode readonly-auto`, `--policy FILE`,
`--help` for everything. The workdir and a private session temporary directory are reachable; the session ends and the satellite
exits when the time is up, on `/revoke` or Ctrl-C. The temporary directory is removed at session end.

## 3. Pair

1. Start the satellite. It registers a pairing request; ask the agent to list pairing requests and call
   `request_pairing` with the satellite name. The agent tells you the one-time password (`XXXX-XXXX`).
   The request and password expire together (default: 2 minutes after the satellite starts pairing).
2. Type it at the satellite's prompt. Both sides then show the same 6-digit session fingerprint; compare
   them if you want to be sure.
3. From then on every request the agent makes appears at your terminal for approval.

## Network and tunnels

Messages are authenticated (HMAC) but NOT encrypted, so output is readable on the wire. Use `https`, or a
tunnel for plain `http`: a VPN, an SSH tunnel (`ssh -L 5467:localhost:5467 server`, then
`--relay http://127.0.0.1:5467`) or Netbird. The satellite warns when plain `http` goes to a
non-private address.
"""


def build(config: Config, *, terminal: bool = False):
    """Return (asgi_app, hub, mcp)."""
    hub = Hub(pairing_timeout=config.pairing_timeout)
    relay = Relay(hub, config.poll_wait, config.satellite_file)
    approver = Approver(hub, Pusher(config.config_dir, config.vapid_subject))
    base = config.base_path
    mcp_path = base + "/mcp"
    mcp = FastMCP(
        "groundcontrol", host=config.host, port=config.port, streamable_http_path=mcp_path,
        # The relay may be reached under any Host name (reverse proxy, tunnel); access is protected by
        # --mcp-token and the per-session MACs instead of Host header checks.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        instructions=("Groundcontrol gives you time-boxed, locally approved access to machines owned by the user. "
                      "Every request is approved by the human at the satellite's terminal, so always give a short, "
                      "honest `reason` and expect denials and delays. Check list_pairing_requests for satellites "
                      "waiting to pair; confirm the name with the user, call request_pairing, and share the OTP. "
                      "Pairing requests are unauthenticated until the OTP exchange."))

    # -- relay routes, with and without the URL prefix -------------------------------------------
    relay_routes = (("/v1/pair/register", relay.register_pairing, "POST"),
                    ("/v1/pair/cancel", relay.cancel_pairing, "POST"),
                    ("/v1/pair", relay.pair, "POST"), ("/v1/poll", relay.poll, "POST"),
                    ("/v1/event", relay.event, "POST"), ("/v1/bye", relay.bye, "POST"),
                    ("/satellite.py", relay.satellite_py, "GET"),
                    ("/satellite.py.sha256", relay.satellite_sha, "GET"),
                    # remote approval page and API for the phone (not MCP tools: the agent cannot use them)
                    *approver.routes())
    for prefix in sorted({"", base}):
        for api, handler, method in relay_routes:
            mcp.custom_route(prefix + api, [method])(handler)

    # -- helpers -----------------------------------------------------------------------------------
    def public_url() -> str:
        if config.public_url:
            return config.public_url.rstrip("/")
        try:
            req: Request = mcp.get_context().request_context.request
            h = req.headers
            proto = h.get("x-forwarded-proto", req.url.scheme).split(",")[0].strip()
            host = h.get("x-forwarded-host", h.get("host", "")).split(",")[0].strip() or "HOST:%d" % config.port
            prefix = h.get("x-forwarded-prefix", base).rstrip("/")
            return "%s://%s%s" % (proto, host, prefix)
        except Exception:
            return "http://HOST:%d%s" % (config.port, base)

    def text_of(buf: bytearray):
        s = bytes(buf).decode("utf-8", errors="replace")
        return (s[:RESPONSE_TEXT_CAP], len(s) > RESPONSE_TEXT_CAP)

    def view(s, req: Req) -> dict:
        """The tool result for a request.  Same shape for every verb."""
        out = {"id": req.id, "status": req.status, "type": req.type}
        if req.status in ("queued", "pending"):
            out["note"] = ("waiting for the human at the satellite to approve" if req.status == "pending"
                           else "queued for the satellite")
        elif req.status == "running":
            out["note"] = "approved and running"
        if req.status == "denied":
            out.update(denied_by=req.decided_by, reason=req.deny_reason)
        if req.error:
            out["error"] = req.error
        if req.type in ("exec", "shell") and req.status in ("done", "timeout", "cancelled", "running", "ended"):
            so, t1 = text_of(req.stdout)
            se, t2 = text_of(req.stderr)
            out.update(exit_code=req.exit_code, signal=req.signal, stdout=so, stderr=se, timed_out=req.timed_out,
                       output_truncated=req.truncated or t1 or t2, duration_s=req.duration_s)
        if req.type == "read_file" and req.status == "done":
            raw = bytes(req.stdout)
            try:
                out["content"], out["encoding"] = raw.decode("utf-8"), "utf-8"
            except UnicodeDecodeError:
                out["content"], out["encoding"] = base64.b64encode(raw).decode(), "base64"
            out.update(req.result or {})
        elif req.type in ("write_file", "list_dir", "get_policy") and req.status == "done":
            out.update(req.result or {})
        return out

    async def dispatch(satellite, rtype, fields, summary, reason, timeout_s, wait=None):
        try:
            req = hub.new_request(satellite, rtype, fields, summary, reason, timeout_s)
        except Busy as b:
            return {"status": "busy", "in_flight": b.rid,
                    "note": "this satellite is handling another request; wait for it (exec_status) or cancel it"}
        except HubError as e:
            return {"status": "error", "error": str(e)}
        s = hub.sessions[satellite]
        await hub.notify()
        await hub.wait_request(req, s, config.tool_wait if wait is None else wait)
        return view(s, req)

    # -- tools -------------------------------------------------------------------------------------
    @mcp.tool()
    def request_pairing(name: str) -> dict:
        """Create a one-time password (OTP) to pair a satellite called `name`.

        The satellite must register first. The user must enter the OTP before the pending request expires.
        Confirm the unauthenticated satellite name with the user before sharing the OTP."""
        try:
            return hub.request_pairing(name)
        except HubError as e:
            return {"status": "error", "error": str(e)}

    @mcp.tool()
    def list_pairing_requests() -> dict:
        """List unverified satellite pairing requests and their remaining lifetime."""
        return {"pairing_requests": hub.list_pairing_requests()}

    @mcp.tool()
    def list_satellites() -> dict:
        """List active satellites, including workdir, temporary directory and remaining TTL."""
        return {"satellites": hub.list_active()}

    @mcp.tool()
    def satellite_info(name: str) -> dict:
        """Details of one satellite, including the session fingerprint to compare with its banner."""
        p = hub.pairing_state(name)
        s = hub.sessions.get(name)
        if p is not None:
            return {"name": name, "state": "pairing", "otp_issued": p.otp is not None,
                    "expires_in_s": max(0, p.expires - hub.clock()),
                    "note": "unverified pairing request"}
        if s is None:
            return {"name": name, "state": "unknown", "note": "no such satellite"}
        return hub.describe(s)

    @mcp.tool()
    async def exec(satellite: str, argv: List[str], reason: str, cwd: str = ".", timeout: int = DEFAULT_TIMEOUT) -> dict:
        """Run a program (argv list, no shell) on the satellite, after the user approves it there.

        `reason` (required, plain text, max 200 characters) is shown to the user as YOUR claim, next to the
        exact command; it never replaces the command and is not used for policy. `cwd` is relative to the
        satellite's workdir or session temporary directory. `timeout` in seconds (max 3600). If the user has not
        answered yet the result has status pending/running: poll with exec_status(id)."""
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            return {"status": "error", "error": "argv must be a non-empty list of strings"}
        t = max(1, min(MAX_TIMEOUT, int(timeout)))
        return await dispatch(satellite, "exec", {"argv": argv, "cwd": cwd, "timeout_s": t}, {"argv": argv, "cwd": cwd}, reason, t)

    @mcp.tool()
    async def shell(satellite: str, command: str, reason: str, cwd: str = ".", timeout: int = DEFAULT_TIMEOUT) -> dict:
        """Run a shell command string (sh -c) on the satellite, after the user approves it there.

        Prefer `exec`: shell strings are never auto-approved by pattern, only by explicit approval.
        `reason` is required (max 200 characters) and shown as your unverified claim."""
        if not isinstance(command, str) or not command.strip():
            return {"status": "error", "error": "command must be a non-empty string"}
        t = max(1, min(MAX_TIMEOUT, int(timeout)))
        return await dispatch(satellite, "shell", {"command": command, "cwd": cwd, "timeout_s": t}, {"command": command, "cwd": cwd}, reason, t)

    @mcp.tool()
    async def exec_status(id: str, wait: int = 30) -> dict:
        """Status and output of an exec/shell/file request. Waits up to `wait` seconds for it to finish."""
        try:
            s, req = hub.find(id)
        except HubError as e:
            return {"status": "error", "error": str(e)}
        await hub.wait_request(req, s, max(0, min(int(wait), 120)))
        return view(s, req)

    @mcp.tool()
    async def cancel(id: str) -> dict:
        """Ask the satellite to stop a request (kills a running command)."""
        try:
            s, req = hub.find(id)
        except HubError as e:
            return {"status": "error", "error": str(e)}
        if req.finished:
            return view(s, req)
        req.cancel_requested = True
        hub.queue_control(s, "cancel", target=id)
        await hub.notify()
        await hub.wait_request(req, s, 10)
        return view(s, req)

    @mcp.tool()
    async def get_policy(satellite: str, reason: str) -> dict:
        """Request the satellite's effective policy rules and mode, automatically shared after pairing.

        Rules are advisory: the satellite makes every decision locally and deny rules take precedence.
        The config directory remains inaccessible through file tools."""
        return await dispatch(satellite, "get_policy", {}, {}, reason, DEFAULT_TIMEOUT)

    @mcp.tool()
    async def read_file(satellite: str, path: str, reason: str, offset: int = 0, max_bytes: int = 65536) -> dict:
        """Read a file inside the workdir or session temporary directory (max 1 MB), subject to local policy.
        `reason` is required (max 200 characters), shown as your unverified claim."""
        return await dispatch(satellite, "read_file", {"path": path, "offset": max(0, offset), "max_bytes": max(1, min(max_bytes, 1 << 20))},
                              {"path": path}, reason, DEFAULT_TIMEOUT)

    @mcp.tool()
    async def write_file(satellite: str, path: str, content: str, reason: str, create_dirs: bool = False) -> dict:
        """Write a UTF-8 text file inside the workdir or session temporary directory (max 180 KB).
        The user sees a diff and approves it unless local policy allows the request.
        `reason` is required (max 200 characters), shown as your unverified claim."""
        raw = content.encode("utf-8")
        if len(raw) > MAX_WRITE_BYTES:
            return {"status": "error", "error": "content too large (max %d bytes)" % MAX_WRITE_BYTES}
        return await dispatch(satellite, "write_file", {"path": path, "content_b64": base64.b64encode(raw).decode(), "create_dirs": create_dirs},
                              {"path": path, "bytes": len(raw)}, reason, DEFAULT_TIMEOUT)

    @mcp.tool()
    async def list_dir(satellite: str, path: str, reason: str) -> dict:
        """List a directory inside the workdir or session temporary directory, subject to local policy.
        `reason` is required (max 200 characters), shown as your unverified claim."""
        return await dispatch(satellite, "list_dir", {"path": path}, {"path": path}, reason, DEFAULT_TIMEOUT)

    def log_view(name: str) -> dict:
        s = hub.sessions.get(name)
        if s is None:
            return {"satellite": name, "error": "no session known for this name"}
        hub.refresh(s)
        return {"satellite": name, "session": s.id, "state": "ended" if s.ended else "active",
                "end_reason": s.end_reason, "entries": s.log[-200:],
                "note": "as seen by the server; the authoritative audit log is on the satellite"}

    @mcp.tool()
    def session_log(satellite: str) -> dict:
        """Recent audit entries for the satellite's session, as seen by the server."""
        return log_view(satellite)

    @mcp.tool()
    async def end_session(satellite: str) -> dict:
        """End the session: the satellite says goodbye and EXITS. A new session needs a new pairing."""
        s = hub.get_session(satellite)
        if s is None:
            return {"status": "error", "error": "no active session for %r" % satellite}
        hub.queue_control(s, "end", reason="ended by the agent")
        await hub.notify()
        for _ in range(100):                      # up to ~10 s for the satellite to say goodbye
            if s.ended:
                break
            await hub.wait_change(0.1)
        if not s.ended:
            hub.end(s, "ended by the agent (satellite did not confirm)")
            await hub.notify()
        return {"status": "ended", "satellite": satellite, "reason": s.end_reason}

    @mcp.tool()
    def install_instructions(platform: Optional[str] = None) -> str:
        """How the user downloads, verifies, starts and pairs the satellite (curl, SHA256, --relay URL, tunnels).
        `platform` (linux or macos) is optional."""
        return install_text(public_url(), relay.sha256(), platform)

    # -- resources: read-only views, same data as the tools -------------------------------------------
    @mcp.resource("groundcontrol://satellites", mime_type="application/json")
    def res_satellites() -> str:
        """Available satellites (same data as list_satellites)."""
        return json.dumps({"satellites": hub.list_active()}, indent=2)

    @mcp.resource("groundcontrol://pairing-requests", mime_type="application/json")
    def res_pairing_requests() -> str:
        """Unverified pending pairing requests (same data as list_pairing_requests)."""
        return json.dumps({"pairing_requests": hub.list_pairing_requests()}, indent=2)

    @mcp.resource("groundcontrol://satellites/{name}", mime_type="application/json")
    def res_satellite(name: str) -> str:
        """One satellite (same data as satellite_info)."""
        return json.dumps(satellite_info(name), indent=2)

    @mcp.resource("groundcontrol://sessions/{name}/log", mime_type="application/json")
    def res_log(name: str) -> str:
        """Recent audit entries as seen by the server (same data as session_log)."""
        return json.dumps(log_view(name), indent=2)

    @mcp.resource("groundcontrol://install", mime_type="text/markdown")
    def res_install() -> str:
        """Install instructions (same text as the install_instructions tool)."""
        return install_text(public_url(), relay.sha256())

    if terminal:
        app = Starlette(routes=[Route(prefix + api, endpoint=handler, methods=[method])
                                for prefix in sorted({"", base}) for api, handler, method in relay_routes])
        app.state.terminal_tools = {
            "request_pairing": request_pairing, "list_pairing_requests": list_pairing_requests,
            "list_satellites": list_satellites,
            "satellite_info": satellite_info, "exec": exec, "shell": shell,
            "exec_status": exec_status, "cancel": cancel, "end_session": end_session,
        }
        return app, hub, mcp

    app = mcp.streamable_http_app()
    # A reverse proxy may strip the prefix: serve the MCP endpoint at /mcp as well.
    if base:
        for route in list(app.router.routes):
            if getattr(route, "path", None) == mcp_path:
                app.router.routes.append(Route("/mcp", endpoint=route.endpoint, methods=list(route.methods or [])))
    if config.mcp_token:
        app.add_middleware(_TokenMiddleware, token=config.mcp_token, paths=(mcp_path, "/mcp"))
    return app, hub, mcp
