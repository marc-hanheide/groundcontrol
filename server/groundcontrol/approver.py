"""Approver routes: the remote approval page and its API (docs/protocol.md section 11).

These are plain HTTP routes for the phone, authenticated with the approver auth_token (sent in the
Authorization header), derived from the secret S that only the satellite and the phone know.  They
are not MCP tools or resources: the agent cannot reach them.  The relay checks only the token and the
message format; approvals are verified by the satellite (HMAC under sign_key, which the relay never
learns).
"""
import base64
import hmac
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Optional

from starlette.requests import Request
from starlette.responses import Response, StreamingResponse

from .hub import Hub, Session
from .push import MAX_SUBSCRIPTIONS, Pusher, valid_subscription

STATIC = Path(__file__).resolve().parent / "static"
MAX_APPROVER_BODY = 16 * 1024
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
COMMON = {"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
          "X-Frame-Options": "DENY"}
ASSETS = {  # url name -> (file, media type)
    "approve": ("approve.html", "text/html; charset=utf-8"),
    "approve.js": ("approve.js", "text/javascript; charset=utf-8"),
    "approve.css": ("approve.css", "text/css; charset=utf-8"),
    "approve-sw.js": ("approve-sw.js", "text/javascript; charset=utf-8"),
    "approve.webmanifest": ("approve.webmanifest", "application/manifest+json"),
    "approve-icon.svg": ("approve-icon.svg", "image/svg+xml"),
}
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
MAC_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _json(status: int, obj: dict) -> Response:
    return Response(json.dumps(obj), status_code=status, media_type="application/json", headers=COMMON)


def _err(status: int, code: str, message: str) -> Response:
    return _json(status, {"error": code, "message": message})


def _exp_ok(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v < 2 ** 40


class Approver:
    def __init__(self, hub: Hub, pusher: Optional[Pusher] = None, event_window: float = 60.0):
        self.hub = hub
        self.pusher = pusher or Pusher(None)
        self.event_window = event_window
        hub.on_pending = lambda s, req: self.pusher.notify(s, s.name)

    # -- authentication -------------------------------------------------------------------------

    def _session(self, request: Request):
        """Return (session, None) or (None, error).  The auth_token is never logged or stored."""
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or len(auth) > 100:
            return None, _err(401, "unauthorized", "missing approver token")
        try:
            token = base64.urlsafe_b64decode(auth[7:].strip() + "==")
        except (ValueError, TypeError):
            return None, _err(401, "unauthorized", "bad approver token")
        h = hashlib.sha256(token).hexdigest()
        found = None
        for s in list(self.hub.by_id.values()):
            if s.approver_hash is not None and hmac.compare_digest(h, s.approver_hash):
                found = s
        if found is None:
            return None, _err(401, "unauthorized", "unknown approver token")
        self.hub.refresh(found)
        if found.ended:
            return None, _err(410, "gone", "the session has ended: " + (found.end_reason or ""))
        return found, None

    def state(self, s: Session) -> dict:
        self.hub.refresh(s)
        now_m, now_w = self.hub.clock(), time.time()
        at = lambda t: None if t is None else int(now_w + (t - now_m))   # noqa: E731
        return {"v": 1, "session": s.id, "name": s.name, "fingerprint": s.fingerprint,
                "state": "ended" if s.ended else ("online" if self.hub.online(s) else "offline"),
                "end_reason": s.end_reason, "admin": s.remote_admin, "auto_max_s": s.auto_max_s,
                "expires_at": at(s.expires), "ends_at": at(s.hard_end), "server_time": int(now_w),
                "pending": self.hub.pending_for_approver(s), "notices": s.notices[-5:],
                "push_key": self.pusher.public_key, "push_subscribed": bool(s.push_subs)}

    async def _body(self, request: Request):
        body = await request.body()
        if len(body) > MAX_APPROVER_BODY:
            return None, _err(413, "too_large", "body too large")
        try:
            data = json.loads(body.decode() or "{}")
            if not isinstance(data, dict) or data.get("v") != 1:
                raise ValueError
        except ValueError:
            return None, _err(400, "bad_request", "malformed JSON or unsupported v")
        return data, None

    # -- routes ---------------------------------------------------------------------------------

    async def asset(self, request: Request) -> Response:
        name = request.url.path.rstrip("/").rsplit("/", 1)[-1]
        fname, media = ASSETS[name]
        headers = dict(COMMON)
        headers["Content-Security-Policy"] = CSP
        headers["Cache-Control"] = "no-cache"
        if name == "approve-sw.js":
            headers["Service-Worker-Allowed"] = "./"
        return Response((STATIC / fname).read_bytes(), media_type=media, headers=headers)

    async def get_state(self, request: Request) -> Response:
        s, err = self._session(request)
        if err:
            return err
        return _json(200, self.state(s))

    async def events(self, request: Request) -> Response:
        """Server-sent events: the state whenever it changes, keepalives, closes after a while.

        Read with fetch() rather than EventSource, because EventSource cannot send the Authorization header
        (and a token in the query string would end up in access logs).
        """
        s, err = self._session(request)
        if err:
            return err

        async def gen():
            deadline = self.hub.clock() + self.event_window
            seen, last_sent = None, 0.0
            while True:
                self.hub.refresh(s)
                if s.version != seen:
                    seen = s.version
                    last_sent = self.hub.clock()
                    yield "event: state\ndata: %s\n\n" % json.dumps(self.state(s))
                elif self.hub.clock() - last_sent >= 15:
                    last_sent = self.hub.clock()
                    yield ": keepalive\n\n"
                if s.ended or self.hub.clock() >= deadline or await request.is_disconnected():
                    return
                await self.hub.wait_change(1.0)

        headers = dict(COMMON)
        headers["X-Accel-Buffering"] = "no"
        return StreamingResponse(gen(), media_type="text/event-stream", headers=headers)

    async def decision(self, request: Request) -> Response:
        s, err = self._session(request)
        if err:
            return err
        d, err = await self._body(request)
        if err:
            return err
        rid, digest, decision = d.get("request_id"), d.get("digest"), d.get("decision")
        exp, nonce, mac = d.get("exp"), d.get("nonce"), d.get("mac")
        reason = d.get("reason", "")
        if (not isinstance(rid, str) or not isinstance(digest, str) or not HEX64.match(digest)
                or decision not in ("approve", "deny") or not _exp_ok(exp)
                or not isinstance(nonce, str) or not NONCE_RE.match(nonce)
                or not isinstance(mac, str) or not MAC_RE.match(mac)
                or not isinstance(reason, str) or len(reason) > 400):
            return _err(400, "bad_request", "malformed decision")
        req = s.requests.get(rid)
        if req is None or req.status != "pending" or req.display is None:
            return _err(409, "not_pending", "the request is not waiting for approval")
        self.hub.queue_control(s, "approval", target=rid, session=s.id, digest=digest, decision=decision,
                               exp=exp, nonce=nonce, mac=mac, reason=reason)
        self.hub.log(s, "approver_decision", id=rid, decision=decision)
        await self.hub.notify()
        return _json(202, {"v": 1, "forwarded": True,
                           "note": "the satellite verifies the signature; watch the request state"})

    async def admin(self, request: Request) -> Response:
        s, err = self._session(request)
        if err:
            return err
        if not s.remote_admin:
            return _err(403, "forbidden", "the satellite was not started with --remote-admin")
        d, err = await self._body(request)
        if err:
            return err
        kind, exp, nonce, mac = d.get("kind"), d.get("exp"), d.get("nonce"), d.get("mac")
        if (kind not in ("rule", "mode") or not _exp_ok(exp) or not isinstance(nonce, str)
                or not NONCE_RE.match(nonce) or not isinstance(mac, str) or not MAC_RE.match(mac)):
            return _err(400, "bad_request", "malformed admin message")
        common = {"session": s.id, "exp": exp, "nonce": nonce, "mac": mac}
        if kind == "rule":
            rule = d.get("rule")
            if not isinstance(rule, str) or not 2 <= len(rule) <= 8192:
                return _err(400, "bad_request", "rule must be the JSON text that was signed")
            self.hub.queue_control(s, "rule", rule=rule, **common)
        else:
            mode, dur = d.get("mode"), d.get("duration_s")
            if mode not in ("timed-auto", "ask") or isinstance(dur, bool) or not isinstance(dur, int) or dur < 0:
                return _err(400, "bad_request", "malformed mode change")
            self.hub.queue_control(s, "mode", mode=mode, duration_s=dur, **common)
        self.hub.log(s, "approver_admin", kind=kind)
        await self.hub.notify()
        return _json(202, {"v": 1, "forwarded": True})

    async def push(self, request: Request) -> Response:
        s, err = self._session(request)
        if err:
            return err
        if not self.pusher.enabled:
            return _err(501, "push_disabled", "web push is not configured on this server")
        d, err = await self._body(request)
        if err:
            return err
        sub = valid_subscription(d.get("subscription"))
        if sub is None:
            return _err(400, "bad_request", "invalid push subscription or push service not supported")
        if sub not in s.push_subs:
            s.push_subs = (s.push_subs + [sub])[-MAX_SUBSCRIPTIONS:]
        return _json(200, {"v": 1, "subscribed": True})

    def routes(self):
        out = [("/" + name, self.asset, "GET") for name in ASSETS]
        out += [("/v1/approver/state", self.get_state, "GET"), ("/v1/approver/events", self.events, "GET"),
                ("/v1/approver/decision", self.decision, "POST"), ("/v1/approver/admin", self.admin, "POST"),
                ("/v1/approver/push", self.push, "POST")]
        return out

