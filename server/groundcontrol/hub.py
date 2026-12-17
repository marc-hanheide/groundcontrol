"""In-memory state: pairings, sessions, requests, and the logic around them (no HTTP here)."""
import asyncio
import base64
import hashlib
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from . import crypto

PAIRING_TIMEOUT = 120       # seconds
MAX_PENDING_PAIRINGS = 256
OTP_MAX_FAILURES = 3
OFFLINE_AFTER = 60          # no poll for this long: offline
SESSION_DROP_AFTER = 600    # no poll for this long: session ends (unless the satellite chose its own grace)
MAX_BODY = 256 * 1024
OUTPUT_CAP = 1024 * 1024
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 3600
MAX_WRITE_BYTES = 180 * 1024
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
TERMINAL = {"done", "denied", "error", "cancelled", "timeout", "ended"}


class HubError(Exception):
    """An error that is reported to the agent as a tool result."""


@dataclass
class Pairing:
    name: str
    registration_id: str
    expires: float
    otp: Optional[str] = None
    failures: int = 0


@dataclass
class Req:
    id: str
    type: str
    summary: dict
    reason: str
    timeout_s: int = DEFAULT_TIMEOUT
    status: str = "queued"
    created: float = 0.0
    decided_by: Optional[str] = None
    deny_reason: Optional[str] = None
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    seen: set = field(default_factory=set)
    exit_code: Optional[int] = None
    signal: Optional[str] = None
    total_bytes: int = 0
    truncated: bool = False
    timed_out: bool = False
    duration_s: Optional[float] = None
    result: Optional[dict] = None
    error: Optional[str] = None
    cancel_requested: bool = False
    display: Optional[str] = None       # remote approval: the satellite's rendering, for the phone
    digest: Optional[str] = None
    remote_ok: bool = False

    @property
    def finished(self) -> bool:
        return self.status in TERMINAL


class Session:
    def __init__(self, name, sid, k_s2r, k_r2s, fingerprint, info, ttl, now, max_lifetime=0,
                 offline_grace: Optional[int] = SESSION_DROP_AFTER):
        self.name, self.id, self.k_in, self.k_out = name, sid, k_s2r, k_r2s
        self.fingerprint = fingerprint
        self.info = info
        self.created = now
        self.ttl = ttl or None
        self.offline_grace = offline_grace  # seconds without a poll before the session ends; None: no limit
        self.hard_end: Optional[float] = None if not max_lifetime else now + max_lifetime
        self.expires: Optional[float] = None if not ttl else now + ttl
        if self.expires is not None and self.hard_end is not None:
            self.expires = min(self.expires, self.hard_end)
        # remote approval (docs/remote-approval.md): the relay only knows SHA256(auth_token)
        self.approver_hash: Optional[str] = None
        self.remote_admin = False
        self.auto_max_s = 0
        self.push_subs: List[dict] = []
        self.notices: List[dict] = []
        self.version = 0                    # bumped on every change the approval page shows
        self.last_poll = now
        self.last_seq = {"poll": 0, "event": 0}
        self.last_hash: Dict[str, bytes] = {}
        self.outbox: List[dict] = []
        self.mseq = 0
        self.requests: Dict[str, Req] = {}
        self.inflight: Optional[str] = None
        self.log: List[dict] = []
        self.ended = False
        self.end_reason: Optional[str] = None


def _fmt_duration(seconds: int) -> str:
    for unit, n in (("hour", 3600), ("minute", 60)):
        if seconds >= n and seconds % n == 0:
            return "%d %s%s" % (seconds // n, unit, "" if seconds == n else "s")
    return "%d seconds" % seconds


def _clip(v, n=200):
    return crypto.sanitise_reason(str(v), n) if v is not None else ""


class Hub:
    def __init__(self, clock: Callable[[], float] = time.monotonic, pairing_timeout: float = PAIRING_TIMEOUT):
        self.clock = clock
        self.on_pending: Optional[Callable[[Session, Req], None]] = None    # web push hook
        self.pairing_timeout = pairing_timeout
        self.cond = asyncio.Condition()
        self.pairings: Dict[str, Pairing] = {}
        self.sessions: Dict[str, Session] = {}      # by satellite name (latest session)
        self.by_id: Dict[str, Session] = {}
        self.requests: Dict[str, Session] = {}      # request id -> session

    # -- notification ---------------------------------------------------------------------------

    async def notify(self):
        async with self.cond:
            self.cond.notify_all()

    async def wait_change(self, timeout: float):
        try:
            async with self.cond:
                await asyncio.wait_for(self.cond.wait(), max(0.01, timeout))
        except asyncio.TimeoutError:
            pass

    # -- pairing --------------------------------------------------------------------------------

    def register_pairing(self, name: str, registration_id: str) -> tuple:
        if not isinstance(name, str) or not NAME_RE.match(name):
            return 400, {"error": "bad_request", "message": "invalid satellite name"}
        if not isinstance(registration_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", registration_id):
            return 400, {"error": "bad_request", "message": "invalid registration id"}
        if self.get_session(name) is not None:
            return 409, {"error": "name_in_use", "message": "satellite already has an active session"}
        current = self.pairing_state(name)
        if current:
            if not secrets.compare_digest(current.registration_id, registration_id):
                return 409, {"error": "name_in_use", "message": "a pairing request already exists for this name"}
            return 200, {"v": 1, "expires_in_s": max(0, current.expires - self.clock())}
        self.list_pairing_requests()
        if len(self.pairings) >= MAX_PENDING_PAIRINGS:
            return 503, {"error": "capacity", "message": "too many pending pairing requests"}
        self.pairings[name] = Pairing(name, registration_id, self.clock() + self.pairing_timeout)
        return 200, {"v": 1, "expires_in_s": self.pairing_timeout}

    def cancel_pairing(self, name: str, registration_id: str) -> tuple:
        p = self.pairing_state(name)
        if p is None or not secrets.compare_digest(p.registration_id, registration_id):
            return 404, {"error": "no_pairing", "message": "no matching pairing request"}
        del self.pairings[name]
        return 200, {"v": 1}

    def list_pairing_requests(self) -> List[dict]:
        for name in list(self.pairings):
            self.pairing_state(name)
        return [{"name": p.name, "expires_in_s": max(0, p.expires - self.clock()),
                 "state": "otp_issued" if p.otp else "waiting"}
                for p in sorted(self.pairings.values(), key=lambda p: p.name)]

    def request_pairing(self, name: str) -> dict:
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise HubError("invalid satellite name: use letters, digits, '.', '_' and '-' (max 32 characters)")
        if self.get_session(name) is not None:
            raise HubError("satellite %r already has an active session; end it first with end_session" % name)
        p = self.pairing_state(name)
        if p is None:
            raise HubError("no pending pairing request for %r; start the satellite first" % name)
        if p.failures >= OTP_MAX_FAILURES:
            raise HubError("pairing attempts exhausted; restart the satellite")
        if p.otp is None:
            p.otp = crypto.generate_otp()
        remaining = max(0, p.expires - self.clock())
        return {"name": name, "otp": crypto.format_otp(p.otp), "expires_in_s": remaining,
                "expires_at": self._iso(remaining),
                "next": ("Give the one-time password to the user to enter at the satellite before the request "
                         "expires. Compare the session fingerprint after pairing.")}

    def _iso(self, delta: float) -> str:
        return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def pairing_state(self, name: str) -> Optional[Pairing]:
        p = self.pairings.get(name)
        if p and p.expires <= self.clock():
            del self.pairings[name]
            return None
        return p

    async def complete_pairing(self, name: str, registration_id: str, cnonce: str, proof: str, info: dict) -> tuple:
        """Return (http_status, body).  The scrypt work runs in a thread so the loop stays free."""
        p = self.pairing_state(name)
        if p is None or not secrets.compare_digest(p.registration_id, registration_id):
            return 404, {"error": "no_pairing", "message": "no pairing is pending for this name (or it expired)"}
        if p.failures >= OTP_MAX_FAILURES:
            return 429, {"error": "attempts_exhausted", "message": "too many wrong attempts, ask for a new pairing"}
        if p.otp is None:
            return 409, {"error": "otp_not_issued", "message": "the agent has not issued a password yet"}
        prk = await asyncio.to_thread(crypto.derive_prk, p.otp, name)
        ok = crypto.macs_equal(crypto.pair_proof(prk, name, cnonce), proof)
        if self.pairing_state(name) is not p or p.failures >= OTP_MAX_FAILURES:
            return 404, {"error": "no_pairing", "message": "the pairing is no longer valid"}
        if not ok:
            p.failures += 1
            if p.failures >= OTP_MAX_FAILURES:       # invalidated: further tries get 429 until it expires
                return 429, {"error": "attempts_exhausted", "message": "too many wrong attempts, ask for a new pairing"}
            return 401, {"error": "bad_proof", "message": "wrong one-time password"}
        del self.pairings[name]                      # single use
        now = self.clock()
        sid = secrets.token_urlsafe(12)
        snonce = crypto.b64(secrets.token_bytes(16))
        k_s2r, k_r2s, fp = crypto.derive_keys(prk, cnonce, snonce, sid)
        ttl = info.get("ttl_s")
        ttl = ttl if isinstance(ttl, int) and not isinstance(ttl, bool) and ttl > 0 else 0
        max_life = info.get("max_lifetime_s")
        max_life = max_life if isinstance(max_life, int) and not isinstance(max_life, bool) and max_life > 0 else 0
        grace = info.get("offline_grace_s", SESSION_DROP_AFTER)    # absent: a satellite from before the option
        grace = grace if isinstance(grace, int) and not isinstance(grace, bool) and grace >= 0 else SESSION_DROP_AFTER
        clean = {k: _clip(info.get(k)) for k in ("os", "user", "workdir", "temp_dir", "pyver", "mode", "version")}
        clean["caps"] = [_clip(c, 30) for c in info.get("caps", [])[:20]] if isinstance(info.get("caps"), list) else []
        s = Session(name, sid, k_s2r, k_r2s, fp, clean, ttl, now, max_life, grace or None)
        self.sessions[name] = s
        self.by_id[sid] = s
        self.log(s, "session_start", ttl_s=ttl or None, max_lifetime_s=max_life or None,
                 offline_grace_s=grace or None)
        await self.notify()
        return 200, {"v": 1, "session": sid, "snonce": snonce, "ttl": ttl,
                     "sproof": crypto.server_proof(prk, cnonce, snonce)}

    # -- sessions -------------------------------------------------------------------------------

    def log(self, s: Session, event: str, **fields):
        s.log.append({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "event": event, **fields})
        del s.log[:-500]

    def refresh(self, s: Session):
        """Apply TTL and offline expiry lazily."""
        if s.ended:
            return
        now = self.clock()
        if s.hard_end is not None and now >= s.hard_end:
            self.end(s, "maximum session lifetime reached (max-lifetime)")
        elif s.expires is not None and now >= s.expires:
            self.end(s, "session time expired (ttl)")
        elif s.offline_grace is not None and now - s.last_poll > s.offline_grace:
            self.end(s, "satellite offline for %s" % _fmt_duration(s.offline_grace))

    def end(self, s: Session, reason: str):
        if s.ended:
            return
        s.ended, s.end_reason = True, reason
        s.version += 1
        s.push_subs = []                    # the approver secret dies with the session
        for r in s.requests.values():
            if not r.finished:
                r.status = "ended"
                r.error = "session ended: " + reason
        s.inflight = None
        self.log(s, "session_end", reason=_clip(reason))

    def get_session(self, name: str) -> Optional[Session]:
        s = self.sessions.get(name)
        if s is not None:
            self.refresh(s)
            if s.ended:
                return None
        return s

    def online(self, s: Session) -> bool:
        return self.clock() - s.last_poll < OFFLINE_AFTER

    def describe(self, s: Session) -> dict:
        self.refresh(s)
        now = self.clock()
        return {"name": s.name, "user": s.info.get("user"), "workdir": s.info.get("workdir"),
                "temp_dir": None if s.ended else s.info.get("temp_dir"),
                "os": s.info.get("os"), "python": s.info.get("pyver"), "mode": s.info.get("mode"),
                "caps": s.info.get("caps"), "online": (not s.ended) and self.online(s),
                "state": "ended" if s.ended else ("online" if self.online(s) else "offline"),
                "ttl_remaining_s": None if s.expires is None or s.ended else max(0, int(s.expires - now)),
                "max_lifetime_remaining_s": None if s.hard_end is None or s.ended else max(0, int(s.hard_end - now)),
                "remote_approval": s.approver_hash is not None, "remote_admin": s.remote_admin,
                "fingerprint": s.fingerprint, "session": s.id,
                "end_reason": s.end_reason, "busy_with": s.inflight}

    def list_active(self) -> List[dict]:
        return [self.describe(s) for s in sorted(self.sessions.values(), key=lambda x: x.name) if not s.ended]

    # -- requests -------------------------------------------------------------------------------

    def new_request(self, name: str, rtype: str, fields: dict, summary: dict, reason: str, timeout_s: int) -> Req:
        """Queue a request for the satellite.  Raises HubError, or returns a Req (busy is an error here)."""
        s = self.get_session(name)
        if s is None:
            raise HubError("no active session for satellite %r (use request_pairing)" % name)
        if not self.online(s):
            raise HubError("satellite %r is offline (no poll for %ds)" % (name, OFFLINE_AFTER))
        reason = crypto.sanitise_reason(reason)
        if not reason:
            raise HubError("a short plain-text reason is required (max 200 characters)")
        if s.inflight is not None and not s.requests[s.inflight].finished:
            raise Busy(s.inflight)
        rid = secrets.token_hex(6)
        req = Req(rid, rtype, summary, reason, timeout_s, created=self.clock())
        s.requests[rid] = req
        self.requests[rid] = s
        s.inflight = rid
        s.mseq += 1
        s.outbox.append({"id": rid, "mseq": s.mseq, "type": rtype, "reason": reason, **fields})
        self.log(s, "request", id=rid, type=rtype, reason=reason, **summary)
        return req

    def queue_control(self, s: Session, mtype: str, **fields) -> str:
        """cancel and end messages: they do not count as the in-flight request."""
        rid = secrets.token_hex(6)
        s.mseq += 1
        s.outbox.append({"id": rid, "mseq": s.mseq, "type": mtype, **fields})
        return rid

    def find(self, rid: str):
        s = self.requests.get(rid)
        if s is None:
            raise HubError("unknown request id %r" % rid)
        self.refresh(s)
        return s, s.requests[rid]

    async def wait_request(self, req: Req, s: Session, timeout: float):
        deadline = self.clock() + timeout
        while not req.finished:
            self.refresh(s)
            left = deadline - self.clock()
            if left <= 0 or req.finished:
                break
            await self.wait_change(min(left, 1.0))

    def apply_event(self, s: Session, body: dict):
        """Update state from a satellite event.  Idempotent: replays change nothing."""
        kind, rid = body.get("kind"), body.get("id")
        s.version += 1
        if kind == "extend":
            self._set_expiry(s, body.get("expires_in_s"))
            if s.expires is not None:
                self.log(s, "extended", remaining_s=max(0, int(s.expires - self.clock())))
            return
        if kind == "approver_register":
            h, admin, auto = body.get("auth_hash"), body.get("admin"), body.get("auto_max_s")
            if (s.approver_hash is None and isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)):
                s.approver_hash = h
                s.remote_admin = admin is True
                s.auto_max_s = auto if isinstance(auto, int) and not isinstance(auto, bool) and 0 <= auto <= 86400 else 0
                self.log(s, "approver_register", admin=s.remote_admin)
            return
        if kind == "remote_rejected":
            note = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "type": _clip(body.get("message_type"), 20), "target": _clip(body.get("target"), 64) or None,
                    "reason": _clip(body.get("reason"))}
            s.notices = (s.notices + [note])[-20:]
            self.log(s, "remote_rejected", **{k: v for k, v in note.items() if k != "ts"})
            return
        req = s.requests.get(rid) if isinstance(rid, str) else None
        if req is None or req.finished:
            return
        if kind == "pending":
            if req.status == "queued":
                req.status = "pending"
                d, dig = body.get("display"), body.get("digest")
                if (s.approver_hash and isinstance(d, str) and isinstance(dig, str)
                        and hashlib.sha256(d.encode("utf-8", "surrogatepass")).hexdigest() == dig):
                    req.display, req.digest, req.remote_ok = d, dig, body.get("remote_ok") is True
                    if self.on_pending:
                        self.on_pending(s, req)
        elif kind == "approved":
            req.status = "running"
            by = _clip(body.get("by"), 30)
            req.decided_by = req.decided_by or by or "user"
            if by in ("user", "phone"):         # only a human approval resets the inactivity timeout
                self._set_expiry(s, body.get("expires_in_s"))
            self.log(s, "decision", id=rid, decision="allow", by=req.decided_by)
        elif kind == "denied":
            req.status, req.decided_by = "denied", _clip(body.get("by"), 30) or "user"
            req.deny_reason = _clip(body.get("reason")) or "denied"
            self.log(s, "decision", id=rid, decision="deny", by=req.decided_by, reason=req.deny_reason)
        elif kind == "output":
            key = (body.get("stream"), body.get("n"))
            if key in req.seen or key[0] not in ("stdout", "stderr"):
                return
            req.seen.add(key)
            try:
                data = base64.b64decode(body.get("data_b64", ""), validate=True)
            except Exception:
                return
            buf = req.stdout if key[0] == "stdout" else req.stderr
            if len(req.stdout) + len(req.stderr) + len(data) <= OUTPUT_CAP + 64 * 1024:
                buf.extend(data)
            else:
                req.truncated = True
        elif kind == "exit":
            req.exit_code = body.get("code") if isinstance(body.get("code"), int) else None
            req.signal = _clip(body.get("signal"), 20) or None
            req.total_bytes = int(body.get("total_bytes") or 0)
            req.truncated = req.truncated or bool(body.get("truncated"))
            req.timed_out = bool(body.get("timed_out"))
            req.duration_s = body.get("duration_s")
            req.status = "cancelled" if body.get("cancelled") else "timeout" if req.timed_out else "done"
            self._finish_log(s, req)
        elif kind == "result":
            req.result = {k: v for k, v in body.items() if k not in ("v", "id", "kind")}
            req.status = "done"
            self._finish_log(s, req)
        elif kind == "error":
            req.error = _clip(body.get("message"), 400) or "error"
            req.status = "cancelled" if body.get("cancelled") else "error"
            self._finish_log(s, req)
        if req.finished and s.inflight == rid:
            s.inflight = None

    def _set_expiry(self, s: Session, secs):
        """Set the inactivity deadline from the satellite; the hard cap (max lifetime) always applies."""
        if isinstance(secs, int) and not isinstance(secs, bool) and secs >= 0 and s.expires is not None:
            s.expires = self.clock() + secs
            if s.hard_end is not None:
                s.expires = min(s.expires, s.hard_end)

    def pending_for_approver(self, s: Session) -> List[dict]:
        return [{"id": r.id, "type": r.type, "display": r.display, "digest": r.digest, "remote_ok": r.remote_ok}
                for r in s.requests.values() if r.status == "pending" and r.display is not None]

    def _finish_log(self, s: Session, req: Req):
        self.log(s, "result", id=req.id, status=req.status, exit_code=req.exit_code, signal=req.signal,
                 bytes=req.total_bytes or len(req.stdout) + len(req.stderr), duration_s=req.duration_s,
                 error=req.error)


class Busy(Exception):
    def __init__(self, rid):
        Exception.__init__(self, "busy")
        self.rid = rid
