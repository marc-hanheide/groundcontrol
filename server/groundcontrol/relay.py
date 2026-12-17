"""HTTP relay routes (docs/protocol.md section 5): pair, poll, event, bye and the satellite download."""
import hashlib
import json
import re
from pathlib import Path
from typing import Callable

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

from . import crypto
from .hub import MAX_BODY, NAME_RE, Hub

CHANNEL = {"/v1/poll": "poll", "/v1/event": "event", "/v1/bye": "event"}


def _json(status: int, obj: dict) -> Response:
    return Response(json.dumps(obj), status_code=status, media_type="application/json")


def _err(status: int, code: str, message: str) -> Response:
    return _json(status, {"error": code, "message": message})


class Relay:
    def __init__(self, hub: Hub, poll_wait: float = 25.0, satellite_file: Path = None):
        self.hub = hub
        self.poll_wait = poll_wait
        self.satellite_file = satellite_file

    # -- authentication -------------------------------------------------------------------------

    async def _authenticate(self, request: Request, api_path: str):
        """Return (session, seq, parsed_json, None) or (None, None, None, error_response)."""
        body = await request.body()
        if len(body) > MAX_BODY:
            return None, None, None, _err(413, "too_large", "body exceeds 256 KB")
        sid = request.headers.get("x-gc-session", "")
        s = self.hub.by_id.get(sid)
        if s is None:
            return None, None, None, _err(404, "unknown_session", "unknown session")
        self.hub.refresh(s)
        if s.ended:
            return None, None, None, _err(410, "gone", "the session has ended: " + (s.end_reason or ""))
        try:
            seq = int(request.headers.get("x-gc-seq", ""))
        except ValueError:
            return None, None, None, _err(400, "bad_request", "missing or bad X-GC-Seq")
        want = crypto.message_mac(s.k_in, sid, seq, "POST " + api_path, body)
        if not crypto.macs_equal(want, request.headers.get("x-gc-mac", "")):
            return None, None, None, _err(401, "bad_mac", "bad MAC")
        chan = CHANNEL[api_path]
        digest = hashlib.sha256(body).digest()
        last = s.last_seq[chan]
        if seq == last + 1:
            s.last_seq[chan], s.last_hash[chan] = seq, digest
        elif seq == last and s.last_hash.get(chan) == digest:
            pass    # a retry: handlers are idempotent, so simply answer again
        else:
            return None, None, None, _err(409, "bad_sequence", "unexpected sequence number")
        try:
            data = json.loads(body.decode() or "{}")
            if not isinstance(data, dict) or data.get("v") != 1:
                raise ValueError
        except ValueError:
            return None, None, None, _err(400, "bad_request", "malformed JSON or unsupported v")
        return s, seq, data, None

    def _signed(self, s, seq: int, status: int, api_path: str, obj=None) -> Response:
        body = b"" if obj is None else json.dumps(obj).encode()
        mac = crypto.message_mac(s.k_out, s.id, seq, "%d %s" % (status, api_path), body)
        headers = {"X-GC-Session": s.id, "X-GC-Seq": str(seq), "X-GC-Mac": mac}
        return Response(body, status_code=status, headers=headers, media_type="application/json")

    # -- routes ---------------------------------------------------------------------------------

    async def _pairing_request(self, request: Request):
        body = await request.body()
        if len(body) > MAX_BODY:
            return None, None, _err(413, "too_large", "body exceeds 256 KB")
        try:
            data = json.loads(body.decode() or "{}")
            name, registration_id = data["name"], data["registration_id"]
            if (data.get("v") != 1 or not isinstance(name, str) or not NAME_RE.fullmatch(name)
                    or not isinstance(registration_id, str)
                    or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", registration_id)):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return None, None, _err(400, "bad_request", "malformed pairing request or unsupported v")
        return name, registration_id, None

    async def register_pairing(self, request: Request) -> Response:
        name, registration_id, err = await self._pairing_request(request)
        if err:
            return err
        status, result = self.hub.register_pairing(name, registration_id)
        return _json(status, result)

    async def cancel_pairing(self, request: Request) -> Response:
        name, registration_id, err = await self._pairing_request(request)
        if err:
            return err
        status, result = self.hub.cancel_pairing(name, registration_id)
        return _json(status, result)

    async def pair(self, request: Request) -> Response:
        body = await request.body()
        if len(body) > MAX_BODY:
            return _err(413, "too_large", "body exceeds 256 KB")
        try:
            d = json.loads(body.decode() or "{}")
            name, registration_id, cnonce, proof = d["name"], d["registration_id"], d["cnonce"], d["proof"]
            if (d.get("v") != 1 or not isinstance(name, str) or not NAME_RE.match(name)
                    or not isinstance(registration_id, str)
                    or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", registration_id)
                    or not isinstance(cnonce, str) or not 8 <= len(cnonce) <= 64 or not isinstance(proof, str)):
                raise ValueError
            info = d.get("info") if isinstance(d.get("info"), dict) else {}
        except (ValueError, KeyError, TypeError):
            return _err(400, "bad_request", "malformed pairing request or unsupported v")
        status, obj = await self.hub.complete_pairing(name, registration_id, cnonce, proof, info)
        return _json(status, obj)

    async def poll(self, request: Request) -> Response:
        api = "/v1/poll"
        s, seq, data, err = await self._authenticate(request, api)
        if err:
            return err
        ack = data.get("ack")
        ack = ack if isinstance(ack, int) else 0
        hub = self.hub
        s.last_poll = hub.clock()
        deadline = hub.clock() + self.poll_wait
        while True:
            s.outbox[:] = [m for m in s.outbox if m["mseq"] > ack]     # acknowledged messages are dropped
            hub.refresh(s)
            if s.ended:
                return _err(410, "gone", "the session has ended: " + (s.end_reason or ""))
            if s.outbox:
                return self._signed(s, seq, 200, api, {"v": 1, "messages": list(s.outbox)})
            left = deadline - hub.clock()
            if left <= 0:
                return self._signed(s, seq, 204, api)
            await hub.wait_change(min(left, 1.0))
            s.last_poll = hub.clock()

    async def event(self, request: Request) -> Response:
        api = "/v1/event"
        s, seq, data, err = await self._authenticate(request, api)
        if err:
            return err
        self.hub.apply_event(s, data)
        await self.hub.notify()
        return self._signed(s, seq, 200, api, {"v": 1})

    async def bye(self, request: Request) -> Response:
        api = "/v1/bye"
        s, seq, data, err = await self._authenticate(request, api)
        if err:
            return err
        self.hub.end(s, "ended by the satellite: " + crypto.sanitise_reason(data.get("reason", ""), 100))
        await self.hub.notify()
        return self._signed(s, seq, 200, api, {"v": 1})

    def _file(self):
        f = self.satellite_file
        if f is None or not f.is_file():
            return None
        return f.read_bytes()

    async def satellite_py(self, request: Request) -> Response:
        data = self._file()
        if data is None:
            return _err(404, "not_found", "satellite.py is not available on this server")
        return Response(data, media_type="text/x-python; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="satellite.py"'})

    async def satellite_sha(self, request: Request) -> Response:
        data = self._file()
        if data is None:
            return _err(404, "not_found", "satellite.py is not available on this server")
        return PlainTextResponse("%s  satellite.py\n" % hashlib.sha256(data).hexdigest())

    def sha256(self):
        data = self._file()
        return hashlib.sha256(data).hexdigest() if data else None
