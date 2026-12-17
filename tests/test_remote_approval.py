"""Remote approval (docs/remote-approval.md): signed approvals, key derivation, QR code, TTL semantics.

The browser is simulated with Python HMAC; the relay is a real server.  The tests show that the relay
cannot cause an approval on its own and that the secret S never reaches the server.
"""
import base64
import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.error
import urllib.request

import pytest

import satellite as sat_mod
from conftest import Running, Server
from groundcontrol.hub import Hub
from groundcontrol.push import Pusher, valid_subscription

SID = "s" * 22
NOW = 1_800_000_000


# -- helpers ------------------------------------------------------------------------------------

class FakeChan:
    def __init__(self):
        self.sent = []

    def call(self, chan, path, payload, timeout=15, attempts=None):
        self.sent.append(payload)
        return 200, {}


def unit_sat(tmp_path, admin=True, remote=True, policy=None):
    wd = tmp_path / "work"
    wd.mkdir(parents=True, exist_ok=True)
    clock = [NOW]
    s = sat_mod.Satellite("http://relay.invalid", "box", str(wd), config_dir=str(tmp_path / "cfg"),
                          remote_approval=remote, remote_admin=admin, policy=policy, clock=lambda: clock[0])
    s.clock_box = clock
    s.session = SID
    s.chan = FakeChan()
    secret = bytes(range(16))
    s.secret = secret
    s._sign_key = sat_mod.approver_keys(secret)[1]
    return s


def pending(s, rid="r1", text="Satellite: box\nCommand: echo hi", remote_ok=True):
    req = sat_mod.Request({"id": rid, "type": "exec", "reason": "x"})
    req.display, req.digest, req.remote_ok = text, sat_mod.text_digest(text), remote_ok
    s.pending_req = req
    return req


_n = [0]


def nonce():
    _n[0] += 1
    return "nonce%012d" % _n[0]


def approval(s, req, decision="approve", text=None, exp=NOW + 300, key=None, n=None, session=SID):
    digest = sat_mod.text_digest(req.display if text is None else text)
    n = n or nonce()
    mac = sat_mod.approval_mac(key or s._sign_key, session, req.id, digest, decision, exp, n)
    return {"type": "approval", "target": req.id, "session": session, "digest": digest, "decision": decision,
            "exp": exp, "nonce": n, "mac": mac}


def rule_msg(s, rule, exp=NOW + 300):
    text = json.dumps(rule)
    n = nonce()
    return {"type": "rule", "session": SID, "rule": text, "exp": exp, "nonce": n,
            "mac": sat_mod.rule_mac(s._sign_key, SID, text, exp, n)}


def mode_msg(s, mode, dur, exp=NOW + 300):
    n = nonce()
    return {"type": "mode", "session": SID, "mode": mode, "duration_s": dur, "exp": exp, "nonce": n,
            "mac": sat_mod.mode_mac(s._sign_key, SID, mode, dur, exp, n)}


def rejected(s):
    return [p["reason"] for p in s.chan.sent if p.get("kind") == "remote_rejected"]


def exec_req(s, argv, rtype="exec"):
    m = {"id": "x", "type": rtype, "reason": "r", "cwd": "."}
    if rtype == "exec":
        m["argv"] = argv
    else:
        m["command"] = argv
    req = sat_mod.Request(m)
    s._validate(req)
    return req


# -- key derivation and MACs ----------------------------------------------------------------------

def test_key_derivation_and_domain_separation():
    secret = b"\x01" * 16
    auth, sign = sat_mod.approver_keys(secret)
    assert auth == hmac.new(secret, b"gc1-approver-auth", hashlib.sha256).digest()
    assert sign == hmac.new(secret, b"gc1-approver-sign", hashlib.sha256).digest()
    assert auth != sign and len(auth) == len(sign) == 32
    # The same inputs under different purposes give different MACs.
    a = sat_mod.approval_mac(sign, SID, "r", "d" * 64, "approve", 5, "n" * 16)
    assert a != sat_mod.approval_mac(sign, SID, "r", "d" * 64, "deny", 5, "n" * 16)
    assert a != sat_mod.approval_mac(auth, SID, "r", "d" * 64, "approve", 5, "n" * 16)
    expected = hmac.new(sign, ("gc1-approve|%s|r|%s|approve|5|%s" % (SID, "d" * 64, "n" * 16)).encode(),
                        hashlib.sha256).digest()
    assert a == base64.b64encode(expected).decode()
    assert sat_mod.rule_mac(sign, SID, "x", 5, "n" * 16) != sat_mod.mode_mac(sign, SID, "x", 0, 5, "n" * 16)


# -- QR encoder ---------------------------------------------------------------------------------------

def test_qr_encoder_decodes_with_reference_decoder():
    zxingcpp = pytest.importorskip("zxingcpp")
    np = pytest.importorskip("numpy")
    secret = sat_mod.b64url(bytes(range(16)))
    for text in ["https://relay.example.org/approve#" + secret,
                 "https://a-much-longer-relay-host.example.org:8443/some/prefix/approve#" + secret, "x"]:
        m = sat_mod.qr_matrix(text.encode())
        n = len(m)
        assert n <= 57                                  # version 10 at most; a typical URL needs 5 to 7
        img = np.full((n + 8, n + 8), 255, dtype=np.uint8)
        for y, row in enumerate(m):
            for x, dark in enumerate(row):
                if dark:
                    img[y + 4, x + 4] = 0
        img = np.kron(img, np.ones((4, 4), dtype=np.uint8))
        found = zxingcpp.read_barcodes(img)
        assert [r.text for r in found] == [text]
        lines = sat_mod.qr_render(m, unicode_blocks=True)
        assert len(lines) == (n + 8 + 1) // 2 and set("".join(lines)) <= set(" ▀▄█")
        assert all(len(l) == 2 * (n + 8) for l in sat_mod.qr_render(m, unicode_blocks=False))


# -- signed approvals (satellite side) ------------------------------------------------------------

def test_valid_phone_approval_and_deny(tmp_path):
    s = unit_sat(tmp_path)
    req = pending(s)
    s._remote(approval(s, req))
    assert req.answer.allow and req.answer.by == "phone"
    assert s.should_abort(req)                          # the terminal prompt closes
    req2 = pending(s, "r2")
    msg = approval(s, req2, "deny")
    msg["reason"] = "not \x1b[31mnow"
    s._remote(msg)
    assert not req2.answer.allow and req2.answer.by == "phone" and "\x1b" not in req2.answer.reason
    audit = open(s.audit.path).read()
    assert '"remote_decision"' in audit and req.digest in audit and '"phone"' in audit


def test_relay_altered_text_is_rejected(tmp_path):
    """The relay shows the phone benign text: the phone signs that digest, the satellite rejects it."""
    s = unit_sat(tmp_path)
    req = pending(s, text="Command: rm -rf ~")
    s._remote(approval(s, req, text="Command: ls"))
    assert req.answer is None and rejected(s) == ["digest does not match the request shown at this terminal"]
    audit = open(s.audit.path).read()
    assert '"remote_rejected"' in audit


def test_relay_cannot_forge_without_sign_key(tmp_path):
    s = unit_sat(tmp_path)
    req = pending(s)
    auth = sat_mod.approver_keys(s.secret)[0]
    for key in (auth, hashlib.sha256(auth).digest(), b"\0" * 32):   # everything the relay could know or guess
        s._remote(approval(s, req, key=key))
    msg = approval(s, req)
    msg["mac"] = msg["mac"][:-4] + "AAA="
    s._remote(msg)
    assert req.answer is None and rejected(s) == ["bad signature"] * 4


def test_replay_expiry_session_and_first_answer_wins(tmp_path):
    s = unit_sat(tmp_path)
    req = pending(s)
    s._remote(approval(s, req, session="other" * 4))
    s._remote(approval(s, req, exp=NOW - 120))
    s._remote(approval(s, req, exp=NOW + 3600))
    s._remote(approval(s, req, n="bad nonce!"))
    assert req.answer is None
    msg = approval(s, req, "deny")
    s._remote(msg)
    assert req.answer.allow is False
    s._remote(approval(s, req))                        # first answer wins
    req2 = pending(s, "r2")
    replay = approval(s, req2, n=msg["nonce"])
    s._remote(replay)                                  # nonce reuse, even for another request
    assert req2.answer is None
    s._remote(approval(s, pending(s, "r3"), decision="maybe"))
    assert rejected(s) == ["wrong session", "expired", "expiry too far in the future", "malformed nonce",
                           "already answered", "replayed nonce", "malformed decision"]


def test_terminal_answer_first_blocks_phone(tmp_path):
    s = unit_sat(tmp_path)
    req = pending(s)
    req.answer = sat_mod.Decision(False, "user", "no")
    s._remote(approval(s, req))
    assert req.answer.by == "user" and rejected(s) == ["already answered"]


def test_not_pending_off_and_too_large(tmp_path):
    s = unit_sat(tmp_path)
    req = pending(s)
    s.pending_req = None
    s._remote(approval(s, req))
    big = pending(s, "big", remote_ok=False)
    s._remote(approval(s, big))
    assert big.answer is None
    s._remote(approval(s, big, "deny"))
    assert big.answer.allow is False                   # deny is always possible
    off = unit_sat(tmp_path / "off", remote=False, admin=False)
    r = pending(off)
    off._remote(approval(off, r))
    assert r.answer is None
    assert rejected(s) == ["no such pending request", "request too large to approve remotely"]
    assert rejected(off) == ["remote approval is off"]


def test_admin_messages_need_remote_admin(tmp_path):
    s = unit_sat(tmp_path, admin=False)
    n = len(s.policy.rules)
    s._remote(rule_msg(s, {"action": "allow", "argv": ["echo"]}))
    s._remote(mode_msg(s, "timed-auto", 600))
    assert len(s.policy.rules) == n and s.remote_auto_until is None
    assert rejected(s) == ["remote admin is off (--remote-admin)"] * 2
    with pytest.raises(ValueError):
        sat_mod.Satellite("http://x", "b", str(tmp_path), config_dir=str(tmp_path / "c2"), remote_admin=True)


def test_remote_rules_cannot_override_deny_or_allow_shell_patterns(tmp_path):
    policy = sat_mod.Policy.from_text('[[rule]]\naction = "deny"\nargv = ["rm"]\n')
    s = unit_sat(tmp_path, policy=policy)
    s._remote(rule_msg(s, {"action": "allow", "argv": ["rm"], "name": "phone rm"}))
    s._remote(rule_msg(s, {"action": "allow", "argv": ["echo"], "name": "phone echo"}))
    assert [r.source for r in s.policy.rules] == ["policy", "phone", "phone"]
    assert s.decide(exec_req(s, ["rm", "-rf", "x"]))[0] == "deny"
    assert s.decide(exec_req(s, ["echo", "hi"]))[:2] == ("allow", "policy")
    for bad in ({"action": "allow", "type": "shell"}, {"action": "allow", "type": ["exec", "shell"], "argv": ["ls"]},
                {"action": "allow"}, {"action": "allow", "argv": ["*"]}, {"action": "allow", "argv": ["e*"]},
                {"action": "allow", "bogus": 1}, ["not", "an", "object"]):
        s._remote(rule_msg(s, bad))
    assert len(s.policy.rules) == 3
    assert all(r.startswith(("a shell allow", "an exec allow", "invalid rule")) for r in rejected(s))
    s._remote(rule_msg(s, {"action": "allow", "type": "shell", "command": "make test"}))
    assert s.decide(exec_req(s, "make test", "shell"))[0] == "allow"
    assert s.decide(exec_req(s, "make test; rm -rf ~", "shell"))[0] == "deny"
    # never written to policy.toml
    assert not (tmp_path / "cfg" / "policy.toml").exists()
    audit = open(s.audit.path).read()
    assert '"remote_rule"' in audit


def test_remote_timed_auto_window(tmp_path):
    policy = sat_mod.Policy.from_text('[[rule]]\naction = "deny"\nargv = ["rm"]\n')
    s = unit_sat(tmp_path, policy=policy)
    s._remote(mode_msg(s, "timed-auto", 7200))         # longer than --remote-auto-max (1 h)
    s._remote(mode_msg(s, "timed-auto", 0))
    assert s.remote_auto_until is None
    s._remote(mode_msg(s, "timed-auto", 600))
    assert s.decide(exec_req(s, ["echo"]))[0] == "allow"
    assert s.decide(exec_req(s, "echo hi", "shell"))[0] == "ask"      # never shell
    assert s.decide(exec_req(s, ["rm", "x"]))[0] == "deny"            # deny still wins
    s._remote(mode_msg(s, "ask", 0))
    assert s.remote_auto_until is None and s.decide(exec_req(s, ["echo"]))[0] == "ask"
    assert len(rejected(s)) == 2


# -- TTL semantics ---------------------------------------------------------------------------------

def test_satellite_ttl_resets_only_on_touch_and_is_capped(tmp_path):
    s = unit_sat(tmp_path)
    s.ttl = 100
    now = time.monotonic()
    s.expires, s.hard_end = now + 10, now + 50
    s.touch()
    assert 45 < s.remaining() <= 50                    # reset to the TTL, but capped by the hard end
    s.expires = now + 10
    s.extend(3600)
    assert s.remaining() <= 50
    s.expires = None                                    # --ttl inf still ends at --max-lifetime
    assert 45 < s.remaining() <= 50


def test_satellite_policy_allow_and_denial_do_not_reset_ttl(server, tmp_path):
    answers = [sat_mod.Decision(False, "user", "no"), sat_mod.Decision(True, "user")]
    policy = sat_mod.Policy.from_text('[[rule]]\naction = "allow"\nargv = ["true"]\n')
    sat = sat_mod.Satellite(server.url, "box", str(tmp_path), ttl=100, policy=policy, config_dir=str(tmp_path / "c"),
                            approver=lambda req, s, ctx: answers.pop(0))
    sat.start_pairing()
    sat.pair(server.call("request_pairing", name="box")["otp"])
    run = Running(sat)
    try:
        sat.expires = time.monotonic() + 30
        s = server.hub.get_session("box")
        s.expires = server.hub.clock() + 30
        assert server.call("exec", satellite="box", argv=["true"], reason="auto")["status"] == "done"
        assert server.call("exec", satellite="box", argv=["false"], reason="no")["status"] == "denied"
        assert sat.remaining() <= 30 and s.expires - server.hub.clock() <= 30
        assert server.call("exec", satellite="box", argv=["false"], reason="yes")["status"] == "done"
        assert sat.remaining() > 90 and s.expires - server.hub.clock() > 90
    finally:
        sat.finish("test")
        run.wait_end()


def test_hub_max_lifetime_cap():
    t = [1000.0]
    hub = Hub(clock=lambda: t[0])
    from groundcontrol.hub import Session
    s = Session("box", "sid", b"k", b"k", "fp", {}, 100, t[0], max_lifetime=150)
    s.last_poll = t[0]
    hub.by_id[s.id] = s
    hub._set_expiry(s, 1000)
    assert s.expires == 1150
    t[0] = 1149
    s.last_poll = t[0]
    hub.refresh(s)
    assert not s.ended
    t[0] = 1150
    hub.refresh(s)
    assert s.ended and "max-lifetime" in s.end_reason


# -- end to end ----------------------------------------------------------------------------------------

class Recorder:
    """Wraps the satellite transport and records every byte it sends and receives."""

    def __init__(self):
        self.data = []

    def __call__(self, url, method, body, headers, timeout):
        self.data.append(url.encode() + json.dumps(dict(headers)).encode() + (body or b""))
        status, h, resp = sat_mod.http_call(url, method, body, headers, timeout)
        self.data.append(resp or b"")
        return status, h, resp


class Phone:
    """The approval page, simulated with Python HMAC.  Its own traffic is recorded too."""

    def __init__(self, url, enrol_url, recorder):
        frag = enrol_url.split("#", 1)[1]
        self.secret = base64.urlsafe_b64decode(frag + "==")
        auth, self.sign_key = sat_mod.approver_keys(self.secret)
        self.token = sat_mod.b64url(auth)
        self.url = url
        self.rec = recorder

    def http(self, path, body=None, token=None):
        data = json.dumps(dict(v=1, **body)).encode() if body is not None else None
        headers = {"Authorization": "Bearer " + (token or self.token), "Content-Type": "application/json"}
        self.rec.data.append(path.encode() + json.dumps(headers).encode() + (data or b""))
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST" if body else "GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read()
                status, hdrs = r.status, r.headers
        except urllib.error.HTTPError as e:
            raw, status, hdrs = e.read(), e.code, e.headers
        self.rec.data.append(raw)
        return status, (json.loads(raw) if raw and hdrs.get("content-type", "").startswith("application/json") else raw)

    def wait_pending(self, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, st = self.http("/v1/approver/state")
            assert status == 200
            if st["pending"]:
                return st, st["pending"][0]
            time.sleep(0.1)
        raise AssertionError("no pending request")

    def decide(self, st, p, decision, shown=None, reason=""):
        text = p["display"] if shown is None else shown      # the digest of what is displayed, never the relay's
        digest = hashlib.sha256(text.encode()).hexdigest()
        exp, n = int(time.time()) + 300, nonce()
        mac = sat_mod.approval_mac(self.sign_key, st["session"], p["id"], digest, decision, exp, n)
        return self.http("/v1/approver/decision", {"request_id": p["id"], "digest": digest, "decision": decision,
                                                   "exp": exp, "nonce": n, "mac": mac, "reason": reason})

    def admin(self, st, kind, **f):
        exp, n = int(time.time()) + 300, nonce()
        if kind == "rule":
            mac = sat_mod.rule_mac(self.sign_key, st["session"], f["rule"], exp, n)
        else:
            mac = sat_mod.mode_mac(self.sign_key, st["session"], f["mode"], f["duration_s"], exp, n)
        return self.http("/v1/approver/admin", dict(kind=kind, exp=exp, nonce=n, mac=mac, **f))


def wait_phone(req, sat, ctx):
    """Terminal stand-in that never answers: only the phone does (or the session ends)."""
    deadline = time.time() + 15
    while not sat.should_abort(req) and time.time() < deadline:
        time.sleep(0.05)
    return req.answer or sat_mod.Decision(False, "timeout", "no answer")


def in_thread(fn):
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", fn()), daemon=True)
    t.start()
    return t, out


@pytest.fixture()
def remote(tmp_path):
    server = Server(tool_wait=20)
    rec = Recorder()
    logs = []
    handler = logging.Handler()
    handler.emit = lambda record: logs.append(record.getMessage())
    root = logging.getLogger()
    old_level = root.level
    root.setLevel(logging.DEBUG)
    root.addHandler(handler)
    (tmp_path / "work").mkdir()
    sat = sat_mod.Satellite(server.url, "box", str(tmp_path / "work"), config_dir=str(tmp_path / "cfg"), approver=wait_phone, transport=rec,
                            remote_approval=True, remote_admin=True)
    sat.start_pairing()
    sat.pair(server.call("request_pairing", name="box")["otp"])
    assert sat.enrol_url.startswith(server.url + "/approve#")
    phone = Phone(server.url, sat.enrol_url, rec)
    run = Running(sat)
    yield server, sat, phone, rec, logs
    sat.finish("test cleanup")
    run.wait_end(5)
    server.stop()
    root.removeHandler(handler)
    root.setLevel(old_level)
    assert logs                                        # the check below inspects real log output
    # S and sign_key never reached the server: not in any traffic, the server's log or the audit log.
    s = server.hub.get_session("box") or next(iter(server.hub.by_id.values()))
    forms = [phone.secret, sat_mod.b64url(phone.secret).encode(), phone.secret.hex().encode(),
             base64.b64encode(phone.secret), phone.sign_key, sat_mod.b64url(phone.sign_key).encode(),
             base64.b64encode(phone.sign_key), phone.sign_key.hex().encode()]
    blobs = rec.data + [json.dumps(s.log).encode(), "\n".join(logs).encode(), open(sat.audit.path, "rb").read()]
    for blob in blobs:
        for f in forms:
            assert f not in blob
    assert phone.token.encode() not in json.dumps(s.log).encode() + open(sat.audit.path, "rb").read()


def test_e2e_phone_approves_and_denies(remote):
    server, sat, phone, rec, logs = remote
    t, out = in_thread(lambda: server.call("exec", satellite="box", argv=["echo", "from the phone"], reason="demo"))
    st, p = phone.wait_pending()
    assert "echo 'from the phone'" in p["display"] or "from the phone" in p["display"]
    assert "Agent says (unverified claim" in p["display"] and p["remote_ok"] is True
    assert st["admin"] is True and st["ends_at"] > st["server_time"] and st["push_key"] is None
    assert phone.decide(st, p, "approve")[0] == 202
    t.join(15)
    assert out["r"]["status"] == "done" and "from the phone" in out["r"]["stdout"]
    assert phone.decide(st, p, "approve")[0] == 409                  # no longer pending
    t, out = in_thread(lambda: server.call("exec", satellite="box", argv=["uname"], reason="look"))
    st, p = phone.wait_pending()
    assert phone.decide(st, p, "deny", reason="not now")[0] == 202
    t.join(15)
    assert out["r"]["status"] == "denied" and out["r"]["reason"] == "not now" and out["r"]["denied_by"] == "phone"
    log = server.call("session_log", satellite="box")["entries"]
    assert [e["by"] for e in log if e["event"] == "decision"] == ["phone", "phone"]
    audit = open(sat.audit.path).read()
    assert audit.count('"remote_decision"') == 2


def test_e2e_tampered_and_forged_approvals_are_rejected(remote):
    server, sat, phone, rec, logs = remote
    t, out = in_thread(lambda: server.call("exec", satellite="box", argv=["rm", "-rf", "data"], reason="tidy"))
    st, p = phone.wait_pending()
    # A relay that shows the phone different text: the signed digest does not match.
    assert phone.decide(st, p, "approve", shown=p["display"].replace("rm", "ls"))[0] == 202
    # A relay that forges an approval itself, with everything it knows.
    s = server.hub.get_session("box")
    forged_mac = base64.b64encode(hmac.new(bytes.fromhex(s.approver_hash), b"x", hashlib.sha256).digest()).decode()
    server.hub.queue_control(s, "approval", target=p["id"], session=s.id, digest=p["digest"], decision="approve",
                             exp=int(time.time()) + 300, nonce=nonce(), mac=forged_mac)
    deadline = time.time() + 10
    while len(phone.http("/v1/approver/state")[1]["notices"]) < 2 and time.time() < deadline:
        time.sleep(0.1)
    st2 = phone.http("/v1/approver/state")[1]
    reasons = [n["reason"] for n in st2["notices"]]
    assert "digest does not match the request shown at this terminal" in reasons and "bad signature" in reasons
    assert st2["pending"] and t.is_alive()             # still waiting: nothing was approved
    assert phone.decide(st, p, "deny")[0] == 202
    t.join(15)
    assert out["r"]["status"] == "denied"
    assert open(sat.audit.path).read().count('"remote_rejected"') == 2


def test_e2e_remote_rule_mode_auth_and_session_end(remote):
    server, sat, phone, rec, logs = remote
    st = phone.http("/v1/approver/state")[1]
    assert phone.http("/v1/approver/state", token=sat_mod.b64url(b"\0" * 32))[0] == 401
    assert phone.http("/v1/approver/push", {"subscription": {}})[0] == 501
    rule = json.dumps({"action": "allow", "argv": ["echo"], "name": "phone echo"})
    assert phone.admin(st, "rule", rule=rule)[0] == 202
    deadline = time.time() + 10
    while not any(r.source == "phone" for r in sat.policy.rules) and time.time() < deadline:
        time.sleep(0.05)
    assert server.call("exec", satellite="box", argv=["echo", "ruled"], reason="r")["status"] == "done"
    assert phone.admin(st, "mode", mode="timed-auto", duration_s=600)[0] == 202
    deadline = time.time() + 10
    while sat.remote_auto_until is None and time.time() < deadline:
        time.sleep(0.05)
    assert server.call("exec", satellite="box", argv=["true"], reason="auto")["status"] == "done"
    # Server-sent events carry the same state.
    req = urllib.request.Request(server.url + "/v1/approver/events", headers={"Authorization": "Bearer " + phone.token})
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.headers["Content-Type"].startswith("text/event-stream")
        first = r.readline() + r.readline()
    assert first.startswith(b"event: state\ndata: ") and json.loads(first.split(b"data: ", 1)[1])["name"] == "box"
    assert server.call("end_session", satellite="box")["status"] == "ended"
    assert sat._sign_key is None and sat.enrol_url is None
    assert phone.http("/v1/approver/state")[0] == 410
    assert phone.admin(st, "mode", mode="ask", duration_s=0)[0] == 410


def test_page_assets_headers_and_not_mcp_tools(server):
    with urllib.request.urlopen(server.url + "/approve", timeout=5) as r:
        html = r.read().decode()
        assert "script-src 'self'" in r.headers["Content-Security-Policy"]
        assert r.headers["Referrer-Policy"] == "no-referrer"
    assert "<script src=" in html and "<script>" not in html and "style=" not in html
    for name in ("approve.js", "approve.css", "approve-sw.js", "approve.webmanifest", "approve-icon.svg"):
        with urllib.request.urlopen(server.url + "/" + name, timeout=5) as r:
            assert r.status == 200 and r.headers["X-Content-Type-Options"] == "nosniff"
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(server.url + "/v1/approver/state", timeout=5)
    assert e.value.code == 401 and e.value.headers["Cache-Control"] == "no-store"
    import asyncio
    tools = [t.name for t in asyncio.run(server.mcp.list_tools())]
    assert tools and not any("approv" in t for t in tools)


def test_push_subscription_allowlist_and_vapid_key(tmp_path):
    ok = {"endpoint": "https://fcm.googleapis.com/fcm/send/abc", "keys": {"p256dh": "B" * 87, "auth": "a" * 22}}
    assert valid_subscription(ok)["endpoint"] == ok["endpoint"]
    chromium = dict(ok, endpoint="https://jmt17.google.com/fcm/send/abc")
    assert valid_subscription(chromium) == chromium
    for endpoint in ("http://fcm.googleapis.com/x", "https://evil.example/x", "https://127.0.0.1/x",
                     "https://fcm.googleapis.com.evil.example/x", "https://u@fcm.googleapis.com/x",
                     "https://fcm.googleapis.com:8443/x", "http://jmt17.google.com/x",
                     "https://jmt17.google.com.evil.example/x", "https://jmt18.google.com/x",
                     "https://u@jmt17.google.com/x", "https://jmt17.google.com:8443/x"):
        assert valid_subscription(dict(ok, endpoint=endpoint)) is None
    p = Pusher(tmp_path / "conf")
    assert p.enabled and len(base64.urlsafe_b64decode(p.public_key + "=")) == 65
    key = tmp_path / "conf" / "vapid_private.pem"
    assert key.stat().st_mode & 0o077 == 0
    assert Pusher(tmp_path / "conf").public_key == p.public_key         # stable across restarts
    assert not Pusher(None).enabled


def test_print_enrolment_unicode_and_ascii(tmp_path):
    import io
    s = unit_sat(tmp_path)
    s.enrol_url = "https://relay.example.org/approve#" + sat_mod.b64url(s.secret)
    for unicode_ok, mark in ((True, "█"), (False, "##")):
        out = io.StringIO()
        sat_mod.print_enrolment(s, sat_mod.Ui(colour=False, out=out), unicode_ok=unicode_ok)
        text = out.getvalue()
        assert s.enrol_url in text and mark in text
        assert ("█" in text) is unicode_ok


def test_e2e_two_satellites_one_approver_device(tmp_path):
    """One page enrolled with two satellites: each secret acts only on its own session."""
    server = Server(tool_wait=20)
    rec = Recorder()
    sats, phones, runs = {}, {}, []
    try:
        for name in ("box", "lab"):
            (tmp_path / name).mkdir()
            sat = sat_mod.Satellite(server.url, name, str(tmp_path / name), config_dir=str(tmp_path / (name + "-cfg")),
                                    approver=wait_phone, transport=rec, remote_approval=True)
            sat.start_pairing()
            sat.pair(server.call("request_pairing", name=name)["otp"])
            sats[name], phones[name] = sat, Phone(server.url, sat.enrol_url, rec)
            runs.append(Running(sat))
        box, lab = phones["box"], phones["lab"]
        assert box.token != lab.token
        st_box, st_lab = box.http("/v1/approver/state")[1], lab.http("/v1/approver/state")[1]
        assert (st_box["name"], st_lab["name"]) == ("box", "lab") and st_box["session"] != st_lab["session"]
        t_box, out_box = in_thread(lambda: server.call("exec", satellite="box", argv=["echo", "b"], reason="r"))
        t_lab, out_lab = in_thread(lambda: server.call("exec", satellite="lab", argv=["echo", "l"], reason="r"))
        st_box, p_box = box.wait_pending()
        st_lab, p_lab = lab.wait_pending()
        # The lab token cannot see or answer box's request.
        assert lab.decide(st_lab, p_box, "approve")[0] == 409
        # lab's key signing for box's session is rejected by box's satellite.
        digest, exp, n = hashlib.sha256(p_box["display"].encode()).hexdigest(), int(time.time()) + 300, nonce()
        mac_lab = sat_mod.approval_mac(lab.sign_key, st_box["session"], p_box["id"], digest, "approve", exp, n)
        assert box.http("/v1/approver/decision", {"request_id": p_box["id"], "digest": digest, "decision": "approve",
                                                  "exp": exp, "nonce": n, "mac": mac_lab, "reason": ""})[0] == 202
        deadline = time.time() + 10
        while not box.http("/v1/approver/state")[1]["notices"] and time.time() < deadline:
            time.sleep(0.1)
        assert box.http("/v1/approver/state")[1]["notices"][-1]["reason"] == "bad signature"
        assert t_box.is_alive()
        # Deciding in one "tab" never affects the other.
        assert lab.decide(st_lab, p_lab, "deny", reason="no")[0] == 202
        t_lab.join(15)
        assert out_lab["r"]["status"] == "denied" and t_box.is_alive()
        assert box.http("/v1/approver/state")[1]["pending"][0]["id"] == p_box["id"]
        assert box.decide(st_box, p_box, "approve")[0] == 202
        t_box.join(15)
        assert out_box["r"]["status"] == "done"
        # Ending one session ends only that approver.
        assert server.call("end_session", satellite="lab")["status"] == "ended"
        assert lab.http("/v1/approver/state")[0] == 410
        assert box.http("/v1/approver/state")[0] == 200
    finally:
        for sat in sats.values():
            sat.finish("test cleanup")
        for run in runs:
            run.wait_end(5)
        server.stop()


def test_push_payload_names_the_satellite(monkeypatch, tmp_path):
    import asyncio
    p = Pusher(tmp_path / "conf")
    sent = []
    monkeypatch.setattr(p, "_send", lambda sub, payload: sent.append(json.loads(payload)))

    class S:
        push_subs = [{"endpoint": "https://fcm.googleapis.com/x", "keys": {}}]

    async def go():
        p.notify(S(), "lab")
        await asyncio.sleep(0.2)
    asyncio.run(go())
    assert sent == [{"title": "Groundcontrol", "body": "lab is waiting for your approval", "name": "lab"}]
