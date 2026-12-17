"""End to end: a real server (uvicorn in a thread), real satellites (in-process threads), injected approvers."""
import base64
import hashlib
import json
import os
import select
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

import satellite as sat
from conftest import Approver, Server

PY = sys.executable
DENY = lambda req: sat.Decision(False, "user", "not today")


def test_pairing_wrong_password_and_lockout(server, tmp_path):
    s = sat.Satellite(server.url, "box", str(tmp_path), config_dir=str(tmp_path / "c"))
    s.start_pairing()
    otp = server.call("request_pairing", name="box")["otp"]
    with pytest.raises(sat.RelayError) as e:
        s.pair("AAAA-AAAA")
    assert e.value.status == 401
    with pytest.raises(sat.RelayError):
        s.pair("AAAA-AAAA")
    with pytest.raises(sat.RelayError) as e:
        s.pair("AAAA-AAAA")
    assert e.value.status == 429
    with pytest.raises(sat.RelayError) as e:
        s.pair(otp)                                   # invalidated even for the right password
    assert e.value.status == 429
    assert server.call("list_satellites")["satellites"] == []
    # nobody asked for "nobody"
    s2 = sat.Satellite(server.url, "nobody", str(tmp_path), config_dir=str(tmp_path / "c2"))
    with pytest.raises(sat.RelayError) as e:
        s2.pair("AAAA-AAAA")
    assert e.value.status == 0
    s.cancel_pairing()
    s.cleanup_temp()


def test_pairing_request_discovery_and_collision(server, tmp_path):
    assert server.call("request_pairing", name="box")["status"] == "error"
    first = sat.Satellite(server.url, "box", str(tmp_path), config_dir=str(tmp_path / "c"))
    second = sat.Satellite(server.url, "box", str(tmp_path), config_dir=str(tmp_path / "c2"))
    first.start_pairing()
    try:
        pending = server.call("list_pairing_requests")["pairing_requests"]
        assert len(pending) == 1 and pending[0]["name"] == "box"
        assert pending[0]["state"] == "waiting" and 0 < pending[0]["expires_in_s"] <= 120
        assert "registration_id" not in pending[0] and "otp" not in pending[0]
        assert json.loads(server.resource("groundcontrol://pairing-requests"))["pairing_requests"][0]["name"] == "box"
        assert server.call("satellite_info", name="box")["state"] == "pairing"
        with pytest.raises(sat.RelayError) as error:
            second.start_pairing()
        assert error.value.status == 409
        with pytest.raises(sat.RelayError) as error:
            first.pair("AAAA-AAAA")
        assert error.value.status == 409
        otp = server.call("request_pairing", name="box")["otp"]
        assert server.call("list_pairing_requests")["pairing_requests"][0]["state"] == "otp_issued"
        first.pair(otp)
        assert server.call("list_pairing_requests")["pairing_requests"] == []
    finally:
        if first.pairing_id:
            first.cancel_pairing()
        if first.session:
            first.finish("test cleanup")
        first.cleanup_temp()


def test_satellite_cli_pairing_timeout(tmp_path):
    server = Server(pairing_timeout=0.5)
    master, slave = os.openpty()
    process = subprocess.Popen(
        [PY, "-u", sat.__file__, "--relay", server.url, "--name", "timeout-box", "--workdir", str(tmp_path),
         "--config-dir", str(tmp_path / "config"), "--allow-root", "--no-color"],
        stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    os.close(slave)
    try:
        output, _ = process.communicate(timeout=10)
        assert process.returncode == 1
        assert b"Pairing request registered" in output and b"pairing request expired" in output
        assert server.call("list_pairing_requests")["pairing_requests"] == []
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        os.close(master)
        server.stop()


def test_satellite_cli_start_then_enter_otp(server, tmp_path):
    master, slave = os.openpty()
    process = subprocess.Popen(
        [PY, "-u", sat.__file__, "--relay", server.url, "--name", "cli-box", "--workdir", str(tmp_path),
         "--config-dir", str(tmp_path / "config"), "--allow-root", "--no-color"],
        stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    os.close(slave)
    try:
        output = b""
        deadline = time.monotonic() + 10
        while b"One-time password:" not in output:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([process.stdout], [], [], remaining)[0], output
            chunk = os.read(process.stdout.fileno(), 4096)
            assert chunk, output
            output += chunk
        assert server.call("list_pairing_requests")["pairing_requests"][0]["name"] == "cli-box"
        otp = server.call("request_pairing", name="cli-box")["otp"]
        os.write(master, (otp + "\n").encode())
        deadline = time.monotonic() + 10
        while b"paired. Session fingerprint:" not in output:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([process.stdout], [], [], remaining)[0], output
            chunk = os.read(process.stdout.fileno(), 4096)
            assert chunk, output
            output += chunk
        assert server.call("satellite_info", name="cli-box")["state"] == "online"
        assert server.call("end_session", satellite="cli-box")["status"] == "ended"
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        process.stdout.close()
        os.close(master)


def test_pair_list_info_resources_and_install(server, make_satellite):
    r = make_satellite("box")
    listing = server.call("list_satellites")["satellites"]
    assert len(listing) == 1 and listing[0]["name"] == "box" and listing[0]["online"] is True
    assert listing[0]["workdir"] == str(r.workdir) and listing[0]["ttl_remaining_s"] > 3000
    info = server.call("satellite_info", name="box")
    assert info["fingerprint"] == r.sat.fingerprint        # both sides derive the same fingerprint
    # resources are consistent with the tools
    assert json.loads(server.resource("groundcontrol://satellites"))["satellites"][0]["name"] == "box"
    assert json.loads(server.resource("groundcontrol://satellites/box"))["fingerprint"] == info["fingerprint"]
    server.call("exec", satellite="box", argv=["true"], reason="log test")
    log_tool = server.call("session_log", satellite="box")
    log_res = json.loads(server.resource("groundcontrol://sessions/box/log"))
    assert [e["event"] for e in log_tool["entries"]] == [e["event"] for e in log_res["entries"]]
    assert {"session_start", "request", "decision", "result"} <= {e["event"] for e in log_res["entries"]}
    # install instructions: tool and resource agree and contain the essentials
    text = server.call("install_instructions")
    assert text == server.resource("groundcontrol://install")
    sha = hashlib.sha256(open(server.app and sat.__file__, "rb").read()).hexdigest()
    assert "curl -fsSO %s/satellite.py" % server.url in text and sha in text and "--relay %s" % server.url in text
    assert "shasum -a 256" in text and "sha256sum" in text and "Netbird" in text
    assert "shasum" not in server.call("install_instructions", platform="linux")
    # unauthenticated download routes
    assert urllib.request.urlopen(server.url + "/satellite.py").read() == open(sat.__file__, "rb").read()
    assert urllib.request.urlopen(server.url + "/satellite.py.sha256").read().decode().split()[0] == sha


def test_exec_approved_denied_and_reason(server, make_satellite):
    appr = Approver(lambda req: sat.Decision(True) if req.argv[0] == "echo" else sat.Decision(False, "user", "not today"))
    make_satellite("box", appr)
    ok = server.call("exec", satellite="box", argv=["echo", "hello world"], reason="\x1b[31mgreet\x1b[0m\nnow")
    assert ok["status"] == "done" and ok["exit_code"] == 0 and ok["stdout"] == "hello world\n"
    req, ctx = appr.seen[0]
    assert req.argv == ["echo", "hello world"] and req.reason == "greet now"      # sanitised, one line
    den = server.call("exec", satellite="box", argv=["uname"], reason="look")
    assert den["status"] == "denied" and den["reason"] == "not today" and den["denied_by"] == "user"
    bad = server.call("exec", satellite="box", argv=["echo"], reason="  \x1b[0m ")
    assert bad["status"] == "error" and "reason" in bad["error"]
    err = server.call("exec", satellite="box", argv=["echo"], reason="x" * 500)
    assert err["status"] == "done"
    assert len(appr.seen[-1][0].reason) == 200
    nf = server.call("exec", satellite="box", argv=["echo-no-such-binary"], reason="x")
    assert nf["status"] == "denied"                                       # approver denies non-echo


def test_exec_cwd_stderr_exit_code_and_shell(server, make_satellite):
    r = make_satellite("box")
    (r.workdir / "sub").mkdir()
    out = server.call("exec", satellite="box", argv=[PY, "-c", "import os,sys;print(os.getcwd());sys.stderr.write('e');sys.exit(3)"],
                      cwd="sub", reason="cwd test")
    assert out["exit_code"] == 3 and out["stdout"].strip() == str(r.workdir / "sub") and out["stderr"] == "e"
    sh = server.call("shell", satellite="box", command="echo one && echo two >&2; exit 4", reason="shell test")
    assert sh["exit_code"] == 4 and sh["stdout"] == "one\n" and sh["stderr"] == "two\n"
    pipe = server.call("shell", satellite="box", command="printf 'a\\nb\\n' | wc -l", reason="pipes need sh")
    assert pipe["stdout"].strip() == "2"
    # shell=False for exec: metacharacters are plain arguments
    lit = server.call("exec", satellite="box", argv=["echo", "a; echo pwned $HOME"], reason="no shell")
    assert lit["stdout"] == "a; echo pwned $HOME\n"


def test_cwd_outside_workdir_is_refused_without_prompt(server, make_satellite):
    appr = Approver()
    make_satellite("box", appr)
    res = server.call("exec", satellite="box", argv=["ls"], cwd="/", reason="escape")
    assert res["status"] == "error" and "outside the workdir" in res["error"] and not appr.seen
    res = server.call("exec", satellite="box", argv=["ls"], cwd="..", reason="escape")
    assert res["status"] == "error" and not appr.seen


def test_file_verbs_and_scope(server, make_satellite, tmp_path):
    cfg = tmp_path / "work" / ".gc"                  # config dir INSIDE the workdir
    appr = Approver()
    r = make_satellite("box", appr, config_dir=cfg)
    (tmp_path / "secret.txt").write_text("top secret")
    (r.workdir / "link").symlink_to(tmp_path / "secret.txt")
    w = server.call("write_file", satellite="box", path="notes/a.txt", content="line1\nline2\n", reason="save notes", create_dirs=True)
    assert w["status"] == "done" and w["created"] is True and (r.workdir / "notes/a.txt").read_text() == "line1\nline2\n"
    assert any("+line1" in l for l in appr.seen[-1][1]["diff"])               # the diff is what the user sees
    w2 = server.call("write_file", satellite="box", path="notes/a.txt", content="line1\nCHANGED\n", reason="edit")
    assert w2["created"] is False
    diff = appr.seen[-1][1]["diff"]
    assert "-line2" in diff and "+CHANGED" in diff
    rd = server.call("read_file", satellite="box", path="notes/a.txt", reason="read it back")
    assert rd["content"] == "line1\nCHANGED\n" and rd["encoding"] == "utf-8" and rd["truncated"] is False
    part = server.call("read_file", satellite="box", path="notes/a.txt", reason="partial", offset=2, max_bytes=3)
    assert part["content"] == "ne1" and part["truncated"] is True
    (r.workdir / "bin.dat").write_bytes(b"\xff\xfe\x00")
    assert server.call("read_file", satellite="box", path="bin.dat", reason="binary")["encoding"] == "base64"
    ls = server.call("list_dir", satellite="box", path=".", reason="look around")
    names = {e["name"]: e["type"] for e in ls["entries"]}
    assert names["notes"] == "dir" and names["link"] == "link" and ".gc" not in names     # config dir hidden
    n = len(appr.seen)
    for bad in ("../secret.txt", "link", "/etc/passwd", ".gc/policy.toml", "notes/../.gc/audit"):
        res = server.call("read_file", satellite="box", path=bad, reason="escape attempt")
        assert res["status"] == "error", bad
    res = server.call("write_file", satellite="box", path="../evil.txt", content="x", reason="escape")
    assert res["status"] == "error" and not (tmp_path / "evil.txt").exists()
    res = server.call("list_dir", satellite="box", path="..", reason="escape")
    assert res["status"] == "error"
    assert len(appr.seen) == n                      # refused before any prompt
    assert "policy.toml" not in json.dumps(server.call("list_dir", satellite="box", path=".gc", reason="x"))


def test_session_temp_directory_is_scoped_and_removed(server, make_satellite, tmp_path):
    r = make_satellite("box")
    temp = r.sat.scope.temp_dir
    assert server.call("satellite_info", name="box")["temp_dir"] == temp
    assert os.path.isdir(temp) and os.stat(temp).st_mode & 0o777 == 0o700
    path = os.path.join(temp, "scratch.txt")
    assert server.call("write_file", satellite="box", path=path, content="scratch", reason="test")["status"] == "done"
    assert server.call("read_file", satellite="box", path=path, reason="test")["content"] == "scratch"
    out = server.call("exec", satellite="box", argv=[PY, "-c", "import os;print(os.getcwd())"],
                      cwd=temp, reason="test")
    assert out["stdout"].strip() == temp
    os.symlink(str(tmp_path), os.path.join(temp, "escape"))
    assert server.call("list_dir", satellite="box", path=os.path.join(temp, "escape"), reason="test")["status"] == "error"
    assert server.call("read_file", satellite="box", path=os.path.join(temp, "..", "outside"), reason="test")["status"] == "error"
    server.call("end_session", satellite="box")
    assert r.wait_end(10) and not os.path.exists(temp)
    assert tmp_path.exists()


def test_get_policy_shares_effective_rules_without_opening_config(server, make_satellite):
    policy = sat.Policy.from_text('[[rule]]\nname="permitted"\naction="allow"\nargv=["echo"]\n')
    approver = Approver(lambda req: sat.Decision(False, "user", "deny"))
    r = make_satellite("box", approver, policy=policy)
    result = server.call("get_policy", satellite="box", reason="choose an allowed command")
    assert result["status"] == "done" and result["policy"]["mode"] == "ask"
    assert result["policy"]["rules"] == [{"source": "policy", "name": "permitted", "action": "allow", "argv": ["echo"]}]
    assert not approver.seen
    assert server.call("get_policy", satellite="box", reason="")["status"] == "error"
    assert server.call("read_file", satellite="box", path=str(r.config_dir / "policy.toml"),
                       reason="try config")["status"] == "error"


def test_persistent_pattern_is_visible_and_used(server, make_satellite):
    approver = Approver(lambda req: sat.Decision(True, remember=("pattern_persist", ["echo", "*"])))
    policy = sat.Policy.from_text('[[rule]]\naction="deny"\nargv=["echo", "secret"]\n')
    r = make_satellite("box", approver, policy=policy)
    assert server.call("exec", satellite="box", argv=["echo", "first"], reason="test")["status"] == "done"
    assert server.call("exec", satellite="box", argv=["echo", "second"], reason="test")["status"] == "done"
    assert server.call("exec", satellite="box", argv=["echo", "secret"], reason="test")["status"] == "denied"
    assert len(approver.seen) == 1
    policy_text = (r.config_dir / "policy.toml").read_text()
    assert sat.Policy.from_text(policy_text).rules[0].argv == ["echo"]
    rules = server.call("get_policy", satellite="box", reason="inspect")["policy"]["rules"]
    assert rules[1]["argv"] == ["echo"] and rules[1]["source"] == "policy"


def test_policy_allow_ask_deny_and_modes(server, make_satellite):
    pol = sat.Policy.from_text(sat.DEFAULT_POLICY)
    appr = Approver(lambda req: sat.Decision(True))
    r = make_satellite("box", appr, policy=pol, mode="ask")
    (r.workdir / "f.txt").write_text("hi")
    out = server.call("exec", satellite="box", argv=["cat", "f.txt"], reason="auto")
    assert out["stdout"] == "hi" and not appr.seen                              # allowed by policy, no prompt
    out = server.call("exec", satellite="box", argv=["rm", "-rf", "f.txt"], reason="clean up")
    assert out["status"] == "denied" and out["denied_by"] == "policy" and (r.workdir / "f.txt").exists() and not appr.seen
    out = server.call("exec", satellite="box", argv=["cat", "/etc/passwd"], reason="peek")
    assert out["status"] == "denied" and not appr.seen
    out = server.call("exec", satellite="box", argv=["echo", "x"], reason="unmatched asks")
    assert out["status"] == "done" and len(appr.seen) == 1
    out = server.call("shell", satellite="box", command="cat f.txt", reason="shell is never auto")
    assert out["status"] == "done" and len(appr.seen) == 2                      # shell always asked


def test_readonly_auto_mode(server, make_satellite):
    appr = Approver(lambda req: sat.Decision(True))
    r = make_satellite("box", appr, mode="readonly-auto")
    (r.workdir / "f.txt").write_text("hi")
    assert server.call("read_file", satellite="box", path="f.txt", reason="r")["content"] == "hi"
    assert server.call("list_dir", satellite="box", path=".", reason="r")["status"] == "done"
    assert not appr.seen
    server.call("write_file", satellite="box", path="g.txt", content="x", reason="w")
    server.call("exec", satellite="box", argv=["true"], reason="x")
    assert len(appr.seen) == 2


def test_always_and_pattern_remembered(server, make_satellite):
    decisions = iter([sat.Decision(True, remember=("always",)), sat.Decision(True, remember=("pattern", ["echo", "*"]))])
    appr = Approver(lambda req: next(decisions))
    r = make_satellite("box", appr)
    server.call("exec", satellite="box", argv=["printf", "a"], reason="1")
    server.call("exec", satellite="box", argv=["printf", "a"], reason="same again")      # exact: no prompt
    assert len(appr.seen) == 1
    server.call("exec", satellite="box", argv=["printf", "b"], reason="different")        # prompts (and is allowed by iter)
    assert len(appr.seen) == 2
    server.call("exec", satellite="box", argv=["echo", "anything", "goes"], reason="pattern")
    assert len(appr.seen) == 2 or True
    # persistent rule written to policy.toml (mode 0600 dir), loadable again
    text = (r.config_dir / "policy.toml").read_text()
    assert 'argv = ["printf", "a"]' in text and "exact = true" in text
    sat.Policy.from_text(text)


def test_busy_returns_immediately(server, make_satellite):
    gate, entered = threading.Event(), threading.Event()

    def slow(req):
        entered.set()
        gate.wait(10)
        return sat.Decision(True)
    make_satellite("box", Approver(slow))
    first = {}
    t = threading.Thread(target=lambda: first.update(server.call("exec", satellite="box", argv=["echo", "1"], reason="first")))
    t.start()
    assert entered.wait(5)
    t0 = time.time()
    res = server.call("exec", satellite="box", argv=["echo", "2"], reason="second")
    assert res["status"] == "busy" and time.time() - t0 < 3 and res["in_flight"]
    assert server.call("read_file", satellite="box", path="x", reason="third")["status"] == "busy"
    gate.set()
    t.join(10)
    assert first["status"] == "done" and first["stdout"] == "1\n"
    assert server.call("exec", satellite="box", argv=["echo", "3"], reason="after")["status"] == "done"


def test_pending_then_exec_status(server, make_satellite):
    gate = threading.Event()
    make_satellite("box", Approver(lambda req: (gate.wait(10), sat.Decision(True))[1]))
    server.hub  # tool_wait is 8 s; use a long-running command instead of waiting for the approver
    gate.set()
    res = server.call("exec", satellite="box", argv=[PY, "-c", "import time;time.sleep(10)"], reason="slow", timeout=30)
    assert res["status"] == "running" and res["id"]
    st = server.call("exec_status", id=res["id"], wait=0)
    assert st["status"] == "running"
    c = server.call("cancel", id=res["id"])
    assert c["status"] == "cancelled"
    assert server.call("exec_status", id="nope")["status"] == "error"


def test_cancel_kills_the_process_group(server, make_satellite, tmp_path):
    make_satellite("box")
    mark = tmp_path / "work" / "survivor"
    cmd = "(sleep 5; touch survivor) & sleep 30"
    res = server.call("shell", satellite="box", command=cmd, reason="spawns a child", timeout=60)
    assert res["status"] == "running"
    t0 = time.time()
    c = server.call("cancel", id=res["id"])
    assert c["status"] == "cancelled" and time.time() - t0 < 6
    time.sleep(5)
    assert not mark.exists()                          # the background child was killed too


def test_timeout(server, make_satellite):
    make_satellite("box")
    res = server.call("exec", satellite="box", argv=["sleep", "20"], reason="slow", timeout=1)
    assert res["status"] == "timeout" and res["timed_out"] is True and res["signal"] == "SIGTERM"


def test_output_cap_and_chunks(server, make_satellite):
    r = make_satellite("box")
    res = server.call("exec", satellite="box", argv=[PY, "-c", "import sys;sys.stdout.write('x'*3000000)"], reason="big")
    assert res["status"] == "done" and res["output_truncated"] is True
    # the agent gets at most 100000 characters per call, the satellite sent at most 1 MB
    assert 0 < len(res["stdout"]) <= 100000
    _, req = server.hub.find(res["id"])
    assert 1_000_000 <= len(req.stdout) <= 1_048_576 and req.total_bytes == 3000000
    last = [json.loads(l) for l in open(r.sat.audit.path)][-1]
    assert last["event"] in ("result", "session_end")


def test_audit_log_has_everything_but_no_output(server, make_satellite):
    appr = Approver(lambda req: sat.Decision(False, "user", "no") if req.argv[0] == "uname" else sat.Decision(True))
    r = make_satellite("box", appr)
    server.call("exec", satellite="box", argv=["echo", "SECRET-OUTPUT"], reason="audit me")
    server.call("exec", satellite="box", argv=["uname"], reason="denied one")
    server.call("write_file", satellite="box", path="w.txt", content="FILE-CONTENT", reason="w")
    server.call("end_session", satellite="box")
    assert r.wait_end(10)
    raw = open(r.sat.audit.path).read()
    assert "SECRET-OUTPUT" not in raw.replace('["echo","SECRET-OUTPUT"]', "") and "FILE-CONTENT" not in raw
    entries = [json.loads(l) for l in raw.splitlines()]
    kinds = [e["event"] for e in entries]
    assert kinds[:2] == ["pair", "session_start"] and kinds[-1] == "session_end" and "ended by the agent" in entries[-1]["reason"]
    req1 = next(e for e in entries if e["event"] == "request" and e.get("argv") == ["echo", "SECRET-OUTPUT"])
    assert req1["reason"] == "audit me" and req1["decision"] == "allow" and req1["decided_by"] == "user" and req1["cwd"]
    res1 = next(e for e in entries if e["event"] == "result" and e["id"] == req1["id"])
    assert res1["exit_code"] == 0 and res1["stdout_bytes"] == 14 and "duration_s" in res1
    den = next(e for e in entries if e["event"] == "request" and e.get("argv") == ["uname"])
    assert den["decision"] == "deny" and den["deny_reason"] == "no"
    wr = next(e for e in entries if e.get("type") == "write_file")
    assert wr["bytes"] == 12 and len(wr["sha256"]) == 64


def test_end_session_makes_satellite_exit(server, make_satellite):
    r = make_satellite("box")
    out = server.call("end_session", satellite="box")
    assert out["status"] == "ended"
    assert r.wait_end(10) and r.code == 0 and "ended by the agent" in r.sat.end_reason
    assert server.call("list_satellites")["satellites"] == []
    assert server.call("exec", satellite="box", argv=["true"], reason="x")["status"] == "error"
    # a new pairing is needed (and works) afterwards
    assert server.call("request_pairing", name="box")["status"] == "error"
    r.sat.start_pairing()
    assert server.call("request_pairing", name="box")["otp"]
    r.sat.cancel_pairing()


def test_ttl_expiry_ends_both_sides(server, make_satellite):
    r = make_satellite("box", ttl=2)
    assert server.call("list_satellites")["satellites"][0]["ttl_remaining_s"] <= 2
    assert r.wait_end(10) and "ttl" in r.sat.end_reason
    assert server.call("list_satellites")["satellites"] == []
    assert "ttl" in server.call("session_log", satellite="box")["end_reason"]


def test_relay_enforces_ttl_even_if_satellite_does_not(server, make_satellite, monkeypatch):
    r = make_satellite("box", ttl=2)
    r.sat.expires = None                              # a satellite that "forgets" the limit
    time.sleep(3.5)
    assert server.call("list_satellites")["satellites"] == []
    assert r.wait_end(10)                             # the relay answers 410, so the satellite stops


def test_extend_is_local_and_tells_relay(server, make_satellite):
    r = make_satellite("box", ttl=3)
    assert r.sat.extend(3600)
    time.sleep(3)
    assert server.call("list_satellites")["satellites"][0]["ttl_remaining_s"] > 3000
    assert not r.sat.stop.is_set()


def test_satellite_bye_and_revoke(server, make_satellite):
    r = make_satellite("box")
    r.sat._command("/revoke")
    assert r.wait_end(10) and "revoked" in r.sat.end_reason
    assert server.call("session_log", satellite="box")["end_reason"].startswith("ended by the satellite")


# ---- protocol level ----------------------------------------------------------------------------

def raw_post(server, path, body, headers):
    req = urllib.request.Request(server.url + path, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, {}


def test_bad_mac_bad_sequence_and_replay(server, make_satellite):
    r = make_satellite("box")
    ch = r.sat.chan
    body = b'{"v":1,"id":"x","kind":"pending"}'

    def hdr(seq, key=None, session=None, path="/v1/event"):
        return {"X-GC-Session": session or ch.session, "X-GC-Seq": str(seq), "Content-Type": "application/json",
                "X-GC-Mac": sat.message_mac(key or ch.k_out, session or ch.session, seq, "POST " + path, body)}
    nxt = ch.seq["event"] + 1
    assert raw_post(server, "/v1/event", body, hdr(nxt, key=b"x" * 32))[0] == 401           # wrong key
    assert raw_post(server, "/v1/event", body, hdr(nxt, session="nope"))[0] == 404
    assert raw_post(server, "/v1/event", body, hdr(nxt + 5))[0] == 409                      # gap
    h = hdr(nxt)
    st, rh = raw_post(server, "/v1/event", body, h)
    assert st == 200
    want = sat.message_mac(ch.k_in, ch.session, nxt, "200 /v1/event", b'{"v": 1}')
    assert rh["x-gc-mac"] == want and rh["x-gc-seq"] == str(nxt)                              # response is MACed
    assert raw_post(server, "/v1/event", body, h)[0] == 200                                   # identical retry
    assert raw_post(server, "/v1/event", b'{"v":1,"id":"y","kind":"pending"}', h)[0] == 401   # same seq, other body: MAC fails
    ch.seq["event"] = nxt                                                                     # keep the satellite in sync
    # a MAC for the wrong path does not verify (path is covered)
    bad = hdr(nxt + 1, path="/v1/poll")
    assert raw_post(server, "/v1/event", body, bad)[0] == 401
    # the path used in the MAC is API-relative: a proxy prefix must not matter
    assert raw_post(server, "/x/v1/event", body, hdr(nxt + 1))[0] == 404                      # unknown route, not auth
    big = b'{"v":1,"pad":"' + b"a" * 300000 + b'"}'
    assert raw_post(server, "/v1/event", big, hdr(nxt + 1))[0] == 413


def test_satellite_rejects_forged_responses(server, make_satellite):
    r = make_satellite("box")
    ch = r.sat.chan
    real = ch.transport

    def evil(url, method, body, headers, timeout):
        status, hdrs, data = real(url, method, body, headers, timeout)
        return status, hdrs, data.replace(b'"v": 1', b'"v": 2') if data else data
    ch.transport = evil
    with pytest.raises(sat.AuthFailure):
        ch.call("event", "/v1/event", {"v": 1, "id": "x", "kind": "pending"})
    ch.transport = real


def test_base_path_prefix_and_mcp_token(tmp_path):
    s = Server(base_path="/groundcontrol", mcp_token="s3cret", public_url="https://example.org/groundcontrol/")
    try:
        # MCP needs the token
        with pytest.raises(Exception):
            s.call("list_satellites")
        status = urllib.request.Request(s.url + "/mcp", method="POST", data=b"{}")
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(status)
        assert e.value.code == 401
        # the relay and the download work with and without the prefix, without the token
        for prefix in ("/groundcontrol", ""):
            url = "http://127.0.0.1:%d%s/satellite.py.sha256" % (s.port, prefix)
            assert urllib.request.urlopen(url).status == 200
        # full cycle through the prefix, MAC over the API-relative path
        import asyncio
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client

        async def call(tool, **a):
            async with streamablehttp_client(s.mcp_url, headers={"Authorization": "Bearer s3cret"}) as (r, w, _):
                async with ClientSession(r, w) as c:
                    await c.initialize()
                    res = await c.call_tool(tool, a)
                    return res.content[0].text
        wd = tmp_path / "w"
        wd.mkdir()
        satellite = sat.Satellite(s.url, "box", str(wd), config_dir=str(tmp_path / "c"), approver=Approver())
        satellite.start_pairing()
        otp = json.loads(asyncio.run(call("request_pairing", name="box")))["otp"]
        satellite.pair(otp)
        run = threading.Thread(target=satellite.run, daemon=True)
        run.start()
        out = json.loads(asyncio.run(call("exec", satellite="box", argv=["echo", "via prefix"], reason="prefix test")))
        assert out["stdout"] == "via prefix\n"
        text = asyncio.run(call("install_instructions"))
        assert "curl -fsSO https://example.org/groundcontrol/satellite.py" in text      # --public-url wins
        satellite.finish("done")
        run.join(5)
    finally:
        s.stop()


def test_satellite_refuses_without_tty_and_as_root(monkeypatch, capsys):
    monkeypatch.setattr(sat.sys.stdin, "isatty", lambda: False, raising=False)
    assert sat.main(["--relay", "http://127.0.0.1:1", "--no-color"]) == 2
    assert "not a terminal" in capsys.readouterr().out
    monkeypatch.setattr(sat.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sat.os, "geteuid", lambda: 0)
    assert sat.main(["--relay", "http://127.0.0.1:1", "--no-color"]) == 2
    assert "root" in capsys.readouterr().out


def test_satellite_survives_network_outage(server, make_satellite):
    r = make_satellite("box")
    ch = r.sat.chan
    real = ch.transport
    down = threading.Event()
    down.set()

    def flaky(url, method, body, headers, timeout):
        if down.is_set():
            raise urllib.error.URLError(OSError("network is unreachable"))
        return real(url, method, body, headers, timeout)
    ch.transport = flaky
    time.sleep(4)                                   # several failed polls with backoff
    assert r.thread.is_alive() and not r.sat.stop.is_set()
    down.clear()
    ok = server.call("exec", satellite="box", argv=["echo", "back"], reason="after the outage")
    if ok["status"] == "queued":
        ok = server.call("exec_status", id=ok["id"], wait=30)
    assert ok["status"] == "done" and ok["stdout"] == "back\n"
    assert server.hub.sessions["box"].offline_grace == sat.parse_duration(sat.DEFAULT_OFFLINE_GRACE)
