import json
import io
import os
import stat
from types import SimpleNamespace

import pytest

import satellite as sat


# ---- TTL parsing -------------------------------------------------------------------------------

@pytest.mark.parametrize("text,secs", [("30m", 1800), ("2h", 7200), ("1d", 86400), ("1h30m", 5400), ("90s", 90),
                                        ("45", 45), (" 2H ", 7200)])
def test_parse_duration(text, secs):
    assert sat.parse_duration(text) == secs


@pytest.mark.parametrize("text", ["inf", "forever", "0", "INF", "none"])
def test_parse_duration_unlimited(text):
    assert sat.parse_duration(text) is None


@pytest.mark.parametrize("text", ["", "abc", "5x", "h2", "1.5h", "-3m"])
def test_parse_duration_invalid(text):
    with pytest.raises(ValueError):
        sat.parse_duration(text)


def test_fmt_duration():
    assert sat.fmt_duration(None) == "no limit"
    assert sat.fmt_duration(65) == "1m 05s"
    assert sat.fmt_duration(7260) == "2h 01m"


# ---- path scope --------------------------------------------------------------------------------

@pytest.fixture()
def scope(tmp_path):
    work = tmp_path / "work"
    (work / "sub").mkdir(parents=True)
    (work / "file.txt").write_text("x")
    (tmp_path / "secret.txt").write_text("s")
    (work / "linkout").symlink_to(tmp_path / "secret.txt")
    (work / "dirlink").symlink_to(tmp_path)
    (work / "linkin").symlink_to(work / "file.txt")
    cfg = work / ".gc"                       # config dir INSIDE the workdir
    cfg.mkdir()
    (cfg / "policy.toml").write_text("")
    return sat.Scope(str(work), str(cfg)), work, tmp_path


def test_scope_allows_inside(scope):
    s, work, _ = scope
    assert s.resolve("file.txt") == str(work.resolve() / "file.txt")
    assert s.resolve("sub/new/deep.txt")                      # not existing yet is fine
    assert s.resolve("linkin") == str(work.resolve() / "file.txt")
    assert s.resolve(str(work / "sub"))
    assert s.resolve(".") == str(work.resolve())


@pytest.mark.parametrize("bad", ["../secret.txt", "sub/../../secret.txt", "/etc/passwd", "linkout",
                                 "dirlink/secret.txt", "dirlink", "~", "", "a\0b", "sub/../.."])
def test_scope_denies_outside(scope, bad):
    s, _, _ = scope
    with pytest.raises(sat.ScopeError):
        s.resolve(bad)


def test_scope_protects_config_dir_even_inside_workdir(scope):
    s, work, _ = scope
    for p in (".gc", ".gc/policy.toml", "sub/../.gc/policy.toml", ".gc/audit/x.jsonl"):
        with pytest.raises(sat.ScopeError):
            s.resolve(p)


def test_scope_symlink_swap_to_config(scope):
    s, work, _ = scope
    (work / "sneaky").symlink_to(work / ".gc")
    with pytest.raises(sat.ScopeError):
        s.resolve("sneaky/policy.toml")


# ---- policy ------------------------------------------------------------------------------------

def req(rtype="exec", argv=None, cwd=None, command=None, path=None, sha=None):
    r = sat.Request({"id": "r1", "type": rtype, "reason": "r"})
    r.argv, r.cwd, r.command, r.path, r.sha256 = argv, cwd, command, path, sha
    return r


@pytest.fixture()
def pol(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.txt").write_text("")
    return sat.Policy.from_text(sat.DEFAULT_POLICY), sat.Scope(str(work), str(tmp_path / "cfg")), str(work.resolve())


def verdict(pol, argv, rtype="exec", **kw):
    p, scope, cwd = pol
    return p.evaluate(req(rtype, argv=argv, cwd=cwd, **kw), scope)[0]


@pytest.mark.parametrize("argv,expected", [
    (["ls"], "allow"), (["ls", "-la"], "allow"), (["ls", "a.txt"], "allow"), (["ls", "/etc"], "deny"),
    (["ls", "../.."], "deny"), (["cat", "a.txt"], "allow"), (["cat", "/etc/passwd"], "deny"),
    (["git", "status"], "allow"), (["git", "log", "--oneline"], "allow"), (["git", "diff", "HEAD~1"], "allow"),
    (["git", "log", "--output=/tmp/x"], "deny"), (["git", "pull"], "ask"), (["git", "push"], None),
    (["docker", "compose", "ps"], "allow"), (["docker", "compose", "logs", "web"], "allow"),
    (["docker", "compose", "pull"], "ask"), (["docker", "compose", "up", "-d"], "ask"),
    (["docker", "compose", "down"], None), (["docker", "compose", "down", "-v"], "deny"),
    (["docker", "compose", "down", "--volumes"], "deny"), (["docker", "system", "prune", "-f"], "deny"),
    (["rm", "-rf", "x"], "deny"), (["rm", "-r", "x"], "deny"), (["/bin/rm", "-fr", "x"], "deny"),
    (["rm", "x"], None), (["sudo", "ls"], "deny"), (["/usr/bin/sudo", "id"], "deny"),
    (["echo", "hi"], None),
])
def test_default_policy_on_argv(pol, argv, expected):
    assert verdict(pol, argv) == expected


def test_policy_most_restrictive_wins(pol):
    p = sat.Policy.from_text('[[rule]]\naction="allow"\nargv=["git"]\n[[rule]]\naction="deny"\nargv=["git","push"]\n')
    _, scope, cwd = pol
    assert p.evaluate(req(argv=["git", "status"], cwd=cwd), scope)[0] == "allow"
    assert p.evaluate(req(argv=["git", "push"], cwd=cwd), scope)[0] == "deny"


def test_policy_exact_and_patterns(pol):
    p = sat.Policy.from_text('[[rule]]\naction="allow"\nargv=["make","t*"]\nexact=true\n')
    _, scope, cwd = pol
    assert p.evaluate(req(argv=["make", "test"], cwd=cwd), scope)[0] == "allow"
    assert p.evaluate(req(argv=["make", "test", "-j"], cwd=cwd), scope)[0] is None
    assert p.evaluate(req(argv=["make", "build"], cwd=cwd), scope)[0] is None


def test_shell_never_allowed_by_argv_rules(pol):
    # `ls` is allowed as exec, but a shell string must not be auto-allowed by that rule.
    assert verdict(pol, None, "shell", command="ls") is None
    assert verdict(pol, None, "shell", command="ls; rm -rf x") == "deny"       # deny rules see inside
    assert verdict(pol, None, "shell", command="echo hi | sudo tee /x") == "deny"
    p = sat.Policy.from_text('[[rule]]\naction="allow"\ntype="shell"\ncommand="uptime"\n')
    _, scope, cwd = pol
    assert p.evaluate(req("shell", command="uptime", cwd=cwd), scope)[0] == "allow"
    assert p.evaluate(req("shell", command="uptime -p", cwd=cwd), scope)[0] is None


def test_policy_file_verbs(pol):
    p, scope, cwd = pol
    assert p.evaluate(req("read_file", path=cwd + "/a.txt"), scope)[0] == "allow"
    assert p.evaluate(req("write_file", path=cwd + "/a.txt", sha="x"), scope)[0] is None


def test_policy_rejects_typos():
    with pytest.raises(sat.PolicyError):
        sat.Policy.from_text('[[rule]]\naction="allow"\nargvv=["x"]\n')
    with pytest.raises(sat.PolicyError):
        sat.Policy.from_text('[[rule]]\naction="maybe"\n')


def test_toml_fallback_parser_matches_tomllib():
    tomllib = pytest.importorskip("tomllib")
    assert sat.parse_toml_subset(sat.DEFAULT_POLICY) == tomllib.loads(sat.DEFAULT_POLICY)
    extra = sat.rule_to_toml({"name": 'q"uote é', "action": "allow", "argv": ["a b", "c#d"], "exact": True})
    assert sat.parse_toml_subset(extra) == tomllib.loads(extra)


def test_rule_to_toml_roundtrip():
    text = sat.rule_to_toml({"name": "x", "action": "deny", "type": "shell", "command": "echo 'a' \"b\" \\ #"})
    r = sat.Policy.from_text(text).rules[0]
    assert r.command == "echo 'a' \"b\" \\ #" and r.action == "deny"


def test_interactive_persistent_pattern_uses_selected_policy(tmp_path):
    class Answers:
        def __init__(self):
            self.values = iter(["s", "echo *"])

        def read_line(self, **kwargs):
            return next(self.values)

    ui = sat.Ui(colour=False, out=io.StringIO())
    approver = sat.TerminalApprover(ui, Answers())
    approver.show = lambda *args: None
    request = req(argv=["echo", "hello"], cwd=str(tmp_path))
    owner = SimpleNamespace(should_abort=lambda req: False)
    decision = approver(request, owner, {})
    assert decision.allow and decision.remember == ("pattern_persist", ["echo", "*"])

    selected = tmp_path / "custom.toml"
    selected.write_text("")
    satellite = sat.Satellite("http://localhost", "box", str(tmp_path), config_dir=str(tmp_path / "config"),
                              ui=ui, policy_path=str(selected))
    try:
        satellite._remember(request, decision)
        rule = sat.Policy.load(str(selected)).rules[0]
        assert rule.argv == ["echo"] and not rule.exact
        assert not (tmp_path / "config" / "policy.toml").exists()
    finally:
        satellite.audit.close()


def test_temp_cleanup_refuses_replaced_directory(tmp_path):
    ui = sat.Ui(colour=False, out=io.StringIO())
    satellite = sat.Satellite("http://localhost", "box", str(tmp_path), config_dir=str(tmp_path / "config"), ui=ui)
    directory = tmp_path / "session"
    directory.mkdir()
    info = directory.stat()
    satellite.scope.temp_dir = str(directory)
    satellite.scope.temp_identity = (info.st_dev, info.st_ino)
    directory.rename(tmp_path / "original-session")
    directory.symlink_to(tmp_path / "config")
    try:
        satellite.cleanup_temp()
        assert directory.is_symlink() and (tmp_path / "config").exists()
        assert satellite.exit_code == 1
        assert "refusing to remove" in ui.out.getvalue()
    finally:
        satellite.audit.close()


def test_scope_rejects_replaced_temp_directory(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    directory = tmp_path / "session"
    directory.mkdir()
    secret = tmp_path / "secret"
    secret.write_text("outside")
    scope = sat.Scope(str(work), str(tmp_path / "config"))
    scope.temp_dir = str(directory)
    info = directory.stat()
    scope.temp_identity = (info.st_dev, info.st_ino)
    assert scope.resolve(str(directory / "new")) == str(directory / "new")
    directory.rename(tmp_path / "original-session")
    directory.symlink_to(tmp_path)
    with pytest.raises(sat.ScopeError):
        scope.resolve(str(directory / "secret"))


# ---- display safety ----------------------------------------------------------------------------

def test_visible_escapes_control_characters():
    out, flagged = sat.visible("ls \x1b[2J\rEvil‮")
    assert flagged and "\x1b" not in out and "\r" not in out and "\\x1b" in out and "\\u202e" in out
    assert sat.render_argv(["echo", "a b", "", "it's"])[0] == "echo 'a b' '' 'it'\"'\"'s'"


def test_diff():
    d = sat.make_diff("a.txt", b"one\ntwo\n", b"one\nthree\n")
    assert "-two" in d and "+three" in d and d[0].startswith("--- a/a.txt")
    assert sat.make_diff("n.txt", None, b"hello\n")[0].startswith("--- /dev/null")
    assert "binary" in sat.make_diff("b", None, b"\xff\xfe")[0]


# ---- audit log ---------------------------------------------------------------------------------

def test_audit_log_permissions_and_content(tmp_path):
    cfg = tmp_path / "cfg"
    log = sat.AuditLog(str(cfg), "box")
    log.session = "sess1"
    log.write("request", id="a1", type="exec", argv=["ls", "-l"], reason="why", decision="allow", decided_by="user")
    log.write("result", id="a1", exit_code=0, stdout_bytes=12, stderr_bytes=0, duration_s=0.1)
    log.write("session_end", reason="done")
    log.close()
    assert stat.S_IMODE(os.stat(cfg).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(cfg / "audit").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(log.path).st_mode) == 0o600
    assert os.path.basename(log.path).endswith("-box.jsonl")
    lines = [json.loads(l) for l in open(log.path)]
    assert [l["event"] for l in lines] == ["request", "result", "session_end"]
    assert all(l["session"] == "sess1" and l["ts"].endswith("Z") for l in lines)
    ui = sat.Ui(colour=False)
    rendered = [sat.format_audit_entry(e, ui) for e in sat.read_audit(str(cfg), 10)]
    assert "ls -l" in rendered[0] and "allow by user" in rendered[0]
    assert sat.log_main(["--config-dir", str(cfg), "--last", "2", "--no-color"]) == 0


def test_audit_is_append_only_across_opens(tmp_path):
    a = sat.AuditLog(str(tmp_path), "x")
    a.write("one")
    b_fd = os.open(a.path, os.O_WRONLY | os.O_APPEND)
    os.write(b_fd, b'{"event":"two"}\n')
    os.close(b_fd)
    a.write("three")
    a.close()
    assert [json.loads(l)["event"] for l in open(a.path)] == ["one", "two", "three"]


def test_transport_description():
    assert sat.describe_transport("https://example.org/gc") == ("https", None)
    assert sat.describe_transport("http://10.0.0.5:5467")[1] is None
    assert sat.describe_transport("http://127.0.0.1:5467")[1] is None
    assert sat.describe_transport("http://100.64.1.2:5467")[1] is None        # Netbird / Tailscale range
    label, warn = sat.describe_transport("http://8.8.8.8:5467")
    assert label == "http (MAC only)" and warn


class FakeStop:
    """A stop event whose wait() advances a fake clock instead of sleeping."""

    def __init__(self, clock):
        self.clock = clock

    def is_set(self):
        return False

    def wait(self, delay):
        self.clock[0] += delay


def relay_reply(ch, seq, path, status=200, payload=b'{"v": 1}', mac=None):
    good = sat.message_mac(ch.k_in, ch.session, seq, "%d %s" % (status, path), payload)
    return status, {"X-GC-Session": ch.session, "X-GC-Seq": str(seq), "X-GC-Mac": mac or good}, payload


def outage_channel(monkeypatch, failures, offline_limit=1800):
    clock = [1000.0]
    monkeypatch.setattr(sat.time, "monotonic", lambda: clock[0])
    warned, noted, sent = [], [], []
    failures = list(failures)

    def transport(url, method, body, headers, timeout):
        sent.append((headers["X-GC-Seq"], body))
        if failures:
            f = failures.pop(0)
            if isinstance(f, Exception):
                raise f
            return f
        return relay_reply(ch, int(headers["X-GC-Seq"]), "/v1/event")
    ch = sat.Channel("http://relay", "sid", b"o" * 32, b"i" * 32, FakeStop(clock), transport, warned.append,
                     offline_limit, noted.append)
    return ch, clock, warned, noted, sent


def test_channel_rides_out_transient_failures(monkeypatch):
    import http.client
    failures = [OSError("network is unreachable"), http.client.IncompleteRead(b""),
                (502, {}, b"bad gateway"), (503, {}, b""), (504, {}, b""),
                (200, {}, b"<html>captive portal</html>")]           # no relay MAC: not from the relay
    ch, clock, warned, noted, sent = outage_channel(monkeypatch, failures)
    assert ch.call("event", "/v1/event", {"v": 1}) == (200, {"v": 1})
    assert len(sent) == 7 and len(set(sent)) == 1          # same sequence number and body on every retry
    assert warned and "stays open" in warned[0]
    assert noted and "reachable again" in noted[0]


def test_channel_gives_up_after_offline_grace(monkeypatch):
    ch, clock, warned, noted, sent = outage_channel(monkeypatch, [OSError("down")] * 1000, offline_limit=120)
    with pytest.raises(sat.Offline):
        ch.call("event", "/v1/event", {"v": 1})
    assert 120 < clock[0] - 1000 < 140


def test_channel_without_offline_limit_keeps_retrying(monkeypatch):
    ch, clock, warned, noted, sent = outage_channel(monkeypatch, [OSError("down")] * 600, offline_limit=None)
    assert ch.call("event", "/v1/event", {"v": 1})[0] == 200
    assert clock[0] - 1000 > 2 * 3600                       # survived a two-hour outage


def test_channel_wrong_mac_is_never_retried(monkeypatch):
    ch, clock, warned, noted, sent = outage_channel(monkeypatch, [])
    ch.transport = lambda *a: relay_reply(ch, ch.seq["event"], "/v1/event", mac="forged")
    with pytest.raises(sat.AuthFailure):
        ch.call("event", "/v1/event", {"v": 1})


def test_channel_relay_errors_are_not_retried(monkeypatch):
    ch, clock, warned, noted, sent = outage_channel(monkeypatch, [(404, {}, b'{"message": "unknown session"}')])
    with pytest.raises(sat.RelayError):
        ch.call("event", "/v1/event", {"v": 1})
    assert len(sent) == 1
