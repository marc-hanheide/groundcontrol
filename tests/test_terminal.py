import os
import re
import select
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

import satellite as sat
from conftest import Approver, Running, free_port
from groundcontrol import __main__


class Console:
    def __init__(self, process):
        self.process = process
        self.buffer = b""

    def read_until(self, marker, timeout=15):
        marker = marker.encode()
        deadline = time.monotonic() + timeout
        while marker not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], max(0, remaining))[0]:
                raise AssertionError("console output timed out: %r" % self.buffer)
            chunk = os.read(self.process.stdout.fileno(), 4096)
            if not chunk:
                raise AssertionError("console exited: %r" % self.buffer)
            self.buffer += chunk
        result, self.buffer = self.buffer.split(marker, 1)
        return result.decode()

    def send(self, line):
        self.process.stdin.write((line + "\n").encode())
        self.process.stdin.flush()


def test_terminal_pair_execute_and_disable_mcp(tmp_path):
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, "-u", "-m", "groundcontrol", "--terminal", "--port", str(port),
         "--base-path", "/gc", "--poll-wait", "0.2", "--tool-wait", "3", "--log-level", "warning"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    console = Console(process)
    running = None
    try:
        console.read_until("groundcontrol> ")
        url = "http://127.0.0.1:%s/gc" % port
        for path in ("/mcp", "/gc/mcp"):
            with pytest.raises(urllib.error.HTTPError) as error:
                urllib.request.urlopen("http://127.0.0.1:%s%s" % (port, path))
            assert error.value.code == 404
        assert b"satellite" in urllib.request.urlopen(url + "/satellite.py").read()

        approver = Approver()
        satellite = sat.Satellite(url, "box", str(tmp_path), config_dir=str(tmp_path / "cfg"), approver=approver)
        satellite.start_pairing()
        console.send("pairings")
        assert '"name": "box"' in console.read_until("groundcontrol> ")
        console.send("pair box")
        pairing = console.read_until("groundcontrol> ")
        otp = re.search(r'"otp": "([^"]+)"', pairing).group(1)
        satellite.pair(otp)
        running = Running(satellite)

        console.send("list")
        assert '"name": "box"' in console.read_until("groundcontrol> ")
        console.send('exec box echo "hello world"')
        console.read_until("Reason for the satellite operator: ")
        console.send("test console")
        result = console.read_until("groundcontrol> ")
        assert '"status": "done"' in result
        assert '"stdout": "hello world\\n"' in result
        assert approver.seen[0][0].argv == ["echo", "hello world"]
        assert approver.seen[0][0].reason == "test console"

        console.send("shell box printf '%s' 'hello world'")
        console.read_until("Reason for the satellite operator: ")
        console.send("shell test")
        assert '"stdout": "hello world"' in console.read_until("groundcontrol> ")

        approver.answer = lambda req: sat.Decision(False, "user", "not today")
        console.send("exec box echo denied")
        console.read_until("Reason for the satellite operator: ")
        console.send("denial test")
        denied = console.read_until("groundcontrol> ")
        assert '"status": "denied"' in denied and '"reason": "not today"' in denied

        console.send("end box")
        assert '"status": "ended"' in console.read_until("groundcontrol> ")
        assert running.wait_end(5)
        console.send("quit")
        assert process.wait(timeout=10) == 0
    finally:
        if running and running.thread.is_alive():
            running.sat.finish("test cleanup")
            running.wait_end(5)
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()


def test_environment_configuration_and_cli_precedence(monkeypatch, tmp_path):
    for key, value in {
        "GC_HOST": "0.0.0.0", "GC_PORT": "8888", "GC_BASE_PATH": "/gc/",
        "GC_PUBLIC_URL": "https://example.test/gc", "GC_MCP_TOKEN": "token",
        "GC_SATELLITE_FILE": str(tmp_path / "satellite.py"), "GC_POLL_WAIT": "2.5",
        "GC_TOOL_WAIT": "7", "GC_PAIRING_TIMEOUT": "80", "GC_LOG_LEVEL": "debug",
    }.items():
        monkeypatch.setenv(key, value)
    seen = {}

    def build(config, *, terminal):
        seen["config"] = config
        seen["terminal"] = terminal
        return object(), None, None

    monkeypatch.setattr(__main__, "build", build)
    monkeypatch.setattr(__main__.uvicorn, "run", lambda app, **kwargs: seen.update(kwargs))
    __main__.main(["--port", "9999"])
    cfg = seen["config"]
    assert (cfg.host, cfg.port, cfg.base_path) == ("0.0.0.0", 9999, "/gc")
    assert (cfg.public_url, cfg.mcp_token) == ("https://example.test/gc", "token")
    assert cfg.satellite_file == tmp_path / "satellite.py"
    assert (cfg.poll_wait, cfg.tool_wait, seen["log_level"], seen["terminal"]) == (2.5, 7.0, "debug", False)
    assert cfg.pairing_timeout == 80
