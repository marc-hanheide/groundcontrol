"""Shared fixtures: a real Groundcontrol server on a free port and helpers to run satellites against it."""
import asyncio
import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "server"), str(ROOT / "satellite")]

import satellite as sat_mod  # noqa: E402
from groundcontrol.app import Config, build  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamablehttp_client  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, **kw):
        self.port = free_port()
        self.base_path = kw.get("base_path", "")
        cfg = Config(host="127.0.0.1", port=self.port, poll_wait=kw.pop("poll_wait", 1.0),
                     tool_wait=kw.pop("tool_wait", 3.0), **kw)
        self.app, self.hub, self.mcp = build(cfg)
        self.server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.server.started:
                break
            time.sleep(0.05)
        self.url = "http://127.0.0.1:%d%s" % (self.port, self.base_path)
        self.mcp_url = self.url + "/mcp"

    def stop(self):
        self.server.should_exit = True
        self.thread.join(5)

    def call(self, tool, **args):
        async def go():
            async with streamablehttp_client(self.mcp_url) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    res = await s.call_tool(tool, args)
                    text = res.content[0].text if res.content else ""
                    try:
                        return json.loads(text)
                    except ValueError:
                        return text
        return asyncio.run(go())

    def resource(self, uri):
        async def go():
            async with streamablehttp_client(self.mcp_url) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    res = await s.read_resource(uri)
                    return res.contents[0].text
        return asyncio.run(go())


@pytest.fixture()
def server():
    s = Server()
    yield s
    s.stop()


class Running:
    """A paired satellite running in a thread with an injected approver."""

    def __init__(self, sat):
        self.sat = sat
        self.code = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.code = self.sat.run()

    def wait_end(self, timeout=10):
        self.thread.join(timeout)
        return not self.thread.is_alive()


class Approver:
    """Test approver: records every request it is asked about and answers via `answer(req)`."""

    def __init__(self, answer=None):
        self.seen = []
        self.answer = answer or (lambda req: sat_mod.Decision(True))

    def __call__(self, req, sat, ctx):
        self.seen.append((req, ctx))
        return self.answer(req)


@pytest.fixture()
def make_satellite(tmp_path, server):
    started = []

    def make(name="box", approver=None, ttl=3600, mode="ask", policy=None, workdir=None, config_dir=None):
        wd = workdir or (tmp_path / "work")
        wd.mkdir(exist_ok=True)
        cfg = config_dir or (tmp_path / "cfg")
        approver = approver or Approver()
        sat = sat_mod.Satellite(server.url, name, str(wd), ttl=ttl, mode=mode, policy=policy or sat_mod.Policy(),
                                config_dir=str(cfg), approver=approver)
        sat.start_pairing()
        otp = server.call("request_pairing", name=name)["otp"]
        sat.pair(otp)
        run = Running(sat)
        run.approver = approver
        run.workdir = wd.resolve()
        run.config_dir = cfg
        started.append(run)
        return run

    yield make
    for r in started:
        r.sat.finish("test cleanup")
        r.wait_end(5)
