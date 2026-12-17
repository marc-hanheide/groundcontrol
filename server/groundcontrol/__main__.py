"""Command line: python -m groundcontrol [--host H] [--port P] [--base-path /x] [--public-url URL]"""
import argparse
import logging
import os
import sys
from pathlib import Path

import uvicorn

from . import __version__
from .app import Config, build


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="groundcontrol", description="Groundcontrol: MCP server and relay for locally approved remote access.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--host", default="127.0.0.1", help="interface to listen on (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=5467, help="port for MCP and the relay (default 5467)")
    p.add_argument("--base-path", default="", help="URL prefix, e.g. /groundcontrol (routes are also served without it)")
    p.add_argument("--public-url", default=os.environ.get("GC_PUBLIC_URL"),
                   help="externally visible base URL including any prefix, used in install instructions "
                        "(default: derived from Host / X-Forwarded-* headers; env GC_PUBLIC_URL)")
    p.add_argument("--mcp-token", default=os.environ.get("GC_MCP_TOKEN"),
                   help="require 'Authorization: Bearer TOKEN' on the MCP endpoint (env GC_MCP_TOKEN)")
    p.add_argument("--satellite-file", type=Path, default=None, help="satellite.py to serve (default: from the repository)")
    p.add_argument("--poll-wait", type=float, default=25.0, help="long-poll duration in seconds (default 25)")
    p.add_argument("--tool-wait", type=float, default=45.0,
                   help="seconds an MCP tool waits for approval and completion before returning 'pending' (default 45)")
    p.add_argument("--log-level", default="info")
    a = p.parse_args(argv)
    cfg = Config(host=a.host, port=a.port, base_path=a.base_path, public_url=a.public_url, mcp_token=a.mcp_token,
                 satellite_file=a.satellite_file, poll_wait=a.poll_wait, tool_wait=a.tool_wait)
    app, _, _ = build(cfg)
    if not cfg.mcp_token and cfg.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: the MCP endpoint listens on %s without --mcp-token" % cfg.host, file=sys.stderr)
    print("Groundcontrol %s: MCP at http://%s:%d%s/mcp, relay at http://%s:%d%s/v1/"
          % (__version__, cfg.host, cfg.port, cfg.base_path, cfg.host, cfg.port, cfg.base_path))
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level=a.log_level)


if __name__ == "__main__":
    main()
