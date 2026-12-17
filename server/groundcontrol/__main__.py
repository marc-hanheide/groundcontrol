"""Command line: python -m groundcontrol [--host H] [--port P] [--base-path /x] [--public-url URL]"""
import argparse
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
    p.add_argument("--host", default=os.environ.get("GC_HOST", "127.0.0.1"), help="listen interface (env GC_HOST)")
    p.add_argument("--port", type=int, default=os.environ.get("GC_PORT", "5467"), help="listen port (env GC_PORT)")
    p.add_argument("--base-path", default=os.environ.get("GC_BASE_PATH", ""),
                   help="URL prefix, e.g. /groundcontrol (env GC_BASE_PATH; routes also work without it)")
    p.add_argument("--public-url", default=os.environ.get("GC_PUBLIC_URL"),
                   help="externally visible base URL including any prefix, used in install instructions "
                        "(default: derived from Host / X-Forwarded-* headers; env GC_PUBLIC_URL)")
    p.add_argument("--mcp-token", default=os.environ.get("GC_MCP_TOKEN"),
                   help="require 'Authorization: Bearer TOKEN' on the MCP endpoint (env GC_MCP_TOKEN)")
    p.add_argument("--satellite-file", type=Path, default=os.environ.get("GC_SATELLITE_FILE"),
                   help="satellite.py to serve (env GC_SATELLITE_FILE; default: from the repository)")
    p.add_argument("--poll-wait", type=float, default=os.environ.get("GC_POLL_WAIT", "25"),
                   help="long-poll duration in seconds (env GC_POLL_WAIT; default 25)")
    p.add_argument("--tool-wait", type=float, default=os.environ.get("GC_TOOL_WAIT", "45"),
                   help="seconds to wait for approval and completion (env GC_TOOL_WAIT; default 45)")
    p.add_argument("--pairing-timeout", type=float, default=os.environ.get("GC_PAIRING_TIMEOUT", "120"),
                   help="seconds to complete pairing after registration (env GC_PAIRING_TIMEOUT; default 120)")
    p.add_argument("--config-dir", type=Path,
                   default=os.environ.get("GC_CONFIG_DIR", os.path.join("~", ".config", "groundcontrol")),
                   help="server state directory, e.g. the generated web push (VAPID) key "
                        "(env GC_CONFIG_DIR; default ~/.config/groundcontrol)")
    p.add_argument("--vapid-subject", default=os.environ.get("GC_VAPID_SUBJECT", "mailto:groundcontrol@localhost"),
                   help="contact for push services, a mailto: or https: URL (env GC_VAPID_SUBJECT)")
    p.add_argument("--log-level", default=os.environ.get("GC_LOG_LEVEL", "info"), help="uvicorn log level (env GC_LOG_LEVEL)")
    p.add_argument("--terminal", action="store_true", help="run a local test console instead of the MCP endpoint")
    a = p.parse_args(argv)
    try:
        cfg = Config(host=a.host, port=a.port, base_path=a.base_path, public_url=a.public_url, mcp_token=a.mcp_token,
                     satellite_file=a.satellite_file, poll_wait=a.poll_wait, tool_wait=a.tool_wait,
                     pairing_timeout=a.pairing_timeout, config_dir=a.config_dir.expanduser(),
                     vapid_subject=a.vapid_subject)
    except ValueError as e:
        p.error(str(e))
    app, _, _ = build(cfg, terminal=a.terminal)
    if a.terminal:
        from .terminal import run
        run(app, cfg, a.log_level)
        return
    if not cfg.mcp_token and cfg.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: the MCP endpoint listens on %s without --mcp-token" % cfg.host, file=sys.stderr)
    print("Groundcontrol %s: MCP at http://%s:%d%s/mcp, relay at http://%s:%d%s/v1/"
          % (__version__, cfg.host, cfg.port, cfg.base_path, cfg.host, cfg.port, cfg.base_path))
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level=a.log_level)


if __name__ == "__main__":
    main()
