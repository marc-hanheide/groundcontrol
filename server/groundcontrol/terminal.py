"""Local test console for the relay, without an MCP endpoint."""
import asyncio
import inspect
import json
import shlex
import threading

import uvicorn

HELP = """Commands:
  pair NAME                Create a pairing password
  pairings                 List unverified pending pairing requests
  list                     List active satellites
  info NAME                Show satellite status and fingerprint
  exec NAME ARGV...        Run a program (quote arguments as in a shell)
  shell NAME COMMAND       Run a shell command string
  status ID                Check a request
  cancel ID                Cancel a request
  end NAME                 End a session
  help                     Show this help
  quit                     Stop the relay and console
Commands sent to a satellite still require its local approval or policy."""


def parse_command(line, read=input):
    parts = line.strip().split(maxsplit=2)
    if not parts:
        return None
    command = parts[0]
    if command in ("help", "quit") and len(parts) == 1:
        return command, {}
    if command == "list" and len(parts) == 1:
        return "list_satellites", {}
    if command == "pairings" and len(parts) == 1:
        return "list_pairing_requests", {}
    if command in ("pair", "info", "end", "status", "cancel") and len(parts) == 2:
        names = {"pair": ("request_pairing", "name"), "info": ("satellite_info", "name"),
                 "end": ("end_session", "satellite"), "status": ("exec_status", "id"),
                 "cancel": ("cancel", "id")}
        tool, key = names[command]
        args = {key: parts[1]}
        if command == "status":
            args["wait"] = 0
        return tool, args
    if command in ("exec", "shell") and len(parts) == 3:
        value = shlex.split(parts[2]) if command == "exec" else parts[2]
        if not value:
            raise ValueError("command must not be empty")
        return command, {"satellite": parts[1], "argv" if command == "exec" else "command": value,
                         "reason": read("Reason for the satellite operator: ")}
    raise ValueError("invalid command; enter help for usage")


async def invoke(tools, name, args):
    result = tools[name](**args)
    return await result if inspect.isawaitable(result) else result


def console(loop, server, tools):
    print(HELP, flush=True)
    try:
        while True:
            try:
                parsed = parse_command(input("groundcontrol> "))
                if parsed is None:
                    continue
                name, args = parsed
                if name == "quit":
                    break
                if name == "help":
                    print(HELP, flush=True)
                    continue
                result = asyncio.run_coroutine_threadsafe(invoke(tools, name, args), loop).result()
                print(json.dumps(result, indent=2), flush=True)
            except ValueError as exc:
                print("Error: %s" % exc, flush=True)
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        server.should_exit = True


async def serve(app, config, log_level):
    server = uvicorn.Server(uvicorn.Config(app, host=config.host, port=config.port, log_level=log_level,
                                           timeout_graceful_shutdown=3))
    task = asyncio.create_task(server.serve())
    while not server.started and not task.done():
        await asyncio.sleep(0.05)
    if server.started:
        print("Groundcontrol test console: relay at http://%s:%d%s/v1/ (MCP disabled)"
              % (config.host, config.port, config.base_path), flush=True)
        threading.Thread(target=console, args=(asyncio.get_running_loop(), server, app.state.terminal_tools),
                         daemon=True).start()
    await task


def run(app, config, log_level):
    asyncio.run(serve(app, config, log_level))
