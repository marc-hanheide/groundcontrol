# Satellite user guide

The satellite is a single Python file (`satellite/satellite.py`, Python 3.9 or later, standard library only). You run it in a terminal on the machine the agent should work on. It makes outbound HTTP requests only (a long poll to the relay), so no ports are opened. Every request from the agent is shown to you and runs only if you approve it.

## Starting

```
python3 satellite.py --relay https://example.org/groundcontrol --name devbox --workdir ~/project
```

1. The banner shows the name, relay, transport (`https`, or `http (MAC only)` with a warning if plain http goes to a non-private address), workdir, mode, time left and, once paired, the session fingerprint.
2. The satellite registers an unverified pairing request. Ask the agent to find it with `list_pairing_requests`, confirm the name, and call `request_pairing("devbox")`. Type the resulting one-time password (`XXXX-XXXX`) at the prompt. Pairing must finish within two minutes of registration by default; restart the satellite if it expires.
3. Compare the fingerprint with the one the agent reports, if you wish.
4. Requests now arrive one at a time. Only one request can be in flight; others get `busy`.

The agent may request the effective policy and mode automatically after pairing. This shares parsed rules, including session-only rules, not policy-file comments or access to the config directory.

The satellite refuses to start without an interactive terminal on stdin, and refuses to run as root unless you pass `--allow-root`.

## Options

| Option | Meaning |
| --- | --- |
| `--relay URL` | Relay URL including any path prefix (required). |
| `--name NAME` | Name the agent knows the satellite by. Default: short host name. |
| `--workdir DIR` | Working directory the agent may access alongside the session temporary directory. Symlinks and `..` are resolved before every check. The config directory is always off limits. |
| `--ttl DURATION` | Inactivity timeout: `30m`, `2h`, `1d`; `inf`, `forever` or `0` for no inactivity limit. Every human approval resets it. Default `2h`. |
| `--max-lifetime DURATION` | Hard cap on the total session lifetime that no approval or `/extend` can raise; `inf` for none. Default `12h`. |
| `--offline-grace DURATION` | How long the session survives a network outage: the satellite keeps reconnecting and the relay keeps the session. `inf` waits until the TTL or maximum lifetime ends it. Default `30m`. |
| `--remote-approval {off,on}` | Also allow answering requests from a phone on the relay's approval page (see [remote-approval.md](remote-approval.md)). Default `off`. |
| `--remote-admin` | With `--remote-approval on`: the phone may also add session rules and start a `timed-auto` window. Default off. |
| `--remote-auto-max DURATION` | Longest `timed-auto` window the phone may start. Default `1h`. |
| `--mode` | `ask` (default), `readonly-auto` (also approves `read_file` and `list_dir` inside either allowed directory) or `timed-auto` (approves other non-denied requests, never `shell`, for `--auto-for`). |
| `--auto-for DURATION` | Length of the automatic window in `timed-auto`. Default `15m`. |
| `--policy FILE` | Policy file. Default `policy.toml` in the config directory. |
| `--config-dir DIR` | Config, policy and audit directory. Default `~/.groundcontrol` (mode 0700). |
| `--approval-timeout SECONDS` | Deny a request nobody answered. Default 120. |
| `--no-color` | Plain output. Also implied by `NO_COLOR` and by non-TTY output. |
| `--allow-root` | Permit running as root. |
| `--version`, `--help` | As usual. |

## Lifetime

The TTL is an inactivity timeout: every human approval (at the terminal or from the phone) resets the remaining time to the TTL. Denials, policy or mode auto-allows and agent activity do not. `--max-lifetime` is a hard cap on the total session lifetime; with `--ttl inf` there is no inactivity limit but the cap still applies. When either runs out the session ends and the satellite exits. If the network or the relay drops out, the satellite keeps retrying and resumes when it is reachable again; the session ends only after `--offline-grace`. While the satellite is offline the agent's requests are refused, and a relay restart always ends the session. The banner shows the inactivity time left and the absolute end, a warning appears before expiry, and the relay enforces both limits as well. Extend locally with `/extend 1h` at the idle prompt; the agent cannot extend a session. Each session has a private temporary directory under `/tmp` that the agent may use alongside the workdir. It is removed with its contents on normal shutdown; a crash or uncatchable termination may leave it behind.

## Approval prompt

The command is shown verbatim as the trusted content: argv with unambiguous quoting, the exact shell string, or a unified diff for writes, plus the working directory and user. The agent's brief `reason` is shown separately, labelled `Agent says: ...`. It is limited to 200 characters, stripped of control characters and ANSI escapes, never used for policy decisions, and cannot hide the command.

Answers:

- `y` yes, `n` no (you may add a reason that is returned to the agent)
- `a` always allow this exact request
- `p` allow a pattern for this session (`exec` only, matched on argv)
- `s` allow and save an argv pattern to the selected policy file (`exec` only)
- `d` deny always
- `v` view full detail

`shell` requests are never auto-allowed by a pattern. There are no flags or environment variables that bypass approval.

With `--remote-approval on` the satellite prints an enrolment URL and a QR code at startup. Open it on your phone to answer requests there too; whichever answer arrives first wins and the other prompt closes. Each phone answer is signed with a key derived from a secret that only the terminal and the phone know, and is checked against the satellite's own rendering of the request, so the relay cannot approve anything. The satellite does not need a terminal attached after startup, so it can run inside `tmux`. See [remote-approval.md](remote-approval.md).

## Policy

`policy.toml` in the config directory (created with a commented default on first run; this replaces the older `~/.satellite`). Rules match on the parsed argv and have an action of `allow`, `ask` or `deny`. See the comments in the generated file for the syntax. Deny wins over ask, and ask over allow.

The `within_workdir` and `outside_workdir` rule checks consider both the workdir and the session temporary directory as allowed scope. A saved pattern is appended to the selected policy file, including when `--policy` selects a different file.

## Audit log

`~/.groundcontrol/audit/YYYYMMDD-HHMMSS-<name>.jsonl` (directory 0700, files 0600, append-only JSON Lines). Each entry has the timestamp, session, request id, type, verbatim argv, command or path, cwd, the agent's reason, the decision and who made it (user, policy rule, timeout), exit code, output byte counts and duration. Output contents are never logged. Pairing and session start and end (with reason) are logged too. With remote approval, phone decisions (`remote_decision`, with request id and digest), rejected remote messages (`remote_rejected`, with the reason), and remote rule and mode changes (`remote_rule`, `remote_mode`) are logged. The approver secret and the keys derived from it are never logged.

```
satellite.py log --last 20
```

## Idle prompt commands

`/status`, `/extend 1h`, `/log [N]`, `/revoke`, `/help`.

## Limits

Output is sent in chunks of at most 64 KB with a 1 MB cap per request. Exit status: 0 session ended, 1 error, 2 refused to start, 130 Ctrl-C.
