# HTTP protocol v1 (skeleton)

All bodies are JSON and carry `"v": 1`. After `pair`, every request carries `session`, a monotonic `seq` and `mac` (HMAC-SHA256 over the canonical body and `seq`, keyed with the session key).

## Satellite to relay

| Route | Purpose |
|---|---|
| `POST /v1/pair` | `name`, `nonce`, `proof` (HMAC of nonce keyed by the OTP), info (OS, user, workdir, version, capabilities). Response: `session`, `ttl`, server nonce. |
| `POST /v1/poll` | Long-poll (about 25 s). Response: next request or `204`. |
| `POST /v1/event` | For a request id: `pending`, `approved`, `denied` (with reason), `output` (stream, data), `exit` (code), `result`. |
| `POST /v1/bye` | Clean end of session. |

## Requests delivered by `poll`

`exec` (argv, cwd, timeout), `shell` (command, cwd, timeout), `read_file`, `write_file`, `list_dir`, `cancel`.

## Rules

- One in-flight request per satellite by default.
- Output capped per request (for example 1 MB), with a truncation marker.
- Resume after a dropped connection by repeating `poll` with the last acknowledged `seq`.
- A satellite is offline after missed polls.

Open: exact canonicalisation for the MAC, error codes, key derivation details.
