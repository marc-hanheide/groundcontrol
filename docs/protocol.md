# HTTP protocol v1



## 1. Principles

- **Authenticated, not encrypted.** The Python standard library has no AEAD cipher, so messages get integrity, authentication and replay protection (HMAC-SHA256), but not confidentiality. Command output is readable on the wire. Confidentiality comes from the tunnel (VPN, SSH or Netbird). The satellite banner shows the transport (`https` or `http (MAC only)`) and warns when plain `http` goes to a non-private address.
- **MAC over raw bytes.** The MAC covers the exact body bytes, so no JSON canonicalisation is needed.
- **Mutual authentication.** The relay proves it knows the OTP too, so the satellite knows it reached the right Groundcontrol.
- **Outbound only.** The satellite initiates every connection.

## 2. Addressing and URL prefix

- The server listens on a configurable port (default **5467**) and an optional base path prefix (`--base-path`, default empty).
- The satellite is given one **relay URL** that includes any prefix, for example `https://host/groundcontrol` or `http://10.0.0.5:5467`. It builds every URL by appending to it (`<relay-url>/v1/poll`).
- The server accepts routes both with and without its configured prefix, so a reverse proxy may strip the prefix or keep it.
- The MAC uses the **API-relative path** (`/v1/poll`), never the full path, so a proxy that adds, strips or rewrites a prefix cannot break authentication.
- The satellite download is served from the same port: `GET <relay-url>/satellite.py` and `GET <relay-url>/satellite.py.sha256`. These two routes are unauthenticated and read-only.
- The public URL shown in `install_instructions` comes from `--public-url` (or `GC_PUBLIC_URL`). Behind a proxy the server cannot know it reliably; without the option it falls back to the `Host` and `X-Forwarded-*` headers of the request.

## 3. Pairing and key derivation

OTP: 8 characters from Crockford base32 (excluding `I L O U`), displayed as `XXXX-XXXX` (40 bits). Valid 5 minutes, single use, bound to the satellite name, created by the MCP tool `request_pairing(name)`. Input is case-insensitive and ignores the hyphen.

```
PRK = scrypt(OTP, salt = "gc1|" + name, n = 2^14, r = 8, p = 1, dklen = 32)   # hashlib.scrypt
```

1. Satellite sends `POST /v1/pair` with `{v, name, cnonce, info{os,user,workdir,pyver,caps[]}, proof}`:
   - `cnonce`: 16 random bytes, base64
   - `proof = base64(HMAC(PRK, "pair" | name | cnonce))`
2. The relay checks that an unexpired, unused OTP exists for `name` and verifies `proof`. On success it burns the OTP and replies `{session, snonce, ttl, sproof}`:
   - `sproof = base64(HMAC(PRK, "srv" | cnonce | snonce))`
3. The satellite verifies `sproof`. Both sides derive two directional keys and a fingerprint:

```
K_s2r = HMAC(PRK, "s2r" | cnonce | snonce | session)    # satellite -> relay
K_r2s = HMAC(PRK, "r2s" | cnonce | snonce | session)    # relay -> satellite
fingerprint = first 6 hex digits of SHA256(K_s2r | K_r2s)
```

4. Both sides display the fingerprint, and the agent can show it so the user can compare.
5. A wrong proof increments the attempt counter for that OTP. After 3 failures the OTP is invalidated (`429`).

Known limit: someone who captures the `pair` message (it travels inside the tunnel) can try OTPs offline. scrypt makes each guess costly, but 40 bits is not unbreakable for a well-resourced attacker, which is why the tunnel is required and the OTP lives only 5 minutes.

## 4. Message authentication

Every request after `pair` carries headers:

| Header | Value |
|---|---|
| `X-GC-Session` | session id |
| `X-GC-Seq` | per-direction counter |
| `X-GC-Mac` | `base64(HMAC(K, "gc1\n" + session + "\n" + seq + "\n" + METHOD + " " + api_path + "\n" + body_bytes))` |

- Satellite requests use `K_s2r`. The sequence number grows by 1 per HTTP request. The relay accepts `seq == last + 1`, or a repeat of `last` with an identical body (a retry, answered from cache). Anything else gets `409`.
- Relay responses carry the same headers, MACed with `K_r2s` with their own counter, and the satellite verifies them. In addition each relay message has its own `mseq` (section 6), so the satellite rejects forged, reordered or replayed commands.
- A bad MAC gets `401` and the message is ignored.

## 5. Routes

All bodies are JSON with `"v": 1`.

| Route | Request body | Response |
|---|---|---|
| `POST /v1/pair` | see section 3 | `200` session data |
| `POST /v1/poll` | `{ack}`: highest relay `mseq` handled | `200 {messages:[...]}` when work is waiting, else `204` after about 25 s |
| `POST /v1/event` | `{id, kind, ...}` | `200` |
| `POST /v1/bye` | `{reason}` | `200` |
| `GET /satellite.py`, `GET /satellite.py.sha256` | none | download (no authentication) |

Relay messages are redelivered until acknowledged through `ack`, so a lost response does not lose a command. Satellite events are idempotent per `(id, n)`.

## 6. Relay messages (agent requests)

Each has `id` (request id), `mseq` (strictly increasing per session) and `type`:

| `type` | Fields |
|---|---|
| `exec` | `argv[]`, `cwd`, `timeout_s`, `env{}` |
| `shell` | `command`, `cwd`, `timeout_s` |
| `read_file` | `path`, `offset`, `max_bytes` |
| `write_file` | `path`, `content_b64`, `create_dirs` (the diff is shown locally before approval) |
| `list_dir` | `path` |
| `cancel` | `target` (request id) |
| `end` | `reason`: the satellite says goodbye, ends the session and **exits** |

## 7. Satellite events (`/v1/event`)

- `pending`: the human is being asked.
- `approved`, or `denied{reason, by:"policy"|"user"}`.
- `output{stream:"stdout"|"stderr", n, data_b64}`: chunks of at most 64 KB, `n` increasing.
- `exit{code, signal, total_bytes, truncated}`.
- `result{...}`: answer to file verbs.
- `error{message}`: for example path outside the workdir.

## 8. Limits and behaviour

- **One in-flight request** per satellite. A second request while one is running gets `busy` at once (no hidden queue).
- Body max 256 KB; output cap per request 1 MB; file read cap 1 MB; default timeout 120 s, maximum 1 h.
- Session TTL (default 2 h) is enforced on both sides and extendable only at the satellite.
- No poll for 60 s marks the satellite offline; after 10 minutes the session ends.
- Ending: `end` from the relay (MCP tool `end_session`), `bye` from the satellite, TTL expiry, or Ctrl-C at the satellite. The satellite exits in all cases.

## 9. HTTP status codes

`200` ok, `204` nothing to do, `400` malformed or unsupported `v`, `401` bad MAC or proof, `404` unknown session or route, `409` bad sequence, `410` session ended, `413` too large, `429` pairing attempts exhausted.

## 10. Open details

- Exact error body format (`{error, message}` proposed).
- Retention of cached responses for sequence retries.
- Whether `env{}` in `exec` is allowed at all (default: deny unless the policy permits).
