# HTTP protocol v1

Status: implemented by `satellite/satellite.py` and `server/groundcontrol/`. Where the implementation settled a detail the first draft left open, it is written down here.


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

The satellite first sends `POST /v1/pair/register` with `{v, name, registration_id}`. It generates
`registration_id` as a random, unguessable URL-safe token and keeps it private; it is not shown to
agents. The reply is `{v, expires_in_s}`. Registration and name are unauthenticated: the agent must
confirm the name with the user. A second registration for the same name is rejected; retrying with
the same token is idempotent and does not extend the deadline. The server bounds pending requests.
The satellite may withdraw a request using `POST /v1/pair/cancel` with the same fields.

The agent sees pending requests using `list_pairing_requests` or the
`groundcontrol://pairing-requests` resource, then calls `request_pairing(name)`. The OTP has 8
Crockford base32 characters (excluding `I L O U`), displayed as `XXXX-XXXX` (40 bits). It is single
use, bound to the satellite name, and case-insensitive with hyphens ignored. The registration and OTP
share one deadline, default 120 seconds from registration (`--pairing-timeout`, `GC_PAIRING_TIMEOUT`);
generating or requesting the OTP again does not extend it. After expiry the satellite exits and must
be restarted. Repeated requests return the same OTP and cannot reset the failure counter.
This satellite-first flow requires an updated satellite script; older scripts cannot pair.

```
PRK = scrypt(OTP, salt = "gc1|" + name, n = 2^14, r = 8, p = 1, dklen = 32)   # hashlib.scrypt
```

1. Satellite sends `POST /v1/pair` with `{v, name, registration_id, cnonce, info{os,user,workdir,temp_dir,pyver,caps[]}, proof}`:
   - `cnonce`: 16 random bytes, base64
   - `proof = base64(HMAC(PRK, "pair" | name | cnonce))`
   - `info.ttl_s`: the inactivity timeout the human chose (`0` = no limit; see section 8)
   - `info.max_lifetime_s`: the hard cap on the total session lifetime (`0` = no cap)
   - `info.offline_grace_s`: how long the relay keeps the session without a poll (`0` = no limit, so only the TTL and maximum lifetime end it; absent or invalid = 600)
   - `info.remote_approval`, `info.remote_admin`: whether the approval page is enabled (section 11); `info.mode` and `info.version` are informational
   - `info.temp_dir`: the private session temporary directory, allowed alongside `workdir` and removed on normal shutdown
   - in every `HMAC(K, a | b | c)`, `|` is the literal byte `0x7c` between the parts, and nonces are used in their transmitted base64 text form
2. The relay checks that an unexpired, unused OTP exists for `name` and verifies `proof`. On success it burns the OTP and replies `{v, session, snonce, ttl, sproof}` (`ttl` in seconds, `0` = no limit):
   - `sproof = base64(HMAC(PRK, "srv" | cnonce | snonce))`
3. The satellite verifies `sproof`. Both sides derive two directional keys and a fingerprint:

```
K_s2r = HMAC(PRK, "s2r" | cnonce | snonce | session)    # satellite -> relay
K_r2s = HMAC(PRK, "r2s" | cnonce | snonce | session)    # relay -> satellite
fingerprint = first 6 hex digits of SHA256(K_s2r | K_r2s)
```

4. Both sides display the fingerprint, and the agent can show it so the user can compare.
5. A wrong proof increments the attempt counter for that OTP. After 3 failures the OTP is invalidated (`429`).

Known limit: someone who captures the `pair` message (it travels inside the tunnel) can try OTPs offline. scrypt makes each guess costly, but 40 bits is not unbreakable for a well-resourced attacker, which is why HTTPS or a trusted tunnel is required. Registrations can be spoofed or consume pending-request capacity; they do not establish trust.

## 4. Message authentication

Every request after `pair` carries headers:

| Header | Value |
|---|---|
| `X-GC-Session` | session id |
| `X-GC-Seq` | per-direction counter |
| `X-GC-Mac` | `base64(HMAC(K, "gc1\n" + session + "\n" + seq + "\n" + METHOD + " " + api_path + "\n" + body_bytes))` |

- Satellite requests use `K_s2r`. There are **two independent counters**, one for `poll` and one for `event` (which also covers `bye`), because a long poll is outstanding while events are posted and each counter must see its requests in order. Each counter grows by 1 per HTTP request. The relay accepts `seq == last + 1`, or a repeat of `last` with an identical body (a retry). Anything else gets `409`. The route is part of the MAC, so a request cannot be replayed on another route.
- Relay responses (`200` and `204`, including an empty `204` body) carry the same three headers, MACed with `K_r2s`. The response **echoes the request's `seq`** (instead of a counter of its own) and its MAC label is `STATUS api_path`, for example `200 /v1/poll`, in place of `METHOD api_path`. The satellite verifies session, seq and MAC of every response and stops the session if one fails. Because handlers are idempotent a retry is simply processed again, so no response cache is needed.
- In addition each relay message has its own `mseq` (section 6): the satellite ignores any message whose `mseq` is not greater than the last one handled, so forged, reordered or replayed commands are rejected.
- A bad MAC gets `401` and the message is ignored. Error responses (`4xx`) and `410` are not authenticated; the satellite treats `410` as "session ended" and any other error as fatal for that call.

## 5. Routes

All bodies are JSON with `"v": 1`.

| Route | Request body | Response |
|---|---|---|
| `POST /v1/pair/register` | `{name, registration_id}` | `200 {v, expires_in_s}` or `409` name in use |
| `POST /v1/pair/cancel` | `{name, registration_id}` | `200` or `404` no matching request |
| `POST /v1/pair` | see section 3 | `200` session data |
| `POST /v1/poll` | `{ack}`: highest relay `mseq` handled | `200 {messages:[...]}` when work is waiting, else `204` after about 25 s |
| `POST /v1/event` | `{id, kind, ...}` | `200` |
| `POST /v1/bye` | `{reason}` | `200` |
| `GET /satellite.py`, `GET /satellite.py.sha256` | none | download (no authentication) |
| `GET /approve` and `/v1/approver/*` | see section 11 | approval page and its API (phone, not the satellite) |

Relay messages are redelivered until acknowledged through `ack`, so a lost response does not lose a command. Satellite events are idempotent per `(id, n)`.

## 6. Relay messages (agent requests)

Each has `id` (request id), `mseq` (strictly increasing per session) and `type`. The verbs `exec`, `shell`, `read_file`, `write_file`, `list_dir` and `get_policy` also carry `reason`: a short plain-text justification written by the agent (required, at most 200 characters; the relay strips control characters and ANSI escapes and truncates with an ellipsis, and the satellite sanitises it again). The satellite shows it clearly labelled as the agent's unverified claim, next to the verbatim command where applicable, and **never uses it for policy decisions**.

| `type` | Fields |
|---|---|
| `exec` | `argv[]`, `cwd`, `timeout_s`, `reason`, `env{}` (not supported: a non-empty `env` is refused) |
| `shell` | `command`, `cwd`, `timeout_s`, `reason` |
| `read_file` | `path`, `offset`, `max_bytes`, `reason` |
| `write_file` | `path`, `content_b64`, `create_dirs`, `reason` (decoded size at most 180 KB; the diff is shown locally before approval) |
| `list_dir` | `path`, `reason` |
| `get_policy` | `reason`; automatically shares parsed effective rules and mode, not the policy file |
| `cancel` | `target` (request id); does not count as the in-flight request |
| `end` | `reason`: the satellite says goodbye, ends the session and **exits** |
| `approval`, `rule`, `mode` | signed messages from the approval page, carried unchanged by the relay (section 11) |

## 7. Satellite events (`/v1/event`)

- `pending`: the human is being asked. With remote approval it also carries `display` (the satellite's plain-text rendering of the request), `digest` (SHA-256 hex of the UTF-8 `display`) and `remote_ok` (false when the rendering exceeds 48 KB, so the phone can only deny).
- `approved{by[, expires_in_s]}` with `by` one of `user`, `phone`, `policy`, `mode`; after a human approval (`user` or `phone`) `expires_in_s` carries the reset inactivity deadline. Or `denied{reason, by}` with `by` one of `policy`, `user`, `timeout` (nobody answered), `agent`, `session`.
- `output{stream:"stdout"|"stderr", n, data_b64}`: chunks of at most 64 KB (the reference satellite sends 32 KB, so the base64 body stays below 64 KB), `n` increasing per request. `read_file` streams the file content the same way on `stdout`.
- `exit{code, signal, total_bytes, truncated, timed_out, cancelled, duration_s}`. `code` is `null` when a signal ended the process; `total_bytes` counts everything the process wrote, `truncated` says the 1 MB cap cut the output.
- `result{...}`: answer to file verbs (`read_file`: `size, offset, bytes, truncated`; `write_file`: `path, bytes, created`; `list_dir`: `path, entries[{name,type,size,mtime}], truncated`) or `get_policy` (`policy` with mode and effective rules).
- `error{message[, cancelled]}`: for example path outside the workdir, or a request cancelled before it ran.
- `extend{expires_in_s}` (id `session`): the human extended the session locally; the relay moves its deadline, never past the maximum lifetime. Only the satellite can do this.
- `approver_register{auth_hash, admin, auto_max_s}` (id `session`): sent once after pairing with `--remote-approval on`. `auth_hash` is `SHA256(auth_token)` in hex (section 11); later registrations are ignored.
- `remote_rejected{message_type, target, reason}` (id `session` or the request id): the satellite ignored a remote message; the relay shows the last few on the approval page.

## 8. Limits and behaviour

- **One in-flight request** per satellite. A second request while one is running gets `busy` at once (no hidden queue).
- Body max 256 KB; output cap per request 1 MB; file read cap 1 MB; default timeout 120 s, maximum 1 h.
- Session TTL (default 2 h) is an **inactivity timeout**: every human approval (terminal or phone) resets the remaining time to the TTL; denials, policy or mode auto-allows and agent activity do not. `/extend` at the satellite adds time. The maximum lifetime (default 12 h) is a hard cap that neither approvals nor `/extend` can raise; with `ttl` 0 (no inactivity limit) it still applies. Both are enforced on both sides.
- No poll for 60 s marks the satellite offline; after the satellite's `info.offline_grace_s` (10 minutes if it sent none) the session ends. A request for an offline satellite is refused at once.
- During a network outage the satellite retries the same request (same `seq` and body) with backoff up to 15 s until the relay answers or its offline grace runs out. It retries connection errors, incomplete responses, `408`, `429`, `502`, `503`, `504`, and `200`/`204` answers without an `X-GC-Mac` header (a captive portal or proxy page). A response whose MAC is present but does not verify still stops the session, and other errors (for example `404` after a relay restart) are not retried.
- Ending: `end` from the relay (MCP tool `end_session`), `bye` from the satellite, TTL or maximum lifetime expiry, or Ctrl-C at the satellite. The satellite exits in all cases.

## 9. HTTP status codes

`200` ok, `204` nothing to do, `400` malformed or unsupported `v`, `401` bad MAC or proof, `404` unknown session, pairing or route, `409` bad sequence, name in use or OTP not yet issued, `410` session ended, `413` too large, `429` pairing attempts exhausted, `503` pairing-request capacity reached.

## 10. Open details

Settled by the MVP:

- Error bodies are `{"error": code, "message": text}`.
- No response cache: handlers are idempotent and the response echoes the request `seq`.
- `env{}` in `exec` is not supported; the satellite refuses a non-empty `env`.

Still open:

- Per-session rate limiting of pairing attempts across names.
- Resuming a session after a satellite restart (today a restart needs a new pairing).

## 11. Remote approval (approval page API)

Opt-in at the satellite with `--remote-approval on`; see [remote-approval.md](remote-approval.md) for the security model and user guide. The API is client-agnostic: any client that knows the secret and follows this section can act as an approver.

### Keys

The satellite draws a random 16-byte secret `S` and prints `<relay>/approve#<base64url(S) without padding>` and a QR code of it at the terminal only. `S` is never sent to the relay.

```
auth_token = HMAC-SHA256(S, "gc1-approver-auth")    # 32 bytes, sent as base64url without padding
sign_key   = HMAC-SHA256(S, "gc1-approver-sign")    # never leaves the satellite and the approver client
```

The satellite registers `SHA256(auth_token)` with the event `approver_register` (section 7). The relay stores only that hash.

### Signed messages

As in section 3, `|` is the literal byte `0x7c` between the UTF-8 parts, and MACs are standard base64 with padding. `exp` is a Unix time in seconds (clients use now plus 5 minutes); `nonce` is 16 to 64 characters of `[A-Za-z0-9_-]`, random and used once.

```
decision: HMAC(sign_key, "gc1-approve" | session | request_id | digest | decision | exp | nonce)
rule:     HMAC(sign_key, "gc1-rule" | session | rule_text | exp | nonce)
mode:     HMAC(sign_key, "gc1-mode" | session | mode | duration_s | exp | nonce)
```

- `digest` is SHA-256 (lower-case hex) of the UTF-8 display text **as shown by the client**. Clients must compute it themselves and never sign a digest received from the relay.
- `decision` is `approve` or `deny`.
- `rule_text` is a policy rule as a JSON object (same fields as a `[[rule]]` in `policy.toml`), signed and sent as the exact same text.
- `mode` is `timed-auto` with `0 < duration_s <= auto_max_s`, or `ask` with `duration_s` 0 to end a window.

The satellite accepts a message only if the session matches, the MAC is valid, `now - 60 <= exp <= now + 960` and the nonce is new. For `approval` it also requires that `target` is the request currently waiting for a human and that `digest` equals the digest of its own rendering, and the first answer (terminal or phone) wins. `deny` can carry `reason` (at most 200 characters after sanitising), which is not covered by the MAC. `rule` and `mode` are honoured only with `--remote-admin`. Remote rules are session-only, are evaluated like other rules (deny wins), and an allow rule needs an exact `command` for `shell` and a non-wildcard program name in `argv` for `exec`. Anything else is ignored, logged in the audit log and reported with the event `remote_rejected`.

### Routes

All approver routes require the `Authorization` header with the scheme `Bearer` followed by base64url(`auth_token`); an unknown token gets `401`, a token for an ended session `410`. They are plain HTTP routes, not MCP tools or resources, so the agent cannot use them. JSON bodies carry `"v": 1` and are limited to 16 KB. API responses carry `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

| Route | Request body | Response |
|---|---|---|
| `GET /approve`, `/approve.js`, `/approve.css`, `/approve-sw.js`, `/approve.webmanifest`, `/approve-icon.svg` | none (no authentication) | static page with a strict Content Security Policy (no inline code, no third-party sources) |
| `GET /v1/approver/state` | none | `200` state (below) |
| `GET /v1/approver/events` | none | `200 text/event-stream`: `event: state` with the state whenever it changes, comments as keepalives; closes after about 60 s or at session end, clients reconnect |
| `POST /v1/approver/decision` | `{request_id, digest, decision, exp, nonce, mac, reason}` | `202` forwarded, `409` not waiting for approval |
| `POST /v1/approver/admin` | `{kind:"rule", rule, exp, nonce, mac}` or `{kind:"mode", mode, duration_s, exp, nonce, mac}` | `202` forwarded, `403` without `--remote-admin` |
| `POST /v1/approver/push` | `{subscription}` (a Web Push subscription as from `PushSubscription.toJSON()`) | `200`, `400` unsupported push service, `501` push not configured |

State: `{v, session, name, fingerprint, state ("online", "offline" or "ended"), end_reason, admin, auto_max_s, expires_at, ends_at, server_time, pending[{id, type, display, digest, remote_ok}], notices[{ts, type, target, reason}], push_key, push_subscribed}`. Times are Unix seconds from the server clock (`expires_at`: inactivity deadline, `ends_at`: maximum lifetime, `null` for no limit). `push_key` is the VAPID public key (base64url, uncompressed P-256 point) or `null`. Push payloads are `{title, body, name}` with the satellite name and no command text.

The token selects the session, so one client can serve several sessions by keeping one secret per session and sending each request with that session's token. A client must sign only with the `sign_key` of the secret it authenticated with, over that session's id.

The relay forwards accepted bodies to the satellite as relay messages through `poll` with the usual `mseq` (section 6): `approval{target, session, digest, decision, exp, nonce, mac, reason}`, `rule{session, rule, exp, nonce, mac}` and `mode{session, mode, duration_s, exp, nonce, mac}`. It only checks the token and the format; the satellite verifies everything else, so a compromised relay can withhold or delay answers but cannot produce a valid approval.

Push notifications carry no request details, only `{title, body}` naming the satellite; the client fetches the details through the routes above. Subscription endpoints are limited to HTTPS on `fcm.googleapis.com`, `jmt17.google.com`, `push.services.mozilla.com`, `push.apple.com`, `notify.windows.com`, or their subdomains, on the default port or port 443 and without embedded credentials.
