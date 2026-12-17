'use strict';
// Groundcontrol remote approval page (docs/remote-approval.md).
//
// The approver secret S comes from the URL fragment (never sent to a server), is kept in IndexedDB on
// this device and is used only with WebCrypto:
//   auth_token = HMAC(S, "gc1-approver-auth")   sent to the relay in the Authorization header
//   sign_key   = HMAC(S, "gc1-approver-sign")   signs decisions; never leaves this device
// A decision signs SHA-256 of the text displayed here (never a digest supplied by the relay), so the
// satellite rejects it if the relay showed different text from the real request.

const enc = new TextEncoder();
const $ = (id) => document.getElementById(id);
const api = (p) => new URL(p, location.href).href;

let secret = null;     // Uint8Array(16)
let token = null;      // base64url auth_token
let signKey = null;    // CryptoKey (HMAC, sign only)
let state = null;
let clockOffset = 0;   // local seconds minus server seconds (display only)
let shownKey = '';
let adminPending = null;
let messageUntil = 0;  // keep a transient message visible for a few seconds

// -- encoding helpers ---------------------------------------------------------------------------

function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function fromB64url(text) {
  const t = text.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '==='.slice((t.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}
async function hmacRaw(keyBytes, text) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(text)));
}
async function sha256hex(text) {
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}
async function sign(parts) {
  return b64(new Uint8Array(await crypto.subtle.sign('HMAC', signKey, enc.encode(parts.join('|')))));
}
function nonce() {
  return b64url(crypto.getRandomValues(new Uint8Array(18)));
}
function fmtLeft(s) {
  if (s === null || s === undefined) return 'no limit';
  s = Math.max(0, Math.floor(s));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return h ? `${h}h ${String(m).padStart(2, '0')}m` : `${m}m ${String(s % 60).padStart(2, '0')}s`;
}

// -- secret storage (IndexedDB) -------------------------------------------------------------------

function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('groundcontrol-approver', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function kv(mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction('kv', mode);
    const req = fn(tx.objectStore('kv'));
    tx.oncomplete = () => resolve(req && req.result);
    tx.onerror = () => reject(tx.error);
  });
}
const saveSecret = (s) => kv('readwrite', (st) => st.put(s, 'secret'));
const loadSecret = () => kv('readonly', (st) => st.get('secret'));
const dropSecret = () => kv('readwrite', (st) => st.delete('secret'));

async function useSecret(s) {
  secret = s;
  token = b64url(await hmacRaw(secret, 'gc1-approver-auth'));
  const raw = await hmacRaw(secret, 'gc1-approver-sign');
  signKey = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

async function forget(message) {
  secret = token = signKey = null;
  state = null;
  shownKey = '';
  try { await dropSecret(); } catch (e) { /* ignore */ }
  $('pending').replaceChildren();
  $('admin').hidden = true;
  $('tools').hidden = true;
  $('empty').hidden = true;
  $('enrol').hidden = false;
  $('session').textContent = 'Not enrolled';
  showStatus(message);
}

function parseFragment(text) {
  const i = text.indexOf('#');
  if (i < 0) return null;
  try {
    const s = fromB64url(text.slice(i + 1));
    return s.length === 16 ? s : null;
  } catch (e) {
    return null;
  }
}

// -- server communication -------------------------------------------------------------------------

async function call(path, body) {
  const r = await fetch(api(path), {
    method: body ? 'POST' : 'GET', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
    headers: Object.assign({ Authorization: 'Bearer ' + token }, body ? { 'Content-Type': 'application/json' } : {}),
    body: body ? JSON.stringify(Object.assign({ v: 1 }, body)) : undefined,
  });
  if (r.status === 401 || r.status === 410) {
    await forget(r.status === 410 ? 'The session has ended. The secret was discarded.'
      : 'This device is not enrolled for an active session. The secret was discarded.');
    throw new Error('gone');
  }
  let data = {};
  try { data = await r.json(); } catch (e) { data = {}; }
  if (!r.ok) throw new Error(data.message || ('HTTP ' + r.status));
  return data;
}

async function stream() {
  // Server-sent events read with fetch(), because EventSource cannot send the Authorization header.
  while (token) {
    try {
      const r = await fetch(api('v1/approver/events'), {
        cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
        headers: { Authorization: 'Bearer ' + token, Accept: 'text/event-stream' },
      });
      if (r.status === 401 || r.status === 410) {
        await forget(r.status === 410 ? 'The session has ended. The secret was discarded.'
          : 'This device is not enrolled for an active session. The secret was discarded.');
        return;
      }
      if (!r.ok || !r.body) throw new Error('HTTP ' + r.status);
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          const data = block.split('\n').filter((l) => l.startsWith('data: ')).map((l) => l.slice(6)).join('\n');
          if (data) render(JSON.parse(data));
        }
      }
    } catch (e) {
      showStatus('Connection problem, retrying: ' + e.message);
      await new Promise((res) => setTimeout(res, 3000));
    }
  }
}

// -- rendering ------------------------------------------------------------------------------------

function showStatus(text, sticky) {
  if (!sticky) messageUntil = Date.now() + 8000;
  const el = $('status');
  el.textContent = text || '';
  el.hidden = !text;
}

function flags(text) {
  const out = [];
  if (/[^\x20-\x7e\n]/.test(text)) out.push('contains non-ASCII characters');
  if (/[\x00-\x09\x0b-\x1f\x7f]/.test(text)) out.push('contains control characters');
  if (/\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\U[0-9a-f]{8}/.test(text)) out.push('contains escaped control characters');
  if (text.split('\n').some((l) => l.length > 200)) out.push('has very long lines');
  return out;
}

function render(s) {
  state = s;
  clockOffset = Date.now() / 1000 - s.server_time;
  $('enrol').hidden = true;
  $('tools').hidden = false;
  $('session').textContent = `${s.name} (${s.state}), fingerprint ${s.fingerprint}`;
  $('admin').hidden = !s.admin;
  $('auto-min').max = String(Math.max(1, Math.floor((s.auto_max_s || 60) / 60)));
  $('push-state').textContent = !s.push_key ? 'Notifications are not configured on this server.'
    : (s.push_subscribed ? 'Notifications are enabled for this session.' : '');
  $('push-go').disabled = !s.push_key;
  updateTimes();
  const notes = $('notices');
  notes.replaceChildren();
  for (const n of s.notices || []) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = `${n.ts}: the satellite ignored a ${n.type} message (${n.reason})`;
    notes.appendChild(p);
  }
  notes.hidden = !(s.notices || []).length;
  const key = s.pending.map((r) => r.id + ':' + r.digest).join(',');
  if (key === shownKey) return;
  shownKey = key;
  const list = $('pending');
  list.replaceChildren();
  $('empty').hidden = s.pending.length > 0;
  for (const r of s.pending) list.appendChild(card(r));
}

function updateTimes() {
  const s = state;
  if (!s || Date.now() < messageUntil) return;
  const now = Date.now() / 1000 - clockOffset;
  const left = s.expires_at ? s.expires_at - now : null;
  const ends = s.ends_at ? new Date((s.ends_at + clockOffset) * 1000).toLocaleString() : 'no limit';
  showStatus(s.state === 'ended' ? 'Session ended: ' + (s.end_reason || '')
    : `Inactivity time left: ${fmtLeft(left)}. Session ends by: ${ends}.`, true);
}

function card(r) {
  const c = document.createElement('div');
  c.className = 'card';
  const h = document.createElement('h2');
  h.textContent = `${state.name}: ${r.type} request ${r.id}`;
  const pre = document.createElement('pre');
  pre.textContent = r.display;                      // text only, never HTML
  const warn = document.createElement('div');
  warn.className = 'flags';
  const f = flags(pre.textContent);
  warn.textContent = f.length ? 'Check carefully: ' + f.join(', ') + '.' : '';
  const claim = document.createElement('p');
  claim.className = 'claim';
  claim.textContent = 'The last line is the agent\'s own claim. It is not verified and not used for decisions.';
  const reason = document.createElement('input');
  reason.type = 'text';
  reason.maxLength = 200;
  reason.placeholder = 'Optional reason for the agent (deny)';
  const ok = document.createElement('button');
  ok.className = 'approve';
  ok.textContent = 'Approve';
  ok.disabled = !r.remote_ok;
  const no = document.createElement('button');
  no.className = 'deny';
  no.textContent = 'Deny';
  const out = document.createElement('p');
  out.className = 'result';
  if (!r.remote_ok) out.textContent = 'Too long to approve on the phone: answer at the terminal or deny here.';
  const send = async (decision) => {
    ok.disabled = no.disabled = true;
    try {
      // Hash what is displayed, not anything the relay says about it.
      const digest = await sha256hex(pre.textContent);
      const exp = Math.floor(Date.now() / 1000) + 300;
      const n = nonce();
      const mac = await sign(['gc1-approve', state.session, r.id, digest, decision, String(exp), n]);
      await call('v1/approver/decision', {
        request_id: r.id, digest, decision, exp, nonce: n, mac, reason: decision === 'deny' ? reason.value : '',
      });
      out.textContent = `Sent (${decision}). The satellite checks the signature; the request disappears when it is answered.`;
    } catch (e) {
      out.textContent = 'Failed: ' + e.message;
      ok.disabled = !r.remote_ok;
      no.disabled = false;
    }
  };
  ok.addEventListener('click', () => send('approve'));
  no.addEventListener('click', () => send('deny'));
  c.append(h, warn, pre, claim, ok, no, reason, out);
  return c;
}

// -- remote admin ---------------------------------------------------------------------------------

function review(kind, fields, text) {
  adminPending = { kind, fields };
  $('admin-text').textContent = text;
  $('admin-review').hidden = false;
}

async function signAdmin() {
  const p = adminPending;
  if (!p || !state) return;
  adminPending = null;
  $('admin-review').hidden = true;
  const exp = Math.floor(Date.now() / 1000) + 300;
  const n = nonce();
  const mac = p.kind === 'rule'
    ? await sign(['gc1-rule', state.session, p.fields.rule, String(exp), n])
    : await sign(['gc1-mode', state.session, p.fields.mode, String(p.fields.duration_s), String(exp), n]);
  try {
    await call('v1/approver/admin', Object.assign({ kind: p.kind, exp, nonce: n, mac }, p.fields));
    showStatus('Sent. The satellite verifies and applies it; rejected messages are listed below.');
  } catch (e) {
    showStatus('Failed: ' + e.message);
  }
}

// -- push -----------------------------------------------------------------------------------------

async function enablePush() {
  if (!state || !state.push_key) return;
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    $('push-state').textContent = 'This browser does not support web push here. On iOS 16.4 or later, add this page to the Home Screen and open it from there.';
    return;
  }
  try {
    const reg = await navigator.serviceWorker.register('approve-sw.js', { scope: './' });
    await navigator.serviceWorker.ready;
    const perm = await Notification.requestPermission();
    if (perm !== 'granted') throw new Error('permission ' + perm);
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64url(state.push_key) });
    await call('v1/approver/push', { subscription: sub.toJSON() });
    $('push-state').textContent = 'Notifications are enabled for this session.';
  } catch (e) {
    $('push-state').textContent = 'Could not enable notifications: ' + e.message;
  }
}

// -- start ----------------------------------------------------------------------------------------

async function enrolFrom(text) {
  const s = parseFragment(text);
  if (!s) {
    showStatus('That is not a valid enrolment link.');
    return false;
  }
  await saveSecret(s);
  await useSecret(s);
  shownKey = '';
  return true;
}

async function start() {
  $('enrol-go').addEventListener('click', async () => {
    if (await enrolFrom($('enrol-link').value.trim())) {
      $('enrol-link').value = '';
      showStatus('Enrolled. Connecting...');
      stream();
    }
  });
  $('forget').addEventListener('click', () => forget('Forgotten. Scan a new QR code to enrol again.'));
  $('push-go').addEventListener('click', enablePush);
  $('rule-go').addEventListener('click', () => {
    const text = $('rule-text').value.trim();
    try {
      const d = JSON.parse(text);
      if (typeof d !== 'object' || d === null || Array.isArray(d)) throw new Error('a rule is a JSON object');
    } catch (e) {
      showStatus('Invalid rule: ' + e.message);
      return;
    }
    review('rule', { rule: text }, `Add this rule for session ${state.session} (${state.name}):\n${text}`);
  });
  $('auto-go').addEventListener('click', () => {
    const minutes = Math.floor(Number($('auto-min').value));
    const dur = minutes * 60;
    if (!(minutes > 0) || dur > state.auto_max_s) {
      showStatus(`Choose between 1 and ${Math.floor(state.auto_max_s / 60)} minutes.`);
      return;
    }
    review('mode', { mode: 'timed-auto', duration_s: dur },
      `Switch session ${state.session} (${state.name}) to timed-auto for ${minutes} minutes:\n` +
      'exec, write_file, read_file and list_dir requests that no rule denies or asks about run without asking. Never shell.');
  });
  $('auto-stop').addEventListener('click', () => review('mode', { mode: 'ask', duration_s: 0 },
    `End the timed-auto window of session ${state.session} (${state.name}) now.`));
  $('admin-sign').addEventListener('click', signAdmin);
  $('admin-cancel').addEventListener('click', () => { adminPending = null; $('admin-review').hidden = true; });
  setInterval(updateTimes, 1000);

  if (location.hash.length > 1) {
    const ok = await enrolFrom(location.href);
    history.replaceState(null, '', location.pathname + location.search);   // drop the secret from the URL
    if (!ok) return;
  } else {
    const s = await loadSecret().catch(() => null);
    if (!s) {
      $('enrol').hidden = false;
      return;
    }
    await useSecret(new Uint8Array(s));
  }
  stream();
}

start();
