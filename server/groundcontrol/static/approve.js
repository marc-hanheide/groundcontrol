'use strict';
// Groundcontrol remote approval page (docs/remote-approval.md).
//
// Each enrolled satellite has its own approver secret S, its own tab and its own live connection. S
// comes from the URL fragment (never sent to a server), is kept in IndexedDB on this device and is used
// only with WebCrypto:
//   auth_token = HMAC(S, "gc1-approver-auth")   sent to the relay in the Authorization header
//   sign_key   = HMAC(S, "gc1-approver-sign")   signs decisions; never leaves this device
// A decision signs SHA-256 of the text displayed here (never a digest supplied by the relay), so the
// satellite rejects it if the relay showed different text from the real request. Every signed message
// uses the sign_key of the tab it is sent from and the session id that tab was bound to.

const enc = new TextEncoder();
const $ = (id) => document.getElementById(id);
const api = (p) => new URL(p, location.href).href;
const TITLE = 'Groundcontrol approvals';

let entries = [];        // enrolled satellites, in tab order
let active = null;       // the entry whose tab is shown
let adminPending = null; // {entry, kind, fields} while the user reviews an admin message
let wanted = new URLSearchParams(location.search).get('satellite');   // tab to open (from a notification)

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
async function sign(e, parts) {
  return b64(new Uint8Array(await crypto.subtle.sign('HMAC', e.signKey, enc.encode(parts.join('|')))));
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
const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
const label = (e) => (e.state ? e.state.name : 'A satellite');

// -- secret storage (IndexedDB) -------------------------------------------------------------------
// Key 'satellites': the list of entry ids in tab order. Key <entry id>: that satellite's secret S.
// The entry id is 'sat:' + hex(SHA-256(auth_token)), so the same secret always maps to the same entry.
// A secret stored by older versions of this page under the key 'secret' is migrated on start.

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
const ids = () => entries.filter((x) => !x.gone).map((x) => x.id);
const saveEntry = (e) => kv('readwrite', (st) => {
  st.put(e.secret, e.id);
  st.delete('secret');                             // legacy single-secret key
  return st.put(ids(), 'satellites');
});
const dropEntry = (e) => kv('readwrite', (st) => {
  st.delete(e.id);
  return st.put(ids(), 'satellites');
});

async function loadSecrets() {
  const out = [];
  const list = (await kv('readonly', (st) => st.get('satellites'))) || [];
  for (const id of Array.isArray(list) ? list : []) {
    const s = await kv('readonly', (st) => st.get(id));
    if (s) out.push({ secret: new Uint8Array(s), legacy: false });
  }
  const old = await kv('readonly', (st) => st.get('secret'));
  if (old) out.push({ secret: new Uint8Array(old), legacy: true });
  return out.filter((x) => x.secret.length === 16);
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

// -- enrolled satellites --------------------------------------------------------------------------

async function makeEntry(secret) {
  const tokenBytes = await hmacRaw(secret, 'gc1-approver-auth');
  const raw = await hmacRaw(secret, 'gc1-approver-sign');
  return {
    id: 'sat:' + hex(await crypto.subtle.digest('SHA-256', tokenBytes)),
    secret,
    token: b64url(tokenBytes),
    signKey: await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
    session: null,       // bound on the first state; never changes afterwards
    state: null,
    clockOffset: 0,      // local seconds minus server seconds (display only)
    shownKey: '',
    message: '',
    messageUntil: 0,     // keep a transient message visible for a few seconds
    pushNote: '',
    fresh: false,        // enrolled just now: replaces older entries for the same satellite
    gone: false,
    ctrl: null,
    list: null,
    tab: null,
  };
}

function attach(e) {
  e.list = document.createElement('div');
  e.list.hidden = true;
  $('pending').appendChild(e.list);
  e.tab = document.createElement('button');
  e.tab.type = 'button';
  e.tab.className = 'tab';
  e.tab.setAttribute('role', 'tab');
  e.tab.addEventListener('click', () => select(e));
  $('tabs').insertBefore(e.tab, $('tab-add'));
  entries.push(e);
  updateTab(e);
}

async function enrol(secret, fresh) {
  const e = await makeEntry(secret);
  const known = entries.find((x) => x.id === e.id && !x.gone);
  if (known) {
    select(known);
    setStatus(known, 'This satellite is already enrolled on this device.');
    return known;
  }
  e.fresh = fresh;
  attach(e);
  await saveEntry(e);
  select(e);
  setStatus(e, 'Enrolled. Connecting...');
  watch(e);
  return e;
}

async function remove(e, message) {
  if (e.gone) return;
  e.gone = true;
  if (e.ctrl) e.ctrl.abort();
  entries = entries.filter((x) => x !== e);
  e.tab.remove();
  e.list.remove();
  if (adminPending && adminPending.entry === e) cancelReview();
  try { await dropEntry(e); } catch (err) { /* ignore */ }
  e.secret = e.signKey = e.token = null;
  if (active === e) select(entries[0] || null);
  updateTitle();
  setStatus(active, message);
}

function select(e) {
  if (adminPending && adminPending.entry !== e) cancelReview();
  active = e;
  for (const x of entries) {
    x.list.hidden = x !== e;
    x.tab.classList.toggle('active', x === e);
    x.tab.setAttribute('aria-selected', String(x === e));
  }
  $('tabs').hidden = entries.length === 0;
  $('enrol').hidden = !!e;
  renderActive();
}

// -- server communication -------------------------------------------------------------------------

async function ended(e, r) {
  if (r.status !== 401 && r.status !== 410) return false;
  await remove(e, r.status === 410 ? `${label(e)}: the session has ended. Its secret was discarded.`
    : `${label(e)}: this device is not enrolled for an active session. The secret was discarded.`);
  return true;
}

async function call(e, path, body) {
  if (e.gone) throw new Error('the session has ended');
  const r = await fetch(api(path), {
    method: body ? 'POST' : 'GET', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
    headers: Object.assign({ Authorization: 'Bearer ' + e.token }, body ? { 'Content-Type': 'application/json' } : {}),
    body: body ? JSON.stringify(Object.assign({ v: 1 }, body)) : undefined,
  });
  if (await ended(e, r)) throw new Error('gone');
  let data = {};
  try { data = await r.json(); } catch (err) { data = {}; }
  if (!r.ok) throw new Error(data.message || ('HTTP ' + r.status));
  return data;
}

async function watch(e) {
  // One stream per enrolled satellite, so requests on background tabs are seen too. Server-sent events
  // are read with fetch(), because EventSource cannot send the Authorization header.
  while (!e.gone) {
    e.ctrl = new AbortController();
    try {
      const r = await fetch(api('v1/approver/events'), {
        cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: e.ctrl.signal,
        headers: { Authorization: 'Bearer ' + e.token, Accept: 'text/event-stream' },
      });
      if (await ended(e, r)) return;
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
          if (data) await onState(e, JSON.parse(data));
          if (e.gone) return;
        }
      }
    } catch (err) {
      if (e.gone) return;
      setStatus(e, 'Connection problem, retrying: ' + err.message);
      await sleep(3000);
    }
  }
}

// -- rendering ------------------------------------------------------------------------------------

function setStatus(e, text, sticky) {
  if (e) {
    e.message = text || '';
    if (!sticky) e.messageUntil = Date.now() + 8000;
    if (e === active) updateTimes();
    return;
  }
  if (active) return;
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

async function onState(e, s) {
  if (e.gone) return;
  if (e.session && s.session !== e.session) {      // a secret is only ever used for its own session
    await remove(e, `${label(e)}: the relay reported a different session. The secret was discarded.`);
    return;
  }
  if (!e.state) e.messageUntil = 0;                 // connected: replace "Connecting..." with the times
  e.session = s.session;
  e.state = s;
  e.clockOffset = Date.now() / 1000 - s.server_time;
  if (e.fresh) {                                    // re-enrolment replaces only the same satellite's entry
    e.fresh = false;
    for (const x of entries.slice()) {
      if (x !== e && x.state && (x.state.session === s.session || x.state.name === s.name)) {
        await remove(x, `Replaced the earlier enrolment of ${s.name}.`);
      }
    }
  }
  if (s.state === 'ended') {
    await remove(e, `${s.name}: session ended (${s.end_reason || 'no reason given'}). Its secret was discarded.`);
    return;
  }
  const key = s.pending.map((r) => r.id + ':' + r.digest).join(',');
  if (key !== e.shownKey) {
    e.shownKey = key;
    e.list.replaceChildren();
    for (const r of s.pending) e.list.appendChild(card(e, r));
  }
  updateTab(e);
  if (wanted && s.name === wanted) {
    wanted = null;
    select(e);
  } else if (e === active) {
    renderActive();
  }
}

function updateTab(e) {
  const s = e.state;
  const n = s ? s.pending.length : 0;
  const name = document.createElement('span');
  name.textContent = s ? `${s.name} (${s.state})` : 'connecting...';
  e.tab.replaceChildren(name);
  if (n) {
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = String(n);
    badge.title = `${n} waiting for approval`;
    e.tab.appendChild(badge);
  }
  e.tab.setAttribute('aria-label', (s ? `${s.name}, ${s.state}` : 'connecting') + (n ? `, ${n} waiting for approval` : ''));
  updateTitle();
}

function updateTitle() {
  const total = entries.reduce((sum, x) => sum + (x.state ? x.state.pending.length : 0), 0);
  document.title = total ? `(${total}) ${TITLE}` : TITLE;
}

function renderActive() {
  const e = active;
  const s = e && e.state;
  $('admin').hidden = !(s && s.admin);
  $('tools').hidden = !e;
  $('empty').hidden = !s || s.pending.length > 0;
  $('notices').hidden = true;
  if (!e) {
    $('session').textContent = 'Not enrolled';
    return;
  }
  $('session').textContent = s ? `${s.name} (${s.state}), fingerprint ${s.fingerprint}` : 'Connecting...';
  $('push-go').disabled = !(s && s.push_key);
  $('push-state').textContent = e.pushNote || (!s ? '' : !s.push_key ? 'Notifications are not configured on this server.'
    : (s.push_subscribed ? `Notifications are enabled for ${s.name}.` : ''));
  updateTimes();
  if (!s) return;
  $('auto-min').max = String(Math.max(1, Math.floor((s.auto_max_s || 60) / 60)));
  const notes = $('notices');
  notes.replaceChildren();
  for (const n of s.notices || []) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = `${n.ts}: the satellite ignored a ${n.type} message (${n.reason})`;
    notes.appendChild(p);
  }
  notes.hidden = !(s.notices || []).length;
}

function updateTimes() {
  const e = active;
  if (!e) return;
  const s = e.state;
  let text = e.message;
  if (s && Date.now() >= e.messageUntil) {
    const now = Date.now() / 1000 - e.clockOffset;
    const left = s.expires_at ? s.expires_at - now : null;
    const ends = s.ends_at ? new Date((s.ends_at + e.clockOffset) * 1000).toLocaleString() : 'no limit';
    text = `Inactivity time left: ${fmtLeft(left)}. Session ends by: ${ends}.`;
  }
  const el = $('status');
  el.textContent = text || '';
  el.hidden = !text;
}

function card(e, r) {
  const c = document.createElement('div');
  c.className = 'card';
  const h = document.createElement('h2');
  h.textContent = `${e.state.name}: ${r.type} request ${r.id}`;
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
      const mac = await sign(e, ['gc1-approve', e.session, r.id, digest, decision, String(exp), n]);
      await call(e, 'v1/approver/decision', {
        request_id: r.id, digest, decision, exp, nonce: n, mac, reason: decision === 'deny' ? reason.value : '',
      });
      out.textContent = `Sent (${decision}). The satellite checks the signature; the request disappears when it is answered.`;
    } catch (err) {
      out.textContent = 'Failed: ' + err.message;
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
  adminPending = { entry: active, kind, fields };
  $('admin-text').textContent = text;
  $('admin-review').hidden = false;
}

function cancelReview() {
  adminPending = null;
  $('admin-review').hidden = true;
}

async function signAdmin() {
  const p = adminPending;
  cancelReview();
  if (!p || p.entry !== active || p.entry.gone || !p.entry.session) return;
  const e = p.entry;
  const exp = Math.floor(Date.now() / 1000) + 300;
  const n = nonce();
  const mac = p.kind === 'rule'
    ? await sign(e, ['gc1-rule', e.session, p.fields.rule, String(exp), n])
    : await sign(e, ['gc1-mode', e.session, p.fields.mode, String(p.fields.duration_s), String(exp), n]);
  try {
    await call(e, 'v1/approver/admin', Object.assign({ kind: p.kind, exp, nonce: n, mac }, p.fields));
    setStatus(e, 'Sent. The satellite verifies and applies it; rejected messages are listed below.');
  } catch (err) {
    setStatus(e, 'Failed: ' + err.message);
  }
}

// -- push -----------------------------------------------------------------------------------------

async function enablePush() {
  const e = active;
  if (!e || !e.state || !e.state.push_key) return;
  const note = (text) => {
    e.pushNote = text;
    if (e === active) $('push-state').textContent = text;
  };
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    note('This browser does not support web push here. On iOS 16.4 or later, add this page to the Home Screen and open it from there.');
    return;
  }
  try {
    const reg = await navigator.serviceWorker.register('approve-sw.js', { scope: './' });
    await navigator.serviceWorker.ready;
    const perm = await Notification.requestPermission();
    if (perm !== 'granted') throw new Error('permission ' + perm);
    let sub = await reg.pushManager.getSubscription();
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64url(e.state.push_key) });
    await call(e, 'v1/approver/push', { subscription: sub.toJSON() });
    note(`Notifications are enabled for ${e.state.name}.`);
  } catch (err) {
    note('Could not enable notifications: ' + err.message);
  }
}

// -- start ----------------------------------------------------------------------------------------

async function enrolFrom(text) {
  const s = parseFragment(text);
  if (!s) {
    setStatus(active, 'That is not a valid enrolment link.');
    return false;
  }
  await enrol(s, true);
  return true;
}

async function start() {
  $('enrol-go').addEventListener('click', async () => {
    if (await enrolFrom($('enrol-link').value.trim())) $('enrol-link').value = '';
  });
  $('tab-add').addEventListener('click', () => { $('enrol').hidden = !$('enrol').hidden; });
  $('forget').addEventListener('click', () => {
    if (active) remove(active, `Forgot ${label(active)}. Scan its QR code to enrol again.`);
  });
  $('push-go').addEventListener('click', enablePush);
  $('rule-go').addEventListener('click', () => {
    if (!active || !active.state) return;
    const text = $('rule-text').value.trim();
    try {
      const d = JSON.parse(text);
      if (typeof d !== 'object' || d === null || Array.isArray(d)) throw new Error('a rule is a JSON object');
    } catch (err) {
      setStatus(active, 'Invalid rule: ' + err.message);
      return;
    }
    review('rule', { rule: text }, `Add this rule for session ${active.session} (${active.state.name}):\n${text}`);
  });
  $('auto-go').addEventListener('click', () => {
    if (!active || !active.state) return;
    const s = active.state;
    const minutes = Math.floor(Number($('auto-min').value));
    const dur = minutes * 60;
    if (!(minutes > 0) || dur > s.auto_max_s) {
      setStatus(active, `Choose between 1 and ${Math.floor(s.auto_max_s / 60)} minutes.`);
      return;
    }
    review('mode', { mode: 'timed-auto', duration_s: dur },
      `Switch session ${active.session} (${s.name}) to timed-auto for ${minutes} minutes:\n` +
      'exec, write_file, read_file and list_dir requests that no rule denies or asks about run without asking. Never shell.');
  });
  $('auto-stop').addEventListener('click', () => {
    if (!active || !active.state) return;
    review('mode', { mode: 'ask', duration_s: 0 },
      `End the timed-auto window of session ${active.session} (${active.state.name}) now.`);
  });
  $('admin-sign').addEventListener('click', signAdmin);
  $('admin-cancel').addEventListener('click', cancelReview);
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (ev) => {   // a notification was tapped
      const d = ev.data;
      if (!d || d.type !== 'gc-select' || typeof d.name !== 'string') return;
      const e = entries.find((x) => x.state && x.state.name === d.name);
      if (e) select(e);
      else wanted = d.name;
    });
  }
  setInterval(updateTimes, 1000);

  let stored = [];
  try { stored = await loadSecrets(); } catch (err) { stored = []; }
  for (const { secret, legacy } of stored) {
    const e = await makeEntry(secret);
    if (entries.some((x) => x.id === e.id)) {
      if (legacy) await kv('readwrite', (st) => st.delete('secret')).catch(() => null);
      continue;
    }
    attach(e);
    if (legacy) await saveEntry(e).catch(() => null);   // migrate the old single 'secret' key
    watch(e);
  }
  select(entries[0] || null);
  await enrolFromLocation();
  if (!entries.length) select(null);
  window.addEventListener('hashchange', enrolFromLocation);   // another link opened in this page
}

async function enrolFromLocation() {
  if (location.hash.length <= 1) return;
  const frag = location.href;
  history.replaceState(null, '', location.pathname + location.search);   // drop the secret from the URL
  await enrolFrom(frag);
}

start();
