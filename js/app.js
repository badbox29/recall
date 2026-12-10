/* Recall — app logic
 *
 * Reminders live on your Worker (D1), not in this browser: the Worker's cron
 * is what sends them, so it has to hold them. This page is a remote control —
 * it lists, creates, edits and deletes them through signed API calls, and
 * keeps a cached copy so the list shows instantly and survives being offline.
 *
 * Accounts use the same auth module as Rounds/Refectory (js/auth.js): a
 * 128-bit token or Google sign-in. There's no guest mode, because a guest
 * can't have a Worker send anything.
 */
'use strict';

const APP_VERSION         = '1.3.1';
// The Worker URL is never built in. Each browser stores its own (entered in
// the setup wizard or Settings), so anyone can run this page from the same
// GitHub repo against their own private Worker.

// Every key starts with "recall_": several apps share one github.io origin.
const STORAGE_KEY         = 'recall_data';
const STORAGE_AUTH_KEY    = 'recall_google_id_token';
const STORAGE_DISMISS_KEY = 'recall_token_upgrade_dismissed';
const STORAGE_WRITE_KEY   = 'recall_write_key';
const CACHE_KEY           = 'recall_cache';
const REG_KEY             = 'recall_registered';
const TAB_KEY             = 'recall_settings_tab';
const HMAC_SALT           = 'recall-hmac-v1';     // must match worker.js
const ACCOUNT_SALT        = 'recall-account-v1';  // must match worker.js

const REFRESH_MS          = 2 * 60_000;
const TICK_MS             = 30_000;
const LOCAL_FIELDS        = ['authMethod', 'userToken', 'workerUrl', 'linkedGoogle', 'accountVersion', 'firstName', 'lastName', 'username'];

// ── Small helpers ─────────────────────────────────────────────────
const $   = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
const pad = n => String(n).padStart(2, '0');
const dayKey = t => { const d = new Date(t); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
const toLocalInput = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
const fromLocalInput = s => { const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(s || ''); return m ? new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) : null; };
const fmtTime = t => new Date(t).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
const fmtFull = t => new Date(t).toLocaleString(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const deviceTz = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; } };
const appUrl = () => location.origin + location.pathname;
const firstUrl = text => { const m = String(text || '').match(/https?:\/\/[^\s<>"']+/i); return m ? m[0].replace(/[).,!?;:]+$/, '') : ''; };
const hostOf = u => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return u; } };
const REPEAT_LABEL = { daily: 'Daily', weekdays: 'Weekdays', weekly: 'Weekly', monthly: 'Monthly' };

const ls = {
  get(k)    { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : null; } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch { return false; } },
  remove(k) { try { localStorage.removeItem(k); } catch {} },
};

// "in 25 min", "in 3 hr 10 min", "in 2 days", "5 min ago"
function relTime(t, now = Date.now()) {
  const diff = t - now, abs = Math.abs(diff), min = Math.round(abs / 60_000);
  let s;
  if (min < 1) s = 'less than a minute';
  else if (min < 60) s = `${min} min`;
  else if (min < 48 * 60) { const h = Math.floor(min / 60), m = min % 60; s = `${h} hr${m ? ` ${m} min` : ''}`; }
  else s = `${Math.round(min / 1440)} days`;
  return diff >= 0 ? `in ${s}` : `${s} ago`;
}

function dayLabel(t) {
  const today = dayKey(Date.now()), d = dayKey(t);
  if (d === today) return 'Today';
  const tmr = new Date(); tmr.setDate(tmr.getDate() + 1);
  if (d === dayKey(tmr)) return 'Tomorrow';
  const yst = new Date(); yst.setDate(yst.getDate() - 1);
  if (d === dayKey(yst)) return 'Yesterday';
  const sameYear = new Date(t).getFullYear() === new Date().getFullYear();
  return new Date(t).toLocaleDateString(undefined, { weekday: 'long', month: 'short', day: 'numeric', ...(sameYear ? {} : { year: 'numeric' }) });
}

// ── Google sign-in readiness ──────────────────────────────────────
// The auth module waits for a "gis-ready" event. Its docs fire that from an
// inline onload attribute, which the page's CSP blocks, so it's wired here.
(() => {
  const ready = () => { window.gisReady = true; window.dispatchEvent(new Event('gis-ready')); };
  if (window.google?.accounts?.id) ready();
  else document.getElementById('gis-script')?.addEventListener('load', ready, { once: true });
})();

// ── State ─────────────────────────────────────────────────────────
const App = {
  data: null,
  reminders: [],
  settings: null,
  conn: null,               // null | 'busy' | 'ok' | 'offline' | 'bad' | 'session-expired'
  lastSyncAt: 0,
  lastMsg: '',
  refreshing: null,
  timers: { refresh: null, tick: null, due: null },
  authPromptOpen: false,
  tab: location.hash === '#sent' ? 'sent' : 'upcoming',
  editing: null,            // reminder id being edited
  prefillTitle: '',
  popup: false,
};

// ── Account data (device-local) ───────────────────────────────────
function defaultData() {
  return { authMethod: null, userToken: Auth.generateToken(), workerUrl: '', accountVersion: 2, lastModified: Date.now() };
}
function mergeData(raw) {
  const d = defaultData();
  if (!isObj(raw)) return d;
  const out = { ...d };
  for (const k of [...LOCAL_FIELDS, 'lastModified']) if (raw[k] !== undefined && raw[k] !== null) out[k] = raw[k];
  out.accountVersion = 2;
  return out;
}
function saveLocal() { ls.set(STORAGE_KEY, App.data); }

function saveCache() { ls.set(CACHE_KEY, { reminders: App.reminders, at: App.lastSyncAt, settings: App.settings }); }
function loadCache() {
  const c = ls.get(CACHE_KEY);
  if (!c) return;
  App.reminders = Array.isArray(c.reminders) ? c.reminders : [];
  App.lastSyncAt = c.at || 0;
  App.settings = c.settings || null;
}

// ── Worker calls ──────────────────────────────────────────────────
const getWorkerUrl = () => (App.data?.workerUrl || '').replace(/\/+$/, '');
const isGoogle = () => App.data?.authMethod === 'google';
const isToken  = () => App.data?.authMethod === 'token';
const signedIn = () => isGoogle() || isToken();
const canUse   = () => !!App.data && signedIn() && !!getWorkerUrl() && !!App.data.userToken;
const storageId = () => Auth.accountIdFor(App.data.userToken);

// Token accounts register the signing key they derive from the token, once
// per device (idempotent on the Worker).
async function ensureRegistered() {
  if (!isToken()) return true;
  const id = await storageId();
  if (ls.get(REG_KEY) === id) return true;
  const r = await Auth.registerToken(App.data.userToken, { base: getWorkerUrl() });
  if (r.status === 410) { handleMigrated(); return false; }
  if (!r.ok) { App.lastMsg = r.error || (r.status ? `register: HTTP ${r.status}` : 'Couldn’t reach your Worker'); return false; }
  // (the invite code is still needed for the profile write that follows)
  ls.set(REG_KEY, id);
  return true;
}

// Profile write — the auth module calls this when creating a token account,
// and onSignedIn calls it for a new Google account. Creating the profile is
// what finishes an account, so it carries the invite code if one was typed.
async function pushToWorker() {
  const base = getWorkerUrl(), token = App.data?.userToken;
  if (!base || !token) return { ok: false, status: 0 };
  if (!await ensureRegistered()) return { ok: false, status: 0, error: App.lastMsg };
  try {
    const { authMethod, firstName, lastName, username } = App.data;
    const code    = Auth.inviteCode?.() || '';
    const body    = JSON.stringify({ authMethod, firstName, lastName, username, ...(code ? { registrationCode: code } : {}) });
    const path    = `/storage/${encodeURIComponent(await storageId())}/profile`;
    const headers = await Auth._authHeaders('PUT', token, body, path);
    const res = await fetch(base + path, { method: 'PUT', headers: { 'Content-Type': 'application/json', ...headers }, body });
    if (res.status === 410) handleMigrated();
    const data = await res.json().catch(() => ({}));
    if (res.ok) Auth.clearInviteCode?.();
    return { ok: res.ok, status: res.status, error: data.error, needsInvite: !!data.needsInvite };
  } catch { return { ok: false, status: 0, error: 'Couldn’t reach your Worker.' }; }
}

async function api(method, path, obj) {
  const base = getWorkerUrl(), token = App.data?.userToken;
  if (!base || !token) throw new Error('Set your Worker URL in Settings first.');
  if (!await ensureRegistered()) throw new Error(App.lastMsg || 'Couldn’t reach your Worker.');
  const id   = await storageId();
  const body = obj ? JSON.stringify(obj) : '';
  const full = `/api/${encodeURIComponent(id)}${path}`;
  const headers = { ...(obj ? { 'Content-Type': 'application/json' } : {}), ...await Auth._authHeaders(method, token, body, full) };
  let res;
  try {
    res = await fetch(base + full, { method, headers, body: obj ? body : undefined });
  } catch {
    if (App.conn !== 'session-expired') setConn('offline');
    throw new Error('Couldn’t reach your Worker — check your connection.');
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 410) { handleMigrated(); throw new Error('This account was moved to Google sign-in.'); }
  if ((res.status === 401 || res.status === 403) && !data.notSetUp && !data.needsInvite) {
    if (isToken()) ls.remove(REG_KEY);
    handleAuthFailure();
  }
  return { res, data };
}

async function refresh({ quiet = false } = {}) {
  if (!canUse()) { render(); return false; }
  if (App.refreshing) return App.refreshing;
  App.refreshing = (async () => {
    if (!quiet && App.conn !== 'session-expired') setConn('busy');
    try {
      const { res, data } = await api('GET', '/reminders');
      if (!res.ok) {
        App.lastMsg = data.error || `HTTP ${res.status}`;
        if (App.conn !== 'session-expired') setConn('bad');
        return false;
      }
      App.reminders = Array.isArray(data.reminders) ? data.reminders : [];
      App.lastSyncAt = Date.now();
      App.lastMsg = 'ok';
      saveCache();
      if (App.conn !== 'session-expired') setConn('ok');
      render();
      return true;
    } catch (e) {
      App.lastMsg = e.message;
      return false;
    }
  })();
  return App.refreshing.finally(() => { App.refreshing = null; });
}

function startTimers() {
  stopTimers();
  App.timers.refresh = setInterval(() => { if (!document.hidden) refresh({ quiet: true }); }, REFRESH_MS);
  App.timers.tick = setInterval(() => { if (!document.hidden) { renderList(); renderWhenHint(); } }, TICK_MS);
}
function stopTimers() {
  clearInterval(App.timers.refresh); clearInterval(App.timers.tick); clearTimeout(App.timers.due);
  App.timers.refresh = App.timers.tick = App.timers.due = null;
}

// Re-fetch shortly after the next reminder is due, so it moves to Sent on its
// own. The Worker's cron runs once a minute.
function scheduleDueRefresh() {
  clearTimeout(App.timers.due);
  if (!canUse()) return;
  const next = App.reminders.filter(r => r.status === 'pending').map(r => r.dueAt).sort((a, b) => a - b)[0];
  if (!next) return;
  const wait = next - Date.now() + 75_000;
  if (wait > REFRESH_MS || wait < 0) return;
  App.timers.due = setTimeout(() => refresh({ quiet: true }), wait);
}

// ── Session problems ──────────────────────────────────────────────
// Google sessions: offer a non-destructive re-sign-in overlay. Token
// accounts never expire, so a 401 there is a real problem — just report it.
function handleAuthFailure() {
  if (!isGoogle()) { setConn('bad'); App.lastMsg = 'The Worker rejected this device’s signature.'; return; }
  if (App.authPromptOpen) return;
  App.authPromptOpen = true;
  setConn('session-expired');
  Auth.showSessionRefresh({
    reason: 'Your Google sign-in has expired.',
    onDone: async ok => {
      App.authPromptOpen = false;
      if (!ok) return;
      await Auth.ensureWriteKey();
      setConn(null);
      if (await refresh()) toast('Signed in ✓');
    },
  });
}

// This token was upgraded to Google on another device.
function handleMigrated() {
  if (App.data.authMethod === 'google') return;
  App.data.authMethod = 'google';
  saveLocal();
  stopTimers();
  setConn('session-expired');
  Auth.showGoogleReauth();
}

function setConn(s) { App.conn = s; renderPill(); renderBanner(); }

function renderPill() {
  const pill = $('syncPill');
  let text, cls = '';
  if (!App.data || !signedIn())              { text = 'Not signed in'; cls = 'bad'; }
  else if (!getWorkerUrl())                  { text = 'No Worker set'; cls = 'bad'; }
  else if (App.conn === 'busy')              { text = 'Loading…'; cls = 'busy'; }
  else if (App.conn === 'session-expired')   { text = 'Sign in'; cls = 'bad'; }
  else if (App.conn === 'offline')           { text = 'Offline'; cls = 'bad'; }
  else if (App.conn === 'bad')               { text = 'Problem'; cls = 'bad'; }
  else if (App.lastSyncAt)                   { text = 'Connected'; cls = 'ok'; }
  else                                       { text = 'Connect'; }
  pill.textContent = text;
  pill.className = `sync-pill ${cls}`;
  pill.title = App.lastSyncAt ? `Last updated ${fmtFull(App.lastSyncAt)}${App.lastMsg && App.lastMsg !== 'ok' ? ` — ${App.lastMsg}` : ''}` : 'Connection status';
}

function renderBanner() {
  const el = $('banner');
  let html = '';
  if (App.conn === 'session-expired' && isGoogle()) {
    html = 'Your Google sign-in expired. Your reminders still go out — sign in to see or change them. <button class="btn btn-sm btn-outline" data-act="reauth">Sign in</button>';
  } else if (App.conn === 'bad') {
    html = `Your Worker answered with a problem: ${esc(App.lastMsg || 'unknown error')}. <button class="btn btn-sm btn-outline" data-act="retry">Retry</button>`;
  } else if (App.conn === 'offline' && App.lastSyncAt) {
    html = `Offline — showing the list as of ${esc(fmtFull(App.lastSyncAt))}. Scheduled reminders still go out.`;
  }
  el.innerHTML = html;
  el.hidden = !html;
}

// ── Toast / modals ────────────────────────────────────────────────
let toastTimer, undoFn;
function toast(msg, onUndo) {
  $('toastMsg').textContent = msg;
  undoFn = onUndo || null;
  $('toastUndo').hidden = !onUndo;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').hidden = true; undoFn = null; }, onUndo ? 6000 : 3500);
}
function openModal(id)  { $(id)?.classList.add('open'); }
function closeModal(id) { $(id)?.classList.remove('open'); }

function appConfirm({ title, message, confirmLabel = 'OK', danger = false, copyValue = '' }) {
  return new Promise(resolve => {
    $('confirm-title').textContent = title;
    $('confirm-msg').textContent = message;
    $('confirm-copy').style.display = copyValue ? '' : 'none';
    $('confirm-copy-value').textContent = copyValue;
    const ok = $('confirm-ok');
    ok.textContent = confirmLabel;
    ok.style.background = ok.style.borderColor = danger ? 'var(--red)' : '';
    ok.style.color = danger ? '#fff' : '';
    const done = v => {
      closeModal('modal-confirm');
      ok.onclick = $('confirm-cancel').onclick = null;
      resolve(v);
    };
    ok.onclick = () => done(true);
    $('confirm-cancel').onclick = () => done(false);
    openModal('modal-confirm');
  });
}

async function copyText(text, okMsg) {
  try { await navigator.clipboard.writeText(text); toast(okMsg); return; } catch {}
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0;pointer-events:none';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (ok) { toast(okMsg); return; }
  } catch {}
  toast('Couldn’t copy — your browser blocked clipboard access.');
}

// ── Compose ───────────────────────────────────────────────────────
// Quick times, computed fresh each render: a couple of relative ones, the
// usual clock times still ahead today, and tomorrow morning.
function presets(now = new Date()) {
  const out = [];
  const rel = (min, label) => { const d = new Date(now.getTime() + min * 60_000); d.setSeconds(0, 0); out.push({ label, d }); };
  rel(30, 'In 30 min'); rel(60, 'In 1 hr'); rel(180, 'In 3 hr');
  // Clock times at least 75 minutes out, so they don't crowd the relative ones.
  const today = [[9, '9 AM'], [12, 'Noon'], [18, '6 PM'], [20, '8 PM']]
    .map(([h, label]) => { const d = new Date(now); d.setHours(h, 0, 0, 0); return { label: `Today ${label}`, d }; })
    .filter(p => p.d - now >= 75 * 60_000);
  out.push(...today.slice(0, 3));
  const t = new Date(now); t.setDate(t.getDate() + 1); t.setHours(8, 0, 0, 0);
  out.push({ label: 'Tomorrow 8 AM', d: t });
  return out;
}

function renderPresets() {
  const cur = $('when').value;
  $('presets').innerHTML = presets().map(p => {
    const v = toLocalInput(p.d);
    return `<button class="chip" type="button" data-when="${v}" aria-pressed="${v === cur}">${esc(p.label)}</button>`;
  }).join('');
}

function renderWhenHint() {
  const el = $('whenHint');
  const d = fromLocalInput($('when').value);
  if (!d) { el.textContent = 'Pick a quick time or a date and time.'; el.className = 'when-hint'; return; }
  const past = d.getTime() < Date.now() - 30_000 && $('repeat').value === 'none';
  el.textContent = past ? 'That time has already passed.' : `${fmtFull(d)} — ${relTime(d.getTime())}`;
  el.className = `when-hint${past ? ' bad' : ''}`;
  document.querySelectorAll('#presets .chip').forEach(c => c.setAttribute('aria-pressed', c.dataset.when === $('when').value));
}

function renderLinkHint() {
  const has = !$('link').value.trim() && firstUrl($('msg').value);
  $('link').placeholder = has ? 'Using the link in your message' : 'Link to open from the notification (optional)';
}

// ── Folding the form (phones) ─────────────────────────────────────
// Under 600px the form sits behind a "+ New reminder" bar. Desktop ignores
// all of this: the CSS only hides things inside the phone media query.
const narrow = matchMedia('(max-width: 600px)');
const composeHasDraft = () => !!($('msg').value.trim() || $('link').value.trim() || $('when').value);

function openCompose({ focus = 'msg' } = {}) {
  $('compose').removeAttribute('data-collapsed');
  $('composeOpen').setAttribute('aria-expanded', 'true');
  renderComposeChrome();
  renderList();
  if (focus && narrow.matches) setTimeout(() => {
    $('compose').scrollIntoView({ block: 'start', behavior: 'smooth' });
    (focus === 'when' ? $('presets').querySelector('.chip') : $('msg'))?.focus({ preventScroll: true });
  }, 30);
}

function collapseCompose() {
  $('compose').setAttribute('data-collapsed', '');
  $('composeOpen').setAttribute('aria-expanded', 'false');
  renderComposeChrome();
  renderList();
}

// Close button, draft badge, and whether the link field is showing.
function renderComposeChrome() {
  const open = !$('compose').hasAttribute('data-collapsed');
  const cancel = $('composeCancel');
  cancel.hidden = !(App.editing || (narrow.matches && open));
  cancel.textContent = App.editing ? 'Cancel edit' : 'Close';
  $('composeDraft').hidden = open || !composeHasDraft();
  const showLink = App.showLink || !!$('link').value.trim() || !!firstUrl($('msg').value);
  if (showLink) $('linkRow').setAttribute('data-show', ''); else $('linkRow').removeAttribute('data-show');
  $('addLink').hidden = showLink;
}

function resetCompose() {
  App.editing = null;
  App.showLink = false;
  $('msg').value = ''; $('link').value = ''; $('when').value = ''; $('repeat').value = 'none';
  $('composeTitle').textContent = 'New reminder';
  $('composeSubmit').textContent = 'Schedule';
  $('composeCancel').hidden = true;
  $('compose').classList.remove('editing');
  App.prefillTitle = '';
  $('msg').placeholder = 'Remind me to… (e.g. share the dog video with the family)';
  renderPresets(); renderWhenHint(); renderLinkHint(); renderComposeChrome();
}

function startEdit(r, { again = false } = {}) {
  App.editing = r.id;
  $('msg').value = r.message;
  $('link').value = r.link || '';
  $('repeat').value = r.repeat || 'none';
  $('when').value = again ? '' : toLocalInput(new Date(r.dueAt));
  $('composeTitle').textContent = again ? 'Remind me again' : 'Edit reminder';
  $('composeSubmit').textContent = again ? 'Schedule' : 'Save changes';
  $('compose').classList.add('editing');
  renderPresets(); renderWhenHint(); renderLinkHint();
  openCompose({ focus: false });
  window.scrollTo({ top: 0, behavior: 'smooth' });
  (again ? $('presets').querySelector('.chip') : $('msg'))?.focus({ preventScroll: true });
}

async function submitCompose(e) {
  e.preventDefault();
  if (!canUse()) { toast('Sign in first.'); signedIn() ? openSettings('general') : Auth.showAccountSetup(); return; }
  let message = $('msg').value.trim();
  const link  = $('link').value.trim();
  const when  = $('when').value;
  const repeat = $('repeat').value;
  if (!message && (link || App.prefillTitle)) message = App.prefillTitle || 'Open this link';
  if (!message) { $('msg').focus(); toast('Say what to remind you about.'); return; }
  if (link) {
    try { const u = new URL(link); if (!/^https?:$/.test(u.protocol)) throw 0; }
    catch { $('link').focus(); toast('The link must be a full http(s):// address.'); return; }
  }
  const d = fromLocalInput(when);
  if (!d) { toast('Pick when to be reminded.'); $('presets').querySelector('.chip')?.focus(); return; }
  if (repeat === 'none' && d.getTime() < Date.now() - 30_000) { toast('That time has already passed.'); return; }

  // appUrl: where tapping the notification takes you — this page.
  const payload = { message, link, local: toLocalInput(d), tz: deviceTz(), repeat, appUrl: appUrl() };
  const btn = $('composeSubmit');
  btn.disabled = true;
  try {
    const editing = App.editing;
    const { res, data } = editing
      ? await api('PUT', `/reminders/${encodeURIComponent(editing)}`, payload)
      : await api('POST', '/reminders', payload);
    if (!res.ok || !data.reminder) { toast(data.error || `Couldn’t save (HTTP ${res.status}).`); return; }
    upsert(data.reminder);
    if (App.tab !== 'upcoming') setTab('upcoming');
    resetCompose();
    collapseCompose();
    render();
    toast(`${editing ? 'Saved' : 'Scheduled'} — ${fmtFull(data.reminder.dueAt)}`);
    if (App.popup) setTimeout(() => window.close(), 1400);
  } catch (err) {
    toast(err.message || 'Couldn’t reach your Worker.');
  } finally { btn.disabled = false; }
}

function upsert(r) {
  const i = App.reminders.findIndex(x => x.id === r.id);
  if (i >= 0) App.reminders[i] = r; else App.reminders.push(r);
  saveCache();
}

// ── List ──────────────────────────────────────────────────────────
function itemHtml(r, kind) {
  const now = Date.now();
  const at  = kind === 'sent' ? r.sentAt : r.dueAt;
  const soon = kind === 'upcoming' && r.status === 'pending' && r.dueAt - now < 60 * 60_000;
  const failed = r.status === 'failed';
  const overdue = kind === 'upcoming' && r.status === 'pending' && r.dueAt < now;
  const sub = kind === 'sent' ? 'sent' : (failed ? 'failed' : (overdue ? 'sending…' : relTime(r.dueAt, now)));
  const meta = [];
  if (r.link) meta.push(`<a href="${esc(r.link)}" target="_blank" rel="noopener noreferrer">${esc(hostOf(r.link))} ↗</a>`);
  if (r.repeat && r.repeat !== 'none') meta.push(`<span class="badge rep">${esc(REPEAT_LABEL[r.repeat] || r.repeat)}</span>`);
  if (kind === 'sent' && r.sentCount > 1) meta.push(`<span>sent ${r.sentCount}×</span>`);
  if (kind === 'upcoming' && r.attempts > 0 && !failed) meta.push(`<span class="red">retrying (${r.attempts})</span>`);
  const err = (failed || r.attempts > 0) && r.lastError ? `<div class="err">${esc(r.lastError)}</div>` : '';
  const acts = kind === 'sent'
    ? `<button class="btn btn-ghost" type="button" data-act="again">Remind again</button>
       <button class="btn btn-ghost red" type="button" data-act="delete">Delete</button>`
    : `<button class="btn btn-ghost" type="button" data-act="edit">Edit</button>
       <button class="btn btn-ghost" type="button" data-act="send">${failed ? 'Try again now' : 'Send now'}</button>
       <button class="btn btn-ghost red" type="button" data-act="delete">Delete</button>`;
  return `<li class="item${failed ? ' failed' : ''}${soon ? ' soon' : ''}" data-id="${esc(r.id)}">
    <div class="time">${esc(fmtTime(at))}<small>${esc(sub)}</small></div>
    <div class="msg">${esc(r.message)}</div>
    ${meta.length ? `<div class="meta">${meta.join('')}</div>` : ''}
    ${err}
    <div class="acts">${acts}</div>
  </li>`;
}

function groupByDay(list, key) {
  const groups = [];
  for (const r of list) {
    const label = dayLabel(r[key]);
    const g = groups[groups.length - 1];
    if (g && g.label === label) g.items.push(r); else groups.push({ label, items: [r] });
  }
  return groups;
}

function renderList() {
  if (!App.data) return;
  const upcoming = App.reminders.filter(r => r.status === 'pending' || r.status === 'failed')
    .sort((a, b) => (b.status === 'failed') - (a.status === 'failed') || a.dueAt - b.dueAt);
  const sent = App.reminders.filter(r => r.status === 'sent').sort((a, b) => (b.sentAt || 0) - (a.sentAt || 0));

  $('tabU').textContent = upcoming.length ? `Upcoming (${upcoming.length})` : 'Upcoming';
  $('tabU').setAttribute('aria-current', App.tab === 'upcoming');
  $('tabS').setAttribute('aria-current', App.tab === 'sent');

  const next = upcoming.find(r => r.status === 'pending');
  $('sub').textContent = !signedIn() ? 'Remind me later'
    : (next ? `${upcoming.length} waiting · next ${dayLabel(next.dueAt) === 'Today' ? '' : dayLabel(next.dueAt) + ' '}${fmtTime(next.dueAt)}` : 'Nothing scheduled');

  let h = '';
  if (!signedIn()) {
    h = `<div class="empty-state"><strong>Set up Recall</strong>Connect your Worker and create an account to start scheduling.<br><br><button class="btn btn-primary" type="button" data-act="setup">Get started</button></div>`;
  } else if (App.tab === 'upcoming') {
    h += upcoming.length
      ? groupByDay(upcoming, 'dueAt').map(g => `<h2 class="day-head">${esc(g.label)}</h2><ol class="items">${g.items.map(r => itemHtml(r, 'upcoming')).join('')}</ol>`).join('')
      : `<div class="empty-state"><strong>Nothing waiting</strong>${narrow.matches && $('compose').hasAttribute('data-collapsed') ? '<button class="link-btn inline" type="button" data-act="compose">Create a reminder</button> and pick a time.' : 'Write a reminder above and pick a time.'} ${App.settings ? '' : 'Make sure your phone is subscribed — <button class="link-btn inline" type="button" data-act="notify">Settings → Notifications</button>.'}</div>`;
  } else {
    h = sent.length
      ? groupByDay(sent, 'sentAt').map(g => `<h2 class="day-head">${esc(g.label)}</h2><ol class="items">${g.items.map(r => itemHtml(r, 'sent')).join('')}</ol>`).join('')
        + '<p class="list-foot">One-off reminders are cleared 30 days after they’re sent.</p>'
      : '<div class="empty-state"><strong>Nothing sent yet</strong>Reminders land here after they go out.</div>';
  }
  $('list').innerHTML = h;
  scheduleDueRefresh();
}

function render() {
  renderPill();
  renderBanner();
  renderList();
}

function setTab(tab) {
  App.tab = tab;
  try { history.replaceState(null, '', tab === 'sent' ? '#sent' : location.pathname + location.search); } catch {}
  renderList();
}

async function onListClick(e) {
  const btn = e.target.closest('[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;
  if (act === 'setup') { Auth.showAccountSetup(); return; }
  if (act === 'notify') { openSettings('notify'); return; }
  if (act === 'compose') { openCompose(); return; }
  const id = btn.closest('[data-id]')?.dataset.id;
  const r  = App.reminders.find(x => x.id === id);
  if (!r) return;

  if (act === 'edit')  { startEdit(r); return; }
  if (act === 'again') { startEdit(r, { again: true }); return; }

  if (act === 'delete') {
    App.reminders = App.reminders.filter(x => x.id !== id);
    if (App.editing === id) resetCompose();
    saveCache(); renderList();
    try {
      const { res, data } = await api('DELETE', `/reminders/${encodeURIComponent(id)}`);
      if (!res.ok && res.status !== 404) throw new Error(data.error || `HTTP ${res.status}`);
    } catch (err) {
      upsert(r); renderList();
      toast(`Couldn’t delete — ${err.message}`);
      return;
    }
    const canUndo = r.status !== 'sent' && (r.repeat !== 'none' || r.dueAt > Date.now() + 30_000);
    toast('Reminder deleted', canUndo ? async () => {
      try {
        const { res, data } = await api('POST', '/reminders', { message: r.message, link: r.link, local: r.local, tz: r.tz, repeat: r.repeat, appUrl: appUrl() });
        if (res.ok && data.reminder) { upsert(data.reminder); renderList(); toast('Restored ✓'); }
        else toast(data.error || 'Couldn’t restore it.');
      } catch (err) { toast(err.message); }
    } : null);
    return;
  }

  if (act === 'send') {
    btn.disabled = true;
    try {
      const { res, data } = await api('POST', `/reminders/${encodeURIComponent(id)}/send`);
      if (res.ok && data.ok) {
        upsert(data.reminder); renderList();
        toast(r.repeat !== 'none' ? 'Sent — the schedule carries on as before' : 'Sent — check your phone');
      } else toast(data.error || `Couldn’t send (HTTP ${res.status}).`);
    } catch (err) { toast(err.message); }
    finally { btn.disabled = false; }
  }
}

// ── Settings ──────────────────────────────────────────────────────
const SETTINGS_TABS = ['general', 'notify', 'look', 'tools'];

function renderAccountSection() {
  Auth.renderSettingsSection();
  $('settings-worker-group').style.display = '';
}

function setSettingsTab(name) {
  if (!SETTINGS_TABS.includes(name)) name = 'general';
  for (const t of SETTINGS_TABS) {
    const on = t === name;
    const tab = $('tab-' + t);
    tab.setAttribute('aria-selected', on);
    tab.tabIndex = on ? 0 : -1;
    $('panel-' + t).hidden = !on;
  }
  try { localStorage.setItem(TAB_KEY, name); } catch {}
  if (name === 'notify') renderNotify();
  if (name === 'tools') renderTools();
  if (name === 'look') renderLook();
  document.querySelector('#modal-settings .modal-body').scrollTop = 0;
}

// The client ID is fetched at boot, but a new device has no Worker URL until
// the setup wizard runs — so fetch it again whenever it's still missing.
async function ensureGoogleClientId() {
  if (!authConfig || authConfig.googleClientId || !getWorkerUrl()) return;
  const id = await fetchGoogleClientId();
  if (!id) return;
  authConfig.googleClientId = id;
  if ($('modal-settings').classList.contains('open')) renderAccountSection();
}

function openSettings(tab) {
  ensureGoogleClientId();
  renderAccountSection();
  $('settings-worker-url').value = App.data.workerUrl || '';
  $('settings-signout-all').style.display = Auth.isGoogleAccount() ? '' : 'none';
  $('settings-sync-info').textContent = App.lastSyncAt
    ? `Last updated ${fmtFull(App.lastSyncAt)}${App.conn === 'bad' ? ' — last attempt failed' : ''}`
    : (App.lastMsg ? `Last attempt: ${App.lastMsg}` : 'Not loaded yet on this device.');
  $('app-version').textContent = `Recall v${APP_VERSION}`;
  let last = tab;
  if (!last) { try { last = localStorage.getItem(TAB_KEY) || 'general'; } catch { last = 'general'; } }
  openModal('modal-settings');
  setSettingsTab(last);
}

function ntMsg(text, kind = '') { const el = $('nt-msg'); el.textContent = text; el.className = `rem-msg ${kind}`; }

function fillNotify(s) {
  const topic = s?.topic || '—';
  $('nt-topic').textContent = topic;
  const server = s?.server || 'https://ntfy.sh';
  const host = hostOf(server);
  $('nt-open').href = s ? `${server}/${topic}` : '#';
  $('nt-app').href = s ? `ntfy://${server.replace(/^https:\/\//, '')}/${topic}` : '#';
  $('nt-server').value = s && s.server !== s.defaultServer ? s.server : '';
  $('nt-server').placeholder = s?.defaultServer || 'https://ntfy.sh';
  $('nt-token').value = '';
  delete $('nt-token').dataset.dirty;
  $('nt-token').placeholder = s?.hasToken ? '•••••••• (saved — type to replace, or clear and save to remove)' : 'tk_…';
  $('nt-token-hint').textContent = s?.usesWorkerToken
    ? 'Using the access token set on your Worker (NTFY_TOKEN). Enter one here to override it.'
    : 'For a protected topic or server. Stored on your Worker so it can send.';
  $('nt-server-note').textContent = host === 'ntfy.sh'
    ? 'In the ntfy app tap +, paste the topic, and subscribe. Anyone who knows a topic name on ntfy.sh can read it, so keep this one private.'
    : `In the ntfy app tap +, choose “Use another server”, enter ${server}, then paste the topic.`;
  $('nt-qr').hidden = true;
  $('nt-qr').innerHTML = '';
}

async function loadSettings() {
  const { res, data } = await api('GET', `/settings?tz=${encodeURIComponent(deviceTz())}`);
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  App.settings = data.settings;
  saveCache();
  return App.settings;
}

async function renderNotify() {
  fillNotify(App.settings);
  if (!canUse()) { ntMsg('Sign in to see your notification topic.', 'bad'); return; }
  ntMsg(App.settings ? '' : 'Loading…');
  try { fillNotify(await loadSettings()); ntMsg(''); }
  catch (e) { ntMsg(e.message || 'Couldn’t reach your Worker.', 'bad'); }
}

// QR generator (kazuhikoarase/qrcode-generator, MIT, vendored in js/vendor),
// loaded only when asked for.
function loadQrLib() {
  if (window.qrcode) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'js/vendor/qrcode.js';
    s.onload = resolve;
    s.onerror = () => reject(new Error('Couldn’t load the QR code library.'));
    document.head.appendChild(s);
  });
}

async function showQr() {
  const box = $('nt-qr');
  if (!box.hidden) { box.hidden = true; $('nt-qr-btn').textContent = 'Show QR for phone'; return; }
  if (!App.settings) return;
  try {
    await loadQrLib();
    const qr = window.qrcode(0, 'M');
    qr.addData(`${App.settings.server}/${App.settings.topic}`);
    qr.make();
    box.innerHTML = qr.createSvgTag(4, 0);
    box.hidden = false;
    $('nt-qr-btn').textContent = 'Hide QR';
    ntMsg('Scan with your phone’s camera to open the topic, then subscribe to it in the ntfy app.');
  } catch (e) { ntMsg(e.message, 'bad'); }
}

function bookmarkletCode() {
  const u = appUrl().replace(/'/g, '%27');
  return `javascript:(()=>{const u='${u}?popup=1&url='+encodeURIComponent(location.href)+'&title='+encodeURIComponent(document.title);window.open(u,'recall','width=560,height=860')||(location.href=u)})()`;
}
function renderTools() {
  $('bookmarklet').href = bookmarkletCode();
  $('ios-shortcut-url').textContent = `${appUrl()}?url=`;
  renderInstall();
}

// ── Look (colour scheme + light/dark) ─────────────────────────────
// Each card wears its own scheme (data-scheme on the card), so it previews
// the real colours in the current light/dark mode.
function renderLook() {
  if (!window.Appearance) return;
  const cur = Appearance.read();
  $('scheme-list').innerHTML = Appearance.SCHEMES.map(s => `
    <button type="button" class="scheme-card" data-scheme="${esc(s.id)}" data-scheme-pick="${esc(s.id)}" aria-pressed="${s.id === cur.scheme}">
      <span class="scheme-chips" aria-hidden="true"><span></span><span></span><span></span></span>
      <span class="scheme-name">${esc(s.name)}</span>
      <span class="scheme-tag">${esc(s.tag)}</span>
    </button>`).join('');
  document.querySelectorAll('[data-mode-pick]').forEach(b => b.setAttribute('aria-pressed', b.dataset.modePick === cur.mode));
}
document.addEventListener('click', e => {
  const s = e.target.closest('[data-scheme-pick]');
  if (s && window.Appearance) { Appearance.set({ scheme: s.dataset.schemePick }); return; }
  const m = e.target.closest('[data-mode-pick]');
  if (m && window.Appearance) Appearance.set({ mode: m.dataset.modePick });
});
window.addEventListener('appearance-change', () => { if (!$('panel-look').hidden) renderLook(); });

// ── Install as an app ─────────────────────────────────────────────
// Android/desktop Chrome and Edge offer a real install prompt; iOS only
// installs from the Share menu, so it gets steps instead.
let installEvt = null;
const isStandalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const isIOS = () => /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);

function renderInstall() {
  const box = $('install-box');
  if (!box) return;
  if (isStandalone()) {
    box.innerHTML = `<p class="ok">✓ Running as an installed app.</p>
      <p class="f13 lh muted">Reminders still arrive through the ntfy app — keep it installed and subscribed.</p>`;
  } else if (installEvt) {
    box.innerHTML = `<p class="f13 lh muted">Put Recall on your home screen or in your app list. It opens in its own window${/Android/i.test(navigator.userAgent) ? ' and joins the share menu' : ''}.</p>
      <div><button class="btn btn-primary btn-sm" type="button" id="install-btn">Install Recall</button></div>`;
  } else if (isIOS()) {
    box.innerHTML = `<ol class="install-steps f13 lh muted">
        <li>In Safari, tap the <b>Share</b> button (the square with the arrow).</li>
        <li>Scroll down and tap <b>Add to Home Screen</b>, then <b>Add</b>.</li>
        <li>Open Recall from its new icon and sign in there once — Home Screen apps keep their own storage.</li>
      </ol>
      <p class="f13 lh muted">On iOS 16.4 or later, Chrome and Edge can do this from their Share menu too.</p>`;
  } else {
    box.innerHTML = `<p class="f13 lh muted">In Chrome or Edge, use the install icon at the right of the address bar, or the menu → <b>Install Recall</b> / <b>Add to Home screen</b>. On Android Firefox: menu → <b>Install</b>.</p>`;
  }
}

window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEvt = e; renderInstall(); });
window.addEventListener('appinstalled', () => { installEvt = null; renderInstall(); toast('Recall installed ✓'); });
document.addEventListener('click', async e => {
  if (!e.target.closest('#install-btn') || !installEvt) return;
  const evt = installEvt;
  installEvt = null;
  try { evt.prompt(); await evt.userChoice; } catch {}
  renderInstall();
});

async function switchAccount() {
  closeModal('modal-settings');
  if (!signedIn()) { Auth.showAccountSetup(); return; }
  const token = App.data.userToken;
  const tokenAcct = Auth.isTokenAccount() && token;
  const go = await appConfirm({
    title: 'Sign out of this device?',
    message: (tokenAcct
      ? 'Save this account’s token first — you’ll need it to sign back in. Your reminders stay on your Worker and keep going out.'
      : 'Your reminders stay on your Worker and keep going out. Sign in with Google again to see them.'),
    copyValue: tokenAcct ? token : '',
    confirmLabel: 'Sign out',
    danger: true,
  });
  if (!go) { openSettings(); return; }
  resetDevice();
}

function resetDevice() {
  stopTimers();
  Auth.stopSessionWatch();
  if (Auth.isGoogleAccount()) Auth.signOutGoogle?.();
  ls.remove(STORAGE_AUTH_KEY);
  ls.remove(STORAGE_WRITE_KEY);
  ls.remove(REG_KEY);
  ls.remove(CACHE_KEY);
  const workerUrl = App.data.workerUrl;
  App.data = defaultData();
  App.data.workerUrl = workerUrl || '';
  App.reminders = []; App.settings = null; App.lastSyncAt = 0; App.conn = null;
  saveLocal();
  resetCompose();
  render();
  Auth.showAccountSetup();
}

// ── Auth callbacks ────────────────────────────────────────────────
function onSignedIn(data, isNew) {
  App.data = mergeData(data);
  saveLocal();
  setConn(null);
  render();
  toast(isNew ? 'Welcome to Recall ⏰' : 'Signed in — loading your reminders…');
  // Deferred: auth.js stores the fresh Google ID token right after this
  // callback returns, and the write key can only be minted once it has.
  setTimeout(async () => {
    ensureGoogleClientId();
    await Auth.ensureWriteKey();
    if (isNew) {
      const pushed = await pushToWorker();
      if (!pushed.ok && (pushed.needsInvite || Auth.lastInviteError?.())) {
        // The Worker won't create this account without a valid invite code.
        const why = pushed.error || Auth.lastInviteError();
        resetDevice();
        toast(why);
        return;
      }
    }
    startTimers();
    Auth.startSessionWatch(() => handleAuthFailure());
    await refresh();
    try { await loadSettings(); } catch {}
    if (isNew) openSettings('notify');
    render();
  }, 0);
}

async function fetchGoogleClientId() {
  const base = getWorkerUrl();
  if (!base) return '';
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 5000);
  try {
    const res = await fetch(`${base}/auth/config`, { signal: ctl.signal });
    if (!res.ok) return '';
    return (await res.json()).googleClientId || '';
  } catch { return ''; }
  finally { clearTimeout(t); }
}

// ── Prefill from a share or the bookmarklet ───────────────────────
// ?url=…&title=…&text=…  (Android share target sends title/text/url; many
// apps put the link inside text). ?popup=1 closes the window after saving.
function readPrefill() {
  const q = new URLSearchParams(location.search);
  if (![...q.keys()].length) return;
  App.popup = q.get('popup') === '1';
  const text = (q.get('text') || '').trim();
  const title = (q.get('title') || '').trim().slice(0, 200);
  let url = (q.get('url') || '').trim() || firstUrl(text);
  const rest = text.replace(url, '').trim();
  if (url) $('link').value = url;
  if (rest) $('msg').value = rest;
  App.prefillTitle = title || '';
  if (App.prefillTitle) $('msg').placeholder = `Remind me about: ${App.prefillTitle}`;
  try { history.replaceState(null, '', location.pathname + location.hash); } catch {}
  renderLinkHint();
  openCompose({ focus: false });
  setTimeout(() => $('msg').focus(), 50);
}

// ── Boot ──────────────────────────────────────────────────────────
let authConfig = null;
async function boot() {
  const stored = ls.get(STORAGE_KEY);
  App.data = stored ? mergeData(stored) : defaultData();
  if (!stored) saveLocal();
  loadCache();
  resetCompose();
  readPrefill();
  render();

  authConfig = {
    googleClientId:    await fetchGoogleClientId(),
    hmacSalt:          HMAC_SALT,
    accountSalt:       ACCOUNT_SALT,
    allowGuest:        false,
    signPath:          true,     // the Worker binds every signature to its URL
    askInviteCode:     true,     // "Invite code" field when creating an account
    storageKey:        STORAGE_KEY,
    storageAuthKey:    STORAGE_AUTH_KEY,
    storageDismissKey: STORAGE_DISMISS_KEY,
    storageWriteKey:   STORAGE_WRITE_KEY,
    workerBase:        getWorkerUrl,
    getData:           () => App.data,
    setData:           d => { App.data = d; saveLocal(); renderPill(); },
    mergeData,
    onSignedIn,
    onGuestReady:      () => {},
    onSessionExpired:  () => {},
    pushToWorker,
    startSyncPing:     startTimers,
    openModal,
    closeModal,
    toast,
    appName:           'Recall',
    appEmoji:          '⏰',
  };
  Auth.init(authConfig);

  if (!signedIn()) { Auth.showAccountSetup(); return; }

  const ok = await Auth.bootCheck(App.data.userToken);
  if (!ok) { setConn('session-expired'); return; }
  await Auth.ensureWriteKey();
  startTimers();
  Auth.startSessionWatch(() => handleAuthFailure());
  refresh();
}

// ── Wiring ────────────────────────────────────────────────────────
$('compose').addEventListener('submit', submitCompose);
$('presets').addEventListener('click', e => {
  const c = e.target.closest('[data-when]');
  if (!c) return;
  $('when').value = c.dataset.when;
  renderWhenHint();
});
$('when').addEventListener('input', renderWhenHint);
$('repeat').addEventListener('change', renderWhenHint);
$('msg').addEventListener('input', renderLinkHint);
$('link').addEventListener('input', renderLinkHint);
$('msg').addEventListener('keydown', e => {
  if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); $('compose').requestSubmit(); }
});
// Cancel edit → clear the form. Close (phones) → fold it, keeping any draft.
$('composeCancel').addEventListener('click', () => {
  if (App.editing) { resetCompose(); collapseCompose(); }
  else collapseCompose();
});
$('composeOpen').addEventListener('click', () => openCompose({ focus: composeHasDraft() ? false : 'msg' }));
$('addLink').addEventListener('click', () => { App.showLink = true; renderComposeChrome(); $('link').focus(); });
$('msg').addEventListener('input', renderComposeChrome);
narrow.addEventListener?.('change', () => { renderComposeChrome(); renderList(); });
$('list').addEventListener('click', onListClick);
document.querySelector('nav').addEventListener('click', e => {
  const b = e.target.closest('button[data-view]');
  if (b) setTab(b.dataset.view);
});
window.addEventListener('hashchange', () => { App.tab = location.hash === '#sent' ? 'sent' : 'upcoming'; renderList(); });
$('toastUndo').addEventListener('click', () => { const f = undoFn; undoFn = null; $('toast').hidden = true; f?.(); });

$('btnSettings').addEventListener('click', () => signedIn() ? openSettings() : Auth.showAccountSetup());
$('syncPill').addEventListener('click', () => {
  if (!signedIn()) { Auth.showAccountSetup(); return; }
  if (App.conn === 'session-expired') { App.authPromptOpen = false; handleAuthFailure(); return; }
  if (canUse()) refresh().then(ok => toast(ok ? 'Up to date ✓' : `Couldn’t refresh — ${App.lastMsg}`));
  else openSettings('general');
});
$('banner').addEventListener('click', e => {
  const act = e.target.closest('[data-act]')?.dataset.act;
  if (act === 'retry') refresh();
  if (act === 'reauth') { App.authPromptOpen = false; handleAuthFailure(); }
});
document.querySelectorAll('[data-close]').forEach(b => b.addEventListener('click', () => closeModal(b.dataset.close)));
$('modal-settings').addEventListener('click', e => { if (e.target.id === 'modal-settings') closeModal('modal-settings'); });
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && $('modal-settings').classList.contains('open')) closeModal('modal-settings');
});

document.querySelector('#modal-settings .tabs').addEventListener('click', e => {
  const t = e.target.closest('[data-tab]');
  if (t) setSettingsTab(t.dataset.tab);
});
document.querySelector('#modal-settings .tabs').addEventListener('keydown', e => {
  if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
  const cur = SETTINGS_TABS.findIndex(t => $('tab-' + t).getAttribute('aria-selected') === 'true');
  const next = SETTINGS_TABS[(cur + (e.key === 'ArrowRight' ? 1 : SETTINGS_TABS.length - 1)) % SETTINGS_TABS.length];
  setSettingsTab(next);
  $('tab-' + next).focus();
  e.preventDefault();
});

$('settings-token-copy').addEventListener('click', () => copyText(App.data.userToken || '', 'Token copied ✓'));
$('confirm-copy-btn').addEventListener('click', () => copyText($('confirm-copy-value').textContent, 'Token copied ✓'));
$('settings-worker-save').addEventListener('click', async () => {
  const v = $('settings-worker-url').value.trim().replace(/\/+$/, '');
  if (v && !/^https?:\/\//.test(v)) { toast('The Worker URL should start with https://'); return; }
  App.data.workerUrl = v;
  $('settings-worker-url').value = v;
  saveLocal();
  renderPill();
  if (!v) { toast('Worker URL cleared on this browser'); return; }
  authConfig.googleClientId = await fetchGoogleClientId();
  renderAccountSection();
  toast('Worker URL saved on this browser');
  refresh();
});
$('settings-sync-now').addEventListener('click', async () => {
  const ok = await refresh();
  toast(ok ? 'Up to date ✓' : `Couldn’t refresh — ${App.lastMsg}`);
  openSettings('general');
});
$('settings-upgrade-btn').addEventListener('click', () => {
  if (!window.google?.accounts?.id || !Auth.isGoogleAuthAvailable()) {
    toast('Google sign-in isn’t available — check the Worker’s GOOGLE_CLIENT_ID, then reload.');
    return;
  }
  closeModal('modal-settings');
  Auth.showGoogleUpgradeFlow();
});
$('settings-account-btn').addEventListener('click', switchAccount);
$('settings-signout-all').addEventListener('click', async () => {
  const go = await appConfirm({
    title: 'Sign out on all devices?',
    message: 'Every device, this one included, will need to sign in with Google again to see or change reminders. Scheduled reminders still go out.',
    confirmLabel: 'Sign out everywhere', danger: true,
  });
  if (!go) return;
  const ok = await Auth.revokeWriteKeys();
  toast(ok ? 'Signed out on all devices' : 'Couldn’t reach the Worker — try again.');
  if (ok) { closeModal('modal-settings'); handleAuthFailure(); }
});

// Notifications tab
$('nt-copy').addEventListener('click', () => App.settings && copyText(App.settings.topic, 'Topic copied ✓'));
$('nt-qr-btn').addEventListener('click', showQr);
$('nt-test').addEventListener('click', async () => {
  $('nt-test').disabled = true;
  ntMsg('Sending…');
  try {
    const { res, data } = await api('POST', '/test', { appUrl: appUrl() });
    if (res.ok && data.ok) ntMsg('Test sent — check the ntfy app.', 'good');
    else ntMsg(data.error || `Couldn’t send (HTTP ${res.status}).`, 'bad');
  } catch (e) { ntMsg(e.message, 'bad'); }
  finally { $('nt-test').disabled = false; }
});
$('nt-token').addEventListener('input', e => { e.target.dataset.dirty = '1'; });
$('nt-save').addEventListener('click', async () => {
  const body = { server: $('nt-server').value.trim() };
  if ($('nt-token').dataset.dirty) body.token = $('nt-token').value.trim();
  $('nt-save').disabled = true;
  try {
    const { res, data } = await api('PUT', '/settings', body);
    if (!res.ok) { ntMsg(data.error || `Couldn’t save (HTTP ${res.status}).`, 'bad'); return; }
    App.settings = data.settings; saveCache(); fillNotify(App.settings);
    ntMsg('Saved. Send a test to check it.', 'good');
  } catch (e) { ntMsg(e.message, 'bad'); }
  finally { $('nt-save').disabled = false; }
});
$('nt-newtopic').addEventListener('click', async () => {
  closeModal('modal-settings');
  const go = await appConfirm({
    title: 'Generate a new topic?',
    message: 'Use this if your topic name has leaked. Your devices stop getting reminders until you subscribe them to the new topic.',
    confirmLabel: 'New topic', danger: true,
  });
  openSettings('notify');
  if (!go) return;
  try {
    const { res, data } = await api('PUT', '/settings', { newTopic: true });
    if (!res.ok) { ntMsg(data.error || `HTTP ${res.status}`, 'bad'); return; }
    App.settings = data.settings; saveCache(); fillNotify(App.settings);
    ntMsg('New topic ready — subscribe to it in the ntfy app, and unsubscribe from the old one.', 'good');
  } catch (e) { ntMsg(e.message, 'bad'); }
});

// Tools tab
$('bookmarklet').addEventListener('click', e => { e.preventDefault(); toast('Drag this button to your bookmarks bar.'); });
$('bm-copy').addEventListener('click', () => copyText(bookmarkletCode(), 'Bookmarklet copied ✓'));
$('settings-download').addEventListener('click', () => {
  const json = JSON.stringify({ app: 'Recall', version: APP_VERSION, exportedAt: new Date().toISOString(), reminders: App.reminders }, null, 2);
  const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url; a.download = `recall-reminders-${dayKey(Date.now())}.json`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Downloaded ✓');
});
$('settings-delete').addEventListener('click', async () => {
  closeModal('modal-settings');
  const go = await appConfirm({
    title: 'Delete your account?',
    message: 'Every reminder, your notification topic and your sign-in are removed from your Worker. This can’t be undone.',
    confirmLabel: 'Delete everything', danger: true,
  });
  if (!go) return;
  try {
    const { res, data } = await api('DELETE', '/account');
    if (!res.ok) { toast(data.error || `Couldn’t delete (HTTP ${res.status}).`); return; }
    toast('Account deleted');
    resetDevice();
  } catch (e) { toast(e.message); }
});

// Catch up when the tab comes back into view.
document.addEventListener('visibilitychange', () => {
  if (document.hidden || !canUse()) return;
  renderPresets(); renderWhenHint();
  if (Date.now() - App.lastSyncAt > 30_000) refresh({ quiet: true });
});

// Some embedded or sandboxed frames throw just for touching serviceWorker.
try {
  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
} catch {}

boot();
