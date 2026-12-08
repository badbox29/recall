/**
 * Recall — Cloudflare Worker
 *
 * Schedules reminders and delivers them as ntfy push notifications.
 * Auth is the Rounds/Refectory model: token accounts sign requests with an
 * HMAC key derived from their token, Google accounts sign with a write key the
 * Worker mints after verifying a Google ID token once.
 *
 * Environment variables (Cloudflare dashboard → Worker → Settings → Variables and Secrets):
 *   ALLOWED_ORIGINS    — Comma-separated allowed origins, e.g. https://badbox29.github.io
 *   GOOGLE_CLIENT_ID   — Google OAuth Client ID (only needed for Google sign-in)
 *   NTFY_SERVER        — Optional. Default ntfy server for new accounts (default https://ntfy.sh)
 *   NTFY_TOKEN         — Optional secret. Access token used for accounts on NTFY_SERVER
 *                        that haven't set their own (for a protected self-hosted server)
 *   REGISTRATION_CODE  — Optional secret. When set, creating a new account needs this
 *                        code (the "Invite code" field). Existing accounts are unaffected.
 *                        Without it, anyone who learns the Worker URL can sign up.
 *
 * Bindings:
 *   RECALL_KV          — KV namespace: accounts, signing keys, rate limits
 *   RECALL_DB          — D1 database: ntfy settings and reminders. Tables are
 *                        created automatically on first use.
 *
 * Cron Trigger: "* * * * *" (every minute) — sends reminders that are due.
 *
 * Signed requests cover METHOD, path + query, account id, timestamp and body
 * hash, and each signature is accepted once (D1 table `nonces`), so a captured
 * request can't be replayed or pointed at another endpoint.
 *
 * Account ids:
 *   google:{sub}  — Google accounts
 *   r1{43 chars}  — token accounts: SHA-256 fingerprint of the token. The token
 *                   never reaches the Worker.
 *
 * Routes:
 *   GET    /, /ping                         — Health check (open CORS)
 *   GET    /auth/config                     — Google client ID for the sign-in button
 *   POST   /auth/google                     — Verify a Google ID token
 *   POST   /auth/verify                     — Re-verify a stored Google credential
 *   POST   /auth/writekey                   — Mint/return the account's write key (Google)
 *   POST   /auth/revokekeys                 — Drop the write key (signs out every device)
 *   POST   /auth/register                   — Register a token account's signing key
 *   POST   /auth/migrate                    — One-way token → Google migration
 *   GET    /storage/:id/profile             — Read account profile (signed)
 *   PUT    /storage/:id/profile             — Write account profile (signed)
 *   GET    /api/:id/settings                — ntfy settings (created on first call)
 *   PUT    /api/:id/settings                — Update server / token / timezone, or new topic
 *   POST   /api/:id/test                    — Send a test notification
 *   GET    /api/:id/reminders               — List upcoming + recent sent reminders
 *   POST   /api/:id/reminders               — Create a reminder
 *   PUT    /api/:id/reminders/:rid          — Edit (and re-arm) a reminder
 *   DELETE /api/:id/reminders/:rid          — Delete a reminder
 *   POST   /api/:id/reminders/:rid/send     — Send a reminder now
 *   DELETE /api/:id/account                 — Delete the account and everything in it
 *   POST   /snooze/:rid/:key?m=60           — Snooze from a notification button (no Origin;
 *                                             authorised by the reminder's own random key)
 */

const KV_BINDING          = 'RECALL_KV';
const DB_BINDING          = 'RECALL_DB';
const KV_TTL              = 60 * 60 * 24 * 1825;  // 5 years, resets on every write
const HMAC_SALT           = 'recall-hmac-v1';     // must match js/app.js; never change after deployment
const ACCOUNT_SALT        = 'recall-account-v1';  // must match js/app.js; never change after deployment
const MAX_BODY_SIZE       = 64 * 1024;
const AUTH_RATE_LIMIT     = 30;     // sign-in, write key, migrate, revoke — per IP per window
const VERIFY_RATE_LIMIT   = 120;    // boot-time /auth/verify — per IP per window
const AUTH_RATE_LIMIT_WIN = 3600;   // seconds
const WRITE_RATE_LIMIT    = 60;     // writes per account per minute
const SEND_RATE_LIMIT     = 30;     // tests + "send now" per account per hour
const MIGRATED_TTL        = 60 * 60 * 24 * 90;

const MAX_PENDING         = 500;    // per account
const MAX_MESSAGE         = 1000;
const MAX_LINK            = 2000;
const MAX_ATTEMPTS        = 30;     // ~30 minutes of retries before a reminder is marked failed
const LOCK_MS             = 2 * 60_000;
const CRON_BATCH          = 40;     // stays under the free plan's 50 subrequests per run
const SENT_KEEP_DAYS      = 30;
const REPEATS             = ['none', 'daily', 'weekdays', 'weekly', 'monthly'];

// ── Response helpers ───────────────────────────────────────────────────────

function respond(body, status = 200, extra = {}) {
  return new Response(typeof body === 'string' ? body : JSON.stringify(body),
    { status, headers: { 'Content-Type': 'application/json', ...extra } });
}

// ── CORS ───────────────────────────────────────────────────────────────────

function buildCors(origin) {
  return {
    'Access-Control-Allow-Origin':   origin,
    'Access-Control-Allow-Methods':  'GET, PUT, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':  'Content-Type, Authorization, X-Timestamp, X-Signature',
    'Access-Control-Expose-Headers': 'Retry-After, X-Account-Migrated',
    'Vary': 'Origin',
    'Cache-Control': 'no-store',
  };
}

function getAllowedOrigin(request, allowedOrigins) {
  const origin = request.headers.get('Origin') || '';
  return allowedOrigins.includes(origin) ? origin : null;
}

// ── Account ids ────────────────────────────────────────────────────────────

const isGoogleId      = id => /^google:\d{10,30}$/.test(id);
const isFingerprintId = id => /^r1[A-Za-z0-9_-]{43}$/.test(id);
const isAccountId     = id => isGoogleId(id) || isFingerprintId(id);

// ── Random helpers ─────────────────────────────────────────────────────────

const B36 = 'abcdefghijklmnopqrstuvwxyz0123456789';
function randomString(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  return [...b].map(x => B36[x % 36]).join('');
}
const newTopic = () => 'recall-' + randomString(20);
const newId    = () => Date.now().toString(36) + randomString(8);

// ── Sliding-window rate limit ──────────────────────────────────────────────
// Returns null when allowed, or { retryAfter } in seconds.

async function slidingLimit(env, key, limit, windowSec) {
  const kv  = env[KV_BINDING];
  const now = Math.floor(Date.now() / 1000);
  let ts = [];
  const stored = await kv.get(key, { type: 'text' });
  if (stored) {
    try { const p = JSON.parse(stored); if (Array.isArray(p)) ts = p.filter(t => t > now - windowSec); } catch {}
  }
  if (ts.length >= limit) return { retryAfter: Math.max(1, ts[0] + windowSec - now) };
  ts.push(now);
  await kv.put(key, JSON.stringify(ts), { expirationTtl: Math.max(60, windowSec * 2) });
  return null;
}

function tooMany(rl, cors, msg = 'Too many requests — try again later') {
  return respond({ error: msg, retryAfter: rl.retryAfter }, 429, { ...cors, 'Retry-After': String(rl.retryAfter) });
}

// ── HMAC signing (mirrors js/auth.js exactly) ──────────────────────────────

async function claimNonce(env, sig, ts) {
  await ensureSchema(env);
  const r = await env[DB_BINDING].prepare('INSERT OR IGNORE INTO nonces (sig, exp) VALUES (?, ?)')
    .bind(sig, (Number.isFinite(ts) ? ts : Date.now()) + 6 * 60_000).run();
  return !!(r.meta && r.meta.changes === 1);
}

async function deriveHmacKey(secret) {
  const enc    = new TextEncoder();
  const keyMat = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HKDF' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(HMAC_SALT), info: enc.encode('request-signing') },
    keyMat,
    { name: 'HMAC', hash: 'SHA-256' },
    false, ['sign', 'verify']
  );
}

async function verifyHmac(request, secret, body, msgToken, env) {
  const timestamp = request.headers.get('X-Timestamp') || '';
  const signature = request.headers.get('X-Signature') || '';
  if (!timestamp || !signature) return { ok: false, reason: 'Missing HMAC headers' };
  if (Math.abs(Date.now() - parseInt(timestamp, 10)) > 5 * 60 * 1000)
    return { ok: false, reason: 'Timestamp expired — check this device’s clock' };

  const enc      = new TextEncoder();
  const bodyHash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(body || ''))))
    .map(b => b.toString(16).padStart(2, '0')).join('');
  const u        = new URL(request.url);
  const message  = `${request.method.toUpperCase()}:${u.pathname}${u.search}:${msgToken}:${timestamp}:${bodyHash}`;
  let valid = false;
  try {
    const key      = await deriveHmacKey(secret);
    const sigBytes = Uint8Array.from(atob(signature.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    valid = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(message));
  } catch { return { ok: false, reason: 'Verification error' }; }
  if (!valid) return { ok: false, reason: 'Invalid signature' };
  // One use per signature. Entries outlive the 5-minute window, then cron clears them.
  if (!await claimNonce(env, signature, parseInt(timestamp, 10)))
    return { ok: false, reason: 'Request already used (replay)' };
  return { ok: true };
}

// ── Registration gate ──────────────────────────────────────────────────────

const inviteRequired = env => !!(env.REGISTRATION_CODE && String(env.REGISTRATION_CODE).trim());
function inviteOk(env, code) {
  if (!inviteRequired(env)) return true;
  return safeEqual(String(env.REGISTRATION_CODE).trim(), String(code || '').trim());
}
const needInvite = (cors, env, given) => respond({
  error: given ? 'That invite code isn’t right.' : 'This Worker needs an invite code to create an account.',
  needsInvite: true,
}, 403, cors);
const hasProfile = async (env, id) => (await env[KV_BINDING].get(`user:${id}:profile`, { type: 'text' })) !== null;

// ── Write keys ─────────────────────────────────────────────────────────────
// Google accounts: a random per-account secret minted after one verified
// sign-in. Token accounts: the HKDF key the client derives from its token,
// registered once. Both live at wkey:{id}.

const writeKeyId = id => `wkey:${id}`;

function newWriteKey() {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
}
async function getWriteKey(env, id) {
  return await env[KV_BINDING].get(writeKeyId(id), { type: 'text' });
}
async function mintWriteKey(env, id) {
  const existing = await getWriteKey(env, id);
  if (existing) return existing;
  const key = newWriteKey();
  await env[KV_BINDING].put(writeKeyId(id), key);
  return key;
}

async function checkAuth(request, id, cors, body, env) {
  const deny = (msg, status = 401) => ({ ok: false, res: respond({ error: msg }, status, cors) });

  if (isGoogleId(id)) {
    if (request.headers.get('X-Signature')) {
      const wkey = await getWriteKey(env, id);
      if (!wkey) return deny('No write key — sign in again');
      const hmac = await verifyHmac(request, wkey, body, id, env);
      return hmac.ok ? { ok: true } : deny(`Auth failed: ${hmac.reason}`);
    }
    // Bearer fallback: the first read after sign-in, before this device has a write key.
    const authHeader = request.headers.get('Authorization') || '';
    const idToken    = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
    if (!idToken) return deny('Authorization required');
    const payload = await verifyGoogleJWT(idToken, env.GOOGLE_CLIENT_ID);
    if (!payload) return deny('Invalid or expired Google token');
    if (id !== `google:${payload.sub}`) return deny('Token mismatch', 403);
    return { ok: true };
  }

  if (isFingerprintId(id)) {
    const key = await getWriteKey(env, id);
    if (!key) return deny('Account not registered');
    const hmac = await verifyHmac(request, key, body, id, env);
    return hmac.ok ? { ok: true } : deny(`Auth failed: ${hmac.reason}`);
  }

  return deny('Invalid account id', 400);
}

// ── Google JWT (RS256) ─────────────────────────────────────────────────────

async function verifyGoogleJWT(idToken, clientId) {
  if (!clientId || typeof idToken !== 'string') return null;
  try {
    const parts = idToken.split('.');
    if (parts.length !== 3) return null;
    const dec     = s => JSON.parse(atob(s.replace(/-/g, '+').replace(/_/g, '/')));
    const header  = dec(parts[0]);
    const payload = dec(parts[1]);
    const now     = Math.floor(Date.now() / 1000);
    if (payload.exp < now) return null;
    if (payload.aud !== clientId) return null;
    if (!['accounts.google.com', 'https://accounts.google.com'].includes(payload.iss)) return null;
    if (!payload.sub) return null;

    const jwksRes = await fetch('https://www.googleapis.com/oauth2/v3/certs', { cf: { cacheTtl: 3600 } });
    if (!jwksRes.ok) return null;
    const jwks = await jwksRes.json();
    const jwk  = jwks.keys?.find(k => k.kid === header.kid);
    if (!jwk) return null;

    const cryptoKey    = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sig          = Uint8Array.from(atob(parts[2].replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sig, signingInput)) return null;

    return { sub: payload.sub, email: payload.email || null, name: payload.name || null, picture: payload.picture || null };
  } catch (e) {
    console.error('[Auth] verifyGoogleJWT:', e);
    return null;
  }
}

// ── D1 schema (created on first use — no .sql file to run) ─────────────────

let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  const db = env[DB_BINDING];
  if (!db) throw new Error('D1 binding RECALL_DB is missing');
  // nonces is needed by every signed request, including the KV-only ones.
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      server TEXT NOT NULL,
      topic TEXT NOT NULL,
      token TEXT NOT NULL DEFAULT '',
      tz TEXT NOT NULL DEFAULT 'UTC',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS reminders (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL,
      message TEXT NOT NULL,
      link TEXT NOT NULL DEFAULT '',
      local TEXT NOT NULL,
      tz TEXT NOT NULL,
      repeat TEXT NOT NULL DEFAULT 'none',
      anchor INTEGER NOT NULL DEFAULT 0,
      due_at INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      attempts INTEGER NOT NULL DEFAULT 0,
      last_error TEXT NOT NULL DEFAULT '',
      sent_at INTEGER,
      sent_count INTEGER NOT NULL DEFAULT 0,
      lock_until INTEGER NOT NULL DEFAULT 0,
      snooze_key TEXT NOT NULL,
      base TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS nonces (sig TEXT PRIMARY KEY, exp INTEGER NOT NULL)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(exp)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_reminders_due ON reminders(status, due_at)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_reminders_account ON reminders(account_id)`),
  ]);
  schemaReady = true;
}

// ── Time zones ─────────────────────────────────────────────────────────────
// Reminders are stored as a local wall-clock time ("2026-12-07T09:00") plus an
// IANA zone, and turned into a UTC instant here. Repeats step the local time,
// so a daily 9:00 reminder stays at 9:00 across daylight-saving changes.

function validTz(tz) {
  if (typeof tz !== 'string' || !tz || tz.length > 64) return false;
  try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); return true; } catch { return false; }
}

function tzOffsetMs(ts, tz) {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
  });
  const p = Object.fromEntries(f.formatToParts(new Date(ts)).map(x => [x.type, x.value]));
  const asUtc = Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second);
  return asUtc - Math.floor(ts / 1000) * 1000;
}

const LOCAL_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/;

function parseLocal(local) {
  const m = LOCAL_RE.exec(local || '');
  if (!m) return null;
  const [y, mo, d, h, mi] = m.slice(1).map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59) return null;
  return { y, mo, d, h, mi };
}

function fmtLocal({ y, mo, d, h, mi }) {
  const p = n => String(n).padStart(2, '0');
  return `${y}-${p(mo)}-${p(d)}T${p(h)}:${p(mi)}`;
}

// Local wall-clock time in `tz` → UTC milliseconds.
function zonedToUtc(local, tz) {
  const p = parseLocal(local);
  if (!p) return NaN;
  const asUtc = Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi);
  let ts = asUtc - tzOffsetMs(asUtc, tz);
  ts = asUtc - tzOffsetMs(ts, tz);   // second pass settles DST edges
  return ts;
}

// UTC milliseconds → local wall-clock string in `tz`.
function utcToLocal(ts, tz) {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  });
  const p = Object.fromEntries(f.formatToParts(new Date(ts)).map(x => [x.type, x.value]));
  return fmtLocal({ y: +p.year, mo: +p.month, d: +p.day, h: +p.hour % 24, mi: +p.minute });
}

const daysInMonth = (y, mo) => new Date(Date.UTC(y, mo, 0)).getUTCDate();

// Next occurrence of a repeating reminder, as a local string.
function stepLocal(local, repeat, anchor) {
  const p = parseLocal(local);
  const day = (y, mo, d) => new Date(Date.UTC(y, mo - 1, d));
  let dt = day(p.y, p.mo, p.d);
  if (repeat === 'daily') dt.setUTCDate(dt.getUTCDate() + 1);
  else if (repeat === 'weekly') dt.setUTCDate(dt.getUTCDate() + 7);
  else if (repeat === 'weekdays') {
    do dt.setUTCDate(dt.getUTCDate() + 1); while (dt.getUTCDay() === 0 || dt.getUTCDay() === 6);
  } else if (repeat === 'monthly') {
    let y = p.y, mo = p.mo + 1;
    if (mo > 12) { mo = 1; y++; }
    dt = day(y, mo, Math.min(anchor || p.d, daysInMonth(y, mo)));
  } else return null;
  return fmtLocal({ y: dt.getUTCFullYear(), mo: dt.getUTCMonth() + 1, d: dt.getUTCDate(), h: p.h, mi: p.mi });
}

// Advance a repeating reminder past `now`. Missed occurrences are skipped —
// the one just sent covers them.
function nextOccurrence(row, now) {
  let local = row.local, due = row.due_at;
  for (let i = 0; i < 2000 && due <= now; i++) {
    local = stepLocal(local, row.repeat, row.anchor);
    if (!local) return null;
    due = zonedToUtc(local, row.tz);
  }
  return due > now ? { local, due } : null;
}

// ── Input cleaning ─────────────────────────────────────────────────────────

function cleanLink(v) {
  const s = String(v || '').trim();
  if (!s) return '';
  if (s.length > MAX_LINK) return null;
  try {
    const u = new URL(s);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? u.href : null;
  } catch { return null; }
}

function firstUrl(text) {
  const m = String(text || '').match(/https?:\/\/[^\s<>"']+/i);
  return m ? m[0].replace(/[).,!?;:]+$/, '') : '';
}

function cleanReminder(b, fallbackTz) {
  if (!b || typeof b !== 'object') return { error: 'Invalid reminder' };
  const message = String(b.message || '').trim();
  if (!message) return { error: 'Say what to remind you about' };
  if (message.length > MAX_MESSAGE) return { error: `Keep it under ${MAX_MESSAGE} characters` };
  let link = cleanLink(b.link);
  if (link === null) return { error: 'The link must be a full http(s):// address' };
  if (!link) link = cleanLink(firstUrl(message)) || '';
  const tz = validTz(b.tz) ? b.tz : fallbackTz;
  if (!validTz(tz)) return { error: 'Unknown timezone' };
  const p = parseLocal(b.local);
  if (!p) return { error: 'Pick a date and time' };
  const local = fmtLocal(p);
  const due = zonedToUtc(local, tz);
  if (!Number.isFinite(due)) return { error: 'Invalid date or time' };
  if (due > Date.now() + 5 * 365 * 864e5) return { error: 'That’s more than five years away' };
  const repeat = REPEATS.includes(b.repeat) ? b.repeat : 'none';
  return { value: { message, link, local, tz, repeat, anchor: p.d, due } };
}

function cleanServer(v) {
  try {
    const u = new URL(String(v || ''));
    if (u.protocol !== 'https:') return null;
    return (u.origin + u.pathname.replace(/\/+$/, '')).slice(0, 300);
  } catch { return null; }
}

// ── ntfy ───────────────────────────────────────────────────────────────────

const defaultServer = env => cleanServer(env.NTFY_SERVER || '') || 'https://ntfy.sh';

function ntfyToken(acct, env) {
  if (acct.token) return acct.token;
  if (env.NTFY_TOKEN && acct.server === defaultServer(env)) return env.NTFY_TOKEN;
  return '';
}

async function sendNtfy(acct, env, { message, link = '', title = 'Recall', actions = [], tags = ['alarm_clock'] }) {
  const headers = { 'Content-Type': 'application/json' };
  const tok = ntfyToken(acct, env);
  if (tok) headers.Authorization = `Bearer ${tok}`;
  const msg = { topic: acct.topic, title, message, tags };
  if (link) msg.click = link;
  if (actions.length) msg.actions = actions.slice(0, 3);
  try {
    const res = await fetch(acct.server + '/', { method: 'POST', headers, body: JSON.stringify(msg), signal: AbortSignal.timeout(10000) });
    if (res.ok) return { ok: true, status: res.status };
    return { ok: false, status: res.status, error: await describeFailure(res) };
  } catch (e) {
    return { ok: false, status: 0, error: `couldn’t connect: ${String(e && e.message || e).slice(0, 120)}` };
  }
}

// Say who refused a send and why, so a 403 from ntfy can be told apart from a
// Cloudflare error page or a proxy.
async function describeFailure(res) {
  const text = (await res.text().catch(() => '')).slice(0, 4000);
  try {
    const j = JSON.parse(text);
    if (j && (j.error || j.code)) return `ntfy says ${res.status}: ${j.error || ''}${j.code ? ` (code ${j.code})` : ''}`.trim();
  } catch {}
  const cfErr  = text.match(/Error\s*(?:code\s*)?(\d{3,4})/i);
  const title  = text.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
  const server = res.headers.get('server') || '';
  if (/cloudflare/i.test(server) && /<html/i.test(text))
    return `blocked by Cloudflare (HTTP ${res.status}${cfErr ? `, error ${cfErr[1]}` : ''}${title ? `: ${title[1].trim()}` : ''})`;
  const plain = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
  return `HTTP ${res.status}${server ? ` from ${server}` : ''}${plain ? `: ${plain}` : ''}`;
}

function reminderNotification(row) {
  const actions = [];
  if (row.link) actions.push({ action: 'view', label: 'Open link', url: row.link, clear: true });
  if (row.base && row.snooze_key) {
    const u = m => `${row.base}/snooze/${encodeURIComponent(row.id)}/${row.snooze_key}?m=${m}`;
    actions.push({ action: 'http', label: 'Snooze 1 hr', url: u(60), method: 'POST', clear: true });
    actions.push({ action: 'http', label: 'Tomorrow', url: u(1440), method: 'POST', clear: true });
  }
  return { message: row.message, link: row.link, actions };
}

// ── Accounts (D1) ──────────────────────────────────────────────────────────

async function getAccount(env, id, tzHint) {
  const db = env[DB_BINDING];
  let a = await db.prepare('SELECT * FROM accounts WHERE id = ?').bind(id).first();
  if (a) return a;
  const now = Date.now();
  a = { id, server: defaultServer(env), topic: newTopic(), token: '', tz: validTz(tzHint) ? tzHint : 'UTC', created_at: now, updated_at: now };
  await db.prepare('INSERT OR IGNORE INTO accounts (id, server, topic, token, tz, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(a.id, a.server, a.topic, a.token, a.tz, a.created_at, a.updated_at).run();
  return await db.prepare('SELECT * FROM accounts WHERE id = ?').bind(id).first() || a;
}

function publicAccount(a, env) {
  return {
    server: a.server, topic: a.topic, tz: a.tz,
    hasToken: !!a.token, usesWorkerToken: !a.token && !!ntfyToken(a, env),
    defaultServer: defaultServer(env),
  };
}

function publicReminder(r) {
  return {
    id: r.id, message: r.message, link: r.link, local: r.local, tz: r.tz, repeat: r.repeat,
    dueAt: r.due_at, status: r.status, attempts: r.attempts, lastError: r.last_error,
    sentAt: r.sent_at, sentCount: r.sent_count, createdAt: r.created_at, updatedAt: r.updated_at,
  };
}

// ── Auth routes ────────────────────────────────────────────────────────────

async function moveAccountKV(kv, from, to) {
  const fromPfx = `user:${from}:`, toPfx = `user:${to}:`;
  let cursor;
  do {
    const listed = await kv.list({ prefix: fromPfx, cursor });
    for (const k of listed.keys) {
      const val = await kv.get(k.name, { type: 'text' });
      if (val !== null) await kv.put(toPfx + k.name.slice(fromPfx.length), val, { expirationTtl: KV_TTL });
      await kv.delete(k.name);
    }
    cursor = listed.list_complete ? undefined : listed.cursor;
  } while (cursor);
}

async function deleteAccountKV(kv, id) {
  let cursor;
  do {
    const listed = await kv.list({ prefix: `user:${id}:`, cursor });
    for (const k of listed.keys) await kv.delete(k.name);
    cursor = listed.list_complete ? undefined : listed.cursor;
  } while (cursor);
}

async function handleAuth(url, method, request, env, cors, ip) {
  const kv = env[KV_BINDING];

  if (url.pathname === '/auth/config' && method === 'GET') {
    return respond({ googleClientId: env.GOOGLE_CLIENT_ID || '', inviteRequired: inviteRequired(env) }, 200, cors);
  }

  const isVerify = url.pathname === '/auth/verify';
  const rl = await slidingLimit(env, `rl:${isVerify ? 'verify' : 'auth'}:${ip}`,
    isVerify ? VERIFY_RATE_LIMIT : AUTH_RATE_LIMIT, AUTH_RATE_LIMIT_WIN);
  if (rl) return tooMany(rl, cors);

  if (method !== 'POST') return null;

  if (['/auth/google', '/auth/verify', '/auth/writekey', '/auth/revokekeys'].includes(url.pathname)) {
    let reqBody = {};
    try { reqBody = await request.json() || {}; } catch {}
    const idToken = reqBody.idToken || null;
    if (!idToken) return respond({ error: 'idToken required' }, 400, cors);
    const p = await verifyGoogleJWT(idToken, env.GOOGLE_CLIENT_ID);
    if (!p) return respond({ ok: false, error: 'Invalid or expired Google token' }, 401, cors);
    const id = `google:${p.sub}`;

    if (url.pathname === '/auth/google')   return respond({ ok: true, kvKey: id, profile: p }, 200, cors);
    if (url.pathname === '/auth/verify')   return respond({ ok: true, profile: p }, 200, cors);
    if (url.pathname === '/auth/writekey') {
      // A brand-new Google account is admitted here (its first KV write), so
      // this is where the invite code is checked for Google sign-ups.
      if (inviteRequired(env) && !await getWriteKey(env, id) && !await hasProfile(env, id)
          && !inviteOk(env, reqBody.registrationCode)) return needInvite(cors, env, reqBody.registrationCode);
      return respond({ ok: true, writeKey: await mintWriteKey(env, id) }, 200, cors);
    }
    await kv.delete(writeKeyId(id));
    return respond({ ok: true }, 200, cors);
  }

  // A token account registers the signing key it derives from its token.
  // First registration wins; re-registering the same key is a no-op.
  if (url.pathname === '/auth/register') {
    const bodyText = await readBodyText(request);
    let body;
    try { body = JSON.parse(bodyText || ''); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); }
    const { accountId, authKey, legacyToken, registrationCode } = body || {};
    if (legacyToken !== undefined) return respond({ error: 'Unknown account' }, 400, cors);
    if (!isFingerprintId(accountId || '') || !/^[0-9a-f]{64}$/.test(authKey || ''))
      return respond({ error: 'Invalid accountId or authKey' }, 400, cors);
    if (await kv.get(`migrated:${accountId}`, { type: 'text' }))
      return respond({ migrated: true, authMethod: 'google' }, 410, { ...cors, 'X-Account-Migrated': 'google' });
    const existing = await getWriteKey(env, accountId);
    if (existing && existing !== authKey) return respond({ error: 'Account already registered' }, 409, cors);
    if (!existing) {
      if (!inviteOk(env, registrationCode)) return needInvite(cors, env, registrationCode);
      await kv.put(writeKeyId(accountId), authKey);
    }
    return respond({ ok: true, moved: false }, 200, cors);
  }

  // Token → Google, one way. The caller must prove they hold the old token
  // (HMAC over the body) as well as a valid Google sign-in.
  if (url.pathname === '/auth/migrate') {
    const bodyText = await readBodyText(request);
    if (!bodyText) return respond({ error: 'Invalid body' }, 400, cors);
    let body;
    try { body = JSON.parse(bodyText); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); }

    const { idToken, oldId } = body || {};
    if (!idToken || !oldId) return respond({ error: 'idToken and oldId required' }, 400, cors);
    if (!isFingerprintId(oldId)) return respond({ error: 'Invalid account id' }, 400, cors);

    const p = await verifyGoogleJWT(idToken, env.GOOGLE_CLIENT_ID);
    if (!p) return respond({ error: 'Invalid or expired Google token' }, 401, cors);

    const oldKey = await getWriteKey(env, oldId);
    const hmac   = oldKey ? await verifyHmac(request, oldKey, bodyText, oldId, env) : { ok: false };
    if (!hmac.ok) return respond({ error: 'Cannot verify ownership of source account' }, 401, cors);

    const newId = `google:${p.sub}`;
    if (await kv.get(`user:${newId}:profile`, { type: 'text' }))
      return respond({ error: 'A Recall account already exists for this Google account. Sign in with Google instead.' }, 409, cors);
    if (!await kv.get(`user:${oldId}:profile`, { type: 'text' }))
      return respond({ error: 'Source account not found' }, 404, cors);

    // Profile first, so a half-finished move is still recoverable by retrying.
    const prof = await kv.get(`user:${oldId}:profile`, { type: 'json' }) || {};
    prof.authMethod = 'google';
    delete prof.userToken;
    prof.lastModified = Date.now();
    await moveAccountKV(kv, oldId, newId);
    await kv.put(`user:${newId}:profile`, JSON.stringify(prof), { expirationTtl: KV_TTL });

    await ensureSchema(env);
    const db = env[DB_BINDING];
    await db.batch([
      db.prepare('DELETE FROM accounts WHERE id = ?').bind(newId),
      db.prepare('UPDATE accounts SET id = ? WHERE id = ?').bind(newId, oldId),
      db.prepare('UPDATE reminders SET account_id = ? WHERE account_id = ?').bind(newId, oldId),
    ]);

    await kv.delete(writeKeyId(oldId));
    await kv.put(`migrated:${oldId}`, newId, { expirationTtl: MIGRATED_TTL });
    return respond({ ok: true, kvKey: newId, profile: p }, 200, cors);
  }

  return null;
}

// ── Account guard shared by /storage and /api ──────────────────────────────

async function accountGuard(env, id, cors) {
  if (!isAccountId(id)) return respond({ error: 'Invalid account id' }, 400, cors);
  if (isFingerprintId(id) && await env[KV_BINDING].get(`migrated:${id}`, { type: 'text' }))
    return respond({ migrated: true, authMethod: 'google' }, 410, { ...cors, 'X-Account-Migrated': 'google' });
  return null;
}

// ── Profile storage (used by the shared auth module) ───────────────────────

async function handleStorage(request, env, pathname, cors) {
  const kv = env[KV_BINDING];
  const parts = pathname.split('/').filter(Boolean);    // ['storage', id, key]
  if (parts.length !== 3) return respond({ error: 'Not found' }, 404, cors);
  const id = decodeURIComponent(parts[1]);
  const guard = await accountGuard(env, id, cors);
  if (guard) return guard;
  if (decodeURIComponent(parts[2]) !== 'profile') return respond({ error: 'Not found' }, 404, cors);
  const kvKey  = `user:${id}:profile`;
  const method = request.method.toUpperCase();

  if (method === 'GET') {
    const auth = await checkAuth(request, id, cors, '', env);
    if (!auth.ok) return auth.res;
    const value = await kv.get(kvKey, { type: 'text' });
    if (value === null) return respond({ error: 'Not found' }, 404, cors);
    return respond(`{"value":${value}}`, 200, cors);
  }

  if (method === 'PUT') {
    const bodyText = await readBodyText(request);
    if (bodyText === null) return respond({ error: 'Invalid or oversized body' }, 400, cors);
    let parsed;
    try { parsed = JSON.parse(bodyText); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return respond({ error: 'Body must be a JSON object' }, 400, cors);
    const auth = await checkAuth(request, id, cors, bodyText, env);
    if (!auth.ok) return auth.res;
    if (inviteRequired(env) && !await hasProfile(env, id) && !inviteOk(env, parsed.registrationCode))
      return needInvite(cors, env, parsed.registrationCode);
    const rl = await slidingLimit(env, `rl:w:${id}`, WRITE_RATE_LIMIT, 60);
    if (rl) return tooMany(rl, cors);
    // Only harmless profile fields are kept; never a token, Worker URL or invite code.
    const s = v => typeof v === 'string' ? v.slice(0, 100) : undefined;
    const profile = {
      authMethod: parsed.authMethod === 'google' ? 'google' : 'token',
      firstName: s(parsed.firstName), lastName: s(parsed.lastName), username: s(parsed.username),
      lastModified: Date.now(),
    };
    await kv.put(kvKey, JSON.stringify(profile), { expirationTtl: KV_TTL });
    return respond({ ok: true }, 200, cors);
  }

  return respond({ error: 'Method not allowed' }, 405, cors);
}

// ── Reminder API ───────────────────────────────────────────────────────────

async function handleApi(request, env, url, cors) {
  const parts  = url.pathname.split('/').filter(Boolean);   // ['api', id, ...]
  const method = request.method.toUpperCase();
  if (parts.length < 3) return respond({ error: 'Not found' }, 404, cors);
  const id = decodeURIComponent(parts[1]);
  const guard = await accountGuard(env, id, cors);
  if (guard) return guard;

  const bodyText = (method === 'GET' || method === 'DELETE') ? '' : await readBodyText(request);
  if (bodyText === null) return respond({ error: 'Invalid or oversized body' }, 400, cors);
  const auth = await checkAuth(request, id, cors, bodyText, env);
  if (!auth.ok) return auth.res;
  // Only finished accounts (with a profile) may use the API. With an invite
  // code set, that's what keeps strangers' half-made accounts out.
  if (!await hasProfile(env, id)) return respond({ error: 'Account not set up on this Worker', notSetUp: true, needsInvite: inviteRequired(env) }, 403, cors);
  let body = {};
  if (bodyText) { try { body = JSON.parse(bodyText); } catch { return respond({ error: 'Invalid JSON' }, 400, cors); } }

  if (method !== 'GET') {
    const rl = await slidingLimit(env, `rl:w:${id}`, WRITE_RATE_LIMIT, 60);
    if (rl) return tooMany(rl, cors);
  }

  await ensureSchema(env);
  const db   = env[DB_BINDING];
  const now  = Date.now();
  const base = url.origin;
  const what = parts[2];

  // ── /api/:id/settings
  if (what === 'settings' && parts.length === 3) {
    const acct = await getAccount(env, id, url.searchParams.get('tz') || body.tz);
    if (method === 'GET') return respond({ ok: true, settings: publicAccount(acct, env) }, 200, cors);
    if (method !== 'PUT') return respond({ error: 'Method not allowed' }, 405, cors);

    const next = { ...acct };
    if (body.server !== undefined) {
      const s = body.server === '' ? defaultServer(env) : cleanServer(body.server);
      if (!s) return respond({ error: 'ntfy server must be an https:// address' }, 400, cors);
      next.server = s;
    }
    if (body.token !== undefined) {
      const t = String(body.token || '');
      if (t.length > 200 || /[^\x21-\x7e]/.test(t)) return respond({ error: 'Invalid access token' }, 400, cors);
      next.token = t;
    }
    if (body.tz !== undefined) {
      if (!validTz(body.tz)) return respond({ error: 'Unknown timezone' }, 400, cors);
      next.tz = body.tz;
    }
    if (body.newTopic === true) next.topic = newTopic();
    await db.prepare('UPDATE accounts SET server = ?, topic = ?, token = ?, tz = ?, updated_at = ? WHERE id = ?')
      .bind(next.server, next.topic, next.token, next.tz, now, id).run();
    return respond({ ok: true, settings: publicAccount(next, env) }, 200, cors);
  }

  // ── /api/:id/test
  if (what === 'test' && parts.length === 3 && method === 'POST') {
    const rl = await slidingLimit(env, `rl:send:${id}`, SEND_RATE_LIMIT, 3600);
    if (rl) return tooMany(rl, cors, 'Test limit reached (30 an hour) — try again later.');
    const acct = await getAccount(env, id);
    const r = await sendNtfy(acct, env, { message: 'Test from Recall — notifications are working.', tags: ['white_check_mark'] });
    return respond({ ok: r.ok, status: r.status, error: r.ok ? undefined : r.error }, 200, cors);
  }

  // ── /api/:id/account
  if (what === 'account' && parts.length === 3 && method === 'DELETE') {
    await db.batch([
      db.prepare('DELETE FROM reminders WHERE account_id = ?').bind(id),
      db.prepare('DELETE FROM accounts WHERE id = ?').bind(id),
    ]);
    await deleteAccountKV(env[KV_BINDING], id);
    await env[KV_BINDING].delete(writeKeyId(id));
    return respond({ ok: true }, 200, cors);
  }

  if (what !== 'reminders') return respond({ error: 'Not found' }, 404, cors);

  // ── /api/:id/reminders
  if (parts.length === 3) {
    if (method === 'GET') {
      const upcoming = await db.prepare(
        `SELECT * FROM reminders WHERE account_id = ? AND status IN ('pending','failed') ORDER BY due_at LIMIT ${MAX_PENDING}`).bind(id).all();
      const sent = await db.prepare(
        `SELECT * FROM reminders WHERE account_id = ? AND status = 'sent' ORDER BY sent_at DESC LIMIT 50`).bind(id).all();
      return respond({ ok: true, now, reminders: [...upcoming.results, ...sent.results].map(publicReminder) }, 200, cors);
    }
    if (method !== 'POST') return respond({ error: 'Method not allowed' }, 405, cors);
    const acct  = await getAccount(env, id, body.tz);
    const clean = cleanReminder(body, acct.tz);
    if (clean.error) return respond({ error: clean.error }, 400, cors);
    const v = clean.value;
    if (v.due < now - 60_000 && v.repeat === 'none') return respond({ error: 'That time has already passed' }, 400, cors);
    const count = await db.prepare(`SELECT COUNT(*) AS n FROM reminders WHERE account_id = ? AND status IN ('pending','failed')`).bind(id).first();
    if ((count?.n || 0) >= MAX_PENDING) return respond({ error: `You already have ${MAX_PENDING} reminders waiting` }, 400, cors);
    let { local, due } = v;
    if (due <= now && v.repeat !== 'none') {
      const n = nextOccurrence({ local, due_at: due, repeat: v.repeat, tz: v.tz, anchor: v.anchor }, now);
      if (n) ({ local, due } = n);
    }
    const row = {
      id: newId(), account_id: id, message: v.message, link: v.link, local, tz: v.tz, repeat: v.repeat,
      anchor: v.anchor, due_at: Math.max(due, now), status: 'pending', attempts: 0, last_error: '', sent_at: null,
      sent_count: 0, lock_until: 0, snooze_key: randomString(24), base, created_at: now, updated_at: now,
    };
    await db.prepare(`INSERT INTO reminders (id, account_id, message, link, local, tz, repeat, anchor, due_at, status,
        attempts, last_error, sent_at, sent_count, lock_until, snooze_key, base, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(row.id, row.account_id, row.message, row.link, row.local, row.tz, row.repeat, row.anchor, row.due_at,
        row.status, row.attempts, row.last_error, row.sent_at, row.sent_count, row.lock_until, row.snooze_key,
        row.base, row.created_at, row.updated_at).run();
    return respond({ ok: true, reminder: publicReminder(row) }, 200, cors);
  }

  // ── /api/:id/reminders/:rid[/send]
  const rid = decodeURIComponent(parts[3]);
  const row = await db.prepare('SELECT * FROM reminders WHERE id = ? AND account_id = ?').bind(rid, id).first();
  if (!row) return respond({ error: 'Reminder not found' }, 404, cors);

  if (parts.length === 5 && parts[4] === 'send' && method === 'POST') {
    const rl = await slidingLimit(env, `rl:send:${id}`, SEND_RATE_LIMIT, 3600);
    if (rl) return tooMany(rl, cors, 'Send limit reached (30 an hour) — try again later.');
    const acct = await getAccount(env, id);
    const r = await sendNtfy(acct, env, reminderNotification({ ...row, base: row.base || base }));
    if (!r.ok) return respond({ ok: false, error: r.error || `HTTP ${r.status}` }, 200, cors);
    const upd = afterSend(row, now);
    await saveAfterSend(db, row.id, upd);
    return respond({ ok: true, reminder: publicReminder({ ...row, ...upd }) }, 200, cors);
  }
  if (parts.length !== 4) return respond({ error: 'Not found' }, 404, cors);

  if (method === 'DELETE') {
    await db.prepare('DELETE FROM reminders WHERE id = ? AND account_id = ?').bind(rid, id).run();
    return respond({ ok: true }, 200, cors);
  }

  if (method === 'PUT') {
    const clean = cleanReminder({ ...publicReminder(row), ...body }, row.tz);
    if (clean.error) return respond({ error: clean.error }, 400, cors);
    const v = clean.value;
    let { local, due } = v;
    if (due <= now - 60_000) {
      if (v.repeat === 'none') return respond({ error: 'That time has already passed' }, 400, cors);
      const n = nextOccurrence({ local, due_at: due, repeat: v.repeat, tz: v.tz, anchor: v.anchor }, now);
      if (n) ({ local, due } = n);
    }
    const upd = { message: v.message, link: v.link, local, tz: v.tz, repeat: v.repeat, anchor: v.anchor,
      due_at: Math.max(due, now), status: 'pending', attempts: 0, last_error: '', lock_until: 0, base, updated_at: now };
    await db.prepare(`UPDATE reminders SET message = ?, link = ?, local = ?, tz = ?, repeat = ?, anchor = ?, due_at = ?,
        status = ?, attempts = ?, last_error = ?, lock_until = ?, base = ?, updated_at = ? WHERE id = ? AND account_id = ?`)
      .bind(upd.message, upd.link, upd.local, upd.tz, upd.repeat, upd.anchor, upd.due_at, upd.status, upd.attempts,
        upd.last_error, upd.lock_until, upd.base, upd.updated_at, rid, id).run();
    return respond({ ok: true, reminder: publicReminder({ ...row, ...upd }) }, 200, cors);
  }

  return respond({ error: 'Method not allowed' }, 405, cors);
}

// What a reminder looks like after a successful send: one-offs are done,
// repeats move to their next occurrence.
function afterSend(row, now) {
  const base = { attempts: 0, last_error: '', sent_at: now, sent_count: (row.sent_count || 0) + 1, lock_until: 0, updated_at: now };
  if (row.repeat !== 'none') {
    const n = nextOccurrence(row, now);
    if (n) return { ...base, status: 'pending', local: n.local, due_at: n.due };
  }
  return { ...base, status: 'sent', local: row.local, due_at: row.due_at };
}

async function saveAfterSend(db, id, u) {
  await db.prepare(`UPDATE reminders SET status = ?, local = ?, due_at = ?, attempts = ?, last_error = ?, sent_at = ?,
      sent_count = ?, lock_until = ?, updated_at = ? WHERE id = ?`)
    .bind(u.status, u.local, u.due_at, u.attempts, u.last_error, u.sent_at, u.sent_count, u.lock_until, u.updated_at, id).run();
}

// ── Snooze (from a notification button) ────────────────────────────────────
// The ntfy app calls this directly, so there's no Origin and no signature.
// The URL's random per-reminder key is the authorisation.

async function handleSnooze(request, env, url, ip) {
  const text = (s, status = 200) => new Response(s, { status, headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } });
  if (request.method.toUpperCase() !== 'POST') return text('Use POST', 405);
  const parts = url.pathname.split('/').filter(Boolean);   // ['snooze', rid, key]
  if (parts.length !== 3) return text('Not found', 404);
  const rl = await slidingLimit(env, `rl:snooze:${ip}`, 60, 3600);
  if (rl) return text('Too many requests', 429);
  const minutes = Math.min(Math.max(parseInt(url.searchParams.get('m') || '60', 10) || 60, 5), 7 * 1440);

  await ensureSchema(env);
  const db  = env[DB_BINDING];
  const row = await db.prepare('SELECT * FROM reminders WHERE id = ?').bind(decodeURIComponent(parts[1])).first();
  if (!row || !safeEqual(row.snooze_key, parts[2])) return text('Not found', 404);

  const now = Date.now(), due = now + minutes * 60_000;
  const local = utcToLocal(due, row.tz);
  if (row.repeat === 'none') {
    await db.prepare(`UPDATE reminders SET status = 'pending', due_at = ?, local = ?, attempts = 0, last_error = '',
        lock_until = 0, updated_at = ? WHERE id = ?`).bind(due, local, now, row.id).run();
  } else {
    // A repeating reminder keeps its schedule; the snooze is a one-off copy.
    await db.prepare(`INSERT INTO reminders (id, account_id, message, link, local, tz, repeat, anchor, due_at, status,
        attempts, last_error, sent_at, sent_count, lock_until, snooze_key, base, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, 'none', 0, ?, 'pending', 0, '', NULL, 0, 0, ?, ?, ?, ?)`)
      .bind(newId(), row.account_id, row.message, row.link, local, row.tz, due, randomString(24), row.base, now, now).run();
  }
  return text(`Snoozed ${minutes >= 1440 ? `${Math.round(minutes / 1440)} day(s)` : `${minutes} min`}`);
}

function safeEqual(a, b) {
  a = String(a || ''); b = String(b || '');
  if (a.length !== b.length || !a) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ── Cron: send what's due ──────────────────────────────────────────────────

async function runDue(env, now = Date.now()) {
  await ensureSchema(env);
  const db = env[DB_BINDING];
  const due = await db.prepare(
    `SELECT r.*, a.server AS a_server, a.topic AS a_topic, a.token AS a_token
       FROM reminders r JOIN accounts a ON a.id = r.account_id
      WHERE r.status = 'pending' AND r.due_at <= ? AND r.lock_until < ?
      ORDER BY r.due_at LIMIT ${CRON_BATCH}`).bind(now, now).all();

  let sent = 0;
  for (const row of due.results || []) {
    // Claim it, so an overlapping run can't send it twice.
    const claim = await db.prepare('UPDATE reminders SET lock_until = ? WHERE id = ? AND lock_until < ? AND status = \'pending\'')
      .bind(now + LOCK_MS, row.id, now).run();
    if (!claim.meta || claim.meta.changes !== 1) continue;

    const acct = { server: row.a_server, topic: row.a_topic, token: row.a_token };
    const r = await sendNtfy(acct, env, reminderNotification(row));
    if (r.ok) {
      await saveAfterSend(db, row.id, afterSend(row, now));
      sent++;
    } else {
      const attempts = (row.attempts || 0) + 1;
      await db.prepare('UPDATE reminders SET attempts = ?, last_error = ?, status = ?, lock_until = 0, updated_at = ? WHERE id = ?')
        .bind(attempts, `${new Date(now).toISOString()} — ${r.error || `HTTP ${r.status}`}`.slice(0, 500),
          attempts >= MAX_ATTEMPTS ? 'failed' : 'pending', now, row.id).run();
    }
  }

  // Every 10 minutes, forget used signatures that can no longer be replayed.
  const d = new Date(now);
  if (d.getUTCMinutes() % 10 === 0) await db.prepare('DELETE FROM nonces WHERE exp < ?').bind(now).run();

  // Once a day, drop one-off reminders sent more than SENT_KEEP_DAYS ago.
  if (d.getUTCHours() === 9 && d.getUTCMinutes() === 0) {
    await db.prepare(`DELETE FROM reminders WHERE status = 'sent' AND sent_at < ?`).bind(now - SENT_KEEP_DAYS * 864e5).run();
  }
  return sent;
}

// ── Body helper ────────────────────────────────────────────────────────────

async function readBodyText(request) {
  const cl = parseInt(request.headers.get('Content-Length') || '0', 10);
  if (cl > MAX_BODY_SIZE) return null;
  try {
    const text = await request.text();
    return text.length > MAX_BODY_SIZE ? null : text;
  } catch { return null; }
}

// ── Entry point ────────────────────────────────────────────────────────────

export default {
  async fetch(request, env) {
    const url    = new URL(request.url);
    const method = request.method.toUpperCase();
    const ip     = request.headers.get('CF-Connecting-IP') || '0.0.0.0';

    if (method === 'GET' && (url.pathname === '/' || url.pathname === '/ping')) {
      return new Response(JSON.stringify({ ok: true, ts: Date.now(), app: 'Recall',
        kv: !!env[KV_BINDING], db: !!env[DB_BINDING] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*' },
      });
    }

    try {
      // Notification buttons: called by the ntfy app, not a browser.
      if (url.pathname.startsWith('/snooze/')) return await handleSnooze(request, env, url, ip);
    } catch (err) {
      console.error('Snooze error:', err);
      return new Response('Error', { status: 500 });
    }

    const allowedOrigins = (env.ALLOWED_ORIGINS || '').split(',').map(o => o.trim()).filter(Boolean);
    const origin = getAllowedOrigin(request, allowedOrigins);
    if (!origin) return respond({ error: 'Forbidden — origin not in ALLOWED_ORIGINS' }, 403);
    const cors = buildCors(origin);

    if (method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    try {
      if (!env[KV_BINDING]) return respond({ error: 'KV binding RECALL_KV is missing' }, 500, cors);
      if (url.pathname.startsWith('/auth/')) {
        const r = await handleAuth(url, method, request, env, cors, ip);
        if (r) return r;
      }
      if (url.pathname.startsWith('/storage/')) return await handleStorage(request, env, url.pathname.replace(/\/$/, ''), cors);
      if (url.pathname.startsWith('/api/')) {
        if (!env[DB_BINDING]) return respond({ error: 'D1 binding RECALL_DB is missing' }, 500, cors);
        return await handleApi(request, env, url, cors);
      }
      return respond({ error: 'Not found' }, 404, cors);
    } catch (err) {
      console.error('Worker error:', err);
      return respond({ error: 'Internal server error' }, 500, cors);
    }
  },

  // Cron Trigger "* * * * *"
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runDue(env, event.scheduledTime || Date.now()).catch(e => console.error('Cron error:', e)));
  },
};

export { runDue, zonedToUtc, utcToLocal, stepLocal, nextOccurrence, cleanReminder, afterSend };   // for tests
