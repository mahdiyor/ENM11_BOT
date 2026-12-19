// ENM11 teacher verification API — Cloudflare Worker module.
//
// This file is an ADD-ON for your existing ENM11 Worker. It does not start its
// own server: you import `handleTeacherBotApi` into your existing fetch handler
// (see README, "Worker integration"). All teacher key state lives in ONE KV
// namespace (binding ENM_KV) and only SHA-256 hashes of keys are stored.
//
// Security model
//  * Every /bot/v1/* call must carry an HMAC-SHA256 signature made with
//    BOT_API_SECRET (timestamp + one-time nonce + method + path + body hash).
//  * Every decision endpoint ALSO checks admin_tg_id === env.ADMIN_TELEGRAM_ID,
//    so a leaked bot process still cannot act as a different admin.
//  * Plaintext keys exist only in the response of approve (once) and in the
//    teacher's private Telegram chat. They are never written to KV or logs.
//  * /api/teacher/redeem is the only public endpoint (single-use redemption).

const API_PREFIX = '/bot/v1';
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 symbols, no I/O/0/1
const ID_ALPHABET = KEY_ALPHABET;
export const KEY_REGEX = /^ENM-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/;
const KEY_IN_TEXT = /ENM-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}/g;
const REQUEST_ID_REGEX = /^R[A-HJ-NP-Z2-9]{10}$/;
const NONCE_REGEX = /^[A-Za-z0-9_-]{16,64}$/;

const DAY_MS = 86_400_000;
export const KEY_VALIDITY_DAYS = 30;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const NONCE_TTL_SECONDS = 600;
const REJECT_COOLDOWN_SECONDS = 24 * 3600;
const AUDIT_TTL_SECONDS = 400 * 24 * 3600;
const MAX_BODY_BYTES = 8192;
const MAX_LIST = 1000;
const REDEEM_PER_MINUTE = 10;

const AUDIT_EVENTS = new Set([
  'request_created', 'renewal_requested', 'request_approved', 'renewal_approved',
  'request_rejected', 'renewal_rejected', 'key_issued', 'key_delivered',
  'delivery_failed', 'teacher_revoked', 'key_redeemed', 'redeem_failed',
  'unauthorized_admin_attempt', 'bot_event',
]);

class HttpError extends Error {
  constructor(status, code, message, extra = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

// ---------------------------------------------------------------- utilities

const enc = new TextEncoder();

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function errorResponse(e) {
  return json({ ok: false, error: { code: e.code, message: e.message, ...e.extra } }, e.status);
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomSymbols(n, alphabet) {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  // alphabet length is 32, which divides 256, so `& 31` is unbiased.
  return [...bytes].map((b) => alphabet[b & 31]).join('');
}

export function generateTeacherKey() {
  const s = randomSymbols(12, KEY_ALPHABET); // 60 bits of entropy
  return `ENM-${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`;
}

export function normalizeKey(key) {
  return String(key ?? '').trim().toUpperCase();
}

// SHA-256 of the normalized key. If KEY_PEPPER is set it is mixed in, so a
// leaked KV dump cannot be brute-forced offline without the secret.
export async function hashKey(env, key) {
  const pepper = env.KEY_PEPPER ? `${env.KEY_PEPPER}:` : '';
  return sha256Hex(pepper + normalizeKey(key));
}

const newRequestId = () => `R${randomSymbols(10, ID_ALPHABET)}`;
const nowIso = () => new Date().toISOString();

async function getJson(env, key) {
  const raw = await env.ENM_KV.get(key);
  return raw ? JSON.parse(raw) : null;
}
const putJson = (env, key, value, opts) => env.ENM_KV.put(key, JSON.stringify(value), opts);

async function listKeyNames(env, prefix) {
  const names = [];
  let cursor;
  do {
    const page = await env.ENM_KV.list({ prefix, cursor });
    for (const k of page.keys) names.push(k.name);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && names.length < MAX_LIST);
  return names.sort();
}

// ---------------------------------------------------------------- validation

function tgId(value) {
  const s = String(value ?? '');
  if (!/^[1-9][0-9]{0,14}$/.test(s)) throw new HttpError(400, 'bad_request', 'Invalid Telegram user id.');
  return s;
}

function cleanText(value, field, min, max) {
  if (typeof value !== 'string') throw new HttpError(400, 'bad_request', `Invalid ${field}.`);
  // eslint-disable-next-line no-control-regex
  const s = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  if (s.length < min || s.length > max) throw new HttpError(400, 'bad_request', `Invalid ${field}.`);
  return s;
}

function requestId(value) {
  if (!REQUEST_ID_REGEX.test(String(value))) throw new HttpError(400, 'bad_request', 'Invalid request id.');
  return String(value);
}

function intParam(value, def, min, max) {
  const n = value === null || value === undefined || value === '' ? def : Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, 'bad_request', 'Invalid paging value.');
  return n;
}

// ---------------------------------------------------------------- audit log

export async function audit(env, event, data = {}) {
  if (!AUDIT_EVENTS.has(event)) event = 'bot_event';
  const safe = {};
  for (const [k, v] of Object.entries(data)) {
    if (v === null || v === undefined) continue;
    if (!['string', 'number', 'boolean'].includes(typeof v)) continue;
    safe[String(k).slice(0, 40)] = typeof v === 'string' ? v.slice(0, 200) : v;
  }
  // Defence in depth: a plaintext key must never reach the audit log.
  const body = JSON.stringify({ ts: nowIso(), event, ...safe }).replace(KEY_IN_TEXT, '[REDACTED]');
  const id = `${nowIso()}:${randomSymbols(6, ID_ALPHABET)}`;
  await env.ENM_KV.put(`audit:${id}`, body, { expirationTtl: AUDIT_TTL_SECONDS });
}

// ---------------------------------------------------------------- bot auth

export async function verifyBotRequest(request, env, url, bodyText) {
  if (!env.BOT_API_SECRET || env.BOT_API_SECRET.length < 32) {
    throw new HttpError(500, 'misconfigured', 'Server is not configured.');
  }
  const ts = request.headers.get('x-enm-timestamp') || '';
  const nonce = request.headers.get('x-enm-nonce') || '';
  const sig = request.headers.get('x-enm-signature') || '';
  if (!/^[0-9]{10,13}$/.test(ts) || !NONCE_REGEX.test(nonce) || !/^[0-9a-f]{64}$/.test(sig)) {
    throw new HttpError(401, 'unauthorized', 'Unauthorized.');
  }
  const skew = Math.abs(Date.now() - Number(ts) * 1000);
  if (skew > MAX_CLOCK_SKEW_MS) throw new HttpError(401, 'unauthorized', 'Unauthorized.');

  const canonical = [
    ts, nonce, request.method.toUpperCase(), url.pathname + url.search, await sha256Hex(bodyText),
  ].join('\n');
  const expected = await hmacHex(env.BOT_API_SECRET, canonical);
  if (!timingSafeEqual(expected, sig)) throw new HttpError(401, 'unauthorized', 'Unauthorized.');

  // Only authenticated callers can consume nonce storage. Replays are rejected.
  const seen = await env.ENM_KV.get(`nonce:${nonce}`);
  if (seen) throw new HttpError(401, 'replay', 'Unauthorized.');
  await env.ENM_KV.put(`nonce:${nonce}`, '1', { expirationTtl: NONCE_TTL_SECONDS });
}

async function requireAdmin(env, adminTgId) {
  if (!env.ADMIN_TELEGRAM_ID || String(adminTgId) !== String(env.ADMIN_TELEGRAM_ID)) {
    await audit(env, 'unauthorized_admin_attempt', { actor: String(adminTgId ?? '').slice(0, 20) });
    throw new HttpError(403, 'forbidden', 'Not authorized.');
  }
}

// ---------------------------------------------------------------- key issuing

async function issueKey(env, tg) {
  let key = null;
  let hash = null;
  for (let i = 0; i < 5 && !key; i++) {
    const candidate = generateTeacherKey();
    const h = await hashKey(env, candidate);
    if (!(await env.ENM_KV.get(`key:${h}`))) { key = candidate; hash = h; }
  }
  if (!key) throw new HttpError(500, 'key_generation_failed', 'Could not generate a unique key.');
  const issued = Date.now();
  const rec = {
    tg_user_id: tg,
    issued_at: new Date(issued).toISOString(),
    expires_at: new Date(issued + KEY_VALIDITY_DAYS * DAY_MS).toISOString(),
    status: 'ACTIVE',
    redeemed_at: null,
  };
  await putJson(env, `key:${hash}`, rec);
  return { key, hash, rec };
}

// Revoke the teacher's previous key when it was never redeemed (it is being
// replaced). Returns a snapshot so a failed delivery can be rolled back.
async function replacePreviousKey(env, teacher) {
  if (!teacher?.current_key_hash) return null;
  const prev = await getJson(env, `key:${teacher.current_key_hash}`);
  const snapshot = {
    hash: teacher.current_key_hash,
    expires_at: teacher.key_expires_at,
    issued_at: teacher.key_issued_at,
    redeemed: Boolean(teacher.key_redeemed),
    replaced: false,
  };
  if (prev && prev.status === 'ACTIVE') {
    prev.status = 'REVOKED';
    prev.revoked_at = nowIso();
    prev.revoked_reason = 'replaced';
    await putJson(env, `key:${teacher.current_key_hash}`, prev);
    snapshot.replaced = true;
  }
  return snapshot;
}

// ---------------------------------------------------------------- handlers

const pendingIndexKey = (rec) => `idx:pending:${String(rec.created_ms).padStart(13, '0')}:${rec.id}`;

async function addToPending(env, rec) {
  await env.ENM_KV.put(pendingIndexKey(rec), '1');
  await env.ENM_KV.put(`userpend:${rec.tg_user_id}`, rec.id);
}
async function removeFromPending(env, rec) {
  await env.ENM_KV.delete(pendingIndexKey(rec));
  await env.ENM_KV.delete(`userpend:${rec.tg_user_id}`);
}
const setLast = (env, rec) => putJson(env, `userlast:${rec.tg_user_id}`, {
  id: rec.id, type: rec.type, status: rec.status, updated_at: rec.updated_at,
});

function publicRequest(rec) {
  const { key_hash, rollback, ...rest } = rec; // never expose hashes to callers
  return rest;
}

async function createRequest(env, body, type) {
  const tg = tgId(body.tg_user_id);
  const teacher = await getJson(env, `teacher:${tg}`);

  const pendingId = await env.ENM_KV.get(`userpend:${tg}`);
  if (pendingId) {
    const existing = await getJson(env, `req:${pendingId}`);
    if (existing && existing.status === 'PENDING') {
      throw new HttpError(409, 'duplicate_pending', 'A request is already pending.', { request_id: pendingId });
    }
  }

  let fields = {};
  if (type === 'VERIFICATION') {
    if (teacher?.status === 'APPROVED') throw new HttpError(409, 'already_teacher', 'Already approved.');
    if (teacher?.status === 'REVOKED') throw new HttpError(403, 'revoked', 'Access was revoked.');
    if (await env.ENM_KV.get(`cooldown:${tg}`)) {
      throw new HttpError(429, 'cooldown', 'Please wait before submitting a new request.');
    }
    fields = {
      full_name: cleanText(body.full_name, 'full name', 2, 80),
      school: cleanText(body.school, 'school', 2, 120),
      teacher_info: cleanText(body.teacher_info, 'teacher information', 3, 200),
      tg_username: typeof body.tg_username === 'string' ? body.tg_username.replace(/[^A-Za-z0-9_]/g, '').slice(0, 32) : '',
    };
  } else {
    if (!teacher) throw new HttpError(403, 'not_a_teacher', 'Not an approved teacher.');
    if (teacher.status === 'REVOKED') throw new HttpError(403, 'revoked', 'Access was revoked.');
    fields = { full_name: teacher.full_name, school: teacher.school, teacher_info: '', tg_username: '' };
  }

  const created = Date.now();
  const rec = {
    id: newRequestId(), type, status: 'PENDING', tg_user_id: tg, ...fields,
    created_at: new Date(created).toISOString(), created_ms: created, updated_at: new Date(created).toISOString(),
    decided_by: null, decided_at: null, delivered_at: null,
  };
  await putJson(env, `req:${rec.id}`, rec);
  await addToPending(env, rec);
  await setLast(env, rec);
  await audit(env, type === 'VERIFICATION' ? 'request_created' : 'renewal_requested', { request_id: rec.id, tg_user_id: tg });
  return json({ ok: true, request: publicRequest(rec) }, 201);
}

async function getRequest(env, id) {
  const rec = await getJson(env, `req:${id}`);
  if (!rec) throw new HttpError(404, 'not_found', 'Request not found.');
  return rec;
}

async function listPending(env, url) {
  await requireAdmin(env, url.searchParams.get('admin_tg_id'));
  const offset = intParam(url.searchParams.get('offset'), 0, 0, MAX_LIST);
  const limit = intParam(url.searchParams.get('limit'), 5, 1, 20);
  const names = await listKeyNames(env, 'idx:pending:');
  const slice = names.slice(offset, offset + limit);
  const items = [];
  for (const n of slice) {
    const rec = await getJson(env, `req:${n.split(':')[3]}`);
    if (rec) items.push(publicRequest(rec));
  }
  return json({ ok: true, items, total: names.length, offset, limit });
}

async function decide(env, id, body, decision) {
  await requireAdmin(env, body.admin_tg_id);
  const expectedTg = tgId(body.expected_tg_user_id);
  const rec = await getRequest(env, id);

  if (rec.status !== 'PENDING') {
    // Idempotent: repeating a decision never issues another key.
    return json({ ok: true, already_processed: true, status: rec.status, request: publicRequest(rec) });
  }
  if (rec.tg_user_id !== expectedTg) {
    throw new HttpError(409, 'user_mismatch', 'Telegram user does not match the original request.');
  }

  const decidedAt = nowIso();
  const isRenewal = rec.type === 'RENEWAL';

  if (decision === 'reject') {
    rec.status = 'REJECTED';
    rec.decided_by = String(env.ADMIN_TELEGRAM_ID);
    rec.decided_at = decidedAt;
    rec.updated_at = decidedAt;
    await putJson(env, `req:${rec.id}`, rec);
    await removeFromPending(env, rec);
    await setLast(env, rec);
    if (!isRenewal) await env.ENM_KV.put(`cooldown:${rec.tg_user_id}`, '1', { expirationTtl: REJECT_COOLDOWN_SECONDS });
    await audit(env, isRenewal ? 'renewal_rejected' : 'request_rejected', { request_id: rec.id, tg_user_id: rec.tg_user_id });
    return json({ ok: true, status: 'REJECTED', request: publicRequest(rec) });
  }

  // approve
  let teacher = await getJson(env, `teacher:${rec.tg_user_id}`);
  if (isRenewal) {
    if (!teacher || teacher.status !== 'APPROVED') {
      throw new HttpError(409, 'not_a_teacher', 'Teacher is not in good standing.');
    }
  } else if (teacher?.status === 'REVOKED') {
    throw new HttpError(409, 'revoked', 'Teacher access was revoked.');
  }

  const previous = await replacePreviousKey(env, teacher);
  const { key, hash, rec: keyRec } = await issueKey(env, rec.tg_user_id);
  const history = (teacher?.history || []).slice(-49);
  history.push({ ts: decidedAt, event: isRenewal ? 'renewed' : 'approved', request_id: rec.id });

  teacher = {
    tg_user_id: rec.tg_user_id,
    full_name: teacher?.full_name || rec.full_name,
    school: teacher?.school || rec.school,
    status: 'APPROVED',
    approved_at: teacher?.approved_at || decidedAt,
    current_key_hash: hash,
    key_issued_at: keyRec.issued_at,
    key_expires_at: keyRec.expires_at,
    key_redeemed: false,
    history,
  };
  await putJson(env, `teacher:${rec.tg_user_id}`, teacher);

  rec.status = 'APPROVED';
  rec.decided_by = String(env.ADMIN_TELEGRAM_ID);
  rec.decided_at = decidedAt;
  rec.updated_at = decidedAt;
  rec.key_hash = hash;
  rec.rollback = previous;
  await putJson(env, `req:${rec.id}`, rec);
  await removeFromPending(env, rec);
  await setLast(env, rec);
  await audit(env, isRenewal ? 'renewal_approved' : 'request_approved', { request_id: rec.id, tg_user_id: rec.tg_user_id });
  await audit(env, 'key_issued', { request_id: rec.id, tg_user_id: rec.tg_user_id, expires_at: keyRec.expires_at });

  // The plaintext key leaves the Worker exactly once, in this response.
  return json({ ok: true, status: 'APPROVED', key, expires_at: keyRec.expires_at, request: publicRequest(rec) });
}

async function markDelivered(env, id, body) {
  await requireAdmin(env, body.admin_tg_id);
  const rec = await getRequest(env, id);
  if (rec.status !== 'APPROVED') throw new HttpError(409, 'bad_state', 'Request is not approved.');
  if (!rec.delivered_at) {
    rec.delivered_at = nowIso();
    await putJson(env, `req:${rec.id}`, rec);
    await audit(env, 'key_delivered', { request_id: rec.id, tg_user_id: rec.tg_user_id });
  }
  return json({ ok: true });
}

// The key could not be sent to the teacher, so the plaintext is lost. Revoke it
// and put the request back to PENDING so the administrator can approve again.
async function deliveryFailed(env, id, body) {
  await requireAdmin(env, body.admin_tg_id);
  const rec = await getRequest(env, id);
  if (rec.status !== 'APPROVED' || rec.delivered_at || !rec.key_hash) {
    throw new HttpError(409, 'bad_state', 'Nothing to roll back.');
  }
  const keyRec = await getJson(env, `key:${rec.key_hash}`);
  if (keyRec) {
    keyRec.status = 'REVOKED';
    keyRec.revoked_at = nowIso();
    keyRec.revoked_reason = 'delivery_failed';
    await putJson(env, `key:${rec.key_hash}`, keyRec);
  }
  const teacher = await getJson(env, `teacher:${rec.tg_user_id}`);
  if (rec.type === 'VERIFICATION') {
    if (teacher && teacher.current_key_hash === rec.key_hash) await env.ENM_KV.delete(`teacher:${rec.tg_user_id}`);
  } else if (teacher && rec.rollback) {
    const snap = rec.rollback;
    if (snap.replaced) {
      const prev = await getJson(env, `key:${snap.hash}`);
      if (prev && prev.revoked_reason === 'replaced') {
        prev.status = 'ACTIVE';
        delete prev.revoked_at;
        delete prev.revoked_reason;
        await putJson(env, `key:${snap.hash}`, prev);
      }
    }
    teacher.current_key_hash = snap.hash;
    teacher.key_expires_at = snap.expires_at;
    teacher.key_issued_at = snap.issued_at;
    teacher.key_redeemed = snap.redeemed;
    teacher.history = (teacher.history || []).filter((h) => h.request_id !== rec.id);
    await putJson(env, `teacher:${rec.tg_user_id}`, teacher);
  }
  rec.status = 'PENDING';
  rec.decided_by = null;
  rec.decided_at = null;
  rec.key_hash = undefined;
  rec.rollback = undefined;
  rec.updated_at = nowIso();
  await putJson(env, `req:${rec.id}`, rec);
  await addToPending(env, rec);
  await setLast(env, rec);
  await audit(env, 'delivery_failed', { request_id: rec.id, tg_user_id: rec.tg_user_id });
  return json({ ok: true, status: 'PENDING' });
}

function accessState(teacher) {
  if (!teacher) return null;
  if (teacher.status === 'REVOKED') return 'REVOKED';
  return Date.parse(teacher.key_expires_at) < Date.now() ? 'EXPIRED' : 'APPROVED';
}

function publicTeacher(t) {
  const state = accessState(t);
  const msLeft = Date.parse(t.key_expires_at) - Date.now();
  return {
    tg_user_id: t.tg_user_id,
    full_name: t.full_name,
    school: t.school,
    status: state,
    approved_at: t.approved_at,
    key_issued_at: t.key_issued_at,
    expires_at: t.key_expires_at,
    days_left: Math.max(0, Math.ceil(msLeft / DAY_MS)),
    key_redeemed: Boolean(t.key_redeemed),
    renewals: (t.history || []).filter((h) => h.event === 'renewed').length,
  };
}

async function userStatus(env, tg) {
  const teacher = await getJson(env, `teacher:${tg}`);
  const pendingId = await env.ENM_KV.get(`userpend:${tg}`);
  const pending = pendingId ? await getJson(env, `req:${pendingId}`) : null;
  const last = await getJson(env, `userlast:${tg}`);
  const pendingRec = pending && pending.status === 'PENDING' ? pending : null;

  let status = 'NONE';
  if (teacher) status = accessState(teacher);
  else if (pendingRec) status = 'PENDING';
  else if (last?.status === 'REJECTED') status = 'REJECTED';

  return json({
    ok: true,
    status,
    teacher: teacher ? publicTeacher(teacher) : null,
    pending_request: pendingRec ? { id: pendingRec.id, type: pendingRec.type, created_at: pendingRec.created_at } : null,
    last_request: last,
  });
}

async function listTeachers(env, url) {
  await requireAdmin(env, url.searchParams.get('admin_tg_id'));
  const offset = intParam(url.searchParams.get('offset'), 0, 0, MAX_LIST);
  const limit = intParam(url.searchParams.get('limit'), 5, 1, 20);
  const names = await listKeyNames(env, 'teacher:');
  const items = [];
  for (const n of names.slice(offset, offset + limit)) {
    const t = await getJson(env, n);
    if (t) items.push(publicTeacher(t));
  }
  return json({ ok: true, items, total: names.length, offset, limit });
}

async function getTeacher(env, tg, url) {
  await requireAdmin(env, url.searchParams.get('admin_tg_id'));
  const t = await getJson(env, `teacher:${tg}`);
  if (!t) throw new HttpError(404, 'not_found', 'Teacher not found.');
  return json({ ok: true, teacher: publicTeacher(t) });
}

async function revokeTeacher(env, tg, body) {
  await requireAdmin(env, body.admin_tg_id);
  const t = await getJson(env, `teacher:${tg}`);
  if (!t) throw new HttpError(404, 'not_found', 'Teacher not found.');
  if (t.status === 'REVOKED') return json({ ok: true, already_processed: true, status: 'REVOKED' });
  const ts = nowIso();
  t.status = 'REVOKED';
  t.revoked_at = ts;
  t.history = [...(t.history || []).slice(-49), { ts, event: 'revoked' }];
  await putJson(env, `teacher:${tg}`, t);
  if (t.current_key_hash) {
    const k = await getJson(env, `key:${t.current_key_hash}`);
    if (k && k.status !== 'REVOKED') {
      k.status = 'REVOKED';
      k.revoked_at = ts;
      k.revoked_reason = 'teacher_revoked';
      await putJson(env, `key:${t.current_key_hash}`, k);
    }
  }
  await audit(env, 'teacher_revoked', { tg_user_id: tg });
  return json({ ok: true, status: 'REVOKED' });
}

async function stats(env, url) {
  await requireAdmin(env, url.searchParams.get('admin_tg_id'));
  const pending = (await listKeyNames(env, 'idx:pending:')).length;
  const names = await listKeyNames(env, 'teacher:');
  const out = { pending, teachers_total: names.length, active: 0, expired: 0, revoked: 0, expiring_7d: 0 };
  for (const n of names) {
    const t = await getJson(env, n);
    if (!t) continue;
    const s = accessState(t);
    if (s === 'APPROVED') {
      out.active += 1;
      if (Date.parse(t.key_expires_at) - Date.now() < 7 * DAY_MS) out.expiring_7d += 1;
    } else if (s === 'EXPIRED') out.expired += 1;
    else out.revoked += 1;
  }
  return json({ ok: true, ...out });
}

async function auditEndpoint(env, body) {
  const actor = tgId(body.actor_tg_id);
  await audit(env, String(body.event || 'bot_event'), { actor, detail: String(body.detail ?? '').slice(0, 200) });
  return json({ ok: true });
}

// --------------------------------------------------------- public redemption

async function redeem(request, env) {
  if (request.method !== 'POST') return json({ ok: false, error: { code: 'method_not_allowed', message: 'POST only.' } }, 405);
  try {
    const ip = request.headers.get('cf-connecting-ip') || 'unknown';
    const bucket = `rl:redeem:${ip}:${Math.floor(Date.now() / 60000)}`;
    const used = Number((await env.ENM_KV.get(bucket)) || 0);
    if (used >= REDEEM_PER_MINUTE) throw new HttpError(429, 'rate_limited', 'Too many attempts. Try again later.');
    await env.ENM_KV.put(bucket, String(used + 1), { expirationTtl: 120 });

    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) throw new HttpError(413, 'too_large', 'Request too large.');
    let body;
    try { body = JSON.parse(text); } catch { throw new HttpError(400, 'bad_request', 'Invalid JSON.'); }
    const key = normalizeKey(body?.key);
    if (!KEY_REGEX.test(key)) {
      await audit(env, 'redeem_failed', { reason: 'format' });
      throw new HttpError(400, 'invalid_key', 'Invalid key.');
    }
    const hash = await hashKey(env, key);
    const rec = await getJson(env, `key:${hash}`);
    const teacher = rec ? await getJson(env, `teacher:${rec.tg_user_id}`) : null;
    const valid = rec && teacher && teacher.status === 'APPROVED' && teacher.current_key_hash === hash;
    if (!valid || rec.status === 'REVOKED') {
      await audit(env, 'redeem_failed', { reason: 'unknown_or_revoked' });
      throw new HttpError(400, 'invalid_key', 'Invalid key.');
    }
    if (Date.parse(rec.expires_at) < Date.now()) {
      await audit(env, 'redeem_failed', { reason: 'expired', tg_user_id: rec.tg_user_id });
      throw new HttpError(400, 'key_expired', 'This key has expired.');
    }
    if (rec.status === 'REDEEMED') {
      await audit(env, 'redeem_failed', { reason: 'already_used', tg_user_id: rec.tg_user_id });
      throw new HttpError(400, 'key_already_used', 'This key was already used.');
    }

    rec.status = 'REDEEMED';
    rec.redeemed_at = nowIso();
    await putJson(env, `key:${hash}`, rec);
    teacher.key_redeemed = true;
    await putJson(env, `teacher:${rec.tg_user_id}`, teacher);
    await audit(env, 'key_redeemed', { tg_user_id: rec.tg_user_id });

    // TODO(adapt): create / activate the teacher session in your existing ENM11
    // account system here, then return whatever your app expects.
    return json({
      ok: true,
      teacher: { id: rec.tg_user_id, full_name: teacher.full_name, school: teacher.school },
      expires_at: rec.expires_at,
    });
  } catch (e) {
    if (e instanceof HttpError) return errorResponse(e);
    console.error('redeem error', e?.name);
    return json({ ok: false, error: { code: 'internal', message: 'Internal error.' } }, 500);
  }
}

// -------------------------------------------------------------------- router

export async function handleTeacherBotApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (path === '/api/teacher/redeem') return redeem(request, env);
  if (!path.startsWith(`${API_PREFIX}/`)) return null; // not ours: fall through to your Worker

  try {
    const bodyText = request.method === 'GET' ? '' : await request.text();
    if (bodyText.length > MAX_BODY_BYTES) throw new HttpError(413, 'too_large', 'Request too large.');
    await verifyBotRequest(request, env, url, bodyText);
    let body = {};
    if (bodyText) {
      try { body = JSON.parse(bodyText); } catch { throw new HttpError(400, 'bad_request', 'Invalid JSON.'); }
      if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'bad_request', 'Invalid JSON.');
    }
    const sub = path.slice(API_PREFIX.length);
    const m = request.method;
    let r;

    if (m === 'POST' && sub === '/requests') return await createRequest(env, body, 'VERIFICATION');
    if (m === 'POST' && sub === '/renewals') return await createRequest(env, body, 'RENEWAL');
    if (m === 'GET' && sub === '/requests') return await listPending(env, url);
    if (m === 'GET' && sub === '/stats') return await stats(env, url);
    if (m === 'GET' && sub === '/teachers') return await listTeachers(env, url);
    if (m === 'POST' && sub === '/audit') return await auditEndpoint(env, body);

    if ((r = sub.match(/^\/requests\/([^/]+)$/)) && m === 'GET') {
      await requireAdmin(env, url.searchParams.get('admin_tg_id'));
      return json({ ok: true, request: publicRequest(await getRequest(env, requestId(r[1]))) });
    }
    if ((r = sub.match(/^\/requests\/([^/]+)\/(approve|reject|delivered|delivery-failed)$/)) && m === 'POST') {
      const id = requestId(r[1]);
      if (r[2] === 'approve') return await decide(env, id, body, 'approve');
      if (r[2] === 'reject') return await decide(env, id, body, 'reject');
      if (r[2] === 'delivered') return await markDelivered(env, id, body);
      return await deliveryFailed(env, id, body);
    }
    if ((r = sub.match(/^\/users\/([0-9]+)\/status$/)) && m === 'GET') return await userStatus(env, tgId(r[1]));
    if ((r = sub.match(/^\/teachers\/([0-9]+)$/)) && m === 'GET') return await getTeacher(env, tgId(r[1]), url);
    if ((r = sub.match(/^\/teachers\/([0-9]+)\/revoke$/)) && m === 'POST') return await revokeTeacher(env, tgId(r[1]), body);

    throw new HttpError(404, 'not_found', 'Not found.');
  } catch (e) {
    if (e instanceof HttpError) return errorResponse(e);
    console.error('teacher-bot-api error', e?.name);
    return json({ ok: false, error: { code: 'internal', message: 'Internal error.' } }, 500);
  }
}
