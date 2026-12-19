import test from 'node:test';
import assert from 'node:assert/strict';
import { handleTeacherBotApi, KEY_REGEX, generateTeacherKey, hashKey } from '../teacher-bot-api.js';
import { ADMIN, call, makeEnv, redeem, sign } from './helpers.mjs';

const TEACHER = '555000111';
const A = { admin_tg_id: ADMIN };
const form = { tg_user_id: TEACHER, tg_username: 'mr_t', full_name: 'Sara Ahmadi', school: 'Alborz High School', teacher_info: 'ID 12345' };

async function pending(env, tg = TEACHER) {
  const r = await call(handleTeacherBotApi, env, 'POST', '/requests', { body: { ...form, tg_user_id: tg } });
  assert.equal(r.status, 201);
  return r.json.request;
}
async function approve(env, req, admin = ADMIN) {
  return call(handleTeacherBotApi, env, 'POST', `/requests/${req.id}/approve`, { body: { admin_tg_id: admin, expected_tg_user_id: req.tg_user_id } });
}
const allKvText = (env) => [...env.ENM_KV.m.entries()].map(([k, v]) => `${k}=${v}`).join('\n');

test('key format and uniqueness', () => {
  const seen = new Set();
  for (let i = 0; i < 500; i++) { const k = generateTeacherKey(); assert.match(k, KEY_REGEX); seen.add(k); }
  assert.equal(seen.size, 500);
});

test('unsigned, badly signed, stale and replayed bot calls are rejected', async () => {
  const env = makeEnv();
  let r = await handleTeacherBotApi(new Request('https://x/bot/v1/stats'), env);
  assert.equal(r.status, 401);

  const p = `/bot/v1/stats?admin_tg_id=${ADMIN}`;
  const bad = sign('GET', p, '', { secret: 'wrong-secret-wrong-secret-wrong-secret-12' });
  r = await handleTeacherBotApi(new Request('https://x' + p, { headers: bad }), env);
  assert.equal(r.status, 401);

  const stale = sign('GET', p, '', { ts: String(Math.floor(Date.now() / 1000) - 3600) });
  r = await handleTeacherBotApi(new Request('https://x' + p, { headers: stale }), env);
  assert.equal(r.status, 401);

  const good = sign('GET', p, '');
  assert.equal((await handleTeacherBotApi(new Request('https://x' + p, { headers: good }), env)).status, 200);
  assert.equal((await handleTeacherBotApi(new Request('https://x' + p, { headers: good }), env)).status, 401, 'replay');
});

test('a signature cannot be reused for a different body or path', async () => {
  const env = makeEnv();
  const p = '/bot/v1/requests';
  const h = sign('POST', p, JSON.stringify(form));
  const tampered = JSON.stringify({ ...form, full_name: 'Someone Else' });
  const r = await handleTeacherBotApi(new Request('https://x' + p, { method: 'POST', headers: h, body: tampered }), env);
  assert.equal(r.status, 401);
});

test('non-admin cannot approve, reject, list, revoke or read stats', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const evil = '999';
  assert.equal((await approve(env, req, evil)).status, 403);
  assert.equal((await call(handleTeacherBotApi, env, 'POST', `/requests/${req.id}/reject`, { body: { admin_tg_id: evil, expected_tg_user_id: TEACHER } })).status, 403);
  assert.equal((await call(handleTeacherBotApi, env, 'GET', '/requests', { query: { admin_tg_id: evil } })).status, 403);
  assert.equal((await call(handleTeacherBotApi, env, 'GET', '/stats', { query: { admin_tg_id: evil } })).status, 403);
  assert.equal((await call(handleTeacherBotApi, env, 'POST', `/teachers/${TEACHER}/revoke`, { body: { admin_tg_id: evil } })).status, 403);
  assert.equal(await env.ENM_KV.get(`teacher:${TEACHER}`), null, 'nothing approved');
});

test('full flow: pending -> approve -> key stored only as hash -> single-use redeem', async () => {
  const env = makeEnv();
  const req = await pending(env);
  assert.equal(req.status, 'PENDING');

  const dup = await call(handleTeacherBotApi, env, 'POST', '/requests', { body: form });
  assert.equal(dup.status, 409);

  const ok = await approve(env, req);
  assert.equal(ok.status, 200);
  const { key, expires_at } = ok.json;
  assert.match(key, KEY_REGEX);
  const days = (Date.parse(expires_at) - Date.now()) / 86_400_000;
  assert.ok(days > 29.99 && days <= 30.001, `30 day validity, got ${days}`);

  assert.ok(!allKvText(env).includes(key), 'plaintext key must never be stored');
  assert.ok(env.ENM_KV.m.has(`key:${await hashKey(env, key)}`));

  const first = await redeem(handleTeacherBotApi, env, key);
  assert.equal(first.status, 200);
  const second = await redeem(handleTeacherBotApi, env, key);
  assert.equal(second.status, 400);
  assert.equal(second.json.error.code, 'key_already_used');
});

test('approval is idempotent and never issues a second key', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const a = await approve(env, req);
  const b = await approve(env, req);
  assert.equal(b.json.already_processed, true);
  assert.equal(b.json.key, undefined);
  const keyCount = [...env.ENM_KV.m.keys()].filter((k) => k.startsWith('key:')).length;
  assert.equal(keyCount, 1);
  assert.ok(a.json.key);
});

test('approval refuses a mismatching Telegram user id', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const r = await call(handleTeacherBotApi, env, 'POST', `/requests/${req.id}/approve`, { body: { admin_tg_id: ADMIN, expected_tg_user_id: '777' } });
  assert.equal(r.status, 409);
  assert.equal(await env.ENM_KV.get(`teacher:${TEACHER}`), null);
});

test('rejection issues no key, notifies status, applies cooldown, cannot be turned into approval', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const rj = await call(handleTeacherBotApi, env, 'POST', `/requests/${req.id}/reject`, { body: { admin_tg_id: ADMIN, expected_tg_user_id: TEACHER } });
  assert.equal(rj.json.status, 'REJECTED');
  assert.equal([...env.ENM_KV.m.keys()].filter((k) => k.startsWith('key:')).length, 0);
  const late = await approve(env, req);
  assert.equal(late.json.already_processed, true);
  assert.equal(late.json.key, undefined);
  const again = await call(handleTeacherBotApi, env, 'POST', '/requests', { body: form });
  assert.equal(again.status, 429);
  const st = await call(handleTeacherBotApi, env, 'GET', `/users/${TEACHER}/status`);
  assert.equal(st.json.status, 'REJECTED');
});

test('students without approval cannot redeem anything', async () => {
  const env = makeEnv();
  await pending(env);
  for (const k of [generateTeacherKey(), 'garbage', 'ENM-AAAA-BBBB-CCCC', '']) {
    const r = await redeem(handleTeacherBotApi, env, k);
    assert.equal(r.status, 400);
  }
});

test('expired keys are refused', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const { key } = (await approve(env, req)).json;
  const h = await hashKey(env, key);
  const rec = JSON.parse(await env.ENM_KV.get(`key:${h}`));
  rec.expires_at = new Date(Date.now() - 1000).toISOString();
  await env.ENM_KV.put(`key:${h}`, JSON.stringify(rec));
  const r = await redeem(handleTeacherBotApi, env, key);
  assert.equal(r.json.error.code, 'key_expired');
});

test('renewal: only for approved teachers, replaces the old key, keeps history', async () => {
  const env = makeEnv();
  const stranger = await call(handleTeacherBotApi, env, 'POST', '/renewals', { body: { tg_user_id: '424242' } });
  assert.equal(stranger.status, 403);

  const req = await pending(env);
  const oldKey = (await approve(env, req)).json.key;

  const rn = await call(handleTeacherBotApi, env, 'POST', '/renewals', { body: { tg_user_id: TEACHER } });
  assert.equal(rn.status, 201);
  assert.equal(rn.json.request.type, 'RENEWAL');
  const ok = await approve(env, rn.json.request);
  const newKey = ok.json.key;
  assert.notEqual(newKey, oldKey);
  assert.equal((await redeem(handleTeacherBotApi, env, oldKey)).status, 400, 'old key replaced');
  assert.equal((await redeem(handleTeacherBotApi, env, newKey)).status, 200);

  const t = await call(handleTeacherBotApi, env, 'GET', `/teachers/${TEACHER}`, { query: A });
  assert.equal(t.json.teacher.renewals, 1);
});

test('revoked teachers cannot redeem, renew or re-apply', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const { key } = (await approve(env, req)).json;
  const rv = await call(handleTeacherBotApi, env, 'POST', `/teachers/${TEACHER}/revoke`, { body: A });
  assert.equal(rv.json.status, 'REVOKED');
  assert.equal((await redeem(handleTeacherBotApi, env, key)).status, 400);
  assert.equal((await call(handleTeacherBotApi, env, 'POST', '/renewals', { body: { tg_user_id: TEACHER } })).status, 403);
  assert.equal((await call(handleTeacherBotApi, env, 'POST', '/requests', { body: form })).status, 403);
});

test('failed delivery revokes the key and returns the request to PENDING', async () => {
  const env = makeEnv();
  const req = await pending(env);
  const { key } = (await approve(env, req)).json;
  const r = await call(handleTeacherBotApi, env, 'POST', `/requests/${req.id}/delivery-failed`, { body: A });
  assert.equal(r.json.status, 'PENDING');
  assert.equal((await redeem(handleTeacherBotApi, env, key)).status, 400);
  const list = await call(handleTeacherBotApi, env, 'GET', '/requests', { query: A });
  assert.equal(list.json.total, 1);
  const again = await approve(env, req);
  assert.match(again.json.key, KEY_REGEX);
});

test('input validation rejects bad ids and oversized or malformed fields', async () => {
  const env = makeEnv();
  assert.equal((await call(handleTeacherBotApi, env, 'POST', '/requests', { body: { ...form, tg_user_id: 'abc' } })).status, 400);
  assert.equal((await call(handleTeacherBotApi, env, 'POST', '/requests', { body: { ...form, full_name: 'x'.repeat(500) } })).status, 400);
  assert.equal((await call(handleTeacherBotApi, env, 'POST', '/requests/not-an-id/approve', { body: { admin_tg_id: ADMIN, expected_tg_user_id: TEACHER } })).status, 400);
  assert.equal((await call(handleTeacherBotApi, env, 'GET', '/requests', { query: { admin_tg_id: ADMIN, offset: '-1' } })).status, 400);
});

test('listing and stats work for the admin; audit log never contains a plaintext key', async () => {
  const env = makeEnv();
  const r1 = await pending(env);
  await pending(env, '555000222');
  await approve(env, r1);
  const p = await call(handleTeacherBotApi, env, 'GET', '/requests', { query: { ...A, limit: '5' } });
  assert.equal(p.json.total, 1);
  const s = await call(handleTeacherBotApi, env, 'GET', '/stats', { query: A });
  assert.deepEqual([s.json.pending, s.json.active, s.json.teachers_total], [1, 1, 1]);
  const audits = [...env.ENM_KV.m.entries()].filter(([k]) => k.startsWith('audit:')).map(([, v]) => v);
  assert.ok(audits.length >= 4);
  assert.ok(!audits.join('\n').match(/ENM-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}/));
});

test('a plaintext key smuggled into an audit detail is redacted', async () => {
  const env = makeEnv();
  await call(handleTeacherBotApi, env, 'POST', '/audit', { body: { actor_tg_id: TEACHER, event: 'bot_event', detail: 'oops ENM-ABCD-EFGH-JKLM leaked' } });
  const audits = [...env.ENM_KV.m.entries()].filter(([k]) => k.startsWith('audit:')).map(([, v]) => v).join('\n');
  assert.ok(!audits.includes('ENM-ABCD-EFGH-JKLM'));
  assert.ok(audits.includes('[REDACTED]'));
});

test('redeem endpoint is rate limited per IP', async () => {
  const env = makeEnv();
  let last;
  for (let i = 0; i < 12; i++) last = await redeem(handleTeacherBotApi, env, generateTeacherKey(), '9.9.9.9');
  assert.equal(last.status, 429);
});

test('unknown paths fall through so existing Worker routes are preserved', async () => {
  const env = makeEnv();
  const r = await handleTeacherBotApi(new Request('https://x/some/existing/route'), env);
  assert.equal(r, null);
});
