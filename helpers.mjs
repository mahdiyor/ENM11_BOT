import { createHash, createHmac, randomBytes } from 'node:crypto';

export class FakeKV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, String(v)); }
  async delete(k) { this.m.delete(k); }
  async list({ prefix = '' } = {}) {
    const keys = [...this.m.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name }));
    return { keys, list_complete: true };
  }
}

export const SECRET = 'test-secret-test-secret-test-secret-1234';
export const ADMIN = '111222333';
export const BASE = 'https://enm.example.workers.dev';

export function makeEnv(extra = {}) {
  return { ENM_KV: new FakeKV(), BOT_API_SECRET: SECRET, ADMIN_TELEGRAM_ID: ADMIN, KEY_PEPPER: 'pepper-for-tests', ...extra };
}

export function sign(method, pathWithQuery, body, { ts, nonce, secret = SECRET } = {}) {
  ts = ts ?? String(Math.floor(Date.now() / 1000));
  nonce = nonce ?? randomBytes(18).toString('base64url');
  const bodyHash = createHash('sha256').update(body).digest('hex');
  const canonical = [ts, nonce, method, pathWithQuery, bodyHash].join('\n');
  const sig = createHmac('sha256', secret).update(canonical).digest('hex');
  return { 'x-enm-timestamp': ts, 'x-enm-nonce': nonce, 'x-enm-signature': sig };
}

// Signed call into the Worker handler, exactly like the Python client does.
export async function call(handler, env, method, path, { query, body, headers } = {}) {
  let p = `/bot/v1${path}`;
  if (query) p += `?${new URLSearchParams(query).toString()}`;
  const bodyText = body === undefined ? '' : JSON.stringify(body);
  const h = headers ?? sign(method, p, bodyText);
  if (body !== undefined) h['content-type'] = 'application/json';
  const res = await handler(new Request(BASE + p, { method, headers: h, body: body === undefined ? undefined : bodyText }), env);
  return { status: res.status, json: await res.json() };
}

export async function redeem(handler, env, key, ip = '1.2.3.4') {
  const res = await handler(new Request(`${BASE}/api/teacher/redeem`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip },
    body: JSON.stringify({ key }),
  }), env);
  return { status: res.status, json: await res.json() };
}
