// Used by tests/test_worker_compat.py: verifies a signature produced by the Python client.
import { handleTeacherBotApi } from '../teacher-bot-api.js';
import { FakeKV } from './helpers.mjs';

const input = JSON.parse(await new Promise((resolve) => {
  let s = '';
  process.stdin.on('data', (d) => (s += d));
  process.stdin.on('end', () => resolve(s));
}));
const env = { ENM_KV: new FakeKV(), BOT_API_SECRET: input.secret, ADMIN_TELEGRAM_ID: input.admin };
const res = await handleTeacherBotApi(new Request('https://x' + input.path, {
  method: input.method,
  headers: { 'x-enm-timestamp': input.ts, 'x-enm-nonce': input.nonce, 'x-enm-signature': input.sig },
  body: input.method === 'GET' ? undefined : input.body,
}), env);
console.log(JSON.stringify({ status: res.status }));
