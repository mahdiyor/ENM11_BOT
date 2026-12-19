# ENM11 Teacher Verification Bot

Telegram bot (Python, aiogram 3) plus a Cloudflare Worker module that lets teachers request access,
lets **one administrator** approve or reject them, and issues individual 30-day teacher keys.
Nobody gets a key without the administrator's explicit approval.

> **Status:** written and unit-tested, **not yet connected to Telegram**. The bot has never run against the
> real Telegram API or your real Worker. Follow "First run checklist" below before trusting it.

## How it fits together

```
Teacher ──Telegram──▶ Bot (Python, always-on host) ──HTTPS + HMAC──▶ Worker /bot/v1/*  ──▶ Cloudflare KV
Admin   ──Telegram──▶ Bot                                              ▲
ENM11 Android app ────────────────HTTPS───────────────▶ Worker /api/teacher/redeem
```

* The **Worker is the only place with state and authority**: requests, teachers, keys (SHA-256 hashes only) and the audit log live in KV.
  The bot stores nothing. A compromised or buggy bot cannot mint a key without the signed, admin-checked Worker call.
* The bot signs every call with HMAC-SHA256 (timestamp, one-time nonce, method, path, body hash). The Worker rejects bad signatures, stale timestamps (>5 min) and replayed nonces.
* Every decision endpoint also checks `admin_tg_id === ADMIN_TELEGRAM_ID` inside the Worker.
* Plaintext keys exist only in the approval response, in memory of the bot for a moment, and in the teacher's private chat (`protect_content` on). They are never written to KV, the audit log or bot logs (both sides redact `ENM-XXXX-XXXX-XXXX` patterns).

## Important: your existing backend

I could not inspect your existing ENM11 Worker (no source was available in this session), so this is a **self-contained add-on module** that does not touch your current routes:

* `handleTeacherBotApi()` only answers `/bot/v1/*` and `/api/teacher/redeem`; for every other path it returns `null` so your code continues as before.
* It uses its own key prefixes (`req:`, `teacher:`, `key:`, `idx:`, `audit:`…) in the KV namespace you bind as `ENM_KV`. **Use a namespace/prefix that does not collide with your current data**, and if you already have a teacher-key system, tell me its format so I can point the module at it instead of keeping a second one.
* `/api/teacher/redeem` validates a key and marks it used (single use). It contains a `TODO(adapt)` where you must create the teacher session/account in your existing ENM11 system. If your app already has a redeem endpoint, call `hashKey`/the key lookup from there instead of using mine.

## Worker integration

1. Copy `worker/teacher-bot-api.js` into your Worker project.
2. In your existing `fetch` handler, before your own routing:

   ```js
   import { handleTeacherBotApi } from './teacher-bot-api.js';

   export default {
     async fetch(request, env, ctx) {
       const teacher = await handleTeacherBotApi(request, env);
       if (teacher) return teacher;
       // ... your existing routes unchanged ...
     },
   };
   ```
3. `wrangler.toml`: bind a KV namespace named `ENM_KV` (`wrangler kv namespace create ENM_KV`) and add
   `[[kv_namespaces]] binding = "ENM_KV"  id = "<id>"`.
4. Secrets (never in `wrangler.toml`):
   ```
   wrangler secret put BOT_API_SECRET        # openssl rand -hex 32  (>= 32 chars)
   wrangler secret put ADMIN_TELEGRAM_ID     # your numeric Telegram id
   wrangler secret put KEY_PEPPER            # openssl rand -hex 32  (optional but recommended)
   ```
   `KEY_PEPPER` is mixed into the SHA-256 so a leaked KV dump cannot be brute-forced offline. **Set it before issuing the first key and never change it** (changing it invalidates all keys).
5. `wrangler deploy`.

### Worker API (all `/bot/v1`, all signed)

| Method & path | Purpose |
|---|---|
| `POST /requests` | create verification request (PENDING, duplicate-safe, 24 h cooldown after a rejection) |
| `POST /renewals` | create renewal request (approved teachers only) |
| `GET /requests?admin_tg_id&offset&limit` | list pending (paginated) |
| `GET /requests/{id}` | one request |
| `POST /requests/{id}/approve` | admin: checks still PENDING + Telegram id matches, issues a 30-day key, returns it once |
| `POST /requests/{id}/reject` | admin: marks REJECTED, never issues a key |
| `POST /requests/{id}/delivered` · `/delivery-failed` | confirm delivery / roll back (revokes the key, request returns to PENDING) |
| `GET /users/{tg}/status` | teacher/request status for the user |
| `GET /teachers` · `GET /teachers/{tg}` · `POST /teachers/{tg}/revoke` | admin teacher management |
| `GET /stats` · `POST /audit` | statistics, audit events |
| `POST /api/teacher/redeem` | **public**, used by the Android app, IP rate-limited, single-use |

Keys: `ENM-XXXX-XXXX-XXXX`, 12 characters from a 32-symbol alphabet (no I, O, 0, 1) = 60 bits, generated with `crypto.getRandomValues`, unique per teacher, 30 days, hash-only storage.

## Bot behaviour

* User: `/start`, `/help`, `/request` (name → school → teacher ID → confirm), `/status`, `/renew`, `/cancel`, plus the four menu buttons.
* Admin only (private chat + Telegram id): `/admin`, `/pending`, `/teachers`, `/revoke <telegram_id>`, `/stats`, with pagination and inline buttons **Approve Teacher / Reject Request / Approve Renewal / Reject Renewal / Revoke Teacher Access**.
* Renewal is offered when the key expired, in the last 7 days of validity, or the key was never used (lost). Approval replaces the previous key (the old one stops working); history is kept on the teacher record.
* If delivery to the teacher fails (e.g. they blocked the bot), the key is revoked automatically and the request goes back to PENDING.
* Non-admins who try admin commands/buttons get a refusal and an audit event.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # fill in BOT_TOKEN, ADMIN_TELEGRAM_ID, API_BASE_URL, BOT_API_SECRET
set -a && source .env && set +a
python main.py
```

## Deploy (always-on, independent of the Android app)

The bot uses **long polling**, so it needs a process that stays up, but no public inbound port. Run **exactly one instance** (two pollers would fight over updates).

**Railway / Render (background worker) / Fly.io / any VPS with Docker**
1. Push this folder to a private Git repository (`.env` is git-ignored).
2. Create a *worker/background* service from the repo (it will use the `Dockerfile`; start command `python main.py`).
3. Add environment variables in the platform's secret store: `BOT_TOKEN`, `ADMIN_TELEGRAM_ID`, `API_BASE_URL`, `BOT_API_SECRET`, optionally `LOG_LEVEL`.
4. Enable auto-restart. Check logs for `Authenticated with Telegram as @…`.

VPS alternative: `docker build -t enm11-bot . && docker run -d --restart unless-stopped --env-file .env enm11-bot`.

## First run checklist

1. Deploy the Worker, then `curl` an unsigned call to `/bot/v1/stats` → must return 401.
2. Start the bot; send `/start` from the admin account once (so the admin command menu can be set).
3. From a second Telegram account: request access → the admin should receive the card.
4. Reject once (confirm no key), request again after the cooldown or with another test account, approve, confirm the key arrives privately, redeem it in the app once, try again → must fail.
5. Test `/renew`, `/revoke`, and a non-admin account tapping admin commands.

## Tests

```bash
pip install -r requirements-dev.txt
pytest                      # signing, validation, rate limit, redaction, config, cross-language HMAC compatibility
cd worker && node --test test/worker.test.mjs   # 18 Worker tests: auth, replay, idempotency, hash-only storage, single use, renewal, revoke, rollback
```

## Known limits (please read)

* **KV is eventually consistent and has no transactions.** The bot serialises decisions per request, and with a single administrator this is safe in practice, but two *simultaneous* approvals through different paths could in theory race. If you need strict atomicity, move requests/keys into a Durable Object.
* If the bot process crashes in the few milliseconds **between** the Worker issuing the key and Telegram delivering it, the plaintext key is lost (only its hash exists). Fix: revoke nothing; call `delivery-failed` for that request ID (signed call) and approve again. This is rare; a Durable-Object design could remove it.
* Rate limiting in the bot is in memory (reset on restart); the Worker additionally rate-limits redemption per IP.
* Conversation state uses in-memory storage; a restart simply makes users re-run `/request`.
* Telegram cannot prove someone is a teacher: the administrator must judge the submitted ID. The system guarantees only that **no key exists without your approval**.
