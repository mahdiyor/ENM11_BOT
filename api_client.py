"""Signed HTTPS client for the ENM11 Cloudflare Worker. The Worker is the single
source of truth: this bot never stores teachers, keys or requests itself."""
from __future__ import annotations

import json
import logging
import time
from typing import Any
from urllib.parse import urlencode

import aiohttp

from .security import new_nonce, sign_request

log = logging.getLogger("enm11.api")

API_PREFIX = "/bot/v1"


class ApiError(Exception):
    """Error reported by the Worker. `message` is safe to show to a user."""

    def __init__(self, status: int, code: str, message: str, extra: dict | None = None):
        super().__init__(f"{status} {code}")
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra or {}


class ApiClient:
    def __init__(self, base_url: str, secret: str, admin_id: int, timeout: float = 15.0):
        self._base = base_url.rstrip("/")
        self._secret = secret
        self.admin_id = str(admin_id)
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._session: aiohttp.ClientSession | None = None

    async def start(self) -> None:
        self._session = aiohttp.ClientSession(timeout=self._timeout)

    async def close(self) -> None:
        if self._session:
            await self._session.close()

    async def _call(self, method: str, path: str, *, query: dict | None = None, body: dict | None = None) -> dict[str, Any]:
        assert self._session, "ApiClient.start() was not called"
        path_with_query = API_PREFIX + path
        if query:
            path_with_query += "?" + urlencode(query)
        body_text = json.dumps(body, separators=(",", ":")) if body is not None else ""
        ts, nonce = str(int(time.time())), new_nonce()
        headers = {
            "x-enm-timestamp": ts,
            "x-enm-nonce": nonce,
            "x-enm-signature": sign_request(self._secret, method, path_with_query, body_text, ts, nonce),
        }
        if body is not None:
            headers["content-type"] = "application/json"
        try:
            async with self._session.request(
                method, self._base + path_with_query, data=body_text.encode() if body is not None else None,
                headers=headers,
            ) as resp:
                try:
                    payload = await resp.json(content_type=None)
                except Exception:
                    payload = None
                status = resp.status
        except (aiohttp.ClientError, TimeoutError) as exc:
            log.warning("Worker unreachable: %s", type(exc).__name__)
            raise ApiError(503, "unreachable", "The verification service is temporarily unavailable. Please try again shortly.") from exc

        if status >= 400 or not isinstance(payload, dict) or not payload.get("ok"):
            err = (payload or {}).get("error", {}) if isinstance(payload, dict) else {}
            code = err.get("code", "error")
            if status in (401, 500) and code in ("unauthorized", "replay", "misconfigured"):
                log.error("Worker rejected bot credentials (code=%s). Check BOT_API_SECRET and clock.", code)
                raise ApiError(status, code, "The service is not available right now. Please contact the administrator.")
            extra = {k: v for k, v in err.items() if k not in ("code", "message")}
            raise ApiError(status, code, err.get("message", "Request failed."), extra)
        return payload

    # ------------------------------------------------------------ user side
    async def create_request(self, tg_user_id: int, username: str | None, full_name: str, school: str, teacher_info: str):
        return await self._call("POST", "/requests", body={
            "tg_user_id": str(tg_user_id), "tg_username": username or "",
            "full_name": full_name, "school": school, "teacher_info": teacher_info,
        })

    async def create_renewal(self, tg_user_id: int):
        return await self._call("POST", "/renewals", body={"tg_user_id": str(tg_user_id)})

    async def user_status(self, tg_user_id: int):
        return await self._call("GET", f"/users/{int(tg_user_id)}/status")

    # ----------------------------------------------------------- admin side
    async def list_pending(self, offset: int = 0, limit: int = 5):
        return await self._call("GET", "/requests", query={"admin_tg_id": self.admin_id, "offset": offset, "limit": limit})

    async def get_request(self, request_id: str):
        return await self._call("GET", f"/requests/{request_id}", query={"admin_tg_id": self.admin_id})

    async def approve(self, request_id: str, expected_tg_user_id: str):
        return await self._call("POST", f"/requests/{request_id}/approve", body={
            "admin_tg_id": self.admin_id, "expected_tg_user_id": str(expected_tg_user_id)})

    async def reject(self, request_id: str, expected_tg_user_id: str):
        return await self._call("POST", f"/requests/{request_id}/reject", body={
            "admin_tg_id": self.admin_id, "expected_tg_user_id": str(expected_tg_user_id)})

    async def mark_delivered(self, request_id: str):
        return await self._call("POST", f"/requests/{request_id}/delivered", body={"admin_tg_id": self.admin_id})

    async def delivery_failed(self, request_id: str):
        return await self._call("POST", f"/requests/{request_id}/delivery-failed", body={"admin_tg_id": self.admin_id})

    async def list_teachers(self, offset: int = 0, limit: int = 5):
        return await self._call("GET", "/teachers", query={"admin_tg_id": self.admin_id, "offset": offset, "limit": limit})

    async def get_teacher(self, tg_user_id: str):
        return await self._call("GET", f"/teachers/{int(tg_user_id)}", query={"admin_tg_id": self.admin_id})

    async def revoke_teacher(self, tg_user_id: str):
        return await self._call("POST", f"/teachers/{int(tg_user_id)}/revoke", body={"admin_tg_id": self.admin_id})

    async def stats(self):
        return await self._call("GET", "/stats", query={"admin_tg_id": self.admin_id})

    async def audit(self, actor_tg_id: int, event: str, detail: str = ""):
        try:
            await self._call("POST", "/audit", body={"actor_tg_id": str(actor_tg_id), "event": event, "detail": detail})
        except ApiError:
            log.warning("Could not record audit event %s", event)
