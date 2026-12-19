"""Per-user rate limiting applied before any handler runs."""
from __future__ import annotations

from aiogram import BaseMiddleware
from aiogram.types import CallbackQuery, Message

from .security import RateLimiter
from .ui import TOO_MANY


class RateLimitMiddleware(BaseMiddleware):
    def __init__(self, limiter: RateLimiter, admin_id: int):
        self.limiter = limiter
        self.admin_id = admin_id
        self._notice = RateLimiter(1, limiter.window)  # one "too fast" notice per window

    async def __call__(self, handler, event, data):
        user = data.get("event_from_user")
        if user is None or user.id == self.admin_id or self.limiter.allow(user.id):
            return await handler(event, data)
        if isinstance(event, CallbackQuery):
            await event.answer(TOO_MANY, show_alert=False)
        elif isinstance(event, Message) and self._notice.allow(user.id):
            await event.answer(TOO_MANY)
        return None
