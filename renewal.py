"""Teacher renewal module: /renew and the Renew Teacher Access button."""
from __future__ import annotations

import logging

from aiogram import Bot, F, Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, Message

from .admin import notify_admin
from .api_client import ApiClient, ApiError
from .config import Config
from .security import html_escape as esc
from .ui import main_menu, fmt_date

log = logging.getLogger("enm11.renewal")

RENEW_WINDOW_DAYS = 7


async def handle_renewal(target: Message, user_id: int, api: ApiClient, bot: Bot, cfg: Config) -> None:
    try:
        st = await api.user_status(user_id)
    except ApiError as e:
        await target.answer(esc(e.message))
        return

    status, teacher = st.get("status"), st.get("teacher")
    if status == "PENDING":
        await target.answer("You already have a request waiting for administrator approval. Use /status to check it.")
        return
    if teacher is None:
        await target.answer("You are not an approved teacher yet. Use Request Teacher Access first.", reply_markup=main_menu())
        return
    if status == "REVOKED":
        await target.answer("Your teacher access was revoked. Please contact the administrator.")
        return

    # Renew when expired, within the last week of validity, or if the key was never used (e.g. lost).
    if status == "APPROVED" and teacher["days_left"] > RENEW_WINDOW_DAYS and teacher["key_redeemed"]:
        await target.answer(
            f"Your access is active until <b>{fmt_date(teacher['expires_at'])}</b> ({teacher['days_left']} days left). "
            f"You can renew during the last {RENEW_WINDOW_DAYS} days.")
        return

    try:
        res = await api.create_renewal(user_id)
    except ApiError as e:
        await target.answer(esc(e.message))
        return
    await target.answer(
        "Your renewal request has been submitted. Please wait for administrator approval.", reply_markup=main_menu())
    if not await notify_admin(bot, cfg, res["request"]):
        log.warning("Renewal %s is stored; administrator can find it with /pending", res["request"]["id"])


def create_router() -> Router:
    router = Router(name="renewal")
    router.message.filter(F.chat.type == "private")
    router.callback_query.filter(F.message.chat.type == "private")

    @router.message(Command("renew"))
    async def renew_cmd(message: Message, api: ApiClient, bot: Bot, cfg: Config):
        await handle_renewal(message, message.from_user.id, api, bot, cfg)

    @router.callback_query(F.data == "menu:renew")
    async def renew_cb(cb: CallbackQuery, api: ApiClient, bot: Bot, cfg: Config):
        await cb.answer()
        await handle_renewal(cb.message, cb.from_user.id, api, bot, cfg)

    return router
