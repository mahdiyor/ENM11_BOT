"""Administrator module: approval, rejection, revocation, listings and key delivery.

Authorization is enforced twice: here (Telegram user id + private chat) and again
by the Worker, which re-checks the admin id on every decision endpoint.
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict

from aiogram import Bot, F, Router
from aiogram.exceptions import TelegramAPIError
from aiogram.filters import BaseFilter, Command, CommandObject
from aiogram.types import CallbackQuery, InlineKeyboardButton, Message
from aiogram.utils.keyboard import InlineKeyboardBuilder

from .api_client import ApiClient, ApiError
from .config import Config
from .security import html_escape as esc
from .security import valid_request_id, valid_tg_id
from .ui import (RESTRICTED, admin_panel, decision_keyboard, fmt_date,
                 nav_row, request_card)

log = logging.getLogger("enm11.admin")
PAGE = 5

# One decision at a time per request: stops double-taps racing each other.
_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

ADMIN_CALLBACK_RE = r"^(ap|rj|pg|tv|rv|rvc|rq|adm):"


class AdminOnly(BaseFilter):
    def __init__(self, admin_id: int):
        self.admin_id = admin_id

    async def __call__(self, event: Message | CallbackQuery) -> bool:
        user = event.from_user
        chat = event.chat if isinstance(event, Message) else (event.message.chat if event.message else None)
        return bool(user and chat and user.id == self.admin_id and chat.type == "private")


# ------------------------------------------------------- shared notification


async def notify_admin(bot: Bot, cfg: Config, req: dict) -> bool:
    """Send a request card with Approve/Reject buttons to the administrator."""
    try:
        await bot.send_message(cfg.admin_id, request_card(req), reply_markup=decision_keyboard(req))
        return True
    except TelegramAPIError as exc:
        log.error("Could not notify administrator: %s", type(exc).__name__)
        return False


async def deliver_key(bot: Bot, req: dict, key: str, expires_at: str) -> None:
    """Send the plaintext key privately to the teacher. The key is never logged."""
    renewal = req.get("type") == "RENEWAL"
    text = (
        f"<b>{'Your teacher access has been renewed.' if renewal else 'Your teacher access has been approved.'}</b>\n\n"
        "Your personal ENM11 teacher key:\n"
        f"<code>{key}</code>\n\n"
        f"Valid until: <b>{fmt_date(expires_at)}</b> (30 days)\n"
        "The key can be used once. Enter it in the ENM11 app to register.\n"
        + ("Your previous key has been replaced and no longer works.\n" if renewal else "")
        + "\nKeep it private and delete this message after use."
    )
    await bot.send_message(int(req["tg_user_id"]), text, protect_content=True)


# ------------------------------------------------------------------ router


def create_router(cfg: Config) -> Router:
    router = Router(name="admin")
    only = AdminOnly(cfg.admin_id)
    router.message.filter(only)
    router.callback_query.filter(only)

    # ---------------------------------------------------------------- panel
    @router.message(Command("admin"))
    async def admin_cmd(message: Message):
        await message.answer("<b>ENM11 Administration</b>", reply_markup=admin_panel())

    @router.callback_query(F.data == "adm:panel")
    async def admin_panel_cb(cb: CallbackQuery):
        await cb.message.edit_text("<b>ENM11 Administration</b>", reply_markup=admin_panel())
        await cb.answer()

    # -------------------------------------------------------------- pending
    async def render_pending(target, api: ApiClient, offset: int, edit: bool):
        data = await api.list_pending(offset, PAGE)
        items, total = data["items"], data["total"]
        if not items:
            text, kb = "No pending requests.", InlineKeyboardBuilder().button(text="Back", callback_data="adm:panel").as_markup()
        else:
            lines = [f"<b>Pending requests</b> ({offset + 1}–{offset + len(items)} of {total})", ""]
            b = InlineKeyboardBuilder()
            for it in items:
                tag = "Renewal" if it["type"] == "RENEWAL" else "New"
                lines.append(f"• <code>{esc(it['id'])}</code> — {esc(it['full_name'])} ({tag})")
                b.row(InlineKeyboardButton(text=f"Review {it['id']}", callback_data=f"rq:{it['id']}"))
            nav = nav_row("p", offset, PAGE, total)
            if nav:
                b.row(*nav)
            b.row(InlineKeyboardButton(text="Back", callback_data="adm:panel"))
            text, kb = "\n".join(lines), b.as_markup()
        if edit:
            await target.edit_text(text, reply_markup=kb)
        else:
            await target.answer(text, reply_markup=kb)

    @router.message(Command("pending"))
    async def pending_cmd(message: Message, api: ApiClient):
        try:
            await render_pending(message, api, 0, edit=False)
        except ApiError as e:
            await message.answer(esc(e.message))

    @router.callback_query(F.data == "adm:pending")
    async def pending_cb(cb: CallbackQuery, api: ApiClient):
        try:
            await render_pending(cb.message, api, 0, edit=True)
            await cb.answer()
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)

    @router.callback_query(F.data.regexp(r"^pg:p:\d{1,4}$"))
    async def pending_page(cb: CallbackQuery, api: ApiClient):
        try:
            await render_pending(cb.message, api, int(cb.data.split(":")[2]), edit=True)
            await cb.answer()
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)

    @router.callback_query(F.data.regexp(r"^rq:R[A-HJ-NP-Z2-9]{10}$"))
    async def review_request(cb: CallbackQuery, api: ApiClient):
        rid = cb.data.split(":")[1]
        try:
            req = (await api.get_request(rid))["request"]
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)
            return
        kb = decision_keyboard(req) if req["status"] == "PENDING" else None
        await cb.message.answer(request_card(req), reply_markup=kb)
        await cb.answer()

    # ------------------------------------------------------ approve / reject
    @router.callback_query(F.data.regexp(r"^(ap|rj):R[A-HJ-NP-Z2-9]{10}:[1-9][0-9]{0,14}$"))
    async def decide(cb: CallbackQuery, api: ApiClient, bot: Bot):
        action, rid, tg = cb.data.split(":")
        if not (valid_request_id(rid) and valid_tg_id(tg)):
            await cb.answer("Invalid request.", show_alert=True)
            return
        async with _locks[rid]:
            try:
                res = (await api.approve(rid, tg)) if action == "ap" else (await api.reject(rid, tg))
            except ApiError as e:
                await cb.answer(e.message, show_alert=True)
                return
            req = res["request"]

            if res.get("already_processed"):
                await cb.message.edit_text(
                    request_card(req, f"ℹ️ Already processed ({esc(res['status'])}). No action taken."), reply_markup=None)
                await cb.answer("Already processed.")
                return

            if res["status"] == "REJECTED":
                await cb.message.edit_text(request_card(req, "❌ Rejected. The teacher has been notified."), reply_markup=None)
                await cb.answer("Rejected.")
                renewal = req.get("type") == "RENEWAL"
                try:
                    await bot.send_message(
                        int(req["tg_user_id"]),
                        "Your teacher renewal request was not approved." if renewal
                        else "Your teacher verification request was not approved. You may submit a new request after 24 hours.")
                except TelegramAPIError as exc:
                    log.warning("Could not notify rejected user: %s", type(exc).__name__)
                return

            # APPROVED: deliver the one-time plaintext key privately.
            key = res.pop("key")
            try:
                await deliver_key(bot, req, key, res["expires_at"])
            except TelegramAPIError as exc:
                log.error("Key delivery failed for %s: %s", rid, type(exc).__name__)
                del key
                try:
                    await api.delivery_failed(rid)
                except ApiError:
                    log.error("Rollback after failed delivery also failed for %s", rid)
                    await cb.message.edit_text(
                        request_card(req, "⚠️ Delivery failed AND rollback failed. Check the Worker before retrying."), reply_markup=None)
                    await cb.answer("Delivery failed.", show_alert=True)
                    return
                req["status"] = "PENDING"
                await cb.message.edit_text(
                    request_card(req, "⚠️ The key could not be delivered (the teacher may have blocked the bot). "
                                      "The key was revoked and the request is PENDING again."),
                    reply_markup=decision_keyboard(req))
                await cb.answer("Delivery failed — nothing was issued.", show_alert=True)
                return
            del key
            try:
                await api.mark_delivered(rid)
            except ApiError:
                log.warning("Could not mark %s delivered", rid)
            await cb.message.edit_text(
                request_card(req, f"✅ Approved. Key delivered privately. Valid until {fmt_date(res['expires_at'])}."), reply_markup=None)
            await cb.answer("Approved. Key sent.")

    # ------------------------------------------------------------- teachers
    async def render_teachers(target, api: ApiClient, offset: int):
        data = await api.list_teachers(offset, PAGE)
        items, total = data["items"], data["total"]
        b = InlineKeyboardBuilder()
        if not items:
            text = "No teachers yet."
        else:
            lines = [f"<b>Teachers</b> ({offset + 1}–{offset + len(items)} of {total})", ""]
            for t in items:
                lines.append(f"• {esc(t['full_name'])} — {esc(t['school'])}\n   {t['status']} · expires {fmt_date(t['expires_at'])}")
                b.row(InlineKeyboardButton(text=t["full_name"][:40], callback_data=f"tv:{t['tg_user_id']}"))
            text = "\n".join(lines)
            nav = nav_row("t", offset, PAGE, total)
            if nav:
                b.row(*nav)
        b.row(InlineKeyboardButton(text="Back", callback_data="adm:panel"))
        await target.edit_text(text, reply_markup=b.as_markup())

    def teacher_text(t: dict) -> str:
        return (
            f"<b>{esc(t['full_name'])}</b>\n"
            f"School: {esc(t['school'])}\n"
            f"Telegram ID: <code>{esc(t['tg_user_id'])}</code>\n"
            f"Status: <b>{t['status']}</b>\n"
            f"Key issued: {fmt_date(t['key_issued_at'])} · expires: {fmt_date(t['expires_at'])}\n"
            f"Key used in app: {'yes' if t['key_redeemed'] else 'no'}\n"
            f"Renewals: {t['renewals']}"
        )

    def teacher_kb(t: dict):
        b = InlineKeyboardBuilder()
        if t["status"] != "REVOKED":
            b.row(InlineKeyboardButton(text="Revoke Teacher Access", callback_data=f"rv:{t['tg_user_id']}"))
        b.row(InlineKeyboardButton(text="Back to list", callback_data="adm:teachers"))
        return b.as_markup()

    @router.message(Command("teachers"))
    async def teachers_cmd(message: Message, api: ApiClient):
        sent = await message.answer("Loading…")
        try:
            await render_teachers(sent, api, 0)
        except ApiError as e:
            await sent.edit_text(esc(e.message))

    @router.callback_query(F.data == "adm:teachers")
    async def teachers_cb(cb: CallbackQuery, api: ApiClient):
        try:
            await render_teachers(cb.message, api, 0)
            await cb.answer()
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)

    @router.callback_query(F.data.regexp(r"^pg:t:\d{1,4}$"))
    async def teachers_page(cb: CallbackQuery, api: ApiClient):
        try:
            await render_teachers(cb.message, api, int(cb.data.split(":")[2]))
            await cb.answer()
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)

    @router.callback_query(F.data.regexp(r"^tv:[1-9][0-9]{0,14}$"))
    async def teacher_view(cb: CallbackQuery, api: ApiClient):
        try:
            t = (await api.get_teacher(cb.data.split(":")[1]))["teacher"]
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)
            return
        await cb.message.edit_text(teacher_text(t), reply_markup=teacher_kb(t))
        await cb.answer()

    # --------------------------------------------------------------- revoke
    async def ask_revoke(target, api: ApiClient, tg: str, edit: bool):
        t = (await api.get_teacher(tg))["teacher"]
        if t["status"] == "REVOKED":
            text, kb = teacher_text(t) + "\n\nAlready revoked.", None
        else:
            b = InlineKeyboardBuilder()
            b.button(text="Yes, revoke access", callback_data=f"rvc:{tg}")
            b.button(text="Cancel", callback_data=f"tv:{tg}")
            b.adjust(2)
            text = teacher_text(t) + "\n\n<b>Revoke this teacher's access? Their key will stop working immediately.</b>"
            kb = b.as_markup()
        await (target.edit_text if edit else target.answer)(text, reply_markup=kb)

    @router.message(Command("revoke"))
    async def revoke_cmd(message: Message, command: CommandObject, api: ApiClient):
        arg = (command.args or "").strip()
        if not valid_tg_id(arg):
            await message.answer("Usage: <code>/revoke &lt;telegram_user_id&gt;</code>")
            return
        try:
            await ask_revoke(message, api, arg, edit=False)
        except ApiError as e:
            await message.answer(esc(e.message))

    @router.callback_query(F.data.regexp(r"^rv:[1-9][0-9]{0,14}$"))
    async def revoke_ask_cb(cb: CallbackQuery, api: ApiClient):
        try:
            await ask_revoke(cb.message, api, cb.data.split(":")[1], edit=True)
            await cb.answer()
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)

    @router.callback_query(F.data.regexp(r"^rvc:[1-9][0-9]{0,14}$"))
    async def revoke_confirm(cb: CallbackQuery, api: ApiClient, bot: Bot):
        tg = cb.data.split(":")[1]
        try:
            res = await api.revoke_teacher(tg)
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)
            return
        if res.get("already_processed"):
            await cb.message.edit_text("Teacher access was already revoked.", reply_markup=None)
            await cb.answer()
            return
        await cb.message.edit_text(f"Teacher <code>{esc(tg)}</code> revoked. Their key no longer works.", reply_markup=None)
        await cb.answer("Revoked.")
        try:
            await bot.send_message(int(tg), "Your ENM11 teacher access has been revoked by the administrator.")
        except TelegramAPIError:
            pass

    # ---------------------------------------------------------------- stats
    async def stats_text(api: ApiClient) -> str:
        s = await api.stats()
        return (
            "<b>ENM11 teacher statistics</b>\n\n"
            f"Pending requests: <b>{s['pending']}</b>\n"
            f"Teachers total: <b>{s['teachers_total']}</b>\n"
            f"Active: {s['active']} (expiring within 7 days: {s['expiring_7d']})\n"
            f"Expired: {s['expired']}\n"
            f"Revoked: {s['revoked']}"
        )

    @router.message(Command("stats"))
    async def stats_cmd(message: Message, api: ApiClient):
        try:
            await message.answer(await stats_text(api))
        except ApiError as e:
            await message.answer(esc(e.message))

    @router.callback_query(F.data == "adm:stats")
    async def stats_cb(cb: CallbackQuery, api: ApiClient):
        try:
            b = InlineKeyboardBuilder().button(text="Back", callback_data="adm:panel")
            await cb.message.edit_text(await stats_text(api), reply_markup=b.as_markup())
            await cb.answer()
        except ApiError as e:
            await cb.answer(e.message, show_alert=True)

    return router


def create_guard_router() -> Router:
    """Catches admin commands/buttons from anyone who is NOT the administrator.
    Must be included AFTER the admin router."""
    router = Router(name="admin-guard")

    @router.message(Command("admin", "pending", "teachers", "revoke", "stats"))
    async def deny_cmd(message: Message, api: ApiClient):
        await message.answer(RESTRICTED)
        if message.from_user:
            await api.audit(message.from_user.id, "unauthorized_admin_attempt", "command")

    @router.callback_query(F.data.regexp(ADMIN_CALLBACK_RE))
    async def deny_cb(cb: CallbackQuery, api: ApiClient):
        await cb.answer(RESTRICTED, show_alert=True)
        await api.audit(cb.from_user.id, "unauthorized_admin_attempt", "callback")

    return router
