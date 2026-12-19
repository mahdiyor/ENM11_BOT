"""Teacher verification module: /start, /help, /request, /status, /cancel."""
from __future__ import annotations

import logging

from aiogram import Bot, F, Router
from aiogram.filters import Command, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, Message

from .admin import notify_admin
from .api_client import ApiClient, ApiError
from .config import Config
from .security import ValidationError, html_escape as esc
from .security import validate_name, validate_school, validate_teacher_info
from .ui import (GENERIC_ERROR, HELP, SUBMITTED, WELCOME, confirm_keyboard,
                 main_menu, user_status_text)

log = logging.getLogger("enm11.verification")


class RequestForm(StatesGroup):
    name = State()
    school = State()
    info = State()
    confirm = State()


def create_router() -> Router:
    router = Router(name="verification")
    router.message.filter(F.chat.type == "private")
    router.callback_query.filter(F.message.chat.type == "private")

    # ------------------------------------------------------------ basics
    @router.message(Command("start"))
    async def start(message: Message, state: FSMContext):
        await state.clear()
        await message.answer(WELCOME, reply_markup=main_menu())

    @router.message(Command("help"))
    async def help_cmd(message: Message):
        await message.answer(HELP, reply_markup=main_menu())

    @router.callback_query(F.data == "menu:help")
    async def help_cb(cb: CallbackQuery):
        await cb.message.answer(HELP, reply_markup=main_menu())
        await cb.answer()

    @router.message(Command("cancel"))
    async def cancel_cmd(message: Message, state: FSMContext):
        if await state.get_state() is None:
            await message.answer("Nothing to cancel.", reply_markup=main_menu())
            return
        await state.clear()
        await message.answer("Cancelled. Nothing was submitted.", reply_markup=main_menu())

    # ------------------------------------------------------------ status
    async def send_status(target: Message, user_id: int, api: ApiClient):
        try:
            data = await api.user_status(user_id)
        except ApiError as e:
            await target.answer(esc(e.message))
            return
        await target.answer(user_status_text(data), reply_markup=main_menu())

    @router.message(Command("status"))
    async def status_cmd(message: Message, api: ApiClient):
        await send_status(message, message.from_user.id, api)

    @router.callback_query(F.data == "menu:status")
    async def status_cb(cb: CallbackQuery, api: ApiClient):
        await cb.answer()
        await send_status(cb.message, cb.from_user.id, api)

    # ----------------------------------------------------------- request
    async def begin(target: Message, user_id: int, state: FSMContext, api: ApiClient):
        try:
            data = await api.user_status(user_id)
        except ApiError as e:
            await target.answer(esc(e.message))
            return
        status = data.get("status")
        if status in ("APPROVED", "EXPIRED"):
            await target.answer(
                "You are already a verified teacher. " + ("Use /renew to request a new key." if status == "EXPIRED"
                                                          else "Use /status to see your expiry date."))
            return
        if status == "REVOKED":
            await target.answer("Your teacher access was revoked. Please contact the administrator.")
            return
        if status == "PENDING":
            await target.answer("You already have a request waiting for administrator approval. Use /status to check it.")
            return
        await state.clear()
        await state.set_state(RequestForm.name)
        await target.answer("Step 1 of 3 — Please send your <b>full name</b>.\n\nSend /cancel to stop at any time.")

    @router.message(Command("request"))
    async def request_cmd(message: Message, state: FSMContext, api: ApiClient):
        await begin(message, message.from_user.id, state, api)

    @router.callback_query(F.data == "menu:request")
    async def request_cb(cb: CallbackQuery, state: FSMContext, api: ApiClient):
        await cb.answer()
        await begin(cb.message, cb.from_user.id, state, api)

    async def read_text(message: Message, validator) -> str | None:
        text = message.text or ""
        if text.startswith("/"):
            await message.answer("Please answer the question, or send /cancel to stop.")
            return None
        try:
            return validator(text)
        except ValidationError as e:
            await message.answer(esc(str(e)) + " Please try again.")
            return None

    @router.message(StateFilter(RequestForm.name), F.text)
    async def got_name(message: Message, state: FSMContext):
        value = await read_text(message, validate_name)
        if value is None:
            return
        await state.update_data(full_name=value)
        await state.set_state(RequestForm.school)
        await message.answer("Step 2 of 3 — Please send your <b>school name</b>.")

    @router.message(StateFilter(RequestForm.school), F.text)
    async def got_school(message: Message, state: FSMContext):
        value = await read_text(message, validate_school)
        if value is None:
            return
        await state.update_data(school=value)
        await state.set_state(RequestForm.info)
        await message.answer(
            "Step 3 of 3 — Please send your <b>teacher identification information</b> "
            "(for example your teacher/employee ID or official school email).\n\n"
            "Do not send passwords or photos.")

    @router.message(StateFilter(RequestForm.info), F.text)
    async def got_info(message: Message, state: FSMContext):
        value = await read_text(message, validate_teacher_info)
        if value is None:
            return
        await state.update_data(teacher_info=value)
        await state.set_state(RequestForm.confirm)
        d = await state.get_data()
        await message.answer(
            "<b>Please confirm your information</b>\n\n"
            f"<b>Full name:</b> {esc(d['full_name'])}\n"
            f"<b>School:</b> {esc(d['school'])}\n"
            f"<b>Teacher information:</b> {esc(d['teacher_info'])}",
            reply_markup=confirm_keyboard())

    @router.message(StateFilter(RequestForm.name, RequestForm.school, RequestForm.info))
    async def not_text(message: Message):
        await message.answer("Please send your answer as plain text, or /cancel to stop.")

    @router.callback_query(StateFilter(RequestForm.confirm), F.data == "req:cancel")
    async def confirm_cancel(cb: CallbackQuery, state: FSMContext):
        await state.clear()
        await cb.message.edit_text("Cancelled. Nothing was submitted.", reply_markup=None)
        await cb.answer()

    @router.callback_query(StateFilter(RequestForm.confirm), F.data == "req:confirm")
    async def confirm_submit(cb: CallbackQuery, state: FSMContext, api: ApiClient, bot: Bot, cfg: Config):
        d = await state.get_data()
        await state.clear()  # clear first: a double tap can never submit twice
        await cb.message.edit_reply_markup(reply_markup=None)
        await cb.answer()
        if not all(k in d for k in ("full_name", "school", "teacher_info")):
            await cb.message.answer("Your session expired. Please start again with /request.")
            return
        try:
            res = await api.create_request(cb.from_user.id, cb.from_user.username, d["full_name"], d["school"], d["teacher_info"])
        except ApiError as e:
            await cb.message.answer(esc(e.message))
            return
        await cb.message.answer(SUBMITTED, reply_markup=main_menu())
        if not await notify_admin(bot, cfg, res["request"]):
            log.warning("Request %s is stored; administrator can find it with /pending", res["request"]["id"])

    @router.callback_query(F.data.in_({"req:confirm", "req:cancel"}))
    async def stale_confirm(cb: CallbackQuery):
        await cb.answer("This confirmation is no longer active. Use /request to start again.", show_alert=True)

    return router
