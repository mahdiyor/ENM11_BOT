"""Handler-level checks. Skipped automatically when aiogram is not installed."""
import pytest

pytest.importorskip("aiogram")

from bot.admin import ADMIN_CALLBACK_RE, AdminOnly  # noqa: E402
from bot.ui import decision_keyboard, request_card  # noqa: E402
import re  # noqa: E402

REQ = {"id": "RABCDEFGH23", "tg_user_id": "555", "type": "VERIFICATION", "status": "PENDING",
       "full_name": "<b>Eve</b>", "school": "S&S", "teacher_info": "ID 1", "created_at": "2026-12-01T00:00:00Z"}


def test_card_escapes_html_and_shows_required_fields():
    card = request_card(REQ)
    assert "<b>Eve</b>" not in card.replace("<b>Full name:</b>", "")
    for needle in ["Full name", "School", "Telegram user ID", "Verification info", "Request ID", "Status"]:
        assert needle in card


def test_buttons_and_callback_data_fit_telegram_limits():
    kb = decision_keyboard(REQ)
    labels = [b.text for row in kb.inline_keyboard for b in row]
    assert labels == ["Approve Teacher", "Reject Request"]
    for row in kb.inline_keyboard:
        for b in row:
            assert len(b.callback_data.encode()) <= 64
            assert re.match(ADMIN_CALLBACK_RE, b.callback_data)
    renewal = decision_keyboard({**REQ, "type": "RENEWAL"})
    assert [b.text for row in renewal.inline_keyboard for b in row] == ["Approve Renewal", "Reject Renewal"]


@pytest.mark.asyncio
async def test_admin_filter_only_accepts_admin_in_private_chat():
    from types import SimpleNamespace as NS
    from aiogram.types import Message
    f = AdminOnly(111)

    def msg(uid, chat_type):
        m = Message.model_construct(from_user=NS(id=uid), chat=NS(type=chat_type))
        return m
    assert await f(msg(111, "private")) is True
    assert await f(msg(222, "private")) is False
    assert await f(msg(111, "group")) is False
