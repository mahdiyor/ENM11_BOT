"""All user-facing English text, keyboards and formatting helpers."""
from __future__ import annotations

from datetime import datetime

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from aiogram.utils.keyboard import InlineKeyboardBuilder

from .security import html_escape as esc

WELCOME = (
    "<b>Welcome to ENM11 Teacher Verification.</b>\n\n"
    "This bot is used exclusively by teachers who need access to the ENM11 teacher account system.\n\n"
    "All requests require administrator approval."
)

HELP = (
    "<b>ENM11 Teacher Verification — Help</b>\n\n"
    "<b>How it works</b>\n"
    "1. Request teacher access and submit your details.\n"
    "2. The administrator reviews your request.\n"
    "3. If approved, you receive a personal key here, in this private chat.\n"
    "4. Enter the key once in the ENM11 app. It is valid for 30 days.\n"
    "5. Before it expires, use Renew Teacher Access.\n\n"
    "<b>Commands</b>\n"
    "/start — main menu\n"
    "/request — request teacher access\n"
    "/status — check verification status\n"
    "/renew — renew teacher access\n"
    "/cancel — cancel the current action\n"
    "/help — this message\n\n"
    "Never share your key with anyone. The administrator will never ask you for it."
)

SUBMITTED = "Your teacher verification request has been submitted. Please wait for administrator approval."
RESTRICTED = "This command is restricted to the administrator."
TOO_MANY = "You are sending requests too quickly. Please wait a moment and try again."
GENERIC_ERROR = "Something went wrong. Please try again later."


def main_menu() -> InlineKeyboardMarkup:
    b = InlineKeyboardBuilder()
    b.button(text="Request Teacher Access", callback_data="menu:request")
    b.button(text="Check Verification Status", callback_data="menu:status")
    b.button(text="Renew Teacher Access", callback_data="menu:renew")
    b.button(text="Help", callback_data="menu:help")
    b.adjust(1, 1, 1, 1)
    return b.as_markup()


def confirm_keyboard() -> InlineKeyboardMarkup:
    b = InlineKeyboardBuilder()
    b.button(text="Confirm and Submit", callback_data="req:confirm")
    b.button(text="Cancel", callback_data="req:cancel")
    b.adjust(2)
    return b.as_markup()


def fmt_date(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%Y-%m-%d")
    except ValueError:
        return "—"


def request_card(req: dict, footer: str = "") -> str:
    kind = "Renewal Request" if req.get("type") == "RENEWAL" else "Teacher Verification Request"
    lines = [
        f"<b>{kind}</b>",
        "",
        f"<b>Full name:</b> {esc(str(req.get('full_name', '')))}",
        f"<b>School:</b> {esc(str(req.get('school', '')))}",
        f"<b>Telegram user ID:</b> <code>{esc(str(req.get('tg_user_id', '')))}</code>",
    ]
    if req.get("tg_username"):
        lines.append(f"<b>Username:</b> @{esc(req['tg_username'])}")
    if req.get("type") != "RENEWAL":
        lines.append(f"<b>Verification info:</b> {esc(str(req.get('teacher_info', '')))}")
    lines += [
        f"<b>Request ID:</b> <code>{esc(str(req.get('id', '')))}</code>",
        f"<b>Submitted:</b> {fmt_date(req.get('created_at'))}",
        f"<b>Status:</b> {esc(str(req.get('status', '')))}",
    ]
    if footer:
        lines += ["", footer]
    return "\n".join(lines)


def decision_keyboard(req: dict) -> InlineKeyboardMarkup:
    renewal = req.get("type") == "RENEWAL"
    rid, tg = req["id"], req["tg_user_id"]
    b = InlineKeyboardBuilder()
    b.button(text="Approve Renewal" if renewal else "Approve Teacher", callback_data=f"ap:{rid}:{tg}")
    b.button(text="Reject Renewal" if renewal else "Reject Request", callback_data=f"rj:{rid}:{tg}")
    b.adjust(2)
    return b.as_markup()


def user_status_text(data: dict) -> str:
    status = data.get("status")
    t = data.get("teacher") or {}
    if status == "APPROVED":
        return (
            "<b>Status: APPROVED</b>\n"
            f"Your teacher access is active until <b>{fmt_date(t.get('expires_at'))}</b> "
            f"({t.get('days_left', 0)} days left)."
        )
    if status == "EXPIRED":
        return (
            "<b>Status: EXPIRED</b>\n"
            f"Your teacher access expired on {fmt_date(t.get('expires_at'))}. Use Renew Teacher Access to request a new key."
        )
    if status == "REVOKED":
        return "<b>Status: REVOKED</b>\nYour teacher access has been revoked. Please contact the administrator."
    if status == "PENDING":
        p = data.get("pending_request") or {}
        what = "renewal request" if p.get("type") == "RENEWAL" else "verification request"
        return (
            "<b>Status: PENDING</b>\n"
            f"Your {what} (<code>{esc(str(p.get('id', '')))}</code>) is waiting for administrator approval."
        )
    if status == "REJECTED":
        return "<b>Status: REJECTED</b>\nYour last request was rejected. You may submit a new request after 24 hours."
    return "<b>Status: NONE</b>\nYou have no verification request yet. Use Request Teacher Access to start."


def admin_panel() -> InlineKeyboardMarkup:
    b = InlineKeyboardBuilder()
    b.button(text="Pending Requests", callback_data="adm:pending")
    b.button(text="Teachers", callback_data="adm:teachers")
    b.button(text="Statistics", callback_data="adm:stats")
    b.adjust(1, 1, 1)
    return b.as_markup()


def nav_row(kind: str, offset: int, limit: int, total: int) -> list[InlineKeyboardButton]:
    row: list[InlineKeyboardButton] = []
    if offset > 0:
        row.append(InlineKeyboardButton(text="◀ Previous", callback_data=f"pg:{kind}:{max(0, offset - limit)}"))
    if offset + limit < total:
        row.append(InlineKeyboardButton(text="Next ▶", callback_data=f"pg:{kind}:{offset + limit}"))
    return row
