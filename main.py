"""ENM11 Teacher Verification Bot — entry point (long polling)."""
from __future__ import annotations

import asyncio
import logging
import signal
import sys

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import BotCommand, BotCommandScopeChat, ErrorEvent

from bot import admin, renewal, verification
from bot.api_client import ApiClient
from bot.config import Config, ConfigError
from bot.middleware import RateLimitMiddleware
from bot.security import RateLimiter, RedactingFilter
from bot.ui import GENERIC_ERROR

log = logging.getLogger("enm11")

USER_COMMANDS = [
    BotCommand(command="start", description="Main menu"),
    BotCommand(command="request", description="Request teacher access"),
    BotCommand(command="status", description="Check verification status"),
    BotCommand(command="renew", description="Renew teacher access"),
    BotCommand(command="cancel", description="Cancel current action"),
    BotCommand(command="help", description="Help"),
]
ADMIN_COMMANDS = USER_COMMANDS + [
    BotCommand(command="admin", description="Admin panel"),
    BotCommand(command="pending", description="Pending requests"),
    BotCommand(command="teachers", description="Teacher list"),
    BotCommand(command="revoke", description="Revoke teacher: /revoke <id>"),
    BotCommand(command="stats", description="Statistics"),
]


def setup_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    logging.basicConfig(level=getattr(logging, level, logging.INFO), handlers=[handler], force=True)
    logging.getLogger("aiohttp").setLevel(logging.WARNING)


def build_dispatcher(cfg: Config, api: ApiClient) -> Dispatcher:
    dp = Dispatcher(storage=MemoryStorage(), api=api, cfg=cfg)
    limiter = RateLimiter(limit=20, window_seconds=60)
    mw = RateLimitMiddleware(limiter, cfg.admin_id)
    dp.message.outer_middleware(mw)
    dp.callback_query.outer_middleware(mw)

    # Order matters: the real admin router first, then user flows, then the guard
    # that refuses admin commands/buttons from everybody else.
    dp.include_router(admin.create_router(cfg))
    dp.include_router(renewal.create_router())
    dp.include_router(verification.create_router())
    dp.include_router(admin.create_guard_router())

    @dp.errors()
    async def on_error(event: ErrorEvent):
        # Log only the exception type so no secret or key can leak through a message.
        log.error("Unhandled error: %s", type(event.exception).__name__, exc_info=False)
        update = event.update
        try:
            if update.callback_query:
                await update.callback_query.answer(GENERIC_ERROR, show_alert=True)
            elif update.message:
                await update.message.answer(GENERIC_ERROR)
        except Exception:  # noqa: BLE001
            pass
        return True

    return dp


async def run() -> None:
    try:
        cfg = Config.from_env()
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        sys.exit(2)
    setup_logging(cfg.log_level)

    api = ApiClient(cfg.api_base_url, cfg.api_secret, cfg.admin_id, cfg.request_timeout)
    await api.start()
    bot = Bot(cfg.bot_token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    dp = build_dispatcher(cfg, api)

    try:
        me = await bot.get_me()
        log.info("Authenticated with Telegram as @%s. Starting polling.", me.username)
        await bot.set_my_commands(USER_COMMANDS)
        try:
            await bot.set_my_commands(ADMIN_COMMANDS, scope=BotCommandScopeChat(chat_id=cfg.admin_id))
        except Exception as exc:  # admin has not started the bot yet
            log.warning("Could not set admin command menu (admin must send /start to the bot first): %s", type(exc).__name__)

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, lambda: asyncio.create_task(dp.stop_polling()))
            except NotImplementedError:
                pass
        await dp.start_polling(bot, allowed_updates=["message", "callback_query"])
    finally:
        await api.close()
        await bot.session.close()
        log.info("Bot stopped.")


if __name__ == "__main__":
    asyncio.run(run())
