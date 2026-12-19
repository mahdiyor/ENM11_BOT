import hashlib
import hmac
import logging

import pytest

from bot.config import Config, ConfigError
from bot.security import (RateLimiter, RedactingFilter, ValidationError, redact,
                          sign_request, valid_request_id, valid_tg_id,
                          validate_name, validate_school, validate_teacher_info)

SECRET = "s" * 40
GOOD_ENV = {
    "BOT_TOKEN": "123456:" + "A" * 35,
    "ADMIN_TELEGRAM_ID": "111222333",
    "API_BASE_URL": "https://enm.example.workers.dev/",
    "BOT_API_SECRET": SECRET,
}


# ---------------------------------------------------------------- signing
def test_signature_matches_independent_computation():
    body = '{"a":1}'
    expected_canonical = "\n".join(["1700000000", "nonce", "POST", "/bot/v1/x?y=1", hashlib.sha256(body.encode()).hexdigest()])
    expected = hmac.new(SECRET.encode(), expected_canonical.encode(), hashlib.sha256).hexdigest()
    assert sign_request(SECRET, "post", "/bot/v1/x?y=1", body, "1700000000", "nonce") == expected


def test_signature_changes_with_every_input():
    base = sign_request(SECRET, "POST", "/p", "b", "1", "n")
    assert base != sign_request(SECRET, "POST", "/p", "b2", "1", "n")
    assert base != sign_request(SECRET, "POST", "/q", "b", "1", "n")
    assert base != sign_request(SECRET, "GET", "/p", "b", "1", "n")
    assert base != sign_request(SECRET, "POST", "/p", "b", "2", "n")
    assert base != sign_request(SECRET, "POST", "/p", "b", "1", "m")
    assert base != sign_request("t" * 40, "POST", "/p", "b", "1", "n")


# ------------------------------------------------------------- validation
def test_validators_accept_normal_input_and_normalise_whitespace():
    assert validate_name("  Sara \n  Ahmadi ") == "Sara Ahmadi"
    assert validate_school("Alborz High School") == "Alborz High School"
    assert validate_teacher_info("ID 12345") == "ID 12345"
    assert validate_name("سارا احمدی") == "سارا احمدی"


@pytest.mark.parametrize("bad", ["", " ", "a", "x" * 81, "!!!", "\x00\x01"])
def test_name_rejects_bad_input(bad):
    with pytest.raises(ValidationError):
        validate_name(bad)


def test_control_characters_are_stripped():
    assert "\x00" not in validate_name("Sa\x00ra")


def test_id_validators():
    assert valid_request_id("RABCDEFGH23")
    for bad in ["", "RABC", "rABCDEFGH23", "RABCDEFGHI0", "RABCDEFGH23; DROP", "../x"]:
        assert not valid_request_id(bad)
    assert valid_tg_id("123456789")
    for bad in ["0", "-1", "12a", "", "1" * 16]:
        assert not valid_tg_id(bad)


# ------------------------------------------------------------ rate limiting
def test_rate_limiter_blocks_then_recovers():
    now = [0.0]
    rl = RateLimiter(3, 10, clock=lambda: now[0])
    assert [rl.allow(1) for _ in range(4)] == [True, True, True, False]
    assert rl.allow(2), "other users are independent"
    now[0] = 11
    assert rl.allow(1)


# --------------------------------------------------------------- redaction
def test_redaction_removes_keys_and_tokens():
    text = "key ENM-ABCD-EFGH-JKLM token 123456789:" + "B" * 35
    out = redact(text)
    assert "ENM-ABCD" not in out and "BBBB" not in out


def test_logging_filter_scrubs_records(caplog):
    logger = logging.getLogger("redact-test")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="redact-test"):
        logger.info("issued %s", "ENM-ABCD-EFGH-JKLM")
    # caplog handler sees the record after the logger-level filter ran
    assert "ENM-ABCD-EFGH-JKLM" not in caplog.text


# ------------------------------------------------------------------ config
def test_config_loads_and_hides_secrets(monkeypatch):
    for k, v in GOOD_ENV.items():
        monkeypatch.setenv(k, v)
    cfg = Config.from_env()
    assert cfg.admin_id == 111222333 and cfg.api_base_url.endswith("workers.dev")
    assert SECRET not in repr(cfg) and "AAAA" not in repr(cfg)


@pytest.mark.parametrize("name,value", [
    ("BOT_TOKEN", ""), ("BOT_TOKEN", "nocolon"), ("ADMIN_TELEGRAM_ID", "abc"), ("ADMIN_TELEGRAM_ID", "-5"),
    ("API_BASE_URL", "http://insecure.example.com"), ("BOT_API_SECRET", "short"),
])
def test_config_rejects_unsafe_values(monkeypatch, name, value):
    for k, v in GOOD_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError):
        Config.from_env()


def test_no_secrets_hardcoded_in_source():
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parent.parent
    pattern = re.compile(r"\b\d{8,}:[A-Za-z0-9_-]{30,}\b")
    for path in list(root.glob("**/*.py")) + list(root.glob("**/*.js")) + list(root.glob("*.md")) + list(root.glob(".env.example")):
        if "node_modules" in path.parts:
            continue
        assert not pattern.search(path.read_text()), f"bot token-like string in {path}"
