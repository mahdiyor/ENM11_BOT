"""Cross-language check: a request signed by the Python client must be accepted by
the Worker's verifier, and tampering must be rejected."""
import json
import pathlib
import shutil
import subprocess

import pytest

from bot.security import new_nonce, sign_request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI = ROOT / "worker" / "test" / "verify_cli.mjs"
SECRET = "test-secret-test-secret-test-secret-1234"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def run(**over):
    import time
    ts, nonce = str(int(time.time())), new_nonce()
    path, body = "/bot/v1/stats?admin_tg_id=111222333", ""
    sig = sign_request(SECRET, "GET", path, body, ts, nonce)
    payload = dict(secret=SECRET, admin="111222333", method="GET", path=path, body=body, ts=ts, nonce=nonce, sig=sig)
    payload.update(over)
    out = subprocess.run(["node", str(CLI)], input=json.dumps(payload), capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)["status"]


def test_python_signature_is_accepted_by_worker():
    assert run() == 200


def test_tampered_path_is_rejected():
    assert run(path="/bot/v1/stats?admin_tg_id=999") == 401


def test_wrong_signature_is_rejected():
    assert run(sig="0" * 64) == 401
