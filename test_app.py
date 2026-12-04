"""오프라인 테스트: python -m unittest test_app.py

GitHub·시세 API에는 접속하지 않습니다(requests·yfinance 목 처리).
실제 계정 파일(portfolio_data/*.json)은 읽기만 하고 쓰지 않습니다.
"""
import ast
import base64
import hashlib
import hmac
import json
import os
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import requests

APP = Path(__file__).with_name("portfolio_app.py")
DATA_DIR = APP.parent / "portfolio_data"

# 테스트 전용 가짜 계정 정보 (실제 계정의 PIN·해시가 아님)
LEGACY_PIN = "2580"
LEGACY_HASH = hashlib.sha256(LEGACY_PIN.encode("utf-8")).hexdigest()
GITHUB_SECRETS = {"GITHUB_TOKEN": "test-token", "GITHUB_REPO": "owner/repo"}


class FakeSt:
    def __init__(self, secrets=None):
        self.secrets = dict(secrets or {})


def load_auth_functions(secrets=None):
    """앱에서 인증 관련 함수만 떼어내 streamlit 없이 실행합니다."""
    tree = ast.parse(APP.read_text(encoding="utf-8"))
    wanted = {
        "sanitize_username",
        "query_value",
        "get_github_config",
        "hash_pin",
        "is_legacy_pin_hash",
        "verify_pin",
        "get_auto_login_secret",
        "make_auto_token",
        "verify_auto_token",
    }
    body = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            body.append(node)
        elif isinstance(node, ast.Assign):
            names = {t.id for t in node.targets if isinstance(t, ast.Name)}
            if names & {"PBKDF2_ITERATIONS", "AUTO_LOGIN_VERSION", "LEGACY_SHA256_PATTERN"}:
                body.append(node)
    namespace = {
        "__name__": "auth_fixture",
        "hashlib": hashlib,
        "hmac": hmac,
        "os": os,
        "re": re,
        "st": FakeSt(secrets),
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), str(APP), "exec"), namespace)
    return namespace


def labelled(elements, prefix):
    return next(x for x in elements if x.label.startswith(prefix))


def gh_response(record, sha="sha-1"):
    content = base64.b64encode(
        json.dumps(record, ensure_ascii=False).encode("utf-8")
    ).decode("ascii")
    return SimpleNamespace(
        status_code=200, json=lambda: {"content": content, "sha": sha}, text=""
    )


def gh_not_found():
    return SimpleNamespace(status_code=404, json=lambda: {}, text="Not Found")


def decode_put_body(body):
    return json.loads(base64.b64decode(body["content"]).decode("utf-8"))


def gh_put_recorder(calls):
    def _put(url, headers=None, json=None, timeout=None):
        calls.append(json)
        return SimpleNamespace(
            status_code=201, json=lambda: {"content": {"sha": "new-sha"}}, text=""
        )

    return _put


def sample_record(pin_hash=None, data=None, username="아부지"):
    return {
        "username": username,
        "pin_hash": pin_hash or LEGACY_HASH,
        "updated_at": "2026-12-01 04:24:49",
        "data": data
        if data is not None
        else {
            "max_cash_pct": 15.0,
            "use_vix_rule": True,
            "rebalance_day": 20,
            "assets": [
                {"name": "미국채10년", "weight": 15.0, "ticker": "", "quantity": 0},
                {"name": "금", "weight": 15.0, "ticker": "", "quantity": 0},
            ],
            "latest_values": {},
            "latest_cash": 500000,
            "total_principal": 1000000,
            "history": [],
        },
    }


class PinHashTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_auth_functions(GITHUB_SECRETS)

    def test_new_pin_is_salted_pbkdf2(self):
        hash_pin = self.ns["hash_pin"]
        verify_pin = self.ns["verify_pin"]

        first = hash_pin("1234")
        second = hash_pin("1234")
        self.assertRegex(first, r"^[0-9a-f]{32}:[0-9a-f]{64}$")
        self.assertNotEqual(first, second, "계정마다 salt가 달라야 합니다")
        self.assertEqual(self.ns["PBKDF2_ITERATIONS"], 600_000)

        salt_hex, digest_hex = first.split(":")
        expected = hashlib.pbkdf2_hmac(
            "sha256", b"1234", bytes.fromhex(salt_hex), 600_000
        ).hex()
        self.assertEqual(expected, digest_hex)

        self.assertTrue(verify_pin("1234", first))
        self.assertTrue(verify_pin("  1234  ", first))
        self.assertFalse(verify_pin("12345", first))
        self.assertFalse(verify_pin("", first))

    def test_existing_legacy_sha256_accounts_still_log_in(self):
        verify_pin = self.ns["verify_pin"]
        is_legacy_pin_hash = self.ns["is_legacy_pin_hash"]

        self.assertTrue(is_legacy_pin_hash(LEGACY_HASH))
        self.assertFalse(is_legacy_pin_hash(self.ns["hash_pin"]("2580")))

        self.assertTrue(verify_pin(LEGACY_PIN, LEGACY_HASH))
        self.assertFalse(verify_pin("0000", LEGACY_HASH))
        self.assertFalse(verify_pin(LEGACY_PIN, ""))
        self.assertFalse(verify_pin("", LEGACY_HASH))
        self.assertFalse(verify_pin(LEGACY_PIN, "not-a-hash"))
        self.assertFalse(verify_pin(LEGACY_PIN, "zz:" + "0" * 64))

    def test_query_values_are_safe(self):
        sanitize_username = self.ns["sanitize_username"]
        query_value = self.ns["query_value"]
        self.assertEqual(query_value("아부지"), "아부지")
        self.assertEqual(query_value(["아부지", "x"]), "아부지")
        self.assertEqual(query_value([]), "")
        self.assertEqual(query_value(None), "")
        self.assertEqual(sanitize_username(" 아부지 "), "아부지")
        self.assertEqual(sanitize_username(None), "")

    def test_shipped_account_files_keep_a_verifiable_format(self):
        is_legacy_pin_hash = self.ns["is_legacy_pin_hash"]
        files = sorted(DATA_DIR.glob("*.json"))
        self.assertTrue(files, "portfolio_data 폴더에 계정 파일이 있어야 합니다")
        for path in files:
            record = json.loads(path.read_text(encoding="utf-8"))
            stored = record.get("pin_hash", "")
            self.assertTrue(
                is_legacy_pin_hash(stored) or ":" in stored,
                f"{path.name}의 pin_hash 형식을 검증할 수 없습니다",
            )


class AutoLoginTokenTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_auth_functions(GITHUB_SECRETS)

    def test_old_computable_url_key_is_rejected(self):
        make_auto_token = self.ns["make_auto_token"]
        verify_auto_token = self.ns["verify_auto_token"]

        # 예전 방식: 공개된 pin_hash만으로 누구나 계산할 수 있던 키
        old_key = hashlib.sha256(
            f"아부지:{LEGACY_HASH}:portfolio_auto_v1".encode("utf-8")
        ).hexdigest()[:16]
        self.assertFalse(verify_auto_token("아부지", LEGACY_HASH, old_key))

        token = make_auto_token("아부지", LEGACY_HASH)
        self.assertRegex(token, r"^[0-9a-f]{32}$")
        self.assertNotEqual(token, old_key)
        self.assertTrue(verify_auto_token("아부지", LEGACY_HASH, token))
        self.assertFalse(verify_auto_token("경미1", LEGACY_HASH, token))
        self.assertFalse(verify_auto_token("아부지", self.ns["hash_pin"]("0000"), token))
        tampered = token[:-1] + ("0" if token[-1] != "0" else "1")
        self.assertFalse(verify_auto_token("아부지", LEGACY_HASH, tampered))
        self.assertFalse(verify_auto_token("아부지", LEGACY_HASH, ""))

    def test_auto_login_is_disabled_without_server_secret(self):
        ns = load_auth_functions({})
        self.assertEqual(ns["make_auto_token"]("아부지", LEGACY_HASH), "")
        self.assertFalse(ns["verify_auto_token"]("아부지", LEGACY_HASH, "abc123"))

    def test_source_no_longer_builds_the_old_key(self):
        source = APP.read_text(encoding="utf-8")
        self.assertNotIn("portfolio_auto_v1", source)
        self.assertNotIn("make_auto_token(safe_u, stored_hash) == qp_key", source)


class AppFlowTests(unittest.TestCase):
    """AppTest로 실제 로그인 화면 흐름을 확인합니다."""

    @staticmethod
    def _app(secrets=None):
        from streamlit.testing.v1 import AppTest

        at = AppTest.from_file(str(APP), default_timeout=60)
        at.secrets = dict(GITHUB_SECRETS if secrets is None else secrets)
        return at

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_legacy_account_logs_in_and_data_file_is_not_rewritten(self, _yf):
        puts = []
        with patch("requests.get", return_value=gh_response(sample_record())), patch(
            "requests.put", side_effect=gh_put_recorder(puts)
        ):
            at = self._app()
            at.run()
            self.assertFalse(at.exception)
            labelled(at.text_input, "닉네임").set_value("아부지")
            labelled(at.text_input, "비밀번호").set_value(LEGACY_PIN)
            labelled(at.button, "📂").click().run()
            self.assertFalse(at.exception)

        self.assertEqual(at.session_state["pf_user"], "아부지")
        self.assertEqual(at.session_state["pf_pin_hash"], LEGACY_HASH)
        self.assertEqual(at.session_state["pf_state"]["latest_cash"], 500000)
        self.assertEqual(at.session_state["pf_sha"], "sha-1")
        self.assertEqual(puts, [], "로그인만으로 계정 파일을 다시 쓰면 안 됩니다")

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_wrong_pin_is_still_rejected_for_legacy_account(self, _yf):
        with patch("requests.get", return_value=gh_response(sample_record())):
            at = self._app()
            at.run()
            labelled(at.text_input, "닉네임").set_value("아부지")
            labelled(at.text_input, "비밀번호").set_value("0000")
            labelled(at.button, "📂").click().run()
            self.assertFalse(at.exception)

        self.assertEqual(at.session_state["pf_user"], "")
        self.assertTrue(any("일치하지 않습니다" in e.value for e in at.error))

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_new_account_is_saved_with_pbkdf2(self, _yf):
        puts = []
        with patch("requests.get", return_value=gh_not_found()), patch(
            "requests.put", side_effect=gh_put_recorder(puts)
        ):
            at = self._app()
            at.run()
            labelled(at.text_input, "닉네임").set_value("새친구")
            labelled(at.text_input, "비밀번호").set_value("4821")
            labelled(at.button, "📂").click().run()
            self.assertFalse(at.exception)

        self.assertEqual(at.session_state["pf_user"], "새친구")
        self.assertEqual(len(puts), 1)
        payload = decode_put_body(puts[0])
        pin_hash = payload["pin_hash"]
        self.assertIn(":", pin_hash)
        self.assertTrue(load_auth_functions(GITHUB_SECRETS)["verify_pin"]("4821", pin_hash))
        self.assertFalse(load_auth_functions(GITHUB_SECRETS)["verify_pin"]("0000", pin_hash))
        self.assertEqual(payload["data"]["assets"][0]["name"], "미국채10년")

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_old_bookmark_shows_pin_login_without_crashing(self, _yf):
        old_key = hashlib.sha256(
            f"아부지:{LEGACY_HASH}:portfolio_auto_v1".encode("utf-8")
        ).hexdigest()[:16]
        with patch("requests.get", return_value=gh_response(sample_record())):
            at = self._app()
            at.query_params = {"u": "아부지", "k": old_key}
            at.run()
            self.assertFalse(at.exception)

        self.assertEqual(at.session_state["pf_user"], "")
        self.assertTrue(any("자동 로그인" in i.value for i in at.info))
        self.assertEqual(labelled(at.text_input, "닉네임").value, "아부지")

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_missing_secrets_does_not_crash(self, _yf):
        at = self._app(secrets={})
        at.run()
        self.assertFalse(at.exception)
        labelled(at.text_input, "닉네임").set_value("아부지")
        labelled(at.text_input, "비밀번호").set_value(LEGACY_PIN)
        labelled(at.button, "📂").click().run()
        self.assertFalse(at.exception)
        self.assertTrue(any("GITHUB_TOKEN" in e.value for e in at.error))

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_github_outage_shows_error_instead_of_crashing(self, _yf):
        with patch("requests.get", side_effect=requests.ConnectionError("down")):
            at = self._app()
            at.run()
            labelled(at.text_input, "닉네임").set_value("아부지")
            labelled(at.text_input, "비밀번호").set_value(LEGACY_PIN)
            labelled(at.button, "📂").click().run()
            self.assertFalse(at.exception)

        self.assertEqual(at.session_state["pf_user"], "")
        self.assertTrue(any("GitHub에 연결하지 못했습니다" in e.value for e in at.error))

    @patch("yfinance.download", side_effect=RuntimeError("offline"))
    def test_signed_bookmark_still_logs_in(self, _yf):
        token = load_auth_functions(GITHUB_SECRETS)["make_auto_token"]("아부지", LEGACY_HASH)
        with patch("requests.get", return_value=gh_response(sample_record())):
            at = self._app()
            at.query_params = {"u": "아부지", "k": token}
            at.run()
            self.assertFalse(at.exception)

        self.assertEqual(at.session_state["pf_user"], "아부지")
        self.assertEqual(at.session_state["pf_pin_hash"], LEGACY_HASH)


if __name__ == "__main__":
    unittest.main()
