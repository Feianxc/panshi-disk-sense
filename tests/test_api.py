from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from backend.app import DiskSenseApplication, semantic_coverage
from backend.server import create_server
from tests.helpers import make_test_project


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.scan_root = self.root / "scan-root"
        target = self.scan_root / "xwechat_files"
        target.mkdir(parents=True)
        (target / "blob.bin").write_bytes(b"x" * (2 * 1024 * 1024))
        project = make_test_project(self.root)

        def drives():
            return [{"id": "T", "drive": "T:", "root": str(self.scan_root), "label": "测试盘"}]

        self.app = DiskSenseApplication(project, drive_provider=drives)
        self.server = create_server(self.app, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temp.cleanup()

    def request(self, method: str, path: str, payload=None, token=None, host=None):
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        body = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["X-DiskSense-CSRF"] = token
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw)
        finally:
            conn.close()

    def test_health_config_and_secret_redaction(self) -> None:
        status, health = self.request("GET", "/api/health")
        self.assertEqual(200, status)
        self.assertIs(health["ok"], True)
        status, config = self.request("GET", "/api/config")
        self.assertEqual(200, status)
        raw = json.dumps(config, ensure_ascii=False)
        self.assertNotIn("sk-test-secret", raw)
        self.assertNotIn(str(self.root), raw)
        self.assertIsInstance(config["csrf_token"], str)

    def test_host_and_csrf_protection(self) -> None:
        status, _ = self.request("GET", "/api/health", host="evil.example")
        self.assertEqual(400, status)
        status, _ = self.request("POST", "/api/scan", {"drives": ["T"]})
        self.assertEqual(403, status)

    def test_ai_settings_are_csrf_protected_encrypted_and_redacted(self) -> None:
        key = "test-api-key-123456789"
        status, _ = self.request(
            "POST",
            "/api/ai/settings",
            {
                "enabled": True,
                "provider": "openai",
                "base_url": "https://api.openai.com/v1",
                "model": "gpt-4.1-mini",
                "api_key": key,
            },
        )
        self.assertEqual(403, status)

        _, config = self.request("GET", "/api/config")
        status, response = self.request(
            "POST",
            "/api/ai/settings",
            {
                "enabled": True,
                "provider": "openai",
                "base_url": "https://api.openai.com/v1",
                "model": "gpt-4.1-mini",
                "api_key": key,
                "clear_api_key": False,
            },
            token=config["csrf_token"],
        )
        self.assertEqual(200, status, response)
        raw_response = json.dumps(response, ensure_ascii=False)
        self.assertNotIn(key, raw_response)
        self.assertEqual("openai", response["ai"]["provider"])
        self.assertIs(response["ai"]["enabled"], True)
        self.assertIs(response["ai"]["credential_configured"], True)
        self.assertIsInstance(response["ai"]["providers"], list)

        runtime_path = self.app.runtime_root / "ai-settings.json"
        runtime_raw = runtime_path.read_text(encoding="utf-8")
        runtime = json.loads(runtime_raw)
        self.assertNotIn(key, runtime_raw)
        self.assertNotIn("api_key", runtime)
        self.assertIs(runtime["enabled"], True)
        self.assertEqual("gpt-4.1-mini", runtime["model"])
        credential_files = list((self.app.runtime_root / "credentials").glob("*.bin"))
        self.assertEqual(1, len(credential_files))
        self.assertNotIn(key.encode("utf-8"), credential_files[0].read_bytes())

        status, cleared = self.request(
            "POST",
            "/api/ai/settings",
            {"clear_api_key": True},
            token=config["csrf_token"],
        )
        self.assertEqual(200, status, cleared)
        self.assertIs(cleared["ai"]["credential_configured"], False)
        self.assertFalse(credential_files[0].exists())

        status, invalid = self.request(
            "POST",
            "/api/ai/settings",
            {"enabled": "false"},
            token=config["csrf_token"],
        )
        self.assertEqual(400, status, invalid)
        self.assertIn("布尔值", invalid["error"])

    def test_ai_connection_test_bypasses_cached_explanations(self) -> None:
        self.app.ai.explain = mock.Mock(
            return_value={
                "label": "虚构缓存",
                "category": "缓存",
                "owner": "未知",
                "description": "测试",
                "advice": "仅测试",
                "confidence": 0.5,
                "reason": "虚构样本",
            }
        )

        response = self.app.ai_test(True)

        self.assertIs(response["ok"], True)
        self.app.ai.explain.assert_called_once()
        self.assertIs(self.app.ai.explain.call_args.kwargs["force"], True)
        self.assertIs(self.app.ai.explain.call_args.kwargs["use_cache"], False)

    def test_ai_models_route_is_manual_csrf_protected_and_parameterless(self) -> None:
        expected = {
            "provider": "deepseek",
            "provider_label": "DeepSeek",
            "models": ["deepseek-chat"],
            "state": "ok",
            "source": "remote",
            "fetched_at": "2026-07-23T10:30:00+08:00",
            "truncated": False,
            "message": "已读取 1 个模型。",
        }
        self.app.ai.list_models = mock.Mock(return_value=expected)

        status, _ = self.request("POST", "/api/ai/models", {})
        self.assertEqual(403, status)
        self.app.ai.list_models.assert_not_called()

        _, config = self.request("GET", "/api/config")
        secret = "browser-supplied-key-must-not-be-used"
        status, response = self.request(
            "POST",
            "/api/ai/models",
            {"base_url": "https://evil.example/v1", "api_key": secret},
            token=config["csrf_token"],
        )
        self.assertEqual(400, status)
        self.assertNotIn(secret, json.dumps(response, ensure_ascii=False))
        self.app.ai.list_models.assert_not_called()

        status, response = self.request(
            "POST", "/api/ai/models", {}, token=config["csrf_token"]
        )
        self.assertEqual(200, status, response)
        self.app.ai.list_models.assert_called_once_with()
        self.assertEqual(expected, response)
        self.assertIsInstance(response["models"], list)

    def test_builtin_credential_slot_changes_with_nondefault_url(self) -> None:
        _, config = self.request("GET", "/api/config")
        token = config["csrf_token"]
        status, response = self.request(
            "POST",
            "/api/ai/settings",
            {
                "provider": "openai",
                "base_url": "https://api.openai.com/v1",
                "model": "gpt-4.1-mini",
            },
            token=token,
        )
        self.assertEqual(200, status, response)
        default_store = self.app._credential_store(dict(self.app.ai.settings))
        self.assertEqual("openai.bin", default_store.path.name)
        default_store.path.parent.mkdir(parents=True, exist_ok=True)
        default_store.path.write_bytes(b"existing-default-slot")
        self.app.ai = self.app._build_ai_client(dict(self.app.ai.settings))
        self.assertIs(self.app.ai.public_status()["credential_configured"], True)

        status, changed = self.request(
            "POST",
            "/api/ai/settings",
            {"base_url": "https://gateway.example.com/v1"},
            token=token,
        )
        self.assertEqual(200, status, changed)
        changed_store = self.app._credential_store(dict(self.app.ai.settings))
        self.assertRegex(changed_store.path.name, r"^openai-[a-f0-9]{12}\.bin$")
        self.assertNotEqual(default_store.path, changed_store.path)
        self.assertIs(changed["ai"]["credential_configured"], False)
        self.assertTrue(default_store.path.exists())

        custom_a = self.app._credential_store(
            {"provider": "custom", "base_url": "https://one.example/v1"}
        )
        custom_b = self.app._credential_store(
            {"provider": "custom", "base_url": "https://two.example/v1"}
        )
        self.assertNotEqual(custom_a.path, custom_b.path)

    def test_elevated_process_is_read_only_for_file_changes(self) -> None:
        elevated_root = self.root / "elevated-project"
        with mock.patch("backend.app.process_is_elevated", return_value=True):
            elevated = DiskSenseApplication(
                make_test_project(elevated_root),
                drive_provider=lambda: [],
            )

        cleanup = elevated.public_config()["cleanup"]
        self.assertIs(cleanup["elevated_process"], True)
        self.assertIs(cleanup["execution_enabled"], False)
        self.assertIn("普通权限", cleanup["safety_note"])

        elevated.plans.execute = mock.Mock()
        elevated.plans.rollback = mock.Mock()
        with self.assertRaisesRegex(PermissionError, "管理员权限"):
            elevated.cleanup_execute("preview", "确认")
        with self.assertRaisesRegex(PermissionError, "管理员权限"):
            elevated.cleanup_rollback("exec-20260101-000000-000000")
        elevated.plans.execute.assert_not_called()
        elevated.plans.rollback.assert_not_called()

    def test_history_preserves_transaction_and_integrity_states(self) -> None:
        rows = [
            {
                "execution_id": "exec-20260101-000000-abcdef",
                "state": "rollback_partial",
                "integrity_state": "verified",
                "rollback_available": True,
                "rolled_back": False,
                "moved_files": 2,
                "moved_bytes": 8,
                "failure_count": 0,
                "rollback_failure_count": 1,
            },
            {
                "execution_id": "exec-20250101-000000-legacy",
                "state": "legacy_read_only",
                "integrity_state": "legacy_unsigned",
                "rollback_available": False,
                "rolled_back": False,
                "moved_files": 1,
                "moved_bytes": 4,
                "failure_count": 0,
                "rollback_failure_count": 0,
            },
        ]
        self.app.plans.execution_history = mock.Mock(return_value=rows)

        status, payload = self.request("GET", "/api/history")

        self.assertEqual(200, status)
        self.assertEqual(rows, payload["items"])
        self.app.plans.execution_history.assert_called_once_with(limit=100)

    def test_scan_job_and_report_array_contracts(self) -> None:
        _, config = self.request("GET", "/api/config")
        token = config["csrf_token"]
        status, job = self.request("POST", "/api/scan", {"drives": ["T:"]}, token=token)
        self.assertEqual(200, status)
        self.assertEqual(["T"], job["selected_drives"])
        deadline = time.time() + 10
        while time.time() < deadline:
            status, job = self.request("GET", f"/api/jobs/{job['job_id']}")
            self.assertEqual(200, status)
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.05)
        self.assertEqual("completed", job["status"], job.get("error"))
        status, wrapper = self.request("GET", "/api/reports/latest")
        self.assertEqual(200, status)
        report = wrapper["report"]
        for key in ("directories", "large_files", "warnings", "suggestions"):
            self.assertIsInstance(report[key], list)
        row = next(item for item in report["directories"] if item["name"] == "xwechat_files")
        self.assertEqual("微信新版数据仓库", row["semantic"]["label"])

    def test_browser_cannot_inject_arbitrary_scan_path(self) -> None:
        _, config = self.request("GET", "/api/config")
        status, response = self.request(
            "POST", "/api/scan", {"drives": ["../../Windows"]}, token=config["csrf_token"]
        )
        self.assertEqual(400, status)
        self.assertIn("不在本机可扫描列表", response["error"])

    def test_ai_result_is_forced_high_and_never_executable(self) -> None:
        self.app._latest_report = {
            "directories": [
                {
                    "id": "DIR-0001",
                    "path": str(self.scan_root / "unknown_blob"),
                    "name": "unknown_blob",
                    "size_bucket": "1-10GB",
                    "file_count_bucket": "1k-10k",
                    "top_extensions": [{"extension": ".tmp", "percent": 80.0}],
                    "child_markers": ["缓存目录"],
                    "semantic": {"ai_eligible": True},
                }
            ],
            "suggestions": [],
        }
        captured = {}

        def explain(_path, stats, **_kwargs):
            captured.update(stats)
            return {
                "label": "AI 猜测缓存",
                "risk": "Low",
                "confidence": 0.8,
                "ai_eligible": False,
            }

        self.app.ai.explain = explain
        result = self.app.ai_explain("DIR-0001", True)["result"]
        self.assertEqual("High", result["risk"])
        self.assertIs(result["execution_eligible"], False)
        self.assertEqual([{"extension": ".tmp", "percent": 80.0}], captured["top_extensions"])
        self.assertEqual(["缓存目录"], captured["child_markers"])

    def test_historical_report_is_view_only_until_current_session_scan(self) -> None:
        self.app._latest_report = {
            "report_id": "report-old",
            "generated_at": "2026-07-19T09:00:00+08:00",
            "directories": [],
            "suggestions": [],
        }
        self.app._latest_report_is_current_session = False
        with self.assertRaisesRegex(ValueError, "历史报告只能查看"):
            self.app.cleanup_preview([])

    def test_semantic_coverage_uses_non_overlapping_top_level_space(self) -> None:
        rows = [
            {"depth": 1, "size_bytes": 900, "semantic": {"rule_id": "known"}},
            {"depth": 1, "size_bytes": 100, "semantic": {"rule_id": "unknown"}},
            {"depth": 2, "size_bytes": 800, "semantic": {"rule_id": "unknown"}},
        ]
        result = semantic_coverage(rows)
        self.assertEqual(33.33, result["recognized_percent"])
        self.assertEqual(90.0, result["top_level_space_coverage_percent"])
        self.assertEqual(1, result["top_level_recognized_rows"])


if __name__ == "__main__":
    unittest.main()
