from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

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

    def test_scan_job_and_report_array_contracts(self) -> None:
        _, config = self.request("GET", "/api/config")
        token = config["csrf_token"]
        status, job = self.request("POST", "/api/scan", {"drives": ["T"]}, token=token)
        self.assertEqual(200, status)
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
