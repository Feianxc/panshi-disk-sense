from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from backend.ai_client import DeepSeekClient, load_deepseek_credentials


class DeepSeekClientTests(unittest.TestCase):
    def test_public_status_never_contains_key_or_full_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            key = "sk-test-secret-1234567890"
            credential = Path(temp) / "deepseek.txt"
            credential.write_text(
                f"https://api.deepseek.com\nmodel deepseek-v4-flash\n{key}\n", encoding="utf-8"
            )
            client = DeepSeekClient(
                {
                    "enabled": False,
                    "credential_file": str(credential),
                    "base_url": "https://api.deepseek.com",
                    "model": "deepseek-v4-flash",
                },
                Path(temp) / "cache.json",
            )
            raw = json.dumps(client.public_status(), ensure_ascii=False)
        self.assertNotIn(key, raw)
        self.assertNotIn(temp, raw)
        self.assertIn("deepseek.txt", raw)

    def test_sanitize_removes_parent_path_and_filenames(self) -> None:
        payload = DeepSeekClient.sanitize(
            r"C:\Users\Alice\SecretClient\legacy_media_cache_blob",
            {
                "size_bucket": "1-10GB",
                "file_count_bucket": "1k-10k",
                "top_extensions": [{"extension": ".tmp", "percent": 80}],
                "child_markers": ["thumbs"],
            },
        )
        raw = json.dumps(payload, ensure_ascii=False)
        self.assertEqual("legacy_media_cache_blob", payload["directory_name"])
        self.assertNotIn("Alice", raw)
        self.assertNotIn("SecretClient", raw)

    def test_response_is_bounded_but_not_an_execution_authority(self) -> None:
        result = DeepSeekClient._validate_response(
            {
                "label": "疑似缓存",
                "category": "缓存",
                "owner": "未知",
                "description": "说明",
                "risk": "Low",
                "advice": "可删除",
                "confidence": 0.99,
                "reason": "猜测",
            }
        )
        self.assertEqual(0.85, result["confidence"])
        self.assertIs(result["ai_eligible"], False)
        self.assertNotIn("executable", result)

    def test_credential_parser_returns_expected_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "deepseek.txt"
            path.write_text(
                "OpenAI: https://api.deepseek.com\nAnthropic: https://api.deepseek.com/anthropic\n"
                "deepseek-v4-flash\nsk-test-abcdefghijk12345\n",
                encoding="utf-8",
            )
            result = load_deepseek_credentials(path)
        self.assertEqual("https://api.deepseek.com", result["base_url"])
        self.assertEqual("deepseek-v4-flash", result["model"])
        self.assertTrue(result["api_key"].startswith("sk-"))


if __name__ == "__main__":
    unittest.main()
