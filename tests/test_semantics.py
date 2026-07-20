from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from backend.semantics import SemanticEngine


PROJECT = Path(__file__).resolve().parents[1]


class SemanticEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = SemanticEngine(PROJECT / "data/knowledge_base.json", PROJECT / "data/user_labels.json")

    def test_xwechat_files_is_explained_locally_with_structure_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "xwechat_files"
            (folder / "wxid_demo").mkdir(parents=True)
            (folder / "all_users").mkdir()
            result = self.engine.explain(str(folder))
        self.assertEqual("微信新版数据仓库", result["label"])
        self.assertEqual("本地知识库", result["method"])
        self.assertEqual("High", result["risk"])
        self.assertEqual(1.0, result["confidence"])
        self.assertTrue(any(item["source"] == "目录结构" for item in result["evidence"]))

    def _engine_with_business_label(self, root: Path) -> SemanticEngine:
        labels = root / "user_labels.json"
        labels.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "rules": [
                        {
                            "id": "user-demo-business",
                            "basename_exact": ["示例业务"],
                            "inherit_to_descendants": True,
                            "label": "已确认的业务资料",
                            "category": "业务资料",
                            "owner": "用户",
                            "description": "用户明确确认的业务资料目录。",
                            "risk": "High",
                            "advice": "默认保留，只做项目级归档。",
                            "confidence": 0.99,
                            "evidence": "测试中的用户确认规则。",
                        }
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        return SemanticEngine(PROJECT / "data/knowledge_base.json", labels)

    def test_user_label_confirms_business_data(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            engine = self._engine_with_business_label(Path(temp))
            result = engine.explain(str(Path("E:/工作/示例业务")))
        self.assertEqual("已确认的业务资料", result["label"])
        self.assertEqual("业务资料", result["category"])
        self.assertEqual("用户自定义规则", result["method"])
        self.assertEqual("High", result["risk"])

    def test_confirmed_business_rule_inherits_to_descendants(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            engine = self._engine_with_business_label(Path(temp))
            result = engine.explain(str(Path("D:/工作/示例业务/2026/项目资料")))
        self.assertEqual("user-demo-business", result["rule_id"])
        self.assertEqual("用户规则继承", result["method"])
        self.assertEqual("High", result["risk"])
        self.assertTrue(any(item["source"] == "父级目录" for item in result["evidence"]))

    def test_specific_windows_cache_rule_beats_broad_windows_rule(self) -> None:
        result = self.engine.explain(r"C:\Windows\SoftwareDistribution\Download")
        self.assertEqual("Windows 更新下载缓存", result["label"])
        self.assertEqual("Medium", result["risk"])

    def test_unknown_is_high_risk_and_ai_eligible(self) -> None:
        result = self.engine.explain(str(Path("E:/opaque_4a59f8f1")))
        self.assertEqual("unknown", result["rule_id"])
        self.assertEqual("High", result["risk"])
        self.assertIs(result["ai_eligible"], True)
        self.assertIsInstance(result["evidence"], list)

    def test_configuration_json_contracts(self) -> None:
        for name in ("settings.json", "knowledge_base.json", "user_labels.json"):
            payload = json.loads((PROJECT / "data" / name).read_text(encoding="utf-8"))
            self.assertIsInstance(payload, dict)
            self.assertIsInstance(payload["schema_version"], int)
        knowledge = json.loads((PROJECT / "data/knowledge_base.json").read_text(encoding="utf-8"))
        labels = json.loads((PROJECT / "data/user_labels.json").read_text(encoding="utf-8"))
        settings = json.loads((PROJECT / "data/settings.json").read_text(encoding="utf-8"))
        self.assertIsInstance(knowledge["rules"], list)
        self.assertIsInstance(labels["rules"], list)
        self.assertIsInstance(settings["default_drives"], list)
        self.assertIsInstance(settings["ai"]["enabled"], bool)
        self.assertIsInstance(settings["cleanup"]["execution_enabled"], bool)
        self.assertIsInstance(settings["cleanup"]["max_execution_gb"], int)
        self.assertIsInstance(settings["cleanup"]["minimum_execution_age_days"], int)


if __name__ == "__main__":
    unittest.main()
