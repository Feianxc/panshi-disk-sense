from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]


class PublicReleaseSafetyTests(unittest.TestCase):
    def test_knowledge_base_contains_only_generalized_public_rules(self) -> None:
        payload = json.loads((PROJECT / "data" / "knowledge_base.json").read_text(encoding="utf-8"))
        rules = payload["rules"]
        self.assertEqual(len(rules), len({str(rule["id"]) for rule in rules}))
        self.assertFalse(any(str(rule["id"]).startswith("machine-") for rule in rules))
        for rule in rules:
            for prefix in rule.get("path_prefix", []):
                self.assertFalse(str(prefix).casefold().startswith("d:\\"), rule["id"])
            for key in ("path_prefix", "path_contains"):
                for value in rule.get(key, []):
                    segments = re.split(r"[\\/]", str(value))
                    self.assertFalse(any(segment.isdigit() and len(segment) >= 6 for segment in segments), rule["id"])

    def test_public_defaults_are_fail_closed_and_user_rules_are_empty(self) -> None:
        settings = json.loads((PROJECT / "data" / "settings.json").read_text(encoding="utf-8"))
        labels = json.loads((PROJECT / "data" / "user_labels.json").read_text(encoding="utf-8"))
        self.assertIs(settings["ai"]["enabled"], False)
        self.assertEqual("", settings["ai"]["credential_file"])
        self.assertNotIn("api_key", settings["ai"])
        self.assertIs(settings["cleanup"]["execution_enabled"], False)
        self.assertEqual([], labels["rules"])

    def test_release_assets_are_not_tracked_as_source_inputs(self) -> None:
        ignored = (PROJECT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for required in ("data/runtime/", "test-results/", "build/", "dist/", "release/", "*.pyc"):
            self.assertIn(required, ignored)


if __name__ == "__main__":
    unittest.main()
