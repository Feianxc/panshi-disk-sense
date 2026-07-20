from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from backend.runtime_paths import prepare_runtime_project


def _write_bundle(root: Path, marker: str) -> Path:
    bundle = root / "bundle"
    data = bundle / "data"
    data.mkdir(parents=True, exist_ok=True)
    (data / "knowledge_base.json").write_text(
        json.dumps({"schema_version": 1, "marker": marker, "rules": []}),
        encoding="utf-8",
    )
    (data / "settings.json").write_text(
        json.dumps({"schema_version": 1, "marker": marker}),
        encoding="utf-8",
    )
    (data / "user_labels.json").write_text(
        json.dumps({"schema_version": 1, "marker": marker, "rules": []}),
        encoding="utf-8",
    )
    return bundle


class FrozenRuntimePathTests(unittest.TestCase):
    def test_frozen_first_run_copies_all_defaults_and_creates_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = _write_bundle(root, "v1")
            target = root / "profile"

            result = prepare_runtime_project(bundle, frozen=True, target_root=target)

            self.assertEqual(target.resolve(), result)
            for name in ("knowledge_base.json", "settings.json", "user_labels.json"):
                self.assertTrue((target / "data" / name).is_file())
            self.assertTrue((target / "data" / "runtime").is_dir())

    def test_upgrade_refreshes_knowledge_but_preserves_user_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = _write_bundle(root, "v1")
            target = root / "profile"
            prepare_runtime_project(bundle, frozen=True, target_root=target)

            settings = target / "data" / "settings.json"
            labels = target / "data" / "user_labels.json"
            settings.write_text('{"schema_version": 1, "marker": "user-settings"}', encoding="utf-8")
            labels.write_text('{"schema_version": 1, "marker": "user-labels", "rules": []}', encoding="utf-8")
            _write_bundle(root, "v2")

            prepare_runtime_project(bundle, frozen=True, target_root=target)

            knowledge = json.loads((target / "data" / "knowledge_base.json").read_text(encoding="utf-8"))
            saved_settings = json.loads(settings.read_text(encoding="utf-8"))
            saved_labels = json.loads(labels.read_text(encoding="utf-8"))
            self.assertEqual("v2", knowledge["marker"])
            self.assertEqual("user-settings", saved_settings["marker"])
            self.assertEqual("user-labels", saved_labels["marker"])

    def test_source_mode_uses_bundle_without_writes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = _write_bundle(root, "v1")
            target = root / "unused-profile"

            result = prepare_runtime_project(bundle, frozen=False, target_root=target)

            self.assertEqual(bundle.resolve(), result)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
