from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.runtime_paths import prepare_runtime_project
from panshi import _configure_utf8_output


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

    def test_source_mode_honors_explicit_runtime_home(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bundle = _write_bundle(root, "v1")
            target = root / "shared-profile"

            with mock.patch.dict(os.environ, {"DISK_SENSE_HOME": str(target)}):
                result = prepare_runtime_project(bundle, frozen=False)

            self.assertEqual(target.resolve(), result)
            for name in ("knowledge_base.json", "settings.json", "user_labels.json"):
                self.assertTrue((target / "data" / name).is_file())
            self.assertTrue((target / "data" / "runtime").is_dir())


class ConsoleOutputTests(unittest.TestCase):
    def test_entrypoint_reconfigures_redirected_output_as_utf8(self) -> None:
        class RecordingStream:
            def __init__(self) -> None:
                self.options: dict[str, str] = {}

            def reconfigure(self, **options: str) -> None:
                self.options = options

        stdout = RecordingStream()
        stderr = RecordingStream()
        with mock.patch("panshi.sys.stdout", stdout), mock.patch("panshi.sys.stderr", stderr):
            _configure_utf8_output()

        expected = {"encoding": "utf-8", "errors": "backslashreplace"}
        self.assertEqual(expected, stdout.options)
        self.assertEqual(expected, stderr.options)

    def test_entrypoint_tolerates_non_reconfigurable_output(self) -> None:
        class RejectingStream:
            def reconfigure(self, **_options: str) -> None:
                raise OSError("stream cannot be reconfigured")

        with mock.patch("panshi.sys.stdout", RejectingStream()), mock.patch("panshi.sys.stderr", None):
            _configure_utf8_output()


if __name__ == "__main__":
    unittest.main()
