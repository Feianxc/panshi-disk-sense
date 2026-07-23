from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.manifest_security import (
    ManifestIntegrityError,
    ManifestKeyError,
    ManifestSecurity,
)


class ManifestSecurityTests(unittest.TestCase):
    def make_security(self, root: Path) -> ManifestSecurity:
        return ManifestSecurity(root, testing_key=b"M" * 32)

    def test_signed_round_trip_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            security = self.make_security(root)
            path = root / "manifests" / "exec-test.json"
            payload = {
                "schema_version": 2,
                "execution_id": "exec-test",
                "state": "prepared",
                "items": [],
            }

            written = security.write_signed(path, payload)
            loaded = security.read(path)

            self.assertEqual(written, loaded)
            self.assertEqual("HMAC-SHA256", loaded["integrity"]["algorithm"])
            self.assertEqual(64, len(loaded["integrity"]["digest"]))

            tampered = dict(loaded)
            tampered["state"] = "succeeded"
            path.write_text(
                json.dumps(tampered, ensure_ascii=False),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ManifestIntegrityError, "完整性校验失败"):
                security.read(path)

    def test_unsigned_legacy_manifest_is_viewable_but_not_recoverable(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            security = self.make_security(root)
            path = root / "legacy.json"
            path.write_text(
                json.dumps({"schema_version": 1, "execution_id": "exec-legacy"}),
                encoding="utf-8",
            )

            loaded = security.read(path, require_signed=False)
            self.assertEqual("exec-legacy", loaded["execution_id"])
            with self.assertRaisesRegex(ManifestIntegrityError, "只能查看"):
                security.read(path, require_signed=True)

    def test_wrong_local_key_cannot_validate_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "manifest.json"
            self.make_security(root).write_signed(path, {"items": []})
            other = ManifestSecurity(root, testing_key=b"N" * 32)

            with self.assertRaisesRegex(ManifestIntegrityError, "密钥编号"):
                other.read(path)

    def test_duplicate_json_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "duplicate.json"
            path.write_text('{"state":"running","state":"succeeded"}', encoding="utf-8")

            with self.assertRaisesRegex(ManifestIntegrityError, "重复 JSON 字段"):
                self.make_security(root).read(path, require_signed=False)

    def test_missing_key_is_not_replaced_when_signed_manifests_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifests = root / "manifests"
            path = manifests / "exec-20260101-000000-abcdef.json"
            writer = ManifestSecurity(root, testing_key=b"A" * 32)
            writer.write_signed(path, {"execution_id": path.stem, "items": []})

            with self.assertRaisesRegex(ManifestKeyError, "原清单密钥"):
                ManifestSecurity(root).key_id()

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI only")
    def test_persistent_windows_key_is_dpapi_protected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            known_key = b"K" * 32
            with mock.patch(
                "backend.manifest_security.secrets.token_bytes",
                return_value=known_key,
            ):
                first = ManifestSecurity(root)
                first_id = first.key_id()

            raw = first.key_path.read_bytes()
            self.assertNotIn(known_key, raw)
            self.assertEqual(first_id, ManifestSecurity(root).key_id())


if __name__ == "__main__":
    unittest.main()
