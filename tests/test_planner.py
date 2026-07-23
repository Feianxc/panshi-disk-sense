from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from backend.manifest_security import ManifestIntegrityError, ManifestSecurity
from backend.planner import ACTION_NAMES, PlanStore, build_suggestions
from backend.scanner import DirStat


class FakeSemantics:
    def explain(self, path: str, kind: str = "directory") -> dict:
        is_cache = Path(path).name.casefold() in {
            "cache",
            "code cache",
            "gpucache",
            "cachestorage",
            "dxcache",
            "glcache",
        }
        return {
            "rule_id": "browser-cache" if is_cache else "unknown",
            "label": "浏览器或应用缓存" if is_cache else "暂未识别",
            "category": "可再生缓存" if is_cache else "待确认",
            "risk": "Low" if is_cache else "High",
            "method": "本地知识库" if is_cache else "无可靠证据",
            "advice": "关闭应用后处理。" if is_cache else "不要删除。",
        }


def directory_stat(size: int, *, age_days: int = 30, incomplete: bool = False) -> DirStat:
    return DirStat(
        drive="C:",
        depth=5,
        total_bytes=size,
        total_files=1,
        latest_mtime=time.time() - age_days * 24 * 60 * 60,
        incomplete=incomplete,
    )


def suggestion(identifier: str, path: Path, size: int) -> dict:
    return {
        "id": identifier,
        "name": "测试缓存",
        "path": str(path),
        "size_bytes": size,
        "size_gb": round(size / 1024**3, 3),
        "risk": "Low",
        "action": "quarantine_contents",
        "executable": True,
        "authorization_source": "local-policy",
        "policy_id": "local.user-temp.v1",
        "ai_involved": False,
        "instructions": "测试隔离",
        "semantic": {"label": "测试缓存", "risk": "Low", "method": "测试"},
    }


def age_tree(root: Path, age_days: int = 30) -> None:
    timestamp = time.time() - age_days * 24 * 60 * 60
    for current, directories, files in os.walk(root, topdown=False):
        for name in files:
            os.utime(Path(current) / name, (timestamp, timestamp))
        for name in directories:
            os.utime(Path(current) / name, (timestamp, timestamp))
    os.utime(root, (timestamp, timestamp))


class PlanStoreTests(unittest.TestCase):
    def make_store(self, root: Path, enabled: bool = True, max_gb: float = 5) -> PlanStore:
        runtime_root = root / "runtime"
        return PlanStore(
            runtime_root,
            {
                "execution_enabled": enabled,
                "quarantine_root": str(root / "quarantine"),
                "preview_ttl_minutes": 30,
                "max_execution_gb": max_gb,
            },
            manifest_security=ManifestSecurity(runtime_root, testing_key=b"T" * 32),
        )

    def test_unknown_id_and_size_limit_block_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "old.tmp").write_bytes(b"x" * 1024)
            age_tree(source)
            store = self.make_store(root, max_gb=0.0000001)
            preview = store.build_preview(["SUG-1", "missing"], [suggestion("SUG-1", source, 1024)])
            reasons = [item["reason"] for item in preview["blockers"]]
            self.assertTrue(any("不存在" in item for item in reasons))
            self.assertTrue(any("安全上限" in item for item in reasons))

    def test_file_moves_and_restores_share_one_operation_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            store = self.make_store(Path(temp))
            self.assertTrue(store._file_operation_lock.acquire(blocking=False))
            try:
                with self.assertRaisesRegex(RuntimeError, "已有隔离或恢复任务"):
                    store.execute("preview", "确认")
                with self.assertRaisesRegex(RuntimeError, "已有隔离或恢复任务"):
                    store.rollback("exec-20260101-000000-000000")
            finally:
                store._file_operation_lock.release()

    def test_preview_requires_explicit_machine_authorization(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = self.make_store(root)
            cases = {
                "missing-authorization": lambda row: row.pop("authorization_source"),
                "ai-with-disguised-method": lambda row: row.update(
                    {"ai_involved": True, "semantic": {**row["semantic"], "method": "本地知识库"}}
                ),
                "unknown-policy": lambda row: row.update({"policy_id": "local.forged.v1"}),
            }
            for index, (case_name, mutate) in enumerate(cases.items()):
                with self.subTest(case=case_name):
                    source = root / f"source-{index}"
                    source.mkdir()
                    (source / "old.tmp").write_text("cache", encoding="utf-8")
                    age_tree(source)
                    row = suggestion(f"A-{index}", source, 5)
                    mutate(row)

                    preview = store.build_preview([row["id"]], [row])

                    self.assertEqual(0, preview["executable_count"])
                    self.assertEqual([], preview["items"])
                    self.assertEqual(1, len(preview["blockers"]))
                    self.assertIn("本地策略授权", preview["blockers"][0]["reason"])

    def test_preview_safety_receipt_has_stable_machine_checks(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "old.tmp").write_text("cache", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)

            preview = store.build_preview(["A"], [suggestion("A", source, 5)])

            item = preview["items"][0]
            self.assertEqual("local-policy", item["authorization_source"])
            self.assertEqual("local.user-temp.v1", item["policy_id"])
            self.assertIs(item["ai_involved"], False)
            receipt = item["safety_receipt"]
            self.assertIsInstance(receipt, dict)
            self.assertEqual("local-policy", receipt["authority"])
            self.assertEqual(item["policy_id"], receipt["policy_id"])
            self.assertIs(receipt["ai_involved"], False)
            self.assertIsInstance(receipt["checks"], list)
            expected_checks = {
                "authority.local-policy": "授权来自本地清理策略",
                "risk.low": "风险等级为低",
                "action.quarantine-only": "动作仅限可回滚隔离",
                "path.not-hard-protected": "路径未命中硬保护区",
                "age.minimum-passed": "近期内容保护已通过",
                "path.no-reparse": "目录树无重解析点",
                "source.snapshot-bound": "来源状态快照已绑定",
            }
            self.assertEqual(
                set(expected_checks),
                {check["id"] for check in receipt["checks"]},
            )
            for check in receipt["checks"]:
                self.assertIs(type(check["passed"]), bool)
                self.assertTrue(check["passed"])
                self.assertIsInstance(check["label"], str)
                self.assertEqual(expected_checks[check["id"]], check["label"])

    def test_execute_rejects_tampered_authorization_or_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = self.make_store(root)
            cases = {
                "missing-policy": (
                    lambda item: item.pop("policy_id"),
                    "授权字段",
                ),
                "ai-involved": (
                    lambda item: item.update({"ai_involved": True}),
                    "授权字段",
                ),
                "receipt-check": (
                    lambda item: item["safety_receipt"]["checks"].pop(),
                    "安全签条",
                ),
            }
            for index, (case_name, (mutate, message)) in enumerate(cases.items()):
                with self.subTest(case=case_name):
                    source = root / f"tamper-{index}"
                    source.mkdir()
                    old_file = source / "old.tmp"
                    old_file.write_text("cache", encoding="utf-8")
                    age_tree(source)
                    preview = store.build_preview(["A"], [suggestion("A", source, 5)])
                    mutate(store._plans[preview["preview_id"]]["items"][0])

                    with self.assertRaisesRegex(ValueError, message):
                        store.execute(preview["preview_id"], preview["confirmation_phrase"])

                    self.assertTrue(old_file.is_file())

    def test_preview_expiry_and_wrong_phrase(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "a.tmp").write_text("a", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["SUG-1"], [suggestion("SUG-1", source, 1)])
            preview_path = root / "runtime" / "plans" / f"preview-{preview['preview_id']}.json"
            self.assertTrue(preview_path.is_file())
            with self.assertRaisesRegex(ValueError, "确认文字"):
                store.execute(preview["preview_id"], "错误确认")
            self.assertIn(preview["preview_id"], store._plans)
            self.assertTrue(preview_path.is_file())
            store._plans[preview["preview_id"]]["created_at_epoch"] = time.time() - 3600
            with self.assertRaisesRegex(ValueError, "过期"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])
            self.assertNotIn(preview["preview_id"], store._plans)
            self.assertFalse(preview_path.exists())

    def test_startup_removes_orphan_preview_artifacts_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            plans_root = root / "runtime" / "plans"
            plans_root.mkdir(parents=True)
            orphan = plans_root / f"preview-{'a' * 20}.json"
            orphan_temp = plans_root / f"preview-{'b' * 20}.json.tmp"
            unrelated = plans_root / "keep.json"
            orphan.write_text("{}", encoding="utf-8")
            orphan_temp.write_text("{}", encoding="utf-8")
            unrelated.write_text("{}", encoding="utf-8")

            self.make_store(root)

            self.assertFalse(orphan.exists())
            self.assertFalse(orphan_temp.exists())
            self.assertTrue(unrelated.is_file())

    def test_execution_disabled_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            store = self.make_store(root, enabled=False)
            preview = store.build_preview(["SUG-1"], [suggestion("SUG-1", source, 0)])
            with self.assertRaises(PermissionError):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

    def test_missing_execution_setting_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            store = PlanStore(
                root / "runtime",
                {"quarantine_root": str(root / "quarantine"), "preview_ttl_minutes": 30},
                manifest_security=ManifestSecurity(
                    root / "runtime",
                    testing_key=b"T" * 32,
                ),
            )
            preview = store.build_preview(["SUG-1"], [suggestion("SUG-1", source, 0)])
            with self.assertRaises(PermissionError):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

    def test_quarantine_preserves_full_volume_path_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_a = root / "appA" / "Cache"
            source_b = root / "appB" / "Cache"
            source_a.mkdir(parents=True)
            source_b.mkdir(parents=True)
            (source_a / "same.tmp").write_text("A", encoding="utf-8")
            (source_b / "same.tmp").write_text("B", encoding="utf-8")
            age_tree(source_a)
            age_tree(source_b)
            store = self.make_store(root)
            rows = [suggestion("A", source_a, 1), suggestion("B", source_b, 1)]
            preview = store.build_preview(["A", "B"], rows)
            preview_path = root / "runtime" / "plans" / f"preview-{preview['preview_id']}.json"
            self.assertEqual(0, preview["source_release_bytes"])
            self.assertEqual(2, preview["quarantine_growth_bytes"])
            self.assertEqual(0, preview["permanent_release_bytes"])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            self.assertFalse(preview_path.exists())
            with self.assertRaisesRegex(ValueError, "Preview 不存在"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])
            self.assertEqual(2, result["moved_files"])
            destinations = [item["quarantine"] for item in result["items"]]
            self.assertEqual(2, len(set(destinations)))
            self.assertFalse((source_a / "same.tmp").exists())
            rollback = store.rollback(result["execution_id"])
            self.assertEqual(2, rollback["restored_files"])
            self.assertEqual("A", (source_a / "same.tmp").read_text(encoding="utf-8"))
            self.assertEqual("B", (source_b / "same.tmp").read_text(encoding="utf-8"))

    def test_rollback_never_overwrites_new_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "app" / "Cache"
            source.mkdir(parents=True)
            target = source / "same.tmp"
            target.write_text("old", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 3)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            target.write_text("new", encoding="utf-8")
            rollback = store.rollback(result["execution_id"])
            self.assertEqual(0, rollback["restored_files"])
            self.assertEqual(1, len(rollback["failures"]))
            self.assertEqual("new", target.read_text(encoding="utf-8"))

    def test_concurrent_execute_consumes_preview_exactly_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "old.tmp").write_text("cache", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 5)])
            barrier = threading.Barrier(3)
            outcomes: list[tuple[str, object]] = []
            outcomes_lock = threading.Lock()

            def execute_once() -> None:
                barrier.wait()
                try:
                    outcome: tuple[str, object] = (
                        "ok",
                        store.execute(preview["preview_id"], preview["confirmation_phrase"]),
                    )
                except Exception as exc:  # capture the competing one-use request
                    outcome = ("error", exc)
                with outcomes_lock:
                    outcomes.append(outcome)

            threads = [threading.Thread(target=execute_once) for _index in range(2)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for thread in threads:
                thread.join(timeout=10)

            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(1, sum(1 for status, _value in outcomes if status == "ok"))
            errors = [value for status, value in outcomes if status == "error"]
            self.assertEqual(1, len(errors))
            self.assertTrue(
                "Preview 不存在" in str(errors[0])
                or "已有隔离或恢复任务" in str(errors[0])
            )
            self.assertFalse(
                (root / "runtime" / "plans" / f"preview-{preview['preview_id']}.json").exists()
            )

    def test_sensitive_files_are_skipped_with_stable_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            backup = source / "Backups"
            backup.mkdir(parents=True)
            protected_paths = [
                source / "notes.docx",
                source / "drawing.dwg",
                source / "state.sqlite",
                source / ".env.production",
                source / "cleanup.ps1",
                source / "bundle.zip",
                backup / "session.tmp",
            ]
            for path in protected_paths:
                path.write_text("keep", encoding="utf-8")
            safe_file = source / "cache.tmp"
            safe_file.write_text("discardable", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 8 * 4)])

            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])

            self.assertIsInstance(result["items"], list)
            self.assertIsInstance(result["failures"], list)
            self.assertEqual(1, result["moved_files"])
            self.assertFalse(safe_file.exists())
            self.assertTrue(all(path.is_file() for path in protected_paths))
            messages = {row["message"] for row in result["failures"]}
            self.assertEqual(
                {
                    "个人文档或媒体文件保护，已跳过。",
                    "设计、CAD 或工程文件保护，已跳过。",
                    "数据库或密钥文件保护，已跳过。",
                    "脚本或可执行文件保护，已跳过。",
                    "存档、备份或压缩包保护，已跳过。",
                    "疑似存档、备份或个人数据目录保护，已跳过。",
                },
                messages,
            )

    def test_preview_rechecks_all_hard_protected_families(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = self.make_store(root)
            paths = [
                Path(r"C:\Windows\Installer\Cache"),
                Path(r"C:\Windows\WinSxS\Temp"),
                Path(r"D:\Recovery\Cache"),
                Path(r"C:\Program Files\Example\Cache"),
                Path(r"D:\工作\客户项目\Cache"),
                Path.home() / ".codex" / "sessions" / "Cache",
                Path(r"D:\xwechat_files\Cache"),
            ]
            rows = [suggestion(f"P-{index}", path, 100) for index, path in enumerate(paths)]
            preview = store.build_preview([row["id"] for row in rows], rows)
            self.assertEqual(0, preview["executable_count"])
            self.assertEqual(len(paths), len(preview["blockers"]))
            self.assertTrue(all("保护规则" in row["reason"] for row in preview["blockers"]))

    def test_preview_blocks_recent_or_unknown_source_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "RecentCache"
            source.mkdir()
            (source / "today.tmp").write_text("new", encoding="utf-8")
            store = self.make_store(root)

            preview = store.build_preview(["A"], [suggestion("A", source, 3)])

        self.assertEqual(0, preview["executable_count"])
        self.assertEqual(1, len(preview["blockers"]))
        self.assertIn("最近 7 天", preview["blockers"][0]["reason"])

    def test_execute_rechecks_source_changed_after_preview(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "OldCache"
            source.mkdir()
            (source / "old.tmp").write_text("old", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(
                ["A"],
                [suggestion("A", source, 3)],
                report_id="report-test",
                report_generated_at="2026-07-20T09:00:00+08:00",
            )
            self.assertEqual("report-test", preview["report_id"])
            self.assertEqual(1, preview["executable_count"])

            (source / "today.tmp").write_text("new", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "执行前目录复核失败"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

            with self.assertRaisesRegex(ValueError, "Preview 不存在"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

            self.assertTrue((source / "old.tmp").is_file())
            self.assertTrue((source / "today.tmp").is_file())

    def test_execute_rechecks_existing_file_modified_after_preview(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "OldCache"
            source.mkdir()
            old_file = source / "old.tmp"
            old_file.write_text("old", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(
                ["A"],
                [suggestion("A", source, 3)],
                report_id="report-test",
                report_generated_at="2026-07-20T09:00:00+08:00",
            )
            self.assertEqual(1, preview["executable_count"])

            old_file.write_text("new", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "执行前目录复核失败"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

            self.assertEqual("new", old_file.read_text(encoding="utf-8"))

    def test_preview_identity_digest_rejects_same_size_same_time_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "OldCache"
            source.mkdir()
            target = source / "old.tmp"
            target.write_bytes(b"old")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 3)])
            expected = preview["items"][0]["source_snapshot"]
            target_stat = target.stat()
            source_stat = source.stat()

            replacement = root / "replacement.tmp"
            replacement.write_bytes(b"new")
            os.utime(
                replacement,
                ns=(target_stat.st_atime_ns, target_stat.st_mtime_ns),
            )
            os.replace(replacement, target)
            os.utime(
                source,
                ns=(source_stat.st_atime_ns, source_stat.st_mtime_ns),
            )
            ok, current, _reason = store._inspect_execution_source(str(source))

            self.assertTrue(ok)
            for field in (
                "total_bytes",
                "file_count",
                "directory_count",
                "latest_mtime_ns",
                "minimum_age_days",
            ):
                self.assertEqual(expected[field], current[field])
            self.assertNotEqual(expected["identity_sha256"], current["identity_sha256"])
            with self.assertRaisesRegex(ValueError, "自 Preview 后已发生变化"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])
            self.assertEqual(b"new", target.read_bytes())

    def test_manifest_wal_and_file_transitions_are_durable_and_signed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"cache")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 5)])
            observed: list[tuple[str, str, bool]] = []
            real_write = store._write_manifest

            def record_write(path: Path, manifest: dict) -> None:
                first_status = (
                    str(manifest["items"][0]["status"])
                    if manifest.get("items")
                    else ""
                )
                observed.append((str(manifest["state"]), first_status, original.exists()))
                real_write(path, manifest)

            with mock.patch.object(store, "_write_manifest", side_effect=record_write):
                result = store.execute(
                    preview["preview_id"],
                    preview["confirmation_phrase"],
                )

            self.assertEqual(("prepared", "intent", True), observed[0])
            self.assertEqual(("running", "intent", True), observed[1])
            manifest = store._manifest_security.read(Path(result["manifest_path"]))
            self.assertEqual(2, manifest["schema_version"])
            self.assertEqual("succeeded", manifest["state"])
            self.assertEqual(
                ["intent", "staged", "verified", "source_removed"],
                [step["status"] for step in manifest["items"][0]["transitions"]],
            )
            self.assertEqual(64, len(manifest["items"][0]["sha256"]))

    def test_nth_atomic_move_failure_leaves_signed_partial_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            first = source / "a.tmp"
            second = source / "b.tmp"
            first.write_bytes(b"a")
            second.write_bytes(b"b")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 2)])
            real_move = store._atomic_move
            calls = 0

            def fail_second_move(source_path: str | Path, destination: str | Path) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("injected second move failure")
                real_move(source_path, destination)

            with mock.patch.object(store, "_atomic_move", side_effect=fail_second_move):
                result = store.execute(
                    preview["preview_id"],
                    preview["confirmation_phrase"],
                )

            self.assertEqual("partial", result["state"])
            self.assertEqual(1, result["moved_files"])
            self.assertFalse(first.exists())
            self.assertTrue(second.exists())
            persisted = store._manifest_security.read(Path(result["manifest_path"]))
            self.assertEqual(["source_removed", "failed"], [row["status"] for row in persisted["items"]])

    def test_nth_cross_volume_copy_failure_keeps_failed_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            first = source / "a.tmp"
            second = source / "b.tmp"
            first.write_bytes(b"a")
            second.write_bytes(b"b")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 2)])
            real_copy = store._copy_file
            calls = 0

            def fail_second_copy(source_path: str | Path, destination: str | Path) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("injected second copy failure")
                real_copy(source_path, destination)

            with (
                mock.patch.object(store, "_same_volume", return_value=False),
                mock.patch.object(store, "_copy_file", side_effect=fail_second_copy),
            ):
                result = store.execute(
                    preview["preview_id"],
                    preview["confirmation_phrase"],
                )

            self.assertEqual("partial", result["state"])
            self.assertFalse(first.exists())
            self.assertTrue(second.exists())
            self.assertEqual(["source_removed", "failed"], [row["status"] for row in result["items"]])

    def test_cross_volume_hash_failure_never_removes_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"expected")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 8)])
            real_verify = store._verify_content

            def fail_partial(path: str | Path, size_bytes: int, digest: str) -> None:
                if str(path).endswith(".partial"):
                    raise OSError("injected cross-volume digest mismatch")
                real_verify(path, size_bytes, digest)

            with (
                mock.patch.object(store, "_same_volume", return_value=False),
                mock.patch.object(store, "_verify_content", side_effect=fail_partial),
            ):
                result = store.execute(
                    preview["preview_id"],
                    preview["confirmation_phrase"],
                )

            self.assertEqual("partial", result["state"])
            self.assertTrue(original.is_file())
            self.assertEqual("failed", result["items"][0]["status"])
            self.assertTrue(Path(result["items"][0]["partial"]).is_file())
            self.assertFalse(Path(result["items"][0]["quarantine"]).exists())

    def test_cross_volume_copy_and_rollback_verify_before_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"verified-content")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 16)])

            with mock.patch.object(store, "_same_volume", return_value=False):
                result = store.execute(
                    preview["preview_id"],
                    preview["confirmation_phrase"],
                )
                self.assertFalse(original.exists())
                self.assertEqual(
                    b"verified-content",
                    Path(result["items"][0]["quarantine"]).read_bytes(),
                )
                rollback = store.rollback(result["execution_id"])

            self.assertEqual("rolled_back", rollback["state"])
            self.assertEqual(b"verified-content", original.read_bytes())
            persisted = store._manifest_security.read(Path(result["manifest_path"]))
            self.assertEqual("quarantine_removed", persisted["items"][0]["rollback_status"])

    def test_execution_races_never_overwrite_destination_or_partial(self) -> None:
        cases = ("same-volume-move", "cross-volume-copy", "partial-promotion")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / "Cache"
                source.mkdir()
                original = source / "old.tmp"
                original.write_bytes(b"trusted")
                age_tree(source)
                store = self.make_store(root)
                preview = store.build_preview(["A"], [suggestion("A", source, 7)])
                real_move = store._atomic_move
                real_copy = store._copy_file

                def raced_move(source_path: str | Path, destination: str | Path) -> None:
                    destination_path = Path(destination)
                    should_race = case == "same-volume-move" or (
                        case == "partial-promotion" and str(source_path).endswith(".partial")
                    )
                    if should_race and not destination_path.exists():
                        destination_path.write_bytes(b"racer")
                    real_move(source_path, destination)

                def raced_copy(source_path: str | Path, destination: str | Path) -> None:
                    destination_path = Path(destination)
                    if case == "cross-volume-copy" and not destination_path.exists():
                        destination_path.write_bytes(b"racer")
                    real_copy(source_path, destination)

                force_cross = case != "same-volume-move"
                with (
                    mock.patch.object(store, "_same_volume", return_value=not force_cross),
                    mock.patch.object(store, "_atomic_move", side_effect=raced_move),
                    mock.patch.object(store, "_copy_file", side_effect=raced_copy),
                ):
                    result = store.execute(
                        preview["preview_id"],
                        preview["confirmation_phrase"],
                    )

                row = result["items"][0]
                self.assertEqual("failed", row["status"])
                self.assertEqual(b"trusted", original.read_bytes())
                if case == "cross-volume-copy":
                    self.assertEqual(b"racer", Path(row["partial"]).read_bytes())
                    self.assertFalse(Path(row["quarantine"]).exists())
                else:
                    self.assertEqual(b"racer", Path(row["quarantine"]).read_bytes())
                    if case == "partial-promotion":
                        self.assertEqual(b"trusted", Path(row["partial"]).read_bytes())

    def test_rollback_destination_race_preserves_both_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"trusted")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 7)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            quarantined = Path(result["items"][0]["quarantine"])
            real_move = store._atomic_move

            def raced_restore(source_path: str | Path, destination: str | Path) -> None:
                destination_path = Path(destination)
                if destination_path == original and not destination_path.exists():
                    destination_path.write_bytes(b"racer")
                real_move(source_path, destination)

            with mock.patch.object(store, "_atomic_move", side_effect=raced_restore):
                rollback = store.rollback(result["execution_id"])

            self.assertEqual("rollback_partial", rollback["state"])
            self.assertEqual(b"racer", original.read_bytes())
            self.assertEqual(b"trusted", quarantined.read_bytes())

    def test_cross_volume_rollback_races_never_overwrite_partial_or_source(self) -> None:
        for case in ("restore-copy", "restore-promotion"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / "Cache"
                source.mkdir()
                original = source / "old.tmp"
                original.write_bytes(b"trusted")
                age_tree(source)
                store = self.make_store(root)
                preview = store.build_preview(["A"], [suggestion("A", source, 7)])
                result = store.execute(
                    preview["preview_id"],
                    preview["confirmation_phrase"],
                )
                quarantined = Path(result["items"][0]["quarantine"])
                rollback_partial = Path(str(original) + ".panshi-restore.partial")
                real_copy = store._copy_file
                real_move = store._atomic_move

                def raced_copy(source_path: str | Path, destination: str | Path) -> None:
                    destination_path = Path(destination)
                    if case == "restore-copy" and not destination_path.exists():
                        destination_path.write_bytes(b"racer")
                    real_copy(source_path, destination)

                def raced_promotion(source_path: str | Path, destination: str | Path) -> None:
                    destination_path = Path(destination)
                    if (
                        case == "restore-promotion"
                        and Path(source_path) == rollback_partial
                        and not destination_path.exists()
                    ):
                        destination_path.write_bytes(b"racer")
                    real_move(source_path, destination)

                with (
                    mock.patch.object(store, "_same_volume", return_value=False),
                    mock.patch.object(store, "_copy_file", side_effect=raced_copy),
                    mock.patch.object(store, "_atomic_move", side_effect=raced_promotion),
                ):
                    rollback = store.rollback(result["execution_id"])

                self.assertEqual("rollback_partial", rollback["state"])
                self.assertEqual(b"trusted", quarantined.read_bytes())
                if case == "restore-copy":
                    self.assertFalse(original.exists())
                    self.assertEqual(b"racer", rollback_partial.read_bytes())
                else:
                    self.assertEqual(b"racer", original.read_bytes())
                    self.assertEqual(b"trusted", rollback_partial.read_bytes())

    def test_rollback_reconciles_verified_execution_partial_with_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"trusted")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 7)])
            real_move = store._atomic_move

            def stop_before_promotion(source_path: str | Path, destination: str | Path) -> None:
                if str(source_path).endswith(".partial"):
                    raise OSError("injected promotion interruption")
                real_move(source_path, destination)

            with (
                mock.patch.object(store, "_same_volume", return_value=False),
                mock.patch.object(store, "_atomic_move", side_effect=stop_before_promotion),
            ):
                result = store.execute(preview["preview_id"], preview["confirmation_phrase"])

            partial = Path(result["items"][0]["partial"])
            self.assertTrue(original.is_file())
            self.assertTrue(partial.is_file())
            rollback = store.rollback(result["execution_id"])

            self.assertEqual("rolled_back", rollback["state"])
            self.assertEqual(1, rollback["reconciled_files"])
            self.assertEqual(b"trusted", original.read_bytes())
            self.assertFalse(partial.exists())

    def test_rollback_reconciles_source_and_formal_quarantine_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"trusted")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 7)])
            real_remove = store._remove_file

            def keep_source(path: str | Path) -> None:
                if Path(path) == original:
                    raise OSError("injected source removal interruption")
                real_remove(path)

            with (
                mock.patch.object(store, "_same_volume", return_value=False),
                mock.patch.object(store, "_remove_file", side_effect=keep_source),
            ):
                result = store.execute(preview["preview_id"], preview["confirmation_phrase"])

            quarantined = Path(result["items"][0]["quarantine"])
            self.assertEqual(b"trusted", original.read_bytes())
            self.assertEqual(b"trusted", quarantined.read_bytes())
            rollback = store.rollback(result["execution_id"])

            self.assertEqual("rolled_back", rollback["state"])
            self.assertEqual(1, rollback["reconciled_files"])
            self.assertEqual(b"trusted", original.read_bytes())
            self.assertFalse(quarantined.exists())

    def test_rollback_reconciles_crash_after_same_volume_restore(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"trusted")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 7)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            quarantined = Path(result["items"][0]["quarantine"])
            real_write = store._write_manifest
            interrupted = False

            def interrupt_after_restore(path: Path, manifest: dict) -> None:
                nonlocal interrupted
                if not interrupted and original.exists() and not quarantined.exists():
                    interrupted = True
                    raise KeyboardInterrupt("injected post-restore interruption")
                real_write(path, manifest)

            with (
                mock.patch.object(store, "_write_manifest", side_effect=interrupt_after_restore),
                self.assertRaises(KeyboardInterrupt),
            ):
                store.rollback(result["execution_id"])

            self.assertEqual(b"trusted", original.read_bytes())
            resumed = store.rollback(result["execution_id"])
            self.assertEqual("rolled_back", resumed["state"])
            self.assertEqual(1, resumed["reconciled_files"])

    def test_rollback_reconciles_cross_volume_source_copy_before_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"trusted")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 7)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            quarantined = Path(result["items"][0]["quarantine"])
            real_remove = store._remove_file
            blocked_once = False

            def stop_quarantine_cleanup(path: str | Path) -> None:
                nonlocal blocked_once
                if not blocked_once and Path(path) == quarantined:
                    blocked_once = True
                    raise OSError("injected quarantine cleanup interruption")
                real_remove(path)

            with (
                mock.patch.object(store, "_same_volume", return_value=False),
                mock.patch.object(store, "_remove_file", side_effect=stop_quarantine_cleanup),
            ):
                first = store.rollback(result["execution_id"])

            self.assertEqual("rollback_partial", first["state"])
            self.assertEqual(b"trusted", original.read_bytes())
            self.assertEqual(b"trusted", quarantined.read_bytes())
            resumed = store.rollback(result["execution_id"])

            self.assertEqual("rolled_back", resumed["state"])
            self.assertEqual(1, resumed["reconciled_files"])
            self.assertFalse(quarantined.exists())

    def test_rollback_digest_conflict_preserves_source_and_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"trusted")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 7)])

            with (
                mock.patch.object(store, "_same_volume", return_value=False),
                mock.patch.object(store, "_atomic_move", side_effect=OSError("stop promotion")),
            ):
                result = store.execute(preview["preview_id"], preview["confirmation_phrase"])

            partial = Path(result["items"][0]["partial"])
            partial.write_bytes(b"hostile")
            rollback = store.rollback(result["execution_id"])

            self.assertEqual("rollback_partial", rollback["state"])
            self.assertEqual(b"trusted", original.read_bytes())
            self.assertEqual(b"hostile", partial.read_bytes())

    def test_manifest_write_interruption_is_discoverable_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"cache")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 5)])
            real_write = store._write_manifest
            calls = 0

            def interrupt_third_write(path: Path, manifest: dict) -> None:
                nonlocal calls
                calls += 1
                if calls == 3:
                    raise KeyboardInterrupt("injected manifest interruption")
                real_write(path, manifest)

            with (
                mock.patch.object(store, "_write_manifest", side_effect=interrupt_third_write),
                self.assertRaises(KeyboardInterrupt),
            ):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

            manifests = list((root / "runtime" / "manifests").glob("exec-*.json"))
            self.assertEqual(1, len(manifests))
            persisted = store._manifest_security.read(manifests[0])
            self.assertEqual("partial", persisted["state"])
            self.assertEqual("staged", persisted["items"][0]["status"])
            self.assertFalse(original.exists())

            restarted = self.make_store(root)
            incomplete = restarted.incomplete_executions()
            self.assertEqual(1, len(incomplete))
            self.assertEqual("partial", incomplete[0]["state"])
            self.assertEqual(persisted["execution_id"], incomplete[0]["execution_id"])

    def test_rollback_rejects_manifest_and_quarantine_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"safe")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 4)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            manifest_path = Path(result["manifest_path"])
            tampered = json.loads(manifest_path.read_text(encoding="utf-8"))
            tampered["items"][0]["source"] = str(root / "outside" / "forged.tmp")
            manifest_path.write_text(
                json.dumps(tampered, ensure_ascii=False),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ManifestIntegrityError, "完整性校验失败"):
                store.rollback(result["execution_id"])
            self.assertFalse(original.exists())
            self.assertTrue(Path(result["items"][0]["quarantine"]).is_file())

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"safe")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 4)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            quarantined = Path(result["items"][0]["quarantine"])
            quarantined.write_bytes(b"evil")

            rollback = store.rollback(result["execution_id"])

            self.assertEqual("rollback_partial", rollback["state"])
            self.assertEqual(0, rollback["restored_files"])
            self.assertEqual(1, len(rollback["failures"]))
            self.assertFalse(original.exists())
            self.assertEqual(b"evil", quarantined.read_bytes())

    def test_rollback_progress_and_signed_path_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"safe")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 4)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            rollback = store.rollback(result["execution_id"])

            self.assertEqual("rolled_back", rollback["state"])
            persisted = store._manifest_security.read(Path(result["manifest_path"]))
            self.assertEqual(
                ["intent", "staged", "verified", "quarantine_removed"],
                [
                    step["status"]
                    for step in persisted["items"][0]["rollback_transitions"]
                ],
            )

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            original = source / "old.tmp"
            original.write_bytes(b"safe")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["A"], [suggestion("A", source, 4)])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
            manifest_path = Path(result["manifest_path"])
            malicious = store._manifest_security.read(manifest_path)
            outside = root / "outside" / "forged.tmp"
            malicious["items"][0]["source"] = str(outside)
            store._manifest_security.write_signed(manifest_path, malicious)

            rollback = store.rollback(result["execution_id"])

            self.assertEqual(0, rollback["restored_files"])
            self.assertTrue(any("超出签名来源目录" in row["message"] for row in rollback["failures"]))
            self.assertFalse(outside.exists())

    def test_partial_rollback_retry_skips_already_restored_items(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "Cache"
            source.mkdir()
            first = source / "a.tmp"
            second = source / "b.tmp"
            first.write_bytes(b"first")
            second.write_bytes(b"second")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(
                ["A"],
                [suggestion("A", source, first.stat().st_size + second.stat().st_size)],
            )
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])

            # The rollback iterates in reverse order, so b.tmp is blocked while
            # a.tmp completes.  A second attempt must not misclassify the
            # already-restored a.tmp as a new name collision.
            second.write_bytes(b"new-conflict")
            partial = store.rollback(result["execution_id"])
            self.assertEqual("rollback_partial", partial["state"])
            self.assertEqual(b"first", first.read_bytes())
            second.unlink()

            completed = store.rollback(result["execution_id"])

            self.assertEqual("rolled_back", completed["state"])
            self.assertEqual(b"first", first.read_bytes())
            self.assertEqual(b"second", second.read_bytes())
            persisted = store._manifest_security.read(Path(result["manifest_path"]))
            self.assertTrue(
                all(
                    row["rollback_status"] == "quarantine_removed"
                    for row in persisted["items"]
                )
            )

    def test_execution_history_is_integrity_aware_and_marks_legacy_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = self.make_store(root)
            manifests = root / "runtime" / "manifests"
            signed_path = manifests / "exec-20260101-000000-abcdef.json"
            store._manifest_security.write_signed(
                signed_path,
                {
                    "schema_version": 2,
                    "manifest_kind": "quarantine-execution",
                    "execution_id": signed_path.stem,
                    "created_at": "2026-01-01T00:00:00+08:00",
                    "mode": "quarantine",
                    "state": "rollback_partial",
                    "moved_files": 1,
                    "moved_bytes": 4,
                    "failures": [],
                    "rollback_failures": [{"path": "x", "message": "conflict"}],
                    "items": [],
                },
            )
            legacy_path = manifests / "exec-20250101-000000-legacy.json"
            legacy_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "execution_id": legacy_path.stem,
                        "mode": "quarantine",
                        "moved_files": 1,
                        "moved_bytes": 2,
                    }
                ),
                encoding="utf-8",
            )

            rows = {row["execution_id"]: row for row in store.execution_history()}

            self.assertEqual("rollback_partial", rows[signed_path.stem]["state"])
            self.assertTrue(rows[signed_path.stem]["rollback_available"])
            self.assertEqual("verified", rows[signed_path.stem]["integrity_state"])
            self.assertEqual(1, rows[signed_path.stem]["rollback_failure_count"])
            self.assertEqual("legacy_read_only", rows[legacy_path.stem]["state"])
            self.assertFalse(rows[legacy_path.stem]["rollback_available"])
            self.assertEqual("legacy_unsigned", rows[legacy_path.stem]["integrity_state"])

            tampered = json.loads(signed_path.read_text(encoding="utf-8"))
            tampered["state"] = "rolled_back"
            signed_path.write_text(json.dumps(tampered), encoding="utf-8")
            invalid = {
                row["execution_id"]: row for row in store.execution_history()
            }[signed_path.stem]
            self.assertEqual("integrity_error", invalid["state"])
            self.assertFalse(invalid["rollback_available"])
            self.assertEqual("invalid", invalid["integrity_state"])

    def test_missing_manifest_key_degrades_to_integrity_error_without_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runtime = root / "runtime"
            security = ManifestSecurity(runtime)
            execution_id = "exec-20260101-000000-keylost"
            security.write_signed(
                runtime / "manifests" / f"{execution_id}.json",
                {
                    "schema_version": 2,
                    "manifest_kind": "quarantine-execution",
                    "execution_id": execution_id,
                    "created_at": "2026-01-01T00:00:00+08:00",
                    "mode": "quarantine",
                    "state": "running",
                    "moved_files": 1,
                    "moved_bytes": 7,
                    "failures": [],
                    "items": [],
                },
            )
            security.key_path.unlink()

            store = PlanStore(
                runtime,
                {
                    "execution_enabled": True,
                    "quarantine_root": str(root / "quarantine"),
                    "preview_ttl_minutes": 30,
                    "max_execution_gb": 5,
                },
            )

            self.assertFalse(security.key_path.exists())
            self.assertEqual("integrity_error", store.incomplete_executions()[0]["state"])
            history = store.execution_history()
            self.assertEqual("integrity_error", history[0]["state"])
            self.assertFalse(history[0]["rollback_available"])
            self.assertFalse(security.key_path.exists())

    def test_unsigned_legacy_manifest_cannot_be_rolled_back(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = self.make_store(root)
            execution_id = "exec-20260101-000000-legacy"
            manifest_path = root / "runtime" / "manifests" / f"{execution_id}.json"
            manifest_path.parent.mkdir(parents=True)
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "execution_id": execution_id,
                        "mode": "quarantine",
                        "items": [],
                    }
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ManifestIntegrityError, "只能查看"):
                store.rollback(execution_id)


class SuggestionPolicyTests(unittest.TestCase):
    def test_action_names_are_complete_chinese_labels(self) -> None:
        self.assertEqual(
            {
                "system_managed",
                "app_managed",
                "uninstall",
                "manual_review",
                "quarantine_contents",
            },
            set(ACTION_NAMES),
        )
        self.assertTrue(all(value and "_" not in value for value in ACTION_NAMES.values()))

    def test_dynamic_caches_are_named_grouped_bounded_and_safe(self) -> None:
        home = Path.home()
        local = home / "AppData" / "Local"
        roaming = home / "AppData" / "Roaming"
        edge_cache = local / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache"
        edge_offline = local / "Microsoft" / "Edge" / "User Data" / "Default" / "Service Worker" / "CacheStorage"
        wechat_cache = roaming / "Tencent" / "xwechat" / "radium" / "Cache"
        codex_core_cache = local / ".codex" / "sessions" / "Cache"
        tiny_cache = local / "TinyApp" / "Cache"
        parent_cache = local / "ParentApp" / "Cache"
        child_cache = parent_cache / "nested" / "GPUCache"
        equal_parent_cache = local / "EqualSizeApp" / "cache"
        equal_child_cache = equal_parent_cache / "QtWebEngine" / "Default" / "Cache"
        records = {
            str(edge_cache): directory_stat(8 * 1024**2),
            str(edge_offline): directory_stat(6 * 1024**2),
            str(wechat_cache): directory_stat(10 * 1024**2),
            str(codex_core_cache): directory_stat(20 * 1024**2),
            str(tiny_cache): directory_stat(512 * 1024),
            str(parent_cache): directory_stat(9 * 1024**2),
            str(child_cache): directory_stat(3 * 1024**2),
            str(equal_parent_cache): directory_stat(7 * 1024**2),
            str(equal_child_cache): directory_stat(7 * 1024**2),
        }
        for index in range(13):
            records[str(local / "Vendor" / f"profile-{index}" / "Cache")] = directory_stat((30 - index) * 1024**2)

        rows = build_suggestions(records, {"directories": [], "large_files": []}, FakeSemantics())
        by_path = {row["path"]: row for row in rows}
        self.assertIn(str(edge_cache), by_path)
        self.assertIn("Microsoft Edge", by_path[str(edge_cache)]["name"])
        self.assertEqual("隔离目录内容（可回滚）", by_path[str(edge_cache)]["action_name"])
        self.assertTrue(by_path[str(edge_cache)]["executable"])
        self.assertEqual("local-policy", by_path[str(edge_cache)]["authorization_source"])
        self.assertEqual("local.dynamic-app-cache.v1", by_path[str(edge_cache)]["policy_id"])
        self.assertIs(by_path[str(edge_cache)]["ai_involved"], False)
        self.assertEqual(8 * 1024**2, by_path[str(edge_cache)]["estimated_reclaim_bytes"])
        self.assertEqual("app_managed", by_path[str(edge_offline)]["action"])
        self.assertFalse(by_path[str(edge_offline)]["executable"])
        self.assertNotIn("authorization_source", by_path[str(edge_offline)])
        self.assertEqual("High", by_path[str(wechat_cache)]["risk"])
        self.assertEqual("app_managed", by_path[str(wechat_cache)]["action"])
        self.assertNotIn(str(codex_core_cache), by_path)
        self.assertNotIn(str(tiny_cache), by_path)
        self.assertIn(str(parent_cache), by_path)
        self.assertNotIn(str(child_cache), by_path)
        self.assertIn(str(equal_parent_cache), by_path)
        self.assertNotIn(str(equal_child_cache), by_path)
        vendor_rows = [row for row in rows if row.get("group_key") == "cache:vendor"]
        self.assertEqual(8, len(vendor_rows))

    def test_recent_cache_is_advice_only_and_never_executable(self) -> None:
        path = Path.home() / "AppData" / "Local" / "RecentApp" / "Cache"
        rows = build_suggestions(
            {str(path): directory_stat(8 * 1024**2, age_days=0)},
            {"directories": [], "large_files": []},
            FakeSemantics(),
        )
        row = next(item for item in rows if item["path"] == str(path))
        self.assertEqual("Medium", row["risk"])
        self.assertEqual("manual_review", row["action"])
        self.assertFalse(row["executable"])
        self.assertNotIn("authorization_source", row)
        self.assertNotIn("policy_id", row)
        self.assertNotIn("ai_involved", row)
        self.assertEqual(0, row["estimated_reclaim_bytes"])
        self.assertIn("最近 7 天", row["instructions"])

    def test_developer_caches_use_their_own_management_entry(self) -> None:
        home = Path.home()
        conda = home / ".conda" / "pkgs"
        rows = build_suggestions(
            {str(conda): directory_stat(2 * 1024**3)},
            {"directories": [], "large_files": []},
            FakeSemantics(),
        )
        row = next(item for item in rows if item["path"] == str(conda))
        self.assertEqual("Conda 包缓存", row["name"])
        self.assertEqual("app_managed", row["action"])
        self.assertEqual("在所属应用内清理", row["action_name"])
        self.assertFalse(row["executable"])
        self.assertEqual(2 * 1024**3, row["estimated_reclaim_bytes"])

    def test_download_archives_never_claim_reclaim_or_execution(self) -> None:
        path = str(Path.home() / "Downloads" / "offline-installer.iso")
        report = {
            "directories": [],
            "large_files": [{"path": path, "size_bytes": 700 * 1024**2}],
        }
        rows = build_suggestions({}, report, FakeSemantics())
        row = next(item for item in rows if item["path"] == path)
        self.assertEqual("manual_review", row["action"])
        self.assertEqual(0, row["estimated_reclaim_bytes"])
        self.assertFalse(row["executable"])

    def test_dynamic_cache_authorization_uses_machine_fields_not_method_copy(self) -> None:
        home = Path.home()
        local = home / "AppData" / "Local"
        records = {
            str(local / f"App-{index:03d}" / "Cache"): directory_stat((200 - index) * 1024**2)
            for index in range(130)
        }
        rows = build_suggestions(records, {"directories": [], "large_files": []}, FakeSemantics())
        self.assertEqual(120, len(rows))

        class LocalPolicyWithAiLookingCopy(FakeSemantics):
            def explain(self, path: str, kind: str = "directory") -> dict:
                result = super().explain(path, kind)
                result["method"] = "AI 大模型辅助"
                result["ai_involved"] = False
                return result

        local_rows = build_suggestions(
            {str(local / "LocalPolicy" / "Cache"): directory_stat(10 * 1024**2)},
            {"directories": [], "large_files": []},
            LocalPolicyWithAiLookingCopy(),
        )
        self.assertEqual(1, len(local_rows))
        self.assertTrue(local_rows[0]["executable"])
        self.assertIs(local_rows[0]["ai_involved"], False)

        class DisguisedAiSemantics(FakeSemantics):
            def explain(self, path: str, kind: str = "directory") -> dict:
                result = super().explain(path, kind)
                result["method"] = "本地知识库"
                result["ai_involved"] = True
                return result

        ai_rows = build_suggestions(
            {str(local / "AiGuessed" / "Cache"): directory_stat(10 * 1024**2)},
            {"directories": [], "large_files": []},
            DisguisedAiSemantics(),
        )
        self.assertEqual([], ai_rows)

        class NonAllowlistedRule(FakeSemantics):
            def explain(self, path: str, kind: str = "directory") -> dict:
                result = super().explain(path, kind)
                result["rule_id"] = "ai-model-assist"
                result["ai_involved"] = False
                return result

        non_allowlisted_rows = build_suggestions(
            {str(local / "UnknownRule" / "Cache"): directory_stat(10 * 1024**2)},
            {"directories": [], "large_files": []},
            NonAllowlistedRule(),
        )
        self.assertEqual([], non_allowlisted_rows)


if __name__ == "__main__":
    unittest.main()
