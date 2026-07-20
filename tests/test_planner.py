from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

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
        return PlanStore(
            root / "runtime",
            {
                "execution_enabled": enabled,
                "quarantine_root": str(root / "quarantine"),
                "preview_ttl_minutes": 30,
                "max_execution_gb": max_gb,
            },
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

    def test_preview_expiry_and_wrong_phrase(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "a.tmp").write_text("a", encoding="utf-8")
            age_tree(source)
            store = self.make_store(root)
            preview = store.build_preview(["SUG-1"], [suggestion("SUG-1", source, 1)])
            with self.assertRaisesRegex(ValueError, "确认文字"):
                store.execute(preview["preview_id"], "错误确认")
            store._plans[preview["preview_id"]]["created_at_epoch"] = time.time() - 3600
            with self.assertRaisesRegex(ValueError, "过期"):
                store.execute(preview["preview_id"], preview["confirmation_phrase"])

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
            self.assertEqual(0, preview["source_release_bytes"])
            self.assertEqual(2, preview["quarantine_growth_bytes"])
            self.assertEqual(0, preview["permanent_release_bytes"])
            result = store.execute(preview["preview_id"], preview["confirmation_phrase"])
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
        self.assertEqual(8 * 1024**2, by_path[str(edge_cache)]["estimated_reclaim_bytes"])
        self.assertEqual("app_managed", by_path[str(edge_offline)]["action"])
        self.assertFalse(by_path[str(edge_offline)]["executable"])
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

    def test_dynamic_cache_global_limit_and_ai_does_not_authorize(self) -> None:
        home = Path.home()
        local = home / "AppData" / "Local"
        records = {
            str(local / f"App-{index:03d}" / "Cache"): directory_stat((200 - index) * 1024**2)
            for index in range(130)
        }
        rows = build_suggestions(records, {"directories": [], "large_files": []}, FakeSemantics())
        self.assertEqual(120, len(rows))

        class AiSemantics(FakeSemantics):
            def explain(self, path: str, kind: str = "directory") -> dict:
                result = super().explain(path, kind)
                result["method"] = "DeepSeek"
                return result

        ai_rows = build_suggestions(
            {str(local / "AiGuessed" / "Cache"): directory_stat(10 * 1024**2)},
            {"directories": [], "large_files": []},
            AiSemantics(),
        )
        self.assertEqual([], ai_rows)


if __name__ == "__main__":
    unittest.main()
