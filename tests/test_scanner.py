from __future__ import annotations

import tempfile
import threading
import unittest
import os
from pathlib import Path
from unittest.mock import patch

from backend.scanner import scan_storage
from backend.semantics import SemanticEngine


PROJECT = Path(__file__).resolve().parents[1]


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = SemanticEngine(PROJECT / "data/knowledge_base.json", PROJECT / "data/user_labels.json")

    def test_scan_returns_stable_arrays_and_chinese_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            wechat = root / "xwechat_files"
            wechat.mkdir()
            (wechat / "backup").mkdir()
            (wechat / "sample.bin").write_bytes(b"x" * (2 * 1024 * 1024))
            events = []
            report, records = scan_storage(
                [str(root)],
                {
                    "minimum_folder_mb": 1,
                    "large_file_mb": 1,
                    "max_folder_depth": 5,
                    "progress_every_files": 1000,
                    "max_directory_rows": 100,
                    "max_large_files": 50,
                },
                self.engine,
                progress=events.append,
            )
        for key in ("drive_summaries", "scan_stats", "directories", "large_files", "extension_stats", "warnings"):
            self.assertIsInstance(report[key], list)
        self.assertGreaterEqual(len(records), 2)
        row = next(item for item in report["directories"] if item["name"] == "xwechat_files")
        self.assertEqual("微信新版数据仓库", row["semantic"]["label"])
        self.assertEqual(2 * 1024 * 1024, row["size_bytes"])
        self.assertEqual(".bin", row["top_extensions"][0]["extension"])
        self.assertIn("备份目录", row["child_markers"])
        self.assertEqual("major-directories", report["directory_display"]["mode"])
        self.assertGreaterEqual(report["directory_display"]["scanned_directory_count"], 2)
        self.assertEqual("complete", events[-1]["stage"])

    def test_reparse_like_directory_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            skipped = root / "linkish"
            skipped.mkdir()
            (skipped / "large.bin").write_bytes(b"x" * (2 * 1024 * 1024))
            original = __import__("backend.scanner", fromlist=["_entry_is_reparse"])._entry_is_reparse

            def fake(entry, entry_stat) -> bool:
                return entry.name == "linkish" or original(entry, entry_stat)

            with patch("backend.scanner._entry_is_reparse", side_effect=fake):
                report, _records = scan_storage(
                    [str(root)],
                    {"minimum_folder_mb": 1, "large_file_mb": 1, "max_folder_depth": 5},
                    self.engine,
                )
        self.assertFalse(any(item["name"] == "linkish" for item in report["directories"]))
        self.assertEqual(1, report["scan_stats"][0]["skipped_reparse_points"])

    def test_parallel_and_sequential_scan_results_are_equivalent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            roots: list[str] = []
            for root_index in range(2):
                root = base / f"root-{root_index}"
                root.mkdir()
                roots.append(str(root))
                for folder_index in range(4):
                    folder = root / f"folder-{folder_index}"
                    folder.mkdir()
                    (folder / f"data-{folder_index}.bin").write_bytes(
                        b"x" * ((folder_index + 1) * 1024 * 1024)
                    )

            settings = {
                "minimum_folder_mb": 1,
                "large_file_mb": 1,
                "max_folder_depth": 5,
                "progress_every_files": 1000,
                "max_directory_rows": 100,
                "max_large_files": 50,
            }
            sequential, sequential_records = scan_storage(
                roots,
                {**settings, "max_parallel_drives": 1},
                self.engine,
            )
            parallel, parallel_records = scan_storage(
                roots,
                {**settings, "max_parallel_drives": 2},
                self.engine,
            )

        self.assertEqual(list(sequential_records), list(parallel_records))
        for path in sequential_records:
            self.assertEqual(sequential_records[path], parallel_records[path])
        stable_drive_keys = ("drive", "root", "total_bytes")
        self.assertEqual(
            [{key: row[key] for key in stable_drive_keys} for row in sequential["drive_summaries"]],
            [{key: row[key] for key in stable_drive_keys} for row in parallel["drive_summaries"]],
        )
        self.assertEqual(sequential["directories"], parallel["directories"])
        self.assertEqual(sequential["large_files"], parallel["large_files"])
        self.assertEqual(sequential["extension_stats"], parallel["extension_stats"])
        self.assertEqual(sequential["warnings"], parallel["warnings"])
        self.assertEqual(
            [{key: value for key, value in row.items() if key != "elapsed_seconds"} for row in sequential["scan_stats"]],
            [{key: value for key, value in row.items() if key != "elapsed_seconds"} for row in parallel["scan_stats"]],
        )

    def test_multiple_drives_overlap_and_progress_callback_is_serialized(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            roots = []
            for index in range(2):
                root = base / f"parallel-{index}"
                root.mkdir()
                roots.append(str(root))
                for file_index in range(1000):
                    (root / f"item-{file_index:04d}.txt").write_bytes(b"x")

            callback_lock = threading.Lock()
            active_callbacks = 0
            maximum_active_callbacks = 0
            callback_threads: set[str] = set()

            def progress(_event) -> None:
                nonlocal active_callbacks, maximum_active_callbacks
                with callback_lock:
                    active_callbacks += 1
                    maximum_active_callbacks = max(maximum_active_callbacks, active_callbacks)
                    callback_threads.add(threading.current_thread().name)
                with callback_lock:
                    active_callbacks -= 1

            report, _records = scan_storage(
                roots,
                {
                    "minimum_folder_mb": 100,
                    "large_file_mb": 100,
                    "max_parallel_drives": 2,
                    "progress_every_files": 1000,
                },
                self.engine,
                progress=progress,
            )

        self.assertEqual([1000, 1000], [row["scanned_files"] for row in report["scan_stats"]])
        self.assertEqual(1, maximum_active_callbacks)
        self.assertTrue(any(name.startswith("DiskSenseVolume") for name in callback_threads))

    def test_hard_links_remain_apparent_bytes_and_are_explained(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "hard-links"
            folder.mkdir()
            original = folder / "original.bin"
            alias = folder / "alias.bin"
            original.write_bytes(b"x" * (2 * 1024 * 1024))
            try:
                os.link(original, alias)
            except OSError as exc:
                self.skipTest(f"当前文件系统不支持硬链接测试：{exc}")
            report, records = scan_storage(
                [str(root)],
                {"minimum_folder_mb": 1, "large_file_mb": 10, "max_folder_depth": 5},
                self.engine,
            )

        record = records[str(folder)]
        self.assertEqual(2, record.total_files)
        self.assertEqual(4 * 1024 * 1024, record.total_bytes)
        self.assertEqual(2, report["scan_stats"][0]["scanned_files"])
        self.assertTrue(any("硬链接" in note for note in report["notes"]))

    def test_no_valid_drive_keeps_zero_length_array_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "does-not-exist"
            events = []
            report, records = scan_storage([str(missing)], {}, self.engine, progress=events.append)

        self.assertEqual({}, records)
        for key in ("drive_summaries", "scan_stats", "directories", "large_files", "extension_stats"):
            self.assertEqual([], report[key])
        self.assertEqual(1, len(report["warnings"]))
        self.assertEqual("complete", events[-1]["stage"])

    def test_every_top_level_directory_is_kept_below_size_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tiny = root / "Recovery"
            tiny.mkdir()
            (tiny / "marker.txt").write_text("tiny", encoding="utf-8")
            nested = tiny / "small-child"
            nested.mkdir()
            (nested / "marker.txt").write_text("still tiny", encoding="utf-8")
            report, _records = scan_storage(
                [str(root)],
                {
                    "minimum_folder_mb": 1024,
                    "large_file_mb": 1024,
                    "max_folder_depth": 5,
                    "max_directory_rows": 100,
                },
                self.engine,
            )

        row = next(item for item in report["directories"] if item["name"] == "Recovery")
        self.assertEqual(1, row["depth"])
        self.assertLess(row["size_bytes"], 1024**3)
        self.assertTrue(row["size_complete"])
        self.assertEqual(0, row["warning_count"])
        self.assertFalse(any(item["name"] == nested.name for item in report["directories"]))

    def test_top_level_rows_can_expand_configured_limit_but_remain_absolutely_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for index in range(120):
                (root / f"top-{index:03d}").mkdir()
            report, _records = scan_storage(
                [str(root)],
                {
                    "minimum_folder_mb": 1024,
                    "large_file_mb": 1024,
                    "max_folder_depth": 5,
                    "max_directory_rows": 100,
                },
                self.engine,
            )

        self.assertEqual(120, len(report["directories"]))
        self.assertTrue(all(item["depth"] == 1 for item in report["directories"]))
        self.assertLessEqual(len(report["directories"]), 10_000)

    def test_permission_warning_marks_top_level_size_as_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            blocked = root / "System Volume Information"
            blocked.mkdir()
            original_scandir = os.scandir

            def guarded_scandir(path):
                if os.path.normcase(os.fspath(path)) == os.path.normcase(str(blocked)):
                    raise PermissionError(13, "拒绝访问", str(blocked))
                return original_scandir(path)

            with patch("backend.scanner.os.scandir", side_effect=guarded_scandir):
                report, records = scan_storage(
                    [str(root)],
                    {
                        "minimum_folder_mb": 1024,
                        "large_file_mb": 1024,
                        "max_folder_depth": 5,
                    },
                    self.engine,
                )

        row = next(item for item in report["directories"] if item["name"] == blocked.name)
        self.assertFalse(row["size_complete"])
        self.assertGreaterEqual(row["warning_count"], 1)
        self.assertIn("未完整统计", row["scan_note"])
        self.assertTrue(records[str(blocked)].incomplete)
        self.assertTrue(any(item["path"] == str(blocked) for item in report["warnings"]))


if __name__ == "__main__":
    unittest.main()
