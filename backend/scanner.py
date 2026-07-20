"""Single-pass Windows storage scanner with bounded output and progress events."""

from __future__ import annotations

import heapq
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .semantics import SemanticEngine


ProgressCallback = Callable[[dict[str, Any]], None]


@dataclass
class DirStat:
    drive: str
    depth: int
    direct_bytes: int = 0
    total_bytes: int = 0
    direct_files: int = 0
    total_files: int = 0
    latest_mtime: float = 0.0
    incomplete: bool = False
    warning_count: int = 0
    ai_extension_bytes: dict[str, int] = field(default_factory=dict)
    ai_child_markers: set[str] = field(default_factory=set)


@dataclass
class _DriveScanResult:
    index: int
    drive_summary: dict[str, Any]
    scan_stat: dict[str, Any]
    records: dict[str, DirStat]
    warnings: list[dict[str, str]]
    extension_totals: dict[str, list[int]]
    large_files: list[tuple[int, int, str, float, str]]


AI_EXTENSION_LIMIT = 16
AI_MARKER_LIMIT = 12
AI_EXTENSION_ALLOWLIST = {
    ".7z", ".apk", ".avi", ".bak", ".bin", ".bmp", ".cab", ".cache",
    ".csv", ".db", ".dll", ".doc", ".docx", ".dmp", ".exe", ".gif",
    ".gz", ".html", ".iso", ".jar", ".jpeg", ".jpg", ".js", ".json",
    ".log", ".m4a", ".m4v", ".md", ".mov", ".mp3", ".mp4", ".msi",
    ".msix", ".pdf", ".png", ".ppt", ".pptx", ".py", ".rar", ".sqlite",
    ".svg", ".sys", ".tar", ".tmp", ".ts", ".txt", ".vhd", ".vhdx",
    ".wav", ".webm", ".webp", ".xls", ".xlsx", ".xml", ".zip",
}
AI_CHILD_MARKERS = {
    ".git": "Git 元数据",
    "all_users": "微信公共数据",
    "attach": "附件目录",
    "backup": "备份目录",
    "backups": "备份目录",
    "cache": "缓存目录",
    "config": "配置目录",
    "data": "数据目录",
    "db": "数据库目录",
    "db_storage": "数据库目录",
    "documents": "文档目录",
    "downloads": "下载目录",
    "image": "图片目录",
    "images": "图片目录",
    "log": "日志目录",
    "logs": "日志目录",
    "media": "媒体目录",
    "msg": "消息目录",
    "node_modules": "Node.js 依赖",
    "temp": "临时目录",
    "tmp": "临时目录",
    "video": "视频目录",
    "videos": "视频目录",
}


def _safe_ai_extension(filename: str) -> str:
    extension = os.path.splitext(filename)[1].casefold()
    if not extension:
        return "[无扩展名]"
    return extension if extension in AI_EXTENSION_ALLOWLIST else "[其他类型]"


def _safe_ai_marker(name: str) -> str | None:
    lowered = name.casefold()
    if lowered.startswith("wxid_"):
        return "wxid_* 账号目录"
    return AI_CHILD_MARKERS.get(lowered)


def _bounded_add_bytes(target: dict[str, int], key: str, amount: int) -> None:
    """Keep a small approximate extension histogram without retaining names."""

    if amount <= 0:
        return
    if key in target or len(target) < AI_EXTENSION_LIMIT:
        target[key] = target.get(key, 0) + amount
        return
    other_key = "[其他类型]"
    if key == other_key:
        target[other_key] = target.get(other_key, 0) + amount
        return
    candidates = [(value, existing) for existing, value in target.items() if existing != other_key]
    if not candidates:
        target[other_key] = target.get(other_key, 0) + amount
        return
    smallest_value, smallest_key = min(candidates)
    if amount > smallest_value:
        target.pop(smallest_key, None)
        target[other_key] = target.get(other_key, 0) + smallest_value
        target[key] = amount
    else:
        target[other_key] = target.get(other_key, 0) + amount


def _is_reparse(path: str) -> bool:
    try:
        stat = os.lstat(path)
    except OSError:
        return True
    attributes = int(getattr(stat, "st_file_attributes", 0))
    return os.path.islink(path) or bool(attributes & 0x400)


def _entry_is_reparse(entry: os.DirEntry[str], entry_stat: os.stat_result) -> bool:
    """Use DirEntry's cached metadata instead of issuing another lstat call."""
    attributes = int(getattr(entry_stat, "st_file_attributes", 0))
    return entry.is_symlink() or bool(attributes & 0x400)


def _depth(path: str) -> int:
    _drive, tail = os.path.splitdrive(os.path.normpath(path))
    return len([part for part in tail.split(os.sep) if part])


def _size_bucket(size_bytes: int) -> str:
    if size_bytes >= 100 * 1024**3:
        return "100GB+"
    if size_bytes >= 10 * 1024**3:
        return "10-100GB"
    if size_bytes >= 1024**3:
        return "1-10GB"
    if size_bytes >= 100 * 1024**2:
        return "100MB-1GB"
    return "<100MB"


def _count_bucket(count: int) -> str:
    if count >= 100_000:
        return "100k+"
    if count >= 10_000:
        return "10k-100k"
    if count >= 1_000:
        return "1k-10k"
    if count >= 100:
        return "100-1k"
    return "<100"


def _iso(timestamp: float) -> str | None:
    if timestamp <= 0:
        return None
    return datetime.fromtimestamp(timestamp).astimezone().isoformat(timespec="seconds")


def _drive_root(raw: str) -> str:
    value = str(raw).strip().rstrip("\\/")
    if len(value) == 2 and value[1] == ":":
        return value + "\\"
    return os.path.abspath(value)


def scan_storage(
    drives: list[str],
    settings: dict[str, Any],
    semantics: SemanticEngine,
    progress: ProgressCallback | None = None,
) -> tuple[dict[str, Any], dict[str, DirStat]]:
    minimum_folder_bytes = max(1, int(settings.get("minimum_folder_mb", 50))) * 1024**2
    large_file_bytes = max(1, int(settings.get("large_file_mb", 250))) * 1024**2
    max_depth = max(1, min(int(settings.get("max_folder_depth", 5)), 12))
    progress_every = max(1_000, int(settings.get("progress_every_files", 25_000)))
    directory_row_limit = max(100, min(int(settings.get("max_directory_rows", 3000)), 10_000))
    large_file_limit = max(50, min(int(settings.get("max_large_files", 400)), 2_000))
    max_parallel_drives = max(1, min(int(settings.get("max_parallel_drives", 2)), 4))

    records: dict[str, DirStat] = {}
    drive_summaries: list[dict[str, Any]] = []
    scan_stats: list[dict[str, Any]] = []
    warnings: list[dict[str, str]] = []
    extension_totals: dict[tuple[str, str], list[int]] = {}
    large_heap: list[tuple[int, int, str, float, str]] = []
    emit_lock = threading.Lock()

    def emit(payload: dict[str, Any]) -> None:
        if progress:
            # Multiple volumes are scanned concurrently; serialize arbitrary callbacks.
            with emit_lock:
                progress(payload)

    targets: list[tuple[int, str, str, Any]] = []
    for index, raw_drive in enumerate(drives):
        root = _drive_root(raw_drive)
        if not os.path.isdir(root):
            warnings.append({"path": root, "message": "盘符或目录不可用"})
            continue
        try:
            usage = shutil.disk_usage(root)
        except OSError as exc:
            warnings.append({"path": root, "message": str(exc)})
            continue

        drive_id = os.path.splitdrive(root)[0].upper() or Path(root).name or root
        targets.append((index, root, drive_id, usage))

    def scan_drive(
        target: tuple[int, str, str, Any],
    ) -> _DriveScanResult:
        index, root, drive_id, usage = target
        started = time.time()
        root_depth = _depth(root)
        files_seen = 0
        bytes_seen = 0
        skipped_reparse = 0
        drive_warnings: list[dict[str, str]] = []
        drive_records: dict[str, DirStat] = {}
        drive_extensions: dict[str, list[int]] = {}
        drive_large_heap: list[tuple[int, int, str, float, str]] = []
        local_sequence = 0
        emit({"stage": "scan", "drive": drive_id, "files_seen": 0, "current_path": root})

        def onerror(exc: OSError) -> None:
            if len(drive_warnings) < 300:
                drive_warnings.append(
                    {"path": str(getattr(exc, "filename", "") or root), "message": str(exc)}
                )

        root_record = DirStat(drive=drive_id, depth=max(0, _depth(root) - root_depth))
        try:
            root_record.latest_mtime = float(os.stat(root, follow_symlinks=False).st_mtime)
        except OSError:
            root_record.incomplete = True
            root_record.warning_count += 1
        drive_records[root] = root_record
        visit_order: list[str] = []
        stack = [root]

        while stack:
            current = stack.pop()
            current_record = drive_records[current]
            visit_order.append(current)
            child_directories: list[str] = []
            try:
                iterator = os.scandir(current)
            except OSError as exc:
                current_record.incomplete = True
                current_record.warning_count += 1
                onerror(exc)
                continue

            try:
                with iterator:
                    for entry in iterator:
                        try:
                            entry_stat = entry.stat(follow_symlinks=False)
                        except OSError as exc:
                            current_record.incomplete = True
                            current_record.warning_count += 1
                            onerror(exc)
                            continue
                        if _entry_is_reparse(entry, entry_stat):
                            skipped_reparse += 1
                            continue

                        full = entry.path
                        try:
                            is_directory = entry.is_dir(follow_symlinks=False)
                        except OSError as exc:
                            current_record.incomplete = True
                            current_record.warning_count += 1
                            onerror(exc)
                            continue
                        if is_directory:
                            drive_records[full] = DirStat(
                                drive=drive_id,
                                depth=current_record.depth + 1,
                                latest_mtime=float(entry_stat.st_mtime),
                            )
                            marker = _safe_ai_marker(entry.name)
                            if marker and len(current_record.ai_child_markers) < AI_MARKER_LIMIT:
                                current_record.ai_child_markers.add(marker)
                            child_directories.append(full)
                            continue

                        try:
                            size = int(entry_stat.st_size)
                            mtime = float(entry_stat.st_mtime)
                        except (AttributeError, TypeError, ValueError):
                            current_record.incomplete = True
                            current_record.warning_count += 1
                            continue
                        files_seen += 1
                        bytes_seen += size
                        current_record.direct_bytes += size
                        current_record.direct_files += 1
                        current_record.latest_mtime = max(current_record.latest_mtime, mtime)
                        _bounded_add_bytes(current_record.ai_extension_bytes, _safe_ai_extension(entry.name), size)

                        extension = os.path.splitext(entry.name)[1].casefold() or "[无扩展名]"
                        aggregate = drive_extensions.setdefault(extension, [0, 0])
                        aggregate[0] += 1
                        aggregate[1] += size

                        if size >= large_file_bytes:
                            local_sequence += 1
                            # The high bits preserve original drive order when equal-size files tie.
                            sequence = (index << 48) | local_sequence
                            item = (size, sequence, full, mtime, drive_id)
                            if len(drive_large_heap) < large_file_limit:
                                heapq.heappush(drive_large_heap, item)
                            elif size > drive_large_heap[0][0]:
                                heapq.heapreplace(drive_large_heap, item)

                        if files_seen % progress_every == 0:
                            emit(
                                {
                                    "stage": "scan",
                                    "drive": drive_id,
                                    "files_seen": files_seen,
                                    "bytes_seen": bytes_seen,
                                    "current_path": current,
                                    "elapsed_seconds": round(time.time() - started, 1),
                                }
                            )
            except OSError as exc:
                current_record.incomplete = True
                current_record.warning_count += 1
                onerror(exc)

            # LIFO traversal with reversed insertion preserves scandir's natural order.
            stack.extend(reversed(child_directories))

        for directory in reversed(visit_order):
            item = drive_records[directory]
            item.total_bytes += item.direct_bytes
            item.total_files += item.direct_files
            parent = os.path.dirname(os.path.normpath(directory))
            if parent and parent != directory and parent in drive_records:
                parent_item = drive_records[parent]
                parent_item.total_bytes += item.total_bytes
                parent_item.total_files += item.total_files
                parent_item.latest_mtime = max(parent_item.latest_mtime, item.latest_mtime)
                parent_item.incomplete = parent_item.incomplete or item.incomplete
                parent_item.warning_count += item.warning_count
                for extension, extension_bytes in item.ai_extension_bytes.items():
                    _bounded_add_bytes(parent_item.ai_extension_bytes, extension, extension_bytes)
                if len(parent_item.ai_child_markers) < AI_MARKER_LIMIT:
                    remaining = AI_MARKER_LIMIT - len(parent_item.ai_child_markers)
                    parent_item.ai_child_markers.update(sorted(item.ai_child_markers)[:remaining])

        elapsed_seconds = round(time.time() - started, 1)
        emit(
            {
                "stage": "aggregate",
                "drive": drive_id,
                "files_seen": files_seen,
                "bytes_seen": bytes_seen,
                "elapsed_seconds": round(time.time() - started, 1),
            }
        )
        return _DriveScanResult(
            index=index,
            drive_summary={
                "drive": drive_id,
                "root": root,
                "total_bytes": int(usage.total),
                "used_bytes": int(usage.used),
                "free_bytes": int(usage.free),
                "total_gb": round(usage.total / 1024**3, 2),
                "used_gb": round(usage.used / 1024**3, 2),
                "free_gb": round(usage.free / 1024**3, 2),
                "free_percent": round(usage.free / usage.total * 100, 2) if usage.total else 0.0,
            },
            scan_stat={
                "drive": drive_id,
                "scanned_files": files_seen,
                "apparent_bytes": bytes_seen,
                "apparent_gb": round(bytes_seen / 1024**3, 2),
                "directory_records": len(drive_records),
                "skipped_reparse_points": skipped_reparse,
                "elapsed_seconds": elapsed_seconds,
            },
            records=drive_records,
            warnings=drive_warnings,
            extension_totals=drive_extensions,
            large_files=drive_large_heap,
        )

    if len(targets) <= 1 or max_parallel_drives == 1:
        results = [scan_drive(target) for target in targets]
    else:
        worker_count = min(max_parallel_drives, len(targets))
        with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="DiskSenseVolume") as pool:
            # executor.map returns input order even though the volume scans overlap.
            results = list(pool.map(scan_drive, targets))

    for result in results:
        drive_summaries.append(result.drive_summary)
        scan_stats.append(result.scan_stat)
        records.update(result.records)
        remaining_warnings = max(0, 300 - len(warnings))
        if remaining_warnings:
            warnings.extend(result.warnings[:remaining_warnings])
        drive_id = result.drive_summary["drive"]
        for extension, size_count in result.extension_totals.items():
            aggregate = extension_totals.setdefault((drive_id, extension), [0, 0])
            aggregate[0] += size_count[0]
            aggregate[1] += size_count[1]
        for item in sorted(result.large_files, key=lambda row: row[1]):
            if len(large_heap) < large_file_limit:
                heapq.heappush(large_heap, item)
            elif item[0] > large_heap[0][0]:
                heapq.heapreplace(large_heap, item)

    top_level_candidates: list[tuple[int, str, DirStat]] = []
    threshold_candidates: list[tuple[int, str, DirStat]] = []
    for path, item in records.items():
        if item.depth <= 0 or item.depth > max_depth:
            continue
        candidate = (item.total_bytes, path, item)
        if item.depth == 1:
            top_level_candidates.append(candidate)
            continue
        if item.total_bytes >= minimum_folder_bytes:
            threshold_candidates.append(candidate)
    top_level_candidates.sort(reverse=True)
    threshold_candidates.sort(reverse=True)
    effective_row_limit = min(10_000, max(directory_row_limit, len(top_level_candidates)))
    directory_candidates = top_level_candidates[:effective_row_limit]
    remaining_rows = effective_row_limit - len(directory_candidates)
    if remaining_rows > 0:
        directory_candidates.extend(threshold_candidates[:remaining_rows])
    directory_candidates.sort(reverse=True)

    directories: list[dict[str, Any]] = []
    for index, (size, path, item) in enumerate(directory_candidates, 1):
        semantic = semantics.explain(path, kind="directory")
        analysis_total = sum(item.ai_extension_bytes.values())
        top_extensions = [
            {
                "extension": extension,
                "percent": round(extension_bytes / analysis_total * 100, 2) if analysis_total else 0.0,
            }
            for extension, extension_bytes in sorted(
                item.ai_extension_bytes.items(), key=lambda pair: (-pair[1], pair[0])
            )[:8]
        ]
        directories.append(
            {
                "id": f"DIR-{index:04d}",
                "drive": item.drive,
                "path": path,
                "name": os.path.basename(os.path.normpath(path)) or path,
                "parent_path": os.path.dirname(os.path.normpath(path)),
                "depth": item.depth,
                "size_bytes": size,
                "size_gb": round(size / 1024**3, 3),
                "file_count": item.total_files,
                "last_write_time": _iso(item.latest_mtime),
                "size_complete": not item.incomplete,
                "warning_count": item.warning_count,
                "scan_note": (
                    "存在权限不足或读取失败，目录大小可能未完整统计"
                    if item.incomplete
                    else "目录大小已按当前可访问文件完成统计"
                ),
                "size_bucket": _size_bucket(size),
                "file_count_bucket": _count_bucket(item.total_files),
                "top_extensions": top_extensions,
                "child_markers": sorted(item.ai_child_markers)[:AI_MARKER_LIMIT],
                "semantic": semantic,
            }
        )

    large_files: list[dict[str, Any]] = []
    for index, (size, _seq, path, mtime, drive_id) in enumerate(sorted(large_heap, reverse=True), 1):
        large_files.append(
            {
                "id": f"FILE-{index:04d}",
                "drive": drive_id,
                "path": path,
                "name": os.path.basename(path),
                "size_bytes": size,
                "size_gb": round(size / 1024**3, 3),
                "last_write_time": _iso(mtime),
                "semantic": semantics.explain(path, kind="file"),
            }
        )

    extension_stats: list[dict[str, Any]] = []
    drive_order = list(dict.fromkeys(row["drive"] for row in drive_summaries))
    for drive in drive_order:
        rows = [
            (size_count[1], extension, size_count[0])
            for (drive_id, extension), size_count in extension_totals.items()
            if drive_id == drive
        ]
        for size, extension, count in sorted(rows, reverse=True)[:30]:
            extension_stats.append(
                {
                    "drive": drive,
                    "extension": extension,
                    "count": count,
                    "size_bytes": size,
                    "size_gb": round(size / 1024**3, 3),
                }
            )

    scanned_directory_count = sum(1 for item in records.values() if item.depth > 0)
    report = {
        "schema_version": 1,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "read_only_scan": True,
        "notes": [
            "目录大小为表观文件大小；硬链接、压缩和稀疏文件可能使目录合计大于卷实际占用。",
            "扫描跳过符号链接和重解析点，避免循环或越过盘符边界。",
            "size_complete=false 表示存在权限不足或读取失败，该目录大小可能未完整统计。",
            "目录页展示主要目录：一级目录始终保留，其余目录按大小、深度和行数上限筛选。",
        ],
        "directory_display": {
            "mode": "major-directories",
            "minimum_folder_mb": round(minimum_folder_bytes / 1024**2),
            "max_folder_depth": max_depth,
            "configured_row_limit": directory_row_limit,
            "effective_row_limit": effective_row_limit,
            "scanned_directory_count": scanned_directory_count,
            "displayed_directory_count": len(directories),
            "omitted_directory_count": max(0, scanned_directory_count - len(directories)),
            "top_level_always_included": True,
        },
        "drive_summaries": drive_summaries,
        "scan_stats": scan_stats,
        "directories": directories,
        "large_files": large_files,
        "extension_stats": extension_stats,
        "warnings": warnings,
    }
    emit({"stage": "complete", "directory_rows": len(directories), "large_file_rows": len(large_files)})
    return report, records
