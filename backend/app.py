"""Application state and safe API operations for Disk Sense Studio."""

from __future__ import annotations

import copy
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .ai_client import AIModelClient
from .ai_credentials import AICredentialError, WindowsCredentialStore
from .ai_providers import AIProviderConfigError, normalize_ai_settings, provider_spec
from .planner import PlanStore, build_suggestions
from .scanner import DirStat, scan_storage
from .semantics import SemanticEngine
from .version import VERSION


JOB_ID_RE = re.compile(r"^scan-[0-9]{8}-[0-9]{6}-[a-f0-9]{8}$")


def read_json_object(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"JSON 顶层必须是对象：{path.name}")
    return payload


def atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def _volume_name(root: str) -> str:
    if os.name != "nt":
        return Path(root).name or root
    try:
        buffer = ctypes.create_unicode_buffer(261)
        ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), buffer, len(buffer), None, None, None, None, 0
        )
        return buffer.value.strip()
    except (AttributeError, OSError):
        return ""


def process_is_elevated() -> bool:
    """Return whether Windows granted this process an elevated administrator token.

    File-changing operations are deliberately disabled when elevated.  Panshi
    does not need administrator rights, and keeping an elevated local web
    process able to replay writable manifests would unnecessarily widen impact.
    Detection failures on Windows therefore fail closed.
    """

    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return True


def semantic_coverage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    recognized = [row for row in rows if dict(row.get("semantic", {})).get("rule_id") != "unknown"]
    top_level = [row for row in rows if int(row.get("depth", 0)) == 1]
    top_recognized = [row for row in top_level if dict(row.get("semantic", {})).get("rule_id") != "unknown"]
    top_bytes = sum(int(row.get("size_bytes", 0)) for row in top_level)
    top_recognized_bytes = sum(int(row.get("size_bytes", 0)) for row in top_recognized)
    return {
        "directory_rows": len(rows),
        "recognized_rows": len(recognized),
        "unknown_rows": len(rows) - len(recognized),
        "recognized_percent": round(len(recognized) / len(rows) * 100, 2) if rows else 100.0,
        "top_level_rows": len(top_level),
        "top_level_recognized_rows": len(top_recognized),
        "top_level_recognized_percent": round(len(top_recognized) / len(top_level) * 100, 2)
        if top_level
        else 100.0,
        "top_level_recognized_bytes": top_recognized_bytes,
        "top_level_space_coverage_percent": round(top_recognized_bytes / top_bytes * 100, 2)
        if top_bytes
        else 100.0,
        "note": "一级目录互不重叠，可用于空间覆盖率；全部目录行存在父子重叠，只统计识别条数。",
    }


def system_drive_entries() -> list[dict[str, Any]]:
    """Enumerate local Windows volumes without accepting arbitrary browser paths."""

    roots: list[str] = []
    if os.name == "nt":
        try:
            mask = int(ctypes.windll.kernel32.GetLogicalDrives())
        except (AttributeError, OSError):
            mask = 0
        for index in range(26):
            if mask & (1 << index):
                root = f"{chr(65 + index)}:\\"
                try:
                    drive_type = int(ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)))
                except (AttributeError, OSError):
                    drive_type = 0
                if drive_type in {2, 3}:  # removable or fixed
                    roots.append(root)
    if not roots:
        for drive in ("C:\\", "D:\\", "E:\\"):
            if os.path.isdir(drive):
                roots.append(drive)

    rows: list[dict[str, Any]] = []
    for root in roots:
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        drive_id = os.path.splitdrive(root)[0].upper() or root
        rows.append(
            {
                "id": drive_id.rstrip(":") or drive_id,
                "drive": drive_id,
                "root": root,
                "label": _volume_name(root) or "本地磁盘",
                "total_bytes": int(usage.total),
                "used_bytes": int(usage.used),
                "free_bytes": int(usage.free),
                "total_gb": round(usage.total / 1024**3, 2),
                "used_gb": round(usage.used / 1024**3, 2),
                "free_gb": round(usage.free / 1024**3, 2),
                "free_percent": round(usage.free / usage.total * 100, 2) if usage.total else 0.0,
            }
        )
    return rows


class DiskSenseApplication:
    """Owns configuration, scan jobs and server-generated cleanup capabilities."""

    def __init__(
        self,
        project_root: Path,
        drive_provider: Callable[[], list[dict[str, Any]]] | None = None,
    ) -> None:
        self.project_root = project_root.resolve()
        self.config_root = self.project_root / "data"
        self.runtime_root = self.config_root / "runtime"
        self.settings = read_json_object(self.config_root / "settings.json")
        self._validate_config_shapes()
        self.settings["ai"] = self._load_ai_settings()
        self.semantics = SemanticEngine(
            self.config_root / "knowledge_base.json",
            self.config_root / "user_labels.json",
        )
        self.ai = self._build_ai_client(dict(self.settings.get("ai", {})))
        self._process_elevated = process_is_elevated()
        self._cleanup_settings = dict(self.settings.get("cleanup", {}))
        if self._process_elevated:
            self._cleanup_settings["execution_enabled"] = False
        self.plans = PlanStore(self.runtime_root, self._cleanup_settings)
        self.csrf_token = secrets.token_urlsafe(32)
        self._drive_provider = drive_provider or system_drive_entries
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._latest_report: dict[str, Any] | None = None
        self._latest_report_is_current_session = False
        self._latest_records: dict[str, DirStat] = {}
        self._latest_report_path = self.runtime_root / "reports" / "latest.json"
        self._load_latest_report()

    def _load_ai_settings(self) -> dict[str, Any]:
        defaults = dict(self.settings.get("ai", {}))
        runtime_path = self.runtime_root / "ai-settings.json"
        merged = dict(defaults)
        if runtime_path.is_file():
            try:
                runtime = read_json_object(runtime_path)
                for key in ("enabled", "provider", "base_url", "model", "timeout_seconds"):
                    if key in runtime:
                        merged[key] = runtime[key]
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
                pass
        try:
            return normalize_ai_settings(merged)
        except AIProviderConfigError:
            return normalize_ai_settings(defaults)

    def _credential_store(self, settings: dict[str, Any]) -> WindowsCredentialStore:
        spec = provider_spec(str(settings.get("provider", "deepseek")))
        base_url = str(settings.get("base_url", spec.default_base_url)).rstrip("/")
        slot = spec.id
        if not spec.default_base_url or base_url != spec.default_base_url.rstrip("/"):
            # Preserve legacy provider-only slots only for each built-in default URL.
            # Custom and overridden endpoints remain isolated by their normalized URL.
            digest = hashlib.sha256(base_url.encode("utf-8")).hexdigest()[:12]
            slot = f"{spec.id}-{digest}"
        return WindowsCredentialStore(self.runtime_root / "credentials" / f"{slot}.bin")

    def _build_ai_client(self, settings: dict[str, Any]) -> AIModelClient:
        return AIModelClient(
            settings,
            self.runtime_root / "ai-cache.json",
            self._credential_store(settings),
        )

    def _validate_config_shapes(self) -> None:
        required_objects = ("scan", "ai", "cleanup")
        for key in required_objects:
            if not isinstance(self.settings.get(key), dict):
                raise ValueError(f"settings.json 的 {key} 必须是对象。")
        if not isinstance(self.settings.get("default_drives", []), list):
            raise ValueError("settings.json 的 default_drives 必须是数组。")
        for filename in ("knowledge_base.json", "user_labels.json"):
            payload = read_json_object(self.config_root / filename)
            if not isinstance(payload.get("rules", []), list):
                raise ValueError(f"{filename} 的 rules 必须是数组。")

    def _load_latest_report(self) -> None:
        if not self._latest_report_path.is_file():
            return
        try:
            payload = read_json_object(self._latest_report_path)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            return
        if isinstance(payload.get("directories", []), list) and isinstance(payload.get("suggestions", []), list):
            payload["execution_context"] = {
                "current_session": False,
                "preview_allowed": False,
                "reason": "这是上次运行留下的历史报告；重新扫描后才能生成可执行 Preview。",
            }
            self._latest_report = payload

    def drives(self) -> list[dict[str, Any]]:
        rows = self._drive_provider()
        return [dict(row) for row in rows if isinstance(row, dict) and row.get("id") and row.get("root")]

    def public_config(self) -> dict[str, Any]:
        cleanup = dict(self._cleanup_settings)
        return {
            "schema_version": 1,
            "product": {"name": "盘识 Disk Sense", "tagline": "看懂空间，再决定清理。"},
            "language": "zh-CN",
            "csrf_token": self.csrf_token,
            "default_drives": list(self.settings.get("default_drives", [])),
            "scan": copy.deepcopy(self.settings.get("scan", {})),
            "ai": self.ai.public_status(),
            "cleanup": {
                "execution_enabled": bool(cleanup.get("execution_enabled", False)),
                "default_mode": str(cleanup.get("default_mode", "quarantine")),
                "max_execution_gb": float(cleanup.get("max_execution_gb", 5)),
                "minimum_execution_age_days": int(cleanup.get("minimum_execution_age_days", 7)),
                "preview_ttl_minutes": int(cleanup.get("preview_ttl_minutes", 30)),
                "elevated_process": self._process_elevated,
                "safety_note": (
                    "检测到管理员权限：盘识保持只读，隔离和恢复均已禁用。请以普通权限重新打开。"
                    if self._process_elevated
                    else "默认只分析和预览。隔离执行需在本地配置中显式开启，且不等于永久删除。"
                ),
            },
            "privacy": {
                "local_first": True,
                "ai_default_off": True,
                "ai_payload": ["目录末级名称", "大小区间", "文件数区间", "扩展名比例", "结构标记"],
                "never_sent": ["完整路径", "文件名列表", "文件内容", "API Key"],
            },
        }

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "service": "disk-sense-studio",
            "version": VERSION,
            "time": datetime.now().astimezone().isoformat(timespec="seconds"),
            "latest_report_available": self._latest_report is not None,
        }

    def start_scan(self, drive_ids: list[str]) -> dict[str, Any]:
        if not isinstance(drive_ids, list) or not drive_ids:
            raise ValueError("至少选择一个盘符。")
        entries = {str(row["id"]).upper(): row for row in self.drives()}
        requested = []
        seen: set[str] = set()
        for raw in drive_ids[:8]:
            key = str(raw).strip().upper().rstrip(":")
            if key in seen:
                continue
            if key not in entries:
                raise ValueError(f"盘符 {raw} 不在本机可扫描列表中。")
            requested.append(str(entries[key]["root"]))
            seen.add(key)
        if not requested:
            raise ValueError("没有可扫描盘符。")

        with self._lock:
            if any(job.get("status") in {"queued", "running"} for job in self._jobs.values()):
                raise ValueError("已有扫描正在进行，请等待完成。")
            job_id = "scan-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)
            self._jobs[job_id] = {
                "job_id": job_id,
                "status": "queued",
                "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "selected_drives": sorted(seen),
                "progress": {"stage": "queued", "message": "已加入扫描队列"},
                "error": None,
                "report_id": None,
            }

        thread = threading.Thread(
            target=self._scan_worker,
            args=(job_id, requested),
            daemon=True,
            name=f"DiskSense-{job_id}",
        )
        thread.start()
        return self.job(job_id)

    def _scan_worker(self, job_id: str, roots: list[str]) -> None:
        def progress(event: dict[str, Any]) -> None:
            with self._lock:
                if job_id in self._jobs:
                    self._jobs[job_id]["progress"] = copy.deepcopy(event)

        with self._lock:
            self._jobs[job_id]["status"] = "running"
            self._jobs[job_id]["started_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
        try:
            scan_started = time.perf_counter()
            report, records = scan_storage(
                roots,
                dict(self.settings.get("scan", {})),
                self.semantics,
                progress=progress,
            )
            scan_wall_seconds = round(time.perf_counter() - scan_started, 2)
            suggestions = build_suggestions(records, report, self.semantics)
            report_id = "report-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
            report["report_id"] = report_id
            report["job_id"] = job_id
            report["suggestions"] = suggestions
            report["execution_context"] = {
                "current_session": True,
                "preview_allowed": True,
                "reason": "报告由当前运行实例生成；Preview 仍会重新检查目录状态。",
            }
            report["semantic_coverage"] = semantic_coverage(list(report.get("directories", [])))
            total_files = sum(int(row.get("scanned_files", 0)) for row in report.get("scan_stats", []))
            report["performance"] = {
                "wall_elapsed_seconds": scan_wall_seconds,
                "scanned_files": total_files,
                "files_per_second": round(total_files / scan_wall_seconds, 1) if scan_wall_seconds else 0.0,
            }
            report["summary"] = {
                "directory_count": len(report.get("directories", [])),
                "large_file_count": len(report.get("large_files", [])),
                "suggestion_count": len(suggestions),
                "low_risk_suggestion_bytes": sum(
                    int(row.get("size_bytes", 0))
                    for row in suggestions
                    if row.get("risk") == "Low" and row.get("executable")
                ),
                "unknown_directory_count": sum(
                    1
                    for row in report.get("directories", [])
                    if dict(row.get("semantic", {})).get("rule_id") == "unknown"
                ),
            }
            report_path = self.runtime_root / "reports" / f"{report_id}.json"
            atomic_json(report_path, report)
            atomic_json(self._latest_report_path, report)
            with self._lock:
                self._latest_report = report
                self._latest_report_is_current_session = True
                # Suggestions are already materialized in the report; keeping hundreds of
                # thousands of DirStat objects would waste RAM after a completed scan.
                self._latest_records = {}
                self._jobs[job_id].update(
                    {
                        "status": "completed",
                        "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                        "progress": {"stage": "complete", "message": "扫描完成"},
                        "report_id": report_id,
                    }
                )
        except Exception as exc:  # keep the server alive and return a bounded message
            with self._lock:
                self._jobs[job_id].update(
                    {
                        "status": "failed",
                        "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                        "error": f"{type(exc).__name__}: {str(exc)[:500]}",
                        "progress": {"stage": "failed", "message": "扫描失败"},
                    }
                )

    def job(self, job_id: str) -> dict[str, Any]:
        if not JOB_ID_RE.fullmatch(job_id):
            raise ValueError("扫描任务编号格式无效。")
        with self._lock:
            if job_id not in self._jobs:
                raise FileNotFoundError("找不到扫描任务。")
            return copy.deepcopy(self._jobs[job_id])

    def latest_report(self) -> dict[str, Any] | None:
        with self._lock:
            return copy.deepcopy(self._latest_report)

    def ai_update_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("AI 设置必须是对象。")
        if "enabled" in payload and not isinstance(payload.get("enabled"), bool):
            raise ValueError("enabled 必须是布尔值。")
        api_key = payload.get("api_key")
        if api_key is not None and not isinstance(api_key, str):
            raise ValueError("API Key 必须是文本。")
        clear_api_key = payload.get("clear_api_key", False)
        if not isinstance(clear_api_key, bool):
            raise ValueError("clear_api_key 必须是布尔值。")
        if clear_api_key and str(api_key or "").strip():
            raise ValueError("不能同时保存和移除 API Key。")

        safe_payload = {
            key: payload[key]
            for key in ("enabled", "provider", "base_url", "model", "timeout_seconds")
            if key in payload
        }
        with self._lock:
            try:
                updated = normalize_ai_settings(safe_payload, dict(self.ai.settings))
            except AIProviderConfigError as exc:
                raise ValueError(str(exc)) from exc
            store = self._credential_store(updated)
            try:
                if clear_api_key:
                    store.clear()
                elif str(api_key or "").strip():
                    store.save(str(api_key))
            except AICredentialError as exc:
                raise ValueError(str(exc)) from exc

            runtime_settings = {
                "schema_version": 1,
                "enabled": bool(updated["enabled"]),
                "provider": updated["provider"],
                "base_url": updated["base_url"],
                "model": updated["model"],
                "timeout_seconds": int(updated["timeout_seconds"]),
            }
            atomic_json(self.runtime_root / "ai-settings.json", runtime_settings)
            self.settings["ai"] = updated
            self.ai = self._build_ai_client(updated)
            status = self.ai.public_status()
        return {
            "ok": True,
            "message": "AI 大模型设置已保存。",
            "ai": status,
        }

    def ai_explain(self, directory_id: str, consent: bool) -> dict[str, Any]:
        if consent is not True:
            raise PermissionError("使用 AI 大模型前需要确认最小化发送隐私说明。")
        report = self.latest_report()
        if not report:
            raise ValueError("请先完成一次扫描。")
        rows = {str(row.get("id")): row for row in report.get("directories", [])}
        if directory_id not in rows:
            raise ValueError("目录编号不存在或已失效。")
        row = rows[directory_id]
        current = dict(row.get("semantic", {}))
        if not bool(current.get("ai_eligible", False)):
            raise ValueError("该目录已有较可靠的本地解释，无需发送给 AI 大模型。")
        stats = {
            "size_bucket": str(row.get("size_bucket", "unknown")),
            "file_count_bucket": str(row.get("file_count_bucket", "unknown")),
            "top_extensions": list(row.get("top_extensions", []))[:8],
            "child_markers": list(row.get("child_markers", []))[:12],
        }
        result = self.ai.explain(str(row.get("path", row.get("name", "unknown"))), stats, force=True)
        # AI is explanation-only and can never authorize execution.
        result["risk"] = "High"
        result["ai_eligible"] = False
        result["execution_eligible"] = False
        return {"directory_id": directory_id, "result": result}

    def ai_list_models(self) -> dict[str, Any]:
        with self._lock:
            client = self.ai
        return client.list_models()

    def ai_test(self, consent: bool) -> dict[str, Any]:
        if consent is not True:
            raise PermissionError("测试 AI 大模型前需要确认最小化发送隐私说明。")
        result = self.ai.explain(
            "legacy_media_cache_blob",
            {
                "size_bucket": "1-10GB",
                "file_count_bucket": "1k-10k",
                "top_extensions": [
                    {"extension": ".tmp", "percent": 72.0},
                    {"extension": ".jpg", "percent": 18.0},
                ],
                "child_markers": ["segments", "thumbs"],
            },
            force=True,
            use_cache=False,
        )
        result["risk"] = "High"
        result["execution_eligible"] = False
        return {"ok": True, "sample": "虚构目录", "result": result}

    def cleanup_preview(self, selected_ids: list[str]) -> dict[str, Any]:
        if not isinstance(selected_ids, list) or len(selected_ids) > 100:
            raise ValueError("selected_ids 必须是最多 100 项的数组。")
        report = self.latest_report()
        if not report:
            raise ValueError("请先完成一次扫描。")
        if not self._latest_report_is_current_session:
            raise ValueError("历史报告只能查看；请在本次启动后重新扫描，再生成清理 Preview。")
        return self.plans.build_preview(
            [str(item) for item in selected_ids],
            list(report.get("suggestions", [])),
            report_id=str(report.get("report_id", "")),
            report_generated_at=str(report.get("generated_at", "")),
        )

    def cleanup_execute(self, preview_id: str, confirmation_phrase: str) -> dict[str, Any]:
        if self._process_elevated:
            raise PermissionError("检测到管理员权限；为避免扩大文件操作范围，盘识已禁用隔离执行。")
        return self.plans.execute(str(preview_id), str(confirmation_phrase))

    def cleanup_rollback(self, execution_id: str) -> dict[str, Any]:
        if self._process_elevated:
            raise PermissionError("检测到管理员权限；为避免扩大文件操作范围，盘识已禁用恢复操作。")
        return self.plans.rollback(str(execution_id))

    def history(self) -> list[dict[str, Any]]:
        return self.plans.execution_history(limit=100)
