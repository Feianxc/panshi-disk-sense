"""Build safe cleanup advice, preview plans, quarantine execution and rollback."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import secrets
import shutil
import stat as stat_module
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .manifest_security import ManifestIntegrityError, ManifestKeyError, ManifestSecurity
from .scanner import DirStat, _is_reparse
from .semantics import SemanticEngine


CACHE_NAMES = {
    "cache",
    "code cache",
    "gpucache",
    "cachestorage",
    "shadercache",
    "grshadercache",
    "graphitedawncache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "dxcache",
    "glcache",
}

# The planner deliberately uses a smaller, auditable vocabulary than the
# semantic engine.  A directory can be correctly described as a cache without
# automatically becoming an execution target.
ACTION_NAMES = {
    "system_managed": "用 Windows 官方入口清理",
    "app_managed": "在所属应用内清理",
    "uninstall": "通过系统卸载",
    "manual_review": "人工核对后处理",
    "quarantine_contents": "隔离目录内容（可回滚）",
}

CACHE_KIND_NAMES = {
    "cache": "资源缓存",
    "code cache": "脚本编译缓存",
    "gpucache": "图形加速缓存",
    "cachestorage": "离线网页缓存",
    "shadercache": "着色器缓存",
    "grshadercache": "图形着色器缓存",
    "graphitedawncache": "WebGPU 图形缓存",
    "dawngraphitecache": "WebGPU 图形缓存",
    "dawnwebgpucache": "WebGPU 着色器缓存",
    "dxcache": "DirectX 着色器缓存",
    "glcache": "OpenGL 着色器缓存",
}

DYNAMIC_CACHE_MIN_BYTES = 1 * 1024**2
DYNAMIC_CACHE_LIMIT = 120
MINIMUM_EXECUTION_AGE_DAYS = 7

LOCAL_POLICY_AUTHORITY = "local-policy"
LOCAL_EXECUTION_RULE_IDS = frozenset({"browser-cache", "nvidia-cache", "user-temp"})
EXECUTION_POLICY_IDS = frozenset(
    {
        "local.user-temp.v1",
        "local.nvidia-dxcache.v1",
        "local.nvidia-glcache.v1",
        "local.amd-dxcache.v1",
        "local.amd-glcache.v1",
        "local.amd-vkcache.v1",
        "local.directx-shader-cache.v1",
        "local.crash-dumps.v1",
        "local.node-gyp-cache.v1",
        "local.dynamic-app-cache.v1",
    }
)
SAFETY_RECEIPT_CHECKS: tuple[tuple[str, str], ...] = (
    ("authority.local-policy", "授权来自本地清理策略"),
    ("risk.low", "风险等级为低"),
    ("action.quarantine-only", "动作仅限可回滚隔离"),
    ("path.not-hard-protected", "路径未命中硬保护区"),
    ("age.minimum-passed", "近期内容保护已通过"),
    ("path.no-reparse", "目录树无重解析点"),
    ("source.snapshot-bound", "来源状态快照已绑定"),
)

SENSITIVE_FILE_REASONS: tuple[tuple[str, frozenset[str]], ...] = (
    (
        "个人文档或媒体文件保护，已跳过。",
        frozenset(
            {
                ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf",
                ".odt", ".ods", ".odp", ".txt", ".md", ".csv",
                ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".raw",
                ".mp3", ".wav", ".flac", ".aac", ".m4a", ".mp4", ".mkv", ".avi", ".mov",
            }
        ),
    ),
    (
        "设计、CAD 或工程文件保护，已跳过。",
        frozenset(
            {
                ".psd", ".ai", ".indd", ".xd", ".fig", ".sketch", ".blend", ".max",
                ".ma", ".mb", ".dwg", ".dxf", ".dwt", ".step", ".stp", ".iges", ".igs",
                ".stl", ".obj", ".fbx", ".3ds", ".skp", ".sldprt", ".sldasm", ".ipt",
                ".iam", ".rvt", ".ifc", ".prproj", ".aep", ".kicad_sch", ".kicad_pcb",
            }
        ),
    ),
    (
        "数据库或密钥文件保护，已跳过。",
        frozenset(
            {
                ".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".sql", ".dump",
                ".key", ".pem", ".pfx", ".p12", ".kdbx", ".keystore", ".cer", ".crt",
            }
        ),
    ),
    (
        "脚本或可执行文件保护，已跳过。",
        frozenset(
            {
                ".exe", ".com", ".msi", ".msix", ".appx", ".dll", ".sys", ".drv", ".cpl",
                ".scr", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js",
                ".jse", ".wsf", ".hta", ".reg", ".sh", ".bash", ".zsh", ".fish", ".py",
                ".pyw", ".rb", ".pl", ".php", ".jar",
            }
        ),
    ),
    (
        "存档、备份或压缩包保护，已跳过。",
        frozenset(
            {
                ".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".tbz",
                ".iso", ".cab", ".bak", ".backup", ".old", ".orig", ".save", ".sav",
                ".world", ".vhd", ".vhdx", ".wim", ".esd",
            }
        ),
    ),
)

SENSITIVE_CREDENTIAL_NAMES = frozenset(
    {
        ".env", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "credentials",
        "credentials.json", "secrets.json",
    }
)

SENSITIVE_DIRECTORY_MARKERS = frozenset(
    {
        "archive", "archives", "backup", "backups", "document", "documents", "profile", "profiles",
        "project", "projects", "save", "saved", "savegame", "savegames", "saves", "userdata",
        "userfiles", "workspace", "workspaces", "world", "worlds", "备份", "存档", "工程", "文档",
        "工作区", "项目",
    }
)

SENSITIVE_DIRECTORY_REASON = "疑似存档、备份或个人数据目录保护，已跳过。"
SENSITIVE_CREDENTIAL_REASON = "数据库或密钥文件保护，已跳过。"


def _execution_age_blocked(stat: DirStat, now: float | None = None) -> bool:
    """Fail closed when a directory is incomplete, undated, or recently changed."""

    if stat.incomplete or stat.latest_mtime <= 0:
        return True
    reference = time.time() if now is None else now
    return reference - stat.latest_mtime < MINIMUM_EXECUTION_AGE_DAYS * 24 * 60 * 60


def _apply_age_guard(policy: dict[str, Any], stat: DirStat) -> dict[str, Any]:
    guarded = dict(policy)
    if not bool(guarded.get("executable")) or not _execution_age_blocked(stat):
        return guarded
    guarded.update(
        {
            "risk": "Medium",
            "action": "manual_review",
            "executable": False,
            "instructions": (
                f"目录最近 {MINIMUM_EXECUTION_AGE_DAYS} 天内有变化、时间未知或扫描不完整；"
                "为避免移动正在使用的文件，本次仅提示，不允许盘识执行。"
            ),
        }
    )
    return guarded


def _path_tokens(path: str) -> list[str]:
    _drive, tail = os.path.splitdrive(os.path.normpath(path))
    return [token.casefold() for token in tail.replace("/", "\\").split("\\") if token]


def _sensitive_file_reason(file_path: str, source_root: str) -> str | None:
    """Return a stable skip reason for user-owned or executable file types."""

    try:
        relative = os.path.relpath(os.path.abspath(file_path), os.path.abspath(source_root))
    except ValueError:
        return "文件路径超出候选目录，已跳过。"
    if relative == os.pardir or relative.startswith(os.pardir + os.sep) or os.path.isabs(relative):
        return "文件路径超出候选目录，已跳过。"

    parts = [part for part in relative.replace("\\", "/").split("/") if part]
    for part in parts[:-1]:
        marker = "".join(character for character in part.casefold() if character.isalnum())
        if marker in SENSITIVE_DIRECTORY_MARKERS:
            return SENSITIVE_DIRECTORY_REASON

    filename = os.path.basename(file_path).casefold()
    if filename in SENSITIVE_CREDENTIAL_NAMES or filename.startswith(".env."):
        return SENSITIVE_CREDENTIAL_REASON
    extension = os.path.splitext(filename)[1]
    for reason, extensions in SENSITIVE_FILE_REASONS:
        if extension in extensions:
            return reason
    return None


def _is_codex_core(path: str) -> bool:
    tokens = _path_tokens(path)
    if ".codex" in tokens:
        return True
    lower = _norm(path).replace("/", "\\").casefold()
    return any(
        marker in lower
        for marker in (
            "\\codex\\sessions",
            "\\codex\\archived_sessions",
            "\\codex\\sqlite-app",
            "\\codex\\state_5.sqlite",
        )
    )


def _is_wechat_store(path: str) -> bool:
    tokens = _path_tokens(path)
    return any(token in {"xwechat_files", "wechat files", "微信文件"} for token in tokens) or any(
        token in {"xwechat", "wechat"} for token in tokens
    )


def _is_hard_protected(path: str) -> bool:
    """Return True for locations that must never become an automatic action."""

    normalized = _norm(path)
    tokens = _path_tokens(normalized)
    fixed_roots = [
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"C:\Recovery",
        str(Path.home() / "Documents"),
        str(Path.home() / "Desktop"),
        str(Path.home() / "OneDrive"),
    ]
    if any(_is_under(normalized, root) for root in fixed_roots):
        return True
    if any(token in {"recovery", "winsxs"} for token in tokens):
        return True
    if "windows" in tokens and "installer" in tokens:
        return True
    if any(token in {"program files", "program files (x86)", "programdata"} for token in tokens):
        return True
    if any(token in {".git", "work", "workspace", "projects", "project", "工作", "工作区", "项目"} for token in tokens):
        return True
    return _is_codex_core(normalized) or _is_wechat_store(normalized)


def _owner_name(path: str) -> str:
    """Derive a readable owner from path context without using an AI service."""

    lower = _norm(path).replace("/", "\\").casefold()
    owners = [
        (("\\microsoft\\edge\\",), "Microsoft Edge"),
        (("\\google\\chrome\\",), "Google Chrome"),
        (("\\bravesoftware\\brave-browser\\",), "Brave 浏览器"),
        (("\\mozilla\\firefox\\",), "Firefox"),
        (("\\quark\\",), "夸克浏览器"),
        (("\\dingtalk", "\\dingtalk\\"), "钉钉"),
        (("\\larkshell\\", "\\feishu\\"), "飞书"),
        (("\\tencent\\xwechat\\", "\\wechat\\"), "微信"),
        (("\\tencent\\wegame\\",), "WeGame"),
        (("\\yuque-desktop\\",), "语雀"),
        (("\\baidunetdisk\\",), "百度网盘"),
        (("\\steam\\",), "Steam"),
        (("\\autodesk\\", "\\autocad "), "Autodesk / AutoCAD"),
        (("\\microsoft\\office\\",), "Microsoft Office"),
        (("\\officeplus\\",), "OfficePLUS"),
        (("\\openai.codex_", "\\codex\\web\\"), "Codex"),
        (("\\cursor\\",), "Cursor"),
        (("\\xyz.chatboxapp.app\\",), "Chatbox"),
        (("\\mihoyo\\",), "米哈游启动器或游戏"),
    ]
    for markers, label in owners:
        if any(marker in lower for marker in markers):
            return label

    local_roots = [
        os.path.join(str(Path.home()), "AppData", "Local"),
        os.path.join(str(Path.home()), "AppData", "Roaming"),
    ]
    for root in local_roots:
        if not _is_under(path, root):
            continue
        try:
            parts = [part for part in os.path.relpath(path, root).replace("/", "\\").split("\\") if part]
        except ValueError:
            break
        if not parts:
            break
        if parts[0].casefold() == "packages" and len(parts) > 1:
            return parts[1].split("_")[0] or "Microsoft Store 应用"
        return parts[0]
    return "所属应用"


def _local_authorization_fields_valid(row: dict[str, Any]) -> bool:
    return (
        row.get("authorization_source") == LOCAL_POLICY_AUTHORITY
        and str(row.get("policy_id", "")) in EXECUTION_POLICY_IDS
        and row.get("ai_involved") is False
    )


def _execution_policy_authorized(row: dict[str, Any]) -> bool:
    return (
        row.get("executable") is True
        and str(row.get("risk", "")) == "Low"
        and str(row.get("action", "")) == "quarantine_contents"
        and _local_authorization_fields_valid(row)
        and not _is_hard_protected(str(row.get("path", "")))
    )


def _build_safety_receipt(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "authority": LOCAL_POLICY_AUTHORITY,
        "policy_id": str(row["policy_id"]),
        "ai_involved": False,
        "checks": [
            {"id": check_id, "passed": True, "label": label}
            for check_id, label in SAFETY_RECEIPT_CHECKS
        ],
    }


def _safety_receipt_valid(row: dict[str, Any]) -> bool:
    receipt = row.get("safety_receipt")
    if not isinstance(receipt, dict):
        return False
    if (
        receipt.get("authority") != LOCAL_POLICY_AUTHORITY
        or receipt.get("policy_id") != row.get("policy_id")
        or receipt.get("ai_involved") is not False
    ):
        return False
    checks = receipt.get("checks")
    if not isinstance(checks, list) or len(checks) != len(SAFETY_RECEIPT_CHECKS):
        return False
    expected = dict(SAFETY_RECEIPT_CHECKS)
    observed: dict[str, dict[str, Any]] = {}
    for check in checks:
        if not isinstance(check, dict) or not isinstance(check.get("id"), str):
            return False
        observed[str(check["id"])] = check
    if set(observed) != set(expected):
        return False
    return all(
        observed[check_id].get("passed") is True
        and observed[check_id].get("label") == label
        for check_id, label in SAFETY_RECEIPT_CHECKS
    )


def _dynamic_semantic_authorized(semantic: dict[str, Any]) -> bool:
    return (
        str(semantic.get("rule_id", "")) in LOCAL_EXECUTION_RULE_IDS
        and str(semantic.get("risk", "")) in {"Low", "Medium"}
        and semantic.get("ai_involved", False) is False
    )


def _decorate_suggestion(row: dict[str, Any]) -> dict[str, Any]:
    """Keep risk, execution permission and reclaim estimate independent."""

    action = str(row.get("action", "manual_review"))
    risk = str(row.get("risk", "High"))
    executable = (
        row.get("executable") is True
        and risk == "Low"
        and action == "quarantine_contents"
        and _local_authorization_fields_valid(row)
        and not _is_hard_protected(str(row.get("path", "")))
    )
    size = max(0, int(row.get("size_bytes", 0)))
    estimate_allowed = action != "manual_review"
    estimated = size if estimate_allowed else 0
    row.update(
        {
            "risk": risk,
            "action": action,
            "action_name": ACTION_NAMES.get(action, "人工核对后处理"),
            "executable": executable,
            "execution_scope": "盘识可执行" if executable else "仅提供建议，不由盘识执行",
            "estimated_reclaim_bytes": estimated,
            "estimated_reclaim_gb": round(estimated / 1024**3, 3),
            "estimate_basis": (
                "目录当前占用上限；占用中的文件、应用重建缓存等会使实际值更低"
                if estimate_allowed
                else "尚未确认内容可清理，因此不计算预计释放空间"
            ),
            "estimate_confidence": "medium" if estimate_allowed else "none",
            "permanent_release_bytes": 0,
        }
    )
    row.pop("safety_receipt", None)
    if not executable:
        row.pop("authorization_source", None)
        row.pop("policy_id", None)
        row.pop("ai_involved", None)
    return row


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)).rstrip("\\/")


def _is_under(path: str, parent: str) -> bool:
    candidate, root = _norm(path), _norm(parent)
    return candidate == root or candidate.startswith(root + os.sep)


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def _mtime_ns(file_stat: os.stat_result) -> int:
    return int(getattr(file_stat, "st_mtime_ns", int(file_stat.st_mtime * 1_000_000_000)))


def _identity_record(path: str, relative_path: str) -> dict[str, Any]:
    """Return the stable local identity fields used by Preview and the WAL."""

    file_stat = os.stat(path, follow_symlinks=False)
    mode = int(file_stat.st_mode)
    if stat_module.S_ISDIR(mode):
        entry_type = "directory"
    elif stat_module.S_ISREG(mode):
        entry_type = "file"
    else:
        entry_type = "other"
    return {
        "relative_path": relative_path.replace("\\", "/"),
        "st_dev": int(file_stat.st_dev),
        "st_ino": int(file_stat.st_ino),
        "size_bytes": max(0, int(file_stat.st_size)),
        "mtime_ns": _mtime_ns(file_stat),
        "type": entry_type,
    }


def _identity_without_relative(identity: dict[str, Any]) -> dict[str, Any]:
    return {
        key: identity.get(key)
        for key in ("st_dev", "st_ino", "size_bytes", "mtime_ns", "type")
    }


def _sha256_file(path: str, expected_identity: dict[str, Any] | None = None) -> str:
    """Hash one regular file and reject identity changes during the read."""

    relative = str((expected_identity or {}).get("relative_path", ""))
    before = _identity_record(path, relative)
    if before["type"] != "file" or _is_reparse(path):
        raise OSError("目标不是普通文件或已变为重解析点。")
    if (
        expected_identity is not None
        and _identity_without_relative(before) != _identity_without_relative(expected_identity)
    ):
        raise OSError("文件身份已发生变化。")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    after = _identity_record(path, relative)
    if _identity_without_relative(after) != _identity_without_relative(before):
        raise OSError("文件在内容校验期间发生变化。")
    return digest.hexdigest()


def _path_lexists(path: str | Path) -> bool:
    return os.path.lexists(os.fspath(path))


def _path_chain_is_safe(path: str | Path, root: str | Path) -> bool:
    """Reject lexical escapes and reparse points anywhere below ``root``."""

    candidate = Path(os.path.abspath(os.fspath(path)))
    boundary = Path(os.path.abspath(os.fspath(root)))
    if not _is_under(str(candidate), str(boundary)):
        return False
    try:
        relative = candidate.relative_to(boundary)
    except ValueError:
        return False
    current = boundary
    if not current.is_dir() or _is_reparse(str(current)):
        return False
    for index, part in enumerate(relative.parts):
        current = current / part
        if not _path_lexists(current):
            continue
        if _is_reparse(str(current)):
            return False
        if index < len(relative.parts) - 1 and not current.is_dir():
            return False
    return True


def _known_specs(home: str) -> list[dict[str, Any]]:
    local = os.path.join(home, "AppData", "Local")
    roaming = os.path.join(home, "AppData", "Roaming")
    return [
        {
            "name": "用户临时文件",
            "policy_id": "local.user-temp.v1",
            "path": os.path.join(local, "Temp"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭应用后隔离临时文件；占用项自动跳过。",
        },
        {
            "name": "Windows 临时文件",
            "path": r"C:\Windows\Temp",
            "risk": "Medium",
            "action": "system_managed",
            "instructions": "从 Windows“设置 → 系统 → 存储 → 临时文件”处理，不直接移动系统目录。",
        },
        {
            "name": "Windows 更新下载缓存",
            "path": r"C:\Windows\SoftwareDistribution\Download",
            "risk": "Medium",
            "action": "system_managed",
            "instructions": "完成更新并重启后，从 Windows“临时文件”入口处理。",
        },
        {
            "name": "Windows 传递优化缓存",
            "path": r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
            "risk": "Medium",
            "action": "system_managed",
            "instructions": "从 Windows“临时文件”入口处理，不直接删除服务目录。",
        },
        {
            "name": "Windows 旧版本文件",
            "path": r"C:\Windows.old",
            "risk": "High",
            "action": "system_managed",
            "instructions": "确认不再需要回退旧版本后，从 Windows“临时文件 → 以前的 Windows 安装”处理。",
        },
        {
            "name": "Windows 升级下载残留",
            "path": r"C:\$WINDOWS.~BT",
            "risk": "Medium",
            "action": "system_managed",
            "instructions": "确认系统升级完成并重启后，通过 Windows“临时文件”处理，不手工删除。",
        },
        {
            "name": "Windows 安装助手残留",
            "path": r"C:\$Windows.~WS",
            "risk": "Medium",
            "action": "system_managed",
            "instructions": "通过 Windows“临时文件”或磁盘清理处理，不直接改动目录。",
        },
        {
            "name": "Windows 网络临时缓存",
            "path": os.path.join(local, "Microsoft", "Windows", "INetCache"),
            "risk": "Medium",
            "action": "system_managed",
            "instructions": "优先从 Windows 存储设置或浏览器清理入口处理。",
        },
        {
            "name": "NVIDIA DXCache",
            "policy_id": "local.nvidia-dxcache.v1",
            "path": os.path.join(local, "NVIDIA", "DXCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏和图形应用后处理。",
        },
        {
            "name": "NVIDIA OpenGL 着色器缓存",
            "policy_id": "local.nvidia-glcache.v1",
            "path": os.path.join(local, "NVIDIA", "GLCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和图形应用后隔离；首次启动可能重新编译。",
        },
        {
            "name": "AMD DirectX 着色器缓存",
            "policy_id": "local.amd-dxcache.v1",
            "path": os.path.join(local, "AMD", "DxCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和 AMD 软件后隔离；首次启动可能重新编译。",
        },
        {
            "name": "AMD OpenGL 着色器缓存",
            "policy_id": "local.amd-glcache.v1",
            "path": os.path.join(local, "AMD", "GLCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和 AMD 软件后隔离；首次启动可能重新编译。",
        },
        {
            "name": "AMD Vulkan 着色器缓存",
            "policy_id": "local.amd-vkcache.v1",
            "path": os.path.join(local, "AMD", "VkCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和 AMD 软件后隔离；首次启动可能重新编译。",
        },
        {
            "name": "DirectX 着色器缓存",
            "policy_id": "local.directx-shader-cache.v1",
            "path": os.path.join(local, "D3DSCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏和图形应用后处理。",
        },
        {
            "name": "崩溃转储",
            "policy_id": "local.crash-dumps.v1",
            "path": os.path.join(local, "CrashDumps"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "不再排查崩溃时可处理。",
        },
        {
            "name": "node-gyp 编译头文件缓存",
            "policy_id": "local.node-gyp-cache.v1",
            "path": os.path.join(local, "node-gyp", "Cache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭 Node.js 构建任务后可隔离；下次原生模块构建可能重新下载。",
        },
        {
            "name": "pip Python 包下载缓存",
            "path": os.path.join(local, "pip", "Cache"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "建议运行“python -m pip cache purge”；离线安装需要时先保留。",
        },
        {
            "name": "npm 下载缓存（本地）",
            "path": os.path.join(local, "npm-cache"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "先运行“npm cache verify”；确认异常或需要回收空间时再用 npm 自身命令处理。",
        },
        {
            "name": "npm 下载缓存（漫游）",
            "path": os.path.join(roaming, "npm-cache"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "先运行“npm cache verify”；确认异常或需要回收空间时再用 npm 自身命令处理。",
        },
        {
            "name": "Conda 包缓存",
            "path": os.path.join(home, ".conda", "pkgs"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "使用“conda clean --packages --tarballs --dry-run”先预览；不要手工删除正在使用的环境。",
        },
        {
            "name": "Gradle 构建依赖缓存",
            "path": os.path.join(home, ".gradle", "caches"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "先停止 Gradle/IDE；删除后会重新下载依赖，离线项目应保留。",
        },
        {
            "name": "NuGet 全局包缓存",
            "path": os.path.join(home, ".nuget", "packages"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "建议使用“dotnet nuget locals all --clear”；离线构建需要时先保留。",
        },
        {
            "name": "Yarn 下载缓存",
            "path": os.path.join(local, "Yarn", "Cache"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "使用 Yarn 自身的缓存查看/清理命令，避免影响离线安装。",
        },
        {
            "name": "Cargo 包下载缓存",
            "path": os.path.join(home, ".cargo", "registry", "cache"),
            "risk": "Medium",
            "action": "app_managed",
            "instructions": "确认 Rust 项目可联网重建后再清理；盘识不直接移动包仓库。",
        },
    ]


def _record_lookup(records: dict[str, DirStat]) -> dict[str, tuple[str, DirStat]]:
    return {_norm(path): (path, stat) for path, stat in records.items()}


def _dynamic_cache_policy(path: str) -> dict[str, Any] | None:
    basename = os.path.basename(os.path.normpath(path)).casefold()
    if basename not in CACHE_NAMES or _is_codex_core(path):
        return None
    owner = _owner_name(path)
    kind = CACHE_KIND_NAMES.get(basename, "应用缓存")
    base = {
        "name": f"{owner} · {kind}",
        "group_key": f"cache:{owner.casefold()}",
        "group_name": f"{owner} 缓存",
        "owner": owner,
    }
    if _is_wechat_store(path):
        return {
            **base,
            "risk": "High",
            "action": "app_managed",
            "executable": False,
            "instructions": "从微信“设置 → 存储空间”处理；即使名称是 Cache，盘识也不会自动移动微信目录。",
        }
    if basename == "cachestorage":
        return {
            **base,
            "risk": "Medium",
            "action": "app_managed",
            "executable": False,
            "instructions": "这里可能包含离线网页/PWA 数据，建议从所属应用的隐私或缓存入口清理。",
        }
    if _is_hard_protected(path):
        return None
    return {
        **base,
        "policy_id": "local.dynamic-app-cache.v1",
        "risk": "Low",
        "action": "quarantine_contents",
        "executable": True,
        "instructions": f"完全退出 {owner} 后隔离；Cookie、密码、IndexedDB 和用户配置不在本候选内。",
    }


def _explain_file(semantics: SemanticEngine, path: str) -> dict[str, Any]:
    try:
        return semantics.explain(path, kind="file")
    except TypeError:
        return semantics.explain(path)


def _download_advisories(
    report: dict[str, Any], semantics: SemanticEngine, seen: set[str]
) -> list[dict[str, Any]]:
    """Surface download leftovers without granting automatic file actions."""

    rows: list[dict[str, Any]] = []
    partial_extensions = {".crdownload", ".part", ".partial", ".download"}
    archive_extensions = {".exe", ".msi", ".msix", ".iso", ".zip", ".rar", ".7z"}
    for item in sorted(report.get("large_files", []), key=lambda row: int(row.get("size_bytes", 0)), reverse=True):
        path = str(item.get("path", ""))
        if not path or _norm(path) in seen:
            continue
        lower = _norm(path).replace("/", "\\").casefold()
        size = max(0, int(item.get("size_bytes", 0)))
        extension = os.path.splitext(path)[1].casefold()
        if lower.endswith("\\windows\\memory.dmp"):
            row = {
                "name": "Windows 完整内存转储",
                "path": path,
                "size_bytes": size,
                "size_gb": round(size / 1024**3, 3),
                "risk": "Medium",
                "action": "system_managed",
                "executable": False,
                "instructions": "若不再排查蓝屏，从 Windows“临时文件 → 系统错误内存转储文件”处理。",
                "semantic": _explain_file(semantics, path),
                "group_key": "windows:crash",
                "group_name": "Windows 崩溃诊断",
            }
        elif "\\downloads\\" in lower and extension in partial_extensions:
            row = {
                "name": "未完成的下载文件",
                "path": path,
                "size_bytes": size,
                "size_gb": round(size / 1024**3, 3),
                "risk": "Medium",
                "action": "manual_review",
                "executable": False,
                "instructions": "先确认浏览器或下载器没有继续任务；盘识不自动处理单个下载文件。",
                "semantic": _explain_file(semantics, path),
                "group_key": "downloads:partial",
                "group_name": "下载残留",
            }
        elif "\\downloads\\" in lower and extension in archive_extensions:
            row = {
                "name": "下载目录中的安装包或归档",
                "path": path,
                "size_bytes": size,
                "size_gb": round(size / 1024**3, 3),
                "risk": "Medium",
                "action": "manual_review",
                "executable": False,
                "instructions": "核对软件是否已安装、文件是否已备份；可能是个人或业务归档，默认不计算可释放空间。",
                "semantic": _explain_file(semantics, path),
                "group_key": "downloads:archive",
                "group_name": "下载归档",
            }
        else:
            continue
        rows.append(_decorate_suggestion(row))
        seen.add(_norm(path))
        if len(rows) >= 20:
            break
    return rows


def build_suggestions(
    records: dict[str, DirStat], report: dict[str, Any], semantics: SemanticEngine
) -> list[dict[str, Any]]:
    lookup = _record_lookup(records)
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    covered_roots: list[str] = []

    for spec in _known_specs(str(Path.home())):
        hit = lookup.get(_norm(spec["path"]))
        if not hit or hit[1].total_bytes <= 0:
            continue
        actual, stat = hit
        key = _norm(actual)
        seen.add(key)
        semantic = semantics.explain(actual)
        policy = _apply_age_guard(
            {
                **spec,
                "executable": spec["risk"] == "Low" and spec["action"] == "quarantine_contents",
            },
            stat,
        )
        row = _decorate_suggestion(
            {
                "name": policy["name"],
                "path": actual,
                "size_bytes": stat.total_bytes,
                "size_gb": round(stat.total_bytes / 1024**3, 3),
                "risk": policy["risk"],
                "action": policy["action"],
                "executable": policy["executable"],
                "authorization_source": LOCAL_POLICY_AUTHORITY,
                "policy_id": policy.get("policy_id", ""),
                "ai_involved": False,
                "instructions": policy["instructions"],
                "semantic": semantic,
                "group_key": "known:" + str(policy["name"]),
                "group_name": "明确位置",
            }
        )
        rows.append(row)
        if row["executable"]:
            covered_roots.append(actual)

    app_data_roots = [
        os.path.join(str(Path.home()), "AppData", "Local"),
        os.path.join(str(Path.home()), "AppData", "Roaming"),
    ]
    cache_hits: list[tuple[int, str, DirStat]] = []
    for path, stat in records.items():
        if (
            stat.total_bytes < DYNAMIC_CACHE_MIN_BYTES
            or os.path.basename(os.path.normpath(path)).casefold() not in CACHE_NAMES
        ):
            continue
        if not any(_is_under(path, root) for root in app_data_roots):
            continue
        if any(_is_under(path, parent) for parent in covered_roots):
            continue
        policy = _dynamic_cache_policy(path)
        if not policy:
            continue
        policy = _apply_age_guard(policy, stat)
        semantic = semantics.explain(path)
        if policy["executable"] and not _dynamic_semantic_authorized(semantic):
            continue
        cache_hits.append((stat.total_bytes, path, stat))

    selected_caches: list[str] = []
    group_counts: dict[str, int] = {}
    # A parent cache often has exactly the same aggregate size as its only
    # nested cache.  Sorting the raw tuple in reverse order can then put the
    # deeper child first, so the one-way ancestor check cannot suppress the
    # later parent.  Keep larger candidates first, but prefer the shallower
    # path on equal size so one suggestion represents the whole cache tree.
    ordered_cache_hits = sorted(
        cache_hits,
        key=lambda item: (-item[0], len(_path_tokens(item[1])), _norm(item[1])),
    )
    for _size, path, stat in ordered_cache_hits:
        if len(selected_caches) >= DYNAMIC_CACHE_LIMIT:
            break
        key = _norm(path)
        if key in seen or any(_is_under(path, parent) for parent in covered_roots + selected_caches):
            continue
        policy = _dynamic_cache_policy(path)
        if not policy:
            continue
        policy = _apply_age_guard(policy, stat)
        group_key = str(policy["group_key"])
        if group_counts.get(group_key, 0) >= 8:
            continue
        semantic = semantics.explain(path)
        if policy["executable"] and not _dynamic_semantic_authorized(semantic):
            continue
        rows.append(
            _decorate_suggestion(
                {
                "name": policy["name"],
                "path": path,
                "size_bytes": stat.total_bytes,
                "size_gb": round(stat.total_bytes / 1024**3, 3),
                "risk": policy["risk"],
                "action": policy["action"],
                "executable": policy["executable"],
                "authorization_source": LOCAL_POLICY_AUTHORITY,
                "policy_id": policy.get("policy_id", ""),
                "ai_involved": False,
                "instructions": policy["instructions"],
                "semantic": semantic,
                "group_key": policy["group_key"],
                "group_name": policy["group_name"],
                "owner": policy["owner"],
                }
            )
        )
        selected_caches.append(path)
        seen.add(key)
        group_counts[group_key] = group_counts.get(group_key, 0) + 1

    advisory_count = 0
    for directory in report.get("directories", []):
        semantic = dict(directory.get("semantic", {}))
        category = str(semantic.get("category", ""))
        method = str(semantic.get("method", ""))
        if category not in {"聊天与社交", "业务资料", "软件"}:
            continue
        path = str(directory.get("path", ""))
        if _norm(path) in {
            _norm(r"C:\Program Files"),
            _norm(r"C:\Program Files (x86)"),
            _norm(r"C:\ProgramData"),
        }:
            continue
        if _norm(path) in seen:
            continue
        if category == "聊天与社交":
            action, name = "app_managed", semantic.get("label", "聊天数据")
        elif category == "软件" or method == "Windows 注册表":
            action, name = "uninstall", semantic.get("label", "已安装软件")
        else:
            action, name = "manual_review", semantic.get("label", "业务资料")
        rows.append(
            _decorate_suggestion(
                {
                "name": name,
                "path": path,
                "size_bytes": int(directory.get("size_bytes", 0)),
                "size_gb": float(directory.get("size_gb", 0.0)),
                "risk": "High",
                "action": action,
                "executable": False,
                "instructions": semantic.get("advice", "人工确认。"),
                "semantic": semantic,
                "group_key": f"advisory:{category}",
                "group_name": category or "保留与人工处理",
                }
            )
        )
        seen.add(_norm(path))
        advisory_count += 1
        if advisory_count >= 40:
            break

    rows.extend(_download_advisories(report, semantics, seen))
    order = {"Low": 1, "Medium": 2, "High": 3}
    rows.sort(
        key=lambda row: (
            0 if row["executable"] else 1,
            order.get(row["risk"], 9),
            -int(row["estimated_reclaim_bytes"]),
            -int(row["size_bytes"]),
        )
    )
    for index, row in enumerate(rows, 1):
        row["id"] = f"SUG-{index:04d}"
        row["policy_version"] = 2
    return rows


class PlanStore:
    def __init__(
        self,
        data_root: Path,
        cleanup_settings: dict[str, Any],
        *,
        manifest_security: ManifestSecurity | None = None,
    ) -> None:
        self.data_root = data_root
        self.cleanup_settings = cleanup_settings
        self._plans: dict[str, dict[str, Any]] = {}
        self._plans_lock = threading.RLock()
        # File moves and restores are globally serialized.  Different Preview
        # tickets may overlap even when their identifiers differ, so guarding
        # only the in-memory ticket map is not sufficient.
        self._file_operation_lock = threading.Lock()
        self._manifest_security = manifest_security or ManifestSecurity(self.data_root)
        self._purge_startup_preview_artifacts()
        self._incomplete_executions = self._discover_incomplete_executions()

    def _manifest_root(self) -> Path:
        return self.data_root / "manifests"

    def _manifest_path(self, execution_id: str) -> Path:
        return self._manifest_root() / f"{execution_id}.json"

    def _discover_incomplete_executions(self) -> list[dict[str, Any]]:
        """Identify, but never delete or silently rewrite, interrupted WALs."""

        root = self._manifest_root()
        if not root.is_dir():
            return []
        incomplete_states = {
            "prepared",
            "running",
            "partial",
            "rollback_running",
            "rollback_partial",
        }
        rows: list[dict[str, Any]] = []
        for path in sorted(root.glob("exec-*.json")):
            if path.name.endswith(".rollback.json"):
                continue
            try:
                payload = self._manifest_security.read(path, require_signed=False)
                if "integrity" not in payload:
                    continue
                state = str(payload.get("state", ""))
                if state not in incomplete_states:
                    continue
                rows.append(
                    {
                        "execution_id": str(payload.get("execution_id", path.stem)),
                        "state": state,
                        "created_at": payload.get("created_at"),
                        "moved_files": int(payload.get("moved_files", 0)),
                        "moved_bytes": int(payload.get("moved_bytes", 0)),
                        "failure_count": len(list(payload.get("failures", []))),
                        "manifest_path": str(path.resolve()),
                    }
                )
            except (OSError, ValueError, ManifestIntegrityError, ManifestKeyError):
                rows.append(
                    {
                        "execution_id": path.stem,
                        "state": "integrity_error",
                        "created_at": None,
                        "moved_files": 0,
                        "moved_bytes": 0,
                        "failure_count": 1,
                        "manifest_path": str(path.resolve()),
                    }
                )
        return rows

    def incomplete_executions(self) -> list[dict[str, Any]]:
        """Return the startup recovery queue for the application history view."""

        return copy.deepcopy(self._incomplete_executions)

    def execution_history(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return a bounded, integrity-aware summary for the local history view.

        Signed manifests are verified before any field is trusted.  Legacy
        unsigned manifests remain visible for audit continuity, but are
        explicitly marked read-only and never become rollback capabilities.
        """

        bounded_limit = max(1, min(int(limit), 500))
        root = self._manifest_root()
        if not root.is_dir():
            return []
        rows: list[dict[str, Any]] = []
        for path in sorted(root.glob("exec-*.json"), reverse=True):
            if len(rows) >= bounded_limit:
                break
            if path.name.endswith(".rollback.json"):
                continue
            try:
                payload = self._manifest_security.read(path, require_signed=False)
                signed = isinstance(payload.get("integrity"), dict)
                raw_state = str(payload.get("state", ""))
                legacy_rolled_back = (root / f"{path.stem}.rollback.json").is_file()
                state = (
                    raw_state
                    if signed and raw_state
                    else "rolled_back"
                    if legacy_rolled_back
                    else "legacy_read_only"
                )
                failures = payload.get("failures", [])
                rollback_failures = payload.get("rollback_failures", [])
                if not isinstance(failures, list):
                    failures = []
                if not isinstance(rollback_failures, list):
                    rollback_failures = []
                rollback_available = bool(
                    signed
                    and state
                    in {
                        "prepared",
                        "running",
                        "succeeded",
                        "partial",
                        "rollback_running",
                        "rollback_partial",
                    }
                )
                rows.append(
                    {
                        "execution_id": str(payload.get("execution_id", path.stem)),
                        "created_at": payload.get("created_at"),
                        "updated_at": payload.get("updated_at"),
                        "mode": payload.get("mode"),
                        "state": state,
                        "moved_files": int(payload.get("moved_files", 0)),
                        "moved_bytes": int(payload.get("moved_bytes", 0)),
                        "failure_count": len(failures),
                        "rollback_failure_count": len(rollback_failures),
                        "rolled_back": state == "rolled_back",
                        "rollback_available": rollback_available,
                        "integrity_state": "verified" if signed else "legacy_unsigned",
                        "incomplete": state
                        in {
                            "prepared",
                            "running",
                            "partial",
                            "rollback_running",
                            "rollback_partial",
                        },
                    }
                )
            except (OSError, ValueError, ManifestIntegrityError, ManifestKeyError):
                rows.append(
                    {
                        "execution_id": path.stem,
                        "created_at": None,
                        "updated_at": None,
                        "mode": "quarantine",
                        "state": "integrity_error",
                        "moved_files": 0,
                        "moved_bytes": 0,
                        "failure_count": 1,
                        "rollback_failure_count": 0,
                        "rolled_back": False,
                        "rollback_available": False,
                        "integrity_state": "invalid",
                        "incomplete": True,
                    }
                )
        return rows

    def _plans_root(self) -> Path:
        return self.data_root / "plans"

    def _preview_path(self, preview_id: str) -> Path:
        return self._plans_root() / f"preview-{preview_id}.json"

    def _remove_preview_artifacts(self, preview_id: str) -> bool:
        preview_path = self._preview_path(preview_id)
        removed = True
        for path in (preview_path, preview_path.with_suffix(preview_path.suffix + ".tmp")):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                removed = False
        return removed

    def _purge_startup_preview_artifacts(self) -> None:
        plans_root = self._plans_root()
        if not plans_root.is_dir():
            return
        for pattern in ("preview-*.json", "preview-*.json.tmp"):
            for path in plans_root.glob(pattern):
                try:
                    if path.is_file() or path.is_symlink():
                        path.unlink()
                except OSError:
                    pass

    def _preview_ttl_seconds(self) -> int:
        return max(1, int(self.cleanup_settings.get("preview_ttl_minutes", 30))) * 60

    def _plan_is_expired(self, plan: dict[str, Any], now: float | None = None) -> bool:
        reference = time.time() if now is None else now
        return reference - float(plan["created_at_epoch"]) > self._preview_ttl_seconds()

    def _purge_expired_plans_locked(self, now: float | None = None) -> None:
        reference = time.time() if now is None else now
        expired_ids = [
            preview_id
            for preview_id, plan in self._plans.items()
            if self._plan_is_expired(plan, reference)
        ]
        for preview_id in expired_ids:
            self._plans.pop(preview_id, None)
            self._remove_preview_artifacts(preview_id)

    def _quarantine_root(self) -> Path:
        setting = Path(str(self.cleanup_settings.get("quarantine_root", "data/quarantine")))
        if setting.is_absolute():
            return setting.resolve()
        project_root = self.data_root.parents[1] if self.data_root.name == "runtime" else self.data_root.parent
        return (project_root / setting).resolve()

    def build_preview(
        self,
        selected_ids: list[str],
        suggestions: list[dict[str, Any]],
        *,
        report_id: str = "",
        report_generated_at: str = "",
    ) -> dict[str, Any]:
        by_id = {str(row["id"]): row for row in suggestions}
        selected = [copy.deepcopy(by_id[item]) for item in selected_ids if item in by_id]
        unknown_ids = [item for item in selected_ids if item not in by_id]
        advertised_executable = [
            row
            for row in selected
            if _execution_policy_authorized(row)
        ]
        executable: list[dict[str, Any]] = []
        blockers: list[dict[str, Any]] = []
        revalidation_blocked_ids: set[str] = set()
        for row in advertised_executable:
            ok, snapshot, reason = self._inspect_execution_source(str(row.get("path", "")))
            if not ok:
                revalidation_blocked_ids.add(str(row["id"]))
                blockers.append(
                    {
                        "id": row["id"],
                        "path": row["path"],
                        "reason": f"执行前安全复核未通过：{reason}",
                    }
                )
                continue
            row["source_snapshot"] = snapshot
            row["size_bytes"] = int(snapshot["total_bytes"])
            row["size_gb"] = round(int(snapshot["total_bytes"]) / 1024**3, 3)
            row["safety_receipt"] = _build_safety_receipt(row)
            executable.append(row)
        executable_ids = {str(row["id"]) for row in executable}
        for row in selected:
            if str(row["id"]) in executable_ids or str(row["id"]) in revalidation_blocked_ids:
                continue
            advertised = row.get("executable") is True
            if advertised and not _local_authorization_fields_valid(row):
                reason = "缺少可信的本地策略授权字段，禁止执行。"
            elif advertised and _is_hard_protected(str(row.get("path", ""))):
                reason = "该路径命中系统、业务、微信或应用核心数据保护规则，禁止自动处理。"
            else:
                reason = f"“{row.get('action_name') or ACTION_NAMES.get(str(row.get('action')), '人工核对后处理')}”只能提供建议，不能由盘识自动执行。"
            blockers.append({"id": row["id"], "path": row["path"], "reason": reason})
        blockers.extend(
            {"id": item, "path": "", "reason": "建议编号不存在或已失效，请重新扫描。"}
            for item in unknown_ids
        )
        total_bytes = sum(int(row.get("size_bytes", 0)) for row in executable)
        max_bytes = int(float(self.cleanup_settings.get("max_execution_gb", 5)) * 1024**3)
        if total_bytes > max_bytes:
            blockers.append(
                {
                    "id": "execution-limit",
                    "path": "",
                    "reason": f"本次选择超过 {self.cleanup_settings.get('max_execution_gb', 5)} GB 安全上限，请分批处理。",
                }
            )
        preview_id = secrets.token_hex(10)
        phrase = f"确认隔离 {len(executable)} 项"
        quarantine_root = self._quarantine_root()
        quarantine_volume = os.path.splitdrive(str(quarantine_root.resolve()))[0].upper() or "当前卷"
        release_by_volume: dict[str, int] = {}
        for row in executable:
            source_volume = os.path.splitdrive(os.path.abspath(str(row["path"])))[0].upper() or "当前卷"
            row["estimated_source_release_bytes"] = 0
            row["estimated_quarantine_growth_bytes"] = int(row.get("size_bytes", 0))
            if source_volume != quarantine_volume:
                amount = int(row.get("size_bytes", 0))
                row["estimated_source_release_bytes"] = amount
                release_by_volume[source_volume] = release_by_volume.get(source_volume, 0) + amount

        preview = {
            "schema_version": 1,
            "preview_id": preview_id,
            "report_id": str(report_id),
            "report_generated_at": str(report_generated_at),
            "created_at_epoch": time.time(),
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "mode": "quarantine",
            "selected_count": len(selected),
            "executable_count": len(executable),
            "estimated_bytes": total_bytes,
            "estimated_gb": round(total_bytes / 1024**3, 3),
            "estimated_staged_bytes": total_bytes,
            "source_release_by_volume": [
                {"volume": volume, "bytes": size, "gb": round(size / 1024**3, 3)}
                for volume, size in sorted(release_by_volume.items())
            ],
            "source_release_bytes": sum(release_by_volume.values()),
            "quarantine_volume": quarantine_volume,
            "quarantine_growth_bytes": total_bytes,
            "permanent_release_bytes": 0,
            "space_note": "隔离不是永久删除：跨盘隔离只会把占用转移到隔离盘；同盘隔离的预计释放量固定为 0，不会增加该盘可用空间。",
            "confirmation_phrase": phrase,
            "items": executable,
            "blockers": blockers,
        }
        _atomic_json(self._preview_path(preview_id), preview)
        with self._plans_lock:
            self._purge_expired_plans_locked()
            self._plans[preview_id] = copy.deepcopy(preview)
        return preview

    def _get_valid_plan(self, preview_id: str) -> dict[str, Any]:
        with self._plans_lock:
            plan = self._plans.get(preview_id)
            if not plan:
                raise ValueError("Preview 不存在或服务已重启，请重新生成。")
            if self._plan_is_expired(plan):
                self._plans.pop(preview_id, None)
                self._remove_preview_artifacts(preview_id)
                raise ValueError("Preview 已过期，请重新扫描并确认。")
            self._purge_expired_plans_locked()
            return plan

    def _consume_plan(self, preview_id: str, confirmation_phrase: str) -> dict[str, Any]:
        """Atomically validate and consume a one-use execution capability."""

        with self._plans_lock:
            plan = self._plans.get(preview_id)
            if not plan:
                raise ValueError("Preview 不存在或服务已重启，请重新生成。")
            if self._plan_is_expired(plan):
                self._plans.pop(preview_id, None)
                self._remove_preview_artifacts(preview_id)
                raise ValueError("Preview 已过期，请重新扫描并确认。")
            if plan["blockers"]:
                raise ValueError("Preview 含阻塞项，不能执行。")
            if confirmation_phrase != plan["confirmation_phrase"]:
                raise ValueError("确认文字不匹配。")
            if not plan["items"]:
                raise ValueError("没有可执行项目。")
            self._plans.pop(preview_id, None)
            if not self._remove_preview_artifacts(preview_id):
                raise OSError("无法清理一次性 Preview 文件，拒绝执行。")
            self._purge_expired_plans_locked()
            return plan

    @staticmethod
    def _source_is_safe(path: str) -> bool:
        normalized = _norm(path)
        if not os.path.isdir(normalized) or _is_reparse(normalized):
            return False
        drive, tail = os.path.splitdrive(normalized)
        if not drive or tail in {"", "\\", "/"}:
            return False
        return not _is_hard_protected(normalized)

    def _inspect_execution_source(self, path: str) -> tuple[bool, dict[str, Any], str]:
        """Re-scan a directory and bind its stable local file identities."""

        normalized = _norm(path)
        if not self._source_is_safe(normalized):
            return False, {}, "路径不存在、是重解析点、位于保护区或不是安全目录"
        minimum_days = max(1, min(int(self.cleanup_settings.get("minimum_execution_age_days", 7)), 365))
        cutoff_ns = int((time.time() - minimum_days * 24 * 60 * 60) * 1_000_000_000)
        total_bytes = 0
        file_count = 0
        directory_count = 0
        latest_mtime_ns = 0
        identity_rows: list[dict[str, Any]] = []
        stack: list[tuple[str, str]] = [(normalized, ".")]
        while stack:
            current, relative = stack.pop()
            try:
                if _is_reparse(current):
                    return False, {}, "目录树中出现重解析点"
                identity = _identity_record(current, relative)
                current_mtime_ns = int(identity["mtime_ns"])
                if current_mtime_ns <= 0:
                    return False, {}, "文件或目录修改时间未知"
                if current_mtime_ns >= cutoff_ns:
                    return False, {}, f"目录中存在最近 {minimum_days} 天内新增或修改的内容"
                latest_mtime_ns = max(latest_mtime_ns, current_mtime_ns)
                if identity["type"] == "directory":
                    directory_count += 1
                    with os.scandir(current) as entries:
                        children = sorted(
                            list(entries),
                            key=lambda entry: (entry.name.casefold(), entry.name),
                            reverse=True,
                        )
                    for entry in children:
                        child_relative = (
                            entry.name
                            if relative == "."
                            else f"{relative.replace('\\', '/')}/{entry.name}"
                        )
                        stack.append((entry.path, child_relative))
                elif identity["type"] == "file":
                    total_bytes += int(identity["size_bytes"])
                    file_count += 1
                else:
                    return False, {}, "目录树中出现非普通文件"
                identity_rows.append(identity)
            except (OSError, ValueError) as exc:
                return False, {}, f"读取目录元数据失败：{type(exc).__name__}"
        identity_rows.sort(
            key=lambda row: (
                str(row["relative_path"]).casefold(),
                str(row["relative_path"]),
            )
        )
        identity_payload = json.dumps(
            identity_rows,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return (
            True,
            {
                "total_bytes": total_bytes,
                "file_count": file_count,
                "directory_count": directory_count,
                "latest_mtime_ns": latest_mtime_ns,
                "minimum_age_days": minimum_days,
                "identity_schema_version": 1,
                "identity_entry_count": len(identity_rows),
                "identity_sha256": hashlib.sha256(identity_payload).hexdigest(),
            },
            "安全复核通过",
        )

    def execute(self, preview_id: str, confirmation_phrase: str) -> dict[str, Any]:
        if not self._file_operation_lock.acquire(blocking=False):
            raise RuntimeError("已有隔离或恢复任务正在执行，请等待完成后重试。")
        try:
            return self._execute_locked(preview_id, confirmation_phrase)
        finally:
            self._file_operation_lock.release()

    @staticmethod
    def _same_volume(source: str | Path, destination_parent: str | Path) -> bool:
        source_drive = os.path.splitdrive(os.path.abspath(os.fspath(source)))[0].casefold()
        destination_drive = os.path.splitdrive(
            os.path.abspath(os.fspath(destination_parent))
        )[0].casefold()
        if source_drive and destination_drive and source_drive != destination_drive:
            return False
        return int(os.stat(source, follow_symlinks=False).st_dev) == int(
            os.stat(destination_parent, follow_symlinks=False).st_dev
        )

    @staticmethod
    def _copy_file(source: str | Path, destination: str | Path) -> None:
        # ``xb`` makes destination creation the authority check.  A competing
        # file created after path preflight is preserved and causes a closed
        # failure instead of being truncated by ``copyfile(..., 'wb')``.
        with open(source, "rb") as source_handle, open(destination, "xb") as target_handle:
            shutil.copyfileobj(source_handle, target_handle, length=1024 * 1024)
            target_handle.flush()
            os.fsync(target_handle.fileno())
        shutil.copystat(source, destination, follow_symlinks=False)

    @staticmethod
    def _atomic_move(source: str | Path, destination: str | Path) -> None:
        # Windows ``rename`` is an atomic same-volume rename which fails when
        # the destination exists.  The portable hard-link fallback gives file
        # moves the same no-replace property on POSIX; a crash between link and
        # unlink leaves two identical names for rollback reconciliation.
        if os.name == "nt":
            os.rename(source, destination)
            return
        os.link(source, destination, follow_symlinks=False)
        os.unlink(source)

    @staticmethod
    def _remove_file(path: str | Path) -> None:
        os.unlink(path)

    @staticmethod
    def _now_iso() -> str:
        return datetime.now().astimezone().isoformat(timespec="seconds")

    def _write_manifest(self, path: Path, manifest: dict[str, Any]) -> None:
        manifest["updated_at"] = self._now_iso()
        items = list(manifest.get("items", []))
        moved = [row for row in items if row.get("status") == "source_removed"]
        manifest["moved_files"] = len(moved)
        manifest["moved_bytes"] = sum(int(row.get("size_bytes", 0)) for row in moved)
        manifest["moved_gb"] = round(int(manifest["moved_bytes"]) / 1024**3, 3)
        manifest["staged_files"] = sum(
            1
            for row in items
            if row.get("status") in {"staged", "verified", "source_removed", "failed"}
            and (_path_lexists(str(row.get("quarantine", ""))) or _path_lexists(str(row.get("partial", ""))))
        )
        self._manifest_security.write_signed(path, manifest)

    def _transition_item(
        self,
        manifest_path: Path,
        manifest: dict[str, Any],
        row: dict[str, Any],
        status: str,
    ) -> None:
        row["status"] = status
        row.setdefault("transitions", []).append({"status": status, "at": self._now_iso()})
        self._write_manifest(manifest_path, manifest)

    def _transition_rollback(
        self,
        manifest_path: Path,
        manifest: dict[str, Any],
        row: dict[str, Any],
        status: str,
    ) -> None:
        row["rollback_status"] = status
        row.setdefault("rollback_transitions", []).append(
            {"status": status, "at": self._now_iso()}
        )
        self._write_manifest(manifest_path, manifest)

    @staticmethod
    def _verify_content(path: str | Path, size_bytes: int, sha256: str) -> None:
        candidate = os.fspath(path)
        if not _path_lexists(candidate) or _is_reparse(candidate):
            raise FileNotFoundError("待校验文件不存在或已变为重解析点。")
        identity = _identity_record(candidate, "")
        if identity["type"] != "file" or int(identity["size_bytes"]) != int(size_bytes):
            raise OSError("待校验文件的类型或大小不匹配。")
        if _sha256_file(candidate) != sha256:
            raise OSError("待校验文件的 SHA-256 不匹配。")

    def _collect_manifest_intents(
        self,
        plan: dict[str, Any],
        execution_root: Path,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, str]]]:
        source_roots: list[dict[str, Any]] = []
        rows: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []
        seen_sources: set[str] = set()
        for item in plan["items"]:
            source_root = os.path.abspath(str(item["path"]))
            source_roots.append(
                {
                    "path": source_root,
                    "identity_sha256": str(item["source_snapshot"]["identity_sha256"]),
                }
            )
            if not _execution_policy_authorized(item) or not _safety_receipt_valid(item):
                failures.append({"path": source_root, "message": "本地策略授权或安全签条无效。"})
                continue
            if not self._source_is_safe(source_root):
                failures.append({"path": source_root, "message": "路径安全校验失败。"})
                continue
            if _is_under(str(execution_root), source_root) or _is_under(
                source_root, str(execution_root)
            ):
                failures.append({"path": source_root, "message": "隔离区与源目录发生包含关系。"})
                continue

            drive_label = os.path.splitdrive(source_root)[0].rstrip(":") or "ROOT"
            minimum_days = int(item["source_snapshot"]["minimum_age_days"])
            cutoff_ns = int(
                (time.time() - minimum_days * 24 * 60 * 60) * 1_000_000_000
            )
            for current, dirs, files in os.walk(source_root, topdown=True, followlinks=False):
                safe_dirs: list[str] = []
                for dirname in sorted(dirs, key=lambda value: (value.casefold(), value)):
                    child = os.path.join(current, dirname)
                    if _is_reparse(child):
                        failures.append({"path": child, "message": "目录树中出现重解析点，已跳过。"})
                    else:
                        safe_dirs.append(dirname)
                dirs[:] = safe_dirs
                for filename in sorted(files, key=lambda value: (value.casefold(), value)):
                    original = os.path.abspath(os.path.join(current, filename))
                    normalized_original = _norm(original)
                    if normalized_original in seen_sources:
                        failures.append({"path": original, "message": "文件被重复选择，已跳过。"})
                        continue
                    seen_sources.add(normalized_original)
                    try:
                        if (
                            not _path_chain_is_safe(original, source_root)
                            or _is_reparse(original)
                        ):
                            raise OSError("文件路径越界或已变为重解析点。")
                        sensitive_reason = _sensitive_file_reason(original, source_root)
                        if sensitive_reason:
                            failures.append({"path": original, "message": sensitive_reason})
                            continue
                        relative = os.path.relpath(original, source_root).replace("\\", "/")
                        identity = _identity_record(original, relative)
                        if identity["type"] != "file":
                            raise OSError("目标不是普通文件。")
                        if int(identity["mtime_ns"]) >= cutoff_ns:
                            failures.append(
                                {
                                    "path": original,
                                    "message": "文件在安全复核后出现近期变化，已跳过。",
                                }
                            )
                            continue
                        digest = _sha256_file(original, identity)
                        _file_drive, file_tail = os.path.splitdrive(original)
                        relative_on_volume = file_tail.lstrip("\\/")
                        destination = execution_root / drive_label / relative_on_volume
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        if _path_lexists(destination) or _path_lexists(str(destination) + ".partial"):
                            raise FileExistsError("隔离目标已存在，拒绝覆盖。")
                        transfer_mode = (
                            "same-volume-atomic"
                            if self._same_volume(original, destination.parent)
                            else "cross-volume-copy"
                        )
                        rows.append(
                            {
                                "item_id": f"file-{len(rows) + 1:06d}",
                                "source_root": source_root,
                                "source": original,
                                "relative_path": relative,
                                "quarantine": str(destination),
                                "partial": str(destination) + ".partial",
                                "size_bytes": int(identity["size_bytes"]),
                                "sha256": digest,
                                "source_identity": identity,
                                "transfer_mode": transfer_mode,
                                "status": "intent",
                                "transitions": [{"status": "intent", "at": self._now_iso()}],
                                "rollback_status": "not_started",
                                "rollback_transitions": [],
                            }
                        )
                    except OSError as exc:
                        failures.append({"path": original, "message": str(exc)})
        return source_roots, rows, failures

    def _execute_manifest_item(
        self,
        manifest_path: Path,
        manifest: dict[str, Any],
        row: dict[str, Any],
    ) -> None:
        source = str(row["source"])
        destination = str(row["quarantine"])
        partial = str(row["partial"])
        expected_identity = dict(row["source_identity"])
        if not _path_chain_is_safe(source, str(row["source_root"])):
            raise OSError("源文件路径链已发生变化。")
        if not _path_chain_is_safe(destination, str(manifest["execution_root"])):
            raise OSError("隔离目标路径链已发生变化。")
        if _sha256_file(source, expected_identity) != str(row["sha256"]):
            raise OSError("源文件内容自写前校验后已发生变化。")
        if row["transfer_mode"] == "same-volume-atomic":
            self._atomic_move(source, destination)
            self._transition_item(manifest_path, manifest, row, "staged")
        else:
            self._copy_file(source, partial)
            self._transition_item(manifest_path, manifest, row, "staged")
            self._verify_content(partial, int(row["size_bytes"]), str(row["sha256"]))
            if _sha256_file(source, expected_identity) != str(row["sha256"]):
                raise OSError("跨盘复制期间源文件发生变化。")
            self._atomic_move(partial, destination)
        self._verify_content(destination, int(row["size_bytes"]), str(row["sha256"]))
        self._transition_item(manifest_path, manifest, row, "verified")
        if row["transfer_mode"] == "cross-volume-copy":
            self._remove_file(source)
        if _path_lexists(source):
            raise OSError("源文件未被安全移除。")
        self._transition_item(manifest_path, manifest, row, "source_removed")

    def _execute_locked(self, preview_id: str, confirmation_phrase: str) -> dict[str, Any]:
        if not bool(self.cleanup_settings.get("execution_enabled", False)):
            raise PermissionError("清理执行功能已在设置中关闭。")
        plan = self._consume_plan(preview_id, confirmation_phrase)

        for item in plan["items"]:
            if not _execution_policy_authorized(item):
                raise ValueError("Preview 的本地策略授权字段缺失或已被篡改，拒绝执行。")
            if not _safety_receipt_valid(item):
                raise ValueError("Preview 的安全签条缺失或已被篡改，拒绝执行。")
            ok, current_snapshot, reason = self._inspect_execution_source(str(item.get("path", "")))
            if not ok:
                raise ValueError(f"执行前目录复核失败：{reason}，请重新扫描并生成 Preview。")
            if current_snapshot != dict(item.get("source_snapshot", {})):
                raise ValueError("目录自 Preview 后已发生变化，请重新扫描并生成 Preview。")

        quarantine_root = self._quarantine_root()
        execution_id = "exec-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        execution_root = quarantine_root.resolve() / execution_id
        execution_root.mkdir(parents=True, exist_ok=False)
        source_roots, manifest_rows, failures = self._collect_manifest_intents(
            plan, execution_root
        )
        # Hashing and intent enumeration can take time.  Bind the completed
        # intent set to the original Preview once more before the WAL becomes
        # executable; per-file identity checks close the remaining window.
        for item in plan["items"]:
            ok, current_snapshot, reason = self._inspect_execution_source(
                str(item.get("path", ""))
            )
            if not ok:
                raise ValueError(f"写前目录复核失败：{reason}，未移动任何文件。")
            if current_snapshot != dict(item.get("source_snapshot", {})):
                raise ValueError("目录在写前清单准备期间发生变化，未移动任何文件。")
        cross_volume_bytes = sum(
            int(row["size_bytes"])
            for row in manifest_rows
            if row["transfer_mode"] == "cross-volume-copy"
        )
        free = shutil.disk_usage(execution_root).free
        if cross_volume_bytes > 0 and free < int(cross_volume_bytes * 1.1):
            raise OSError("隔离区所在磁盘空间不足，拒绝执行。")

        manifest_path = self._manifest_path(execution_id)
        manifest: dict[str, Any] = {
            "schema_version": 2,
            "manifest_kind": "quarantine-execution",
            "execution_id": execution_id,
            "preview_id": preview_id,
            "report_id": str(plan.get("report_id", "")),
            "created_at": self._now_iso(),
            "mode": "quarantine",
            "state": "prepared",
            "execution_root": str(execution_root),
            "source_roots": source_roots,
            "failures": failures,
            "items": manifest_rows,
        }
        # The prepared and running records are both durable before the first
        # source file is moved.
        self._write_manifest(manifest_path, manifest)
        manifest["state"] = "running"
        self._write_manifest(manifest_path, manifest)
        try:
            for row in manifest_rows:
                try:
                    self._execute_manifest_item(manifest_path, manifest, row)
                except OSError as exc:
                    row["status"] = "failed"
                    row["error"] = str(exc)
                    row.setdefault("transitions", []).append(
                        {"status": "failed", "at": self._now_iso()}
                    )
                    manifest["failures"].append({"path": str(row["source"]), "message": str(exc)})
                    self._write_manifest(manifest_path, manifest)
            manifest["state"] = "partial" if manifest["failures"] else "succeeded"
            manifest["completed_at"] = self._now_iso()
            self._write_manifest(manifest_path, manifest)
        except BaseException:
            manifest["state"] = "partial"
            manifest["interrupted_at"] = self._now_iso()
            try:
                self._write_manifest(manifest_path, manifest)
            except Exception:
                pass
            raise
        result = copy.deepcopy(manifest)
        result["manifest_path"] = str(manifest_path.resolve())
        return result

    def rollback(self, execution_id: str) -> dict[str, Any]:
        if not self._file_operation_lock.acquire(blocking=False):
            raise RuntimeError("已有隔离或恢复任务正在执行，请等待完成后重试。")
        try:
            return self._rollback_locked(execution_id)
        finally:
            self._file_operation_lock.release()

    def _rollback_locked(self, execution_id: str) -> dict[str, Any]:
        if not execution_id.startswith("exec-") or any(token in execution_id for token in ("/", "\\", "..")):
            raise ValueError("执行编号格式无效。")
        manifest_path = self._manifest_path(execution_id)
        if not manifest_path.is_file():
            raise FileNotFoundError("找不到回滚清单。")
        manifest = self._manifest_security.read(manifest_path, require_signed=True)
        if (
            manifest.get("schema_version") != 2
            or manifest.get("manifest_kind") != "quarantine-execution"
            or manifest.get("execution_id") != execution_id
            or manifest.get("mode") != "quarantine"
            or not isinstance(manifest.get("items"), list)
            or not isinstance(manifest.get("source_roots"), list)
        ):
            raise ManifestIntegrityError("清单结构或执行编号无效，拒绝恢复。")
        quarantine_root = self._quarantine_root()
        expected_execution_root = quarantine_root.resolve() / execution_id
        if str(manifest.get("execution_root", "")) != str(expected_execution_root):
            raise ManifestIntegrityError("清单中的隔离根目录与当前执行编号不匹配。")
        allowed_roots = {
            _norm(str(row.get("path", "")))
            for row in manifest["source_roots"]
            if isinstance(row, dict) and str(row.get("path", ""))
        }
        if not allowed_roots:
            raise ManifestIntegrityError("清单没有有效的来源根目录。")

        restored: list[dict[str, Any]] = []
        reconciled: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []
        actions: list[dict[str, Any]] = []
        for row in reversed(list(manifest["items"])):
            try:
                if not isinstance(row, dict):
                    raise ManifestIntegrityError("清单项目格式无效。")
                source = Path(str(row["source"]))
                source_root = _norm(str(row["source_root"]))
                quarantined = Path(str(row["quarantine"]))
                partial = Path(str(row["partial"]))
                rollback_partial = Path(
                    str(row.get("rollback_partial") or (str(source) + ".panshi-restore.partial"))
                )
                row["rollback_partial"] = str(rollback_partial)
                digest = str(row["sha256"])
                if source_root not in allowed_roots or not _is_under(str(source), source_root):
                    raise PermissionError("原始路径超出签名来源目录，拒绝回滚。")
                if not _is_under(str(quarantined), str(expected_execution_root)):
                    raise PermissionError("隔离文件路径超出本次执行目录，拒绝回滚。")
                if not _is_under(str(partial), str(expected_execution_root)):
                    raise PermissionError("隔离暂存路径超出本次执行目录，拒绝回滚。")
                if rollback_partial != Path(str(source) + ".panshi-restore.partial"):
                    raise PermissionError("恢复暂存路径与原位置不匹配。")
                if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
                    raise ManifestIntegrityError("清单内容摘要格式无效。")

                path_specs = (
                    ("source", source, Path(str(row["source_root"]))),
                    ("quarantine", quarantined, expected_execution_root),
                    ("partial", partial, expected_execution_root),
                    ("rollback_partial", rollback_partial, Path(str(row["source_root"]))),
                )
                present: dict[str, Path] = {}
                for name, path, boundary in path_specs:
                    if not _path_chain_is_safe(path, boundary):
                        raise PermissionError(f"{name} 路径链出现重解析点或超出边界。")
                    if not _path_lexists(path):
                        continue
                    self._verify_content(path, int(row["size_bytes"]), digest)
                    present[name] = path

                if "source" in present:
                    actions.append(
                        {
                            "kind": "reconcile_source",
                            "row": row,
                            "source": source,
                            "source_root": Path(str(row["source_root"])),
                            "restore_from": None,
                            "cleanup": [
                                present[name]
                                for name in ("quarantine", "partial", "rollback_partial")
                                if name in present
                            ],
                        }
                    )
                    continue

                restore_name = next(
                    (
                        name
                        for name in ("rollback_partial", "quarantine", "partial")
                        if name in present
                    ),
                    None,
                )
                if restore_name is None:
                    if row.get("status") == "intent":
                        row["rollback_status"] = "not_needed"
                        row.setdefault("rollback_transitions", []).append(
                            {"status": "not_needed", "at": self._now_iso()}
                        )
                        continue
                    raise FileNotFoundError("原位置、隔离文件和暂存文件均不存在。")
                restore_from = present[restore_name]
                actions.append(
                    {
                        "kind": "restore",
                        "row": row,
                        "source": source,
                        "source_root": Path(str(row["source_root"])),
                        "restore_from": restore_from,
                        "cleanup": [
                            path
                            for name, path in present.items()
                            if name != restore_name and name != "source"
                        ],
                    }
                )
            except (KeyError, TypeError, ValueError, OSError, ManifestIntegrityError) as exc:
                row_path = str(row.get("source", "")) if isinstance(row, dict) else ""
                if isinstance(row, dict):
                    row["rollback_status"] = "failed"
                    row["rollback_error"] = str(exc)
                    row.setdefault("rollback_transitions", []).append(
                        {"status": "failed", "at": self._now_iso()}
                    )
                failures.append({"path": row_path, "message": str(exc)})

        manifest["state"] = "rollback_running"
        manifest.setdefault("rollback_started_at", self._now_iso())
        manifest["rollback_last_attempt_at"] = self._now_iso()
        manifest["rollback_failures"] = failures
        for action in actions:
            row = action["row"]
            row["rollback_status"] = "intent"
            row.setdefault("rollback_transitions", []).append(
                {"status": "intent", "at": self._now_iso()}
            )
        self._write_manifest(manifest_path, manifest)
        try:
            for action in actions:
                row = action["row"]
                source = Path(action["source"])
                source_root = Path(action["source_root"])
                restore_from = action["restore_from"]
                cleanup_paths = list(action["cleanup"])
                try:
                    if not source_root.is_dir() or _is_reparse(str(source_root)):
                        raise PermissionError("签名来源根目录不存在或已变为重解析点。")
                    relative_parent = source.parent.relative_to(source_root)
                    current = source_root
                    for part in relative_parent.parts:
                        current = current / part
                        if _path_lexists(current) and (
                            not current.is_dir() or _is_reparse(str(current))
                        ):
                            raise PermissionError("恢复路径中出现重解析点或非目录。")
                    source.parent.mkdir(parents=True, exist_ok=True)
                    if not _path_chain_is_safe(source.parent, source_root):
                        raise PermissionError("恢复路径创建后未通过边界复核。")

                    if action["kind"] == "restore":
                        if _path_lexists(source):
                            raise FileExistsError("原位置竞态出现同名文件，拒绝覆盖。")
                        if restore_from is None or not _path_lexists(restore_from):
                            raise FileNotFoundError("待恢复副本在执行前消失。")
                        self._verify_content(
                            restore_from,
                            int(row["size_bytes"]),
                            str(row["sha256"]),
                        )
                        rollback_copy = not self._same_volume(restore_from, source.parent)
                        if not rollback_copy:
                            self._atomic_move(restore_from, source)
                        else:
                            rollback_partial = Path(str(source) + ".panshi-restore.partial")
                            row["rollback_partial"] = str(rollback_partial)
                            if rollback_partial != restore_from:
                                self._copy_file(restore_from, rollback_partial)
                            self._verify_content(
                                rollback_partial,
                                int(row["size_bytes"]),
                                str(row["sha256"]),
                            )
                            self._verify_content(
                                restore_from,
                                int(row["size_bytes"]),
                                str(row["sha256"]),
                            )
                            self._atomic_move(rollback_partial, source)
                        self._transition_rollback(manifest_path, manifest, row, "staged")
                    elif not _path_lexists(source):
                        raise FileNotFoundError("已对账的原位置在执行前消失。")

                    self._verify_content(
                        source,
                        int(row["size_bytes"]),
                        str(row["sha256"]),
                    )
                    self._transition_rollback(
                        manifest_path, manifest, row, "verified"
                    )

                    # Only remove a signed duplicate after both it and the
                    # restored source have just passed the same digest check.
                    for duplicate in cleanup_paths:
                        if not _path_lexists(duplicate):
                            continue
                        self._verify_content(
                            source,
                            int(row["size_bytes"]),
                            str(row["sha256"]),
                        )
                        self._verify_content(
                            duplicate,
                            int(row["size_bytes"]),
                            str(row["sha256"]),
                        )
                        self._remove_file(duplicate)
                        if _path_lexists(duplicate):
                            raise OSError("已验证副本未被安全移除。")

                    # Cross-volume restore leaves ``restore_from`` in place;
                    # remove it only after the new source has been verified.
                    if restore_from is not None and _path_lexists(restore_from):
                        self._verify_content(
                            source,
                            int(row["size_bytes"]),
                            str(row["sha256"]),
                        )
                        self._verify_content(
                            restore_from,
                            int(row["size_bytes"]),
                            str(row["sha256"]),
                        )
                        self._remove_file(restore_from)
                        if _path_lexists(restore_from):
                            raise OSError("隔离副本未被安全移除。")

                    self._transition_rollback(
                        manifest_path, manifest, row, "quarantine_removed"
                    )
                    completed = {"source": str(source), "size_bytes": int(row["size_bytes"])}
                    if action["kind"] == "restore":
                        restored.append(completed)
                    else:
                        reconciled.append(completed)
                except (OSError, ValueError) as exc:
                    row["rollback_status"] = "failed"
                    row["rollback_error"] = str(exc)
                    row.setdefault("rollback_transitions", []).append(
                        {"status": "failed", "at": self._now_iso()}
                    )
                    failures.append({"path": str(source), "message": str(exc)})
                    manifest["rollback_failures"] = failures
                    self._write_manifest(manifest_path, manifest)
            manifest["state"] = "rolled_back" if not failures else "rollback_partial"
            manifest["rolled_back_at"] = self._now_iso()
            manifest["rollback_failures"] = failures
            self._write_manifest(manifest_path, manifest)
        except BaseException:
            manifest["state"] = "rollback_partial"
            manifest["rollback_interrupted_at"] = self._now_iso()
            try:
                self._write_manifest(manifest_path, manifest)
            except Exception:
                pass
            raise

        result = {
            "schema_version": 2,
            "execution_id": execution_id,
            "state": str(manifest["state"]),
            "rolled_back_at": self._now_iso(),
            "restored_files": len(restored),
            "restored_bytes": sum(int(row["size_bytes"]) for row in restored),
            "reconciled_files": len(reconciled),
            "reconciled_bytes": sum(int(row["size_bytes"]) for row in reconciled),
            "failures": failures,
        }
        rollback_path = self._manifest_root() / f"{execution_id}.rollback.json"
        self._manifest_security.write_signed(rollback_path, result)
        return result
