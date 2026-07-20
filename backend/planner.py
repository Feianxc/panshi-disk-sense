"""Build safe cleanup advice, preview plans, quarantine execution and rollback."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import time
import copy
from datetime import datetime
from pathlib import Path
from typing import Any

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


def _decorate_suggestion(row: dict[str, Any]) -> dict[str, Any]:
    """Keep risk, execution permission and reclaim estimate independent."""

    action = str(row.get("action", "manual_review"))
    risk = str(row.get("risk", "High"))
    executable = bool(row.get("executable")) and risk == "Low" and action == "quarantine_contents"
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


def _known_specs(home: str) -> list[dict[str, Any]]:
    local = os.path.join(home, "AppData", "Local")
    roaming = os.path.join(home, "AppData", "Roaming")
    return [
        {
            "name": "用户临时文件",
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
            "path": os.path.join(local, "NVIDIA", "DXCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏和图形应用后处理。",
        },
        {
            "name": "NVIDIA OpenGL 着色器缓存",
            "path": os.path.join(local, "NVIDIA", "GLCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和图形应用后隔离；首次启动可能重新编译。",
        },
        {
            "name": "AMD DirectX 着色器缓存",
            "path": os.path.join(local, "AMD", "DxCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和 AMD 软件后隔离；首次启动可能重新编译。",
        },
        {
            "name": "AMD OpenGL 着色器缓存",
            "path": os.path.join(local, "AMD", "GLCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和 AMD 软件后隔离；首次启动可能重新编译。",
        },
        {
            "name": "AMD Vulkan 着色器缓存",
            "path": os.path.join(local, "AMD", "VkCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏、渲染器和 AMD 软件后隔离；首次启动可能重新编译。",
        },
        {
            "name": "DirectX 着色器缓存",
            "path": os.path.join(local, "D3DSCache"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "关闭游戏和图形应用后处理。",
        },
        {
            "name": "崩溃转储",
            "path": os.path.join(local, "CrashDumps"),
            "risk": "Low",
            "action": "quarantine_contents",
            "instructions": "不再排查崩溃时可处理。",
        },
        {
            "name": "node-gyp 编译头文件缓存",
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
        if policy["executable"] and (
            str(semantic.get("rule_id", "")) not in {"browser-cache", "nvidia-cache", "user-temp"}
            or str(semantic.get("risk", "")) not in {"Low", "Medium"}
            or str(semantic.get("method", "")).casefold() in {"deepseek", "ai"}
        ):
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
    def __init__(self, data_root: Path, cleanup_settings: dict[str, Any]) -> None:
        self.data_root = data_root
        self.cleanup_settings = cleanup_settings
        self._plans: dict[str, dict[str, Any]] = {}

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
            if bool(row.get("executable"))
            and str(row.get("risk")) == "Low"
            and str(row.get("action")) == "quarantine_contents"
            and not _is_hard_protected(str(row.get("path", "")))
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
            executable.append(row)
        executable_ids = {str(row["id"]) for row in executable}
        for row in selected:
            if str(row["id"]) in executable_ids or str(row["id"]) in revalidation_blocked_ids:
                continue
            advertised = bool(row.get("executable"))
            reason = (
                "该路径命中系统、业务、微信或应用核心数据保护规则，禁止自动处理。"
                if advertised and _is_hard_protected(str(row.get("path", "")))
                else f"“{row.get('action_name') or ACTION_NAMES.get(str(row.get('action')), '人工核对后处理')}”只能提供建议，不能由盘识自动执行。"
            )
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
        self._plans[preview_id] = preview
        _atomic_json(self.data_root / "plans" / f"preview-{preview_id}.json", preview)
        return preview

    def _get_valid_plan(self, preview_id: str) -> dict[str, Any]:
        plan = self._plans.get(preview_id)
        if not plan:
            raise ValueError("Preview 不存在或服务已重启，请重新生成。")
        ttl = max(1, int(self.cleanup_settings.get("preview_ttl_minutes", 30))) * 60
        if time.time() - float(plan["created_at_epoch"]) > ttl:
            raise ValueError("Preview 已过期，请重新扫描并确认。")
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

    def _inspect_execution_source(self, path: str) -> tuple[bool, dict[str, int], str]:
        """Re-scan a selected directory and return a privacy-safe metadata snapshot."""

        normalized = _norm(path)
        if not self._source_is_safe(normalized):
            return False, {}, "路径不存在、是重解析点、位于保护区或不是安全目录"
        minimum_days = max(1, min(int(self.cleanup_settings.get("minimum_execution_age_days", 7)), 365))
        cutoff_ns = int((time.time() - minimum_days * 24 * 60 * 60) * 1_000_000_000)
        total_bytes = 0
        file_count = 0
        directory_count = 0
        latest_mtime_ns = 0
        stack = [normalized]
        while stack:
            current = stack.pop()
            try:
                if _is_reparse(current):
                    return False, {}, "目录树中出现重解析点"
                current_stat = os.stat(current, follow_symlinks=False)
                current_mtime_ns = int(getattr(current_stat, "st_mtime_ns", int(current_stat.st_mtime * 1e9)))
                if current_mtime_ns <= 0:
                    return False, {}, "目录修改时间未知"
                if current_mtime_ns >= cutoff_ns:
                    return False, {}, f"目录最近 {minimum_days} 天内有变化"
                latest_mtime_ns = max(latest_mtime_ns, current_mtime_ns)
                directory_count += 1
                with os.scandir(current) as entries:
                    for entry in entries:
                        entry_stat = entry.stat(follow_symlinks=False)
                        if _is_reparse(entry.path):
                            return False, {}, "目录树中出现重解析点"
                        entry_mtime_ns = int(
                            getattr(entry_stat, "st_mtime_ns", int(entry_stat.st_mtime * 1e9))
                        )
                        if entry_mtime_ns <= 0:
                            return False, {}, "文件或目录修改时间未知"
                        if entry_mtime_ns >= cutoff_ns:
                            return False, {}, f"目录中存在最近 {minimum_days} 天内新增或修改的内容"
                        latest_mtime_ns = max(latest_mtime_ns, entry_mtime_ns)
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            total_bytes += max(0, int(entry_stat.st_size))
                            file_count += 1
            except (OSError, ValueError) as exc:
                return False, {}, f"读取目录元数据失败：{type(exc).__name__}"
        return (
            True,
            {
                "total_bytes": total_bytes,
                "file_count": file_count,
                "directory_count": directory_count,
                "latest_mtime_ns": latest_mtime_ns,
                "minimum_age_days": minimum_days,
            },
            "安全复核通过",
        )

    def execute(self, preview_id: str, confirmation_phrase: str) -> dict[str, Any]:
        if not bool(self.cleanup_settings.get("execution_enabled", False)):
            raise PermissionError("清理执行功能已在设置中关闭。")
        plan = self._get_valid_plan(preview_id)
        if plan["blockers"]:
            raise ValueError("Preview 含阻塞项，不能执行。")
        if confirmation_phrase != plan["confirmation_phrase"]:
            raise ValueError("确认文字不匹配。")
        if not plan["items"]:
            raise ValueError("没有可执行项目。")

        for item in plan["items"]:
            ok, current_snapshot, reason = self._inspect_execution_source(str(item.get("path", "")))
            if not ok:
                raise ValueError(f"执行前目录复核失败：{reason}，请重新扫描并生成 Preview。")
            if current_snapshot != dict(item.get("source_snapshot", {})):
                raise ValueError("目录自 Preview 后已发生变化，请重新扫描并生成 Preview。")

        quarantine_root = self._quarantine_root()
        execution_id = "exec-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        execution_root = quarantine_root.resolve() / execution_id
        execution_root.mkdir(parents=True, exist_ok=False)

        estimated = int(plan["estimated_bytes"])
        free = shutil.disk_usage(execution_root).free
        if estimated > 0 and free < int(estimated * 1.1):
            raise OSError("隔离区所在磁盘空间不足，拒绝执行。")

        manifest_rows: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []
        moved_bytes = 0
        for item in plan["items"]:
            source_root = os.path.abspath(str(item["path"]))
            if str(item.get("risk")) != "Low" or str(item.get("action")) != "quarantine_contents":
                failures.append({"path": source_root, "message": "风险或动作不在执行白名单。"})
                continue
            if not self._source_is_safe(source_root):
                failures.append({"path": source_root, "message": "路径安全校验失败。"})
                continue
            if _is_under(str(execution_root), source_root) or _is_under(source_root, str(execution_root)):
                failures.append({"path": source_root, "message": "隔离区与源目录发生包含关系。"})
                continue

            drive_label = os.path.splitdrive(source_root)[0].rstrip(":") or "ROOT"
            for current, dirs, files in os.walk(source_root, topdown=True, followlinks=False):
                dirs[:] = [name for name in dirs if not _is_reparse(os.path.join(current, name))]
                for filename in files:
                    original = os.path.join(current, filename)
                    try:
                        if _is_reparse(original):
                            continue
                        file_stat = os.stat(original, follow_symlinks=False)
                        minimum_days = int(item["source_snapshot"]["minimum_age_days"])
                        cutoff = time.time() - minimum_days * 24 * 60 * 60
                        if float(file_stat.st_mtime) >= cutoff:
                            failures.append({"path": original, "message": "文件在安全复核后出现近期变化，已跳过。"})
                            continue
                        size = int(file_stat.st_size)
                        _file_drive, file_tail = os.path.splitdrive(os.path.abspath(original))
                        relative_on_volume = file_tail.lstrip("\\/")
                        destination = execution_root / drive_label / relative_on_volume
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        if destination.exists():
                            destination = destination.with_name(destination.name + "." + secrets.token_hex(4))
                        shutil.move(original, destination)
                        moved_bytes += size
                        manifest_rows.append(
                            {
                                "source": original,
                                "quarantine": str(destination),
                                "size_bytes": size,
                                "status": "moved",
                            }
                        )
                    except OSError as exc:
                        failures.append({"path": original, "message": str(exc)})

        manifest = {
            "schema_version": 1,
            "execution_id": execution_id,
            "preview_id": preview_id,
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "mode": "quarantine",
            "moved_files": len(manifest_rows),
            "moved_bytes": moved_bytes,
            "moved_gb": round(moved_bytes / 1024**3, 3),
            "failures": failures,
            "items": manifest_rows,
        }
        manifest_path = self.data_root / "manifests" / f"{execution_id}.json"
        _atomic_json(manifest_path, manifest)
        manifest["manifest_path"] = str(manifest_path.resolve())
        return manifest

    def rollback(self, execution_id: str) -> dict[str, Any]:
        if not execution_id.startswith("exec-") or any(token in execution_id for token in ("/", "\\", "..")):
            raise ValueError("执行编号格式无效。")
        manifest_path = self.data_root / "manifests" / f"{execution_id}.json"
        if not manifest_path.is_file():
            raise FileNotFoundError("找不到回滚清单。")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        quarantine_root = self._quarantine_root()
        expected_execution_root = quarantine_root.resolve() / execution_id
        restored: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []
        for row in reversed(list(manifest.get("items", []))):
            source = Path(str(row["source"]))
            quarantined = Path(str(row["quarantine"]))
            try:
                if not _is_under(str(quarantined.resolve()), str(expected_execution_root)):
                    raise PermissionError("隔离文件路径超出本次执行目录，拒绝回滚。")
                if source.exists():
                    raise FileExistsError("原位置已经存在同名文件，拒绝覆盖。")
                if not quarantined.is_file():
                    raise FileNotFoundError("隔离文件不存在。")
                source.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(quarantined), str(source))
                restored.append({"source": str(source), "size_bytes": int(row.get("size_bytes", 0))})
            except OSError as exc:
                failures.append({"path": str(source), "message": str(exc)})
        result = {
            "schema_version": 1,
            "execution_id": execution_id,
            "rolled_back_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "restored_files": len(restored),
            "restored_bytes": sum(int(row["size_bytes"]) for row in restored),
            "failures": failures,
        }
        _atomic_json(self.data_root / "manifests" / f"{execution_id}.rollback.json", result)
        return result
