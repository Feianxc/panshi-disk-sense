"""Explain Windows paths in plain Chinese using local, auditable evidence."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable


RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3}


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)).rstrip("\\/")


def _expand_rule_path(path: str) -> str:
    """Expand portable rule placeholders such as %USERPROFILE%."""

    return os.path.expandvars(path)


def _is_under(path: str, parent: str) -> bool:
    candidate = _norm(path)
    root = _norm(parent)
    return candidate == root or candidate.startswith(root + os.sep)


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ValueError(f"JSON root must be an object: {path}")
    return payload


def discover_installed_apps() -> list[dict[str, str]]:
    """Return uninstall-registry app names and install locations.

    Registry failure is a normal degraded state.  No app data is modified.
    """

    if os.name != "nt":
        return []
    try:
        import winreg  # type: ignore
    except ImportError:
        return []

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    rows: dict[tuple[str, str], dict[str, str]] = {}
    for hive, key_path in roots:
        try:
            root = winreg.OpenKey(hive, key_path)
        except OSError:
            continue
        with root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                try:
                    child_name = winreg.EnumKey(root, index)
                    child = winreg.OpenKey(root, child_name)
                except OSError:
                    continue
                with child:
                    try:
                        name = str(winreg.QueryValueEx(child, "DisplayName")[0]).strip()
                    except OSError:
                        name = ""
                    try:
                        location = str(winreg.QueryValueEx(child, "InstallLocation")[0]).strip().strip('"')
                    except OSError:
                        location = ""
                    if not name or not location or not os.path.isabs(location):
                        continue
                    normalized = _norm(location)
                    rows[(name.casefold(), normalized)] = {
                        "name": name,
                        "location": os.path.abspath(location),
                        "normalized": normalized,
                    }
    return sorted(rows.values(), key=lambda row: len(row["normalized"]), reverse=True)


class SemanticEngine:
    def __init__(self, knowledge_path: Path, user_labels_path: Path) -> None:
        self.knowledge_path = knowledge_path
        self.user_labels_path = user_labels_path
        self.knowledge_rules = list(_read_json(knowledge_path).get("rules", []))
        self.user_rules = list(_read_json(user_labels_path).get("rules", []))
        self.installed_apps = discover_installed_apps()

    @staticmethod
    def _rule_matches(rule: dict[str, Any], path: str) -> bool:
        normalized = _norm(path)
        basename = os.path.basename(normalized).casefold()

        exact_names = [str(item).casefold() for item in rule.get("basename_exact", [])]
        if exact_names and basename not in exact_names:
            return False

        prefixes = [_expand_rule_path(str(item)) for item in rule.get("path_prefix", [])]
        if prefixes and not any(_is_under(normalized, prefix) for prefix in prefixes):
            return False

        contains = [_expand_rule_path(str(item)).casefold() for item in rule.get("path_contains", [])]
        if contains and not any(token in normalized.casefold() for token in contains):
            return False

        pattern = rule.get("path_regex")
        if pattern and re.search(str(pattern), path, flags=re.IGNORECASE) is None:
            return False
        return bool(exact_names or prefixes or contains or pattern)

    @staticmethod
    def _rule_specificity(rule: dict[str, Any]) -> tuple[int, int]:
        """Prefer precise child-path evidence over broad system prefixes."""

        score = 0
        detail = 0
        exact = [str(item) for item in rule.get("basename_exact", [])]
        prefixes = [str(item) for item in rule.get("path_prefix", [])]
        contains = [str(item) for item in rule.get("path_contains", [])]
        if exact:
            score += 400
            detail += max(len(item) for item in exact)
        if contains:
            score += 300
            detail += max(len(item) for item in contains)
        if rule.get("path_regex"):
            score += 200
            detail += len(str(rule.get("path_regex")))
        if prefixes:
            score += 100
            detail += max(len(item) for item in prefixes)
        return score, detail

    def _best_rule(self, rules: list[dict[str, Any]], path: str) -> dict[str, Any] | None:
        matches = [rule for rule in rules if self._rule_matches(rule, path)]
        if not matches:
            return None
        return max(matches, key=self._rule_specificity)

    def _best_inherited_rule(
        self, rules: list[dict[str, Any]], path: str
    ) -> tuple[dict[str, Any], str] | None:
        """Find the nearest explicitly inheritable ancestor rule."""

        current = os.path.dirname(os.path.normpath(path))
        while current and os.path.dirname(current) != current:
            matches = [
                rule
                for rule in rules
                if bool(rule.get("inherit_to_descendants", False)) and self._rule_matches(rule, current)
            ]
            if matches:
                return max(matches, key=self._rule_specificity), current
            current = os.path.dirname(current)
        return None

    @staticmethod
    def _result_from_rule(rule: dict[str, Any], method: str) -> dict[str, Any]:
        return {
            "rule_id": str(rule.get("id", "unknown-rule")),
            "label": str(rule.get("label", "已识别目录")),
            "category": str(rule.get("category", "数据")),
            "owner": str(rule.get("owner", "未知应用")),
            "description": str(rule.get("description", "")),
            "risk": str(rule.get("risk", "Medium")),
            "advice": str(rule.get("advice", "先确认用途，再决定是否处理。")),
            "confidence": float(rule.get("confidence", 0.8)),
            "method": method,
            "evidence": [
                {
                    "source": method,
                    "detail": str(rule.get("evidence", "本地规则匹配")),
                }
            ],
            "ai_eligible": False,
        }

    def _structure_evidence(self, path: str, result: dict[str, Any]) -> None:
        basename = os.path.basename(_norm(path)).casefold()
        if basename != "xwechat_files" or not os.path.isdir(path):
            return
        try:
            children = {entry.name.casefold() for entry in os.scandir(path)}
        except OSError:
            return
        markers = sorted(children.intersection({"all_users", "backup"}))
        has_account = any(name.startswith("wxid_") for name in children)
        if markers or has_account:
            detail = "结构特征："
            pieces = []
            if has_account:
                pieces.append("存在 wxid_* 账号目录")
            if markers:
                pieces.append("存在 " + "/".join(markers))
            result["evidence"].append({"source": "目录结构", "detail": detail + "，".join(pieces)})
            result["confidence"] = 1.0

    def _registry_match(self, path: str) -> dict[str, Any] | None:
        normalized = _norm(path)
        for app in self.installed_apps:
            location = app["normalized"]
            if normalized == location or normalized.startswith(location + os.sep):
                return {
                    "rule_id": "registry-installed-app",
                    "label": f"已安装软件：{app['name']}",
                    "category": "软件",
                    "owner": app["name"],
                    "description": "该目录位于 Windows 卸载注册表记录的安装位置。",
                    "risk": "High",
                    "advice": "从“设置 → 应用 → 已安装的应用”卸载，不要直接删除目录。",
                    "confidence": 0.96,
                    "method": "Windows 注册表",
                    "evidence": [
                        {
                            "source": "Windows 注册表",
                            "detail": f"卸载信息中的 InstallLocation 指向 {app['location']}",
                        }
                    ],
                    "ai_eligible": False,
                }
        return None

    @staticmethod
    def _file_result(path: str) -> dict[str, Any] | None:
        extension = os.path.splitext(path)[1].casefold()
        mapping = {
            ".zip": ("压缩归档文件", "归档与备份"),
            ".rar": ("RAR 压缩归档", "归档与备份"),
            ".7z": ("7-Zip 压缩归档", "归档与备份"),
            ".mp4": ("视频文件", "个人或业务媒体"),
            ".m4v": ("视频成片", "个人或业务媒体"),
            ".db": ("应用数据库", "应用核心数据"),
            ".sqlite": ("SQLite 数据库", "应用核心数据"),
            ".vhdx": ("虚拟磁盘", "虚拟化数据"),
            ".vhd": ("虚拟磁盘", "虚拟化数据"),
            ".msi": ("Windows 安装包", "安装介质"),
        }
        if extension not in mapping:
            return None
        label, category = mapping[extension]
        high = extension in {".db", ".sqlite", ".vhd", ".vhdx", ".msi"}
        return {
            "rule_id": "file-extension",
            "label": label,
            "category": category,
            "owner": "由所在目录决定",
            "description": f"根据扩展名 {extension} 识别。",
            "risk": "High" if high else "Medium",
            "advice": "结合所在目录和备份状态人工确认，不按扩展名直接删除。",
            "confidence": 0.78,
            "method": "文件类型",
            "evidence": [{"source": "扩展名", "detail": extension}],
            "ai_eligible": False,
        }

    @staticmethod
    def _heuristic(path: str) -> dict[str, Any] | None:
        normalized = _norm(path)
        basename = os.path.basename(normalized)
        lower = normalized.casefold()
        if re.search(r"(?i)(backup|backups|archive|old|历史|备份|归档|旧版|副本)", basename):
            return {
                "rule_id": "heuristic-backup",
                "label": "疑似历史版本或备份",
                "category": "归档与备份",
                "owner": "需要确认",
                "description": "目录名包含常见的备份、历史或副本词。",
                "risk": "Medium",
                "advice": "按时间和项目状态核对；优先隔离，不直接永久删除。",
                "confidence": 0.68,
                "method": "目录名启发式",
                "evidence": [{"source": "目录名", "detail": f"名称“{basename}”含备份语义"}],
                "ai_eligible": True,
            }
        if any(token in lower for token in ("\\work\\", "\\workspace\\", "\\projects\\", "\\工作\\", "\\工作区\\")):
            return {
                "rule_id": "heuristic-work-context",
                "label": "工作或项目数据",
                "category": "业务资料",
                "owner": "用户",
                "description": "路径位于工作、工作区或项目上下文中。",
                "risk": "High",
                "advice": "默认保留；只处理已确认的构建产物、缓存或重复副本。",
                "confidence": 0.76,
                "method": "路径上下文",
                "evidence": [{"source": "父级路径", "detail": "路径包含 work/workspace/projects/工作/工作区"}],
                "ai_eligible": True,
            }
        if "cache" in basename.casefold() or basename.casefold().endswith("tmp"):
            return {
                "rule_id": "heuristic-cache-name",
                "label": "疑似应用缓存",
                "category": "可再生缓存",
                "owner": "需要确认",
                "description": "名称带 cache/tmp，但尚未识别具体应用。",
                "risk": "Medium",
                "advice": "先确认所属应用并关闭它，再生成清理 Preview。",
                "confidence": 0.64,
                "method": "目录名启发式",
                "evidence": [{"source": "目录名", "detail": "名称含 cache 或 tmp"}],
                "ai_eligible": True,
            }
        return None

    def explain(self, path: str, kind: str = "directory") -> dict[str, Any]:
        absolute = os.path.abspath(path)
        user_rule = self._best_rule(self.user_rules, absolute)
        if user_rule:
            result = self._result_from_rule(user_rule, "用户自定义规则")
            self._structure_evidence(absolute, result)
            return result

        inherited_user = self._best_inherited_rule(self.user_rules, absolute)
        if inherited_user:
            rule, ancestor = inherited_user
            result = self._result_from_rule(rule, "用户规则继承")
            result["confidence"] = min(float(result["confidence"]), 0.99)
            result["evidence"].append(
                {
                    "source": "父级目录",
                    "detail": f"父级“{os.path.basename(ancestor)}”已由用户确认，当前目录归入同一数据域。",
                }
            )
            result["inherited_from"] = ancestor
            return result

        knowledge_rule = self._best_rule(self.knowledge_rules, absolute)
        generic_rule_ids = {"windows-system", "program-files", "program-data"}
        knowledge_is_generic = bool(knowledge_rule and knowledge_rule.get("generic_container", False)) or bool(
            knowledge_rule and str(knowledge_rule.get("id")) in generic_rule_ids
        )
        if knowledge_rule and not knowledge_is_generic:
            result = self._result_from_rule(knowledge_rule, "本地知识库")
            self._structure_evidence(absolute, result)
            return result

        registry = self._registry_match(absolute)
        if registry:
            return registry

        inherited_knowledge = self._best_inherited_rule(self.knowledge_rules, absolute)
        if knowledge_rule and inherited_knowledge and knowledge_is_generic:
            inherited_rule, _inherited_ancestor = inherited_knowledge
            if self._rule_specificity(knowledge_rule) > self._rule_specificity(inherited_rule):
                result = self._result_from_rule(knowledge_rule, "本地知识库")
                self._structure_evidence(absolute, result)
                return result
        if inherited_knowledge:
            rule, ancestor = inherited_knowledge
            result = self._result_from_rule(rule, "本地知识库继承")
            result["confidence"] = min(float(result["confidence"]), 0.97)
            result["evidence"].append(
                {
                    "source": "父级目录",
                    "detail": f"父级“{os.path.basename(ancestor)}”命中本地规则，当前目录继承其所属数据域。",
                }
            )
            result["inherited_from"] = ancestor
            return result

        if knowledge_rule:
            result = self._result_from_rule(knowledge_rule, "本地知识库")
            self._structure_evidence(absolute, result)
            return result

        if kind == "file":
            file_result = self._file_result(absolute)
            if file_result:
                return file_result

        heuristic = self._heuristic(absolute)
        if heuristic:
            return heuristic

        basename = os.path.basename(_norm(absolute)) or absolute
        return {
            "rule_id": "unknown",
            "label": "暂未识别",
            "category": "待确认",
            "owner": "未知",
            "description": f"本地规则尚不能可靠判断“{basename}”属于哪个应用或业务。",
            "risk": "High",
            "advice": "不要删除；可添加用户标签，或在同意隐私说明后用 DeepSeek 辅助判断。",
            "confidence": 0.2,
            "method": "无可靠证据",
            "evidence": [{"source": "本地分析", "detail": "知识库、用户规则和安装注册表均未命中"}],
            "ai_eligible": True,
        }

    def explain_many(self, paths: Iterable[str]) -> list[dict[str, Any]]:
        return [self.explain(path) for path in paths]
