from __future__ import annotations

import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]


class FrontendContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (PROJECT / "frontend/index.html").read_text(encoding="utf-8")
        cls.css = (PROJECT / "frontend/styles.css").read_text(encoding="utf-8")
        cls.js = (PROJECT / "frontend/app.js").read_text(encoding="utf-8")

    def test_assets_are_local_and_csp_compatible(self) -> None:
        self.assertNotRegex(self.html, r'(?:src|href)=["\']https?://')
        self.assertNotIn(" style=", self.html)
        self.assertNotRegex(self.html, r"on(?:click|change|input)=")
        self.assertIn('src="./app.js"', self.html)
        self.assertIn('href="./styles.css"', self.html)

    def test_mutating_api_uses_csrf(self) -> None:
        self.assertIn("X-DiskSense-CSRF", self.js)
        self.assertIn("csrf_token", self.js)

    def test_ai_settings_support_provider_model_url_and_local_secret(self) -> None:
        self.assertIn('id="aiProviderSelect"', self.html)
        self.assertIn('id="aiModelInput"', self.html)
        self.assertIn('id="aiBaseUrlInput"', self.html)
        self.assertIn('id="aiApiKeyInput" type="password"', self.html)
        self.assertIn('api("/api/ai/settings"', self.js)
        self.assertIn("AI 大模型解释", self.html)
        self.assertNotIn("向 DeepSeek", self.html)
        self.assertNotRegex(
            self.js,
            r"(?:localStorage|sessionStorage)\.setItem\([^\n]*(?:apiKey|aiApiKey|API Key)",
        )

    def test_ai_contract_uses_server_side_directory_id(self) -> None:
        self.assertIn("directory_id: directoryId(item)", self.js)
        self.assertIn("consent: true", self.js)
        ai_call = self.js.split('api("/api/ai/explain"', 1)[1].split("});", 1)[0]
        self.assertNotIn("path: item.path", ai_call)
        self.assertNotIn("force:", ai_call)

    def test_ai_assist_never_replaces_local_semantics(self) -> None:
        self.assertIn("item.ai_assist = normalizeAiAssist", self.js)
        self.assertNotRegex(self.js, r"item\.semantic\s*=")
        self.assertIn("本地判断 / 用户规则", self.js)
        self.assertIn("AI 补充 · 待确认", self.js)
        self.assertIn("AI risk/action/executable fields never enter", self.js)
        self.assertIn("不参与清理", self.js)

    def test_ai_connection_has_persistent_explicit_states(self) -> None:
        self.assertIn('id="aiConnectionStatus" role="status" aria-live="polite"', self.html)
        for label in (
            "未配置",
            "密钥已保存 · 尚未测试",
            "正在测试",
            "已连接 · 本次已验证",
            "测试失败",
            "未保存更改",
        ):
            self.assertIn(label, self.js)
        self.assertIn("aiCredentialSlotMatchesSaved", self.js)
        self.assertIn("aiCredentialSlotSignature(status.provider, status.base_url)", self.js)
        self.assertIn("aiConnectionError", self.js)

    def test_model_discovery_is_explicit_safe_and_non_destructive(self) -> None:
        self.assertIn('id="refreshAiModelsButton"', self.html)
        self.assertIn('id="aiModelDiscoveryStatus" role="status" aria-live="polite"', self.html)
        models_call = self.js.split('api("/api/ai/models"', 1)[1].split(");", 1)[0]
        self.assertIn('body: {}', models_call)
        self.assertNotIn("provider:", models_call)
        self.assertNotIn("base_url:", models_call)
        self.assertNotIn("api_key:", models_call)
        self.assertIn("if (!aiDraftMatchesSaved(saved))", self.js)
        self.assertIn("当前模型未自动更改", self.js)
        self.assertIn("服务返回 0 个模型", self.js)
        self.assertIn("可继续手动填写模型 ID", self.js)
        self.assertIn('provider?.model_field_label || "模型 ID"', self.js)

    def test_model_picker_shows_all_choices_without_native_datalist_filtering(self) -> None:
        self.assertNotIn("<datalist", self.html)
        self.assertNotIn('list="aiModelSuggestions"', self.html)
        self.assertIn('id="aiModelInput" type="text" role="combobox"', self.html)
        self.assertIn('id="aiModelPickerButton"', self.html)
        self.assertIn('id="aiModelOptions" role="listbox"', self.html)
        self.assertIn("function availableModelOptions(provider)", self.js)
        self.assertIn("...normalizedModelList(provider?.models)", self.js)
        self.assertIn("...normalizedModelList(discovered)", self.js)
        self.assertIn('option.setAttribute("role", "option")', self.js)
        self.assertIn("input.value = String(model)", self.js)
        self.assertIn("else openModelPicker(true)", self.js)
        self.assertIn(".model-options", self.css)
        self.assertIn(".model-option[aria-selected=\"true\"]", self.css)

    def test_ai_settings_use_progressive_disclosure(self) -> None:
        advanced = self.html.split('id="advancedAiConnection"', 1)[1].split("</details>", 1)[0]
        self.assertIn("高级连接与隐私", advanced)
        self.assertIn('id="aiBaseUrlInput"', advanced)
        self.assertIn('id="previewAiPayloadButton"', advanced)
        self.assertIn('id="clearAiKeyButton"', advanced)
        self.assertIn('id="saveAiSettingsButton"', advanced)
        self.assertIn('id="saveAndTestAiButton"', self.html)

    def test_inspector_traps_focus_and_inerts_background(self) -> None:
        self.assertIn('node.toggleAttribute("inert", inactive)', self.js)
        self.assertIn("trapInspectorFocus(event)", self.js)
        self.assertIn("containInspectorFocus", self.js)
        self.assertIn("state.inspectorReturnFocus.focus", self.js)
        self.assertIn('event.key === "Escape"', self.js)
        self.assertIn('id="inspector" role="dialog" aria-modal="true"', self.html)

    def test_preview_renders_local_safety_receipt(self) -> None:
        self.assertIn("item?.safety_receipt?.checks", self.js)
        self.assertIn("项本地安全核验已通过", self.js)
        self.assertIn("safety-check-strip", self.js)
        self.assertIn(".safety-receipt", self.css)

    def test_history_distinguishes_interrupted_partial_and_untrusted_records(self) -> None:
        for state, label in (
            ("running", "隔离批次 · 执行中断"),
            ("partial", "隔离批次 · 部分完成"),
            ("rollback_partial", "隔离批次 · 部分已恢复"),
            ("integrity_error", "隔离批次 · 记录无法验证"),
            ("legacy_read_only", "旧版隔离记录 · 仅查看"),
        ):
            self.assertIn(state, self.js)
            self.assertIn(label, self.js)
        self.assertIn("rollback_available", self.js)
        self.assertIn('execution.state = String(result.state', self.js)
        self.assertIn("已经完成恢复的项目不会重复处理", self.js)
        self.assertIn("result.reconciled_files", self.js)
        self.assertIn("经内容核验后完成中断对账", self.js)
        self.assertIn(".history-state-note", self.css)

    def test_privacy_copy_does_not_overclaim_anonymity(self) -> None:
        self.assertNotIn("去标识化", self.html)
        self.assertNotIn("去标识化", self.js)
        self.assertIn("末级名称仍可能敏感", self.js)
        self.assertIn("末级名称仍可能敏感", self.html)

    def test_touch_targets_and_accessibility_preferences_are_preserved(self) -> None:
        self.assertIn("min-height: 44px", self.css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", self.css)
        self.assertIn("@media (forced-colors: active)", self.css)
        self.assertIn('aria-busy="false"', self.html)

    def test_default_scan_scope_comes_from_config(self) -> None:
        self.assertIn("config.default_drives", self.js)
        self.assertIn("state.scanDrives.add(drives[0].drive)", self.js)

    def test_historical_report_does_not_replace_live_drive_inventory(self) -> None:
        apply_report = self.js.split("function applyReportPayload", 1)[1].split("async function loadLatestReport", 1)[0]
        self.assertNotIn("state.drives = reportDrives", apply_report)
        self.assertIn("...state.drives, ...reportDriveSummaries()", self.js)

    def test_ai_enabled_preference_is_server_persisted(self) -> None:
        self.assertIn("state.aiEnabled = Boolean(aiStatus().enabled)", self.js)
        preference = self.js.split("async function setAiEnabledPreference", 1)[1].split("function confirmClearAiKey", 1)[0]
        self.assertIn('api("/api/ai/settings"', preference)
        self.assertIn("body: { enabled: state.aiEnabled }", preference)
        self.assertNotIn('sessionStorage.setItem("diskSense.aiEnabled"', self.js)

    def test_preview_separates_release_and_quarantine_growth(self) -> None:
        self.assertIn("source_release_bytes", self.js)
        self.assertIn("quarantine_growth_bytes", self.js)
        self.assertIn("permanent_release_bytes", self.js)
        self.assertIn("真实隔离执行默认关闭", self.js)

    def test_large_directory_list_is_debounced_and_bounded(self) -> None:
        self.assertIn("directoryVisibleLimit: 240", self.js)
        self.assertIn("window.setTimeout(renderDirectories, 120)", self.js)
        self.assertIn("document.createDocumentFragment()", self.js)
        self.assertIn("继续显示", self.js)


if __name__ == "__main__":
    unittest.main()
