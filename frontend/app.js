(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const DEMO_MODE = new URLSearchParams(window.location.search).get("demo") === "1";
  const stageNames = {
    queued: "正在排队",
    prepare: "正在读取磁盘信息",
    scan: "正在深入扫描大目录",
    aggregate: "正在汇总目录大小",
    explain: "正在生成中文解释与建议",
    complete: "扫描完成",
  };

  const state = {
    config: {},
    drives: [],
    report: null,
    suggestions: [],
    selectedDrive: null,
    scanDrives: new Set(),
    selectedDirectoryId: null,
    selectedSuggestions: new Set(),
    directoryFilter: "all",
    directorySearch: "",
    directoryVisibleLimit: 240,
    directorySearchTimer: null,
    cleanupPreview: null,
    inspectorReturnFocus: null,
    executions: [],
    view: "overview",
    pollTimer: null,
    serviceReady: false,
    aiEnabled: false,
    aiFormHydrated: false,
    aiConnectionPhase: "idle",
    aiConnectionError: "",
    aiConnectionVerifiedSignature: "",
    aiModelDiscovery: {
      phase: "idle",
      slot: "",
      models: [],
      updatedAt: null,
      error: "",
    },
    aiModelOptions: [],
    demo: DEMO_MODE,
  };

  class ApiError extends Error {
    constructor(message, status, payload) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.payload = payload;
    }
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function idempotencyKey(prefix) {
    const suffix = globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    return `${prefix}-${suffix}`;
  }

  function redactSecrets(value) {
    return String(value ?? "")
      .replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, "[密钥已隐藏]")
      .replace(/(authorization\s*[:=]\s*bearer\s+)[^\s,;]+/gi, "$1[已隐藏]");
  }

  function errorMessage(error) {
    if (!error) return "操作未完成，请稍后重试。";
    const payload = error.payload;
    const message = payload?.error?.messageZh
      || payload?.error?.message
      || (typeof payload?.error === "string" ? payload.error : null)
      || payload?.message_zh
      || payload?.message
      || payload?.detail
      || error.message;
    return redactSecrets(message || "操作未完成，请稍后重试。");
  }

  async function api(path, options = {}) {
    const method = options.method || "GET";
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    if (!/^(GET|HEAD)$/i.test(method)) {
      const csrfToken = state.config?.csrf_token || state.config?.config?.csrf_token;
      if (csrfToken) headers["X-DiskSense-CSRF"] = csrfToken;
    }
    const init = { method, headers, credentials: "same-origin" };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json; charset=utf-8";
      init.body = JSON.stringify(options.body);
    }
    const response = await fetch(path, init);
    const raw = await response.text();
    let payload = null;
    if (raw) {
      try {
        payload = JSON.parse(raw);
      } catch {
        payload = { message: raw.slice(0, 500) };
      }
    }
    if (!response.ok) {
      throw new ApiError(errorMessage({ payload, message: `HTTP ${response.status}` }), response.status, payload);
    }
    return payload ?? {};
  }

  function formatBytes(bytes, digits = 2) {
    const value = Number(bytes || 0);
    if (!Number.isFinite(value) || value <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB", "PB"];
    const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
    const scaled = value / (1024 ** index);
    const decimals = index === 0 ? 0 : scaled >= 100 ? 0 : scaled >= 10 ? 1 : digits;
    return `${scaled.toLocaleString("zh-CN", { maximumFractionDigits: decimals, minimumFractionDigits: decimals })} ${units[index]}`;
  }

  function formatDate(value) {
    if (!value) return "时间未知";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  }

  function basename(path) {
    const parts = String(path || "").replace(/[\\/]+$/, "").split(/[\\/]/);
    return parts.pop() || path || "[未知目录]";
  }

  function shortDirectoryPath(item) {
    const raw = String(item?.path || item?.displayName || item?.name || "[未知目录]").replace(/[\\/]+$/, "");
    const parts = raw.split(/[\\/]/).filter(Boolean);
    if (parts.length <= 1) return parts[0] || raw;
    if (parts.length === 2 && /:$/.test(parts[0])) return parts.join("\\");
    return `…\\${parts.slice(-2).join("\\")}`;
  }

  function normalizeDriveId(value) {
    return String(value || "").trim().replace(/[\\/]+$/, "").toUpperCase();
  }

  function directoryId(item) {
    return String(item?.id || item?.nodeId || item?.path || item?.displayName || "");
  }

  function semanticOf(item) {
    const semantic = item?.semantic || item?.annotation || {};
    const confidenceRaw = semantic.confidence ?? item?.confidence ?? 0;
    const normalizedConfidence = Number(confidenceRaw) > 1 ? Number(confidenceRaw) / 100 : Number(confidenceRaw || 0);
    const evidence = Array.isArray(semantic.evidence)
      ? semantic.evidence
      : Array.isArray(item?.evidence)
        ? item.evidence.map((row) => ({ source: row.type || row.source || "本地规则", detail: row.summaryZh || row.detail || "" }))
        : [];
    return {
      rule_id: semantic.rule_id || semantic.ruleId || "unclassified",
      label: semantic.label || item?.labelZh || item?.displayName || item?.name || "暂未识别",
      category: semantic.category || item?.category || "待确认",
      owner: semantic.owner || "未知",
      description: semantic.description || item?.descriptionZh || "尚无足够本地证据说明这个目录的用途。",
      risk: semantic.risk || item?.riskLevel || "High",
      advice: semantic.advice || item?.adviceZh || "先确认用途，不要直接删除。",
      confidence: Math.max(0, Math.min(normalizedConfidence, 1)),
      method: semantic.method || item?.method || (evidence.length ? "本地规则" : "暂无可靠依据"),
      evidence,
      ai_eligible: Boolean(semantic.ai_eligible ?? item?.aiEligible ?? evidence.length === 0),
      privacy_note: semantic.privacy_note || null,
    };
  }

  function safeAiCopy(value, fallback = "", limit = 240) {
    const text = String(value ?? fallback)
      .replace(new RegExp(`去${"标识化"}`, "g"), "受限目录特征")
      .replace(/脱敏/g, "最小化发送")
      .trim();
    return (text || String(fallback || "")).slice(0, limit);
  }

  function normalizeAiAssist(incoming) {
    if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) return null;
    const rawConfidence = Number(incoming.confidence ?? .5);
    const confidence = Number.isFinite(rawConfidence)
      ? Math.max(0, Math.min(rawConfidence > 1 ? rawConfidence / 100 : rawConfidence, .85))
      : .5;
    const evidence = Array.isArray(incoming.evidence)
      ? incoming.evidence.slice(0, 8).map((row) => ({
          source: safeAiCopy(row?.source, "AI 大模型", 64),
          detail: safeAiCopy(row?.detail || row?.summaryZh || row?.reason, "基于受限目录特征给出的补充解释。"),
        }))
      : [{
          source: "AI 大模型",
          detail: safeAiCopy(incoming.reason, "基于受限目录特征给出的补充解释。"),
        }];
    const providerId = safeAiCopy(incoming.provider, "", 80);
    const providerLabel = safeAiCopy(
      incoming.provider_label || aiProvider(providerId)?.label || providerId,
      "AI 大模型",
      100,
    );
    return {
      schema_version: 1,
      label: safeAiCopy(incoming.label, "用途待确认", 80),
      category: safeAiCopy(incoming.category, "待确认", 48),
      owner: safeAiCopy(incoming.owner, "未知", 80),
      description: safeAiCopy(incoming.description, "模型没有返回可用的用途说明。"),
      confidence,
      evidence,
      provider: providerId,
      provider_label: providerLabel,
      model: safeAiCopy(incoming.model, aiStatus().model || "未标明模型", 120),
      privacy_note: safeAiCopy(
        incoming.privacy_note,
        "仅发送末级目录名与大小、数量、扩展名和结构等受限特征；末级目录名仍可能包含敏感信息。",
      ),
      received_at: incoming.received_at || new Date().toISOString(),
    };
  }

  function aiAssistOf(item) {
    return normalizeAiAssist(item?.ai_assist || item?.aiAssist || null);
  }

  function normalizeReportPayload(payload) {
    if (!payload || typeof payload !== "object") return { report: null, suggestions: [], executions: [] };
    const envelope = payload.data && typeof payload.data === "object" ? payload.data : payload;
    const report = envelope.report || envelope.latest_report || (Array.isArray(envelope.directories) ? envelope : null);
    const suggestions = envelope.suggestions || report?.suggestions || envelope.cleanup_suggestions || [];
    const executions = envelope.executions || envelope.history || envelope.audit || [];
    return {
      report: report && typeof report === "object" ? report : null,
      suggestions: Array.isArray(suggestions) ? suggestions : [],
      executions: Array.isArray(executions) ? executions : [],
    };
  }

  function normalizeDrives(payload) {
    const rows = Array.isArray(payload) ? payload : payload?.drives || payload?.volumes || payload?.items || [];
    return rows.map((row) => {
      if (typeof row === "string") return { drive: normalizeDriveId(row), root: row };
      return {
        ...row,
        drive: normalizeDriveId(row.drive || row.id || row.volume || row.root),
        total_bytes: Number(row.total_bytes ?? row.totalBytes ?? 0),
        used_bytes: Number(row.used_bytes ?? row.usedBytes ?? 0),
        free_bytes: Number(row.free_bytes ?? row.freeBytes ?? 0),
        free_percent: Number(row.free_percent ?? row.freePercent ?? 0),
      };
    }).filter((row) => row.drive);
  }

  function reportDriveSummaries() {
    return normalizeDrives(state.report?.drive_summaries || state.report?.drives || []);
  }

  function mergedDrives() {
    const map = new Map();
    for (const drive of [...state.drives, ...reportDriveSummaries()]) {
      const current = map.get(drive.drive) || {};
      map.set(drive.drive, { ...current, ...drive });
    }
    return [...map.values()];
  }

  function directoriesForDrive() {
    const rows = Array.isArray(state.report?.directories) ? state.report.directories : [];
    if (!state.selectedDrive) return rows;
    return rows.filter((item) => normalizeDriveId(item.drive || String(item.path || "").slice(0, 2)) === state.selectedDrive);
  }

  function topLevelDirectories(limit = 8) {
    const all = directoriesForDrive();
    let rows = all.filter((item) => Number(item.depth) === 1);
    if (!rows.length) rows = all;
    return rows.sort((a, b) => Number(b.size_bytes || b.logicalBytes || 0) - Number(a.size_bytes || a.logicalBytes || 0)).slice(0, limit);
  }

  function confidenceInfo(value) {
    const percent = Math.round(Number(value || 0) * 100);
    if (percent >= 85) return { level: "high", label: `高置信度 ${percent}%` };
    if (percent >= 60) return { level: "medium", label: `中等把握 ${percent}%` };
    if (percent > 0) return { level: "low", label: `低置信度 ${percent}%` };
    return { level: "low", label: "暂未识别" };
  }

  function normalizedRisk(value) {
    const raw = String(value || "High");
    if (/low/i.test(raw)) return "Low";
    if (/medium/i.test(raw)) return "Medium";
    return "High";
  }

  function riskInfo(value, semantic = {}) {
    const risk = normalizedRisk(value);
    if (risk === "Low") return { risk, label: "低风险 · 可再生缓存" };
    if (risk === "Medium") return { risk, label: semantic.category === "系统管理缓存" ? "系统管理 · 请用 Windows 清理" : "需确认 · 不直接删除" };
    return { risk, label: "高风险 · 禁止直接清理" };
  }

  function evidenceSummary(semantic) {
    if (!semantic.evidence.length) return "暂无可靠依据，保持高风险并等待确认。";
    return semantic.evidence.slice(0, 3).map((row) => row.detail || row.summaryZh || row.source).filter(Boolean).join("；");
  }

  function driveHealth(drive) {
    const total = Number(drive.total_bytes || 0);
    const free = Number(drive.free_bytes || 0);
    const freePercent = drive.free_percent || (total ? free / total * 100 : 0);
    if (freePercent < 5) return { className: "is-critical", label: "空间严重不足" };
    if (freePercent < 12) return { className: "is-tight", label: "空间紧张" };
    return { className: "", label: "空间正常" };
  }

  function showNotice(title, message, kind = "warning") {
    const notice = $("#globalNotice");
    $("#noticeTitle").textContent = title;
    $("#noticeMessage").textContent = message;
    notice.dataset.kind = kind;
    notice.hidden = false;
  }

  function hideNotice() {
    $("#globalNotice").hidden = true;
  }

  function toast(message, kind = "info") {
    const node = element("div", `toast${kind === "error" ? " is-error" : ""}`, message);
    $("#toastRegion").append(node);
    window.setTimeout(() => node.remove(), 4200);
  }

  function setServiceStatus(status, text) {
    $("#serviceDot").dataset.state = status;
    $("#serviceStatus").textContent = text;
  }

  function setView(view, focusMain = false) {
    if (view !== state.view) closeInspectorDrawer(false);
    state.view = view;
    $$("[data-view]").forEach((section) => {
      const active = section.dataset.view === view;
      section.hidden = !active;
      section.classList.toggle("is-active", active);
    });
    $$("[data-view-target]").forEach((button) => {
      const active = button.dataset.viewTarget === view;
      button.classList.toggle("is-active", active);
      if (active) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    });
    if (view === "directories") renderDirectories();
    if (view === "cleanup") renderCleanup();
    if (view === "history") renderHistory();
    if (view === "settings") renderAiStatus();
    if (focusMain) $("#mainContent").focus({ preventScroll: true });
  }

  function renderDrives() {
    const drives = mergedDrives();
    const choices = $("#driveChoices");
    const select = $("#activeDriveSelect");
    choices.replaceChildren();
    select.replaceChildren();

    if (!drives.length) {
      choices.append(element("p", "muted small", "没有读取到磁盘。请确认本地服务已启动。"));
      const option = element("option", "", "暂无磁盘");
      option.value = "";
      select.append(option);
      return;
    }

    if (!state.selectedDrive || !drives.some((row) => row.drive === state.selectedDrive)) {
      state.selectedDrive = drives[0].drive;
    }
    if (!state.scanDrives.size) {
      const config = state.config?.config || state.config || {};
      const defaults = Array.isArray(config.default_drives) ? config.default_drives.map(normalizeDriveId) : [];
      const available = new Set(drives.map((drive) => drive.drive));
      defaults.filter((drive) => available.has(drive)).forEach((drive) => state.scanDrives.add(drive));
      if (!state.scanDrives.size) state.scanDrives.add(drives[0].drive);
    }

    for (const drive of drives) {
      const label = element("label", "drive-choice");
      const checkbox = element("input");
      checkbox.type = "checkbox";
      checkbox.value = drive.drive;
      checkbox.checked = state.scanDrives.has(drive.drive);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) state.scanDrives.add(drive.drive);
        else state.scanDrives.delete(drive.drive);
        updateScanButton();
      });

      const copy = element("span", "drive-choice-copy");
      const title = element("span", "drive-choice-title");
      title.append(element("strong", "", `${drive.drive} 盘`));
      title.append(element("code", "", formatBytes(drive.free_bytes)));
      const small = element("small", "", drive.total_bytes ? `可用 / 共 ${formatBytes(drive.total_bytes)}` : "等待扫描统计");
      const bar = element("span", "drive-mini-bar");
      const health = driveHealth(drive);
      bar.classList.add(health.className || "is-normal");
      const fill = element("span");
      fill.style.width = `${Math.max(0, Math.min(100, drive.total_bytes ? drive.used_bytes / drive.total_bytes * 100 : 0))}%`;
      bar.append(fill);
      copy.append(title, small, bar);
      label.append(checkbox, copy);
      choices.append(label);

      const option = element("option", "", `${drive.drive} 盘`);
      option.value = drive.drive;
      option.selected = drive.drive === state.selectedDrive;
      select.append(option);
    }
    updateScanButton();
  }

  function updateScanButton() {
    const button = $("#scanButton");
    button.disabled = state.scanDrives.size === 0 || button.dataset.busy === "true";
  }

  function renderDriveSummary() {
    const container = $("#driveSummary");
    container.replaceChildren();
    const drive = mergedDrives().find((row) => row.drive === state.selectedDrive);
    if (!drive || !drive.total_bytes) {
      container.append(element("div", "empty-inline", "扫描完成后，这里会显示真实磁盘占用。"));
      return;
    }

    const health = driveHealth(drive);
    const content = element("div", "drive-summary-content");
    const left = element("div");
    const statusLine = element("div", "drive-status-line");
    statusLine.append(element("span", "drive-letter", drive.drive));
    const healthBadge = element("span", `drive-health ${health.className}`.trim(), health.label);
    statusLine.append(healthBadge);
    const freePercent = drive.free_percent || drive.free_bytes / drive.total_bytes * 100;
    const recommendation = freePercent < 12
      ? "建议先处理可再生缓存，再检查大型个人或业务资料。"
      : "当前空间尚可，优先整理而不是激进删除。";
    left.append(statusLine, element("p", "drive-meta", `${recommendation} 当前可用 ${formatBytes(drive.free_bytes)}。`));
    const coverage = state.report?.semantic_coverage;
    if (coverage) {
      const details = element("details", "coverage-details");
      details.append(
        element("summary", "", "扫描说明"),
        element(
          "p",
          "coverage-line",
          `已解释 ${Number(coverage.recognized_percent || 0).toFixed(1)}% 的大目录；一级目录空间覆盖 ${Number(coverage.top_level_space_coverage_percent || 0).toFixed(1)}%。`,
        ),
      );
      left.append(details);
    }

    const right = element("div");
    const copy = element("div", "capacity-copy");
    copy.append(element("strong", "", `已用 ${formatBytes(drive.used_bytes)}`));
    copy.append(element("span", "", `共 ${formatBytes(drive.total_bytes)}`));
    const bar = element("div", `capacity-bar ${health.className}`.trim());
    const fill = element("span");
    fill.style.width = `${Math.max(0, Math.min(100, drive.used_bytes / drive.total_bytes * 100))}%`;
    bar.append(fill);
    right.append(copy, bar);
    content.append(left, right);
    container.append(content);
  }

  function renderStrata() {
    const container = $("#strataScale");
    container.replaceChildren();
    const rows = topLevelDirectories(5);
    if (!rows.length) {
      container.append(element("div", "strata-empty", "等待扫描"));
      return;
    }
    const maxSize = Math.max(...rows.map((row) => Number(row.size_bytes || row.logicalBytes || 0)), 1);
    const total = rows.reduce((sum, row) => sum + Number(row.size_bytes || row.logicalBytes || 0), 0) || 1;
    rows.forEach((row, index) => {
      const semantic = semanticOf(row);
      const size = Number(row.size_bytes || row.logicalBytes || 0);
      const button = element("button", "strata-segment");
      button.type = "button";
      button.dataset.directoryId = directoryId(row);
      button.classList.toggle("is-active", directoryId(row) === state.selectedDirectoryId);
      button.style.flexGrow = String(Math.max(size / total * 100, 5));
      button.style.setProperty("--layer-alpha", String((0.09 + (size / maxSize) * 0.14).toFixed(2)));
      button.setAttribute("role", "listitem");
      button.setAttribute("aria-label", `第 ${index + 1} 名，${semantic.label}，${formatBytes(size)}，打开目录详情`);
      const label = element("span", "strata-label");
      label.append(
        element("b", "strata-rank", String(index + 1).padStart(2, "0")),
        element("span", "", semantic.label),
      );
      button.append(label, element("small", "", formatBytes(size, 1)));
      button.addEventListener("click", () => selectDirectory(row, button));
      container.append(button);
    });
  }

  function createBadge(className, text, dataset = {}) {
    const badge = element("span", className, text);
    Object.entries(dataset).forEach(([key, value]) => { badge.dataset[key] = value; });
    return badge;
  }

  function suggestionForDirectory(item) {
    const path = String(item.path || "").toLowerCase();
    return state.suggestions.find((row) => String(row.path || "").toLowerCase() === path) || null;
  }

  function directoryActionStatus(item, semantic) {
    const suggestion = suggestionForDirectory(item);
    const action = String(suggestion?.action || "").toLowerCase();
    const risk = normalizedRisk(suggestion?.risk || semantic.risk);
    const advice = String(suggestion?.instructions || semantic.advice || "");
    const context = `${semantic.category || ""} ${semantic.owner || ""} ${advice}`;
    const unknown = semantic.ai_eligible || semantic.evidence.length === 0 || semantic.confidence < .45;

    if (suggestion?.executable) return "可隔离";
    if (/system|windows/.test(action)) return "用 Windows 清理";
    if (/app[_-]?managed|application/.test(action)) return "在应用中处理";
    if (/quarantine|cleanup|cache/.test(action)) return risk === "Low" ? "可核对清理" : "需确认";
    if (/manual|review|archive|organize/.test(action)) {
      return /整理|归档|转移|盘点|重复文件/.test(advice) ? "只建议整理" : "需确认";
    }

    if (unknown) return "先确认用途";
    if (/(Windows|系统管理|系统缓存)/i.test(context) && /(临时文件|存储感知|磁盘清理|Windows.*清理|系统入口)/i.test(context)) return "用 Windows 清理";
    if (/(应用内|客户端|微信|设置\s*[→>-]\s*应用|卸载|软件)/i.test(context)) return "在应用中处理";
    if (risk === "Low") return "可核对清理";
    if (/整理|归档|转移|盘点|重复文件/.test(context)) return "只建议整理";
    if (/不要直接|禁止直接|不可直接|不能直接|不要[^。；]*删除/.test(advice) || risk === "High") return "不要直接删";
    return "需确认";
  }

  function createDirectoryRow(item, compact = false) {
    const semantic = semanticOf(item);
    const risk = riskInfo(semantic.risk, semantic);
    const size = Number(item.size_bytes || item.logicalBytes || 0);
    const actionStatus = directoryActionStatus(item, semantic);
    const row = element("article", `directory-row${compact ? " is-compact" : ""}`);
    row.dataset.directoryId = directoryId(item);
    row.dataset.risk = risk.risk;
    row.tabIndex = 0;
    row.setAttribute("role", "button");
    row.setAttribute("aria-haspopup", "dialog");
    row.setAttribute("aria-label", `${semantic.label}，${shortDirectoryPath(item)}，${formatBytes(size)}，${actionStatus}`);
    row.classList.toggle("is-active", directoryId(item) === state.selectedDirectoryId);
    row.addEventListener("click", () => selectDirectory(item, row));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectDirectory(item, row);
      }
    });
    row.addEventListener("mouseenter", () => highlightStrata(directoryId(item), true));
    row.addEventListener("mouseleave", () => highlightStrata(directoryId(item), false));

    const main = element("div", "directory-row-main");
    const titleLine = element("div", "directory-title-line");
    titleLine.append(element("h3", "", semantic.label));
    const path = element("code", "directory-path", shortDirectoryPath(item));
    const conclusion = element("p", "directory-conclusion", actionStatus);
    conclusion.dataset.risk = risk.risk;
    main.append(titleLine, path, conclusion);
    row.append(main, element("span", "directory-size", formatBytes(size)));
    return row;
  }

  function highlightStrata(id, active) {
    const segment = $(`.strata-segment[data-directory-id="${CSS.escape(id)}"]`);
    if (segment) segment.classList.toggle("is-active", active || id === state.selectedDirectoryId);
  }

  function renderOverviewDirectories() {
    const container = $("#overviewDirectoryList");
    container.replaceChildren();
    const rows = topLevelDirectories(5);
    if (!rows.length) {
      container.append(createEmptyState("还没有目录结果", "选择磁盘开始扫描。", "开始扫描", startScan));
      return;
    }
    rows.forEach((row) => container.append(createDirectoryRow(row, true)));
  }

  function filteredDirectories() {
    const search = state.directorySearch.trim().toLocaleLowerCase("zh-CN");
    return directoriesForDrive().filter((item) => {
      const semantic = semanticOf(item);
      const risk = normalizedRisk(semantic.risk);
      const unknown = semantic.ai_eligible || semantic.evidence.length === 0 || semantic.confidence < .45;
      const filterMatch = state.directoryFilter === "all"
        || (state.directoryFilter === "safe" && risk === "Low")
        || (state.directoryFilter === "review" && risk !== "Low" && !unknown)
        || (state.directoryFilter === "unknown" && unknown);
      if (!filterMatch) return false;
      if (!search) return true;
      const haystack = item.__diskSenseSearchText || (
        item.__diskSenseSearchText = `${semantic.label} ${semantic.category} ${semantic.owner} ${item.path || ""} ${item.name || ""}`.toLocaleLowerCase("zh-CN")
      );
      return haystack.includes(search);
    });
  }

  function renderDirectories() {
    const container = $("#directoryList");
    container.replaceChildren();
    const rows = filteredDirectories();
    const visibleRows = rows.slice(0, state.directoryVisibleLimit);
    const resultText = rows.length > visibleRows.length
      ? `${rows.length} 个目录 · 已显示 ${visibleRows.length}`
      : `${rows.length} 个目录`;
    const omitted = Number(state.report?.directory_display?.omitted_directory_count || 0);
    const resultCount = $("#directoryResultCount");
    resultCount.textContent = resultText;
    if (state.directoryFilter === "all" && !state.directorySearch.trim() && omitted > 0) {
      const omittedDetail = `另有 ${omitted} 个小型或深层目录仅计入容量`;
      resultCount.title = omittedDetail;
      resultCount.setAttribute("aria-label", `${resultText}。${omittedDetail}`);
    } else {
      resultCount.removeAttribute("title");
      resultCount.removeAttribute("aria-label");
    }
    if (!rows.length) {
      container.append(createEmptyState(
        state.report ? "没有符合当前筛选的目录" : "选择一个磁盘开始扫描",
        state.report ? "试试清除筛选条件，或者切换到其他磁盘。" : "扫描只读取元数据，不会自动删除文件。",
        state.report ? "清除筛选" : "开始扫描",
        state.report ? clearDirectoryFilters : startScan,
      ));
      return;
    }
    const fragment = document.createDocumentFragment();
    visibleRows.forEach((row) => fragment.append(createDirectoryRow(row)));
    container.append(fragment);
    if (visibleRows.length < rows.length) {
      const more = element("button", "button button-secondary directory-load-more", `继续显示 ${Math.min(240, rows.length - visibleRows.length)} 个`);
      more.type = "button";
      more.addEventListener("click", () => {
        state.directoryVisibleLimit += 240;
        renderDirectories();
      });
      container.append(more);
    }
  }

  function createEmptyState(title, message, actionLabel, action) {
    const empty = element("div", "empty-state");
    empty.append(element("h2", "", title), element("p", "", message));
    if (actionLabel && action) {
      const button = element("button", "button button-secondary", actionLabel);
      button.type = "button";
      button.addEventListener("click", action);
      empty.append(button);
    }
    return empty;
  }

  function clearDirectoryFilters() {
    state.directoryFilter = "all";
    state.directorySearch = "";
    state.directoryVisibleLimit = 240;
    $("#directorySearch").value = "";
    $$("#directoryFilters .filter-chip").forEach((button) => {
      const active = button.dataset.filter === "all";
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-pressed", String(active));
    });
    renderDirectories();
  }

  function setInspectorBackgroundInert(inactive) {
    $$(".sidebar, .topbar, .main-content, .mobile-nav", $("#appShell")).forEach((node) => {
      node.inert = inactive;
      node.toggleAttribute("inert", inactive);
    });
  }

  function inspectorFocusableElements() {
    const inspector = $("#inspector");
    if (!inspector) return [];
    return $$('button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), details > summary, [tabindex]:not([tabindex="-1"])', inspector)
      .filter((node) => !node.hidden && node.getAttribute("aria-hidden") !== "true" && node.getClientRects().length > 0);
  }

  function trapInspectorFocus(event) {
    const inspector = $("#inspector");
    if (event.key !== "Tab" || !inspector?.classList.contains("is-open") || $("#appDialog")?.open) return;
    const focusable = inspectorFocusableElements();
    if (!focusable.length) {
      event.preventDefault();
      inspector.focus({ preventScroll: true });
      return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus({ preventScroll: true });
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus({ preventScroll: true });
    } else if (!inspector.contains(document.activeElement)) {
      event.preventDefault();
      first.focus({ preventScroll: true });
    }
  }

  function containInspectorFocus(event) {
    const inspector = $("#inspector");
    if (!inspector?.classList.contains("is-open") || $("#appDialog")?.open || inspector.contains(event.target)) return;
    const [first] = inspectorFocusableElements();
    (first || inspector).focus({ preventScroll: true });
  }

  function selectDirectory(item, trigger = document.activeElement) {
    state.selectedDirectoryId = directoryId(item);
    if (trigger instanceof HTMLElement && trigger !== document.body && !trigger.closest("#inspector")) {
      state.inspectorReturnFocus = trigger;
    }
    renderInspector(item);
    renderStrata();
    $$(".directory-row").forEach((row) => row.classList.toggle("is-active", row.dataset.directoryId === state.selectedDirectoryId));
    const inspector = $("#inspector");
    setInspectorBackgroundInert(true);
    inspector.classList.add("is-open");
    inspector.setAttribute("aria-hidden", "false");
    const scrim = $(".inspector-scrim");
    scrim.hidden = false;
    scrim.tabIndex = -1;
    document.body.classList.add("inspector-open");
    window.requestAnimationFrame(() => $("#closeInspector").focus({ preventScroll: true }));
  }

  function closeInspectorDrawer(restoreFocus = true) {
    const inspector = $("#inspector");
    if (!inspector || !inspector.classList.contains("is-open")) return;
    inspector.classList.remove("is-open");
    inspector.setAttribute("aria-hidden", "true");
    const scrim = $(".inspector-scrim");
    if (scrim) {
      scrim.hidden = true;
      scrim.tabIndex = -1;
    }
    document.body.classList.remove("inspector-open");
    setInspectorBackgroundInert(false);
    if (restoreFocus && state.inspectorReturnFocus?.isConnected) {
      state.inspectorReturnFocus.focus({ preventScroll: true });
    }
  }

  function renderInspector(item) {
    const container = $("#inspectorContent");
    container.replaceChildren();
    const semantic = semanticOf(item);
    const aiAssist = aiAssistOf(item);
    const confidence = confidenceInfo(semantic.confidence);
    const risk = riskInfo(semantic.risk, semantic);

    container.append(
      element("h3", "", semantic.label),
      element("p", "inspector-size", formatBytes(Number(item.size_bytes || item.logicalBytes || 0))),
    );
    const conclusion = element("p", "inspector-conclusion", semantic.advice);
    conclusion.dataset.risk = risk.risk;
    container.append(conclusion);

    const passport = element("section", "local-evidence-passport");
    const passportHeader = element("div", "passport-header");
    passportHeader.append(
      element("h3", "", "本地判断 / 用户规则"),
      createBadge("source-badge", "本地优先"),
    );
    passport.append(passportHeader, element("p", "passport-description", semantic.description));
    const factList = element("dl", "inspector-facts");
    [
      ["识别来源", semantic.method || "暂无可靠依据"],
      ["识别把握", confidence.label],
      ["类别 / 归属", `${semantic.category} / ${semantic.owner}`],
      ["规则编号", semantic.rule_id || "unclassified"],
    ].forEach(([label, value], index) => {
      const row = element("div");
      const data = index === 3 ? element("code", "inspector-path", value) : document.createTextNode(value);
      const dd = element("dd");
      dd.append(data);
      row.append(element("dt", "", label), dd);
      factList.append(row);
    });
    passport.append(factList);

    const evidenceSection = element("details", "inspector-details");
    evidenceSection.open = semantic.evidence.length > 0 && semantic.evidence.length <= 3;
    evidenceSection.append(element("summary", "", `本地证据（${semantic.evidence.length}）`));
    const evidenceList = element("ul", "evidence-list");
    if (semantic.evidence.length) {
      semantic.evidence.forEach((row) => {
        const li = element("li");
        li.append(element("strong", "", row.source || "本地规则"), element("span", "", row.detail || row.summaryZh || "规则已命中"));
        evidenceList.append(li);
      });
    } else {
      const li = element("li");
      li.append(element("strong", "", "暂无可靠依据"), element("span", "", "系统保持高风险，不会把它列为可直接清理。"));
      evidenceList.append(li);
    }
    evidenceSection.append(evidenceList);
    passport.append(evidenceSection);
    container.append(passport);

    const pathDetails = element("details", "inspector-details path-details");
    pathDetails.append(element("summary", "", "查看完整路径"));
    const pathCode = element("code", "inspector-path inspector-full-path", item.path || item.displayName || item.name || "[未知目录]");
    pathDetails.append(pathCode);
    container.append(pathDetails);

    if (aiAssist) {
      const aiCard = element("section", "ai-assist-card");
      aiCard.setAttribute("aria-label", "AI 补充，待确认");
      const aiHeader = element("div", "ai-assist-header");
      aiHeader.append(
        element("h3", "", "AI 补充 · 待确认"),
        createBadge("source-badge ai-source-badge", "不参与清理"),
      );
      aiCard.append(aiHeader, element("strong", "ai-assist-label", aiAssist.label), element("p", "", aiAssist.description));
      const aiFacts = element("dl", "ai-assist-facts");
      [
        ["可能归属", `${aiAssist.category} / ${aiAssist.owner}`],
        ["模型把握", confidenceInfo(aiAssist.confidence).label],
        ["模型来源", `${aiAssist.provider_label} · ${aiAssist.model}`],
      ].forEach(([label, value]) => {
        const row = element("div");
        row.append(element("dt", "", label), element("dd", "", value));
        aiFacts.append(row);
      });
      aiCard.append(aiFacts);
      if (aiAssist.evidence.length) {
        const aiEvidence = element("details", "ai-evidence");
        aiEvidence.append(element("summary", "", `查看 AI 依据（${aiAssist.evidence.length}）`));
        const list = element("ul", "evidence-list");
        aiAssist.evidence.forEach((row) => {
          const li = element("li");
          li.append(element("strong", "", row.source), element("span", "", row.detail));
          list.append(li);
        });
        aiEvidence.append(list);
        aiCard.append(aiEvidence);
      }
      aiCard.append(
        element("p", "ai-boundary", "这只是解释线索。目录名称、风险、处理动作和清理清单仍以本地判断与当前预览为准。"),
        element("p", "privacy-footnote", aiAssist.privacy_note),
      );
      container.append(aiCard);
    }

    const boundary = element("details", "inspector-details");
    boundary.open = true;
    boundary.append(element("summary", "", "处理与安全边界"));
    const boundaryContent = element("div", "inspector-section");
    boundaryContent.append(
      element("div", "boundary-note", "识别把握不等于清理安全性。清理权限只来自本地白名单和当前预览票据；AI 不能授权清理。"),
    );
    boundary.append(boundaryContent);
    container.append(boundary);

    if (!aiAssist && (semantic.ai_eligible || semantic.evidence.length === 0)) {
      const aiButton = element("button", "button button-secondary inspector-ai-button", "获取 AI 补充解释");
      aiButton.type = "button";
      aiButton.addEventListener("click", () => requestAiExplanation(item));
      container.append(aiButton);
    }
  }

  function renderAll() {
    renderDrives();
    renderDriveSummary();
    renderStrata();
    renderOverviewDirectories();
    renderDirectories();
    renderCleanup();
    renderHistory();
    renderAiStatus();
    updateCounts();
    const generatedAt = state.report?.generated_at || state.report?.generatedAt;
    $("#lastScanText").textContent = generatedAt ? `上次扫描 ${formatDate(generatedAt)}` : "还没有扫描记录";
  }

  function isHistoricalReportReadOnly() {
    return !state.demo && state.report?.execution_context?.preview_allowed === false;
  }

  function cleanupPreviewBlockReason() {
    const reason = state.report?.execution_context?.reason;
    return reason
      ? String(reason).replace(/\s*\bpreview\b\s*/gi, "清理预览")
      : "这是历史报告，只能查看；请重新扫描当前磁盘状态后再生成清理预览。";
  }

  function updateCounts() {
    const count = state.selectedSuggestions.size;
    ["#cleanupCount", "#navCleanupCount", "#mobileCleanupCount"].forEach((selector) => { $(selector).textContent = String(count); });
    const button = $("#previewCleanupButton");
    const historicalReadOnly = isHistoricalReportReadOnly();
    button.disabled = count === 0 || historicalReadOnly;
    if (historicalReadOnly) {
      button.title = "历史报告不能生成清理预览，请先重新扫描。";
      button.setAttribute("aria-describedby", "cleanupHistoryNotice");
    } else {
      button.removeAttribute("title");
      button.removeAttribute("aria-describedby");
    }
    updateCleanupSteps();
  }

  function updateCleanupSteps() {
    const selected = state.selectedSuggestions.size > 0;
    const previewReady = Boolean(state.cleanupPreview);
    $$('[data-cleanup-step]').forEach((step) => {
      const name = step.dataset.cleanupStep;
      step.classList.toggle("is-current", (!selected && name === "select") || (selected && !previewReady && name === "impact") || (previewReady && name === "confirm"));
      step.classList.toggle("is-complete", (selected && name === "select") || (previewReady && name === "impact"));
    });
  }

  function toggleSuggestion(id, checked) {
    if (isHistoricalReportReadOnly()) {
      updateCounts();
      return;
    }
    const shouldSelect = checked === undefined ? !state.selectedSuggestions.has(id) : checked;
    if (shouldSelect) state.selectedSuggestions.add(id);
    else state.selectedSuggestions.delete(id);
    state.cleanupPreview = null;
    updateCounts();
    renderCleanup();
    renderDirectories();
  }

  function renderCleanup() {
    const container = $("#suggestionList");
    container.replaceChildren();
    const historicalReadOnly = isHistoricalReportReadOnly();
    if (historicalReadOnly) {
      state.selectedSuggestions.clear();
      state.cleanupPreview = null;
      const notice = element("div", "boundary-note");
      notice.id = "cleanupHistoryNotice";
      notice.setAttribute("role", "status");
      notice.append(
        element("strong", "", "历史报告仅供查看。"),
        document.createTextNode(` ${cleanupPreviewBlockReason()}`),
      );
      container.append(notice);
    }
    if (!state.suggestions.length) {
      container.append(createEmptyState(
        state.report ? "没有发现建议直接处理的内容" : "还没有扫描结果",
        state.report ? "可以继续查看最大目录和归档建议，不要为了清理而清理。" : "先完成一次扫描，再生成分级清理建议。",
        state.report ? "查看最大目录" : "开始扫描",
        state.report ? () => setView("directories", true) : startScan,
      ));
    } else {
      state.suggestions.forEach((suggestion) => container.append(createSuggestionRow(suggestion, historicalReadOnly)));
    }
    const selectedRows = state.suggestions.filter((row) => state.selectedSuggestions.has(String(row.id)));
    const total = selectedRows.reduce((sum, row) => sum + Number(row.size_bytes || 0), 0);
    $("#selectionSummary").textContent = historicalReadOnly
      ? "历史报告只读"
      : selectedRows.length ? `${selectedRows.length} 项 · ${formatBytes(total)}` : "未选择";
    renderPreviewTicket();
    updateCounts();
  }

  function createSuggestionRow(suggestion, historicalReadOnly = isHistoricalReportReadOnly()) {
    const id = String(suggestion.id);
    const risk = riskInfo(suggestion.risk, suggestion.semantic || {});
    const row = element("label", "suggestion-row");
    const checkbox = element("input");
    checkbox.type = "checkbox";
    checkbox.checked = state.selectedSuggestions.has(id);
    checkbox.disabled = historicalReadOnly;
    if (historicalReadOnly) {
      checkbox.setAttribute("aria-label", `${suggestion.name || semanticOf(suggestion).label}（历史报告只读，请先重新扫描）`);
      row.setAttribute("aria-disabled", "true");
      row.title = "历史报告中的建议不能直接生成清理预览，请先重新扫描。";
    }
    checkbox.addEventListener("change", () => toggleSuggestion(id, checkbox.checked));

    const copy = element("div", "suggestion-copy");
    copy.append(element("h3", "", suggestion.name || semanticOf(suggestion).label));
    const code = element("code", "", suggestion.path || "[路径由后端签发]");
    code.title = suggestion.path || "";
    copy.append(code, element("p", "", suggestion.instructions || semanticOf(suggestion).advice));

    const side = element("div", "suggestion-side");
    side.append(element("span", "suggestion-size", formatBytes(suggestion.size_bytes)));
    side.append(createBadge("risk-badge", risk.label, { risk: risk.risk }));
    const actionLabel = suggestion.executable
      ? "可隔离"
      : suggestion.action === "system_managed"
        ? "系统入口"
        : suggestion.action === "app_managed"
          ? "应用内处理"
          : "只给建议";
    side.append(createBadge("action-badge", actionLabel));
    row.append(checkbox, copy, side);
    return row;
  }

  function createSafetyReceipt(item) {
    const checks = Array.isArray(item?.safety_receipt?.checks) ? item.safety_receipt.checks : [];
    if (!checks.length) return null;
    const passed = checks.filter((check) => check?.passed === true).length;
    const receipt = element("details", "safety-receipt");
    const summary = element(
      "summary",
      "",
      passed === checks.length ? `✓ ${passed} 项本地安全核验已通过` : `需复核：${passed}/${checks.length} 项通过`,
    );
    summary.dataset.state = passed === checks.length ? "passed" : "review";
    summary.title = checks.map((check) => safeAiCopy(check?.label || check?.id, "未命名核验", 80)).join("；");
    receipt.append(summary);
    const strip = element("div", "safety-check-strip");
    strip.setAttribute("role", "list");
    strip.setAttribute("aria-label", "本地安全核验明细");
    checks.forEach((check) => {
      const label = safeAiCopy(check?.label || check?.id, "未命名核验", 80);
      const chip = element("span", "safety-check", `${check?.passed === true ? "✓" : "!"} ${label}`);
      chip.dataset.state = check?.passed === true ? "passed" : "review";
      chip.setAttribute("role", "listitem");
      strip.append(chip);
    });
    receipt.append(strip);
    return receipt;
  }

  function renderPreviewTicket() {
    const ticket = $("#previewTicket");
    const title = $("#previewTitle");
    const content = $("#previewContent");
    content.replaceChildren();
    if (isHistoricalReportReadOnly()) {
      ticket.hidden = true;
      title.textContent = "历史报告（只读）";
      return;
    }
    const preview = state.cleanupPreview;
    if (!preview) {
      ticket.hidden = true;
      title.textContent = "清理预览";
      return;
    }
    ticket.hidden = false;

    const previewId = preview.preview_id || preview.planId || preview.id || "preview";
    const items = Array.isArray(preview.items) ? preview.items : Array.isArray(preview.actions) ? preview.actions : [];
    const blockers = Array.isArray(preview.blockers) ? preview.blockers : Array.isArray(preview.blockedItems) ? preview.blockedItems : [];
    const estimated = Number(preview.estimated_bytes ?? preview.estimatedStagedBytes ?? 0);
    const released = Number(preview.source_release_bytes ?? preview.estimatedReleasedBytes ?? 0);
    const quarantineGrowth = Number(preview.quarantine_growth_bytes ?? estimated);
    const permanentRelease = Number(preview.permanent_release_bytes ?? 0);
    const executableCount = Number(preview.executable_count ?? items.length);
    const selectedCount = Number(preview.selected_count ?? state.selectedSuggestions.size);
    const phrase = String(preview.confirmation_phrase || preview.confirmationPhrase || `确认隔离 ${executableCount} 项`);

    title.textContent = "预览已生成";
    const summary = element("dl", "ticket-summary");
    [
      ["已选择", `${selectedCount} 项`],
      ["可执行", `${executableCount} 项`],
      ["预计隔离", formatBytes(estimated)],
      ["源盘预计增加可用", formatBytes(released)],
      [`隔离盘新增占用${preview.quarantine_volume ? `（${preview.quarantine_volume}）` : ""}`, formatBytes(quarantineGrowth)],
      ["永久释放", formatBytes(permanentRelease)],
    ].forEach(([label, value]) => {
      const row = element("div");
      row.append(element("dt", "", label), element("dd", "", value));
      summary.append(row);
    });
    content.append(summary);

    const technical = element("details", "technical-details");
    technical.append(element("summary", "", "技术编号"), element("code", "", previewId));
    content.append(technical);

    if (items.length) {
      content.append(element("h3", "", "可执行项目"));
      const list = element("ul", "preview-item-list");
      items.forEach((item) => {
        const li = element("li");
        li.append(element("span", "preview-item-name", item.name || item.reasonZh || item.path || item.actionId || "已签发候选"));
        const receipt = createSafetyReceipt(item);
        if (receipt) li.append(receipt);
        list.append(li);
      });
      content.append(list);
    }
    if (blockers.length) {
      content.append(element("h3", "", "阻塞项"));
      const list = element("ul", "blocker-list");
      blockers.forEach((item) => list.append(element("li", "", item.reason || item.reasonZh || item.message || "该项不能由工具自动处理。")));
      content.append(list);
      content.append(element("p", "boundary-note", "清理预览含阻塞项，本次不会执行。请移除阻塞项后重新生成。"));
      return;
    }

    if (!items.length) {
      content.append(element("p", "boundary-note", "没有可执行项目。系统目录、业务资料和应用数据只提供清理建议。"));
      return;
    }

    content.append(element("p", "boundary-note", preview.space_note || "隔离用于防误删。同盘隔离期间不会立即释放该磁盘空间。"));
    const config = state.config?.config || state.config || {};
    const executionEnabled = state.demo || Boolean(config.cleanup?.execution_enabled);
    if (!executionEnabled) {
      content.append(element("p", "boundary-note", "当前为安全预览模式：真实隔离执行默认关闭。你仍可完整查看候选、空间影响和确认票据。"));
      return;
    }
    const label = element("label", "confirmation-field");
    const copy = element("span");
    copy.append(document.createTextNode("请输入确认短语："), element("strong", "", phrase));
    const input = element("input");
    input.type = "text";
    input.autocomplete = "off";
    input.spellcheck = false;
      input.setAttribute("aria-label", "输入清理预览确认短语");
    label.append(copy, input);
    content.append(label);

    const actions = element("div", "preview-actions");
    const execute = element("button", "button button-danger", `确认隔离 ${formatBytes(estimated)}`);
    execute.type = "button";
    execute.disabled = true;
    input.addEventListener("input", () => { execute.disabled = input.value !== phrase; });
    execute.addEventListener("click", () => confirmExecution(preview, phrase));
    actions.append(execute);
    content.append(actions);
  }

  async function createCleanupPreview() {
    if (isHistoricalReportReadOnly()) {
      updateCounts();
      showNotice("请先重新扫描", `${cleanupPreviewBlockReason()} 没有文件被移动或删除。`, "warning");
      return;
    }
    if (!state.selectedSuggestions.size) return;
    const button = $("#previewCleanupButton");
    button.disabled = true;
    button.textContent = "正在生成…";
    try {
      state.cleanupPreview = state.demo
        ? createDemoPreview()
        : await api("/api/cleanup/preview", {
            method: "POST",
            headers: { "Idempotency-Key": idempotencyKey("preview") },
            body: { selected_ids: [...state.selectedSuggestions] },
          });
      renderPreviewTicket();
      updateCleanupSteps();
      $("#previewTicket").focus({ preventScroll: false });
      toast("预览已生成。");
    } catch (error) {
      showNotice("清理预览未生成", `${errorMessage(error)} 没有文件被移动或删除。`, "error");
    } finally {
      button.textContent = "生成预览";
      updateCounts();
    }
  }

  function confirmExecution(preview, phrase) {
    const content = element("div");
    content.append(
      element("p", "", "这一步会把白名单内的低风险缓存移动到隔离区。占用中的文件会跳过，不会强制关闭应用。"),
      element("p", "boundary-note", "隔离是可逆操作，但同盘隔离不会立即释放空间。执行后请在“隔离记录”查看逐项结果。"),
    );
    showDialog({
      kicker: "执行前最后核对",
      title: state.demo ? "确认模拟隔离" : "确认执行隔离",
      content,
      confirmLabel: state.demo ? "运行设计预览" : "开始隔离",
      dangerous: true,
      onConfirm: () => executePreview(preview, phrase),
    });
  }

  async function executePreview(preview, phrase) {
    const previewId = preview.preview_id || preview.planId || preview.id;
    try {
      const result = state.demo
        ? createDemoExecution(preview)
        : await api("/api/cleanup/execute", {
            method: "POST",
            headers: { "Idempotency-Key": idempotencyKey("execute") },
            body: { preview_id: previewId, confirmation_phrase: phrase },
          });
      state.executions.unshift(result);
      state.cleanupPreview = null;
      state.selectedSuggestions.clear();
      updateCounts();
      renderCleanup();
      renderHistory();
      setView("history", true);
      const moved = Number(result.moved_bytes || 0);
      const failures = Array.isArray(result.failures) ? result.failures.length : 0;
      showNotice("隔离操作已完成", `已隔离 ${formatBytes(moved)}；${failures} 个项目未改动。请复查磁盘空间和操作记录。`, failures ? "warning" : "success");
    } catch (error) {
      showNotice("隔离未完成", `${errorMessage(error)} 未成功的项目保持原状，请查看后端记录。`, "error");
    }
  }

  function renderHistory() {
    const container = $("#historyList");
    container.replaceChildren();
    if (!state.executions.length) {
      container.append(createEmptyState("还没有隔离记录", "只有实际隔离过的项目才会出现在这里；清理预览不会产生记录。", "查看清理项目", () => setView("cleanup", true)));
      return;
    }
    state.executions.forEach((execution) => container.append(createHistoryRow(execution)));
  }

  function historyPresentation(execution) {
    const rawState = String(
      execution.state || (execution.rolled_back || execution.rollback_result ? "rolled_back" : "succeeded"),
    ).toLowerCase();
    const presentations = {
      prepared: {
        title: "隔离批次 · 尚未开始",
        note: "写前记录已保存，但没有确认完成任何文件移动。",
        button: "结束未完成批次",
      },
      running: {
        title: "隔离批次 · 执行中断",
        note: "上次执行没有正常收尾；已隔离的文件仍可按记录恢复。",
        button: "恢复已隔离文件",
      },
      succeeded: {
        title: "隔离批次 · 可恢复",
        note: "本批次已完成，隔离文件经过大小与内容摘要核验。",
        button: "恢复到原位置",
      },
      partial: {
        title: "隔离批次 · 部分完成",
        note: "部分文件已隔离，其余文件保持原状；可恢复已经隔离的部分。",
        button: "恢复已隔离文件",
      },
      rollback_running: {
        title: "隔离批次 · 恢复中断",
        note: "上次恢复没有正常收尾；已完成的项目不会重复覆盖。",
        button: "继续恢复",
      },
      rollback_partial: {
        title: "隔离批次 · 部分已恢复",
        note: "存在冲突或校验未通过的项目；隔离副本仍保留，可排除冲突后重试。",
        button: "继续恢复",
      },
      rolled_back: {
        title: "隔离批次 · 已恢复",
        note: "本批次的可恢复项目已经处理完成。",
        button: "已恢复",
      },
      integrity_error: {
        title: "隔离批次 · 记录无法验证",
        note: "完整性校验失败。为避免写入错误位置，自动恢复已禁用。",
        button: "恢复已禁用",
      },
      legacy_read_only: {
        title: "旧版隔离记录 · 仅查看",
        note: "旧版记录没有完整性保护，只保留历史展示，不再用于自动恢复。",
        button: "仅查看",
      },
    };
    return {
      state: rawState,
      ...(presentations[rawState] || presentations.succeeded),
    };
  }

  function createHistoryRow(execution) {
    const executionId = String(execution.execution_id || execution.id || execution.actionId || "记录");
    const movedBytes = Number(execution.moved_bytes || execution.stagedBytes || 0);
    const movedFiles = Number(execution.moved_files || execution.movedFiles || execution.items?.length || 0);
    const failures = Array.isArray(execution.failures) ? execution.failures.length : Number(execution.failure_count || 0);
    const rollbackFailures = Number(execution.rollback_failure_count || execution.rollback_result?.failures?.length || 0);
    const presentation = historyPresentation(execution);
    const rolledBack = presentation.state === "rolled_back";
    const rollbackAvailable = execution.rollback_available === undefined
      ? !["rolled_back", "integrity_error", "legacy_read_only"].includes(presentation.state)
      : Boolean(execution.rollback_available);
    const row = element("article", "history-row");
    const copy = element("div");
    copy.append(element("h2", "", presentation.title));
    const meta = element("div", "history-meta");
    meta.append(
      element("span", "", `隔离 ${formatBytes(movedBytes)}`),
      element("span", "", `${movedFiles} 个文件`),
      element("span", "", `${failures} 项失败或跳过`),
      ...(rollbackFailures ? [element("span", "", `${rollbackFailures} 项恢复待处理`)] : []),
      element("span", "", formatDate(execution.created_at || execution.createdAt || Date.now())),
    );
    copy.append(meta, element("p", "history-state-note", presentation.note));
    const technical = element("details", "technical-details history-technical");
    technical.append(element("summary", "", "技术编号"), element("code", "history-id", executionId));
    copy.append(technical);
    const actions = element("div", "history-actions");
    const button = element("button", "button button-secondary", presentation.button);
    button.type = "button";
    button.disabled = rolledBack || !rollbackAvailable || !executionId.startsWith("exec-");
    button.addEventListener("click", () => confirmRollback(execution));
    actions.append(button);
    row.append(copy, actions);
    return row;
  }

  function confirmRollback(execution) {
    const executionId = String(execution.execution_id || execution.id);
    const presentation = historyPresentation(execution);
    const content = element("div");
    content.append(
      element("p", "", `将尝试把批次 ${executionId} 中的隔离文件恢复到原位置。`),
      element("p", "boundary-note", "如果原位置已有同名文件，盘识会拒绝覆盖并保留两边文件。"),
    );
    if (presentation.state.includes("rollback")) {
      content.append(element("p", "boundary-note", "已经完成恢复的项目不会重复处理；本次只继续未完成项目。"));
    }
    showDialog({
      kicker: "恢复确认",
      title: "恢复隔离文件",
      content,
      confirmLabel: "恢复到原位置",
      onConfirm: () => rollbackExecution(execution),
    });
  }

  async function rollbackExecution(execution) {
    const executionId = String(execution.execution_id || execution.id);
    try {
      const result = state.demo
        ? { execution_id: executionId, state: "rolled_back", restored_files: execution.moved_files || 0, restored_bytes: execution.moved_bytes || 0, reconciled_files: 0, reconciled_bytes: 0, failures: [] }
        : await api("/api/cleanup/rollback", {
            method: "POST",
            headers: { "Idempotency-Key": idempotencyKey("rollback") },
            body: { execution_id: executionId },
          });
      execution.state = String(result.state || (result.failures?.length ? "rollback_partial" : "rolled_back"));
      execution.rolled_back = execution.state === "rolled_back";
      execution.rollback_available = !execution.rolled_back;
      execution.rollback_failure_count = Number(result.failures?.length || 0);
      execution.rollback_result = result;
      renderHistory();
      const partial = execution.state !== "rolled_back";
      const reconciledFiles = Number(result.reconciled_files || 0);
      const reconciliationNote = reconciledFiles
        ? `另有 ${reconciledFiles} 个文件经内容核验后完成中断对账。`
        : "";
      showNotice(
        partial ? "恢复部分完成" : "恢复已完成",
        `本次实际恢复 ${Number(result.restored_files || 0)} 个文件，共 ${formatBytes(result.restored_bytes)}。${reconciliationNote}${result.failures?.length || 0} 个项目仍保留在隔离区。`,
        partial ? "warning" : "success",
      );
    } catch (error) {
      showNotice("恢复未完成", `${errorMessage(error)} 已有同名文件不会被覆盖。`, "error");
    }
  }

  function aiStatus() {
    const config = state.config?.config || state.config || {};
    return config.ai_status || config.ai || state.config.ai_status || {};
  }

  function aiProviderCatalog() {
    const providers = aiStatus().providers;
    return Array.isArray(providers) ? providers.filter((item) => item && item.id) : [];
  }

  function aiProvider(providerId) {
    return aiProviderCatalog().find((item) => String(item.id) === String(providerId)) || null;
  }

  function updateAiConfigStatus(status) {
    const host = state.config?.config && typeof state.config.config === "object" ? state.config.config : state.config;
    if (host && typeof host === "object") {
      host.ai = status;
      if (host.ai_status) host.ai_status = status;
    }
  }

  function normalizeBaseUrl(value) {
    const raw = String(value || "").trim();
    if (!raw) return "";
    try {
      const parsed = new URL(raw);
      parsed.protocol = parsed.protocol.toLowerCase();
      parsed.hostname = parsed.hostname.toLowerCase();
      parsed.hash = "";
      return parsed.toString().replace(/\/+$/, "");
    } catch {
      return raw.replace(/\/+$/, "");
    }
  }

  function aiCredentialSlotSignature(provider, baseUrl) {
    return `${String(provider || "").trim()}|${normalizeBaseUrl(baseUrl)}`;
  }

  function aiSavedSignature(status = aiStatus()) {
    return `${aiCredentialSlotSignature(status.provider, status.base_url)}|${String(status.model || "").trim()}`;
  }

  function aiDraftSignature() {
    return `${aiCredentialSlotSignature($("#aiProviderSelect").value, $("#aiBaseUrlInput").value)}|${$("#aiModelInput").value.trim()}`;
  }

  function aiCredentialSlotMatchesSaved(status = aiStatus()) {
    if (!state.aiFormHydrated) return true;
    return aiCredentialSlotSignature($("#aiProviderSelect").value, $("#aiBaseUrlInput").value)
      === aiCredentialSlotSignature(status.provider, status.base_url);
  }

  function normalizedModelList(value) {
    if (!Array.isArray(value)) return [];
    const models = value.map((item) => {
      if (typeof item === "string") return item;
      if (!item || typeof item !== "object") return "";
      return item.id || item.name || item.model || item.model_id || "";
    }).map((item) => String(item).trim()).filter((item) => item && item.length <= 180);
    return [...new Set(models)];
  }

  function modelsFromResponse(payload) {
    const candidate = payload?.models
      ?? payload?.items
      ?? payload?.data?.models
      ?? payload?.data?.items
      ?? payload?.data
      ?? [];
    return normalizedModelList(candidate);
  }

  function availableModelOptions(provider) {
    const draftSlot = aiCredentialSlotSignature($("#aiProviderSelect").value, $("#aiBaseUrlInput").value);
    const discovered = state.aiModelDiscovery.slot === draftSlot ? state.aiModelDiscovery.models : [];
    return [...new Set([
      ...normalizedModelList(provider?.models),
      ...normalizedModelList(discovered),
    ])];
  }

  function modelPickerIsOpen() {
    return !$("#aiModelOptions").hidden;
  }

  function setModelPickerExpanded(expanded) {
    const input = $("#aiModelInput");
    const toggle = $("#aiModelPickerButton");
    const listbox = $("#aiModelOptions");
    const open = Boolean(expanded && state.aiModelOptions.length);
    listbox.hidden = !open;
    input.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-label", open ? "收起可用模型" : "显示全部可用模型");
  }

  function closeModelPicker(restoreFocus = false) {
    setModelPickerExpanded(false);
    if (restoreFocus) $("#aiModelInput").focus();
  }

  function modelOptionButtons() {
    return $$(".model-option", $("#aiModelOptions"));
  }

  function focusModelOption(index) {
    const options = modelOptionButtons();
    if (!options.length) return;
    const bounded = (index + options.length) % options.length;
    options[bounded].focus();
  }

  function openModelPicker(focusOption = false) {
    if (!state.aiModelOptions.length) return;
    setModelPickerExpanded(true);
    if (!focusOption) return;
    const options = modelOptionButtons();
    const selectedIndex = options.findIndex((option) => option.getAttribute("aria-selected") === "true");
    focusModelOption(selectedIndex >= 0 ? selectedIndex : 0);
  }

  function selectModelOption(model) {
    const input = $("#aiModelInput");
    input.value = String(model);
    markAiDraftChanged();
    closeModelPicker(true);
  }

  function handleModelOptionKeydown(event) {
    const options = modelOptionButtons();
    const index = options.indexOf(event.currentTarget);
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusModelOption(index + 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      focusModelOption(index - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusModelOption(0);
    } else if (event.key === "End") {
      event.preventDefault();
      focusModelOption(options.length - 1);
    } else if (event.key === "Escape") {
      event.preventDefault();
      closeModelPicker(true);
    }
  }

  function handleModelInputKeydown(event) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      openModelPicker(true);
    } else if (event.key === "Escape" && modelPickerIsOpen()) {
      event.preventDefault();
      closeModelPicker();
    }
  }

  function renderModelSuggestions(provider, preserveValue = true) {
    const input = $("#aiModelInput");
    const listbox = $("#aiModelOptions");
    const toggle = $("#aiModelPickerButton");
    const current = preserveValue ? input.value : "";
    const models = availableModelOptions(provider);
    state.aiModelOptions = models;
    listbox.replaceChildren();
    for (const [index, model] of models.entries()) {
      const option = element("button", "model-option");
      option.type = "button";
      option.id = `ai-model-option-${index}`;
      option.dataset.model = String(model);
      option.setAttribute("role", "option");
      option.setAttribute("aria-selected", String(model === current));
      option.append(
        element("span", "model-option-name", model),
        element("span", "model-option-check", model === current ? "✓" : ""),
      );
      option.lastElementChild.setAttribute("aria-hidden", "true");
      option.addEventListener("click", () => selectModelOption(model));
      option.addEventListener("keydown", handleModelOptionKeydown);
      listbox.append(option);
    }
    toggle.disabled = models.length === 0;
    if (!models.length) closeModelPicker();
    input.placeholder = provider?.model_placeholder || "输入或选择模型 ID";
    $("#aiModelFieldLabel").textContent = provider?.model_field_label || "模型 ID";
    if (preserveValue) input.value = current;
  }

  function hydrateAiForm() {
    const status = aiStatus();
    const select = $("#aiProviderSelect");
    const groups = new Map();
    select.replaceChildren();
    for (const provider of aiProviderCatalog()) {
      const region = String(provider.region || "其他");
      if (!groups.has(region)) {
        const group = element("optgroup");
        group.label = region;
        groups.set(region, group);
        select.append(group);
      }
      const option = element("option", "", provider.label || provider.id);
      option.value = String(provider.id);
      groups.get(region).append(option);
    }
    select.value = status.provider || select.options[0]?.value || "";
    $("#aiBaseUrlInput").value = status.base_url || "";
    $("#aiModelInput").value = status.model || "";
    renderModelSuggestions(aiProvider(select.value));
    $("#aiApiKeyInput").value = "";
    state.aiFormHydrated = true;
  }

  function aiDraftMatchesSaved(status) {
    if (!state.aiFormHydrated) return true;
    return aiDraftSignature() === aiSavedSignature(status) && $("#aiApiKeyInput").value.trim() === "";
  }

  function modelDiscoveryUpdatedText(value) {
    if (!value) return "";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "";
    return new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(date);
  }

  function renderModelDiscoveryStatus() {
    const provider = aiProvider($("#aiProviderSelect").value);
    const status = $("#aiModelDiscoveryStatus");
    const button = $("#refreshAiModelsButton");
    const discovery = state.aiModelDiscovery;
    const draftSlot = aiCredentialSlotSignature($("#aiProviderSelect").value, $("#aiBaseUrlInput").value);
    const applies = discovery.slot === draftSlot;
    const staticCount = normalizedModelList(provider?.models).length;
    status.dataset.state = applies ? discovery.phase : "idle";
    status.setAttribute("aria-busy", String(applies && discovery.phase === "loading"));
    button.setAttribute("aria-busy", String(applies && discovery.phase === "loading"));
    button.textContent = applies && discovery.phase === "loading" ? "正在刷新…" : "刷新可用模型";
    if (applies && discovery.phase === "loading") {
      status.textContent = "正在读取服务商可用模型…";
    } else if (applies && discovery.phase === "unsupported") {
      const count = discovery.models.length;
      status.textContent = `${discovery.message || "该服务商暂不支持远程模型目录。"} 当前有 ${count} 个预设模型；也可手动填写。`;
    } else if (applies && (discovery.phase === "success" || discovery.phase === "empty")) {
      const count = discovery.models.length;
      const updated = modelDiscoveryUpdatedText(discovery.updatedAt);
      status.textContent = count
        ? `已读取 ${count} 个可用模型${discovery.truncated ? "（列表已截断）" : ""}${updated ? ` · 更新于 ${updated}` : ""}；当前模型未自动更改。`
        : `服务返回 0 个模型${updated ? ` · 更新于 ${updated}` : ""}；可继续手动填写模型 ID。`;
    } else if (applies && (discovery.phase === "error" || discovery.phase === "blocked")) {
      status.textContent = `${discovery.error || "可用模型刷新失败。"} 可继续手动填写模型 ID。`;
    } else {
      status.textContent = `内置建议 ${staticCount} 个；可手动填写，也可刷新服务商当前可用模型。`;
    }
  }

  function renderAiStatus() {
    const toggle = $("#aiToggle");
    toggle.checked = state.aiEnabled;
    $("#aiToggleText").textContent = state.aiEnabled ? "开启" : "关闭";
    $("#aiToggleDescription").textContent = state.aiEnabled
      ? "已设为默认开启；只有逐项请求解释时才会最小化发送，末级名称仍可能敏感。"
      : "关闭时仅用本地规则，不向任何模型服务发送信息。";

    const status = aiStatus();
    if (!state.aiFormHydrated) hydrateAiForm();
    const slotMatches = aiCredentialSlotMatchesSaved(status);
    const configured = Boolean(status.credential_configured ?? status.configured ?? status.available) && slotMatches;
    const requiresKey = status.requires_api_key !== false;
    const draftMatches = aiDraftMatchesSaved(status);
    const providerLabel = status.provider_label || aiProvider(status.provider)?.label || "AI 大模型";
    const model = status.model || "未选择模型";
    let dotState = "warning";
    let label = "未配置";
    let detail = requiresKey ? "填写 API Key 后保存并测试。" : "保存连接信息后进行测试。";
    if (state.aiConnectionPhase === "testing") {
      dotState = "warning";
      label = "正在测试";
      detail = "仅发送虚构测试样本；本地目录不会参与连接测试。";
    } else if (state.aiConnectionPhase === "failed") {
      dotState = "error";
      label = "测试失败";
      detail = `${state.aiConnectionError || "模型服务未通过连接测试。"} 本地分析仍可使用。`;
    } else if (state.aiConnectionPhase === "save-failed") {
      dotState = "error";
      label = "设置未保存";
      detail = `${state.aiConnectionError || "连接设置未能保存。"} 请检查后重试。`;
    } else if (!draftMatches) {
      dotState = "warning";
      label = "未保存更改";
      detail = "当前服务商、模型、API 地址或新密钥尚未保存。";
    } else if (state.aiConnectionVerifiedSignature === aiSavedSignature(status)) {
      dotState = "connected";
      label = "已连接 · 本次已验证";
      detail = `${providerLabel} · ${model}`;
    } else if (configured && requiresKey) {
      dotState = "warning";
      label = "密钥已保存 · 尚未测试";
      detail = `${providerLabel} · ${model}`;
    } else if (!requiresKey && status.provider && status.base_url && status.model) {
      dotState = "warning";
      label = "连接信息已保存 · 尚未测试";
      detail = `${providerLabel} · ${model} · 无需 API Key`;
    } else {
      detail = slotMatches
        ? detail
        : "这个服务商与 API 地址尚未配置密钥；不会沿用其他地址的密钥。";
    }
    $("#aiConnectionStatus").dataset.state = dotState;
    $("#aiConnectionDot").dataset.state = dotState;
    $("#aiConnectionLabel").textContent = label;
    $("#aiConnectionDetail").textContent = redactSecrets(detail);
    $("#clearAiKeyButton").hidden = !configured || !draftMatches;
    const disabled = !state.serviceReady && !state.demo;
    $("#saveAiSettingsButton").disabled = disabled;
    $("#saveAndTestAiButton").disabled = disabled;
    $("#refreshAiModelsButton").disabled = disabled || state.aiModelDiscovery.phase === "loading" || state.aiConnectionPhase === "testing";
    renderModelDiscoveryStatus();
  }

  function applyProviderDefaults() {
    const provider = aiProvider($("#aiProviderSelect").value);
    closeModelPicker();
    $("#aiBaseUrlInput").value = provider?.default_base_url || "";
    $("#aiModelInput").value = provider?.default_model || "";
    $("#aiApiKeyInput").value = "";
    state.aiConnectionPhase = "idle";
    state.aiConnectionError = "";
    state.aiModelDiscovery = { phase: "idle", slot: "", models: [], updatedAt: null, error: "" };
    renderModelSuggestions(provider);
    renderAiStatus();
  }

  function markAiDraftChanged() {
    if (state.aiConnectionPhase !== "testing") {
      state.aiConnectionPhase = "idle";
      state.aiConnectionError = "";
    }
    renderModelSuggestions(aiProvider($("#aiProviderSelect").value));
    renderAiStatus();
  }

  function setAiFormBusy(busy, testAfter = false) {
    const save = $("#saveAiSettingsButton");
    const saveAndTest = $("#saveAndTestAiButton");
    save.disabled = busy || (!state.serviceReady && !state.demo);
    saveAndTest.disabled = busy || (!state.serviceReady && !state.demo);
    $("#refreshAiModelsButton").disabled = busy || state.aiModelDiscovery.phase === "loading" || (!state.serviceReady && !state.demo);
    $("#aiConnectionPanel").setAttribute("aria-busy", String(busy));
    save.textContent = busy && !testAfter ? "正在保存…" : "仅保存设置";
    saveAndTest.textContent = busy && testAfter ? "正在连接…" : "保存并测试";
  }

  async function refreshAiModels() {
    const saved = aiStatus();
    const slot = aiCredentialSlotSignature($("#aiProviderSelect").value, $("#aiBaseUrlInput").value);
    const requiresKey = saved.requires_api_key !== false;
    const configured = Boolean(saved.credential_configured ?? saved.configured ?? saved.available)
      && aiCredentialSlotMatchesSaved(saved);
    if (!aiDraftMatchesSaved(saved)) {
      state.aiModelDiscovery = {
        phase: "blocked",
        slot,
        models: [],
        updatedAt: null,
        error: "请先保存当前更改，再刷新可用模型。",
      };
      renderModelSuggestions(aiProvider($("#aiProviderSelect").value));
      renderAiStatus();
      return;
    }
    if (requiresKey && !configured) {
      state.aiModelDiscovery = {
        phase: "blocked",
        slot,
        models: [],
        updatedAt: null,
        error: "请先保存这个服务商与 API 地址对应的密钥。",
      };
      renderModelSuggestions(aiProvider($("#aiProviderSelect").value));
      renderAiStatus();
      return;
    }

    state.aiModelDiscovery = { phase: "loading", slot, models: [], updatedAt: null, error: "" };
    renderModelSuggestions(aiProvider($("#aiProviderSelect").value));
    renderAiStatus();
    try {
      const response = state.demo
        ? { state: "ok", models: normalizedModelList(aiProvider(saved.provider)?.models), fetched_at: new Date().toISOString() }
        : await api("/api/ai/models", { method: "POST", body: {} });
      const models = modelsFromResponse(response);
      const responseState = String(response.state || "ok").toLowerCase();
      state.aiModelDiscovery = {
        phase: responseState === "unsupported" ? "unsupported" : models.length ? "success" : "empty",
        slot,
        models,
        updatedAt: response.fetched_at || response.updated_at || response.generated_at || new Date().toISOString(),
        error: "",
        message: safeAiCopy(response.message || response.warning, "", 220),
        truncated: response.truncated === true,
      };
    } catch (error) {
      state.aiModelDiscovery = {
        phase: "error",
        slot,
        models: [],
        updatedAt: null,
        error: `刷新失败：${errorMessage(error)}`,
      };
    } finally {
      renderModelSuggestions(aiProvider($("#aiProviderSelect").value));
      renderAiStatus();
    }
  }

  async function submitAiSettings({ testAfter = false, clearApiKey = false } = {}) {
    const providerId = $("#aiProviderSelect").value;
    const provider = aiProvider(providerId);
    const baseUrl = $("#aiBaseUrlInput").value.trim();
    const model = $("#aiModelInput").value.trim();
    const apiKey = $("#aiApiKeyInput").value.trim();
    if (!providerId || !baseUrl || !model) {
      state.aiConnectionPhase = "save-failed";
      state.aiConnectionError = "请选择服务商，并填写 API 地址和模型 ID。";
      renderAiStatus();
      showNotice("模型设置不完整", "请选择服务商，并填写 API 地址和模型 ID。", "warning");
      return false;
    }

    state.aiConnectionPhase = testAfter ? "testing" : "idle";
    state.aiConnectionError = "";
    if (!testAfter) state.aiConnectionVerifiedSignature = "";
    setAiFormBusy(true, testAfter);
    renderAiStatus();
    let settingsSaved = false;
    try {
      let response;
      if (state.demo) {
        await new Promise((resolve) => window.setTimeout(resolve, 280));
        const previous = aiStatus();
        const sameCredentialSlot = aiCredentialSlotSignature(previous.provider, previous.base_url)
          === aiCredentialSlotSignature(providerId, baseUrl);
        const credentialConfigured = clearApiKey
          ? false
          : apiKey
            ? true
            : sameCredentialSlot && Boolean(previous.credential_configured);
        response = {
          ai: {
            ...previous,
            enabled: state.aiEnabled,
            provider: providerId,
            provider_label: provider?.label || providerId,
            base_url: baseUrl,
            model,
            requires_api_key: provider?.requires_api_key !== false,
            credential_configured: credentialConfigured,
            connection_ready: credentialConfigured || provider?.requires_api_key === false,
          },
        };
      } else {
        response = await api("/api/ai/settings", {
          method: "POST",
          body: {
            enabled: state.aiEnabled,
            provider: providerId,
            base_url: baseUrl,
            model,
            api_key: clearApiKey ? "" : apiKey,
            clear_api_key: clearApiKey,
          },
        });
      }
      settingsSaved = true;
      updateAiConfigStatus(response.ai || response.config?.ai || response);
      state.aiFormHydrated = false;
      $("#aiApiKeyInput").type = "password";
      $("#toggleAiKeyVisibility").textContent = "显示";
      $("#toggleAiKeyVisibility").setAttribute("aria-pressed", "false");
      hydrateAiForm();
      renderAiStatus();

      if (clearApiKey) {
        state.aiConnectionPhase = "idle";
        state.aiConnectionVerifiedSignature = "";
        toast("已移除当前模型服务的 API Key。");
      } else if (testAfter) {
        if (state.demo) await new Promise((resolve) => window.setTimeout(resolve, 360));
        else await api("/api/ai/test", { method: "POST", body: { consent: true } });
        state.aiConnectionPhase = "idle";
        state.aiConnectionVerifiedSignature = aiSavedSignature(aiStatus());
        toast(`${aiStatus().provider_label || "AI 大模型"} 连接测试通过；只发送了虚构测试样本。`);
      } else {
        state.aiConnectionPhase = "idle";
        state.aiConnectionVerifiedSignature = "";
        toast("AI 大模型设置已保存。");
      }
      renderAiStatus();
      return true;
    } catch (error) {
      const title = settingsSaved ? "设置已保存，但连接测试失败" : "AI 大模型设置未保存";
      state.aiConnectionPhase = settingsSaved ? "failed" : "save-failed";
      state.aiConnectionError = errorMessage(error);
      state.aiConnectionVerifiedSignature = "";
      renderAiStatus();
      showNotice(title, `${errorMessage(error)} 本地分析仍可正常使用。`, "error");
      return false;
    } finally {
      setAiFormBusy(false, testAfter);
      renderAiStatus();
    }
  }

  async function setAiEnabledPreference(enabled) {
    const previous = state.aiEnabled;
    state.aiEnabled = Boolean(enabled);
    renderAiStatus();
    if (state.demo) {
      updateAiConfigStatus({ ...aiStatus(), enabled: state.aiEnabled });
      toast(state.aiEnabled ? "AI 大模型解释已设为默认开启。" : "AI 大模型解释已关闭。");
      return true;
    }
    if (!state.serviceReady) {
      state.aiEnabled = previous;
      renderAiStatus();
      showNotice("AI 开关没有保存", "盘识本地服务未连接，请重新打开工具后再试。", "error");
      return false;
    }
    try {
      const response = await api("/api/ai/settings", {
        method: "POST",
        body: { enabled: state.aiEnabled },
      });
      updateAiConfigStatus(response.ai || response.config?.ai || response);
      state.aiEnabled = Boolean(aiStatus().enabled);
      renderAiStatus();
      toast(state.aiEnabled
        ? "AI 大模型解释已设为默认开启；仍只在你逐项请求时发送。"
        : "AI 大模型解释已关闭，继续使用本地规则。");
      return true;
    } catch (error) {
      state.aiEnabled = previous;
      renderAiStatus();
      showNotice("AI 开关没有保存", `${errorMessage(error)} 本地分析仍可正常使用。`, "error");
      return false;
    }
  }

  function confirmClearAiKey() {
    const content = element("div");
    content.append(
      element("p", "", "将移除当前模型服务保存在本机的 API Key。模型与接口地址会保留。"),
      element("p", "boundary-note", "这不会删除磁盘文件，也不会影响本地规则分析。"),
    );
    showDialog({
      kicker: "密钥管理",
      title: "移除 API Key？",
      content,
      confirmLabel: "移除密钥",
      dangerous: true,
      onConfirm: () => submitAiSettings({ clearApiKey: true }),
    });
  }

  function toggleAiKeyVisibility() {
    const input = $("#aiApiKeyInput");
    const button = $("#toggleAiKeyVisibility");
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    button.textContent = reveal ? "隐藏" : "显示";
    button.setAttribute("aria-label", reveal ? "隐藏 API Key" : "显示 API Key");
    button.setAttribute("aria-pressed", String(reveal));
  }

  function aiPreviewPayload(item) {
    const path = item?.path || "D:\\example\\unknown_store";
    return {
      directory_name: basename(path).slice(0, 120),
      size_bucket: item?.size_bucket || sizeBucket(Number(item?.size_bytes || 0)),
      file_count_bucket: item?.file_count_bucket || countBucket(Number(item?.file_count || 0)),
      top_extensions: item?.top_extensions || [],
      child_markers: item?.child_markers || [],
    };
  }

  function sizeBucket(bytes) {
    if (bytes >= 100 * 1024 ** 3) return "100GB+";
    if (bytes >= 10 * 1024 ** 3) return "10-100GB";
    if (bytes >= 1024 ** 3) return "1-10GB";
    if (bytes >= 100 * 1024 ** 2) return "100MB-1GB";
    return "<100MB";
  }

  function countBucket(count) {
    if (count >= 100000) return "100k+";
    if (count >= 10000) return "10k-100k";
    if (count >= 1000) return "1k-10k";
    if (count >= 100) return "100-1k";
    return "<100";
  }

  function showAiPayloadPreview() {
    const item = directoriesForDrive().find((row) => directoryId(row) === state.selectedDirectoryId)
      || directoriesForDrive().find((row) => semanticOf(row).ai_eligible)
      || null;
    const content = element("div");
    content.append(
      element("p", "", "下面是本次 AI 解释允许发送的完整字段预览。末级目录名仍可能敏感；不会包含完整绝对路径、文件内容、用户名或 API 密钥。"),
      element("pre", "", JSON.stringify(aiPreviewPayload(item), null, 2)),
      element("p", "boundary-note", "此窗口只做预览，没有向任何模型服务发起请求。"),
    );
    showDialog({ kicker: "发送前可见", title: "AI 大模型载荷预览", content });
  }

  async function requestAiExplanation(item) {
    if (!state.aiEnabled) {
      const content = element("div");
      content.append(
        element("p", "", "AI 大模型解释当前关闭。开启后会最小化发送末级目录名和聚合特征；末级名称仍可能包含敏感信息。"),
        element("p", "boundary-note", "AI 只补充解释，不会把这个目录变成可直接清理项目。"),
      );
      showDialog({
        kicker: "隐私确认",
        title: "开启 AI 大模型解释",
        content,
        confirmLabel: "开启并继续",
        onConfirm: async () => {
          if (await setAiEnabledPreference(true)) requestAiExplanation(item);
        },
      });
      return;
    }

    toast("正在请求 AI 大模型解释；本地扫描结果保持可用。");
    try {
      const result = state.demo
        ? createDemoAiResult()
        : await api("/api/ai/explain", {
            method: "POST",
            headers: { "Idempotency-Key": idempotencyKey("ai-explain") },
            body: {
              directory_id: directoryId(item),
              consent: true,
            },
          });
      const incoming = result.result || result.semantic || result.explanation || result;
      // Only explanation fields are copied. AI risk/action/executable fields never enter local semantics or cleanup state.
      item.ai_assist = normalizeAiAssist({
        ...incoming,
        received_at: new Date().toISOString(),
      });
      renderDirectories();
      renderOverviewDirectories();
      renderStrata();
      selectDirectory(item);
      toast("AI 大模型解释已返回，仍需人工确认。清理安全等级没有提高。");
    } catch (error) {
      showNotice("AI 大模型解释暂时不可用", `${errorMessage(error)} 本地分析已正常保留。`, "error");
    }
  }

  function showDialog({ kicker = "说明", title, content, confirmLabel, dangerous = false, onConfirm }) {
    const dialog = $("#appDialog");
    $("#dialogKicker").textContent = kicker;
    $("#dialogTitle").textContent = title;
    const contentHost = $("#dialogContent");
    contentHost.replaceChildren(content || element("p", "", ""));
    const actions = $("#dialogActions");
    actions.replaceChildren();
    const cancel = element("button", "button button-secondary", confirmLabel ? "取消" : "关闭");
    cancel.type = "button";
    cancel.addEventListener("click", () => dialog.close("cancel"));
    actions.append(cancel);
    if (confirmLabel && onConfirm) {
      const confirm = element("button", `button ${dangerous ? "button-danger" : "button-primary"}`, confirmLabel);
      confirm.type = "button";
      confirm.addEventListener("click", () => {
        dialog.close("confirm");
        onConfirm();
      });
      actions.append(confirm);
    }
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  }

  function updateScanProgress(job) {
    const progress = job.progress && typeof job.progress === "object" ? job.progress : job;
    const stage = progress.stage || job.stage || job.state || job.status || "scan";
    const percentRaw = progress.percent ?? progress.progress_percent ?? job.percent ?? job.progressPercent;
    const percent = Number.isFinite(Number(percentRaw)) ? Math.max(0, Math.min(100, Number(percentRaw))) : null;
    const files = Number(progress.files_seen ?? progress.filesSeen ?? 0);
    const bytes = Number(progress.bytes_seen ?? progress.bytesSeen ?? 0);
    const path = progress.current_path || progress.currentPath || "默认只统计名称、大小、时间和目录结构。";
    $("#scanStage").textContent = stageNames[stage] || "正在扫描磁盘";
    $("#scanDetail").textContent = files ? `已统计 ${files.toLocaleString("zh-CN")} 个文件 · ${formatBytes(bytes)}` : "正在准备扫描…";
    $("#scanPath").textContent = redactSecrets(path);
    $("#scanMeterFill").style.width = `${percent ?? 36}%`;
    $("#scanPercent").textContent = percent === null ? "进行中" : `${Math.round(percent)}%`;
  }

  async function startScan() {
    if (!state.scanDrives.size) {
      showNotice("没有选择磁盘", "请先在扫描控制条选择至少一个磁盘。没有文件被改动。", "warning");
      return;
    }
    if (state.view !== "overview") setView("overview", true);
    hideNotice();
    const button = $("#scanButton");
    button.dataset.busy = "true";
    button.disabled = true;
    button.textContent = "扫描中";
    $("#scanStrip").hidden = false;
    updateScanProgress({ stage: "prepare", percent: 1 });

    if (state.demo) {
      let percent = 6;
      const timer = window.setInterval(() => {
        percent += 13;
        updateScanProgress({
          stage: percent < 70 ? "scan" : "explain",
          percent: Math.min(percent, 96),
          files_seen: Math.round(percent * 1840),
          bytes_seen: percent / 100 * 92 * 1024 ** 3,
          current_path: percent < 60 ? "D:\\xwechat_files\\msg\\attach" : "正在应用本地中文解释规则",
        });
      }, 280);
      window.setTimeout(() => {
        window.clearInterval(timer);
        updateScanProgress({ stage: "complete", percent: 100 });
        finishScanUi();
        showNotice("扫描完成", "这是设计预览数据，没有读取或删除任何真实文件。", "success");
      }, 2200);
      return;
    }

    try {
      const result = await api("/api/scan", {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey("scan") },
        body: { drives: [...state.scanDrives] },
      });
      const jobId = result.job_id || result.jobId || result.id;
      if (result.report || result.directories) {
        applyReportPayload(result);
        updateScanProgress({ stage: "complete", percent: 100 });
        finishScanUi();
        showNotice("扫描完成", "已生成新的只读报告，没有删除任何文件。", "success");
        return;
      }
      if (!jobId) throw new Error("扫描服务没有返回任务编号。");
      pollJob(jobId);
    } catch (error) {
      finishScanUi();
      showNotice("扫描未启动", `${errorMessage(error)} 没有文件被改动。`, "error");
    }
  }

  function pollJob(jobId) {
    if (state.pollTimer) window.clearTimeout(state.pollTimer);
    const run = async () => {
      try {
        const job = await api(`/api/jobs/${encodeURIComponent(jobId)}`);
        updateScanProgress(job);
        const jobState = String(job.state || job.status || "running").toLowerCase();
        if (["complete", "completed", "succeeded", "success", "done"].includes(jobState)) {
          if (job.report || job.result?.report) applyReportPayload(job.result || job);
          else await loadLatestReport();
          updateScanProgress({ stage: "complete", percent: 100 });
          finishScanUi();
          showNotice("扫描完成", "已生成新的只读报告，没有删除任何文件。", "success");
          return;
        }
        if (["failed", "error", "cancelled", "canceled"].includes(jobState)) {
          throw new Error((typeof job.error === "string" ? job.error : job.error?.message) || job.message || "扫描任务没有完成。");
        }
        state.pollTimer = window.setTimeout(run, 900);
      } catch (error) {
        finishScanUi();
        showNotice("扫描未完成", `${errorMessage(error)} 已完成的旧报告仍然保留。`, "error");
      }
    };
    run();
  }

  function finishScanUi() {
    const button = $("#scanButton");
    button.dataset.busy = "false";
    button.textContent = "重新扫描";
    updateScanButton();
    window.setTimeout(() => { $("#scanStrip").hidden = true; }, 850);
  }

  function applyReportPayload(payload) {
    const normalized = normalizeReportPayload(payload);
    if (normalized.report) state.report = normalized.report;
    if (normalized.suggestions.length || payload?.suggestions) state.suggestions = normalized.suggestions;
    if (normalized.executions.length) state.executions = normalized.executions;
    renderAll();
  }

  async function loadLatestReport() {
    try {
      const payload = await api("/api/reports/latest");
      applyReportPayload(payload);
      return true;
    } catch (error) {
      if (error.status === 404) return false;
      throw error;
    }
  }

  async function loadHistory() {
    const payload = await api("/api/history");
    const rows = Array.isArray(payload) ? payload : payload?.items || [];
    if (Array.isArray(rows)) state.executions = rows;
    return rows;
  }

  function createDemoPreview() {
    const selected = state.suggestions.filter((row) => state.selectedSuggestions.has(String(row.id)));
    const executable = selected.filter((row) => row.executable);
    const blockers = selected.filter((row) => !row.executable).map((row) => ({ id: row.id, path: row.path, reason: "该项只能提供建议，不能由工具自动处理。" }));
    const demoChecks = [
      "授权来自本地清理策略",
      "风险等级为低",
      "动作仅限可回滚隔离",
      "路径未命中硬保护区",
      "近期内容保护已通过",
      "目录树无重解析点",
      "来源状态快照已绑定",
    ];
    return {
      preview_id: `demo-${Date.now()}`,
      selected_count: selected.length,
      executable_count: executable.length,
      estimated_bytes: executable.reduce((sum, row) => sum + Number(row.size_bytes || 0), 0),
      confirmation_phrase: `确认隔离 ${executable.length} 项`,
      items: executable.map((row) => ({
        ...row,
        safety_receipt: {
          authority: "local-policy",
          ai_involved: false,
          checks: demoChecks.map((label, index) => ({ id: `demo-${index + 1}`, label, passed: true })),
        },
      })),
      blockers,
    };
  }

  function createDemoExecution(preview) {
    return {
      execution_id: `exec-demo-${Date.now()}`,
      created_at: new Date().toISOString(),
      moved_files: 218,
      moved_bytes: Number(preview.estimated_bytes || 0),
      failures: [],
      items: [],
    };
  }

  function createDemoAiResult() {
    return {
      label: "可能是桌面应用离线资源包",
      category: "待确认",
      owner: "未知应用",
      description: "目录结构接近桌面应用下载的离线资源，但本地规则没有找到明确的软件归属。",
      risk: "High",
      advice: "先确认对应应用是否仍在使用，不要直接删除整个目录。",
      confidence: .68,
      evidence: [{ source: "AI 大模型 · 待确认", detail: "目录末级名称和聚合扩展名特征与离线资源包相近。" }],
      provider: "deepseek",
      provider_label: "DeepSeek",
      model: "deepseek-v4-flash",
    };
  }

  function loadDemoData() {
    const gib = 1024 ** 3;
    state.config = {
      ai: {
        credential_configured: true,
        connection_ready: true,
        provider: "deepseek",
        provider_label: "DeepSeek",
        base_url: "https://api.deepseek.com",
        model: "deepseek-v4-flash",
        enabled: false,
        requires_api_key: true,
        providers: [
          { id: "deepseek", label: "DeepSeek", region: "国内", default_base_url: "https://api.deepseek.com", default_model: "deepseek-v4-flash", models: ["deepseek-v4-flash", "deepseek-v4-pro", "deepseek-chat", "deepseek-reasoner"], requires_api_key: true, model_placeholder: "输入模型 ID" },
          { id: "openai", label: "OpenAI", region: "国际", default_base_url: "https://api.openai.com/v1", default_model: "gpt-4.1-mini", models: ["gpt-4.1-mini", "gpt-4.1"], requires_api_key: true, model_placeholder: "输入模型 ID" },
          { id: "anthropic", label: "Anthropic · Claude", region: "国际", default_base_url: "https://api.anthropic.com/v1", default_model: "claude-sonnet-4-5", models: ["claude-sonnet-4-5", "claude-haiku-4-5"], requires_api_key: true, model_placeholder: "输入模型 ID" },
          { id: "ollama", label: "Ollama · 本机模型", region: "本地", default_base_url: "http://127.0.0.1:11434/v1", default_model: "qwen3:8b", models: ["qwen3:8b", "llama3.2:3b"], requires_api_key: false, model_placeholder: "输入本机模型 ID" },
          { id: "custom", label: "自定义 OpenAI 兼容接口", region: "自定义", default_base_url: "", default_model: "", models: [], requires_api_key: true, model_placeholder: "输入服务商给出的模型 ID" },
        ],
      },
      cleanup: { execution_enabled: true },
    };
    state.drives = [
      { drive: "C:", total_bytes: 200 * gib, used_bytes: 182.61 * gib, free_bytes: 17.39 * gib, free_percent: 8.7 },
      { drive: "D:", total_bytes: 275 * gib, used_bytes: 185.59 * gib, free_bytes: 89.41 * gib, free_percent: 32.51 },
    ];
    state.report = {
      generated_at: new Date().toISOString(),
      read_only_scan: true,
      drive_summaries: state.drives,
      semantic_coverage: { recognized_percent: 91.4, top_level_space_coverage_percent: 98.7 },
      directories: [
        {
          id: "DIR-WECHAT", drive: "D:", depth: 1, path: "D:\\xwechat_files", name: "xwechat_files", size_bytes: 28.15 * gib, file_count: 168420,
          semantic: {
            label: "微信聊天文件与缓存", category: "聊天与社交", owner: "微信", description: "微信 4.x 常用的数据根目录，可能包含账号、聊天附件、接收文件和迁移数据。", risk: "High", advice: "从微信“设置 → 存储空间”按聊天和日期清理，不要直接删除数据库或整个目录。", confidence: .96, method: "本地规则 + 特征文件", ai_eligible: false,
            evidence: [
              { source: "内置知识库", detail: "目录名命中 xwechat_files。" },
              { source: "特征文件", detail: "发现 Msg3.0.db。" },
              { source: "目录结构", detail: "存在 msg/file 与 msg/attach 子目录。" },
            ],
          },
        },
        {
          id: "DIR-BUSINESS", drive: "D:", depth: 1, path: "D:\\工作\\示例业务", name: "示例业务", size_bytes: 60.63 * gib, file_count: 29430,
          semantic: {
            label: "可能是公司/业务资料", category: "业务资料", owner: "待用户确认", description: "该顶层目录以 Office、PDF 和 CAD 文件为主，名称像公司或项目专名，但仅靠本地规则不能确定真实业务归属。", risk: "High", advice: "只做大文件盘点、重复文件核验和归档，不要整目录清理。", confidence: .72, method: "目录名称 + 内容类型分布", ai_eligible: false,
            evidence: [
              { source: "目录名称", detail: "顶层中文专名，可能是公司或项目名称。" },
              { source: "类型分布", detail: "Office、CAD、PDF 文件占比较高。" },
              { source: "排除规则", detail: "没有发现已知软件缓存结构。" },
            ],
          },
        },
        {
          id: "DIR-TOOL", drive: "D:", depth: 1, path: "D:\\tool", name: "tool", size_bytes: 36.01 * gib, file_count: 58600,
          semantic: {
            label: "已安装软件与工具", category: "软件", owner: "多个桌面应用", description: "目录中包含多个可执行程序和安装结构，可能是手工指定的软件安装位置。", risk: "High", advice: "从“设置 → 应用 → 已安装的应用”卸载，不要直接删除程序目录。", confidence: .91, method: "Windows 注册表 + 文件结构", ai_eligible: false,
            evidence: [{ source: "Windows 注册表", detail: "多个应用的 InstallLocation 指向这个目录的子目录。" }],
          },
        },
        {
          id: "DIR-PICTURE", drive: "D:", depth: 1, path: "D:\\Picture", name: "Picture", size_bytes: 23.48 * gib, file_count: 8490,
          semantic: {
            label: "照片与视频资料", category: "个人或业务媒体", owner: "用户文件", description: "目录主要由图片和视频构成，可能包含个人照片或业务素材。", risk: "High", advice: "按日期查看大文件并转移归档，不要批量删除。", confidence: .88, method: "文件类型分布", ai_eligible: false,
            evidence: [{ source: "扩展名统计", detail: ".jpg、.png、.mp4 占绝大多数。" }],
          },
        },
        {
          id: "DIR-CACHE", drive: "C:", depth: 1, path: "C:\\Users\\DemoUser\\AppData\\Local\\Temp", name: "Temp", size_bytes: 3.89 * gib, file_count: 12480,
          semantic: {
            label: "用户临时文件", category: "可再生缓存", owner: "Windows 与应用", description: "应用运行、安装和解压时产生的临时内容。", risk: "Low", advice: "关闭应用后可以隔离；占用中的文件应跳过。", confidence: .99, method: "Windows 已知路径规则", ai_eligible: false,
            evidence: [{ source: "固定路径", detail: "路径命中 AppData\\Local\\Temp。" }],
          },
        },
        {
          id: "DIR-WINUPDATE", drive: "C:", depth: 1, path: "C:\\Windows\\SoftwareDistribution\\Download", name: "Download", size_bytes: 9.57 * gib, file_count: 20310,
          semantic: {
            label: "Windows 更新下载缓存", category: "系统管理缓存", owner: "Windows Update", description: "Windows 更新已下载或正在使用的安装文件。", risk: "Medium", advice: "完成更新并重启后，从 Windows“临时文件”入口清理。", confidence: 1, method: "Windows 已知路径规则", ai_eligible: false,
            evidence: [{ source: "固定路径", detail: "命中 Windows Update 下载缓存目录。" }],
          },
        },
        {
          id: "DIR-UNKNOWN", drive: "D:", depth: 1, path: "D:\\arc_store_0115", name: "arc_store_0115", size_bytes: 6.2 * gib, file_count: 9840,
          semantic: {
            label: "暂未识别", category: "待确认", owner: "未知", description: "本地知识库没有找到足够证据。", risk: "High", advice: "先查看内部文件类型或使用 AI 大模型解释，不要直接删除。", confidence: .28, method: "暂无可靠依据", ai_eligible: true, evidence: [],
          },
        },
      ],
    };
    state.suggestions = [
      { id: "SUG-0001", name: "用户临时文件", path: "C:\\Users\\DemoUser\\AppData\\Local\\Temp", size_bytes: 3.89 * gib, risk: "Low", action: "quarantine_contents", executable: true, instructions: "关闭应用后隔离临时文件；占用项自动跳过。" },
      { id: "SUG-0002", name: "Windows 更新下载缓存", path: "C:\\Windows\\SoftwareDistribution\\Download", size_bytes: 9.57 * gib, risk: "Medium", action: "system_managed", executable: false, instructions: "完成更新并重启后，从 Windows“临时文件”入口处理。" },
      { id: "SUG-0003", name: "微信聊天文件与缓存", path: "D:\\xwechat_files", size_bytes: 28.15 * gib, risk: "High", action: "app_managed", executable: false, instructions: "从微信存储空间管理清理，不直接删除数据库。" },
      { id: "SUG-0004", name: "已确认的业务资料", path: "D:\\工作\\示例业务", size_bytes: 60.63 * gib, risk: "High", action: "manual_review", executable: false, instructions: "只做盘点和归档，不做整目录删除。" },
    ];
    state.executions = [];
    state.selectedDrive = "D:";
    state.scanDrives = new Set(["C:", "D:"]);
    state.serviceReady = true;
    $("#demoBadge").hidden = false;
    setServiceStatus("ready", "设计预览模式");
  }

  function bindEvents() {
    document.addEventListener("click", (event) => {
      const target = event.target.closest("[data-view-target]");
      if (target) setView(target.dataset.viewTarget, true);
      if (!$("#aiModelCombobox").contains(event.target)) closeModelPicker();
    });

    $("#scanButton").addEventListener("click", startScan);
    $("#openCleanupButton").addEventListener("click", () => setView("cleanup", true));
    $("#previewCleanupButton").addEventListener("click", createCleanupPreview);
    $("#dismissNotice").addEventListener("click", hideNotice);
    $("#closeInspector").addEventListener("click", () => closeInspectorDrawer(true));
    $(".inspector-scrim").addEventListener("click", () => closeInspectorDrawer(true));
    $("#activeDriveSelect").addEventListener("change", (event) => {
      closeInspectorDrawer(false);
      state.selectedDrive = normalizeDriveId(event.target.value);
      state.selectedDirectoryId = null;
      state.directoryVisibleLimit = 240;
      renderDriveSummary();
      renderStrata();
      renderOverviewDirectories();
      renderDirectories();
    });
    $("#directorySearch").addEventListener("input", (event) => {
      state.directorySearch = event.target.value;
      state.directoryVisibleLimit = 240;
      window.clearTimeout(state.directorySearchTimer);
      state.directorySearchTimer = window.setTimeout(renderDirectories, 120);
    });
    $("#directoryFilters").addEventListener("click", (event) => {
      const button = event.target.closest("[data-filter]");
      if (!button) return;
      state.directoryFilter = button.dataset.filter;
      state.directoryVisibleLimit = 240;
      $$("#directoryFilters .filter-chip").forEach((chip) => {
        const active = chip === button;
        chip.classList.toggle("is-active", active);
        chip.setAttribute("aria-pressed", String(active));
      });
      renderDirectories();
    });
    $("#aiToggle").addEventListener("change", (event) => {
      setAiEnabledPreference(event.target.checked);
    });
    $("#aiProviderSelect").addEventListener("change", applyProviderDefaults);
    $("#aiModelInput").addEventListener("input", markAiDraftChanged);
    $("#aiModelInput").addEventListener("keydown", handleModelInputKeydown);
    $("#aiModelPickerButton").addEventListener("click", () => {
      if (modelPickerIsOpen()) closeModelPicker(true);
      else openModelPicker(true);
    });
    $("#aiModelCombobox").addEventListener("focusout", () => {
      window.setTimeout(() => {
        if (!$("#aiModelCombobox").contains(document.activeElement)) closeModelPicker();
      }, 0);
    });
    $("#aiBaseUrlInput").addEventListener("input", markAiDraftChanged);
    $("#aiApiKeyInput").addEventListener("input", markAiDraftChanged);
    $("#refreshAiModelsButton").addEventListener("click", refreshAiModels);
    $("#toggleAiKeyVisibility").addEventListener("click", toggleAiKeyVisibility);
    $("#previewAiPayloadButton").addEventListener("click", showAiPayloadPreview);
    $("#clearAiKeyButton").addEventListener("click", confirmClearAiKey);
    $("#saveAiSettingsButton").addEventListener("click", () => submitAiSettings());
    $("#saveAndTestAiButton").addEventListener("click", () => submitAiSettings({ testAfter: true }));
    $$("[data-help='strata']").forEach((button) => button.addEventListener("click", () => {
      const content = element("div");
      content.append(
        element("p", "", "空间分布把当前磁盘的五个主要目录按容量排名，便于快速定位最大占用。"),
        element("p", "boundary-note", "它不是硬盘物理扇区图，也不代表文件在磁盘上的真实排列。目录合计还可能受硬链接、压缩文件和扫描权限影响。"),
      );
      showDialog({ kicker: "图表说明", title: "空间分布表示什么", content });
    }));
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && modelPickerIsOpen()) {
        event.preventDefault();
        closeModelPicker(true);
        return;
      }
      if (event.key === "Escape" && !$("#appDialog")?.open) closeInspectorDrawer(true);
      trapInspectorFocus(event);
    });
    document.addEventListener("focusin", containInspectorFocus);
  }

  async function bootstrap() {
    bindEvents();
    if (state.demo) {
      loadDemoData();
      renderAll();
      return;
    }

    const [configResult, drivesResult, reportResult, historyResult] = await Promise.allSettled([
      api("/api/config"),
      api("/api/drives"),
      api("/api/reports/latest"),
      api("/api/history"),
    ]);

    if (configResult.status === "fulfilled") {
      state.config = configResult.value || {};
      state.aiEnabled = Boolean(aiStatus().enabled);
    }
    if (drivesResult.status === "fulfilled") state.drives = normalizeDrives(drivesResult.value);
    if (reportResult.status === "fulfilled") applyReportPayload(reportResult.value);
    if (historyResult.status === "fulfilled") {
      const rows = Array.isArray(historyResult.value) ? historyResult.value : historyResult.value?.items || [];
      if (Array.isArray(rows)) state.executions = rows;
    }

    const coreSuccess = configResult.status === "fulfilled" || drivesResult.status === "fulfilled";
    state.serviceReady = coreSuccess;
    if (coreSuccess) {
      setServiceStatus("ready", "本地服务已连接");
      if (reportResult.status === "rejected" && reportResult.reason?.status !== 404) {
        showNotice("旧报告暂时不可用", `${errorMessage(reportResult.reason)} 你仍可以开始新的只读扫描。`, "warning");
      }
    } else {
      setServiceStatus("error", "本地服务未连接");
      showNotice("没有连接到盘识本地服务", "请从盘识启动程序打开此页面。当前界面不会读取或修改任何文件；使用 ?demo=1 可查看明确标注的设计预览。", "error");
    }
    renderAll();
  }

  bootstrap().catch((error) => {
    setServiceStatus("error", "界面初始化失败");
    showNotice("界面没有完成初始化", `${errorMessage(error)} 没有执行任何文件操作。`, "error");
  });
})();
