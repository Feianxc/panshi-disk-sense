(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const DEMO_MODE = new URLSearchParams(window.location.search).get("demo") === "1";
  const riskOrder = { Low: 1, Medium: 2, High: 3 };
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
    aiEnabled: sessionStorage.getItem("diskSense.aiEnabled") === "true",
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

  function selectDirectory(item, trigger = document.activeElement) {
    state.selectedDirectoryId = directoryId(item);
    if (trigger instanceof HTMLElement && !trigger.closest("#inspector")) {
      state.inspectorReturnFocus = trigger;
    }
    renderInspector(item);
    renderStrata();
    $$(".directory-row").forEach((row) => row.classList.toggle("is-active", row.dataset.directoryId === state.selectedDirectoryId));
    const inspector = $("#inspector");
    inspector.classList.add("is-open");
    inspector.setAttribute("aria-hidden", "false");
    const scrim = $(".inspector-scrim");
    scrim.hidden = false;
    scrim.tabIndex = 0;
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
    if (restoreFocus && state.inspectorReturnFocus?.isConnected) {
      state.inspectorReturnFocus.focus({ preventScroll: true });
    }
  }

  function renderInspector(item) {
    const container = $("#inspectorContent");
    container.replaceChildren();
    const semantic = semanticOf(item);
    const confidence = confidenceInfo(semantic.confidence);
    const risk = riskInfo(semantic.risk, semantic);

    container.append(
      element("h3", "", semantic.label),
      element("p", "inspector-size", formatBytes(Number(item.size_bytes || item.logicalBytes || 0))),
    );
    const conclusion = element("p", "inspector-conclusion", semantic.advice);
    conclusion.dataset.risk = risk.risk;
    container.append(conclusion);

    const meaning = element("section", "inspector-section");
    meaning.append(element("h3", "", "这是什么"), element("p", "", semantic.description));
    container.append(meaning);

    const facts = element("details", "inspector-details");
    facts.append(element("summary", "", "目录与识别信息"));
    const factList = element("dl", "inspector-facts");
    [
      ["详细路径", item.path || item.displayName || item.name || "[未知目录]"],
      ["识别来源", semantic.method || "暂无可靠依据"],
      ["识别把握", confidence.label],
      ["类别 / 归属", `${semantic.category} / ${semantic.owner}`],
      ["规则编号", semantic.rule_id || "unclassified"],
    ].forEach(([label, value], index) => {
      const row = element("div");
      const data = index === 0 || index === 4 ? element("code", "inspector-path", value) : document.createTextNode(value);
      const dd = element("dd");
      dd.append(data);
      row.append(element("dt", "", label), dd);
      factList.append(row);
    });
    facts.append(factList);
    container.append(facts);

    const evidenceSection = element("details", "inspector-details");
    evidenceSection.append(element("summary", "", `判断依据（${semantic.evidence.length}）`));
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
    container.append(evidenceSection);

    const boundary = element("details", "inspector-details");
    boundary.open = true;
    boundary.append(element("summary", "", "处理与安全边界"));
    const boundaryContent = element("div", "inspector-section");
    boundaryContent.append(
      element("p", "", semantic.advice),
      element("div", "boundary-note", "识别把握不等于清理安全性。AI 只能补充解释，不能授权清理。"),
    );
    if (semantic.privacy_note) boundaryContent.append(element("p", "privacy-footnote", semantic.privacy_note));
    boundary.append(boundaryContent);
    container.append(boundary);

    if (semantic.ai_eligible || semantic.evidence.length === 0) {
      const aiButton = element("button", "button button-secondary", "用智能解释补充判断");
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
      items.forEach((item) => list.append(element("li", "", item.name || item.reasonZh || item.path || item.actionId || "已签发候选")));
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

  function createHistoryRow(execution) {
    const executionId = String(execution.execution_id || execution.id || execution.actionId || "记录");
    const movedBytes = Number(execution.moved_bytes || execution.stagedBytes || 0);
    const movedFiles = Number(execution.moved_files || execution.movedFiles || execution.items?.length || 0);
    const failures = Array.isArray(execution.failures) ? execution.failures.length : Number(execution.failure_count || 0);
    const rolledBack = Boolean(execution.rolled_back || execution.rollback_result);
    const row = element("article", "history-row");
    const copy = element("div");
    copy.append(element("h2", "", rolledBack ? "隔离批次 · 已恢复" : "隔离批次 · 可恢复"));
    const meta = element("div", "history-meta");
    meta.append(
      element("span", "", `隔离 ${formatBytes(movedBytes)}`),
      element("span", "", `${movedFiles} 个文件`),
      element("span", "", `${failures} 项失败或跳过`),
      element("span", "", formatDate(execution.created_at || execution.createdAt || Date.now())),
    );
    copy.append(meta);
    const technical = element("details", "technical-details history-technical");
    technical.append(element("summary", "", "技术编号"), element("code", "history-id", executionId));
    copy.append(technical);
    const actions = element("div", "history-actions");
    const button = element("button", "button button-secondary", rolledBack ? "已恢复" : "恢复到原位置");
    button.type = "button";
    button.disabled = rolledBack || !executionId.startsWith("exec-");
    button.addEventListener("click", () => confirmRollback(execution));
    actions.append(button);
    row.append(copy, actions);
    return row;
  }

  function confirmRollback(execution) {
    const executionId = String(execution.execution_id || execution.id);
    const content = element("div");
    content.append(
      element("p", "", `将尝试把批次 ${executionId} 中的隔离文件恢复到原位置。`),
      element("p", "boundary-note", "如果原位置已有同名文件，盘识会拒绝覆盖并保留两边文件。"),
    );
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
        ? { execution_id: executionId, restored_files: execution.moved_files || 0, restored_bytes: execution.moved_bytes || 0, failures: [] }
        : await api("/api/cleanup/rollback", {
            method: "POST",
            headers: { "Idempotency-Key": idempotencyKey("rollback") },
            body: { execution_id: executionId },
          });
      execution.rolled_back = true;
      execution.rollback_result = result;
      renderHistory();
      showNotice("恢复已完成", `已恢复 ${Number(result.restored_files || 0)} 个文件，共 ${formatBytes(result.restored_bytes)}。${result.failures?.length || 0} 个项目未覆盖。`, result.failures?.length ? "warning" : "success");
    } catch (error) {
      showNotice("恢复未完成", `${errorMessage(error)} 已有同名文件不会被覆盖。`, "error");
    }
  }

  function aiStatus() {
    const config = state.config?.config || state.config || {};
    return config.ai_status || config.ai || state.config.ai_status || {};
  }

  function renderAiStatus() {
    const toggle = $("#aiToggle");
    toggle.checked = state.aiEnabled;
    $("#aiToggleText").textContent = state.aiEnabled ? "开启" : "关闭";
    $("#aiToggleDescription").textContent = state.aiEnabled
      ? "本次会话只会把去标识化目录特征交给 DeepSeek 解释。"
      : "关闭时仅用本地规则，不向 DeepSeek 发送信息。";

    const status = aiStatus();
    const configured = Boolean(status.credential_configured ?? status.configured ?? status.available);
    const statusBox = $("#aiConnectionStatus");
    statusBox.replaceChildren();
    const dot = element("span", "service-dot");
    dot.dataset.state = configured ? "connected" : "warning";
    const model = status.model ? ` · ${status.model}` : "";
    statusBox.append(dot, element("span", "", configured ? `密钥已安全配置${model}` : "尚未配置可用凭据；本地分析不受影响"));
    $("#testAiButton").disabled = !state.serviceReady && !state.demo;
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
      element("p", "", "下面是一次智能解释允许发送的完整字段示例。不会包含完整绝对路径、文件内容、用户名或 API 密钥。"),
      element("pre", "", JSON.stringify(aiPreviewPayload(item), null, 2)),
      element("p", "boundary-note", "此窗口只做预览，没有向 DeepSeek 发起请求。"),
    );
    showDialog({ kicker: "发送前可见", title: "智能解释载荷预览", content });
  }

  async function testAiConnection() {
    const button = $("#testAiButton");
    button.disabled = true;
    button.textContent = "正在测试…";
    try {
      if (state.demo) await new Promise((resolve) => window.setTimeout(resolve, 420));
      else await api("/api/ai/test", { method: "POST", body: { consent: true } });
      toast("DeepSeek-FLASH 连接测试通过。没有发送目录信息。");
    } catch (error) {
      showNotice("智能解释连接失败", `${errorMessage(error)} 本地分析仍可正常使用。`, "error");
    } finally {
      button.textContent = "测试连接";
      button.disabled = false;
    }
  }

  async function requestAiExplanation(item) {
    if (!state.aiEnabled) {
      const content = element("div");
      content.append(
        element("p", "", "智能解释当前关闭。开启后只会发送目录末级名称和聚合特征，不发送完整路径或文件内容。"),
        element("p", "boundary-note", "AI 只补充解释，不会把这个目录变成可直接清理项目。"),
      );
      showDialog({
        kicker: "隐私确认",
        title: "开启本次会话的智能解释",
        content,
        confirmLabel: "开启并继续",
        onConfirm: () => {
          state.aiEnabled = true;
          sessionStorage.setItem("diskSense.aiEnabled", "true");
          renderAiStatus();
          requestAiExplanation(item);
        },
      });
      return;
    }

    toast("正在请求智能解释；本地扫描结果保持可用。");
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
      const original = semanticOf(item);
      const incoming = result.result || result.semantic || result.explanation || result;
      const incomingRisk = normalizedRisk(incoming.risk);
      const preservedRisk = riskOrder[incomingRisk] > riskOrder[normalizedRisk(original.risk)] ? incomingRisk : normalizedRisk(original.risk);
      item.semantic = {
        ...incoming,
        risk: preservedRisk,
        method: "智能解释 · 待确认",
        confidence: Math.min(Number(incoming.confidence || .5), .85),
        ai_eligible: false,
        privacy_note: incoming.privacy_note || "只发送目录末级名称、大小/数量区间、扩展名比例和结构标记；未发送完整路径或文件内容。",
      };
      delete item.__diskSenseSearchText;
      renderDirectories();
      renderOverviewDirectories();
      renderStrata();
      selectDirectory(item);
      toast("智能解释已返回，仍需人工确认。清理安全等级没有提高。");
    } catch (error) {
      showNotice("智能解释暂时不可用", `${errorMessage(error)} 本地分析已正常保留。`, "error");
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
    const reportDrives = reportDriveSummaries();
    if (reportDrives.length) state.drives = reportDrives;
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
    return {
      preview_id: `demo-${Date.now()}`,
      selected_count: selected.length,
      executable_count: executable.length,
      estimated_bytes: executable.reduce((sum, row) => sum + Number(row.size_bytes || 0), 0),
      confirmation_phrase: `确认隔离 ${executable.length} 项`,
      items: executable,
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
      evidence: [{ source: "智能解释 · 待确认", detail: "目录末级名称和聚合扩展名特征与离线资源包相近。" }],
    };
  }

  function loadDemoData() {
    const gib = 1024 ** 3;
    state.config = {
      ai: { credential_configured: true, model: "deepseek-v4-flash", enabled: false },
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
            label: "暂未识别", category: "待确认", owner: "未知", description: "本地知识库没有找到足够证据。", risk: "High", advice: "先查看内部文件类型或使用智能解释，不要直接删除。", confidence: .28, method: "暂无可靠依据", ai_eligible: true, evidence: [],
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
      state.aiEnabled = event.target.checked;
      sessionStorage.setItem("diskSense.aiEnabled", String(state.aiEnabled));
      renderAiStatus();
      toast(state.aiEnabled ? "本次会话已允许智能解释；仍需逐个确认发送。" : "智能解释已关闭，继续使用本地规则。" );
    });
    $("#previewAiPayloadButton").addEventListener("click", showAiPayloadPreview);
    $("#testAiButton").addEventListener("click", testAiConnection);
    $$("[data-help='strata']").forEach((button) => button.addEventListener("click", () => {
      const content = element("div");
      content.append(
        element("p", "", "空间分布把当前磁盘的五个主要目录按容量排名，便于快速定位最大占用。"),
        element("p", "boundary-note", "它不是硬盘物理扇区图，也不代表文件在磁盘上的真实排列。目录合计还可能受硬链接、压缩文件和扫描权限影响。"),
      );
      showDialog({ kicker: "图表说明", title: "空间分布表示什么", content });
    }));
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeInspectorDrawer(true);
    });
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

    if (configResult.status === "fulfilled") state.config = configResult.value || {};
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
