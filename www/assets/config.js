// ─── Config panels ─────────────────────────────
// Panels, nav entries and groups are all generated from /__ui__/api/config, so
// adding a field or a section server-side needs no change here.

let configSections = [];
const dirtyFields = new Set();
// Declared here rather than with the rules module: the unload guard below
// reads both dirty sets.
const actionMapDirty = new Set();

const SECTION_ICONS = {
  sliders: '<line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/><circle cx="9" cy="6" r="2.2" fill="currentColor" stroke="none"/><circle cx="15" cy="12" r="2.2" fill="currentColor" stroke="none"/><circle cx="9" cy="18" r="2.2" fill="currentColor" stroke="none"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6"/>',
  gauge: '<path d="M12 21a9 9 0 1 1 9-9"/><line x1="12" y1="12" x2="17" y2="8"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9,12 11,14 15,10"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  shuffle: '<polyline points="16,3 21,3 21,8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21,16 21,21 16,21"/><line x1="15" y1="15" x2="21" y2="21"/><line x1="4" y1="4" x2="9" y2="9"/>',
  layers: '<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><circle cx="6" cy="6" r="1" fill="currentColor" stroke="none"/><circle cx="6" cy="18" r="1" fill="currentColor" stroke="none"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/>',
};

function sectionIcon(key) {
  const body = SECTION_ICONS[key] || SECTION_ICONS.sliders;
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
}

function fieldId(field) {
  return `cfg-${field.field}`;
}

function cloneState(items) {
  configState = items.map((item) => ({ ...item }));
  dirtyFields.clear();
}

function findField(fieldName) {
  return configState.find((entry) => entry.field === fieldName);
}

function markDirty(fieldName, card) {
  dirtyFields.add(fieldName);
  if (card) card.classList.add("dirty");
  const item = findField(fieldName);
  if (item) {
    applyDependencies(item.section);
    updateDirtyIndicators();
  }
}

// The dirty set used to be write-only: the single blue border was the entire
// signal, and a reload dropped a dozen edits without a word. Now it drives the
// save button's count and the leave guard.
function updateDirtyIndicators() {
  configSections.forEach((section) => {
    const counter = document.getElementById(`dirty-${section.id}`);
    if (!counter) return;
    const pending = configState.filter(
      (item) => item.section === section.id && dirtyFields.has(item.field)
    ).length;
    counter.textContent = pending ? `（${pending} 项待保存）` : "";
  });
}

window.addEventListener("beforeunload", (event) => {
  if (!dirtyFields.size && !actionMapDirty.size) return;
  event.preventDefault();
  // Chrome ignores custom text but still needs returnValue set to prompt.
  event.returnValue = "";
});

function isChangedFromDefault(item) {
  // Secrets are never echoed to the browser, so there is nothing to compare.
  if (item.sensitive) return false;
  return String(item.value) !== String(item.default);
}

const HIGH_RISK_FIELDS = new Set([
  "enable_redaction",
  "enable_exact_value_redaction",
  "allow_public_passthrough_mode",
  "allow_public_numeric_tokens",
  "allow_public_upstream_whitelist",
  "log_full_request_body",
  "dangerous_response_log_include_raw",
  "v2_block_internal_targets",
]);

function formatConfigUnit(item, value) {
  if (item.sensitive || item.value_masked || value === undefined || value === null || value === "") {
    return "";
  }
  const field = String(item.field || "");
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return "";
  if (field.endsWith("_bytes") || field.includes("body_bytes") || field.includes("max_bytes")) {
    if (numeric >= 1_000_000) return `${(numeric / 1_000_000).toFixed(1)} MB`;
    if (numeric >= 1000) return `${(numeric / 1000).toFixed(1)} KB`;
    return `${numeric} B`;
  }
  if (field.endsWith("_seconds") || field.endsWith("_ttl_seconds")) return `${numeric} 秒`;
  if (field.endsWith("_ms")) return `${numeric} 毫秒`;
  if (field.includes("connections") || field.includes("max_entries") || field.includes("cache_size")) {
    return `${numeric} 个`;
  }
  return "";
}

function fieldStateLine(item) {
  const parts = [];
  if (item.source) parts.push(`来源 ${item.source}`);
  if (item.effective_value !== undefined && !item.sensitive) {
    parts.push(`生效 ${item.effective_value}`);
  }
  if (item.pending_value !== undefined) parts.push(`待生效 ${item.pending_value}`);
  if (!item.sensitive) parts.push(`默认 ${item.default}`);
  const unit = formatConfigUnit(item, item.value);
  if (unit) parts.push(unit);
  if (item.help && /依赖|同时|需要/.test(item.help)) parts.push(item.help);
  return parts.join(" · ");
}

function resetFieldToDefault(fieldName) {
  const item = findField(fieldName);
  if (!item || item.sensitive) return;
  item.value = item.default;
  dirtyFields.add(fieldName);
  const card = document.getElementById(`card-${fieldName}`);
  const replacement = buildFieldCard(item);
  if (card) {
    if (card.classList.contains("search-hidden")) replacement.classList.add("search-hidden");
    card.replaceWith(replacement);
  }
  applyDependencies(item.section);
  updateDirtyIndicators();
}

function updateFieldValue(fieldName, value, card) {
  const item = findField(fieldName);
  if (!item) return;
  item.value = value;
  markDirty(fieldName, card);
}

// A field carrying `depends_on: {other_field: expected}` is only shown while the
// other field currently holds that value.
function applyDependencies(section) {
  configState
    .filter((item) => item.section === section && item.depends_on)
    .forEach((item) => {
      const card = document.getElementById(`card-${item.field}`);
      if (!card) return;
      const satisfied = Object.entries(item.depends_on).every(([dep, expected]) => {
        const depItem = findField(dep);
        return depItem && String(depItem.value) === String(expected);
      });
      card.classList.toggle("dep-hidden", !satisfied);
    });
}

function createBoolButton(item, card) {
  const button = document.createElement("button");
  button.type = "button";
  button.id = fieldId(item);
  button.className = `bool-button ${item.value ? "on" : "off"}`;
  // A switch announces its own state through role + aria-checked, so the old
  // "已开启 / 已关闭" text would be read out twice. The label comes from the
  // field name instead.
  button.setAttribute("role", "switch");
  button.setAttribute("aria-checked", item.value ? "true" : "false");
  button.setAttribute("aria-label", item.label);
  button.title = item.value ? "已开启" : "已关闭";
  if (item.blocked_by_environment) {
    button.disabled = true;
    button.title = "该字段由进程环境变量覆盖，控制台不能改写。请修改 Compose 或进程环境后重启。";
  }
  button.addEventListener("click", async () => {
    if (item.blocked_by_environment) return;
    const next = !findField(item.field).value;
    if (HIGH_RISK_FIELDS.has(item.field)) {
      const ok = await AegisUI.confirm({
        title: "确认修改高风险开关",
        message: `${item.label} 将改为 ${next ? "开启" : "关闭"}。该开关会影响过滤、公网暴露或敏感日志。`,
        confirmLabel: "确认修改",
        danger: true,
      });
      if (!ok) return;
    }
    updateFieldValue(item.field, next, card);
    button.className = `bool-button ${next ? "on" : "off"}`;
    button.setAttribute("aria-checked", next ? "true" : "false");
    button.title = next ? "已开启" : "已关闭";
  });
  return button;
}

function createInputField(item, card) {
  let input;
  if (item.type === "enum") {
    input = document.createElement("select");
    (item.options || []).forEach((option) => {
      const node = document.createElement("option");
      node.value = option;
      node.textContent = option;
      if (String(item.value) === String(option)) node.selected = true;
      input.appendChild(node);
    });
  } else {
    input = document.createElement("input");
    if (item.sensitive) {
      input.type = "password";
      input.autocomplete = "new-password";
      input.placeholder = item.has_value ? `已配置 ${item.masked}，留空表示不修改` : "未配置";
      input.value = "";
    } else if (item.value_masked) {
      input.type = "text";
      input.placeholder = item.has_value ? `已配置 ${item.value}，留空表示不修改` : "未配置";
      input.value = "";
    } else if (item.type === "int" || item.type === "float") {
      input.type = "number";
      if (item.type === "float") input.step = "any";
      if (item.min !== undefined && item.min !== null) input.min = String(item.min);
      if (item.max !== undefined && item.max !== null) input.max = String(item.max);
      input.value = item.value ?? "";
    } else {
      input.type = "text";
      input.value = item.value ?? "";
    }
  }
  input.id = fieldId(item);
  if (item.blocked_by_environment) {
    input.disabled = true;
    input.title = "该字段由进程环境变量覆盖，控制台不能改写。请修改 Compose 或进程环境后重启。";
  }
  // Numbers stay strings here; the server coerces and range-checks them.
  const read = () => input.value;
  input.addEventListener("input", () => {
    delete card.dataset.clearUrl;
    updateFieldValue(item.field, read(), card);
  });
  input.addEventListener("change", () => updateFieldValue(item.field, read(), card));
  if (!(item.value_masked && item.has_value && !item.blocked_by_environment)) {
    return input;
  }
  const wrap = document.createElement("div");
  wrap.className = "field-input-row";
  wrap.appendChild(input);
  const clearBtn = document.createElement("button");
  clearBtn.type = "button";
  clearBtn.className = "btn-sm-ghost";
  clearBtn.textContent = "清除";
  clearBtn.addEventListener("click", () => {
    card.dataset.clearUrl = "1";
    input.value = "";
    markDirty(item.field, card);
  });
  wrap.appendChild(clearBtn);
  return wrap;
}

function buildFieldCard(item) {
  const card = document.createElement("div");
  card.id = `card-${item.field}`;
  card.className = `field-card ${item.type === "string" ? "wide" : ""}`;
  card.dataset.search = `${item.label} ${item.env} ${item.field} ${item.help || ""}`.toLowerCase();

  const meta = document.createElement("div");
  meta.className = "meta";
  const changed = isChangedFromDefault(item);
  const badges = [];
  if (changed) {
    badges.push('<span class="field-badge changed" title="当前值与默认值不同">已改</span>');
  }
  if (item.requires_restart) {
    badges.push('<span class="field-badge restart" title="该字段被 hot_reload 固定，保存后需重启网关才生效">需重启</span>');
  }
  if (item.pending_value !== undefined) {
    badges.push('<span class="field-badge pending" title="已写入 config/.env，但当前进程仍在使用旧值">待生效</span>');
  }
  if (item.source) {
    badges.push(`<span class="field-badge" title="当前生效来源">${escapeHtml(item.source)}</span>`);
  }
  if (item.blocked_by_environment) {
    badges.push('<span class="field-badge restart" title="进程环境变量优先于 config/.env，控制台保存不会覆盖该值">环境覆盖</span>');
  }
  // The reset only rewrites the form; the value still goes through the same
  // save, coercion and range check as anything typed by hand.
  const defaultText = item.sensitive
    ? ""
    : `<span class="default">默认: ${escapeHtml(String(item.default))}` +
      (changed
        ? `<button type="button" class="field-reset" data-reset-field="${escapeHtml(item.field)}">恢复默认</button>`
        : "") +
      `</span>`;
  meta.innerHTML =
    `<strong>${escapeHtml(item.label)}${badges.join("")}</strong>` +
    `<span class="field-env">${escapeHtml(item.env)}</span>` +
    (item.help ? `<span class="field-help">${escapeHtml(item.help)}</span>` : "") +
    `<span class="field-help">${escapeHtml(fieldStateLine(item))}</span>` +
    defaultText;
  card.appendChild(meta);
  card.appendChild(item.type === "bool" ? createBoolButton(item, card) : createInputField(item, card));
  if (dirtyFields.has(item.field)) card.classList.add("dirty");
  return card;
}

function buildConfigPanel(section) {
  const panel = document.createElement("section");
  panel.id = section.id;
  panel.className = "panel";
  panel.innerHTML =
    `<div class="panel-head">` +
      `<div class="panel-head-icon">${sectionIcon(section.icon)}</div>` +
      `<div class="panel-head-info">` +
        `<h2>${escapeHtml(section.label)}</h2>` +
        `<p class="panel-desc">${escapeHtml(section.desc || "")}　修改后点击保存，写入 <code>config/.env</code></p>` +
      `</div>` +
    `</div>` +
    `<div class="config-toolbar">` +
      `<input type="search" class="config-search" id="search-${section.id}" placeholder="搜索本页配置项…" aria-label="搜索 ${escapeHtml(section.label)} 配置项">` +
      `<span class="config-count" id="count-${section.id}"></span>` +
    `</div>` +
    // The badges used to explain themselves only through a title attribute,
    // which touch and screen-reader users never see.
    `<p class="config-legend">` +
      `<span class="field-badge changed">已改</span>当前值与默认值不同` +
      `<span class="field-badge restart">需重启</span>保存后需重启网关才生效` +
      `<span class="field-badge pending">待生效</span>已写入 <code>config/.env</code>，当前进程仍用旧值` +
    `</p>` +
    `<div class="restart-banner hidden" id="restart-banner-${section.id}" role="status"></div>` +
    `<div class="config-groups" id="groups-${section.id}"></div>` +
    `<div class="panel-actions">` +
      `<button id="save-${section.id}" class="btn-save" type="button">` +
        `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">` +
        `<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/>` +
        `<polyline points="17,21 17,13 7,13 7,21"/><polyline points="7,3 7,8 15,8"/></svg>` +
        `保存${escapeHtml(section.label)}<span class="save-count" id="dirty-${section.id}"></span>` +
      `</button>` +
      `<span id="${section.id}-save-status" class="status-note" aria-live="polite"></span>` +
    `</div>`;
  return panel;
}

function filterSection(sectionId, query) {
  const needle = String(query || "").trim().toLowerCase();
  const groups = document.getElementById(`groups-${sectionId}`);
  if (!groups) return 0;
  let visible = 0;
  groups.querySelectorAll(".config-group").forEach((group) => {
    let groupVisible = 0;
    group.querySelectorAll(".field-card").forEach((card) => {
      const hit = !needle || (card.dataset.search || "").includes(needle);
      card.classList.toggle("search-hidden", !hit);
      if (hit) groupVisible += 1;
    });
    group.classList.toggle("search-hidden", groupVisible === 0);
    visible += groupVisible;
  });
  const counter = document.getElementById(`count-${sectionId}`);
  if (counter) counter.textContent = needle ? `匹配 ${visible} 项` : `共 ${visible} 项`;
  return visible;
}

// 100 fields across 8 panels, and the only search was per-panel: knowing the
// field but not which section owns it meant searching eight times. This drives
// every panel at once and folds away the ones with no hit, panel and nav entry
// together.
function filterAllSections(query) {
  const needle = String(query || "").trim().toLowerCase();
  let matchedFields = 0;
  let matchedSections = 0;
  configSections.forEach((section) => {
    const panel = document.getElementById(section.id);
    const nav = document.querySelector(`#config-nav a[href="#${section.id}"]`);
    const box = document.getElementById(`search-${section.id}`);
    if (box) box.value = needle;
    const visible = filterSection(section.id, needle);
    const hidden = Boolean(needle) && visible === 0;
    if (panel) panel.classList.toggle("search-hidden", hidden);
    if (nav) nav.classList.toggle("search-hidden", hidden);
    if (needle && visible) {
      matchedSections += 1;
      matchedFields += visible;
    }
  });
  const hits = document.getElementById("config-global-hits");
  if (!hits) return;
  if (!needle) hits.textContent = "";
  else if (matchedFields) hits.textContent = `${matchedSections} 个分区 · ${matchedFields} 项`;
  else hits.textContent = "无匹配";
}

// The overview's 安全级别 / 默认上游 cards name a config field, so send the
// reader to that field rather than to the top of a panel holding 15 of them.
function revealConfigField(fieldName) {
  const card = document.getElementById(`card-${fieldName}`);
  if (!card) return false;
  card.scrollIntoView({ block: "center" });
  card.classList.add("field-card-flash");
  setTimeout(() => card.classList.remove("field-card-flash"), 1600);
  const control = document.getElementById(`cfg-${fieldName}`);
  if (control && typeof control.focus === "function") control.focus({ preventScroll: true });
  return true;
}

function bindOverviewLinks() {
  document.querySelectorAll("[data-config-field]").forEach((link) => {
    link.addEventListener("click", (event) => {
      // Fall through to the plain anchor when the panels have not rendered yet.
      if (revealConfigField(link.dataset.configField)) event.preventDefault();
    });
  });
}

function bindConfigSearch() {
  const global = document.getElementById("config-global-search");
  if (global) {
    global.addEventListener("input", (event) => filterAllSections(event.target.value));
    global.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        global.value = "";
        filterAllSections("");
      }
    });
  }
  // The per-panel boxes and the global one must never disagree about what is
  // filtered, so typing in a panel drops the global query.
  document.getElementById("config-panels").addEventListener("input", (event) => {
    if (!event.target.classList.contains("config-search")) return;
    if (global && global.value) {
      global.value = "";
      const hits = document.getElementById("config-global-hits");
      if (hits) hits.textContent = "";
      configSections.forEach((section) => {
        const panel = document.getElementById(section.id);
        const nav = document.querySelector(`#config-nav a[href="#${section.id}"]`);
        if (panel) panel.classList.remove("search-hidden");
        if (nav) nav.classList.remove("search-hidden");
      });
    }
  });
  document.getElementById("config-panels").addEventListener("click", (event) => {
    const reset = event.target.closest("[data-reset-field]");
    if (reset) resetFieldToDefault(reset.dataset.resetField);
  });
}

function renderConfig(payload) {
  const items = Array.isArray(payload) ? payload : payload.items || [];
  const sections = (Array.isArray(payload) ? configSections : payload.sections) || configSections;
  configSections = sections;
  cloneState(items);

  const navHost = document.getElementById("config-nav");
  const panelHost = document.getElementById("config-panels");
  const dirNote = document.getElementById("config-dir-note");
  if (dirNote) {
    const envPath = Array.isArray(payload) ? "" : String(payload.env_path || "");
    const configDir = Array.isArray(payload) ? "" : String(payload.config_dir || "");
    if (envPath || configDir) {
      dirNote.hidden = false;
      dirNote.textContent = `当前配置目录 ${configDir || "—"}，读写 ${envPath || "—"}。AEGIS_CONFIG_DIR 未设置时使用 <cwd>/config。`;
    } else {
      dirNote.hidden = true;
      dirNote.textContent = "";
    }
  }
  if (!panelHost) return;
  // Every save rebuilt all eight panels, which silently threw away whatever the
  // user had typed into the search boxes and jumped the page back up.
  const typedQueries = new Map();
  panelHost.querySelectorAll(".config-search").forEach((box) => typedQueries.set(box.id, box.value));
  const scrollTop = window.scrollY;
  if (navHost) navHost.innerHTML = "";
  panelHost.innerHTML = "";

  sections.forEach((section) => {
    const sectionItems = configState.filter((item) => item.section === section.id);
    if (!sectionItems.length) return;

    if (navHost) {
      const link = document.createElement("a");
      link.href = `#${section.id}`;
      link.className = "nav-item";
      link.innerHTML = `${sectionIcon(section.icon)}${escapeHtml(section.label)}`;
      navHost.appendChild(link);
    }

    const panel = buildConfigPanel(section);
    panelHost.appendChild(panel);

    const groupHost = panel.querySelector(`#groups-${section.id}`);
    const seen = new Map();
    sectionItems.forEach((item) => {
      const groupName = item.group || "其他";
      if (!seen.has(groupName)) {
        const group = document.createElement("div");
        group.className = "config-group";
        group.innerHTML = `<h3 class="config-group-title">${escapeHtml(groupName)}</h3><div class="form-grid dynamic-config"></div>`;
        groupHost.appendChild(group);
        seen.set(groupName, group.querySelector(".form-grid"));
      }
      seen.get(groupName).appendChild(buildFieldCard(item));
    });

    panel.querySelector(`#search-${section.id}`)
      .addEventListener("input", (event) => filterSection(section.id, event.target.value));
    panel.querySelector(`#save-${section.id}`)
      .addEventListener("click", () => saveSection(section.id, `${section.id}-save-status`));

    filterSection(section.id, "");
    applyDependencies(section.id);

    const pending = sectionItems.filter((item) => item.pending_value !== undefined);
    if (pending.length) showRestartBanner(section.id, pending.map((item) => item.label), true);
  });

  typedQueries.forEach((value, id) => {
    const box = document.getElementById(id);
    if (box) box.value = value;
  });
  const globalQuery = document.getElementById("config-global-search");
  if (globalQuery && globalQuery.value.trim()) {
    filterAllSections(globalQuery.value);
  } else {
    sections.forEach((section) => {
      const box = document.getElementById(`search-${section.id}`);
      if (box && box.value) filterSection(section.id, box.value);
    });
  }
  updateDirtyIndicators();
  initScrollSpy();
  window.scrollTo({ top: scrollTop });
}

function showRestartBanner(sectionId, labels, alreadyWritten) {
  const banner = document.getElementById(`restart-banner-${sectionId}`);
  if (!banner) return;
  const names = labels.map((l) => escapeHtml(l)).join("、");
  banner.innerHTML =
    `<span class="restart-banner-text">` +
      `<strong>${alreadyWritten ? "以下配置已写入但尚未生效" : "以下配置需要重启后才会生效"}：</strong>${names}` +
      `　—　这些字段被网关在启动时固定，热重载不会应用。` +
    `</span>` +
    `<button class="btn-sm restart-banner-btn" type="button">重启网关</button>`;
  banner.classList.remove("hidden");
  banner.querySelector(".restart-banner-btn").addEventListener("click", () => {
    const restartBtn = document.getElementById("restart-button");
    if (restartBtn) restartBtn.click();
  });
}

function collectSectionValues(section) {
  const values = {};
  configState.filter((item) => item.section === section).forEach((item) => {
    if (!dirtyFields.has(item.field) || item.blocked_by_environment) return;
    if (item.sensitive || item.value_masked) {
      const card = document.getElementById(`card-${item.field}`);
      if (card && card.dataset.clearUrl === "1") {
        values[item.field] = { clear: true };
        return;
      }
      const input = document.getElementById(fieldId(item));
      const typed = input ? input.value.trim() : "";
      if (typed) values[item.field] = typed;
      return;
    }
    values[item.field] = item.type === "int" || item.type === "float"
      ? String(item.value).trim()
      : item.value;
  });
  return values;
}

async function saveSection(section, statusId) {
  setStatus(statusId, "保存中…");
  try {
    const values = collectSectionValues(section);
    if (!Object.keys(values).length) {
      setStatus(statusId, "没有需要保存的变更。");
      return;
    }
    const preview = Object.entries(values)
      .map(([field, value]) => {
        const item = findField(field) || {};
        if (value && typeof value === "object" && value.clear) return `${field}=清除`;
        if (item.sensitive || item.value_masked) return `${field}=已更新`;
        return `${field}=${String(value)}`;
      })
      .join("；");
    const confirmed = await AegisUI.confirm({
      title: "确认保存变更",
      message: "将只提交本次修改的字段。",
      detail: preview,
      confirmLabel: "保存",
    });
    if (!confirmed) {
      setStatus(statusId, "已取消保存。");
      return;
    }
    const data = await fetchJson("/__ui__/api/config", {
      method: "POST",
      resource: "config",
      headers: {
        "Content-Type": "application/json",
        "x-aegis-ui-csrf": uiCsrfToken,
      },
      body: JSON.stringify({ values }),
    });
    const restartRequired = Array.isArray(data.restart_required) ? data.restart_required : [];
    const fieldMap = new Map(configState.map((item) => [item.field, item]));
    renderConfig(data.config);
    if (data.status === "degraded") {
      setStatus(statusId, `配置事务降级，请记录 ${data.transaction_id || ""}`, true);
      AegisUI.toast(`配置未能确认恢复，transaction_id=${data.transaction_id || ""}`, "warn", { timeout: 10000 });
    } else if (restartRequired.length || data.status === "pending_restart") {
      showRestartBanner(
        section,
        restartRequired.map((name) => (fieldMap.get(name) || {}).label || name),
        false
      );
      setStatus(statusId, `已写入 config/.env；其中 ${restartRequired.length} 项需重启网关后生效。`, "warn");
      AegisUI.toast(`已写入 config/.env，其中 ${restartRequired.length} 项需重启网关后生效`, "warn", { timeout: 8000 });
    } else {
      const applied = data.effective ? Object.keys(data.effective).join("、") : "";
      setStatus(statusId, applied ? `已保存，已生效：${applied}` : "已保存，配置已热重载。");
      AegisUI.toast("配置已保存并热重载", "ok");
    }
    // Only the header/overview needs refreshing here. Going through
    // loadBootstrap re-fetched and re-rendered the whole config a second time
    // and reset the docs panel to its first document mid-read.
    await refreshOverview();
  } catch (error) {
    const degraded = error.payload && error.payload.status === "degraded";
    if (degraded) {
      const txn = error.payload.transaction_id || "";
      setStatus(statusId, `配置事务降级，请记录 ${txn}`, true);
      AegisUI.toast(`配置未能确认恢复，transaction_id=${txn}`, "warn", { timeout: 10000 });
      return;
    }
    if (error.code === "source_conflict") {
      setStatus(statusId, "部分字段被进程环境覆盖，本次未写入", true);
      AegisUI.toast(describeWriteError(error, "保存失败"), "warn", { timeout: 8000 });
      return;
    }
    if (error.conflict) {
      setStatus(statusId, "配置已被其他会话修改，已重新加载", true);
      AegisUI.toast(describeWriteError(error, "保存失败"), "warn", { timeout: 8000 });
      const fresh = await fetchJson("/__ui__/api/config", { resource: "config" });
      renderConfig(fresh);
      await refreshOverview();
      return;
    }
    setStatus(statusId, describeWriteError(error, "保存失败"), true);
  }
}

