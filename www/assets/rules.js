// ─── Security Rules ───────────────────────────
// Sections come from /__ui__/api/rules, which discovers them by walking
// security_filters.yaml — adding a rule group to the YAML surfaces it here with
// no change to this file.

let currentRulesSection = "";
let currentRulesReadonly = false;
let actionMapState = {};
let rulesSectionIndex = [];

const ACTION_MAP_SECTION = "action_map";

function renderRuleSectionList(sections, query) {
  const host = document.getElementById("rules-sections");
  if (!host) return;
  const needle = String(query || "").trim().toLowerCase();
  host.innerHTML = "";

  const byFilter = new Map();
  sections.forEach((section) => {
    // A group the request-redaction panel owns is edited there, not here.
    if (section.hidden) return;
    if (needle && !`${section.label} ${section.id}`.toLowerCase().includes(needle)) return;
    if (!byFilter.has(section.filter)) byFilter.set(section.filter, []);
    byFilter.get(section.filter).push(section);
  });

  byFilter.forEach((group, filterKey) => {
    const wrap = document.createElement("div");
    wrap.className = "rules-filter-group";
    const total = group.reduce((sum, s) => sum + s.count, 0);
    wrap.innerHTML = `<div class="rules-filter-title">${escapeHtml(group[0].filter_label || filterKey)}<span>${total}</span></div>`;
    group.forEach((section) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = `rules-section-item${section.id === currentRulesSection ? " active" : ""}`;
      button.dataset.rulesSection = section.id;
      button.setAttribute("role", "tab");
      button.setAttribute("aria-selected", section.id === currentRulesSection ? "true" : "false");
      button.innerHTML =
        `<span class="rules-section-name">${escapeHtml(section.label)}` +
        (section.readonly ? '<span class="rules-readonly-tag">只读</span>' : "") +
        `</span><span class="rules-section-count">${section.count}</span>`;
      button.addEventListener("click", () => selectRulesSection(section.id));
      wrap.appendChild(button);
    });
    host.appendChild(wrap);
  });

  // The action map below is appended unconditionally, so this has to be decided
  // before it lands — otherwise the sidebar is never empty and a search that
  // matches nothing looks like a group list that failed to load.
  if (!byFilter.size) {
    const note = document.createElement("p");
    note.className = "empty-note";
    note.textContent = "没有匹配的规则组";
    host.appendChild(note);
  }

  const actionMap = document.createElement("div");
  actionMap.className = "rules-filter-group";
  actionMap.innerHTML = '<div class="rules-filter-title">处置<span></span></div>';
  const button = document.createElement("button");
  button.type = "button";
  button.className = `rules-section-item${currentRulesSection === ACTION_MAP_SECTION ? " active" : ""}`;
  button.dataset.rulesSection = ACTION_MAP_SECTION;
  button.setAttribute("role", "tab");
  button.setAttribute("aria-selected", currentRulesSection === ACTION_MAP_SECTION ? "true" : "false");
  button.innerHTML = '<span class="rules-section-name">动作映射</span>';
  button.addEventListener("click", () => selectRulesSection(ACTION_MAP_SECTION));
  actionMap.appendChild(button);
  host.appendChild(actionMap);
}

async function selectRulesSection(sectionId) {
  if (sectionId !== currentRulesSection && actionMapDirty.size) {
    const ok = await AegisUI.confirm({
      title: "放弃未保存的动作映射改动？",
      message: `有 ${actionMapDirty.size} 项处置动作改了还没保存，切走后会丢失。`,
      confirmLabel: "放弃改动",
      danger: true,
    });
    if (!ok) return;
    actionMapDirty.clear();
    updateActionMapDirty();
  }
  currentRulesSection = sectionId;
  document.querySelectorAll("[data-rules-section]").forEach((node) => {
    const active = node.dataset.rulesSection === sectionId;
    node.classList.toggle("active", active);
    node.setAttribute("aria-selected", active ? "true" : "false");
  });
  const search = document.getElementById("rules-search");
  if (search) {
    search.value = "";
    search.placeholder = "按 ID 或正则搜索…";
  }
  loadRules(sectionId);
}

async function loadRuleSections(preferredSection) {
  try {
    const data = await fetchJson("/__ui__/api/rules");
    rulesSectionIndex = Array.isArray(data.sections) ? data.sections : [];
    const selectable = rulesSectionIndex.filter((s) => !s.hidden);
    const fallback = selectable.length ? selectable[0].id : ACTION_MAP_SECTION;
    const target = preferredSection
      || (selectable.some((s) => s.id === currentRulesSection) ? currentRulesSection : null)
      || fallback;
    currentRulesSection = selectable.some((s) => s.id === target) ? target : fallback;
    renderRuleSectionList(rulesSectionIndex, "");
    await loadRules(currentRulesSection);
  } catch (err) {
    const host = document.getElementById("rules-sections");
    if (host) host.innerHTML = `<p class="error-note">规则组加载失败: ${escapeHtml(err.message)}</p>`;
  }
}

function filterRulesTable(query) {
  const needle = String(query || "").trim().toLowerCase();
  const tbody = document.getElementById("rules-tbody");
  const countEl = document.getElementById("rules-count");
  if (!tbody) return;
  let visible = 0;
  tbody.querySelectorAll("tr[data-search]").forEach((row) => {
    const hit = !needle || row.dataset.search.includes(needle);
    row.classList.toggle("search-hidden", !hit);
    if (hit) visible += 1;
  });
  if (countEl) {
    const total = tbody.querySelectorAll("tr[data-search]").length;
    countEl.textContent = needle ? `匹配 ${visible} / ${total} 条` : `共 ${total} 条规则`;
  }
}

async function loadRules(section) {
  if (section === ACTION_MAP_SECTION) {
    await loadActionMap();
    return;
  }
  const tbody = document.getElementById("rules-tbody");
  const countEl = document.getElementById("rules-count");
  const thead = document.getElementById("rules-thead");
  const tableEl = document.getElementById("rules-table");
  const actionMapPanel = document.getElementById("action-map-panel");
  const addBtn = document.getElementById("rules-add");
  const searchBox = document.getElementById("rules-search");
  const labelEl = document.getElementById("rules-section-label");
  showSkeleton(tbody, 4);
  if (tableEl) tableEl.classList.remove("hidden");
  if (actionMapPanel) actionMapPanel.classList.add("hidden");
  if (searchBox) searchBox.classList.remove("hidden");

  try {
    const data = await fetchJson(`/__ui__/api/rules/${encodeURIComponent(section)}`, { resource: "rules" });
    const items = Array.isArray(data.items) ? data.items : [];
    currentRulesReadonly = Boolean(data.readonly);
    if (labelEl) {
      labelEl.textContent = data.label || section;
      labelEl.title = section;
    }
    if (addBtn) addBtn.classList.toggle("hidden", currentRulesReadonly);

    // Columns beyond id/regex vary per group (kind, category, tool, param…);
    // derive them from the rules actually present instead of hard-coding.
    const extraKeys = [];
    items.forEach((item) => {
      Object.keys(item).forEach((key) => {
        if (key !== "id" && key !== "regex" && !extraKeys.includes(key)) extraKeys.push(key);
      });
    });

    if (thead) {
      thead.innerHTML =
        `<tr><th scope="col">ID</th><th scope="col">Regex</th>` +
        extraKeys.map((k) => `<th scope="col">${escapeHtml(k)}</th>`).join("") +
        (currentRulesReadonly ? "" : `<th scope="col">操作</th>`) +
        `</tr>`;
    }
    const colCount = 2 + extraKeys.length + (currentRulesReadonly ? 0 : 1);

    if (!items.length) {
      tbody.innerHTML = currentRulesReadonly
        ? emptyStateRow(colCount, "该规则组暂无规则。")
        : emptyStateRow(colCount, "该规则组暂无规则。", { id: "rules-add", label: "添加规则" });
      if (countEl) countEl.textContent = "共 0 条规则";
      return;
    }

    tbody.innerHTML = "";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.dataset.search = `${item.id || ""} ${item.regex || ""}`.toLowerCase();
      const idCell = `<td><code class="u-code-sm">${escapeHtml(item.id || "")}</code></td>`;
      const regexCell = `<td class="rule-regex-cell" title="${escapeHtml(item.regex || "")}"><code>${escapeHtml(item.regex || "")}</code></td>`;
      const extraCells = extraKeys
        .map((key) => `<td><span class="rule-extra">${escapeHtml(String(item[key] ?? ""))}</span></td>`)
        .join("");
      const actionCell = currentRulesReadonly ? "" : `<td class="u-nowrap">
        <button class="btn-edit-sm" data-rule-id="${escapeHtml(item.id || "")}">编辑</button>
        <button class="btn-danger-sm" data-del-rule-id="${escapeHtml(item.id || "")}">删除</button>
      </td>`;
      tr.innerHTML = idCell + regexCell + extraCells + actionCell;

      if (!currentRulesReadonly) {
        tr.querySelector(".btn-edit-sm").addEventListener("click", () => {
          openRuleModal(section, item);
        });
        tr.querySelector(".btn-danger-sm").addEventListener("click", async (e) => {
          const ruleId = e.currentTarget.dataset.delRuleId;
          const ok = await AegisUI.confirm({
            title: "删除安全规则",
            message: "规则删除后立即热重载生效，对应的检测能力会随之关闭。",
            detail: ruleId,
            confirmLabel: "删除",
            danger: true,
          });
          if (!ok) return;
          try {
            await fetchJson(`/__ui__/api/rules/${encodeURIComponent(section)}/${encodeURIComponent(ruleId)}`, {
              method: "DELETE",
              resource: "rules",
              headers: {"x-aegis-ui-csrf": uiCsrfToken},
            });
            await refreshRulesAfterWrite(section);
          } catch (err) {
            handleWriteError(err, () => refreshRulesAfterWrite(section), "删除失败");
          }
        });
      }
      tbody.appendChild(tr);
    });
    filterRulesTable(searchBox ? searchBox.value : "");
  } catch (err) {
    if (tbody) tbody.innerHTML = errorStateRow(4, err, "规则加载失败");
    if (countEl) countEl.textContent = "加载失败";
  }
}

// Rule counts live in the sidebar, so a write has to refresh both views.
async function refreshRulesAfterWrite(section) {
  await loadRuleSections(section);
}

async function loadActionMap() {
  const tableEl = document.getElementById("rules-table");
  const actionMapPanel = document.getElementById("action-map-panel");
  const addBtn = document.getElementById("rules-add");
  const countEl = document.getElementById("rules-count");
  const grid = document.getElementById("action-map-grid");

  const searchBox = document.getElementById("rules-search");
  const labelEl = document.getElementById("rules-section-label");

  if (tableEl) tableEl.classList.add("hidden");
  if (actionMapPanel) actionMapPanel.classList.remove("hidden");
  if (addBtn) addBtn.classList.add("hidden");
  if (countEl) countEl.textContent = "";
  // The action map is a long list of categories too, so it keeps the search box
  // rather than hiding it and leaving people to scroll.
  if (searchBox) {
    searchBox.classList.remove("hidden");
    searchBox.placeholder = "按类别或威胁名搜索…";
  }
  if (labelEl) { labelEl.textContent = "动作映射"; labelEl.title = "action_map"; }

  try {
    const data = await fetchJson("/__ui__/api/rules_action_map", { resource: "rules" });
    const actionMap = data.action_map || {};
    actionMapState = JSON.parse(JSON.stringify(actionMap));
    actionMapDirty.clear();
    updateActionMapDirty();
    if (!grid) return;
    grid.innerHTML = "";
    const VALID_ACTIONS = ["block", "review", "sanitize", "pass"];
    Object.entries(actionMap).forEach(([category, threats]) => {
      const header = document.createElement("div");
      header.className = "field-card wide action-map-header";
      header.dataset.search = String(category).toLowerCase();
      header.innerHTML = `<div class="meta"><strong class="u-accent">${escapeHtml(category)}</strong></div>`;
      grid.appendChild(header);
      if (typeof threats === "object" && threats !== null) {
        Object.entries(threats).forEach(([threat, action]) => {
          const card = document.createElement("div");
          card.className = "field-card";
          card.dataset.search = `${category} ${threat}`.toLowerCase();
          const sel = document.createElement("select");
          sel.className = "action-map-select";
          sel.setAttribute("aria-label", `${category} / ${threat} 的处置动作`);
          VALID_ACTIONS.forEach((a) => {
            const opt = document.createElement("option");
            opt.value = a; opt.textContent = a;
            if (a === action) opt.selected = true;
            sel.appendChild(opt);
          });
          sel.addEventListener("change", () => {
            if (!actionMapState[category]) actionMapState[category] = {};
            actionMapState[category][threat] = sel.value;
            // Changing a select and then switching groups used to drop the edit
            // without a word; now it is marked and the leave prompt covers it.
            const key = `${category}.${threat}`;
            if (sel.value === action) actionMapDirty.delete(key);
            else actionMapDirty.add(key);
            card.classList.toggle("dirty", sel.value !== action);
            updateActionMapDirty();
          });
          card.innerHTML = `<div class="meta"><strong>${escapeHtml(threat)}</strong><span class="default">${escapeHtml(category)}</span></div>`;
          card.appendChild(sel);
          grid.appendChild(card);
        });
      }
    });
    filterActionMap(searchBox ? searchBox.value : "");
  } catch (err) {
    if (grid) grid.innerHTML = `<p class="error-note">${escapeHtml(describeWriteError(err, "动作映射加载失败"))}</p>`;
  }
}

function updateActionMapDirty() {
  const counter = document.getElementById("action-map-dirty");
  if (counter) counter.textContent = actionMapDirty.size ? `（${actionMapDirty.size} 项待保存）` : "";
}

function filterActionMap(query) {
  const needle = String(query || "").trim().toLowerCase();
  const grid = document.getElementById("action-map-grid");
  if (!grid) return;
  grid.querySelectorAll(".field-card").forEach((card) => {
    const hit = !needle || (card.dataset.search || "").includes(needle);
    card.classList.toggle("search-hidden", !hit);
  });
}

let ruleModalOnSaved = null;

function openRuleModal(section, item, onSaved) {
  // The request-redaction panel reuses this modal (it carries the regex lab), so
  // a save has to refresh whichever view opened it.
  ruleModalOnSaved = typeof onSaved === "function" ? onSaved : null;
  const modal = document.getElementById("rule-modal");
  if (!modal) return;
  document.getElementById("rule-modal-section").value = section;
  document.getElementById("rule-modal-edit-id").value = item ? (item.id || "") : "";
  document.getElementById("rule-modal-title").textContent = item ? "编辑规则" : "添加规则";
  document.getElementById("rule-modal-id").value = item ? (item.id || "") : "";
  document.getElementById("rule-modal-id").disabled = !!item;
  document.getElementById("rule-modal-regex").value = item ? (item.regex || "") : "";
  document.getElementById("rule-modal-kind").value = item ? (item.kind || item.category || "") : "";
  document.getElementById("rule-modal-error").textContent = "";
  document.getElementById("rule-modal-submit").textContent = item ? "保存" : "添加";

  // `kind` only exists on the anomaly/command groups; `category` on the request
  // sanitizer intent group. Show the field when the group actually uses one.
  const usesKind = section.endsWith("command_patterns");
  const usesCategory = section === "request_sanitizer.strong_intent_patterns";
  const kindField = document.getElementById("rule-modal-kind-field");
  if (kindField) {
    kindField.style.display = usesKind || usesCategory ? "" : "none";
    const label = kindField.querySelector("label");
    if (label) label.textContent = usesCategory ? "类别（category，可选）" : "类型（kind，可选）";
    kindField.dataset.fieldName = usesCategory ? "category" : "kind";
  }

  resetRegexLab();
  openModal(modal, document.getElementById("rule-modal-id"));
}

function closeRuleModal() {
  closeModal(document.getElementById("rule-modal"));
}

// ── Regex lab ────────────────────────────────
// Wraps every hit span in <mark> so the author can see exactly what the pattern
// eats, which is the part a plain "compiles ok" check never told them.
function renderProbeSample(sample, spans) {
  if (!spans.length) return `<span class="probe-miss">${escapeHtml(sample)}</span>`;
  let cursor = 0;
  let out = "";
  spans.forEach(([start, end]) => {
    if (start > cursor) out += escapeHtml(sample.slice(cursor, start));
    out += `<mark>${escapeHtml(sample.slice(start, end))}</mark>`;
    cursor = end;
  });
  out += escapeHtml(sample.slice(cursor));
  return out;
}

function resetRegexLab() {
  const result = document.getElementById("rule-modal-test-result");
  if (result) {
    result.innerHTML = "";
    result.classList.add("hidden");
  }
  setStatus("rule-modal-test-status", "");
}

async function runRegexLab() {
  const regex = document.getElementById("rule-modal-regex").value;
  const raw = document.getElementById("rule-modal-sample").value;
  const result = document.getElementById("rule-modal-test-result");
  const samples = raw.split("\n").filter((line) => line.length > 0).slice(0, 5);
  if (!regex.trim()) { setStatus("rule-modal-test-status", "请先填写正则表达式", true); return; }
  if (!samples.length) { setStatus("rule-modal-test-status", "请先填写测试文本", true); return; }

  setStatus("rule-modal-test-status", "测试中…");
  try {
    const data = await fetchJson("/__ui__/api/rules_test", {
      method: "POST",
      headers: {"Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken},
      body: JSON.stringify({regex, samples}),
    });
    result.classList.remove("hidden");
    if (data.timed_out) {
      result.innerHTML = `<p class="probe-danger">${escapeHtml(data.detail)}</p>`;
      setStatus("rule-modal-test-status", "超时", true);
      return;
    }
    const hits = data.results.filter((r) => r.matched).length;
    result.innerHTML = data.results
      .map((r) => {
        const sample = samples[r.index] ?? "";
        const head = r.matched
          ? `<span class="probe-hit-count">命中 ${r.match_count}${r.truncated ? "+" : ""} 处</span>`
          : '<span class="probe-miss-tag">未命中</span>';
        return `<div class="probe-row">${head}<pre class="probe-sample">${renderProbeSample(sample, r.spans)}</pre></div>`;
      })
      .join("");
    setStatus("rule-modal-test-status", `${hits} / ${samples.length} 条样本命中`);
  } catch (err) {
    setStatus("rule-modal-test-status", err.message, true);
  }
}

async function submitRuleModal() {
  const section = document.getElementById("rule-modal-section").value;
  const editId = document.getElementById("rule-modal-edit-id").value.trim();
  const isEdit = !!editId;
  const ruleId = document.getElementById("rule-modal-id").value.trim();
  const regex = document.getElementById("rule-modal-regex").value.trim();
  const kindField = document.getElementById("rule-modal-kind-field");
  const extraName = (kindField && kindField.dataset.fieldName) || "kind";
  const extraValue = kindField && kindField.style.display !== "none"
    ? document.getElementById("rule-modal-kind").value.trim()
    : "";
  const errEl = document.getElementById("rule-modal-error");
  errEl.textContent = "";
  if (!ruleId) { errEl.textContent = "请填写规则 ID"; return; }
  if (!regex) { errEl.textContent = "请填写正则表达式"; return; }
  const body = {id: ruleId, regex};
  if (extraValue) body[extraName] = extraValue;
  const submitBtn = document.getElementById("rule-modal-submit");
  submitBtn.disabled = true;
  submitBtn.textContent = "保存中…";
  try {
    if (isEdit) {
      const patch = {regex};
      if (extraValue) patch[extraName] = extraValue;
      await fetchJson(`/__ui__/api/rules/${encodeURIComponent(section)}/${encodeURIComponent(editId)}`, {
        method: "PATCH",
        resource: "rules",
        headers: {"Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken},
        body: JSON.stringify(patch),
      });
    } else {
      await fetchJson(`/__ui__/api/rules/${encodeURIComponent(section)}`, {
        method: "POST",
        resource: "rules",
        headers: {"Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken},
        body: JSON.stringify(body),
      });
    }
    const onSaved = ruleModalOnSaved;
    closeRuleModal();
    AegisUI.toast(isEdit ? "规则已更新，已热重载生效" : "规则已添加，已热重载生效", "ok");
    if (onSaved) await onSaved();
    else await refreshRulesAfterWrite(section);
  } catch (err) {
    if (err.conflict) {
      const onSaved = ruleModalOnSaved;
      closeRuleModal();
      handleWriteError(err, onSaved || (() => loadRules(section)), "保存失败");
      return;
    }
    errEl.textContent = err.message;
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = isEdit ? "保存" : "添加";
  }
}

function bindRulesUI() {
  const sectionSearch = document.getElementById("rules-section-search");
  if (sectionSearch) {
    sectionSearch.addEventListener("input", (event) =>
      renderRuleSectionList(rulesSectionIndex, event.target.value));
  }
  const ruleSearch = document.getElementById("rules-search");
  if (ruleSearch) {
    ruleSearch.addEventListener("input", (event) => {
      if (currentRulesSection === ACTION_MAP_SECTION) filterActionMap(event.target.value);
      else filterRulesTable(event.target.value);
    });
  }
  const testBtn = document.getElementById("rule-modal-test");
  if (testBtn) testBtn.addEventListener("click", runRegexLab);

  const addBtn = document.getElementById("rules-add");
  if (addBtn) addBtn.addEventListener("click", () => openRuleModal(currentRulesSection, null));
  const rulesPanel = document.getElementById("rules");
  if (rulesPanel) {
    rulesPanel.addEventListener("click", (event) => {
      if (event.target.closest('[data-empty-action="rules-add"]')) {
        openRuleModal(currentRulesSection, null);
      }
    });
  }

  const closeBtn = document.getElementById("rule-modal-close");
  const cancelBtn = document.getElementById("rule-modal-cancel");
  const submitBtn = document.getElementById("rule-modal-submit");
  if (closeBtn) closeBtn.addEventListener("click", closeRuleModal);
  if (cancelBtn) cancelBtn.addEventListener("click", closeRuleModal);
  if (submitBtn) submitBtn.addEventListener("click", submitRuleModal);

  const saveActionMap = document.getElementById("save-action-map");
  if (saveActionMap) saveActionMap.addEventListener("click", async () => {
    setStatus("action-map-status", "保存中…");
    try {
      await fetchJson("/__ui__/api/rules_action_map", {
        method: "PATCH",
        resource: "rules",
        headers: {"Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken},
        body: JSON.stringify(actionMapState),
      });
      setStatus("action-map-status", "已保存");
      AegisUI.toast("动作映射已保存", "ok");
      actionMapDirty.clear();
      updateActionMapDirty();
      document.querySelectorAll("#action-map-grid .field-card.dirty")
        .forEach((card) => card.classList.remove("dirty"));
    } catch (err) {
      setStatus("action-map-status", describeWriteError(err, "保存失败"), true);
      handleWriteError(err, loadActionMap, "保存失败");
    }
  });

  const ruleModal = document.getElementById("rule-modal");
  if (ruleModal) {
    ruleModal.addEventListener("click", (e) => { if (e.target === ruleModal) closeRuleModal(); });
    ruleModal.addEventListener("keydown", (e) => {
      trapModalFocus(ruleModal, e);
      if (e.key === "Escape") {
        e.preventDefault();
        closeRuleModal();
      }
      if (e.key === "Enter" && !e.shiftKey && e.target.tagName !== "TEXTAREA") {
        const btn = document.getElementById("rule-modal-submit");
        if (btn && !btn.disabled) {
          e.preventDefault();
          submitRuleModal();
        }
      }
    });
  }
}

// ─── Request-side redaction (read-only) ───────
// Every fact this panel shows is computed server-side and rendered verbatim.
// Whether a rule is live on a given surface depends on the relaxed set, a route
// split, a message-role check and a separate hard-coded V2 set; re-deriving any
// of that here would be a second implementation free to drift from the one the
// request path actually runs. So: no derivation below, only rendering.

let requestRedactionState = null;

function rrSurfaceBadge(surface, effective, overlay) {
  const gated = overlay && overlay.active === false;
  const on = Boolean(effective);
  // A surface its master switch has turned off is *not* running, so it reads as
  // muted like any other inactive one — struck through to say why. Warning
  // colour here made a switched-off surface louder than a live one.
  const cls = !on || gated ? "badge-muted" : "badge-success";
  const title = [
    `${surface.code} ${surface.label}`,
    surface.detail ? `范围：${surface.detail}` : "",
    `使用集合：${rrPatternSetLabel(surface.pattern_set)}`,
    surface.note || "",
    on ? "该规则在此执行面生效" : "该规则在此执行面不生效",
    gated ? `已被总控 ${overlay.switch} 关闭` : "",
  ].filter(Boolean).join("\n");
  return (
    `<span class="badge ${cls} rr-surface-badge${gated ? " rr-surface-gated" : ""}" ` +
    `title="${escapeHtml(title)}">${escapeHtml(surface.code)}</span>`
  );
}

function rrPatternSetLabel(kind) {
  if (kind === "relaxed") return "relaxed 集";
  if (kind === "full") return "全量集";
  return "V2 固定 15 项集合";
}

function rrBoolBadge(value, onLabel, offLabel) {
  return value
    ? `<span class="badge badge-success">${escapeHtml(onLabel)}</span>`
    : `<span class="badge badge-muted">${escapeHtml(offLabel)}</span>`;
}

function rrTruncate(text, limit) {
  const value = String(text || "");
  return value.length > limit ? value.slice(0, limit) + "…" : value;
}

function rrAlerts(data) {
  const alerts = [];
  if (!data.rules_file_resolver_consistent) {
    alerts.push({
      level: "warn",
      title: "规则文件路径自检不一致",
      body:
        `控制台与运行时现在都使用 ${data.rules_file_path}；` +
        `按旧的「相对启动目录」规则会解析到 ${data.legacy_cwd_path}。` +
        (data.shadow_rules_files.length
          ? `磁盘上仍存在这些疑似影子文件，请人工核对后清理：${data.shadow_rules_files.join("、")}`
          : "该路径下当前没有残留文件。"),
    });
  }
  if (data.write_blocked) {
    alerts.push({
      level: "err",
      title: "存在归一化 ID 冲突，相关写入已阻断",
      body: data.normalized_collisions
        .map((item) => `${item.source} 中 ${item.raw.join("、")} 归一化后都是 ${item.normalized}`)
        .join("；") + "。请先在「安全规则」中消除冲突，工具不会代为选择保留哪一条。",
    });
  }
  if (data.malformed_pii_entries.length) {
    alerts.push({
      level: "err",
      title: "pii_patterns 中存在非映射条目",
      body:
        "V1 管道层对每一项直接取字段，这类条目会让请求管道抛错：" +
        data.malformed_pii_entries.map((item) => `第 ${item.index} 项（${rrTruncate(item.value, 40)}）`).join("、"),
    });
  }
  if (data.pending_enabled_false_ids.length) {
    alerts.push({
      level: "warn",
      title: "检测到待启用语义的配置，当前版本尚未执行",
      body:
        `以下规则在 YAML 中写了 enabled: false，但当前代码不读取该字段，它们仍在运行：` +
        `${data.pending_enabled_false_ids.join("、")}。下方的生效面按「运行中」计算。` +
        "后续版本启用该语义后，这些规则将开始真正停用，请提前确认。",
    });
  }
  if (data.unresolved_ids.length) {
    alerts.push({
      level: "warn",
      title: "relaxed 集中有悬空 ID",
      body:
        `${data.unresolved_ids.join("、")} 在当前配置里找不到对应规则。` +
        "这不改变任何行为（集合过滤只会跳过它们），但通常说明规则被删过。",
    });
  }
  const node = document.getElementById("rr-alerts");
  if (!node) return;
  node.innerHTML = alerts
    .map(
      (alert) =>
        `<div class="rr-alert rr-alert-${alert.level}">` +
        `<strong>${escapeHtml(alert.title)}</strong>` +
        `<span>${escapeHtml(alert.body)}</span></div>`
    )
    .join("");
}

function rrMasterSection(data) {
  const switches = Object.entries(data.master_switches)
    .map(([name, value]) => {
      const scope = data.master_switch_scopes[name] || "";
      const rendered = renderInline(scope);
      return (
        `<div class="rr-card">` +
        `<div class="rr-card-head"><code>${escapeHtml(name)}</code>` +
        rrBoolBadge(value, "已开启", "已关闭") +
        `</div><p class="u-note">${rendered}</p></div>`
      );
    })
    .join("");

  const mandatory =
    `<div class="rr-card rr-card-locked">` +
    `<div class="rr-card-head"><strong>V1 转发期脱敏</strong>` +
    `<span class="badge badge-success">强制安全基线</span></div>` +
    `<p class="u-note">保护结构化内容、工具定义、通用 JSON 与 multipart 表单字段，` +
    `<strong>没有关闭开关</strong>，本期也不新增。<code>enable_redaction</code> 关闭后它依旧运行。</p></div>`;

  const normalization =
    `<div class="rr-card">` +
    `<div class="rr-card-head"><strong>输入归一化</strong></div>` +
    `<ul class="rr-kv">` +
    `<li><code>normalize_nfkc</code>` +
    rrToggle({
      on: data.normalize_nfkc,
      onLabel: "true",
      offLabel: "false",
      action: "toggle-value",
      id: "normalize_nfkc",
    }) +
    `</li>` +
    `<li><code>strip_invisible_chars</code>` +
    rrToggle({
      on: data.strip_invisible_chars,
      onLabel: "true",
      offLabel: "false",
      action: "toggle-value",
      id: "strip_invisible_chars",
    }) +
    `</li>` +
    `<li><code>request_prefix_max_len</code>` +
    `<input class="rr-number" type="number" min="1" max="64" step="1" ` +
    `aria-label="request_prefix_max_len" data-rr-action="set-prefix-len" ` +
    `value="${escapeHtml(String(data.request_prefix_max_len))}"></li>` +
    `</ul>` +
    `<p class="u-note">1–64。负数会让占位符前缀被静默截空，因此有下界。</p></div>`;

  return (
    `<h3 class="rr-heading">总控与状态</h3>` +
    `<p class="u-note u-note-block">四个总控各自控制哪一层，是这个面板存在的第一个理由——` +
    `它们的名字看起来都像「关掉脱敏」，实际控制的层并不相同。</p>` +
    `<div class="rr-cards">${switches}${mandatory}${normalization}</div>`
  );
}

function rrSurfaceLegend(data) {
  return (
    `<div class="token-table-wrap"><table class="token-table"><thead><tr>` +
    `<th scope="col">执行面</th><th scope="col">范围</th>` +
    `<th scope="col">使用的 PII 集合</th><th scope="col">总控</th><th scope="col">说明</th>` +
    `</tr></thead><tbody>` +
    data.surfaces
      .map((surface) => {
        const overlay = data.master_switch_overlay[surface.id] || {};
        const gated = overlay.active === false;
        return (
          `<tr><td><strong>${escapeHtml(surface.code)}</strong> ${escapeHtml(surface.label)}</td>` +
          `<td class="u-note">${escapeHtml(surface.detail || "—")}</td>` +
          `<td>${escapeHtml(rrPatternSetLabel(surface.pattern_set))}</td>` +
          `<td>${
            overlay.switch
              ? `<code>${escapeHtml(overlay.switch)}</code>${
                  gated ? ' <span class="badge badge-warning">已关闭</span>' : ""
                }`
              : '<span class="badge badge-muted">无总控</span>'
          }</td>` +
          `<td class="u-note">${escapeHtml(surface.note || "")}</td></tr>`
        );
      })
      .join("") +
    `</tbody></table></div>`
  );
}

function rrStatusSection(data) {
  const reload = data.last_applied_write;
  const reloadCell = reload
    ? `最近一次已确认应用：${escapeHtml(reload.at)}（${escapeHtml(reload.event)}）` +
      `，热重载 ${reload.reload && reload.reload.ok ? "全部层成功" : "存在失败层"}` +
      (reload.backup ? `，备份 <code>${escapeHtml(reload.backup)}</code>` : "")
    : "本进程启动后尚未通过控制台写入过规则文件。";

  const relaxedLabels = { default: "使用代码默认值", all: "全部（[\"*\"]）", custom: "自定义列表", invalid: "配置类型非法，已回落到代码默认值" };

  return (
    `<h3 class="rr-heading">六个执行面</h3>` +
    `<p class="u-note u-note-block">请求侧脱敏不是「V1 / V2」两桶，而是六个执行面，其中 ` +
    `<strong>E1、E3、E4 三个受 relaxed 集支配</strong>；E2、E5 恒用全量集，E6 用自己的固定集合。</p>` +
    rrSurfaceLegend(data) +
    `<div class="rr-cards rr-cards-wide">` +
    `<div class="rr-card"><div class="rr-card-head"><strong>relaxed 集</strong>` +
    `<span class="badge badge-muted">${escapeHtml(relaxedLabels[data.relaxed_mode] || data.relaxed_mode)}</span></div>` +
    `<div class="rr-modes" role="group" aria-label="relaxed 集模式">` +
    rrModeButton(data, "default", "代码默认") +
    rrModeButton(data, "all", "全部") +
    rrModeButton(data, "custom", "自定义") +
    `</div>` +
    `<p class="u-note">支配 E1、E3、E4。当前解析结果：` +
    (data.relaxed_ids_resolved === null
      ? "所有已配置规则"
      : `${data.relaxed_ids_resolved.length} 项 — ${escapeHtml(data.relaxed_ids_resolved.join("、"))}`) +
    `</p>` +
    (data.unresolved_ids.length
      ? `<p class="u-note">悬空成员：` +
        data.unresolved_ids
          .map(
            (id) =>
              `<code>${escapeHtml(id)}</code> ` +
              `<button class="btn-danger-sm" type="button" data-rr-action="remove-unresolved" ` +
              `data-rr-id="${escapeHtml(id)}">清理</button>`
          )
          .join("　") +
        `</p>`
      : "") +
    `</div>` +
    `<div class="rr-card"><div class="rr-card-head"><strong>V2 固定集合（E6）</strong>` +
    `<span class="badge badge-muted">${data.v2_effective_ids.length} 项</span></div>` +
    `<p class="u-note">硬编码，与 <code>relaxed_pii_ids</code> 完全解耦；其中 ` +
    `${escapeHtml(data.v2_field_ids_in_set.join("、"))} 是 field 规则 ID，不是 PII 规则。</p></div>` +
    `<div class="rr-card"><div class="rr-card-head"><strong>规则文件</strong>` +
    (data.rules_file_resolver_consistent
      ? '<span class="badge badge-success">三处解析一致</span>'
      : '<span class="badge badge-warning">解析不一致</span>') +
    `</div><p class="u-note"><code>${escapeHtml(data.rules_file_path)}</code></p>` +
    `<p class="u-note">${reloadCell}</p></div>` +
    `<div class="rr-card"><div class="rr-card-head"><strong>管道层替换统计</strong>` +
    `<span class="badge badge-muted" id="rr-stat-value">—</span></div>` +
    `<p class="u-note">管道层去重后的敏感值替换数（含 PII 与 field 规则，统计期内）。` +
    `同一原文复用同一占位符，所以这是<strong>唯一敏感值个数</strong>而非命中次数。` +
    `不含 V1 转发层替换、V2 替换与精确值替换。</p></div>` +
    `</div>`
  );
}

function rrPiiSection(data) {
  const surfaces = data.surfaces;
  const header =
    `<tr><th scope="col">启用</th><th scope="col">relaxed</th><th scope="col">ID</th>` +
    `<th scope="col">类别</th><th scope="col">生效面</th><th scope="col">正则</th><th scope="col">操作</th></tr>`;

  const blocked = data.write_blocked;
  const rows = data.pii_rules
    .map((rule) => {
      const enabledCell = rrToggle({
        on: rule.enabled,
        onLabel: "启用",
        offLabel: "已停用",
        disabled: blocked,
        action: "toggle-enabled",
        id: rule.id,
        title: rule.enabled
          ? "停用后该规则不再被任何执行面编译"
          : "启用后该规则重新参与编译",
      });
      const relaxedCell = rrToggle({
        on: rule.relaxed_member,
        onLabel: "在集内",
        offLabel: "不在集内",
        disabled: blocked || !rule.relaxed_editable,
        action: "toggle-relaxed",
        id: rule.id,
        title: rule.relaxed_editable
          ? "支配 E1 / E3 / E4"
          : 'relaxed 集为 ["*"]，逐条成员不可编辑',
      });
      const badges = surfaces
        .map((surface) =>
          rrSurfaceBadge(
            surface,
            rule.effective_surfaces[surface.id],
            data.master_switch_overlay[surface.id]
          )
        )
        .join("");
      const regexClass = rule.regex_status === "ok" ? "" : " rr-regex-bad";
      return (
        `<tr><td>${enabledCell}</td><td>${relaxedCell}</td>` +
        `<td><code>${escapeHtml(rule.id)}</code></td>` +
        `<td class="u-note">${escapeHtml(rule.category || "未分类")}</td>` +
        `<td class="rr-surface-cell">${badges}</td>` +
        `<td><code class="rr-regex${regexClass}" title="${escapeHtml(rule.regex)}">${escapeHtml(
          rrTruncate(rule.regex, 46)
        )}</code>${
          rule.regex_status === "invalid"
            ? ' <span class="badge badge-error">无法编译</span>'
            : ""
        }</td>` +
        `<td class="u-nowrap">` +
        `<button class="btn-edit-sm" type="button" data-rr-action="edit" data-rr-id="${escapeHtml(
          rule.id
        )}">测试 / 编辑</button>` +
        `<button class="btn-danger-sm" type="button" data-rr-action="delete" data-rr-id="${escapeHtml(
          rule.id
        )}">删除</button></td></tr>`
      );
    })
    .join("");

  return (
    `<h3 class="rr-heading">PII 规则<span class="rr-heading-note">${data.pii_rules.length} 条</span>` +
    `<button class="btn-sm" type="button" data-rr-action="add">添加规则</button></h3>` +
    `<p class="u-note u-note-block">「relaxed」一列写的是该 ID 是否属于 <code>relaxed_pii_ids</code>，` +
    `<strong>支配 V1 对话路由（管道 + 转发）与 V1 multipart 转发</strong>——不是「在 V1 对话路由启用」，` +
    `也不是「全部路由」。两个控件各写一个维度：停用不会删除 relaxed 归属，重新启用后的范围没有隐藏状态。` +
    `生效面徽章由服务端计算后下发，面板不做任何推导。</p>` +
    (blocked
      ? `<p class="u-note u-note-block">存在归一化 ID 冲突，逐条修改与同 ID 的增删改已阻断。</p>`
      : "") +
    `<div class="token-table-wrap"><table class="token-table"><thead>${header}</thead>` +
    `<tbody>${
      rows ||
      emptyStateRow(7, "当前配置没有 PII 规则", { id: "rr-add", label: "添加规则" })
    }</tbody></table></div>`
  );
}

function rrToggle(options) {
  const cls = options.on ? "on" : "off";
  const label = options.on ? options.onLabel : options.offLabel;
  return (
    `<button type="button" role="switch" aria-checked="${options.on ? "true" : "false"}" ` +
    `aria-label="${escapeHtml(options.id)} ${escapeHtml(label)}" ` +
    `class="rr-toggle ${cls}"${options.disabled ? " disabled" : ""} ` +
    `data-rr-action="${options.action}" data-rr-id="${escapeHtml(options.id)}" ` +
    `data-rr-next="${options.on ? "false" : "true"}" ` +
    `title="${escapeHtml(options.title || "")}">${escapeHtml(label)}</button>`
  );
}

function rrFieldSection(data) {
  const field = data.field;
  const layers = field.layers
    .map(
      (layer) =>
        `<tr><td><strong>${escapeHtml(layer.label)}</strong></td>` +
        `<td>max(${layer.floor}, 配置值) = <strong>${escapeHtml(String(layer.effective_min_len))}</strong></td>` +
        `<td><code>${escapeHtml(layer.fallback_ids.join("、"))}</code></td>` +
        `<td><code>${escapeHtml(layer.explicit_default_id)}</code>` +
        (layer.legacy_string_id && layer.legacy_string_id !== layer.explicit_default_id
          ? `<br><span class="u-note">legacy 字符串条目：<code>${escapeHtml(layer.legacy_string_id)}</code></span>`
          : "") +
        `</td>` +
        `<td>${layer.relaxed_filtered ? "是" : "否"}</td>` +
        `<td class="u-note">${escapeHtml(layer.note)}</td></tr>`
    )
    .join("");

  const explicit = field.explicit_rules.length
    ? `<div class="token-table-wrap"><table class="token-table"><thead><tr>` +
      `<th scope="col">#</th><th scope="col">ID</th><th scope="col">正则</th><th scope="col">形态</th>` +
      `</tr></thead><tbody>` +
      field.explicit_rules
        .map(
          (rule) =>
            `<tr><td>${rule.index}</td><td><code>${escapeHtml(rule.id)}</code></td>` +
            `<td><code class="rr-regex" title="${escapeHtml(rule.regex)}">${escapeHtml(
              rrTruncate(rule.regex, 60)
            )}</code></td>` +
            `<td>${
              rule.legacy_string
                ? '<span class="badge badge-warning">legacy 字符串条目</span>'
                : '<span class="badge badge-muted">映射条目</span>'
            }</td></tr>`
        )
        .join("") +
      `</tbody></table></div>`
    : `<p class="u-note">当前未配置 <code>field_value_patterns</code>，三层共用同一套代码 fallback。</p>`;

  return (
    `<h3 class="rr-heading">Field 规则<span class="rr-heading-note">${
      field.mode === "explicit_yaml" ? "YAML 显式列表" : "代码默认"
    }</span></h3>` +
    `<p class="u-note u-note-block">Field 规则是独立于 <code>relaxed_pii_ids</code> 的一层：` +
    `三个执行层共用一份编译器，显式 YAML 列表替换代码 fallback，不受 relaxed 集过滤。` +
    `本版只读；逐条增删请走规则工作台的 <code>field_value_patterns</code>。</p>` +
    `<div class="token-table-wrap"><table class="token-table"><thead><tr>` +
    `<th scope="col">层</th><th scope="col">最小长度下限</th><th scope="col">代码 fallback ID</th>` +
    `<th scope="col">显式条目缺省 ID</th><th scope="col">受 relaxed 过滤</th><th scope="col">说明</th>` +
    `</tr></thead><tbody>${layers}</tbody></table></div>` +
    `<p class="u-note u-note-block"><code>field_value_min_len</code> 当前配置值 ` +
    `<strong>${escapeHtml(String(field.field_value_min_len_configured))}</strong>，本版只读。` +
    (field.explicit_disables_min_len
      ? "注意：已配置显式 field 列表，该参数<strong>完全失效</strong>（只用于 fallback 正则）。"
      : "") +
    `</p>` +
    explicit +
    // The workbench only lists groups the YAML actually contains, so this link
    // has somewhere to land only when the file spells the list out.
    (field.mode === "explicit_yaml"
      ? `<p class="u-note"><a class="rr-jump" href="#rules" data-rr-jump="redaction.field_value_patterns">查看安全规则原始配置</a></p>`
      : `<p class="u-note">这两条 fallback 写在代码里，<code>security_filters.yaml</code> 中没有对应条目，因此规则工作台里也看不到它们。</p>`)
  );
}

function rrCoverageSection(data) {
  const rows = data.coverage_matrix
    .map((row) => {
      const restorable =
        row.restorable === true
          ? '<span class="badge badge-success">可还原</span>'
          : row.restorable === false
          ? '<span class="badge badge-warning">不可还原</span>'
          : '<span class="badge badge-muted">不适用</span>';
      return (
        `<tr${row.emphasis ? ' class="rr-row-emphasis"' : ""}>` +
        `<td><strong>${escapeHtml(row.surface)}</strong>${
          row.note ? `<br><span class="u-note">${escapeHtml(row.note)}</span>` : ""
        }</td>` +
        `<td>${escapeHtml(row.exact_value)}</td>` +
        `<td><code>${escapeHtml(row.pii_form)}</code></td>` +
        `<td>${restorable}</td></tr>`
      );
    })
    .join("");
  return (
    `<h3 class="rr-heading">精确值与替换形态覆盖面</h3>` +
    `<p class="u-note u-note-block">不承诺所有请求侧脱敏都可还原，也不承诺 multipart 上传的<strong>文件内容</strong>被扫描。</p>` +
    `<div class="token-table-wrap"><table class="token-table"><thead><tr>` +
    `<th scope="col">执行面</th><th scope="col">请求侧精确值脱敏</th>` +
    `<th scope="col">PII 替换形态</th><th scope="col">可还原</th>` +
    `</tr></thead><tbody>${rows}</tbody></table></div>`
  );
}

function rrExemptionsSection(data) {
  const ex = data.exemptions;
  const whitelistRows = ex.field_whitelist.tokens
    .flatMap((token) =>
      token.keys.map(
        (key) =>
          `<tr><td class="u-note">${escapeHtml(token.upstream_base || "—")}<br>` +
          `<code>${escapeHtml(token.token_masked)}</code></td>` +
          `<td><code>${escapeHtml(key.key)}</code></td>` +
          `<td>${
            key.v1_effective
              ? '<span class="badge badge-success">生效</span>'
              : '<span class="badge badge-error">被 denylist 忽略</span>'
          }</td>` +
          `<td><span class="badge badge-success">生效</span></td>` +
          `<td class="u-note">${
            key.denylist_hits.length
              ? `命中 denylist 子串：${escapeHtml(key.denylist_hits.join("、"))}`
              : "—"
          }</td></tr>`
      )
    )
    .join("");

  const matrix = ex.surface_matrix
    .map(
      (row) =>
        `<tr><td><strong>${escapeHtml(row.surface)}</strong></td>` +
        `<td class="u-note">${escapeHtml(row.field_whitelist)}</td>` +
        `<td class="u-note">${escapeHtml(row.passthrough)}</td>` +
        `<td class="u-note">${escapeHtml(row.upstream_whitelist)}</td></tr>`
    )
    .join("");

  const upstream = ex.upstream_whitelist;
  return (
    `<h3 class="rr-heading">豁免与绕过</h3>` +
    `<p class="u-note u-note-block">字段级白名单<strong>只保护指定 key/span</strong>，不是整请求绕过；` +
    `passthrough 与上游白名单才是整请求绕过，且各自只在部分路由可用。</p>` +
    `<div class="token-table-wrap"><table class="token-table"><thead><tr>` +
    `<th scope="col">执行面</th><th scope="col">字段级 whitelist_key</th>` +
    `<th scope="col">passthrough</th><th scope="col">上游白名单</th>` +
    `</tr></thead><tbody>${matrix}</tbody></table></div>` +
    `<h4 class="rr-subheading">Token 字段白名单</h4>` +
    `<p class="u-note u-note-block">V1 会把 token 注入的 key 再过一遍 denylist，V2 直接读 token scope 且<strong>没有 denylist</strong>。` +
    `所以同一个 key 可能「V1 忽略 / V2 生效」。客户端自带的 <code>x-aegis-redaction-whitelist</code> 头在两处都会被剥离，` +
    `不是独立来源。</p>` +
    `<div class="token-table-wrap"><table class="token-table"><thead><tr>` +
    `<th scope="col">Token</th><th scope="col">whitelist_key</th>` +
    `<th scope="col">V1</th><th scope="col">V2</th><th scope="col">原因</th>` +
    `</tr></thead><tbody>${
      whitelistRows || emptyStateRow(5, "没有 token 配置了字段级白名单")
    }</tbody></table></div>` +
    `<p class="u-note">denylist 子串：<code>${escapeHtml(ex.field_whitelist.denylist.join(", "))}</code></p>` +
    `<h4 class="rr-subheading">上游白名单</h4>` +
    `<div class="rr-cards">` +
    `<div class="rr-card"><div class="rr-card-head"><code>allow_public_upstream_whitelist</code>` +
    rrBoolBadge(upstream.allow_public_upstream_whitelist, "已开启", "已关闭") +
    `</div><p class="u-note">关闭时，只有 <code>client_is_internal</code> 不为 False 的客户端才能拿到这个绕过。</p></div>` +
    `<div class="rr-card"><div class="rr-card-head"><strong>client_is_internal</strong>` +
    (upstream.requires_internal_client
      ? '<span class="badge badge-warning">必须为内网客户端</span>'
      : '<span class="badge badge-muted">不作要求</span>') +
    `</div><p class="u-note">按请求判定，面板显示的是当前前置条件而非某次请求的结果。</p></div>` +
    `<div class="rr-card"><div class="rr-card-head"><strong>白名单上游</strong>` +
    `<span class="badge badge-muted">${upstream.configured_bases.length} 个</span></div>` +
    `<p class="u-note">${
      upstream.configured_bases.length
        ? escapeHtml(upstream.configured_bases.join("、"))
        : "未配置，当前没有任何上游可绕过过滤。"
    }</p></div></div>`
  );
}

function rrModeButton(data, mode, label) {
  const active = data.relaxed_mode === mode;
  return (
    `<button type="button" role="tab" aria-selected="${active ? "true" : "false"}" ` +
    `class="rr-mode${active ? " active" : ""}" data-rr-action="set-mode" data-rr-mode="${mode}"` +
    `${active ? " disabled" : ""}>${escapeHtml(label)}</button>`
  );
}

// Every write from this panel goes through here: one place decides how a 409
// that asks for confirmation is turned into a question, and a refused
// confirmation leaves the file untouched.
async function rrPatch(body, prefix) {
  try {
    const data = await fetchJson("/__ui__/api/request_redaction/settings", {
      method: "PATCH",
      resource: "rules",
      headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
      body: JSON.stringify(body),
    });
    requestRedactionState = data;
    rrRender(data);
    AegisUI.toast("已保存，已热重载生效", "ok");
    return true;
  } catch (err) {
    handleWriteError(err, loadRequestRedaction, prefix);
    return false;
  }
}

async function rrConfirmedPatch(body, prefix, confirmation) {
  const ok = await AegisUI.confirm(confirmation);
  if (!ok) return false;
  return rrPatch(body, prefix);
}

async function rrSetMode(mode, data) {
  if (mode === "custom") {
    return rrConfirmedPatch(
      { relaxed: { operation: "materialize_custom", source: "current", confirm: true } },
      "切换 relaxed 模式失败",
      {
        title: "展开为自定义列表",
        message:
          data.relaxed_mode === "all"
            ? "将按当前完整的已配置 ID 集合生成一次快照。两处已知的、无害的不等价：" +
              "正则编译失败的条目也会被收进来（成为无害悬空项）；" +
              "legacy 字符串 field 条目按 FIELD_SECRET_{idx} 展开，与真正受 relaxed 过滤的 E3/E4 一致。"
            : "将把当前代码默认集合固化进 YAML。此后它不再跟随代码默认值变化。",
        detail:
          data.relaxed_mode === "all"
            ? "来源：当前完整 configured ID 集"
            : `来源：代码默认 ${data.default_relaxed_ids.length} 项`,
        confirmLabel: "展开",
      }
    );
  }
  const isAll = mode === "all";
  return rrConfirmedPatch(
    { relaxed: { operation: "set_mode", mode } },
    "切换 relaxed 模式失败",
    {
      title: isAll ? "relaxed 集设为「全部」" : "恢复代码默认值",
      message: isAll
        ? "所有已启用的 PII 规则都会在 E1 / E3 / E4 上运行——更严格，代价是更多误报。"
        : "将从 YAML 中删除 relaxed_pii_ids 这个 key，而不是写入当前默认集合，" +
          "这样它继续跟随代码默认值。当前的自定义列表会丢失。",
      confirmLabel: isAll ? "设为全部" : "恢复默认",
      danger: !isAll,
    }
  );
}

async function rrSetMembership(ruleId, enabled, data) {
  const body = { relaxed: { operation: "set_membership", id: ruleId, enabled } };
  if (data.relaxed_mode === "default") {
    const ok = await AegisUI.confirm({
      title: "转换为自定义 relaxed 列表",
      message:
        "当前使用代码默认 relaxed 集（未写入文件）。逐条修改会以当前默认集合为基线固化成自定义列表，" +
        "此后不再跟随代码默认值。",
      detail: `基线：${data.default_relaxed_ids.length} 项`,
      confirmLabel: "转换并修改",
    });
    if (!ok) return false;
    body.relaxed.confirm_materialize = true;
  }
  if (!enabled) {
    const rule = data.pii_rules.find((item) => item.id === ruleId);
    if (rule && rule.relaxed_removal_empties_list) {
      const ok = await AegisUI.confirm({
        title: "清空 relaxed 集",
        message:
          "移除后 relaxed 集为空：V1 对话路由（管道 + 转发）与 multipart 转发上将不再有任何 PII 规则生效。",
        detail: ruleId,
        confirmLabel: "确认清空",
        danger: true,
      });
      if (!ok) return false;
      body.relaxed.confirm_empty = true;
    }
  }
  return rrPatch(body, "修改 relaxed 归属失败");
}

async function rrSetEnabled(ruleId, enabled) {
  if (!enabled) {
    const ok = await AegisUI.confirm({
      title: "停用 PII 规则",
      message: "停用后该规则不再被 E1–E6 任何执行面编译，立即热重载生效。relaxed 归属会保留。",
      detail: ruleId,
      confirmLabel: "停用",
      danger: true,
    });
    if (!ok) return;
  }
  try {
    await fetchJson(
      `/__ui__/api/rules/redaction.pii_patterns/${encodeURIComponent(ruleId)}`,
      {
        method: "PATCH",
        resource: "rules",
        headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
        body: JSON.stringify({ enabled }),
      }
    );
    AegisUI.toast(enabled ? "规则已启用" : "规则已停用", "ok");
    await loadRequestRedaction();
  } catch (err) {
    handleWriteError(err, loadRequestRedaction, enabled ? "启用失败" : "停用失败");
  }
}

async function rrDeleteRule(ruleId, data) {
  // The server already decided what this delete means for relaxed_pii_ids.
  const rule = data.pii_rules.find((item) => item.id === ruleId) || {};
  const inCustomList = rule.relaxed_reference === "custom_list";
  const inCodeDefault = rule.relaxed_reference === "code_default";

  const ok = await AegisUI.confirm({
    title: "删除 PII 规则",
    message:
      "删除后立即热重载生效，该规则在 E1–E6 上的脱敏一并消失。" +
      (inCustomList
        ? "它同时会从自定义 relaxed 列表中移除——同一次写入内完成。"
        : inCodeDefault
        ? "代码默认 relaxed 集仍会引用这个 ID，删除后是无害悬空引用：集合过滤只会跳过它。"
        : ""),
    detail: ruleId,
    confirmLabel: "删除",
    danger: true,
  });
  if (!ok) return;

  const params = new URLSearchParams();
  if (rule.relaxed_removal_empties_list) {
    // The server refuses this without confirm_empty, and answering that on the
    // caller's behalf would turn its question into a formality. Emptying the
    // list is its own decision, so it gets its own dialog.
    const confirmedEmpty = await AegisUI.confirm({
      title: "这会清空 relaxed 集",
      message:
        "它是自定义列表里的最后一个成员。移除后 relaxed 集为空，V1 对话路由（管道 + 转发）与 " +
        "multipart 转发上将没有任何 PII 规则生效——其余执行面不受影响。" +
        "若要保留一个悬空引用而不清空列表，请改从 relaxed 开关移除它，或先添加别的成员。",
      detail: ruleId,
      confirmLabel: "确认清空并删除",
      danger: true,
    });
    if (!confirmedEmpty) return;
    params.set("confirm_empty", "true");
  }
  const query = params.toString();
  try {
    const result = await fetchJson(
      `/__ui__/api/rules/redaction.pii_patterns/${encodeURIComponent(ruleId)}` +
        (query ? `?${query}` : ""),
      {
        method: "DELETE",
        resource: "rules",
        headers: { "x-aegis-ui-csrf": uiCsrfToken },
      }
    );
    AegisUI.toast(result.note || "规则已删除，已热重载生效", "ok", result.note ? { timeout: 8000 } : undefined);
    await loadRequestRedaction();
  } catch (err) {
    handleWriteError(err, loadRequestRedaction, "删除失败");
  }
}

function rrRender(data) {
  rrAlerts(data);
  document.getElementById("rr-master").innerHTML = rrMasterSection(data);
  document.getElementById("rr-status").innerHTML = rrStatusSection(data);
  document.getElementById("rr-pii").innerHTML = rrPiiSection(data);
  document.getElementById("rr-field").innerHTML = rrFieldSection(data);
  document.getElementById("rr-coverage").innerHTML = rrCoverageSection(data);
  document.getElementById("rr-exemptions").innerHTML = rrExemptionsSection(data);
  const summary = document.getElementById("rr-summary");
  if (summary) {
    summary.textContent =
      `${data.pii_rules.length} 条 PII 规则 · relaxed 集 ` +
      (data.relaxed_ids_resolved === null ? "全部" : `${data.relaxed_ids_resolved.length} 项`) +
      ` · Field ${data.field.mode === "explicit_yaml" ? "显式列表" : "代码默认"}`;
  }
}

async function loadRequestRedaction() {
  const summary = document.getElementById("rr-summary");
  if (summary) summary.textContent = "加载中…";
  try {
    const data = await fetchJson("/__ui__/api/request_redaction/settings", { resource: "rules" });
    requestRedactionState = data;
    rrRender(data);
    loadRequestRedactionStat();
  } catch (err) {
    if (summary) summary.textContent = describeWriteError(err, "加载失败");
  }
}

async function loadRequestRedactionStat() {
  const node = document.getElementById("rr-stat-value");
  if (!node) return;
  try {
    const stats = await fetchJson("/__ui__/api/stats");
    const total = (stats.totals && stats.totals.redactions) || 0;
    node.textContent = String(total);
  } catch (_err) {
    node.textContent = "不可用";
  }
}

function bindRequestRedactionUI() {
  const refresh = document.getElementById("rr-refresh");
  if (refresh) refresh.addEventListener("click", loadRequestRedaction);
  const panel = document.getElementById("request-redaction");
  if (!panel) return;

  panel.addEventListener("click", async (event) => {
    const jump = event.target.closest("[data-rr-jump]");
    if (jump) {
      loadRuleSections(jump.getAttribute("data-rr-jump"));
      return;
    }
    if (event.target.closest('[data-empty-action="rr-add"]')) {
      openRuleModal("redaction.pii_patterns", null, loadRequestRedaction);
      return;
    }
    const trigger = event.target.closest("[data-rr-action]");
    if (!trigger || trigger.disabled) return;
    const data = requestRedactionState;
    if (!data) return;
    const action = trigger.getAttribute("data-rr-action");
    const ruleId = trigger.getAttribute("data-rr-id");

    if (action === "set-mode") {
      await rrSetMode(trigger.getAttribute("data-rr-mode"), data);
    } else if (action === "toggle-relaxed") {
      await rrSetMembership(ruleId, trigger.getAttribute("data-rr-next") === "true", data);
    } else if (action === "toggle-enabled") {
      await rrSetEnabled(ruleId, trigger.getAttribute("data-rr-next") === "true");
    } else if (action === "toggle-value") {
      await rrPatch(
        { values: { [ruleId]: trigger.getAttribute("data-rr-next") === "true" } },
        "保存失败"
      );
    } else if (action === "remove-unresolved") {
      await rrConfirmedPatch(
        { relaxed: { operation: "remove_unresolved", id: ruleId, confirm: true } },
        "清理失败",
        {
          title: "清理悬空 relaxed 成员",
          message:
            "该 ID 在当前配置里没有对应规则。移除它不改变任何行为，只是让列表与配置一致。",
          detail: ruleId,
          confirmLabel: "清理",
        }
      );
    } else if (action === "add") {
      openRuleModal("redaction.pii_patterns", null, loadRequestRedaction);
    } else if (action === "edit") {
      const rule = data.pii_rules.find((item) => item.id === ruleId);
      openRuleModal(
        "redaction.pii_patterns",
        { id: ruleId, regex: rule ? rule.regex : "", category: rule ? rule.category : "" },
        loadRequestRedaction
      );
    } else if (action === "delete") {
      await rrDeleteRule(ruleId, data);
    }
  });

  panel.addEventListener("change", async (event) => {
    const input = event.target.closest('[data-rr-action="set-prefix-len"]');
    if (!input) return;
    const value = Number(input.value);
    if (!Number.isInteger(value)) {
      AegisUI.toast("request_prefix_max_len 必须是整数", "err");
      loadRequestRedaction();
      return;
    }
    await rrPatch({ values: { request_prefix_max_len: value } }, "保存失败");
  });
}

