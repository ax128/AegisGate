// Audit explorer.
//
// Kept in its own file rather than bolted onto app.js: it is self-contained, and
// app.js is already 1300 lines. Loaded after app.js, so escapeHtml / fetchJson /
// setStatus / uiCsrfToken are available as globals.

(function initAuditExplorer() {
  const panel = document.getElementById("audit");
  if (!panel) return;

  let cursor = null;
  let loading = false;
  let rowSeq = 0;

  const FILTER_INPUTS = {
    since: "audit-since",
    until: "audit-until",
    route: "audit-route",
    disposition: "audit-disposition",
    min_risk: "audit-min-risk",
    tag: "audit-tag",
    event: "audit-event",
    request_id: "audit-request-id",
    q: "audit-q",
  };

  function readFilters() {
    const params = new URLSearchParams();
    Object.entries(FILTER_INPUTS).forEach(([key, id]) => {
      const node = document.getElementById(id);
      const value = node ? String(node.value || "").trim() : "";
      if (!value) return;
      // datetime-local has no zone. Treat the typed value as UTC so it matches
      // the audit log and the on-page UTC hint.
      if ((key === "since" || key === "until") && !/[zZ]|[+-]\d\d:\d\d$/.test(value)) {
        params.set(key, `${value.length === 16 ? `${value}:00` : value}Z`);
        return;
      }
      params.set(key, value);
    });
    return params;
  }

  function writeFiltersToUrl(params) {
    const next = new URLSearchParams();
    params.forEach((value, key) => {
      if (key === "q") return;
      if (key === "request_id" || key === "event" || key === "route") {
        next.set(key, value);
      }
    });
    const hash = next.toString() ? `#audit?${next.toString()}` : "#audit";
    if (location.hash !== hash) history.replaceState(null, "", hash);
  }

  function restoreFiltersFromUrl() {
    const hash = String(location.hash || "");
    if (!hash.startsWith("#audit?")) return;
    const params = new URLSearchParams(hash.slice("#audit?".length));
    Object.entries(FILTER_INPUTS).forEach(([key, id]) => {
      if (key === "q") return;
      const node = document.getElementById(id);
      const value = params.get(key);
      if (!node || !value) return;
      node.value = key === "since" || key === "until" ? value.replace(/Z$/, "").slice(0, 16) : value;
    });
  }

  function riskClass(score) {
    const value = Number(score);
    if (!Number.isFinite(value)) return "risk-none";
    if (value >= 0.7) return "risk-high";
    if (value >= 0.3) return "risk-mid";
    return "risk-low";
  }

  function dispositionClass(value) {
    if (value === "block") return "badge-error";
    if (value === "sanitize" || value === "review") return "badge-warning";
    if (value === "allow" || value === "pass") return "badge-success";
    return "badge-muted";
  }

  function formatTs(value) {
    const raw = String(value || "");
    if (!raw) return "—";
    // Trim to "MM-DD HH:MM:SS" — the table is dense and the year never varies
    // within a page.
    const match = raw.match(/^\d{4}-(\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})/);
    return match ? `${match[1]} ${match[2]}` : raw.slice(0, 19);
  }

  function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${(value / 1024 / 1024).toFixed(1)} MB`;
  }

  function renderTags(tags) {
    if (!Array.isArray(tags) || !tags.length) return '<span class="audit-dim">—</span>';
    return tags
      .map((tag) => `<span class="audit-tag">${escapeHtml(String(tag))}</span>`)
      .join("");
  }

  function buildRow(item) {
    const rowId = `audit-detail-${rowSeq++}`;
    const tr = document.createElement("tr");
    tr.className = "audit-row";
    tr.tabIndex = 0;
    tr.setAttribute("role", "button");
    tr.setAttribute("aria-expanded", "false");
    tr.setAttribute("aria-controls", rowId);

    const risk = item.risk_score;
    const riskText = Number.isFinite(Number(risk)) ? Number(risk).toFixed(2) : "—";
    tr.innerHTML =
      `<td class="audit-ts">${escapeHtml(formatTs(item.ts))}</td>` +
      `<td class="audit-route"><code>${escapeHtml(String(item.route || item.event || "—"))}</code></td>` +
      `<td><span class="audit-risk ${riskClass(risk)}">${riskText}</span></td>` +
      `<td><span class="badge ${dispositionClass(item.request_disposition)}">${escapeHtml(String(item.request_disposition || "—"))}</span></td>` +
      `<td><span class="badge ${dispositionClass(item.response_disposition)}">${escapeHtml(String(item.response_disposition || "—"))}</span></td>` +
      `<td>${renderTags(item.security_tags)}</td>`;

    const detail = document.createElement("tr");
    detail.className = "audit-detail hidden";
    detail.id = rowId;
    const payload = { ...item };
    delete payload._offset;
    detail.innerHTML =
      `<td colspan="6"><pre class="audit-json">${escapeHtml(JSON.stringify(payload, null, 2))}</pre></td>`;

    function toggle() {
      const open = detail.classList.toggle("hidden");
      tr.setAttribute("aria-expanded", open ? "false" : "true");
      tr.classList.toggle("open", !open);
    }
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        toggle();
      }
    });
    return [tr, detail];
  }

  function setScanNote(data) {
    const note = document.getElementById("audit-scan-note");
    if (!note) return;
    const parts = [];
    if (data.file_size !== undefined) parts.push(`日志 ${formatBytes(data.file_size)}`);
    if (data.scanned_bytes) parts.push(`本次扫描 ${formatBytes(data.scanned_bytes)}`);
    if (data.budget_exhausted) parts.push("已达单次扫描上限，可继续加载更早记录");
    if (data.reached_start) parts.push("已到文件开头");
    if (data.malformed_lines) parts.push(`跳过 ${data.malformed_lines} 行无法解析的记录`);
    note.textContent = parts.join(" · ");
  }

  async function loadAudit(append) {
    if (loading) return;
    loading = true;
    const tbody = document.getElementById("audit-tbody");
    const countEl = document.getElementById("audit-count");
    const moreBtn = document.getElementById("audit-more");
    if (!append) {
      cursor = null;
      rowSeq = 0;
      showSkeleton(tbody, 6);
    }
    try {
      const params = readFilters();
      writeFiltersToUrl(params);
      params.set("limit", "50");
      if (append && cursor !== null) params.set("cursor", String(cursor));
      const data = await fetchJson(`/__ui__/api/audit?${params.toString()}`);

      if (!append) tbody.innerHTML = "";
      const existing = tbody.querySelectorAll("tr.audit-row").length;
      if (!data.items.length && !existing) {
        tbody.innerHTML = '<tr><td colspan="6" class="token-table-empty">没有符合条件的记录</td></tr>';
      } else {
        data.items.forEach((item) => {
          const [row, detail] = buildRow(item);
          tbody.appendChild(row);
          tbody.appendChild(detail);
        });
      }
      cursor = data.next_cursor;
      if (moreBtn) moreBtn.classList.toggle("hidden", cursor === null);
      const total = tbody.querySelectorAll("tr.audit-row").length;
      if (countEl) countEl.textContent = `已加载 ${total} 条`;
      setScanNote(data);
    } catch (err) {
      tbody.innerHTML = errorStateRow(6, err, "审计记录加载失败");
      if (countEl) countEl.textContent = "";
    } finally {
      loading = false;
    }
  }

  async function loadSummary() {
    const host = document.getElementById("audit-summary");
    if (!host) return;
    try {
      const data = await fetchJson(`/__ui__/api/audit/summary?${readFilters().toString()}`);
      if (!data.available || !data.records) {
        host.innerHTML = '<p class="audit-dim">暂无审计记录。</p>';
        return;
      }
      const buckets = data.risk_buckets || {};
      const blocked = Object.entries(data.dispositions || {})
        .filter(([key]) => key.endsWith(":block"))
        .reduce((sum, [, count]) => sum + count, 0);
      const topRoute = (data.routes || [])[0];
      const topTag = (data.tags || [])[0];
      host.innerHTML =
        tile("样本记录数", data.records, data.complete ? "覆盖全部日志" : "仅统计日志尾部") +
        tile("拦截", blocked, "request/response 处置为 block") +
        tile("高风险 (≥0.7)", buckets["0.7-1.0"] || 0, `中 ${buckets["0.3-0.7"] || 0} · 低 ${buckets["0.0-0.3"] || 0}`) +
        tile("最活跃路由", topRoute ? topRoute.count : 0, topRoute ? topRoute.key : "—") +
        tile("最多安全标签", topTag ? topTag.count : 0, topTag ? topTag.key : "—");
    } catch (err) {
      host.innerHTML = `<p class="error-note">概览加载失败: ${escapeHtml(err.message)}</p>`;
    }
  }

  function tile(label, value, hint) {
    return (
      `<div class="stat-card">` +
      `<div class="stat-card-label">${escapeHtml(label)}</div>` +
      `<div class="stat-card-value">${escapeHtml(String(value))}</div>` +
      `<div class="audit-tile-hint">${escapeHtml(String(hint))}</div>` +
      `</div>`
    );
  }

  async function exportAudit(format) {
    const params = readFilters();
    params.set("format", format);
    const preview = await fetchJson(`/__ui__/api/audit?${readFilters().toString()}&limit=50`);
    const ok = await AegisUI.confirm({
      title: "确认导出审计",
      message: "导出包含当前筛选条件，可能含敏感摘要。不会导出请求正文。",
      detail: `格式 ${format}；当前筛选可见 ${preview.items ? preview.items.length : 0} 条；截断=${preview.next_cursor ? "是" : "否"}`,
      confirmLabel: "导出",
    });
    if (!ok) return;
    window.location.href = `/__ui__/api/audit/export?${params.toString()}`;
  }

  async function loadSampleDates() {
    const select = document.getElementById("sample-date");
    const note = document.getElementById("sample-note");
    if (!select) return;
    try {
      const data = await fetchJson("/__ui__/api/dangerous_samples/dates");
      select.innerHTML = "";
      if (!data.items.length) {
        select.innerHTML = '<option value="">无样本文件</option>';
        if (note) {
          note.textContent = data.enabled
            ? "尚未产生危险响应样本"
            : "未开启：AEGIS_ENABLE_DANGEROUS_RESPONSE_LOG=false";
        }
        return;
      }
      data.items.forEach((item) => {
        const option = document.createElement("option");
        option.value = item.date;
        option.textContent = `${item.date} (${formatBytes(item.size)})`;
        select.appendChild(option);
      });
      if (note) note.textContent = `共 ${data.items.length} 个日期`;
    } catch (err) {
      if (note) note.textContent = `加载失败: ${err.message}`;
    }
  }

  let sampleCursor = null;

  async function loadSamples(append) {
    const select = document.getElementById("sample-date");
    const host = document.getElementById("sample-list");
    if (!select || !host || !select.value) return;
    if (!append) sampleCursor = null;
    host.innerHTML = append ? host.innerHTML : '<p class="audit-dim">加载中…</p>';
    try {
      const params = new URLSearchParams();
      params.set("date", select.value);
      params.set("limit", "50");
      const requestId = (document.getElementById("audit-request-id") || {}).value || "";
      if (requestId.trim()) params.set("request_id", requestId.trim());
      if (append && sampleCursor !== null) params.set("cursor", String(sampleCursor));
      const data = await fetchJson(`/__ui__/api/dangerous_samples?${params.toString()}`);
      sampleCursor = data.next_cursor;
      if (!data.items.length) {
        if (!append) host.innerHTML = '<p class="audit-dim">该日期没有样本记录。</p>';
        return;
      }
      if (!append) {
        const ok = await AegisUI.confirm({
          title: "查看危险样本",
          message: "样本可能包含敏感响应内容。默认只展示结构化摘要，展开前请确认。",
          confirmLabel: "继续查看",
          danger: true,
        });
        if (!ok) {
          host.innerHTML = '<p class="audit-dim">已取消查看原文。</p>';
          return;
        }
      }
      const rendered = data.items
        .map((item) => {
          const payload = { ...item };
          delete payload._offset;
          const raw = payload.raw || payload.response || payload.text;
          delete payload.raw;
          delete payload.response;
          return (
            `<details class="audit-sample">` +
            `<summary><span class="audit-ts">${escapeHtml(formatTs(item.ts))}</span>` +
            `<code>${escapeHtml(String(item.route || item.event || "—"))}</code>` +
            `${renderTags(item.security_tags)}</summary>` +
            `<pre class="audit-json">${escapeHtml(JSON.stringify(payload, null, 2))}</pre>` +
            (raw ? `<p class="audit-dim">原文已单独确认后展示。</p><pre class="audit-json">${escapeHtml(String(raw))}</pre>` : "") +
            `</details>`
          );
        })
        .join("");
      const previousMore = host.querySelector("#sample-more");
      if (previousMore) previousMore.remove();
      host.innerHTML = (append ? host.innerHTML : "") + rendered;
      if (sampleCursor !== null) {
        host.innerHTML += '<button type="button" class="btn-sm-ghost" id="sample-more">加载更早样本</button>';
        const more = document.getElementById("sample-more");
        if (more) more.addEventListener("click", () => loadSamples(true));
      }
    } catch (err) {
      host.innerHTML = `<p class="error-note">加载失败: ${escapeHtml(err.message)}</p>`;
    }
  }

  async function loadFacetsAndTimeline() {
    const facetsHost = document.getElementById("audit-facets");
    const timelineHost = document.getElementById("audit-timeline");
    if (facetsHost) {
      try {
        const facets = await fetchJson(`/__ui__/api/audit/facets?${readFilters().toString()}`);
        const events = (facets.events || []).map((item) => `${item.key} (${item.count})`).join("、") || "无";
        facetsHost.textContent = `事件 facets：${events}`;
      } catch (err) {
        facetsHost.textContent = `facets 加载失败: ${err.message}`;
      }
    }
    const requestId = ((document.getElementById("audit-request-id") || {}).value || "").trim();
    if (!timelineHost) return;
    if (!requestId) {
      timelineHost.textContent = "填写 request_id 后可查看 timeline。";
      return;
    }
    try {
      const timeline = await fetchJson(`/__ui__/api/audit/timeline/${encodeURIComponent(requestId)}`);
      timelineHost.innerHTML = (timeline.items || [])
        .map((item) => `${escapeHtml(item.ts || "")} · ${escapeHtml(item.kind || "")} · ${escapeHtml(item.event || "")} · ${escapeHtml(item.route || "")}`)
        .join("<br>") || "该 request_id 没有 timeline。";
    } catch (err) {
      timelineHost.textContent = `timeline 加载失败: ${err.message}`;
    }
  }

  function bind(id, event, handler) {
    const node = document.getElementById(id);
    if (node) node.addEventListener(event, handler);
  }

  bind("audit-apply", "click", () => {
    loadAudit(false);
    loadSummary();
    loadFacetsAndTimeline();
  });
  bind("audit-reset", "click", () => {
    Object.values(FILTER_INPUTS).forEach((id) => {
      const node = document.getElementById(id);
      if (node) node.value = "";
    });
    loadAudit(false);
    loadSummary();
  });
  bind("audit-more", "click", () => loadAudit(true));
  bind("audit-export-jsonl", "click", () => exportAudit("jsonl"));
  bind("audit-export-csv", "click", () => exportAudit("csv"));
  document.querySelectorAll("[data-audit-range]").forEach((button) => {
    button.addEventListener("click", () => {
      const hours = button.getAttribute("data-audit-range") === "24h" ? 24 : 1;
      const until = new Date();
      const since = new Date(until.getTime() - hours * 3600 * 1000);
      const pad = (value) => String(value).padStart(2, "0");
      const toUtcInput = (value) =>
        `${value.getUTCFullYear()}-${pad(value.getUTCMonth() + 1)}-${pad(value.getUTCDate())}T${pad(value.getUTCHours())}:${pad(value.getUTCMinutes())}`;
      const toLocal = toUtcInput;
      const sinceNode = document.getElementById("audit-since");
      const untilNode = document.getElementById("audit-until");
      if (sinceNode) sinceNode.value = toLocal(since);
      if (untilNode) untilNode.value = toLocal(until);
    });
  });
  bind("sample-load", "click", loadSamples);
  bind("audit-q", "keydown", (event) => {
    if (event.key === "Enter") {
      loadAudit(false);
      loadSummary();
    }
  });

  // Summary and the first page are separate reverse walks, each allowed to
  // read 8MB. Keeping them behind the panel gate means the overview does not
  // pay for either walk. refreshLazyPanels runs after this file, so a #audit
  // link still fills the panel.
  restoreFiltersFromUrl();
  registerPanelLoader("audit", function () {
    restoreFiltersFromUrl();
    return Promise.all([loadSummary(), loadAudit(false), loadSampleDates(), loadFacetsAndTimeline()]);
  });
  refreshLazyPanels();
})();
