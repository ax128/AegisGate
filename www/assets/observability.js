// ─── Stats Dashboard ─────────────────────

var currentStatsView = "hourly";
var currentStatsWindow = "24h";

async function loadStats() {
  var tbody = document.getElementById("stats-tbody");
  var sinceEl = document.getElementById("stats-since");
  if (!tbody) return;
  showSkeleton(tbody, 6);
  try {
    var data = await fetchJson("/__ui__/api/stats");
    var summary = await fetchJson("/__ui__/api/observability/summary?window=" + encodeURIComponent(currentStatsWindow));
    var series = await fetchJson("/__ui__/api/observability/timeseries?window=" + encodeURIComponent(currentStatsWindow) + "&bucket=1h");
    var facets = await fetchJson("/__ui__/api/observability/facets?window=" + encodeURIComponent(currentStatsWindow));
    var windowNote = document.getElementById("stats-window-note");
    if (windowNote) {
      windowNote.hidden = false;
      var dispositions = facets.disposition || {};
      var dispositionText = Object.keys(dispositions).map(function(key) {
        return key + " " + dispositions[key];
      }).join(" · ") || "无";
      windowNote.textContent =
        `近 ${currentStatsWindow} closed 请求 ${summary.requests || 0} · P95 ${summary.p95_latency_bucket_ms || "—"} ms` +
        `（${summary.p95_note || "bucket estimate"}） · 完整性 ${summary.completeness || "window"}` +
        ` · disposition ${dispositionText} · 时序点 ${Array.isArray(series.items) ? series.items.length : 0}`;
    }
    var t = data.totals || {};
    document.getElementById("stats-total-requests").textContent = (t.requests || 0).toLocaleString();
    document.getElementById("stats-total-redactions").textContent = (t.redactions || 0).toLocaleString();
    document.getElementById("stats-total-dangerous").textContent = (t.dangerous_replaced || 0).toLocaleString();
    document.getElementById("stats-total-blocked").textContent = (t.blocked || 0).toLocaleString();
    document.getElementById("stats-total-passthrough").textContent = (t.passthrough || 0).toLocaleString();
    if (sinceEl && data.since) sinceEl.textContent = "统计起始: " + data.since.replace("T", " ").replace(/\+.*/, "");

    var rows = currentStatsView === "hourly" ? data.hourly : data.daily;
    var timeKey = currentStatsView === "hourly" ? "hour" : "date";
    var thead = document.getElementById("stats-thead");
    if (thead) thead.innerHTML = '<tr><th scope="col">' + (currentStatsView === "hourly" ? "小时" : "日期") + '</th><th scope="col">请求</th><th scope="col">脱敏</th><th scope="col">危险替换</th><th scope="col">拦截</th><th scope="col">直通</th></tr>';

    if (!rows || !rows.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="token-table-empty">暂无数据</td></tr>';
      return;
    }
    tbody.innerHTML = "";
    rows.slice().reverse().forEach(function(row) {
      var tr = document.createElement("tr");
      var label = row[timeKey] || "";
      if (currentStatsView === "hourly" && label.length >= 13) label = label.slice(5) + ":00";
      tr.innerHTML =
        "<td>" + escapeHtml(label) + "</td>" +
        "<td>" + (row.requests || 0).toLocaleString() + "</td>" +
        "<td>" + (row.redactions || 0).toLocaleString() + "</td>" +
        "<td>" + (row.dangerous_replaced || 0).toLocaleString() + "</td>" +
        "<td>" + (row.blocked || 0).toLocaleString() + "</td>" +
        "<td>" + (row.passthrough || 0).toLocaleString() + "</td>";
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = errorStateRow(6, err, "统计加载失败");
  }
}

function bindStatsUI() {
  document.querySelectorAll("[data-stats-window]").forEach(function(tab) {
    tab.addEventListener("click", function() {
      document.querySelectorAll("[data-stats-window]").forEach(function(t) {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      tab.setAttribute("aria-selected", "true");
      tab.classList.add("active");
      currentStatsWindow = tab.dataset.statsWindow || "24h";
      loadStats();
    });
  });
  document.querySelectorAll("[data-stats-view]").forEach(function(tab) {
    tab.addEventListener("click", function() {
      document.querySelectorAll("[data-stats-view]").forEach(function(t) {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      tab.setAttribute("aria-selected", "true");
      tab.classList.add("active");
      currentStatsView = tab.dataset.statsView;
      loadStats();
    });
  });
  var refreshBtn = document.getElementById("stats-refresh");
  if (refreshBtn) refreshBtn.addEventListener("click", loadStats);
  var clearBtn = document.getElementById("stats-clear");
  if (clearBtn) clearBtn.addEventListener("click", async function() {
    const ok = await AegisUI.confirm({
      title: "清除请求统计",
      message: "所有历史统计将被清空，此操作不可撤销。",
      confirmLabel: "清除",
      danger: true,
    });
    if (!ok) return;
    try {
      await fetchJson("/__ui__/api/stats", {
        method: "DELETE",
        headers: { "x-aegis-ui-csrf": uiCsrfToken },
      });
      loadStats();
    } catch (err) {
      AegisUI.toast(describeWriteError(err, "清除失败"), "err");
    }
  });
}

