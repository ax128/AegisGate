function updateStatusBadge(status) {
  const badge = document.getElementById("status-badge");
  if (!badge) return;
  const isRunning = status === "running";
  badge.className = `badge ${isRunning ? "badge-success" : "badge-error"}`;
  badge.textContent = isRunning ? "运行中" : (status || "未知");
}

let docsLoaded = false;

// Status, listen address and the CSRF token only — cheap enough to run after
// every write without disturbing whatever else the user has open.
async function refreshOverview() {
  const output = document.getElementById("bootstrap-output");
  const data = await fetchJson("/__ui__/api/bootstrap");

  updateHeaderStatus(data.status);
  updateStatusBadge(data.status);

  document.getElementById("server-text").textContent = `${data.server.host}:${data.server.port}`;
  const security = document.getElementById("security-text");
  security.textContent = data.security.level || "-";
  const upstream = document.getElementById("upstream-text");
  upstream.textContent = data.upstream_base_url || "(未配置)";
  upstream.classList.toggle("is-unset", !data.upstream_base_url);

  uiCsrfToken = data.ui && data.ui.csrf_token ? data.ui.csrf_token : "";
  if (output) output.textContent = JSON.stringify(data, null, 2);
  bootstrapState = data;
  renderOnboarding();
  try {
    const overview = await fetchJson("/__ui__/api/overview");
    renderRuntimeOverview(overview);
  } catch (_error) {
    const runtime = document.getElementById("overview-runtime");
    if (runtime) runtime.hidden = true;
  }
  return data;
}

function renderRuntimeOverview(overview) {
  const runtime = document.getElementById("overview-runtime");
  const alertsHost = document.getElementById("overview-alerts");
  if (!runtime) return;
  const readiness = overview.readiness || {};
  const configState = overview.config_state || {};
  const ruleState = overview.rule_state || {};
  runtime.hidden = false;
  runtime.textContent =
    `就绪 ${readiness.status || "unknown"} · 配置代数 ${configState.generation ?? 0}` +
    ` · 待生效 ${configState.pending ?? 0} · 规则代数 ${ruleState.generation ?? 0}` +
    ` · 规则加载 ${ruleState.load || "unknown"}`;
  if (!alertsHost) return;
  const alerts = Array.isArray(overview.alerts) ? overview.alerts : [];
  if (!alerts.length) {
    alertsHost.hidden = true;
    alertsHost.innerHTML = "";
    return;
  }
  alertsHost.hidden = false;
  alertsHost.innerHTML = alerts
    .map((item) => `<li>${escapeHtml(item.severity || "warning")} · ${escapeHtml(item.code || "")}</li>`)
    .join("");
}

async function loadConfigPanels() {
  const configData = await fetchJson("/__ui__/api/config", { resource: "config" });
  renderConfig(configData);
  await loadConfigHistory();
}

async function loadConfigHistory() {
  const host = document.getElementById("config-history-list");
  if (!host) return;
  try {
    const data = await fetchJson("/__ui__/api/config/history");
    const items = Array.isArray(data.items) ? data.items : [];
    if (!items.length) {
      host.textContent = "暂无配置历史。";
      return;
    }
    host.innerHTML = items
      .map((item) => {
        const fields = (item.fields || []).map((field) => field.field).join("、") || "无字段摘要";
        return (
          `<div class="config-history-item">` +
          `<strong>${escapeHtml(item.ts || "")}</strong> · ${escapeHtml(item.status || "")}` +
          ` · ${escapeHtml(fields)}` +
          ` <button type="button" class="btn-sm-ghost" data-rollback-version="${escapeHtml(item.version || "")}" data-rollback-fields="${escapeHtml(fields)}">回滚到此次变更前</button>` +
          `</div>`
        );
      })
      .join("");
  } catch (error) {
    host.textContent = describeWriteError(error, "配置历史加载失败");
  }
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-rollback-version]");
  if (!button) return;
  const version = button.dataset.rollbackVersion;
  const fields = button.dataset.rollbackFields || "无字段摘要";
  const ok = await AegisUI.confirm({
    title: "确认回滚配置",
    message: "将恢复该次变更前的配置文件，并重新执行来源冲突和启动项校验。敏感值不会回显。",
    detail: `版本 ${version}；变更字段：${fields}`,
    confirmLabel: "回滚",
    danger: true,
  });
  if (!ok) return;
  try {
    const data = await fetchJson("/__ui__/api/config/rollback", {
      method: "POST",
      resource: "config",
      headers: {
        "Content-Type": "application/json",
        "x-aegis-ui-csrf": uiCsrfToken,
      },
      body: JSON.stringify({ version }),
    });
    if (data.status === "pending_restart") {
      AegisUI.toast("已回滚到磁盘，其中部分字段需重启后生效", "warn", { timeout: 8000 });
    } else {
      AegisUI.toast("配置已回滚", "ok");
    }
    await loadConfigPanels();
  } catch (error) {
    if (error.payload && error.payload.status === "degraded") {
      AegisUI.toast(`回滚未能确认恢复，transaction_id=${error.payload.transaction_id || version}`, "warn", { timeout: 10000 });
      return;
    }
    AegisUI.toast(describeWriteError(error, "回滚失败"), "err");
  }
});

// Overview status plus the config payload. The payload is one request and it
// builds the sidebar entries the overview's field links point at, so the first
// screen can still open those panels. Docs and the other panels wait until
// they are actually on screen.
async function loadFirstScreen() {
  await refreshOverview();
  await loadConfigPanels();
}
