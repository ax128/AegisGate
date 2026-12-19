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
  return data;
}

async function loadConfigPanels() {
  const configData = await fetchJson("/__ui__/api/config", { resource: "config" });
  renderConfig(configData);
}

// Overview status plus the config payload. The payload is one request and it
// builds the sidebar entries the overview's field links point at, so the first
// screen can still open those panels. Docs and the other panels wait until
// they are actually on screen.
async function loadFirstScreen() {
  await refreshOverview();
  await loadConfigPanels();
}
