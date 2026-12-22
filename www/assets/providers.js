/* Provider control-plane panel. Secrets are only read from the password input
 * for one request and are cleared immediately; they are never placed in URL,
 * localStorage, data-* attributes, or ordinary logs. */
(function () {
  "use strict";

  let providers = [];
  let routes = [];

  function csrfHeaders() {
    return { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken };
  }

  function providerById(id) {
    return providers.find(function (item) { return item.id === id; });
  }

  function makeCell(row, text, className) {
    const cell = document.createElement("td");
    if (className) cell.className = className;
    cell.textContent = text == null ? "" : String(text);
    row.appendChild(cell);
    return cell;
  }

  function makeButton(text, className, handler) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.textContent = text;
    button.addEventListener("click", handler);
    return button;
  }

  function emptyRow(tbody, columns, message) {
    const row = document.createElement("tr");
    const cell = makeCell(row, message, "token-table-empty");
    cell.colSpan = columns;
    tbody.replaceChildren(row);
  }

  function renderProviders() {
    const tbody = document.getElementById("provider-tbody");
    if (!tbody) return;
    if (!providers.length) {
      emptyRow(tbody, 6, "暂无 Provider，请先创建。");
      return;
    }
    tbody.replaceChildren();
    providers.forEach(function (item) {
      const row = document.createElement("tr");
      const name = makeCell(row, "");
      const strong = document.createElement("strong");
      strong.textContent = item.name || "";
      name.appendChild(strong);
      name.appendChild(document.createElement("br"));
      const small = document.createElement("small");
      small.textContent = item.id || "";
      name.appendChild(small);
      makeCell(row, `${item.origin || ""}${item.path_prefix || ""}` || "未填写");
      const credential = item.credential && item.credential.configured
        ? `${item.credential.scheme || "configured"} · v${item.credential.version}` : "未配置";
      makeCell(row, credential);
      const probe = makeCell(row, "—");
      probe.className = "provider-probe-result";
      probe.id = `provider-probe-${item.id}`;
      makeCell(row, item.enabled ? "启用" : "已禁用");
      const actions = makeCell(row, "", "u-actions");
      actions.appendChild(makeButton("编辑", "btn-sm-ghost", function () { editProvider(item.id); }));
      actions.appendChild(makeButton("探活", "btn-sm-ghost", function () { probeProvider(item.id); }));
      actions.appendChild(makeButton(item.enabled ? "禁用" : "启用", "btn-sm-ghost", function () { toggleProvider(item.id); }));
      actions.appendChild(makeButton("删除", "btn-sm-danger", function () { deleteProvider(item.id); }));
      tbody.appendChild(row);
    });
  }

  function renderRoutes() {
    const tbody = document.getElementById("provider-route-tbody");
    if (!tbody) return;
    if (!routes.length) {
      emptyRow(tbody, 6, "暂无 Route。探活成功后点击「生成 Route」。");
      return;
    }
    tbody.replaceChildren();
    routes.forEach(function (item) {
      const provider = providerById(item.provider_id);
      const row = document.createElement("tr");
      makeCell(row, provider ? provider.name : item.provider_id);
      const base = makeCell(row, "");
      const code = document.createElement("code");
      code.textContent = item.base_url || "";
      base.appendChild(code);
      base.appendChild(document.createTextNode(" "));
      base.appendChild(makeButton("复制", "btn-sm-ghost", function () {
        if (navigator.clipboard) navigator.clipboard.writeText(item.base_url);
        AegisUI.toast("Gateway Base URL 已复制", "ok");
      }));
      makeCell(row, item.auth_mode);
      makeCell(row, item.security_profile_id || "balanced");
      makeCell(row, item.enabled ? "启用" : "已禁用");
      const actions = makeCell(row, "", "u-actions");
      actions.appendChild(makeButton("模型策略", "btn-sm-ghost", function () { openModelPolicy(item.id); }));
      actions.appendChild(makeButton("删除", "btn-sm-danger", function () { deleteRoute(item.id); }));
      tbody.appendChild(row);
    });
  }

  async function loadProviders() {
    const data = await fetchJson("/__ui__/api/providers", { resource: "providers" });
    providers = data.items || [];
    providers.forEach(function (item) {
      AegisUI.etags.set(`provider:${item.id}`, item.etag);
      const secretResource = `provider-secret:${item.id}`;
      if (item.credential && item.credential.etag) AegisUI.etags.set(secretResource, item.credential.etag);
    });
    renderProviders();
    renderProviderSelect("route-provider");
    renderProviderSelect("provider-credential-target");
    await loadRoutes();
  }

  function renderProviderSelect(selectId) {
    const select = document.getElementById(selectId);
    if (!select) return;
    const previous = select.value;
    select.replaceChildren();
    providers.forEach(function (item) {
      const option = document.createElement("option");
      option.value = item.id;
      option.textContent = item.name || item.id;
      select.appendChild(option);
    });
    if (previous && providers.some(function (item) { return item.id === previous; })) {
      select.value = previous;
    }
  }

  async function loadRoutes() {
    const data = await fetchJson("/__ui__/api/routes", { resource: "routes" });
    routes = data.items || [];
    routes.forEach(function (item) { AegisUI.etags.set(`route:${item.id}`, item.etag); });
    renderRoutes();
  }

  async function saveCredential(providerId, scheme, value) {
    if (!value) return;
    const resource = `provider-secret:${providerId}`;
    if (!AegisUI.etags.get(resource)) AegisUI.etags.set(resource, '"absent"');
    try {
      await fetchJson(`/__ui__/api/providers/${encodeURIComponent(providerId)}/credential`, {
        method: "PUT",
        resource: resource,
        headers: csrfHeaders(),
        body: JSON.stringify({ scheme: scheme, value: value }),
      });
    } finally {
      clearSecretInputs();
    }
  }

  function clearSecretInputs() {
    ["provider-secret", "provider-credential-replace"].forEach(function (id) {
      const input = document.getElementById(id);
      if (input) input.value = "";
    });
  }

  function resetProviderForm() {
    const form = document.getElementById("provider-form");
    if (form) form.reset();
    document.getElementById("provider-edit-id").value = "";
    document.getElementById("provider-path-prefix").value = "/v1";
    document.getElementById("provider-form-title").textContent = "新增 Provider";
    document.getElementById("provider-form-cancel").classList.add("hidden");
    clearSecretInputs();
  }

  function editProvider(providerId) {
    const provider = providerById(providerId);
    if (!provider) return;
    document.getElementById("provider-edit-id").value = provider.id;
    document.getElementById("provider-name").value = provider.name || "";
    document.getElementById("provider-origin").value = provider.origin || "";
    document.getElementById("provider-path-prefix").value = provider.path_prefix || "";
    document.getElementById("provider-default-model").value = provider.default_model || "";
    document.getElementById("provider-form-title").textContent = "编辑 Provider";
    document.getElementById("provider-form-cancel").classList.remove("hidden");
    document.getElementById("provider-credential-target").value = provider.id;
  }

  async function createProvider(event) {
    event.preventDefault();
    const editId = document.getElementById("provider-edit-id").value.trim();
    const body = {
      name: document.getElementById("provider-name").value.trim(),
      origin: document.getElementById("provider-origin").value.trim(),
      path_prefix: document.getElementById("provider-path-prefix").value.trim(),
      default_model: document.getElementById("provider-default-model").value.trim() || null,
      adapter_type: "openai_compatible",
    };
    const secretInput = document.getElementById("provider-secret");
    const secret = secretInput ? secretInput.value : "";
    try {
      if (editId) {
        await fetchJson(`/__ui__/api/providers/${encodeURIComponent(editId)}`, {
          method: "PATCH", resource: `provider:${editId}`, headers: csrfHeaders(), body: JSON.stringify(body),
        });
      } else {
        if (secret) {
          body.secret = secret;
          body.scheme = document.getElementById("provider-secret-scheme").value;
        }
        await fetchJson("/__ui__/api/providers", {
          method: "POST", resource: "providers", headers: csrfHeaders(), body: JSON.stringify(body),
        });
      }
      resetProviderForm();
      AegisUI.toast(editId ? "Provider 已更新" : "Provider 已保存", "ok");
      await loadProviders();
    } catch (error) {
      handleWriteError(error, loadProviders, editId ? "Provider 更新失败" : "Provider 保存失败");
    } finally {
      clearSecretInputs();
    }
  }

  async function probeProvider(providerId) {
    const node = document.getElementById(`provider-probe-${providerId}`);
    if (node) node.textContent = "探活中…";
    try {
      const result = await fetchJson(`/__ui__/api/providers/${encodeURIComponent(providerId)}/probe`, {
        method: "POST", resource: `provider:${providerId}`, headers: { "x-aegis-ui-csrf": uiCsrfToken },
      });
      if (node) node.textContent = result.reachable ? `成功 · ${result.status_code || "—"}` : `失败 · ${result.reason || "connect_error"}`;
      AegisUI.toast(result.reachable ? "Provider 探活成功" : "Provider 不可达", result.reachable ? "ok" : "warn");
    } catch (error) {
      if (node) node.textContent = "失败";
      AegisUI.toast(`Provider 探活失败：${error.message}`, "err");
    }
  }

  async function toggleProvider(providerId) {
    const provider = providerById(providerId);
    if (!provider) return;
    try {
      await fetchJson(`/__ui__/api/providers/${encodeURIComponent(providerId)}`, {
        method: "PATCH", resource: `provider:${providerId}`,
        headers: csrfHeaders(), body: JSON.stringify({ enabled: !provider.enabled }),
      });
      await loadProviders();
    } catch (error) {
      handleWriteError(error, loadProviders, "Provider 状态更新失败");
    }
  }

  async function replaceCredential(event) {
    if (event) event.preventDefault();
    const providerId = document.getElementById("provider-credential-target").value;
    const provider = providerById(providerId);
    const input = document.getElementById("provider-credential-replace");
    const value = input ? input.value : "";
    if (!provider) {
      AegisUI.toast("请先选择 Provider", "warn");
      return;
    }
    if (!value) {
      AegisUI.toast("请先填写要替换的凭据", "warn");
      return;
    }
    try {
      await saveCredential(providerId, document.getElementById("provider-credential-scheme").value, value);
      await loadProviders();
      AegisUI.toast("Provider 凭据已更新", "ok");
    } catch (error) {
      handleWriteError(error, loadProviders, "Provider 凭据更新失败");
    } finally {
      clearSecretInputs();
    }
  }

  async function clearCredential() {
    const providerId = document.getElementById("provider-credential-target").value;
    const provider = providerById(providerId);
    if (!provider) {
      AegisUI.toast("请先选择 Provider", "warn");
      return;
    }
    const ok = await AegisUI.confirm({ title: "清除 Provider 凭据", message: "清除后，使用托管凭据的 Route 将无法访问上游。", confirmLabel: "清除" });
    if (!ok) return;
    try {
      await fetchJson(`/__ui__/api/providers/${encodeURIComponent(providerId)}/credential`, {
        method: "DELETE", resource: `provider-secret:${providerId}`, headers: { "x-aegis-ui-csrf": uiCsrfToken },
      });
      await loadProviders();
      AegisUI.toast("Provider 凭据已清除", "ok");
    } catch (error) {
      handleWriteError(error, loadProviders, "Provider 凭据清除失败");
    }
  }

  async function deleteProvider(providerId) {
    const provider = providerById(providerId);
    if (!provider) return;
    const ok = await AegisUI.confirm({ title: "删除 Provider", message: "若仍有 Route 绑定，需要先删除对应 Route。", confirmLabel: "删除" });
    if (!ok) return;
    try {
      await fetchJson(`/__ui__/api/providers/${encodeURIComponent(providerId)}`, {
        method: "DELETE", resource: `provider:${providerId}`, headers: { "x-aegis-ui-csrf": uiCsrfToken },
      });
      if (document.getElementById("provider-edit-id").value === providerId) resetProviderForm();
      await loadProviders();
      AegisUI.toast("Provider 已删除", "ok");
    } catch (error) {
      handleWriteError(error, loadProviders, "Provider 删除失败");
    }
  }

  async function createRoute() {
    const authMode = document.getElementById("provider-auth-mode").value;
    const selectedId = (document.getElementById("route-provider") || {}).value;
    const provider = providerById(selectedId);
    if (!provider || !provider.enabled) {
      AegisUI.toast("请先选择启用中的 Provider", "warn");
      return;
    }
    if (authMode === "provider_managed" && !(provider.credential && provider.credential.configured)) {
      AegisUI.toast("请先为所选 Provider 配置凭据", "warn");
      return;
    }
    try {
      await fetchJson("/__ui__/api/routes", {
        method: "POST", resource: "routes", headers: csrfHeaders(),
        body: JSON.stringify({ provider_id: provider.id, auth_mode: authMode, protocol: "openai" }),
      });
      await loadRoutes();
      AegisUI.toast("Gateway Route 已生成", "ok");
    } catch (error) {
      handleWriteError(error, loadRoutes, "Route 生成失败");
    }
  }

  async function openModelPolicy(routeId) {
    const form = document.getElementById("route-model-form");
    if (!form) return;
    document.getElementById("route-model-id").value = routeId;
    form.classList.remove("hidden");
    try {
      const policy = await fetchJson(`/__ui__/api/routes/${encodeURIComponent(routeId)}/models`, {
        resource: `route:${routeId}`,
      });
      document.getElementById("route-default-model").value = policy.default_model || "";
      document.getElementById("route-model-aliases").value = Object.entries(policy.aliases || {})
        .map(function (entry) { return `${entry[0]}=${entry[1]}`; }).join("\n");
      document.getElementById("route-allowed-models").value = (policy.allowed_models || []).join(",");
    } catch (error) {
      form.classList.add("hidden");
      AegisUI.toast(`模型策略加载失败：${error.message}`, "err");
    }
  }

  function parseAliases(value) {
    const aliases = {};
    String(value || "").split(/\r?\n/).forEach(function (line) {
      const text = line.trim();
      if (!text) return;
      const separator = text.indexOf("=");
      if (separator <= 0 || separator === text.length - 1) throw new Error("模型别名必须使用 客户端模型=上游模型 格式");
      aliases[text.slice(0, separator).trim()] = text.slice(separator + 1).trim();
    });
    return aliases;
  }

  async function saveModelPolicy(event) {
    event.preventDefault();
    const routeId = document.getElementById("route-model-id").value;
    if (!routeId) return;
    let aliases;
    try {
      aliases = parseAliases(document.getElementById("route-model-aliases").value);
    } catch (error) {
      AegisUI.toast(error.message, "warn");
      return;
    }
    const allowedModels = document.getElementById("route-allowed-models").value
      .split(",").map(function (item) { return item.trim(); }).filter(Boolean);
    try {
      await fetchJson(`/__ui__/api/routes/${encodeURIComponent(routeId)}/models`, {
        method: "PUT", resource: `route:${routeId}`, headers: csrfHeaders(),
        body: JSON.stringify({
          default_model: document.getElementById("route-default-model").value.trim() || null,
          aliases: aliases,
          allowed_models: allowedModels,
        }),
      });
      document.getElementById("route-model-form").classList.add("hidden");
      await loadRoutes();
      AegisUI.toast("模型策略已保存", "ok");
    } catch (error) {
      handleWriteError(error, function () { openModelPolicy(routeId); }, "模型策略保存失败");
    }
  }

  async function checkMigration() {
    const node = document.getElementById("provider-migration-result");
    if (!node) return;
    node.textContent = "Legacy 配置检查中…";
    try {
      const result = await fetchJson("/__ui__/api/provider-migration/check");
      const tokens = result.legacy_tokens || [];
      const select = document.getElementById("provider-migration-token");
      if (select) {
        select.replaceChildren();
        tokens.forEach(function (token) {
          const option = document.createElement("option");
          option.value = token;
          option.textContent = token;
          select.appendChild(option);
        });
      }
      node.textContent = tokens.length ? `发现 ${tokens.length} 个 Legacy Token；迁移会保留原 Token 和 Gateway Base URL。` : "未发现可迁移的 Legacy Token。";
    } catch (error) {
      node.textContent = `Legacy 配置检查失败：${error.message}`;
    }
  }

  async function applyMigration() {
    const token = (document.getElementById("provider-migration-token") || {}).value;
    const providerId = (document.getElementById("route-provider") || {}).value;
    if (!token || !providerId) {
      AegisUI.toast("请先检查 Legacy Token，并选择目标 Provider", "warn");
      return;
    }
    try {
      const result = await fetchJson("/__ui__/api/provider-migration/apply", {
        method: "POST", resource: "routes", headers: csrfHeaders(),
        body: JSON.stringify({ token: token, provider_id: providerId }),
      });
      await loadRoutes();
      AegisUI.toast(`已迁移，Gateway Base URL：${result.base_url || ""}`, "ok");
    } catch (error) {
      handleWriteError(error, loadRoutes, "Legacy Token 迁移失败");
    }
  }

  async function deleteRoute(routeId) {
    const ok = await AegisUI.confirm({ title: "删除 Gateway Route", message: "只删除 Provider 控制库绑定，不修改 legacy Token/Forward。", confirmLabel: "删除" });
    if (!ok) return;
    try {
      await fetchJson(`/__ui__/api/routes/${encodeURIComponent(routeId)}`, {
        method: "DELETE", resource: `route:${routeId}`, headers: { "x-aegis-ui-csrf": uiCsrfToken },
      });
      await loadRoutes();
    } catch (error) {
      handleWriteError(error, loadRoutes, "Route 删除失败");
    }
  }

  window.loadProviders = loadProviders;
  document.addEventListener("DOMContentLoaded", function () {
    const form = document.getElementById("provider-form");
    if (form) form.addEventListener("submit", createProvider);
    const cancel = document.getElementById("provider-form-cancel");
    if (cancel) cancel.addEventListener("click", resetProviderForm);
    const credentialForm = document.getElementById("provider-credential-form");
    if (credentialForm) credentialForm.addEventListener("submit", replaceCredential);
    const clearCredentialButton = document.getElementById("provider-credential-clear");
    if (clearCredentialButton) clearCredentialButton.addEventListener("click", clearCredential);
    const refresh = document.getElementById("provider-refresh");
    if (refresh) refresh.addEventListener("click", function () { loadProviders().catch(function (error) { AegisUI.toast(error.message, "err"); }); });
    const addRoute = document.getElementById("route-add");
    if (addRoute) addRoute.addEventListener("click", createRoute);
    const modelForm = document.getElementById("route-model-form");
    if (modelForm) modelForm.addEventListener("submit", saveModelPolicy);
    const modelCancel = document.getElementById("route-model-cancel");
    if (modelCancel) modelCancel.addEventListener("click", function () { modelForm.classList.add("hidden"); });
    const migration = document.getElementById("provider-migration-check");
    if (migration) migration.addEventListener("click", checkMigration);
    const migrationApply = document.getElementById("provider-migration-apply");
    if (migrationApply) migrationApply.addEventListener("click", applyMigration);
  });
})();
