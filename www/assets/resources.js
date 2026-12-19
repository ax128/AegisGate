// ─── Onboarding ──────────────────────────────
// "Logged in" to "first forwarded request" used to be an undocumented path
// through the sidebar, and the one value it ends in — the client base_url —
// appeared exactly once, in the dialog shown right after registration.

let bootstrapState = null;
let tokenItems = [];

// Mirrors gateway_auth._gateway_token_base_url. Deriving it from the browser's
// own origin is what the user should paste: it is the address they reached the
// console on, tunnel or reverse proxy included.
function clientBaseUrl(token) {
  return `${window.location.origin}/v1/__gw__/t/${token}`;
}

function copyButton(value, label = "复制") {
  return `<button type="button" class="btn-sm-ghost copy-btn" data-copy="${escapeHtml(value)}">${escapeHtml(label)}</button>`;
}

function bindCopyButtons(root) {
  if (!root) return;
  root.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy]");
    if (!button) return;
    const value = button.getAttribute("data-copy") || "";
    const original = button.dataset.copyLabel || button.textContent;
    button.dataset.copyLabel = original;
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "已复制";
      button.classList.add("copied");
      setTimeout(() => {
        button.textContent = original;
        button.classList.remove("copied");
      }, 1600);
    } catch (_error) {
      AegisUI.toast("浏览器拒绝了剪贴板访问，请手动复制", "warn");
    }
  });
}

function onboardStep(index, state, title, bodyHtml) {
  const marks = { done: "✓", now: String(index), todo: String(index) };
  return (
    `<li class="onboard-step onboard-${state}">` +
    `<span class="onboard-mark" aria-hidden="true">${marks[state]}</span>` +
    `<div class="onboard-body"><strong>${escapeHtml(title)}</strong>${bodyHtml}</div>` +
    `</li>`
  );
}

function renderOnboarding() {
  const host = document.getElementById("onboard");
  const list = document.getElementById("onboard-steps");
  if (!host || !list || !bootstrapState) return;

  const first = tokenItems[0];
  const defaultUpstream = String(bootstrapState.upstream_base_url || "").trim();
  const baseUrl = first
    ? clientBaseUrl(first.token)
    : defaultUpstream
      ? `${window.location.origin}/v1`
      : "";
  const routed = Boolean(first) || Boolean(defaultUpstream);

  const steps = [
    onboardStep(1, "done", "登录控制台", '<p>你已经在这里了。登录密码就是 <code>config/aegis_gateway.key</code> 的内容。</p>'),
    routed
      ? onboardStep(
          2,
          "done",
          "上游已就绪",
          first
            ? `<p>已注册 ${tokenItems.length} 个上游 Token，第一个指向 <code>${escapeHtml(first.upstream_base)}</code>。</p>`
            : `<p>已设置直连上游 <code>${escapeHtml(defaultUpstream)}</code>，<code>/v1/...</code> 可以不带 Token 直接调用。</p>`
        )
      : onboardStep(
          2,
          "now",
          "注册上游 Token",
          '<p>把你的模型服务地址（例如 <code>https://api.openai.com/v1</code>）注册进来，网关会生成一个路由 Token。</p>' +
            '<p class="onboard-actions"><button type="button" class="btn-sm" data-onboard-action="register">注册 Token</button></p>'
        ),
    baseUrl
      ? onboardStep(
          3,
          routed ? "now" : "todo",
          "把 Base URL 填进客户端",
          '<p>作为 OpenAI 兼容 API 的 <code>base_url</code> 使用，密钥仍然填上游自己的 key。</p>' +
            `<div class="onboard-copy">${copyButton(baseUrl, "复制 Base URL")}<code>${escapeHtml(baseUrl)}</code></div>` +
            `<div class="onboard-copy">${copyButton(`export OPENAI_BASE_URL="${baseUrl}"`, "复制环境变量")}<code>export OPENAI_BASE_URL="${escapeHtml(baseUrl)}"</code></div>`
        )
      : onboardStep(3, "todo", "把 Base URL 填进客户端", '<p>完成上一步后，这里会给出可直接复制的地址。</p>'),
  ];

  list.innerHTML = steps.join("");
  host.hidden = false;
  host.classList.toggle("onboard-complete", routed);

  const title = document.getElementById("onboard-title");
  if (title) title.textContent = routed ? "网关已就绪" : "先把第一个请求跑通";

  // Once a route exists this is reference material, not a task list — collapse
  // it by default, but remember whatever the user last chose.
  const stored = localStorage.getItem("aegisgate_onboard_open");
  const open = stored === null ? !routed : stored === "1";
  setOnboardOpen(open);
}

function setOnboardOpen(open) {
  const host = document.getElementById("onboard");
  const toggle = document.getElementById("onboard-toggle");
  if (!host || !toggle) return;
  host.classList.toggle("collapsed", !open);
  toggle.setAttribute("aria-expanded", open ? "true" : "false");
  toggle.textContent = open ? "收起" : "展开";
}

function bindOnboarding() {
  const host = document.getElementById("onboard");
  const toggle = document.getElementById("onboard-toggle");
  if (!host || !toggle) return;
  bindCopyButtons(host);
  toggle.addEventListener("click", () => {
    const open = toggle.getAttribute("aria-expanded") !== "true";
    localStorage.setItem("aegisgate_onboard_open", open ? "1" : "0");
    setOnboardOpen(open);
  });
  host.addEventListener("click", (event) => {
    if (event.target.closest('[data-onboard-action="register"]')) openTokenModal();
  });
}

// ─── Token Management ────────────────────────

async function loadTokens() {
  const tbody = document.getElementById("token-tbody");
  const countEl = document.getElementById("token-count");
  if (!tbody) return;
  showSkeleton(tbody, 5);
  try {
    const data = await fetchJson("/__ui__/api/tokens");
    const items = Array.isArray(data.items) ? data.items : [];
    tokenItems = items;
    renderOnboarding();
    if (countEl) countEl.textContent = `共 ${items.length} 个 Token`;
    if (!items.length) {
      tbody.innerHTML = emptyStateRow(5, "还没有注册任何上游 Token。", {
        id: "token-add",
        label: "注册 Token",
      });
      return;
    }
    tbody.innerHTML = "";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      const wlCount = Array.isArray(item.whitelist_keys) ? item.whitelist_keys.length : 0;
      const wlTitle = wlCount
        ? `脱敏豁免字段: ${item.whitelist_keys.join(", ")}`
        : "未设置豁免，所有字段均参与脱敏";
      const baseUrl = clientBaseUrl(item.token);
      tr.innerHTML = `
        <td>
          <button class="token-code" title="点击复制完整 Token" data-copy="${escapeHtml(item.token)}">
            ${escapeHtml(item.token)}
          </button>
        </td>
        <td>
          <div class="token-baseurl">
            <code title="${escapeHtml(baseUrl)}">${escapeHtml(baseUrl)}</code>
            ${copyButton(baseUrl, "复制")}
          </div>
        </td>
        <td><div class="token-upstream" title="${escapeHtml(item.upstream_base)}">${escapeHtml(item.upstream_base)}</div></td>
        <td><span class="token-wl-count" title="${escapeHtml(wlTitle)}">${wlCount}</span></td>
        <td class="u-nowrap">
          <button class="btn-edit-sm" data-edit-token="${escapeHtml(item.token)}" data-edit-upstream="${escapeHtml(item.upstream_base)}" data-edit-whitelist="${escapeHtml((item.whitelist_keys||[]).join(', '))}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
              <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
            </svg>
            编辑
          </button>
          <button class="btn-danger-sm" data-del-token="${escapeHtml(item.token)}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="3,6 5,6 21,6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
              <path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4h6v2"/>
            </svg>
            删除
          </button>
        </td>`;
      // Token and base_url both copy through the shared delegated handler.
      // Edit token
      tr.querySelector(".btn-edit-sm").addEventListener("click", (e) => {
        const btn = e.currentTarget;
        openEditModal({
          token: btn.dataset.editToken,
          upstream_base: btn.dataset.editUpstream,
          whitelist_keys: btn.dataset.editWhitelist ? btn.dataset.editWhitelist.split(",").map(s => s.trim()).filter(Boolean) : [],
        });
      });
      // Delete token
      tr.querySelector(".btn-danger-sm").addEventListener("click", async (e) => {
        const t = e.currentTarget.dataset.delToken;
        const ok = await AegisUI.confirm({
          title: "删除 Token",
          message: "删除后使用该 Token 的客户端会立即失去访问，且无法恢复。",
          detail: t,
          confirmLabel: "删除",
          danger: true,
        });
        if (!ok) return;
        try {
          await fetchJson("/__ui__/api/tokens", {
            method: "DELETE",
            headers: {
              "Content-Type": "application/json",
              "x-aegis-ui-csrf": uiCsrfToken,
            },
            body: JSON.stringify({ token: t }),
          });
          loadTokens();
        } catch (err) {
          handleWriteError(err, loadTokens, "删除失败");
        }
      });
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = errorStateRow(5, err, "Token 列表加载失败");
    if (countEl) countEl.textContent = "加载失败";
  }
}

// ── Upstream address feedback ────────────────
// The gateway refuses a malformed upstream when it forwards, not when it is
// registered, so a typo used to surface as a broken client hours later. These
// checks mirror gateway_keys.upstream_base_error; the server still has the
// final say, this just says it while the field is in front of the user.
const UPSTREAM_ENDPOINT_SUFFIXES = [
  "/chat/completions",
  "/completions",
  "/messages",
  "/embeddings",
  "/responses",
];

function upstreamFeedback(raw) {
  const value = String(raw || "").trim().replace(/\/+$/, "");
  if (!value) return { level: "", text: "" };
  let parsed;
  try {
    parsed = new URL(value);
  } catch (_error) {
    return { level: "err", text: "上游地址必须以 http:// 或 https:// 开头" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { level: "err", text: "上游地址必须以 http:// 或 https:// 开头" };
  }
  if (!parsed.hostname) return { level: "err", text: "上游地址缺少主机名" };
  if (parsed.username || parsed.password) {
    return { level: "err", text: "上游地址不能包含用户名或密码，请改用请求头传递凭据" };
  }
  if (parsed.search || parsed.hash) {
    return { level: "err", text: "上游地址不能带查询参数或 # 片段" };
  }
  const path = parsed.pathname.replace(/\/+$/, "");
  const endpoint = UPSTREAM_ENDPOINT_SUFFIXES.find((suffix) => path.endsWith(suffix));
  if (endpoint) {
    return {
      level: "warn",
      text: `这里要填 base URL，不是具体端点：去掉结尾的 ${endpoint} 试试`,
    };
  }
  return { level: "ok", text: `将转发到 ${parsed.origin}${path || ""}` };
}

function renderUpstreamFeedback() {
  const note = document.getElementById("modal-upstream-note");
  const probe = document.getElementById("modal-probe");
  if (!note) return { level: "", text: "" };
  const feedback = upstreamFeedback(document.getElementById("modal-upstream").value);
  note.textContent = feedback.text;
  note.className = `field-note ${feedback.level}`;
  if (probe) probe.disabled = feedback.level === "err" || feedback.level === "";
  return feedback;
}

function resetTokenModalFeedback() {
  setStatus("modal-probe-status", "");
  renderUpstreamFeedback();
}

function openTokenModal() {
  const modal = document.getElementById("token-modal");
  if (!modal) return;
  document.getElementById("modal-edit-token").value = "";
  document.getElementById("modal-title").textContent = "注册新 Token";
  document.getElementById("modal-token-input").value = "";
  document.getElementById("modal-upstream").value = "";
  document.getElementById("modal-whitelist").value = "";
  document.getElementById("modal-error").textContent = "";
  document.getElementById("modal-token-field").classList.add("hidden");
  document.getElementById("modal-submit").textContent = "注册";
  resetTokenModalFeedback();
  openModal(modal, document.getElementById("modal-upstream"));
}

function openEditModal(item) {
  const modal = document.getElementById("token-modal");
  if (!modal) return;
  document.getElementById("modal-edit-token").value = item.token;
  document.getElementById("modal-title").textContent = "编辑 Token";
  document.getElementById("modal-token-input").value = item.token;
  document.getElementById("modal-upstream").value = item.upstream_base || "";
  document.getElementById("modal-whitelist").value = (item.whitelist_keys || []).join(", ");
  document.getElementById("modal-error").textContent = "";
  document.getElementById("modal-token-field").classList.remove("hidden");
  document.getElementById("modal-submit").textContent = "保存";
  resetTokenModalFeedback();
  openModal(modal, document.getElementById("modal-upstream"));
}

async function probeUpstream() {
  const feedback = renderUpstreamFeedback();
  if (feedback.level === "err" || !feedback.level) {
    setStatus("modal-probe-status", "请先填写有效的上游地址", true);
    return;
  }
  const button = document.getElementById("modal-probe");
  const upstream = document.getElementById("modal-upstream").value.trim();
  button.disabled = true;
  setStatus("modal-probe-status", "测试中…");
  try {
    const data = await fetchJson("/__ui__/api/tokens/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
      body: JSON.stringify({ upstream_base: upstream }),
    });
    if (!data.reachable) {
      setStatus("modal-probe-status", `不可达：${data.detail}`, true);
      return;
    }
    // 401/403 from an upstream is the healthy answer here: the address resolved
    // and answered, it just wants the API key the client will send.
    const auth = data.status_code === 401 || data.status_code === 403;
    setStatus(
      "modal-probe-status",
      `已连通，返回 HTTP ${data.status_code}（${data.elapsed_ms} ms）` +
        (auth ? " — 需要鉴权，属正常" : ""),
      auth ? "warn" : "ok"
    );
  } catch (err) {
    setStatus("modal-probe-status", describeWriteError(err, "测试失败"), true);
  } finally {
    button.disabled = false;
  }
}

function closeTokenModal() {
  closeModal(document.getElementById("token-modal"));
}

async function submitTokenModal() {
  const errorEl = document.getElementById("modal-error");
  const editToken = document.getElementById("modal-edit-token").value.trim();
  const isEdit = !!editToken;
  const newTokenInput = document.getElementById("modal-token-input").value.trim();
  const upstream = document.getElementById("modal-upstream").value.trim();
  const whitelist = document.getElementById("modal-whitelist").value.trim();
  const whitelistArr = whitelist ? whitelist.split(",").map((s) => s.trim()).filter(Boolean) : [];
  errorEl.textContent = "";
  if (!upstream) { errorEl.textContent = "请填写上游地址"; return; }
  const feedback = upstreamFeedback(upstream);
  if (feedback.level === "err") { errorEl.textContent = feedback.text; return; }

  const submitBtn = document.getElementById("modal-submit");

  if (isEdit) {
    // PATCH mode
    const body = { upstream_base: upstream, whitelist_key: whitelistArr };
    if (newTokenInput && newTokenInput !== editToken) body.new_token = newTokenInput;
    submitBtn.disabled = true;
    submitBtn.textContent = "保存中…";
    try {
      const data = await fetchJson("/__ui__/api/tokens", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
        body: JSON.stringify({ ...body, token: editToken }),
      });
      closeTokenModal();
      loadTokens();
      if (body.new_token) {
        AegisUI.toast("Token 已更新", "ok");
        await AegisUI.alert({
          title: "Token 已更新",
          message: "客户端的 base_url 需要同步更新为下面的地址。",
          html: AegisUI.copyRow("Base URL", data.base_url),
        });
      }
    } catch (err) {
      errorEl.textContent = err.message;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "保存";
    }
  } else {
    // POST mode (register)
    const body = { upstream_base: upstream, whitelist_key: whitelistArr };
    submitBtn.disabled = true;
    submitBtn.textContent = "注册中…";
    try {
      const data = await fetchJson("/__ui__/api/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
        body: JSON.stringify(body),
      });
      closeTokenModal();
      loadTokens();
      if (data.already_registered) {
        await AegisUI.alert({
          title: "Token 已存在，复用现有映射",
          html: AegisUI.copyRow("Token", data.token) + AegisUI.copyRow("Base URL", data.base_url),
        });
      } else {
        await AegisUI.alert({
          title: "注册成功",
          message: "Base URL 可直接作为 OpenAI 兼容 API 的 base_url 使用，请妥善保存。",
          html: AegisUI.copyRow("Token", data.token) + AegisUI.copyRow("Base URL", data.base_url),
        });
      }
    } catch (err) {
      errorEl.textContent = err.message;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "注册";
    }
  }
}

function bindTokenModal() {
  const addBtn     = document.getElementById("token-add");
  const refreshBtn = document.getElementById("token-refresh");
  const closeBtn   = document.getElementById("modal-close");
  const cancelBtn  = document.getElementById("modal-cancel");
  const submitBtn  = document.getElementById("modal-submit");
  const overlay    = document.getElementById("token-modal");
  const upstream   = document.getElementById("modal-upstream");
  const probeBtn   = document.getElementById("modal-probe");
  const tokensPanel = document.getElementById("tokens");

  if (addBtn)     addBtn.addEventListener("click", openTokenModal);
  if (refreshBtn) refreshBtn.addEventListener("click", loadTokens);
  if (closeBtn)   closeBtn.addEventListener("click", closeTokenModal);
  if (cancelBtn)  cancelBtn.addEventListener("click", closeTokenModal);
  if (submitBtn)  submitBtn.addEventListener("click", submitTokenModal);
  if (probeBtn)   probeBtn.addEventListener("click", probeUpstream);
  if (upstream) {
    upstream.addEventListener("input", () => {
      renderUpstreamFeedback();
      // A probe result belongs to the address that produced it.
      setStatus("modal-probe-status", "");
    });
  }
  bindCopyButtons(tokensPanel);
  if (tokensPanel) {
    tokensPanel.addEventListener("click", (event) => {
      if (event.target.closest('[data-empty-action="token-add"]')) openTokenModal();
    });
  }

  // Close on overlay click
  if (overlay) {
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) closeTokenModal();
    });
    overlay.addEventListener("keydown", (e) => {
      trapModalFocus(overlay, e);
      if (e.key === "Escape") {
        e.preventDefault();
        closeTokenModal();
        return;
      }
      const btn = overlay.querySelector("[data-action='submit-token']");
      if (e.key === "Enter" && !e.shiftKey && btn && !btn.disabled) {
        e.preventDefault();
        submitTokenModal();
      }
    });
  }
}

// ─── Gateway forwarding (baseURL) ────────────
// One rule per client-facing Host in config/gw_forwards.json. Reads and writes
// share the rules/config ETag scheme (resource "forwards"), so two open tabs
// cannot silently overwrite each other's edit.

let forwardState = { items: [], denied: [], globalFilters: {}, gateOpen: false, forwardOn: true };

const FORWARD_FILTER_LABELS = {
  exact_value_redaction: "精确值脱敏",
  redaction: "PII 脱敏",
  restoration: "占位符还原",
  injection_detector: "注入检测",
  privilege_guard: "越权防护",
  anomaly_detector: "异常检测",
  request_sanitizer: "请求净化",
  output_sanitizer: "输出净化",
  post_restore_guard: "还原后二次检查",
  system_prompt_guard: "系统提示词防护",
  untrusted_content_guard: "不可信内容防护",
  tool_call_guard: "工具调用防护",
  rag_poison_guard: "RAG 投毒防护",
};
const FORWARD_BASELINE_FILTERS = ["redaction", "exact_value_redaction"];
const FORWARD_DENIED_REASONS = {
  forward_rule_invalid: "条目非法",
  forward_config_invalid: "配置整体非法",
  forward_rule_disabled: "已停用",
};

// Always https: the console may well be open over http on 127.0.0.1, which says
// nothing about how clients reach the forward domain (the field hint says https).
function forwardBaseUrl(host) {
  return `https://${host}`;
}

// What turning a baseline filter off actually removes. Transport-layer PII
// redaction before the upstream is a mandatory baseline with no switch, so "no
// redaction at all" would overstate it.
function forwardBaselineOffMessage(offNames) {
  const parts = [];
  if (offNames.includes("redaction")) {
    parts.push("管线层 PII 脱敏（占位符替换与还原）不再执行，转发层的强制 PII 清洗仍保留");
  }
  if (offNames.includes("exact_value_redaction")) {
    parts.push("配置的精确值（密钥、口令等）不再替换，原文直达上游");
  }
  return `该域名上：${parts.join("；")}。`;
}

function forwardPosture(item) {
  const mode = item.filters && item.filters.mode;
  if (mode === "custom") {
    return `自定义 ${item.custom_on_count || 0}/${item.filter_total || 13}`;
  }
  return "策略默认";
}

async function loadForwards() {
  const tbody = document.getElementById("forward-tbody");
  const countEl = document.getElementById("forward-count");
  if (!tbody) return;
  showSkeleton(tbody, 6);
  try {
    const data = await fetchJson("/__ui__/api/forwards", { resource: "forwards" });
    forwardState = {
      items: Array.isArray(data.items) ? data.items : [],
      denied: Array.isArray(data.denied) ? data.denied : [],
      globalFilters: data.global_filters || {},
      gateOpen: !!data.public_baseline_off_allowed,
      // Rules can be prepared with the master switch off; say plainly that they do nothing yet.
      forwardOn: data.enable_gateway_forward !== false,
    };
    const disabledAlert = document.getElementById("forward-disabled-alert");
    if (disabledAlert) disabledAlert.classList.toggle("hidden", forwardState.forwardOn);
    if (countEl) {
      const deniedNote = forwardState.denied.length ? `，${forwardState.denied.length} 条非法` : "";
      countEl.textContent = `共 ${forwardState.items.length} 条规则${deniedNote}`;
    }
    if (!forwardState.items.length && !forwardState.denied.length) {
      tbody.innerHTML = emptyStateRow(6, "还没有配置整域名转发。", {
        id: "forward-add",
        label: "新增转发",
      });
      return;
    }
    tbody.innerHTML = "";
    forwardState.items.forEach((item) => tbody.appendChild(forwardRow(item)));
    forwardState.denied.forEach((item) => tbody.appendChild(forwardDeniedRow(item)));
  } catch (err) {
    tbody.innerHTML = errorStateRow(6, err, "转发规则加载失败");
    if (countEl) countEl.textContent = "加载失败";
  }
}

function forwardRow(item) {
  const tr = document.createElement("tr");
  const badges = [];
  if (item.baseline_off) badges.push('<span class="badge badge-error">基线关闭</span>');
  if (item.whitelist_bypass) badges.push('<span class="badge badge-warning">开关不生效</span>');
  let statusBadge = item.status === "enabled"
    ? '<span class="badge badge-success">启用</span>'
    : '<span class="badge badge-muted">停用</span>';
  if (item.status === "enabled" && !forwardState.forwardOn) {
    statusBadge = '<span class="badge badge-muted" title="AEGIS_ENABLE_GATEWAY_FORWARD=false">未生效</span>';
  }
  const exposeBadge = item.expose === "public"
    ? '<span class="badge badge-warning">public</span>'
    : '<span class="badge badge-muted">internal</span>';
  tr.innerHTML = `
    <td>${statusBadge}</td>
    <td><button class="token-code" title="点击复制域名" data-copy="${escapeHtml(item.host)}">${escapeHtml(item.host)}</button></td>
    <td><div class="token-upstream" title="${escapeHtml(item.upstream_base)}">${escapeHtml(item.upstream_base)}</div></td>
    <td>${exposeBadge}</td>
    <td><div class="forward-row-badges"><span>${escapeHtml(forwardPosture(item))}</span>${badges.join("")}</div></td>
    <td class="u-nowrap">
      <button class="btn-sm-ghost" data-probe-host="${escapeHtml(item.host)}">探活</button>
      <button class="btn-edit-sm" data-edit-forward="${escapeHtml(item.host)}">编辑</button>
      <button class="btn-danger-sm" data-del-forward="${escapeHtml(item.host)}">删除</button>
    </td>`;
  tr.querySelector("[data-edit-forward]").addEventListener("click", () => openForwardModal(item));
  tr.querySelector("[data-probe-host]").addEventListener("click", (event) =>
    probeForward(event.currentTarget.dataset.probeHost)
  );
  tr.querySelector("[data-del-forward]").addEventListener("click", () => deleteForward(item.host));
  return tr;
}

function forwardDeniedRow(item) {
  const tr = document.createElement("tr");
  const label = FORWARD_DENIED_REASONS[item.reason] || item.reason || "非法";
  tr.innerHTML = `
    <td><span class="badge badge-error">非法</span></td>
    <td><code>${escapeHtml(item.host)}</code></td>
    <td colspan="3" class="field-note err" title="${escapeHtml(item.detail || "")}">${escapeHtml(label)}：${escapeHtml(item.detail || "")}</td>
    <td class="u-nowrap"><button class="btn-danger-sm" data-del-forward="${escapeHtml(item.host)}">删除</button></td>`;
  tr.querySelector("[data-del-forward]").addEventListener("click", () => deleteForward(item.host));
  return tr;
}

async function deleteForward(host) {
  const ok = await AegisUI.confirm({
    title: "删除转发规则",
    message: "删除后该域名的请求会回落到网关现有路由（不再转发到上游）。",
    detail: host,
    confirmLabel: "删除",
    danger: true,
  });
  if (!ok) return;
  try {
    await fetchJson(`/__ui__/api/forwards/${encodeURIComponent(host)}`, {
      method: "DELETE",
      headers: { "x-aegis-ui-csrf": uiCsrfToken },
      resource: "forwards",
    });
    loadForwards();
  } catch (err) {
    handleWriteError(err, loadForwards, "删除失败");
  }
}

async function probeForward(host) {
  const item = forwardState.items.find((entry) => entry.host === host);
  if (!item) return;
  try {
    const data = await fetchJson("/__ui__/api/forwards/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
      body: JSON.stringify({ upstream_base: item.upstream_base }),
    });
    if (!data.reachable) {
      AegisUI.toast(`${host} 不可达：${data.detail}`, "err");
      return;
    }
    AegisUI.toast(`${host} 已连通（HTTP ${data.status_code}, ${data.elapsed_ms} ms）`, "ok");
  } catch (err) {
    AegisUI.toast(describeWriteError(err, "探活失败"), "err");
  }
}

// The forward upstream is a whole domain, so a /v1 suffix is the one mistake
// worth calling out that the token validator would not.
function forwardUpstreamFeedback(raw) {
  const base = upstreamFeedback(raw);
  if (base.level === "err") return base;
  const path = String(raw || "").trim().replace(/\/+$/, "").replace(/^https?:\/\/[^/]+/i, "");
  if (path === "/v1" || path.endsWith("/v1")) {
    return { level: "warn", text: "转发的是整个域名，上游地址不要带 /v1" };
  }
  return base;
}

function renderForwardUpstreamFeedback() {
  const note = document.getElementById("forward-upstream-note");
  const probe = document.getElementById("forward-probe");
  if (!note) return { level: "", text: "" };
  const feedback = forwardUpstreamFeedback(document.getElementById("forward-upstream").value);
  note.textContent = feedback.text;
  note.className = `field-note ${feedback.level}`;
  if (probe) probe.disabled = feedback.level === "err" || feedback.level === "";
  return feedback;
}

function forwardModeValue() {
  const checked = document.querySelector('input[name="forward-mode"]:checked');
  return checked ? checked.value : "policy";
}

function setForwardMode(mode) {
  document.querySelectorAll('input[name="forward-mode"]').forEach((el) => {
    el.checked = el.value === mode;
  });
  const custom = document.getElementById("forward-custom");
  if (custom) custom.classList.toggle("hidden", mode !== "custom");
}

function currentForwardFilters() {
  const custom = {};
  document.querySelectorAll("#forward-filter-list select").forEach((sel) => {
    if (sel.value === "on") custom[sel.dataset.filter] = true;
    else if (sel.value === "off") custom[sel.dataset.filter] = false;
  });
  return custom;
}

function renderForwardFilters(custom) {
  const list = document.getElementById("forward-filter-list");
  if (!list) return;
  const selected = custom || {};
  const expose = document.getElementById("forward-expose").value;
  const gateBlocked = expose === "public" && !forwardState.gateOpen;
  list.innerHTML = "";
  Object.keys(forwardState.globalFilters)
    .sort()
    .forEach((name) => {
      const globalOn = forwardState.globalFilters[name];
      // The gate only forbids turning a baseline filter *off*. An explicit "on"
      // (re-enabling redaction the global flag turned off) must survive an edit,
      // so only the "off" choice is locked, never the whole select.
      const offLocked = gateBlocked && FORWARD_BASELINE_FILTERS.includes(name);
      let value = selected[name] === true ? "on" : selected[name] === false ? "off" : "";
      if (offLocked && value === "off") value = "";
      const row = document.createElement("div");
      row.className = "forward-filter-item";
      row.innerHTML = `
        <label for="ff-${escapeHtml(name)}">${escapeHtml(FORWARD_FILTER_LABELS[name] || name)}</label>
        <span class="forward-filter-state">全局:${globalOn ? "开" : "关"}</span>
        <select id="ff-${escapeHtml(name)}" data-filter="${escapeHtml(name)}">
          <option value="">跟随策略</option>
          <option value="on" ${value === "on" ? "selected" : ""}>开</option>
          <option value="off" ${value === "off" ? "selected" : ""} ${offLocked ? "disabled" : ""}>关</option>
        </select>`;
      if (offLocked) {
        row.title = "public 规则在 AEGIS_FORWARD_ALLOW_PUBLIC_BASELINE_OFF 未开启时不能关闭基线脱敏（可以显式开启）";
      }
      row.querySelector("select").addEventListener("change", updateForwardBaselineWarning);
      list.appendChild(row);
    });
  updateForwardBaselineWarning();
}

function updateForwardBaselineWarning() {
  const warning = document.getElementById("forward-baseline-warning");
  if (!warning) return;
  const filterList = document.getElementById("forward-filter-list");
  const off = filterList
    ? Array.from(filterList.querySelectorAll("select"))
        .filter((sel) => FORWARD_BASELINE_FILTERS.includes(sel.dataset.filter) && sel.value === "off")
        .map((sel) => sel.dataset.filter)
    : [];
  if (forwardModeValue() === "custom" && off.length) {
    warning.textContent = `已关闭基线脱敏。${forwardBaselineOffMessage(off)}`;
    warning.classList.remove("hidden");
  } else {
    warning.classList.add("hidden");
  }
}

function updateForwardBaseUrl() {
  const host = document.getElementById("forward-host").value.trim();
  const node = document.getElementById("forward-baseurl");
  if (node) node.textContent = host ? forwardBaseUrl(host) : "—";
}

function openForwardModal(item) {
  const modal = document.getElementById("forward-modal");
  if (!modal) return;
  document.getElementById("forward-modal-original").value = item ? item.host : "";
  document.getElementById("forward-modal-title").textContent = item ? "编辑转发规则" : "新增转发规则";
  document.getElementById("forward-host").value = item ? item.host : "";
  document.getElementById("forward-upstream").value = item ? item.upstream_base : "";
  document.getElementById("forward-note").value = item ? item.note || "" : "";
  document.getElementById("forward-enabled").checked = item ? !!item.enabled : true;
  document.getElementById("forward-expose").value = item ? item.expose || "internal" : "internal";
  const mode = item && item.filters ? item.filters.mode || "policy" : "policy";
  setForwardMode(mode);
  renderForwardFilters(item && item.filters ? item.filters.custom || {} : {});
  document.getElementById("forward-modal-error").textContent = "";
  setStatus("forward-probe-status", "");
  renderForwardUpstreamFeedback();
  updateForwardBaseUrl();
  openModal(modal, document.getElementById("forward-host"));
}

function closeForwardModal() {
  closeModal(document.getElementById("forward-modal"));
}

async function probeForwardModal() {
  const feedback = renderForwardUpstreamFeedback();
  if (feedback.level === "err" || !feedback.level) {
    setStatus("forward-probe-status", "请先填写有效的上游地址", true);
    return;
  }
  const button = document.getElementById("forward-probe");
  const upstream = document.getElementById("forward-upstream").value.trim();
  button.disabled = true;
  setStatus("forward-probe-status", "测试中…");
  try {
    const data = await fetchJson("/__ui__/api/forwards/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
      body: JSON.stringify({ upstream_base: upstream }),
    });
    if (!data.reachable) {
      setStatus("forward-probe-status", `不可达：${data.detail}`, true);
      return;
    }
    const auth = data.status_code === 401 || data.status_code === 403;
    setStatus(
      "forward-probe-status",
      `已连通，返回 HTTP ${data.status_code}（${data.elapsed_ms} ms）` + (auth ? " — 需要鉴权，属正常" : ""),
      auth ? "warn" : "ok"
    );
  } catch (err) {
    setStatus("forward-probe-status", describeWriteError(err, "测试失败"), true);
  } finally {
    button.disabled = false;
  }
}

async function submitForwardModal() {
  const errorEl = document.getElementById("forward-modal-error");
  errorEl.textContent = "";
  const original = document.getElementById("forward-modal-original").value.trim();
  const host = document.getElementById("forward-host").value.trim().toLowerCase();
  const upstream = document.getElementById("forward-upstream").value.trim();
  if (!host) {
    errorEl.textContent = "请填写网关域名";
    return;
  }
  if (!upstream) {
    errorEl.textContent = "请填写上游地址";
    return;
  }
  const feedback = forwardUpstreamFeedback(upstream);
  if (feedback.level === "err") {
    errorEl.textContent = feedback.text;
    return;
  }
  const mode = forwardModeValue();
  const filters = { mode };
  let baselineOffNames = [];
  if (mode === "custom") {
    const custom = currentForwardFilters();
    baselineOffNames = FORWARD_BASELINE_FILTERS.filter((name) => custom[name] === false);
    filters.custom = custom;
  }
  if (baselineOffNames.length) {
    const ok = await AegisUI.confirm({
      title: "确认关闭基线脱敏",
      message: forwardBaselineOffMessage(baselineOffNames),
      detail: host,
      confirmLabel: "确认关闭",
      danger: true,
    });
    if (!ok) return;
  }
  const body = {
    host,
    enabled: document.getElementById("forward-enabled").checked,
    upstream_base: upstream,
    note: document.getElementById("forward-note").value.trim(),
    expose: document.getElementById("forward-expose").value,
    filters,
  };
  const submitBtn = document.getElementById("forward-modal-submit");
  submitBtn.disabled = true;
  try {
    if (original) {
      await fetchJson(`/__ui__/api/forwards/${encodeURIComponent(original)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
        body: JSON.stringify(body),
        resource: "forwards",
      });
    } else {
      await fetchJson("/__ui__/api/forwards", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
        body: JSON.stringify(body),
        resource: "forwards",
      });
    }
    closeForwardModal();
    loadForwards();
  } catch (err) {
    errorEl.textContent = err.message;
  } finally {
    submitBtn.disabled = false;
  }
}

function bindForwardModal() {
  const addBtn = document.getElementById("forward-add");
  const refreshBtn = document.getElementById("forward-refresh");
  const modal = document.getElementById("forward-modal");
  const panel = document.getElementById("forwards");

  if (addBtn) addBtn.addEventListener("click", () => openForwardModal(null));
  if (refreshBtn) refreshBtn.addEventListener("click", loadForwards);
  if (panel) {
    panel.addEventListener("click", (event) => {
      if (event.target.closest('[data-empty-action="forward-add"]')) openForwardModal(null);
    });
    bindCopyButtons(panel);
  }
  if (!modal) return;

  document.getElementById("forward-modal-close").addEventListener("click", closeForwardModal);
  document.getElementById("forward-modal-cancel").addEventListener("click", closeForwardModal);
  document.getElementById("forward-modal-submit").addEventListener("click", submitForwardModal);
  document.getElementById("forward-probe").addEventListener("click", probeForwardModal);
  document.getElementById("forward-copy").addEventListener("click", async () => {
    const value = document.getElementById("forward-baseurl").textContent || "";
    try {
      await navigator.clipboard.writeText(value);
      AegisUI.toast("baseURL 已复制", "ok");
    } catch (_error) {
      AegisUI.toast("浏览器拒绝了剪贴板访问，请手动复制", "warn");
    }
  });
  document.getElementById("forward-host").addEventListener("input", updateForwardBaseUrl);
  document.getElementById("forward-upstream").addEventListener("input", () => {
    renderForwardUpstreamFeedback();
    setStatus("forward-probe-status", "");
  });
  document.getElementById("forward-expose").addEventListener("change", () =>
    renderForwardFilters(currentForwardFilters())
  );
  document.querySelectorAll('input[name="forward-mode"]').forEach((el) =>
    el.addEventListener("change", () => {
      setForwardMode(forwardModeValue());
      renderForwardFilters(currentForwardFilters());
    })
  );
  modal.addEventListener("click", (event) => {
    if (event.target === modal) closeForwardModal();
  });
  modal.addEventListener("keydown", (event) => {
    trapModalFocus(modal, event);
    if (event.key === "Escape") {
      event.preventDefault();
      closeForwardModal();
    }
  });
}

// ─── Exact Value Redaction ─────────────────────

async function loadRedactValues() {
  const tbody = document.getElementById("redact-tbody");
  const countEl = document.getElementById("redact-count");
  if (!tbody) return;
  showSkeleton(tbody, 4);
  try {
    const data = await fetchJson("/__ui__/api/redact_values", { resource: "redact_values" });
    const items = Array.isArray(data.items) ? data.items : [];
    // An unreadable file arrives as an empty list too. Showing it as "nothing
    // configured yet" — with an add button — is what invited the overwrite: the
    // save behind that button replaces the values still sitting on disk.
    if (data.degraded) {
      if (countEl) countEl.textContent = "不可用";
      tbody.innerHTML =
        `<tr><td colspan="4" class="token-table-empty error-state">` +
        `${escapeHtml(data.degraded_detail || "精确值文件当前无法读取，已停止生效。")}` +
        `</td></tr>`;
      return;
    }
    if (countEl) countEl.textContent = `共 ${items.length} 条`;
    if (!items.length) {
      tbody.innerHTML = emptyStateRow(4, "还没有配置精确值脱敏。", {
        id: "redact-add",
        label: "添加值",
      });
      return;
    }
    tbody.innerHTML = "";
    items.forEach((item, idx) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${idx}</td>
        <td><code class="u-code-md">${escapeHtml(item.masked)}</code></td>
        <td>${item.length}</td>
        <td>
          <button class="btn-danger-sm" data-del-redact="${idx}">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="3,6 5,6 21,6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
              <path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4h6v2"/>
            </svg>
            删除
          </button>
        </td>`;
      tr.querySelector(".btn-danger-sm").addEventListener("click", async () => {
        const ok = await AegisUI.confirm({
          title: "删除精确值脱敏",
          message: `确认删除第 ${idx} 条？该值将不再从请求与响应中被替换。`,
          confirmLabel: "删除",
          danger: true,
        });
        if (!ok) return;
        try {
          await fetchJson(`/__ui__/api/redact_values/${idx}`, {
            method: "DELETE",
            resource: "redact_values",
            headers: { "x-aegis-ui-csrf": uiCsrfToken },
          });
          loadRedactValues();
        } catch (err) {
          handleWriteError(err, loadRedactValues, "删除失败");
        }
      });
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = errorStateRow(4, err, "精确值列表加载失败");
    if (countEl) countEl.textContent = "加载失败";
  }
}

function openRedactModal() {
  const modal = document.getElementById("redact-modal");
  if (!modal) return;
  document.getElementById("redact-modal-value").value = "";
  document.getElementById("redact-modal-error").textContent = "";
  openModal(modal, document.getElementById("redact-modal-value"));
}

function closeRedactModal() {
  closeModal(document.getElementById("redact-modal"));
}

async function submitRedactModal() {
  const value = document.getElementById("redact-modal-value").value.trim();
  const errEl = document.getElementById("redact-modal-error");
  errEl.textContent = "";
  if (!value) { errEl.textContent = "请输入敏感值"; return; }
  if (value.length < 10) { errEl.textContent = "至少 10 个字符"; return; }
  const submitBtn = document.getElementById("redact-modal-submit");
  submitBtn.disabled = true;
  submitBtn.textContent = "添加中…";
  try {
    await fetchJson("/__ui__/api/redact_values", {
      method: "POST",
      resource: "redact_values",
      headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
      body: JSON.stringify({ value }),
    });
    closeRedactModal();
    AegisUI.toast("已添加，该值将从请求与响应中被替换", "ok");
    loadRedactValues();
  } catch (err) {
    if (err.conflict) {
      closeRedactModal();
      handleWriteError(err, loadRedactValues, "添加失败");
      return;
    }
    errEl.textContent = err.message;
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "添加";
  }
}

function bindRedactUI() {
  const addBtn = document.getElementById("redact-add");
  const refreshBtn = document.getElementById("redact-refresh");
  const panel = document.getElementById("redact-values");
  if (addBtn) addBtn.addEventListener("click", openRedactModal);
  if (refreshBtn) refreshBtn.addEventListener("click", loadRedactValues);
  if (panel) {
    panel.addEventListener("click", (event) => {
      if (event.target.closest('[data-empty-action="redact-add"]')) openRedactModal();
    });
  }

  const closeBtn = document.getElementById("redact-modal-close");
  const cancelBtn = document.getElementById("redact-modal-cancel");
  const submitBtn = document.getElementById("redact-modal-submit");
  const modal = document.getElementById("redact-modal");
  if (closeBtn) closeBtn.addEventListener("click", closeRedactModal);
  if (cancelBtn) cancelBtn.addEventListener("click", closeRedactModal);
  if (submitBtn) submitBtn.addEventListener("click", submitRedactModal);
  if (modal) {
    modal.addEventListener("click", (e) => { if (e.target === modal) closeRedactModal(); });
    modal.addEventListener("keydown", (e) => {
      trapModalFocus(modal, e);
      if (e.key === "Escape") {
        e.preventDefault();
        closeRedactModal();
      }
      if (e.key === "Enter" && !e.shiftKey && submitBtn && !submitBtn.disabled) {
        e.preventDefault();
        submitRedactModal();
      }
    });
  }
}

bindRedactUI();

// ─── Key Management ───────────────────────────

async function loadKeys() {
  try {
    const data = await fetchJson("/__ui__/api/keys");
    const items = Array.isArray(data.items) ? data.items : [];
    items.forEach((item) => {
      const statusEl = document.getElementById(`key-status-${item.type}`);
      if (statusEl) {
        statusEl.textContent = item.exists ? "✓ 已生成" : "✗ 未找到";
        statusEl.style.color = item.exists ? "var(--success)" : "var(--error)";
      }
    });
  } catch (_err) {}
}

function keyLabel(keyType, rotated = false) {
  const labels = {
    gateway: "网关密钥",
    proxy_token: "代理令牌",
    fernet: "Fernet 加密密钥",
  };
  const base = labels[keyType] || keyType;
  return rotated ? `${base}（已轮换）` : base;
}

function formatKeySummary(data, {rotated = false} = {}) {
  const lines = [];
  if (rotated) {
    lines.push("已完成轮换。UI 不回显明文密钥，请使用下面的掩码和指纹核对服务器上的新值。");
  }
  if (data && data.masked_value) {
    lines.push(`掩码: ${data.masked_value}`);
  }
  if (data && data.key_fingerprint) {
    lines.push(`指纹: ${data.key_fingerprint}`);
  }
  if (!lines.length) {
    lines.push("无可显示的密钥摘要。");
  }
  return lines.join("\n");
}

function showKeyModal(keyType, data, {rotated = false} = {}) {
  const modal = document.getElementById("key-modal");
  const titleEl = document.getElementById("key-modal-title");
  const valueEl = document.getElementById("key-modal-value");
  if (!modal) return;
  if (titleEl) titleEl.textContent = keyLabel(keyType, rotated);
  if (valueEl) valueEl.textContent = formatKeySummary(data, {rotated});
  openModal(modal, document.getElementById("key-modal-copy"));
}

async function viewKey(keyType) {
  try {
    const data = await fetchJson(`/__ui__/api/keys/${encodeURIComponent(keyType)}`);
    showKeyModal(keyType, data);
  } catch (err) {
    AegisUI.toast(describeWriteError(err, "查看失败"), "err");
  }
}

async function rotateKey(keyType) {
  const warnings = {
    fernet: "⚠️ 更换 Fernet 密钥后，历史脱敏映射将永久无法解密（可能影响上下文还原）。\n\n确认更换？",
    gateway: "更换网关密钥后，已注册的 Token 路由仍有效，但旧的 AEGIS_GATEWAY_KEY 将失效，需更新客户端配置。\n\n确认更换？",
    proxy_token: "更换后，网关进程会在密钥文件写成功时立即改用新令牌。Caddy 只在启动时读取令牌，它转发的请求要等 Caddy 重载后才会带上新令牌。\n\n确认更换？",
  };
  const ok = await AegisUI.confirm({
    title: "更换密钥",
    message: warnings[keyType] || "确认更换密钥？",
    confirmLabel: "更换密钥",
    danger: true,
    requireText: keyType,
  });
  if (!ok) return;
  try {
    const data = await fetchJson(`/__ui__/api/keys/${encodeURIComponent(keyType)}/rotate`, {
      method: "POST",
      headers: {"x-aegis-ui-csrf": uiCsrfToken},
    });
    // Gateway key rotation invalidates the old session; server re-issues a new
    // session cookie and returns a fresh CSRF token — update it immediately so
    // subsequent requests (including loadKeys on modal close) don't get 401.
    if (data.csrf_token) uiCsrfToken = data.csrf_token;
    const detail = await fetchJson(`/__ui__/api/keys/${encodeURIComponent(keyType)}`);
    showKeyModal(keyType, detail, {rotated: true});
  } catch (err) {
    AegisUI.toast(describeWriteError(err, "更换失败"), "err");
  }
}

function bindKeysUI() {
  document.querySelectorAll("[data-key-view]").forEach((btn) => {
    btn.addEventListener("click", () => viewKey(btn.dataset.keyView));
  });
  document.querySelectorAll("[data-key-rotate]").forEach((btn) => {
    btn.addEventListener("click", () => rotateKey(btn.dataset.keyRotate));
  });
  const closeBtn = document.getElementById("key-modal-close");
  const cancelBtn = document.getElementById("key-modal-cancel");
  const copyBtn = document.getElementById("key-modal-copy");
  const modal = document.getElementById("key-modal");
  function closeKeyModal() { if (modal) { closeModal(modal); loadKeys(); } }
  if (closeBtn) closeBtn.addEventListener("click", closeKeyModal);
  if (cancelBtn) cancelBtn.addEventListener("click", closeKeyModal);
  if (copyBtn) copyBtn.addEventListener("click", () => {
    const val = document.getElementById("key-modal-value").textContent;
    navigator.clipboard.writeText(val).then(() => {
      copyBtn.textContent = "已复制!";
      setTimeout(() => { copyBtn.textContent = "复制"; }, 1500);
    }).catch(() => {});
  });
  if (modal) {
    modal.addEventListener("click", (e) => { if (e.target === modal) closeKeyModal(); });
    modal.addEventListener("keydown", (e) => {
      trapModalFocus(modal, e);
      if (e.key === "Escape") {
        e.preventDefault();
        closeKeyModal();
      }
    });
  }
}

// ─── Docker Compose Editor ────────────────────

var currentComposeFile = "";

async function loadComposeList() {
  var selector = document.getElementById("compose-selector");
  if (!selector) return;
  selector.innerHTML = "";
  try {
    var data = await fetchJson("/__ui__/api/compose");
    var items = Array.isArray(data.items) ? data.items : [];
    if (!items.length) {
      selector.innerHTML = '<span class="compose-empty">未找到 Compose 文件</span>';
      return;
    }
    items.forEach(function(item) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "compose-file-btn" + (item.filename === currentComposeFile ? " active" : "");
      btn.textContent = item.filename + (item.exists ? "" : " (不存在)");
      btn.addEventListener("click", function() {
        currentComposeFile = item.filename;
        selector.querySelectorAll(".compose-file-btn").forEach(function(b) { b.classList.remove("active"); });
        btn.classList.add("active");
        loadComposeContent(item.filename, item.exists);
      });
      selector.appendChild(btn);
    });
    // The list already knows which files are missing; fetching one of those
    // anyway just turned a known-absent file into a 404 and an error message.
    var current = items.find(function(item) { return item.filename === currentComposeFile; });
    if (!current && items.length) {
      current = items[0];
      currentComposeFile = current.filename;
      selector.querySelector(".compose-file-btn").classList.add("active");
    }
    if (current) loadComposeContent(current.filename, current.exists);
  } catch (err) {
    selector.innerHTML = '<span class="compose-error">' + escapeHtml(describeWriteError(err, "Compose 列表加载失败")) + '</span>';
  }
}

async function loadComposeContent(filename, exists) {
  var editor = document.getElementById("compose-editor");
  if (!editor) return;
  if (exists === false) {
    editor.value = "";
    editor.placeholder = filename + " 还不存在。在这里写入内容并保存即可创建它。";
    setStatus("compose-save-status", filename + " 尚未创建", "warn");
    return;
  }
  editor.value = "加载中…";
  try {
    var data = await fetchJson("/__ui__/api/compose/" + encodeURIComponent(filename), { resource: "compose" });
    editor.value = data.content || "";
    setStatus("compose-save-status", "");
  } catch (err) {
    editor.value = "";
    setStatus("compose-save-status", describeWriteError(err, "加载失败"), true);
  }
}

function bindComposeUI() {
  var saveBtn = document.getElementById("save-compose");
  if (saveBtn) saveBtn.addEventListener("click", async function() {
    if (!currentComposeFile) return;
    var editor = document.getElementById("compose-editor");
    setStatus("compose-save-status", "保存中…");
    try {
      await fetchJson("/__ui__/api/compose/" + encodeURIComponent(currentComposeFile), {
        method: "PUT",
        resource: "compose",
        headers: { "Content-Type": "application/json", "x-aegis-ui-csrf": uiCsrfToken },
        body: JSON.stringify({ content: editor.value }),
      });
      setStatus("compose-save-status", "已保存");
      AegisUI.toast("Compose 文件已保存", "ok");
    } catch (err) {
      setStatus("compose-save-status", describeWriteError(err, "保存失败"), true);
      handleWriteError(err, function () { loadComposeContent(currentComposeFile, true); }, "保存失败");
    }
  });
}

// ─── Restart ──────────────────────────────────

function bindRestartButton() {
  var btn = document.getElementById("restart-button");
  if (!btn) return;
  btn.addEventListener("click", async function() {
    const ok = await AegisUI.confirm({
      title: "重启网关",
      message: "网关将在约 1.5 秒后收到 SIGTERM，期间正在处理的请求会中断。",
      confirmLabel: "重启",
      danger: true,
    });
    if (!ok) return;
    // Writing to btn.textContent used to wipe the icon along with the label and
    // never put either back, so a failed restart left the header stuck on
    // "重启中…" until a reload.
    var label = document.getElementById("restart-label");
    btn.disabled = true;
    if (label) label.textContent = "重启中…";
    try {
      await fetchJson("/__ui__/api/restart", {
        method: "POST",
        headers: { "x-aegis-ui-csrf": uiCsrfToken },
      });
      updateHeaderStatus("restarting");
      setTimeout(function() { window.location.reload(); }, 3000);
    } catch (err) {
      AegisUI.toast(describeWriteError(err, "重启失败"), "err");
      if (label) label.textContent = "重启";
      btn.disabled = false;
    }
  });
}


