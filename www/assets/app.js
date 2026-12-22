function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Link targets this viewer will turn into anchors. Anything else — most of all a
// `javascript:` URL — is left as the literal text the author wrote.
const DOC_LINK_ALLOWED = /^(?:https?:\/\/[^\s<>"']+|#[\w-]*|[\w./-]+\.md(?:#[\w-]*)?)$/i;

function renderDocLink(whole, label, href) {
  // escapeHtml already ran over the raw line, so & is &amp; here.
  const target = href.replace(/&amp;/g, "&");
  if (!DOC_LINK_ALLOWED.test(target)) return whole;
  if (/^https?:\/\//i.test(target)) {
    return `<a href="${escapeHtml(target)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
  }
  const docId = target.split("#")[0];
  // A bare #anchor has no counterpart in this single-pane viewer.
  if (!docId) return label;
  return `<button type="button" class="doc-inline-link" data-doc-link="${escapeHtml(docId)}">${label}</button>`;
}

function renderInline(text) {
  return escapeHtml(text)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\[([^\]\n]+)\]\(([^)\s]+)\)/g, renderDocLink);
}

function isTableSeparatorRow(line) {
  return /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/.test(line)
    || /^\s*\|\s*:?-{3,}:?\s*\|\s*$/.test(line);
}

function splitTableRow(line) {
  return line
    .replace(/^\s*\|/, "")
    .replace(/\|\s*$/, "")
    .split("|")
    .map((cell) => cell.trim());
}

function renderMarkdown(markdown) {
  const lines = String(markdown || "").replace(/\r\n/g, "\n").split("\n");
  const chunks = [];
  let inCode = false;
  let codeLines = [];
  let listType = null;
  let paragraph = [];
  let tableLines = [];

  function flushParagraph() {
    if (!paragraph.length) return;
    chunks.push(`<p>${renderInline(paragraph.join(" "))}</p>`);
    paragraph = [];
  }

  function flushList() {
    if (!listType) return;
    chunks.push(`</${listType}>`);
    listType = null;
  }

  function flushCode() {
    if (!inCode) return;
    chunks.push(`<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
    inCode = false;
    codeLines = [];
  }

  // README.md and README_zh.md are mostly tables. Without this they came out as
  // one run-on paragraph of pipes, which is what the docs panel showed by
  // default. A run of pipe lines is only a table when a separator row follows
  // the header; anything else falls back to paragraphs.
  function flushTable() {
    if (!tableLines.length) return;
    const rows = tableLines;
    tableLines = [];
    if (rows.length < 2 || !isTableSeparatorRow(rows[1])) {
      rows.forEach((line) => chunks.push(`<p>${renderInline(line)}</p>`));
      return;
    }
    const header = splitTableRow(rows[0]);
    const body = rows.slice(2).filter((line) => !isTableSeparatorRow(line)).map(splitTableRow);
    chunks.push(
      '<div class="markdown-table-wrap"><table class="markdown-table"><thead><tr>' +
        header.map((cell) => `<th scope="col">${renderInline(cell)}</th>`).join("") +
        "</tr></thead><tbody>" +
        body
          .map((cells) => `<tr>${cells.map((cell) => `<td>${renderInline(cell)}</td>`).join("")}</tr>`)
          .join("") +
        "</tbody></table></div>"
    );
  }

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (line.startsWith("```")) {
      flushParagraph();
      flushList();
      flushTable();
      if (inCode) flushCode();
      else inCode = true;
      continue;
    }
    if (inCode) {
      codeLines.push(rawLine);
      continue;
    }
    if (!line.trim()) {
      flushParagraph();
      flushList();
      flushTable();
      continue;
    }
    if (line.trimStart().startsWith("|")) {
      flushParagraph();
      flushList();
      tableLines.push(line);
      continue;
    }
    flushTable();
    const heading = line.match(/^(#{1,3})\s+(.*)$/);
    if (heading) {
      flushParagraph();
      flushList();
      const level = heading[1].length;
      chunks.push(`<h${level}>${renderInline(heading[2])}</h${level}>`);
      continue;
    }
    const bullet = line.match(/^[-*]\s+(.*)$/);
    if (bullet) {
      flushParagraph();
      if (listType !== "ul") {
        flushList();
        listType = "ul";
        chunks.push("<ul>");
      }
      chunks.push(`<li>${renderInline(bullet[1])}</li>`);
      continue;
    }
    const ordered = line.match(/^\d+\.\s+(.*)$/);
    if (ordered) {
      flushParagraph();
      if (listType !== "ol") {
        flushList();
        listType = "ol";
        chunks.push("<ol>");
      }
      chunks.push(`<li>${renderInline(ordered[1])}</li>`);
      continue;
    }
    flushList();
    paragraph.push(line.trim());
  }

  flushParagraph();
  flushList();
  flushTable();
  flushCode();
  return chunks.join("\n") || '<p class="empty-note">暂无内容。</p>';
}

let uiCsrfToken = "";
let configState = [];

// `resource` names the logical thing being read or written ("rules", "config"…).
// Reads remember its ETag; writes send it back as If-Match so a save from a
// stale tab is rejected instead of silently overwriting someone else's edit.
async function fetchJson(url, options = {}) {
  const { resource, ...init } = options;
  const method = (init.method || "GET").toUpperCase();
  const isWrite = method !== "GET" && method !== "HEAD";
  if (resource && isWrite) {
    const known = AegisUI.etags.get(resource);
    if (known) init.headers = { ...(init.headers || {}), "If-Match": known };
  }

  const response = await fetch(url, {
    cache: "no-store",
    credentials: "same-origin",
    ...init,
  });
  if (response.status === 401) {
    window.location.href = "/__ui__/login";
    throw new Error("unauthorized");
  }
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    let conflict = false;
    let code = "";
    let payload = null;
    try {
      const data = await response.json();
      payload = data;
      code = data.error || data.status || "";
      conflict = response.status === 409 && (
        data.error === "etag_mismatch" || data.status === "source_conflict"
      );
      if (data.detail) message = data.detail;
      else if (data.error) message = data.error;
      if (data.status === "degraded" && data.transaction_id) {
        message = `${message}（transaction_id=${data.transaction_id}）`;
      }
    } catch (_error) {
      // noop
    }
    const error = new Error(message);
    error.status = response.status;
    error.conflict = conflict;
    error.code = code;
    error.payload = payload;
    throw error;
  }
  if (resource) {
    const tag = response.headers.get("ETag");
    // Only a 2xx reaches here — a rejected write already threw above, so it can
    // never refresh the validator and sneak through on retry. A *successful*
    // write must refresh it: the response carries the post-write ETag, and
    // without adopting it the next save from this same view would send the
    // pre-write validator and be rejected as a phantom conflict.
    if (tag) AegisUI.etags.set(resource, tag);
  }
  return response.json();
}

// One place decides what a failed write says. The raw server message is fine for
// a validation error the user can act on, but the transport-level ones used to
// surface as "HTTP 403" or the English "missing or invalid csrf token", neither
// of which tells anyone what to do next.
function describeWriteError(error, prefix) {
  if (error.conflict) {
    return `${prefix}：该内容已被其他会话修改，已为你重新加载最新版本，请确认后重新提交`;
  }
  if (error.status === 403) {
    return `${prefix}：登录会话已失效，请刷新页面后重试`;
  }
  if (error.status === 429) {
    return `${prefix}：操作过于频繁，请稍后再试`;
  }
  if (error.status >= 500) {
    return `${prefix}：服务端写入失败（${error.message}），请检查 config/ 目录权限与磁盘空间`;
  }
  return `${prefix}：${error.message}`;
}

// A conflict is not a failure the user caused; tell them what happened and
// reload the affected view so their next attempt starts from current state.
function handleWriteError(error, reload, prefix) {
  const level = error.conflict ? "warn" : "err";
  AegisUI.toast(describeWriteError(error, prefix), level, error.conflict ? { timeout: 8000 } : undefined);
  if (error.conflict && typeof reload === "function") reload();
}

// ─── Loading and empty states ──────────────────
// Tables used to show a single "加载中…" line and empty tables a dead sentence.
// Skeleton rows keep the layout from jumping, and an empty state that carries
// its own action removes the "so where is that button" step.

function skeletonRows(columns, rows = 3) {
  const cells = `<td><span class="skeleton-bar"></span></td>`.repeat(columns);
  return `<tr class="skeleton-row" aria-hidden="true">${cells}</tr>`.repeat(rows);
}

function showSkeleton(tbody, columns, rows = 3) {
  if (!tbody) return;
  tbody.innerHTML = skeletonRows(columns, rows);
}

function emptyStateRow(columns, message, action) {
  const button = action
    ? `<button type="button" class="btn-sm" data-empty-action="${escapeHtml(action.id)}">${escapeHtml(action.label)}</button>`
    : "";
  return (
    `<tr><td colspan="${columns}" class="token-table-empty">` +
    `<span class="empty-state"><span>${escapeHtml(message)}</span>${button}</span>` +
    `</td></tr>`
  );
}

function errorStateRow(columns, error, prefix) {
  return (
    `<tr><td colspan="${columns}" class="token-table-empty error-state">` +
    escapeHtml(describeWriteError(error, prefix)) +
    `</td></tr>`
  );
}

// `level` accepts the legacy boolean (true = error) or "ok" | "warn" | "err".
function setStatus(id, message, level = false) {
  const node = document.getElementById(id);
  if (!node) return;
  const kind = level === true ? "err" : level === false ? (message ? "ok" : "") : String(level);
  const isError = kind === "err";
  node.textContent = message;
  node.className = "status-note " + kind;
  // Auto-clear success messages after 4 seconds
  if (kind === "ok" && message) {
    clearTimeout(node._clearTimer);
    node._clearTimer = setTimeout(() => {
      node.textContent = "";
      node.className = "status-note";
    }, 4000);
  }
}

function updateHeaderStatus(status) {
  const dot = document.getElementById("header-status-dot");
  const label = document.getElementById("status-text");
  if (dot) {
    dot.className = "status-dot " + (status === "running" ? "online" : status ? "error" : "");
  }
  if (label) {
    label.textContent = status === "running" ? "运行中" : (status || "未知");
  }
}

function setActiveNav(hash) {
  document.querySelectorAll(".nav-item").forEach((link) => {
    const active = link.getAttribute("href") === hash;
    link.classList.toggle("active", active);
    // Colour alone does not tell a screen reader which section is showing.
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}

function initScrollSpy() {
  function onScroll() {
    const sections = document.querySelectorAll("main section[id]");
    if (!sections.length) return;
    const offset = 80;
    let current = sections[0].id;
    sections.forEach((section) => {
      if (section.getBoundingClientRect().top <= offset) {
        current = section.id;
      }
    });
    setActiveNav(`#${current}`);
  }

  if (!initScrollSpy._bound) {
    window.addEventListener("scroll", onScroll, { passive: true });
    initScrollSpy._bound = true;
  }
  initScrollSpy._onScroll = onScroll;
  onScroll();
}

function setActiveDoc(docId) {
  document.querySelectorAll(".doc-link").forEach((button) => {
    button.classList.toggle("active", button.dataset.docId === docId);
  });
}

async function loadDoc(docId) {
  const data = await fetchJson(`/__ui__/api/docs/${encodeURIComponent(docId)}`);
  document.getElementById("doc-title").textContent = data.title || data.id;
  document.getElementById("doc-path").textContent = data.path || data.id;
  document.getElementById("doc-content").innerHTML = renderMarkdown(data.content);
  setActiveDoc(docId);
}

// The catalogue leads with the English README, which is the last thing a
// first-time reader of this console needs; the Web UI quickstart is.
const PREFERRED_FIRST_DOC = "WEBUI-QUICKSTART.md";

async function loadDocs() {
  const container = document.getElementById("docs-list");
  container.innerHTML = "";
  const data = await fetchJson("/__ui__/api/docs");
  const items = Array.isArray(data.items) ? data.items : [];
  if (!items.length) {
    document.getElementById("doc-content").innerHTML = '<p class="empty-note">没有找到可展示的文档。</p>';
    return;
  }
  items.forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "doc-link";
    button.dataset.docId = item.id;
    button.textContent = item.title || item.id;
    button.addEventListener("click", () => loadDoc(item.id).catch(showDocError));
    container.appendChild(button);
  });
  const first = items.find((item) => item.id === PREFERRED_FIRST_DOC) || items[0];
  await loadDoc(first.id);
}

// Relative links inside a rendered document switch the viewer instead of
// navigating away from the console.
function bindDocLinks() {
  const viewer = document.getElementById("doc-content");
  if (!viewer) return;
  viewer.addEventListener("click", (event) => {
    const link = event.target.closest("[data-doc-link]");
    if (!link) return;
    event.preventDefault();
    loadDoc(link.dataset.docLink).catch(showDocError);
    document.getElementById("docs").scrollIntoView({ block: "start" });
  });
}

function showDocError(error) {
  document.getElementById("doc-content").innerHTML = `<p class="error-note">文档加载失败: ${escapeHtml(error.message)}</p>`;
}


function getModalFocusableElements(container) {
  if (!container) return [];
  return Array.from(
    container.querySelectorAll(
      'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )
  ).filter((node) => !node.closest(".hidden"));
}

function openModal(modal, initialFocus) {
  if (!modal || !modal.classList.contains("hidden")) return;
  const active = document.activeElement;
  modal._returnFocus = active && typeof active.focus === "function" ? active : null;
  modal.classList.remove("hidden");
  const target = initialFocus || getModalFocusableElements(modal)[0];
  if (target && typeof target.focus === "function") target.focus();
}

function closeModal(modal) {
  if (!modal) return;
  modal.classList.add("hidden");
  const returnFocus = modal._returnFocus;
  modal._returnFocus = null;
  if (returnFocus && document.contains(returnFocus) && typeof returnFocus.focus === "function") {
    returnFocus.focus();
  }
}

function trapModalFocus(modal, event) {
  if (event.key !== "Tab") return;
  const focusable = getModalFocusableElements(modal);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
    return;
  }
  if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

// ─── Actions ─────────────────────────────────

function bindActions() {
  document.getElementById("refresh-bootstrap").addEventListener("click", () => {
    // The getting-started card is derived from the token list too, so a manual
    // refresh has to pick that up or it reports stale progress.
    loadTokens();
    // Status and the config payload only. Docs and the other panels stay on
    // their own loaders; this button used to reach them through loadBootstrap.
    loadFirstScreen().catch((error) => {
      const output = document.getElementById("bootstrap-output");
      if (output) output.textContent = `加载失败: ${error.message}`;
      updateHeaderStatus("error");
    });
  });
  document.getElementById("open-health").addEventListener("click", () => {
    window.open("/__ui__/health", "_blank", "noopener,noreferrer");
  });
  document.getElementById("logout-button").addEventListener("click", async () => {
    const ok = await AegisUI.confirm({ title: "退出登录", message: "需要重新输入网关密钥才能再次进入控制台。", confirmLabel: "退出" });
    if (!ok) return;
    await fetchJson("/__ui__/api/logout", {
      method: "POST",
      headers: { "x-aegis-ui-csrf": uiCsrfToken },
    });
    window.location.href = "/__ui__/login";
  });
}

// ─── Keyboard ────────────────────────────────
// The sidebar is 15+ links deep, so reaching a search box by Tab is a chore.
// "/" jumps to the search box of whichever panel is on screen.

function visibleSearchBox() {
  const boxes = Array.from(document.querySelectorAll(".config-search, #rules-search, #audit-q"));
  const onScreen = boxes.find((box) => {
    if (box.classList.contains("hidden") || box.closest(".search-hidden")) return false;
    const rect = box.getBoundingClientRect();
    return rect.height > 0 && rect.top >= 0 && rect.top < window.innerHeight;
  });
  return onScreen || document.getElementById("config-global-search");
}

// A hash in the URL is resolved by the browser while the page is still mostly
// empty: the config panels, the rules workbench and the redaction list all load
// afterwards and all sit above #tokens and #docs, so the anchor ends up
// thousands of pixels short. Re-apply it while the page settles, and stop the
// moment the reader takes over.
function honourInitialHash() {
  const target = window.location.hash && document.querySelector(window.location.hash);
  if (!target) return;
  let cancelled = false;
  const cancel = () => { cancelled = true; };
  ["wheel", "touchstart", "keydown", "mousedown"].forEach((event) =>
    window.addEventListener(event, cancel, { once: true, passive: true })
  );
  let previousTop = null;
  let stableTicks = 0;
  const stop = setInterval(() => {
    if (cancelled) {
      clearInterval(stop);
      return;
    }
    const top = Math.round(target.getBoundingClientRect().top + window.scrollY);
    stableTicks = top === previousTop ? stableTicks + 1 : 0;
    previousTop = top;
    target.scrollIntoView();
    // Two quiet ticks means the loaders above it are done moving things.
    if (stableTicks >= 2) clearInterval(stop);
  }, 200);
  setTimeout(() => clearInterval(stop), 4000);
}

function bindKeyboardShortcuts() {
  document.addEventListener("keydown", (event) => {
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
    const active = document.activeElement;
    const typing = active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.isContentEditable);
    if (typing) return;
    // A dialog owns the keyboard while it is open.
    if (document.querySelector(".dialog-overlay, .modal-overlay:not(.hidden)")) return;
    const box = visibleSearchBox();
    if (!box) return;
    event.preventDefault();
    box.focus();
    box.select();
  });
}

// Off-screen panels each have their own request. The audit panel has two, and
// each is allowed to walk 8MB of the log. Starting all of them with the
// overview made the first paint wait on panels the reader had not opened.
// A panel loads when its anchor is the page hash or when it sits in the
// viewport. Config is not in this set: loadFirstScreen fetches it so the
// sidebar and the overview field links can still open those panels.
const LAZY_PANEL_IDS = new Set([
  "overview",
  "stats",
  "audit",
  "request-redaction",
  "rules",
  "tokens",
  "providers",
  "forwards",
  "docs",
  "keys",
  "compose",
  "logs",
]);
const panelLoaders = new Map();

function registerPanelLoader(id, fn) {
  panelLoaders.set(id, { fn: fn, loaded: false, inflight: null });
}

function ensurePanelLoaded(id) {
  const entry = panelLoaders.get(id);
  if (!entry || entry.loaded || entry.inflight) return;
  entry.inflight = Promise.resolve()
    .then(function () { return entry.fn(); })
    .then(function () { entry.loaded = true; })
    .catch(function () { entry.inflight = null; });
}

function panelIntersectsViewport(node) {
  const rect = node.getBoundingClientRect();
  const height = window.innerHeight || document.documentElement.clientHeight || 0;
  // Any overlap counted the audit heading (~700px) as opened on a 900–1200px
  // desktop window, so the first screen still walked the audit log. A panel
  // counts as reached only when its top is in the upper half. Stats (~180px)
  // still qualifies; the audit heading does not, unless the window is tall
  // enough that 700px really is the upper half.
  return height > 0 && rect.top < height * 0.5 && rect.bottom > 0;
}

function panelIdFromHash() {
  return (window.location.hash || "").replace(/^#/, "");
}

function activateLazyPanelFromLocation() {
  const id = panelIdFromHash();
  if (!id || id === "overview") {
    ensurePanelLoaded("overview");
    return;
  }
  // Static panels only. A config section id is not a loader: that payload
  // arrives with the first screen, and the anchor scrolls once it exists.
  if (LAZY_PANEL_IDS.has(id) && panelLoaders.has(id)) ensurePanelLoaded(id);
}

function loadVisiblePanels() {
  panelLoaders.forEach(function (_entry, id) {
    const node = document.getElementById(id);
    if (node && panelIntersectsViewport(node)) ensurePanelLoaded(id);
  });
}

function scheduleVisiblePanelLoad() {
  clearTimeout(scheduleVisiblePanelLoad.timer);
  // While a deep link is still scrolling, intermediate panels pass through
  // the viewport. Wait until the scroll settles before fetching those.
  scheduleVisiblePanelLoad.timer = setTimeout(loadVisiblePanels, 160);
}

function refreshLazyPanels() {
  activateLazyPanelFromLocation();
  const id = panelIdFromHash();
  // #audit is a lazy panel: load that panel only, not every panel scrolled
  // past on the way. #security and #general are config anchors. A refresh of
  // those still shows the top of the page, so the upper half (stats, tokens,
  // the onboarding card) has to load.
  if (!id || !LAZY_PANEL_IDS.has(id)) loadVisiblePanels();
}

function bootLazyPanels() {
  registerPanelLoader("overview", loadTokens);
  registerPanelLoader("stats", loadStats);
  registerPanelLoader("request-redaction", function () {
    return Promise.all([loadRequestRedaction(), loadRedactValues()]);
  });
  registerPanelLoader("rules", function () { return loadRuleSections(); });
  registerPanelLoader("tokens", loadTokens);
  registerPanelLoader("providers", function () {
    return window.loadProviders ? window.loadProviders() : null;
  });
  registerPanelLoader("forwards", loadForwards);
  registerPanelLoader("docs", function () {
    if (docsLoaded) return null;
    // loadDocs clears the catalogue before the request returns. A failure
    // used to leave the placeholder up. This catch is the docs pane only;
    // an overview or config failure must not write there.
    return loadDocs().then(function () { docsLoaded = true; }).catch(showDocError);
  });
  registerPanelLoader("keys", loadKeys);
  registerPanelLoader("compose", loadComposeList);
  window.addEventListener("hashchange", function () {
    activateLazyPanelFromLocation();
    scheduleVisiblePanelLoad();
  });
  window.addEventListener("scroll", scheduleVisiblePanelLoad, { passive: true });
  refreshLazyPanels();
}

bindActions();
bindDocLinks();
bindKeyboardShortcuts();

