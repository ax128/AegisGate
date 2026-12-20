// ─── Init new UI modules ─────────────────────

bindRulesUI();
bindRequestRedactionUI();
bindKeysUI();
bindStatsUI();
bindComposeUI();
bindRestartButton();
bindTokenModal();
bindForwardModal();
bindOnboarding();
bindConfigSearch();
bindOverviewLinks();

(function initThemeToggle() {
  const btn = document.getElementById('theme-toggle');
  if (!btn) return;
  const sun = btn.querySelector('.icon-sun');
  const moon = btn.querySelector('.icon-moon');
  function updateIcon() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    if (isDark) {
      sun.style.display = 'block';
      moon.style.display = 'none';
    } else {
      sun.style.display = 'none';
      moon.style.display = 'block';
    }
  }
  btn.addEventListener('click', () => {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const newTheme = isDark ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', newTheme);
    localStorage.setItem('aegisgate_theme', newTheme);
    updateIcon();
  });
  updateIcon();
})();

// After every panel loader and its state exist. Calling this earlier can run a
// loader before a `let` it closes over has been initialised.
bootLazyPanels();
honourInitialHash();
initScrollSpy();
loadFirstScreen().catch((error) => {
  const output = document.getElementById("bootstrap-output");
  if (output) output.textContent = `加载失败: ${error.message}`;
  updateHeaderStatus("error");
});
