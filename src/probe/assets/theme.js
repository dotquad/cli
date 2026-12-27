// Light, dark or the system's: each person's own choice, kept in this browser. Runs in the
// page's head, before it's drawn, so it never flashes the wrong theme. One button steps
// through the three: the system's, light, dark.
(() => {
  const root = document.documentElement;
  const ORDER = ['system', 'light', 'dark'];
  const NAMES = { system: 'match the system', light: 'light', dark: 'dark' };
  const get = () => { try { return localStorage.getItem('dq-theme') || 'system'; } catch { return 'system'; } };
  const apply = (t) => { if (t === 'light' || t === 'dark') root.dataset.theme = t; else delete root.dataset.theme; };
  const next = (t) => ORDER[(ORDER.indexOf(t) + 1) % ORDER.length];
  const sync = () => {
    const t = get();
    for (const b of document.querySelectorAll('[data-theme-cycle]')) {
      b.dataset.mode = t;
      const label = `Theme: ${NAMES[t]}. Click for ${NAMES[next(t)]}.`;
      b.title = label;
      b.setAttribute('aria-label', label);
    }
  };
  window.dqThemeSync = sync;
  apply(get());
  document.addEventListener('DOMContentLoaded', sync);
  document.addEventListener('click', (e) => {
    if (!e.target.closest('[data-theme-cycle]')) return;
    const t = next(get());
    try { if (t === 'system') localStorage.removeItem('dq-theme'); else localStorage.setItem('dq-theme', t); } catch { /* private browsing */ }
    apply(t);
    sync();
    window.dispatchEvent(new Event('dq-theme'));
  });
})();
