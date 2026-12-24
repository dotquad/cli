// Light, dark or the system's: each person's own choice, kept in this browser. Runs in the
// page's head, before it's drawn, so it never flashes the wrong theme.
(() => {
  const root = document.documentElement;
  const get = () => { try { return localStorage.getItem('dq-theme'); } catch { return null; } };
  const apply = (t) => { if (t === 'light' || t === 'dark') root.dataset.theme = t; else delete root.dataset.theme; };
  const sync = () => {
    const t = get() || 'system';
    for (const b of document.querySelectorAll('[data-theme-set]')) b.setAttribute('aria-pressed', String(b.dataset.themeSet === t));
  };
  apply(get());
  document.addEventListener('DOMContentLoaded', sync);
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-theme-set]');
    if (!b) return;
    const t = b.dataset.themeSet;
    try { if (t === 'system') localStorage.removeItem('dq-theme'); else localStorage.setItem('dq-theme', t); } catch { /* private browsing */ }
    apply(t);
    sync();
    window.dispatchEvent(new Event('dq-theme'));
  });
})();
