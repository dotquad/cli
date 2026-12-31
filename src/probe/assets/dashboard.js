// Dotquad Probe's status page. Draws everything from /overview.json, asks again every
// 10 seconds, and for the charts' history once a minute. Nothing here reaches past the probe.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const root = document.documentElement;
  const NS = 'http://www.w3.org/2000/svg';
  const css = (v) => getComputedStyle(root).getPropertyValue(v).trim();
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const store = {
    get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private browsing */ } },
  };

  let D = JSON.parse($('dq-data').textContent);

  // The browser signed in, for Sign out: the page's own data has it, the updates don't.

  const SESSION = D.session || null;
  // System, Light and Dark, from the probe; theme.js does the rest.
  const THEME_SWITCH = D.theme_switch || '';
  let H = D.history || null;
  // The layout is a setting of the probe's, the same for everyone: density in probe.yaml.
  const density = D.density === 'dense' ? 'dense' : 'roomy';
  let hours = Number(store.get('dq-hours')) || 24;
  // The roomy chart goes back a week at most.
  if (density === 'roomy' && hours > 168) hours = 168;
  let lastOk = Date.now();
  let skew = D.now * 1000 - Date.now();
  const open = {};
  const hidden = new Set();
  // What the page has seen since it opened, for numbers the probe doesn't keep a history of.
  const seen = { down: [], up: [], dns: [], devices: [], cpu: [] };

  // ------------------------------------------------------------------ words and numbers
  const now = () => (Date.now() + skew) / 1000;
  const ms = (v) => (v == null ? '–' : v < 10 ? v.toFixed(1) : Math.round(v).toString());
  const pct = (v, d = 0) => (v == null ? '–' : (v * 100).toFixed(d));
  const mbps = (bps) => (bps == null ? '–' : bps / 1e6 < 10 ? (bps / 1e6).toFixed(1) : Math.round(bps / 1e6).toString());
  const bytes = (n) => {
    if (n == null) return '–';
    if (n >= 1e12) return (n / 1e12).toFixed(1) + ' TB';
    if (n >= 1e9) return (n / 1e9).toFixed(1) + ' GB';
    if (n >= 1e6) return Math.round(n / 1e6) + ' MB';
    return Math.round(n / 1e3) + ' KB';
  };
  const perSec = (n) => (n == null ? '–' : bytes(n).replace(/ (\w+)$/, ' $1/s'));
  const span = (s) => {
    s = Math.max(0, Math.round(s));
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min`;
    if (s < 86400) return `${Math.round(s / 3600)} h`;
    const d = Math.round(s / 86400);
    return `${d} day${d === 1 ? '' : 's'}`;
  };
  const ago = (t) => {
    if (!t) return '–';
    const s = now() - t;
    if (s < 60) return 'Just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    if (s < 172800) return 'Yesterday';
    return new Date(t * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  };
  const clock = (t) => {
    const d = new Date(t * 1000), today = new Date((now()) * 1000);
    const hm = d.toTimeString().slice(0, 5);
    if (d.toDateString() === today.toDateString()) return hm;
    if (now() - t < 172800) return 'Yest ' + hm;
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  };
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
  const sentence = (t) => { t = String(t).trim(); if (!/^\S+\.\w/.test(t)) t = t.charAt(0).toUpperCase() + t.slice(1); return /[.!?]$/.test(t) ? t : t + '.'; };
  const list = (items) => items.length < 2 ? items.join('') : items.slice(0, -1).join(', ') + ' and ' + items[items.length - 1];
  const push = (arr, v, max = 60) => { if (v != null && Number.isFinite(v)) { arr.push(v); if (arr.length > max) arr.shift(); } };

  // ------------------------------------------------------------------ what the probe says
  // A lookup slower than this is felt on every new site.
  const SLOW_DNS = 300;
  const TAILSCALE_DNS = ['100.100.100.100', 'fd7a:115c:a1e0::53'];
  // Where a slow answer comes from, and what helps: the same rules as Lab's (dotquad/apple,
  // LabInsights and ProbeDetails).
  const dnsFilterAt = (i, r) => (i.dns_filters || []).find((f) => { try { return new URL(f.url).hostname === r.address; } catch { return false; } });
  const publicIsQuicker = (r) => !!r.compared && r.compared.ms != null && r.compared.ms <= SLOW_DNS && (r.ms == null || r.compared.ms * 2 <= r.ms);
  const dnsWhy = (r) => {
    const why = [];
    if (r.ms > SLOW_DNS) {
      if (r.known_ms != null) why.push(r.known_ms * 3 <= r.ms
        ? `It answers a name it has just looked up in ${ms(r.known_ms)} ms, so the wait is likely past it, at the server it asks.`
        : `Even a name it has just looked up takes ${ms(r.known_ms)} ms, so the wait is likely at this server or on the way to it.`);
    }
    if (r.compared && (r.error || r.ms > SLOW_DNS)) why.push(r.compared.ms == null ? `${r.compared.address}, a public DNS server, didn't answer either.`
      : publicIsQuicker(r) ? `${r.compared.address}, a public DNS server, answers in ${ms(r.compared.ms)} ms from here.`
        : `${r.compared.address}, a public DNS server, takes ${ms(r.compared.ms)} ms from here, so changing servers likely won't help.`);
    return why;
  };
  const dnsSteps = (i, r, connection) => {
    if (connection) return ['Your connection has a problem too. Fix that first.'];
    if (TAILSCALE_DNS.includes(r.address)) return ["Check that Tailscale is connected on the probe's computer.", "This address is Tailscale's own DNS. In Tailscale's admin console, open DNS and check which servers it uses."];
    const switching = !r.compared || publicIsQuicker(r), f = dnsFilterAt(i, r);
    if (f) return [`Restart ${f.name}.`, switching && `In ${f.name}'s settings, choose 1.1.1.1 as its upstream DNS server.`].filter(Boolean);
    return ['Restart your router.', switching ? `If it ${r.error ? "still doesn't answer" : 'stays slow'}, set your router's DNS server to 1.1.1.1.` : 'If it lasts, call your provider.'];
  };
  const model = () => {
    const l = D.live, i = l.integrations || {};
    const anchors = l.anchors || [];
    const router = anchors.find((a) => a.name === 'router');
    const internet = anchors.filter((a) => a.name !== 'router' && !a.note);
    const main = internet.find((a) => a.last) || internet[0];
    const loss = (a) => (a && a.last && a.last.sent ? a.last.lost / a.last.sent : null);
    const services = l.services || [];
    const docker = i.docker;
    const containers = (docker && docker.containers) || [];
    const ups = (i.nut && i.nut.ups) || [];
    const issues = [];
    // `key` names the problem and `refs` the things it's about, for their details.
    const add = (level, title, detail, key, refs) => issues.push({ level, title, detail, key, refs });
    const first = !anchors.some((a) => a.last);
    if (!l.link.up) {
      const routerOk = router && router.last && router.last.lost < router.last.sent;
      add('bad', 'Your internet is down',
        routerOk ? 'Your router answers, so the problem is past it: likely your provider. Check their status page or call them.'
          : "The probe can't reach your router either. Check that the router is on and its cables are in.", 'link', [['link', '']]);
    } else if (main && main.loss_high) {
      if (router && router.loss_high) add('warn', 'Your home network is dropping data', "Some of it gets lost before it leaves home. Check the cable between this probe and the router, then restart the router.", 'link', [['router', '']]);
      else add('warn', 'Your connection is dropping data', "Your router is fine, so it's likely your provider. If it lasts, call them and say you see packet loss.", 'link', [['quality', 'loss']]);
    } else if (main && main.latency_high) {
      add('warn', 'Your connection is slower than usual', router && router.latency_high
        ? 'Your home network is slow too. Pause big downloads or uploads, and restart the router if it lasts.'
        : `Your router answers quickly, so the slowdown is past it, likely your provider. If it lasts, call them. Usual is ${ms(main.median_ms)} ms.`, 'link', [['quality', 'latency']]);
    }
    const down = services.filter((s) => s.up === false);
    if (down.length) add('bad', down.length === 1 ? `${down[0].name} is down` : `${down.length} services are down`,
      down.length === 1 ? `${down[0].detail ? sentence(down[0].detail) : `It stopped answering ${ago(down[0].since).toLowerCase()}.`} Check that it's running, and restart it.` : `${list(down.map((s) => s.name))} stopped answering. If they share a machine, check that it's on.`, 'services', down.map((s) => ['service', s.name]));
    const quiet = services.filter((s) => s.up == null && s.failures > 0);
    if (quiet.length) add('warn', quiet.length === 1 ? `${quiet[0].name} isn't answering` : `${quiet.length} services aren't answering`, `The probe keeps trying${quiet.length === 1 ? ` ${quiet[0].target}` : ''}. ${quiet.length === 1 ? 'It counts as down' : 'They count as down'} after a few misses in a row.`, 'quiet', quiet.map((s) => ['service', s.name]));
    const onBattery = ups.filter((u) => u.on_battery);
    if (onBattery.length) add('bad', 'Running on battery', `The power is out. The battery would last about ${span(onBattery[0].runtime_seconds || 0)}. Save your work and shut machines down before then.`, 'ups', onBattery.map((u) => ['ups', u.name]));
    const troubled = containers.filter((c) => c.problem);
    if (troubled.length) {
      const why = (c) => c.health === 'unhealthy' ? 'is failing its health check' : c.state === 'restarting' ? 'keeps restarting' : 'stopped with an error';
      add('warn', troubled.length === 1 ? `Container ${troubled[0].name} is in trouble` : `${troubled.length} containers are in trouble`,
        troubled.length === 1 ? `It ${why(troubled[0])}: ${troubled[0].status}. Restart it, and look at its log if it happens again.` : `${list(troubled.slice(0, 3).map((c) => c.name))}${troubled.length > 3 ? ` and ${troubled.length - 3} more` : ''}. Restart them, and look at their logs if it happens again.`, 'containers', troubled.map((c) => ['container', c.name]));
    }
    if (l.outside && l.outside.exposed && l.outside.exposed.length) add('bad', 'This probe can be reached from the internet', 'Anyone can try to open it. In your router\'s settings, remove the port forward that leads to it.', 'exposed', [['outside', '']]);
    const risky = l.outside && (l.outside.open || []).filter((p) => p.risk === 'high');
    if (risky && risky.length) add('warn', 'A risky port is open to the internet', risky.map((p) => `${p.port} (${p.service})`).join(', ') + '. Close it on your router unless you meant to open it.', 'ports', [['outside', '']]);
    const slow = (l.resolvers || []).filter((r) => r.ms > SLOW_DNS);
    if (slow.length && slow.length === (l.resolvers || []).filter((r) => r.ms != null).length) add('warn', 'Your DNS is slow', `Looking a name up takes ${ms(slow[0].ms)} ms at ${slow[0].address}, so every new site waits that long before it starts to load. ${dnsSteps(i, slow[0], issues.some((x) => x.key === 'link')).join(' ')}`, 'dns', slow.map((r) => ['resolver', r.address]));
    const rewritten = (l.resolvers || []).filter((r) => r.rewrites_missing === true);
    if (rewritten.length) add('warn', 'Your DNS answers are being changed', 'Names that don\'t exist get an answer anyway, usually because your provider sends them to a search page. Setting your router\'s DNS server to 1.1.1.1 stops it.', 'rewrites', rewritten.map((r) => ['resolver', r.address]));
    const certs = (l.certificates || []).filter((c) => c.days_left != null && c.days_left < 14);
    if (certs.length) add(certs.some((c) => c.days_left < 3) ? 'bad' : 'warn', certs.length === 1 ? `The certificate for ${certs[0].host} ends soon` : `${certs.length} certificates end soon`, certs.map((c) => `${c.host}: ${c.days_left < 0 ? 'expired' : 'in ' + plural(c.days_left, 'day')}`).join(' · ') + '. Visitors get a warning once it expires. Renew it, or check why it didn\'t renew by itself.', 'certs', certs.map((c) => ['cert', c.host]));
    const ddnsBad = (l.ddns || []).filter((r) => r.error);
    if (ddnsBad.length) add('warn', `${ddnsBad[0].name} isn't updating`, ddnsBad[0].error, 'ddns', ddnsBad.map((r) => ['ddns', r.name]));
    const providers = (l.status_pages || []).filter((s) => s.indicator && s.indicator !== 'none');
    if (providers.length) add(providers.some((s) => s.indicator === 'major' || s.indicator === 'critical') ? 'bad' : 'warn', `${list(providers.map((s) => s.name))} ${providers.length === 1 ? 'reports' : 'report'} a problem`, 'It\'s on their side: ' + (providers[0].description || 'see their status page') + '.', 'providers', providers.map((s) => ['provider', s.id]));
    for (const r of i.routers || []) if (r.failover) add('warn', 'Your router is on its backup line', `${r.name} switched to its second connection. Check that the main one's modem is on, or call its provider.`, 'failover', [['router', r.name]]);
    for (const x of l.resources || []) {
      const r = x.reading;
      if (!r) continue;
      if (x.kind === 'reporter' && now() - r.at > 120) { add('warn', `${x.name} stopped reporting`, `The probe last heard from it ${ago(r.at).toLowerCase()}. Check that it's on and can reach this probe.`, 'quiet-' + x.id, [['machine', x.id]]); continue; }
      if (x.kind !== 'probe' && now() - r.at > 120) continue;
      const full = (r.disks || []).filter((d) => d.total && d.used / d.total > 0.9);
      if (full.length) add('warn', `${x.name}'s disk is nearly full`, full.map((d) => `${d.mount}: ${bytes(d.total - d.used)} free of ${bytes(d.total)}`).join(' · ') + ". Delete files you don't need, or move some to another disk.", 'disk-' + x.id, [['machine', x.id]]);
    }
    // The worst first, so the headline never leads with a smaller problem.
    issues.sort((a, b) => (b.level === 'bad') - (a.level === 'bad'));
    return { l, i, anchors, router, internet, main, loss, services, docker, containers, ups, issues, first };
  };

  const verdict = (m) => {
    if (m.issues.length) return m.issues[0];
    if (m.first) return { level: 'off', title: 'Getting the first readings', detail: 'The probe checks every minute. The first results show here in about a minute.' };
    const parts = ['Your connection'];
    if ((m.l.resolvers || []).length) parts.push('DNS');
    const ok = m.services.filter((s) => s.up === true).length;
    if (m.services.length) parts.push(m.services.length === 1 ? m.services[0].name : ok === m.services.length ? `all ${ok} services` : `${ok} of ${m.services.length} services`);
    let detail = `${list(parts)} ${parts.length === 1 ? 'is' : 'are'} healthy.`;
    if (m.main && m.main.median_ms != null && m.main.last) detail += ` Latency is close to its usual ${ms(m.main.median_ms)} ms.`;
    return { level: 'ok', title: "Everything's working", detail };
  };

  // ------------------------------------------------------------------ drawing
  const el = (tag, attrs = {}, parent) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) if (v != null) e.setAttribute(k, v);
    if (parent) parent.append(e);
    return e;
  };
  const defs = (svg) => svg.querySelector('defs') || el('defs', {}, svg);
  const fade = (svg, id, color, top = 0.3, up = false) => {
    const g = el('linearGradient', { id, x1: 0, y1: up ? 1 : 0, x2: 0, y2: up ? 0 : 1 }, defs(svg));
    el('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': top }, g);
    el('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': 0 }, g);
  };
  let glowN = 0;
  const glow = (svg) => {
    const have = svg.querySelector('filter');
    if (have) return `url(#${have.id})`;
    const id = 'glow' + glowN++;
    const f = el('filter', { id, x: '-20%', y: '-50%', width: '140%', height: '200%' }, defs(svg));
    el('feGaussianBlur', { stdDeviation: 2.5, result: 'b' }, f);
    const mg = el('feMerge', {}, f); el('feMergeNode', { in: 'b' }, mg); el('feMergeNode', { in: 'SourceGraphic' }, mg);
    return `url(#${id})`;
  };
  // A smooth line through the points that never overshoots them.
  const smooth = (p) => {
    if (!p.length) return '';
    let d = `M${p[0][0]},${p[0][1]}`;
    for (let k = 0; k < p.length - 1; k++) {
      const a = p[k - 1] || p[k], b = p[k], c = p[k + 1], e = p[k + 2] || c, t = 0.18;
      const lo = Math.min(b[1], c[1]), hi = Math.max(b[1], c[1]);
      const y1 = Math.min(Math.max(b[1] + (c[1] - a[1]) * t, lo), hi);
      const y2 = Math.min(Math.max(c[1] - (e[1] - b[1]) * t, lo), hi);
      d += ` C${b[0] + (c[0] - a[0]) * t},${y1} ${c[0] - (e[0] - b[0]) * t},${y2} ${c[0]},${c[1]}`;
    }
    return d;
  };
  // Lines break where there's no reading: a gap is a gap, not a guess.
  const runs = (pts) => {
    const out = []; let cur = [];
    for (const p of pts) { if (p[1] == null || Number.isNaN(p[1])) { if (cur.length) out.push(cur); cur = []; } else cur.push(p); }
    if (cur.length) out.push(cur);
    return out;
  };
  let gradN = 0;
  const area = (svg, data, { h, color, width = 1.75, fill = 0.28, max, dot = true }) => {
    svg.innerHTML = '';
    const w = svg.clientWidth || 200;
    const vals = data.filter((v) => v != null);
    if (vals.length < 2) return;
    max = max || Math.max(...vals) * 1.25 || 1;
    const pts = data.map((v, k) => [(k / (data.length - 1)) * w, v == null ? null : 4 + (1 - Math.min(v, max) / max) * (h - 6)]);
    const id = 'ga' + gradN++;
    fade(svg, id, color, fill);
    const f = glow(svg);
    for (const r of runs(pts)) {
      if (r.length < 2) continue;
      el('path', { d: smooth(r) + ` L${r[r.length - 1][0]},${h} L${r[0][0]},${h} Z`, fill: `url(#${id})` }, svg);
      el('path', { d: smooth(r), stroke: color, 'stroke-width': width, fill: 'none', 'stroke-linecap': 'round', filter: f }, svg);
    }
    const last = pts[pts.length - 1];
    if (dot && last[1] != null) el('circle', { cx: last[0] - 2.5, cy: last[1], r: 2.5, fill: color }, svg);
  };
  const ring = (svg, parts, label, sub) => {
    const s = Number(svg.getAttribute('width')), sw = s > 90 ? 8 : 6, r = s / 2 - sw, c = 2 * Math.PI * r;
    svg.innerHTML = '';
    el('circle', { cx: s / 2, cy: s / 2, r, fill: 'none', stroke: 'var(--grid)', 'stroke-width': sw }, svg);
    let off = 0;
    for (const [v, color] of parts) {
      if (!(v > 0)) continue;
      el('circle', { cx: s / 2, cy: s / 2, r, fill: 'none', stroke: color, 'stroke-width': sw, 'stroke-linecap': 'round', 'stroke-dasharray': `${Math.max(0.1, v * c - (parts.length > 1 ? 3 : 0))} ${c}`, 'stroke-dashoffset': -off * c, transform: `rotate(-90 ${s / 2} ${s / 2})` }, svg);
      off += v;
    }
    const t = el('text', { x: s / 2, y: s / 2 + (sub ? 1 : s / 13), 'text-anchor': 'middle', 'font-family': 'Space Grotesk, sans-serif', 'font-weight': 600, 'font-size': s / 4.8, fill: 'var(--ink)' }, svg);
    t.textContent = label;
    if (sub) { const u = el('text', { x: s / 2, y: s / 2 + s / 6.2, 'text-anchor': 'middle', 'font-size': 10.5, fill: 'var(--quiet)', 'font-family': 'Inter, sans-serif' }, svg); u.textContent = sub; }
  };
  const mini = (data, color) => {
    const v = data.filter((x) => x != null);
    if (v.length < 2) return '';
    const w = 64, h = 18, max = Math.max(...v) * 1.15, min = Math.min(...v) * 0.85;
    const pts = data.map((x, k) => [(k / (data.length - 1)) * w, x == null ? null : h - ((x - min) / (max - min || 1)) * h]);
    return `<svg class="mini" viewBox="0 0 ${w} ${h}" aria-hidden="true">${runs(pts).map((r) => `<path d="${smooth(r)}" fill="none" stroke="${color}" stroke-width="1.5" stroke-linecap="round"/>`).join('')}</svg>`;
  };
  const nice = (v) => { const p = 10 ** Math.floor(Math.log10(v)), f = v / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p; };

  // ------------------------------------------------------------------ the cards
  // Each card gives its HTML and, when it draws, a function to run once it's on the page.
  const dot = (level) => `<span class="dot ${level === 'ok' ? '' : level}"></span>`;
  const tag = (text, level = '') => `<span class="tag ${level}">${esc(text)}</span>`;
  // Opens the details of one thing. On a card's row the whole row takes the click.
  const see = (kind, id, label, cls = '') => `<button type="button" class="see ${cls}" data-see="${esc(kind)}" data-id="${esc(id)}" aria-haspopup="dialog">${label}</button>`;
  const seeIssue = (x, label, cls) => x.refs && x.refs.length ? (x.refs.length === 1 ? see(x.refs[0][0], x.refs[0][1], label, cls) : see('issue', x.key, label, cls)) : label;
  const certLevel = (d) => d == null ? 'off' : d < 3 ? 'bad' : d < 14 ? 'warn' : 'ok';
  const gradeLevel = (g) => /^A/.test(g) ? 'ok' : /^[BC]/.test(g) ? 'warn' : 'bad';
  const providerLevel = (s) => s.error ? 'off' : !s.indicator || s.indicator === 'none' ? 'ok' : s.indicator === 'minor' ? 'warn' : 'bad';
  const dense = () => density === 'dense';
  const showMore = (key, total, shown) => total > shown ? `<button type="button" class="more" data-more="${key}" aria-expanded="${!!open[key]}">${open[key] ? 'Show fewer' : `Show all ${total}`}</button>` : '';

  const NODE = { ok: ['--signal'], warn: ['--flag'], bad: ['--bad'], off: ['--faint'] };
  // Each stop's icon, on a 24-unit grid: what it is, so you see where trouble is without reading.
  const STOP = {
    probe: '<rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="12" cy="12" r="3"/>',
    router: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M8 13L6 6M16 13l2-7"/>',
    provider: '<path d="M4 21V6l8-3v18M12 9l8 3v9M2 21h20M8 8v.01M8 12v.01M8 16v.01M16 15v.01M16 18v.01"/>',
    dns: '<path d="M12 3v18M6 6h10l3 3-3 3H6zM9 21h6"/>',
    internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/>',
    pages: '<path d="M7 18a4.5 4.5 0 0 1-.6-9A6 6 0 0 1 18 10.5 3.75 3.75 0 0 1 17.5 18z"/>',
  };
  const chainNodes = (m) => {
    const l = m.l, nodes = [];
    nodes.push({ name: 'This probe', sub: D.name, level: 'ok', icon: 'probe', see: 'probe' });
    if (m.router) {
      const s = m.router.last;
      nodes.push({ name: 'Router', sub: s ? `${ms(s.avg_ms)} ms` : m.router.note ? 'Not answering pings' : '…', level: !s ? 'off' : s.lost === s.sent ? 'bad' : (m.router.loss_high || m.router.latency_high) ? 'warn' : 'ok', icon: 'router', see: 'router' });
    }
    const up = l.link.up;
    nodes.push({ name: 'Provider', sub: (l.public.network || '').split(' ').slice(0, 2).join(' ') || (l.public.ipv4 ? 'Online' : '…'), level: !up ? 'bad' : m.first ? 'off' : m.main && (m.main.loss_high || m.main.latency_high) && !(m.router && (m.router.loss_high || m.router.latency_high)) ? 'warn' : 'ok', icon: 'provider', see: 'link' });
    const r = (l.resolvers || [])[0];
    if (r) nodes.push({ name: 'DNS', sub: r.error ? 'Not answering' : `${ms(r.ms)} ms`, level: r.error ? 'bad' : r.rewrites_missing || r.ms > SLOW_DNS ? 'warn' : 'ok', icon: 'dns', see: 'dns' });
    if (m.main) nodes.push({ name: 'Internet', sub: m.main.last ? `${ms(m.main.last.avg_ms)} ms` : '…', level: !up ? 'bad' : !m.main.last ? 'off' : m.main.loss_high || m.main.latency_high ? 'warn' : 'ok', icon: 'internet', see: 'quality' });
    const sp = l.status_pages || [];
    if (sp.length) {
      const bad = sp.filter((s) => s.indicator && s.indicator !== 'none');
      nodes.push({ name: sp.length === 1 ? sp[0].name : 'Providers', sub: bad.length ? `${bad.length} with problems` : 'No incidents', level: bad.length ? 'warn' : 'ok', icon: 'pages', see: 'providers' });
    }
    return nodes;
  };
  let raf = 0;
  const drawChain = (box, m) => {
    const nodes = chainNodes(m);
    box.innerHTML = '';
    const svg = el('svg', { role: 'img', 'aria-label': 'From this probe to the internet: ' + nodes.map((n) => `${n.name} ${n.level === 'ok' ? 'working' : n.level === 'off' ? 'unknown' : 'has a problem'}`).join(', ') }, box);
    const w = svg.clientWidth || 600, n = nodes.length, d = dense();
    // Too narrow for every label: short names, and the numbers stay in the cards below.
    const tight = w / n < 92;
    const y = d ? 26 : 48, r = d ? 11 : 15;
    const xs = nodes.map((_, k) => d ? 14 + ((w - 28) / Math.max(1, n - 1)) * k : (w / n) * (k + 0.5));
    const f = glow(svg);
    for (let k = 0; k < n - 1; k++) {
      const lv = [nodes[k].level, nodes[k + 1].level].includes('bad') ? 'bad' : [nodes[k].level, nodes[k + 1].level].includes('warn') ? 'warn' : 'ok';
      const c = css(NODE[lv][0]);
      el('line', { x1: xs[k] + r, x2: xs[k + 1] - r, y1: y, y2: y, stroke: c, 'stroke-opacity': lv === 'ok' ? 0.35 : 0.8, 'stroke-width': d ? 1.5 : 2, 'stroke-dasharray': lv === 'bad' ? '4 4' : null }, svg);
    }
    nodes.forEach((node, k) => {
      const [color] = NODE[node.level], c = css(color), x = xs[k];
      if (!d) el('circle', { cx: x, cy: y, r: r + 7, fill: c, 'fill-opacity': 0.08 }, svg);
      el('circle', { cx: x, cy: y, r, fill: 'var(--bg)', stroke: c, 'stroke-width': 1.75 }, svg);
      const size = d ? 13 : 17, g = el('g', { transform: `translate(${x - size / 2} ${y - size / 2}) scale(${size / 24})`, stroke: c, 'stroke-width': 2.1, fill: 'none', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, svg);
      g.innerHTML = STOP[node.icon] || '';
      if (node.level === 'warn' || node.level === 'bad') {
        // Not by colour alone: a stop with a problem wears a badge.
        const bx = x + r * 0.75, by = y - r * 0.75, br = d ? 5 : 6;
        el('circle', { cx: bx, cy: by, r: br, fill: c }, svg);
        el('path', { d: `M${bx},${by - br * 0.5} v${br * 0.55} M${bx},${by + br * 0.42} v.01`, stroke: 'var(--bg)', 'stroke-width': d ? 1.6 : 1.8, 'stroke-linecap': 'round' }, svg);
      }
      const last = k === n - 1 && !tight; // On a phone the last label sits under its stop, clear of the one before.
      const anchor = d ? (k === 0 ? 'start' : last ? 'end' : 'middle') : 'middle';
      const lx = d ? (k === 0 ? x - r : last ? x + r : x) : x;
      const t = el('text', { x: lx, y: y + r + (d ? 19 : 26), 'text-anchor': anchor, 'font-size': tight ? 11 : d ? 12 : 13, 'font-weight': 500, fill: 'var(--ink)' }, svg);
      t.textContent = tight && k === 0 ? 'Probe' : tight && node.name.length > 9 ? node.name.slice(0, 8) + '…' : node.name;
      if (tight) return;
      const u = el('text', { x: lx, y: y + r + (d ? 34 : 43), 'text-anchor': anchor, 'font-size': d ? 11 : 12, fill: 'var(--quiet)' }, svg); u.textContent = node.sub.length > 22 ? node.sub.slice(0, 21) + '…' : node.sub;
    });
    // Each stop opens its details: a button over it, and its label.
    nodes.forEach((node, k) => {
      const b = document.createElement('button'), wide = Math.min(120, (w / n) - 4);
      b.type = 'button'; b.className = 'stop';
      b.dataset.see = node.see; b.dataset.id = node.see === 'quality' ? 'latency' : node.see === 'router' ? ((m.i.routers || [])[0] || {}).name || '' : '';
      b.setAttribute('aria-haspopup', 'dialog');
      b.setAttribute('aria-label', `${node.name}: ${node.level === 'ok' ? 'working' : node.level === 'off' ? 'unknown' : 'has a problem'}. Details`);
      const left = d && k === 0 ? 0 : d && k === n - 1 && !tight ? w - wide : xs[k] - wide / 2;
      b.style.cssText = `left:${Math.max(0, left)}px;width:${wide}px`;
      box.append(b);
    });
    // The packet rides the chain as far as things work.
    cancelAnimationFrame(raf);
    const stop = nodes.findIndex((x) => x.level === 'bad');
    const end = stop === -1 ? n - 1 : Math.max(0, stop);
    if (reduce || end === 0) return;
    // Through a stretch with a problem it drags: slower, in the stretch's colour, with a
    // slight shudder, then it picks up again after.
    const FRICTION = 3;
    const slow = [...Array(end).keys()].map((k) => [nodes[k].level, nodes[k + 1].level].includes('warn'));
    const weights = slow.map((s) => (s ? FRICTION : 1)), total = weights.reduce((a, b) => a + b, 0);
    const trip = 3200 + slow.filter(Boolean).length * 1600;
    const ok = css('--signal'), flag = css('--flag');
    const packet = el('circle', { r: d ? 3.5 : 4, fill: ok, filter: f, cy: y }, svg), start = performance.now();
    // Under the stops, so it slips behind each one instead of crossing its icon.
    svg.insertBefore(packet, svg.querySelector('circle'));
    const move = (t) => {
      if (!packet.isConnected) return;
      const p = ((t - start) / trip) % 1;
      let left = p * total, k = 0;
      while (k < end - 1 && left >= weights[k]) left -= weights[k++];
      const along = Math.min(1, left / weights[k]);
      const drag = slow[k] ? Math.min(1, along / 0.2, (1 - along) / 0.2) : 0;
      packet.setAttribute('cx', xs[k] + (xs[k + 1] - xs[k]) * along);
      packet.setAttribute('cy', y + (slow[k] ? Math.sin((t / 1000) * 2 * Math.PI * 9) * 1.2 * drag : 0));
      packet.setAttribute('fill', drag > 0.5 ? flag : ok);
      packet.setAttribute('opacity', Math.min(1, p * 20, (1 - p) * 20));
      raf = requestAnimationFrame(move);
    };
    raf = requestAnimationFrame(move);
  };

  const cardVerdict = (m) => {
    const v = verdict(m), more = m.issues.slice(1);
    const eyebrow = v.level === 'ok' || v.level === 'off' ? 'Is it me or them?' : v.level === 'bad' ? 'Needs you' : 'Worth a look';
    return {
      id: 'verdict', cls: `verdict ${v.level}`, span: 's12',
      key: JSON.stringify([v, more, chainNodes(m), density]),
      html: `<div><div class="eyebrow">${dot(v.level)}${eyebrow}</div><h1>${esc(v.title)}</h1><p>${esc(v.detail)}</p>${v.refs ? seeIssue(v, 'Details', 'link') : ''}</div>${more.length ? `<ul class="also">${more.map((x) => `<li class="${x.level}">${dot(x.level)}<div><b>${seeIssue(x, esc(x.title))}</b><span>${esc(x.detail)}</span></div></li>`).join('')}</ul>` : ''}<div class="chain" id="chain"></div>`,
      draw: (c) => drawChain(c.querySelector('#chain'), m),
    };
  };

  const cardAddress = (m) => {
    const p = m.l.public, o = m.l.outside, ddns = m.l.ddns || [];
    const since = D.ip_since ? `Unchanged ${span(now() - D.ip_since)}` : p.checked_at ? `Checked ${ago(p.checked_at).toLowerCase()}` : '';
    let outside = '';
    if (o) outside = o.error ? `<dt>From outside</dt><dd>${see('outside', '', 'Not checked', 'link')}</dd>`
      : `<dt>From outside</dt><dd>${see('outside', '', o.open.length ? `<span style="color:var(--flag)">${plural(o.open.length, 'port')} open</span>` : 'Nothing open', 'link')}</dd>`;
    const resolvers = (m.l.resolvers || []).map((r) => r.address);
    const subnet = m.l.lan ? `<dt>Home network</dt><dd class="mono small">${esc(m.l.lan.subnet)}</dd>` : '';
    const gw = m.router && m.router.ip ? `<dt>Router</dt><dd class="mono small">${esc(m.router.ip)}</dd>` : '';
    const link = `<dt>Connection</dt><dd>${see('link', '', `${m.l.link.up ? 'Up' : '<span style="color:var(--bad)">Down</span>'} for ${span(now() - m.l.link.since)}`, 'link')}</dd>`;
    const names = ddns.length && dense() ? `<div class="names"><div class="sub">Dynamic DNS</div><table><tbody>${ddns.map((r) => `<tr><td style="width:14px">${dot(r.error ? 'warn' : 'ok')}</td><td class="mono" style="font-size:12.5px">${see('ddns', r.name, esc(r.name))}</td>${r.error ? `<td class="n" colspan="2" style="color:var(--flag);white-space:normal">${esc(r.error)}</td>` : `<td class="n dim">${esc(r.content || '–')}</td><td class="n">${tag(r.tailscale ? `${r.tailscale} on Tailscale` : r.local ? `${r.local}, at home` : 'Public')}</td>`}</tr>`).join('')}</tbody></table></div>` : '';
    return {
      id: 'address', span: 's4', key: JSON.stringify([p, o && [o.open, o.error], ddns, resolvers, D.ip_since, m.l.link, Math.floor(now() / 60)]),
      html: `<div class="head"><h2>Public address</h2>${since ? tag(since, D.ip_since ? 'ok' : '') : ''}</div>
        <div class="ip">${esc(p.ipv4 || (p.error ? 'Not known' : '…'))}</div>
        <div class="faint small">${esc(p.network || p.error || '')}</div>
        <dl class="kv">${p.ipv6 ? `<dt>IPv6</dt><dd class="mono small">${esc(p.ipv6)}</dd>` : ''}${link}${gw}${subnet}${outside}${resolvers.length ? `<dt>Resolvers</dt><dd class="mono small">${esc(resolvers.slice(0, 2).join(' · '))}</dd>` : ''}</dl>${names}`,
    };
  };

  const cardDdns = (m) => {
    const ddns = m.l.ddns || [];
    if (dense() || !ddns.length) return null;
    const bad = ddns.filter((r) => r.error).length;
    return {
      id: 'ddns', span: 's4', key: JSON.stringify(ddns),
      html: `<div class="head"><h2>Dynamic DNS</h2>${tag(bad ? `${bad} not updating` : 'Up to date', bad ? 'warn' : 'ok')}</div><div class="rows">${ddns.map((r) => `<div class="row">${dot(r.error ? 'warn' : 'ok')}<div><div class="name mono" style="font-size:13px">${see('ddns', r.name, esc(r.name))}</div><div class="meta">${r.error ? `<span style="color:var(--flag)">${esc(r.error)}</span>` : r.tailscale ? `${esc(r.tailscale)} on Tailscale` : r.local ? `${esc(r.local)}, on this network` : 'Your public address'}${r.updated_at ? ` · changed ${ago(r.updated_at).toLowerCase()}` : ''}</div></div><span class="val dim">${esc(r.content || '')}</span></div>`).join('')}</div>`,
    };
  };

  const recent = (name, k) => (H && H.recent && H.recent[name] || []).map((r) => r[k]);
  const stats = (m) => {
    const out = [], a = m.main, s = a && a.last, l = m.l;
    if (a) {
      out.push({ see: ['quality', 'latency'], k: 'latency', label: 'Latency', value: ms(s && s.avg_ms), unit: 'ms', sub: a.median_ms != null ? `Usual is ${ms(a.median_ms)} ms` : `To ${a.name}`, level: !s ? 'off' : a.latency_high ? 'warn' : 'ok', spark: recent(a.name, 1) });
      out.push({ see: ['quality', 'jitter'], k: 'jitter', label: 'Jitter', value: ms(s && s.jitter_ms), unit: 'ms', sub: s && s.jitter_ms != null ? (s.jitter_ms < 5 ? 'Steady' : s.jitter_ms < 30 ? 'A little uneven' : 'Uneven: calls may break up') : '–', level: !s || s.jitter_ms == null ? 'off' : s.jitter_ms >= 30 ? 'warn' : 'ok', spark: recent(a.name, 2) });
      const lo = m.loss(a);
      out.push({ see: ['quality', 'loss'], k: 'loss', label: 'Loss', value: lo == null ? '–' : (lo * 100).toFixed(1), unit: '%', sub: lo == null ? '–' : lo === 0 ? 'Nothing lost this minute' : `${s.lost} of ${s.sent} lost`, level: lo == null ? 'off' : a.loss_high ? 'bad' : 'ok', spark: recent(a.name, 3).map((x) => x == null ? null : x * 100), max: 5 });
    }
    const r = (l.resolvers || []).find((x) => x.ms != null);
    if (r) out.push({ see: ['resolver', r.address], k: 'dns', label: 'DNS answer', value: ms(r.ms), unit: 'ms', sub: r.ms > SLOW_DNS ? `Slow, from ${r.address}` : r.address, level: r.ms > SLOW_DNS ? 'warn' : 'ok', spark: seen.dns });
    const rt = (m.i.routers || []).find((x) => x.download_bps != null);
    if (rt) {
      out.push({ see: ['router', rt.name], k: 'down', label: 'Download', value: mbps(rt.download_bps), unit: 'Mbps', sub: `Now, from ${rt.name}`, level: 'ok', spark: seen.down });
      out.push({ see: ['router', rt.name], k: 'up', label: 'Upload', value: mbps(rt.upload_bps), unit: 'Mbps', sub: `Now, from ${rt.name}`, level: 'ok', spark: seen.up, color: '--signal-2' });
    }
    if (l.lan) {
      const fresh = l.lan.devices.filter((d) => d.first_seen > now() - 86400).length;
      out.push({ see: ['devices', ''], k: 'devices', label: 'Devices', value: String(l.lan.devices.length), unit: 'online', sub: fresh ? `${fresh} new today` : 'None new today', level: 'ok', spark: seen.devices });
    }
    if (m.docker && !m.docker.error) {
      const running = m.containers.filter((c) => c.state === 'running').length, bad = m.containers.filter((c) => c.problem).length;
      const cpu = m.docker.resources ? m.containers.reduce((t, c) => t + (c.cpu || 0), 0) : null;
      out.push({ see: ['containers', ''], k: 'cpu', label: 'Containers', value: cpu != null && m.containers.some((c) => c.cpu != null) ? pct(cpu) : String(running), unit: cpu != null && m.containers.some((c) => c.cpu != null) ? '% CPU' : 'running', sub: bad ? `${bad} in trouble` : `${running} of ${m.containers.length} running`, level: bad ? 'warn' : 'ok', spark: seen.cpu });
    }
    for (const u of m.ups) out.push({ see: ['ups', u.name], k: 'ups-' + u.name, label: 'Battery', value: pct(u.charge), unit: '%', sub: u.on_battery ? 'On battery' : 'On mains', level: u.on_battery ? 'bad' : 'ok', spark: [] });
    return out.slice(0, dense() ? 8 : 4);
  };
  const cardStats = (m) => {
    const list = stats(m);
    return {
      id: 'stats', cls: 'kpis', bare: true, span: 's12', key: JSON.stringify([list, density]),
      html: list.map((s) => `<div class="card kpi"><div class="label">${dot(s.level)}${see(s.see[0], s.see[1], esc(s.label))}</div><div class="value ${s.level === 'ok' ? '' : s.level}"><span class="n">${esc(s.value)}</span><small>${esc(s.unit)}</small></div><div class="subline">${esc(s.sub)}</div>${s.spark.filter((x) => x != null).length > 1 ? `<svg data-spark="${esc(s.k)}" aria-hidden="true"></svg>` : '<div class="nospark"></div>'}</div>`).join(''),
      draw: (c) => {
        for (const s of list) {
          const svg = c.querySelector(`[data-spark="${CSS.escape(s.k)}"]`);
          if (svg) area(svg, s.spark, { h: dense() ? 30 : 54, color: css(s.level === 'ok' || s.level === 'off' ? (s.color || '--signal') : s.level === 'warn' ? '--flag' : '--bad'), width: 1.6, fill: 0.25, max: s.max ? Math.max(s.max, ...s.spark.filter((x) => x != null)) : undefined });
        }
      },
    };
  };

  // The main line is solid; the others also differ by dash, so color is never the only sign.
  const COLORS = ['--signal', '--line-2', '--line-3'], DASHES = [null, '6 4', '2 4'];
  const swatch = (s) => `<i style="background:${s.dash ? `repeating-linear-gradient(90deg,var(${s.color}) 0 ${s.dash[0]}px,transparent ${s.dash[0]}px ${Number(s.dash[0]) + 3}px)` : `var(${s.color})`}"></i>`;
  const seriesOf = (m) => {
    const names = Object.keys((H && H.latency) || {});
    const internet = names.filter((n) => n !== 'router'), out = [];
    internet.forEach((n, k) => out.push({ id: n, name: n === (H && H.main) ? `Internet (${n})` : n, color: COLORS[Math.min(k, 2)], dash: DASHES[Math.min(k, 2)] }));
    if (names.includes('router')) out.push({ id: 'router', name: 'Router', color: '--quiet' });
    return out;
  };
  const ranges = () => {
    const days = D.history_days || 90, r = [[1, '1 h'], [6, '6 h'], [24, '24 h'], [168, '7 d']];
    if (dense() && days >= 30) r.push([720, '30 d']);
    return r.filter(([h]) => h <= days * 24);
  };
  const cardLatency = (m) => {
    const series = seriesOf(m);
    const lossy = H ? Object.values(H.latency).flat().filter((b) => b[3] > 0).length : 0;
    const last = (id) => { const b = H && H.latency[id] || []; for (let k = b.length - 1; k >= 0; k--) if (b[k][1] != null) return b[k][1]; return null; };
    return {
      id: 'latency', span: 's8', cls: 'chart-card', key: JSON.stringify([H && [H.hours, H.latency], [...hidden], density]),
      html: `<div class="head"><h2>Latency</h2>${lossy ? see('quality', 'loss', `Loss in ${plural(lossy, 'stretch', 'stretches')}`, 'tag warn') : ''}<div class="seg" role="group" aria-label="Time range">${ranges().map(([h, t]) => `<button type="button" data-range="${h}" aria-pressed="${h === hours}">${t}</button>`).join('')}</div></div>
        <div class="legend">${series.map((s) => `<button type="button" data-series="${esc(s.id)}" aria-pressed="${!hidden.has(s.id)}">${swatch(s)}${esc(s.name)} <b>${ms(last(s.id))} ms</b></button>`).join('')}</div>
        <div class="plot"><svg id="chart" height="${dense() ? 236 : 300}" role="img" aria-label="Latency over the last ${hours < 48 ? plural(hours, 'hour') : plural(hours / 24, 'day')}"></svg><div class="tip" id="tip"></div></div>`,
      draw: (c) => drawLatency(c, series),
    };
  };
  const drawLatency = (c, series) => {
    const svg = c.querySelector('#chart'), tip = c.querySelector('#tip');
    const w = svg.clientWidth || 600, h = dense() ? 236 : 300, L = 34, B = 22, T = 10;
    svg.innerHTML = '';
    const shown = series.filter((s) => !hidden.has(s.id));
    const data = shown.map((s) => (H && H.latency[s.id]) || []);
    const has = data.some((d) => d.filter((b) => b[1] != null).length > 1);
    if (!has) {
      const t = el('text', { x: w / 2, y: h / 2, 'text-anchor': 'middle', fill: 'var(--quiet)', 'font-size': 14, 'font-family': 'Inter, sans-serif' }, svg);
      const lines = !H ? ['Loading the history…'] : w < 440 ? ['The chart fills in as the probe', 'takes readings: one a minute.'] : ['The chart fills in as the probe takes readings: one a minute.'];
      lines.forEach((line, k) => { el('tspan', { x: w / 2, dy: k ? 20 : 0 }, t).textContent = line; });
      return;
    }
    const all = data.flatMap((d) => d.map((b) => b[1])).filter((v) => v != null);
    const max = nice((Math.max(10, ...all) * 1.15) / 4) * 4;
    const len = Math.max(...data.map((d) => d.length));
    const X = (k) => L + (k / Math.max(1, len - 1)) * (w - L - 4);
    const Y = (v) => T + (1 - Math.min(v, max) / max) * (h - T - B);
    for (let g = 0; g <= 4; g++) {
      const v = (max / 4) * g;
      el('line', { x1: L, x2: w, y1: Y(v), y2: Y(v), stroke: 'var(--grid)', 'stroke-dasharray': g ? '2 4' : null }, svg);
      const t = el('text', { x: L - 8, y: Y(v) + 4, 'text-anchor': 'end', class: 'axis' }, svg); t.textContent = g ? (v % 1 ? v.toFixed(1) : v) : '0';
    }
    const first = data[0][0] && data[0][0][0], step = H.step;
    const ticks = w < 520 ? 3 : 6;
    for (let k = 0; k <= ticks; k++) {
      const at = first + ((len - 1) * step * k) / ticks;
      const t = el('text', { x: L + (k / ticks) * (w - L - 4), y: h - 4, 'text-anchor': k === 0 ? 'start' : k === ticks ? 'end' : 'middle', class: 'axis' }, svg);
      t.textContent = k === ticks ? 'now' : H.hours > 48 ? new Date(at * 1000).toLocaleDateString(undefined, { weekday: 'short', day: 'numeric' }) : new Date(at * 1000).toTimeString().slice(0, 5);
    }
    // Loss, marked along the bottom: taller for more.
    const lossy = new Map();
    data.forEach((d, j) => { if (shown[j].id !== 'router' || shown.length === 1) d.forEach((b, k) => { if (b[3] > 0) lossy.set(k, Math.max(lossy.get(k) || 0, b[3])); }); });
    for (const [k, v] of lossy) el('rect', { x: X(k) - 1.5, y: h - B - 4 - Math.min(10, v * 40), width: 3, height: 4 + Math.min(10, v * 40), rx: 1.5, fill: 'var(--bad)' }, svg);
    const f = glow(svg);
    shown.slice().reverse().forEach((s) => {
      const d = (H.latency[s.id] || []), color = css(s.color), lead = s === shown[0];
      const pts = d.map((b, k) => [X(k), b[1] == null ? null : Y(b[1])]);
      if (lead) {
        const top = d.map((b, k) => [X(k), b[2] == null ? null : Y(b[2])]);
        const id = 'ag' + gradN++;
        fade(svg, id, color, 0.3);
        const tr = runs(top), pr = runs(pts);
        tr.forEach((r, k) => { const p = pr[k]; if (p && r.length > 1 && p.length === r.length) el('path', { d: smooth(r) + ' L' + p.slice().reverse().map((q) => q.join(',')).join(' L') + ' Z', fill: color, 'fill-opacity': 0.08 }, svg); });
        for (const r of pr) if (r.length > 1) el('path', { d: smooth(r) + ` L${r[r.length - 1][0]},${Y(0)} L${r[0][0]},${Y(0)} Z`, fill: `url(#${id})` }, svg);
      }
      for (const r of runs(pts)) if (r.length > 1) el('path', { d: smooth(r), stroke: color, 'stroke-width': lead ? 2 : 1.5, 'stroke-dasharray': s.dash, fill: 'none', 'stroke-opacity': lead ? 1 : 0.8, filter: lead ? f : null }, svg);
      if (lead) {
        const end = pts.slice().reverse().find((p) => p[1] != null);
        if (end) { el('circle', { cx: end[0], cy: end[1], r: 9, fill: color, 'fill-opacity': 0.18 }, svg); el('circle', { cx: end[0], cy: end[1], r: 3.5, fill: color }, svg); }
      }
    });
    const cross = el('line', { y1: T, y2: h - B, stroke: 'var(--quiet)', 'stroke-opacity': 0.35, 'stroke-dasharray': '3 3', opacity: 0 }, svg);
    const dots = shown.map((s) => el('circle', { r: 4, fill: css(s.color), stroke: 'var(--bg)', 'stroke-width': 2, opacity: 0 }, svg));
    const at = (k) => {
      const t = first + k * step, dd = new Date(t * 1000);
      const when = H.hours > 24 ? dd.toLocaleDateString(undefined, { weekday: 'short' }) + ' ' + dd.toTimeString().slice(0, 5) : dd.toTimeString().slice(0, 5);
      return step > 60 ? `${when}, ${Math.round(step / 60)} min average` : when;
    };
    svg.onpointermove = (e) => {
      const k = Math.round(((e.clientX - svg.getBoundingClientRect().left - L) / (w - L - 4)) * (len - 1));
      if (k < 0 || k >= len) return;
      const px = X(k);
      cross.setAttribute('x1', px); cross.setAttribute('x2', px); cross.setAttribute('opacity', 1);
      let y0 = null;
      const rows = shown.map((s, j) => {
        const b = (H.latency[s.id] || [])[k];
        if (!b || b[1] == null) { dots[j].setAttribute('opacity', 0); return `<div><i style="background:var(${s.color})"></i>– <span class="faint">${esc(s.name)}</span></div>`; }
        if (y0 == null) y0 = Y(b[1]);
        dots[j].setAttribute('cx', px); dots[j].setAttribute('cy', Y(b[1])); dots[j].setAttribute('opacity', 1);
        return `<div><i style="background:var(${s.color})"></i>${ms(b[1])} ms <span class="faint">${esc(s.name)}${b[3] > 0 ? ` · ${(b[3] * 100).toFixed(1)}% lost` : ''}</span></div>`;
      });
      tip.innerHTML = `<b>${at(k)}</b>` + rows.join('');
      tip.style.left = Math.min(Math.max(px, 110), w - 110) + 'px'; tip.style.top = (y0 ?? h / 2) + 'px'; tip.style.opacity = 1;
    };
    svg.onpointerleave = () => { cross.setAttribute('opacity', 0); dots.forEach((x) => x.setAttribute('opacity', 0)); tip.style.opacity = 0; };
  };

  const callGrade = (s, lo, j) => s.avg_ms < 150 && j < 30 && lo < 1 ? ['Good', 'ok', 0.9] : s.avg_ms < 300 && j < 50 && lo < 3 ? ['Fair', 'warn', 0.55] : ['Poor', 'bad', 0.25];
  const cardCalls = (m) => {
    const s = m.main && m.main.last;
    if (!s || s.avg_ms == null) return null;
    const lo = m.loss(m.main) * 100, j = s.jitter_ms || 0;
    const grade = callGrade(s, lo, j);
    return {
      id: 'calls', span: 's3', key: JSON.stringify([s, density]),
      html: `<div class="head"><h2>${see('quality', 'calls', 'Calls')}</h2>${tag(grade[0], grade[1])}</div><div class="split"><svg class="ring" width="${dense() ? 72 : 96}" height="${dense() ? 72 : 96}" aria-hidden="true"></svg><div class="lg"><div>Round trip<span class="n">${ms(s.avg_ms)} ms</span></div><div>Jitter<span class="n">${ms(s.jitter_ms)} ms</span></div><div>Loss<span class="n">${lo.toFixed(1)}%</span></div>${dense() ? '' : '<div class="faint small">Good is under 150 ms, 30 ms jitter and 1% loss.</div>'}</div></div>`,
      draw: (c) => ring(c.querySelector('svg'), [[grade[2], css(grade[1] === 'ok' ? '--signal' : grade[1] === 'warn' ? '--flag' : '--bad')]], grade[0]),
    };
  };

  const cardNetwork = (m) => {
    const r = (m.i.routers || []).find((x) => x.download_bps != null || x.clients != null || x.gateways.length);
    if (!r) return null;
    const gw = r.gateways || [];
    return {
      id: 'network', span: 's4', key: JSON.stringify([r, seen.down.length, density]),
      html: `<div class="head"><h2>${see('router', r.name, 'Network activity')}</h2>${tag(r.name)}</div>${r.error ? `<p class="note bad">${esc(r.error)}</p>` : `
        <div class="minis"><div><b class="n">${mbps(r.download_bps)}</b><span>Mbps in</span></div><div><b class="n">${mbps(r.upload_bps)}</b><span>Mbps out</span></div><div><b class="n">${r.clients ?? r.devices ?? '–'}</b><span>${r.clients != null ? 'clients' : 'devices'}</span></div></div>
        ${r.traffic_note && r.download_bps == null ? `<p class="note warn">${esc(r.traffic_note)}</p>` : seen.down.length > 2 ? `<svg class="flow" width="100%" height="${dense() ? 84 : 110}" aria-label="Network activity since this page opened"></svg><div class="faint" style="font-size:12px">Since this page opened</div>` : '<p class="empty small">The graph fills in while this page is open.</p>'}
        ${gw.length ? `<div class="sub">Lines</div><div class="rows">${gw.map((g) => `<div class="row">${dot(g.state === 'online' ? 'ok' : g.state === 'down' ? 'bad' : 'warn')}<div><div class="name">${see('router', r.name, esc(g.name))}</div><div class="meta">${esc(g.detail || g.state)}</div></div><span class="val">${ms(g.rtt_ms)} ms</span></div>`).join('')}</div>` : ''}
        ${r.devices_offline.length ? `<p class="note bad">Offline: ${esc(r.devices_offline.join(', '))}</p>` : ''}`}`,
      draw: (c) => {
        const svg = c.querySelector('.flow'); if (!svg) return;
        svg.innerHTML = '';
        const w = svg.clientWidth, h = Number(svg.getAttribute('height')), mid = Math.round(h * 0.6);
        const sig = css('--signal'), s2 = css('--signal-2');
        const gi = 'fi' + gradN++, go = 'fo' + gradN++;
        fade(svg, gi, sig, 0.35); fade(svg, go, s2, 0.35, true);
        const f = glow(svg);
        const maxIn = Math.max(...seen.down) * 1.2 || 1, maxOut = Math.max(...seen.up) * 1.2 || 1, n = seen.down.length;
        const pi = seen.down.map((v, k) => [(k / (n - 1)) * w, mid - (v / maxIn) * (mid - 4)]);
        const po = seen.up.map((v, k) => [(k / (n - 1)) * w, mid + (v / maxOut) * (h - mid - 2)]);
        el('path', { d: smooth(pi) + ` L${w},${mid} L0,${mid} Z`, fill: `url(#${gi})` }, svg);
        el('path', { d: smooth(pi), stroke: sig, 'stroke-width': 1.75, fill: 'none', filter: f }, svg);
        if (po.length > 1) { el('path', { d: smooth(po) + ` L${w},${mid} L0,${mid} Z`, fill: `url(#${go})` }, svg); el('path', { d: smooth(po), stroke: s2, 'stroke-width': 1.5, fill: 'none' }, svg); }
        el('line', { x1: 0, x2: w, y1: mid, y2: mid, stroke: 'var(--grid)' }, svg);
      },
    };
  };

  const cardHeat = (m) => {
    if (!dense() || !H || !H.hourly || H.hourly.filter((x) => x[1] != null).length < 24) return null;
    return {
      id: 'heat', span: 's8', key: JSON.stringify([H.hourly]),
      html: `<div class="head"><h2>Latency by hour</h2><span class="faint" style="font-size:11.5px">Last 7 days · ${esc(H.main)}</span></div><svg class="heat" width="100%" height="190" role="img" aria-label="Latency by hour of day over the last 7 days"></svg><div class="split faint heatkey" style="font-size:11.5px;margin-top:6px;gap:8px;flex-wrap:wrap"></div>`,
      draw: (c) => {
        const svg = c.querySelector('.heat'), w = svg.clientWidth, h = 190, L = 40, B = 16, gap = 2;
        svg.innerHTML = '';
        const vals = H.hourly.map((x) => x[1]).filter((v) => v != null).sort((a, b) => a - b);
        const median = vals[Math.floor(vals.length / 2)], lo = vals[Math.floor(vals.length * 0.05)], hi = Math.max(median * 1.5, median + 5);
        const sig = css('--signal'), flag = css('--flag');
        const cw = (w - L) / 24, ch = (h - B) / 7;
        // Rows are days, oldest at the top; columns are hours of the day.
        const today = new Date(now() * 1000); today.setHours(0, 0, 0, 0);
        const start = today.getTime() / 1000 - 6 * 86400;
        const byHour = new Map(H.hourly.map((x) => [x[0], x[1]]));
        for (let d = 0; d < 7; d++) {
          const day = new Date((start + d * 86400) * 1000);
          const t = el('text', { x: 0, y: d * ch + ch / 2 + 3.5, class: 'axis' }, svg); t.textContent = d === 6 ? 'Today' : day.toLocaleDateString(undefined, { weekday: 'short' });
          for (let hr = 0; hr < 24; hr++) {
            const at = start + d * 86400 + hr * 3600, v = byHour.get(at);
            const x = L + hr * cw + gap / 2, y = d * ch + gap / 2;
            if (v == null) { el('rect', { x, y, width: cw - gap, height: ch - gap, rx: 3, fill: 'var(--grid)' }, svg); continue; }
            const k = Math.min(1, Math.max(0, (v - lo) / Math.max(1, hi - lo)));
            const r = el('rect', { x, y, width: cw - gap, height: ch - gap, rx: 3, fill: v > hi ? flag : sig, 'fill-opacity': v > hi ? 0.78 : 0.12 + k * 0.7 }, svg);
            el('title', {}, r).textContent = `${day.toLocaleDateString(undefined, { weekday: 'long' })} ${String(hr).padStart(2, '0')}:00 · ${ms(v)} ms`;
          }
        }
        for (const hr of [0, 6, 12, 18, 23]) { const t = el('text', { x: L + hr * cw + cw / 2, y: h - 2, 'text-anchor': 'middle', class: 'axis' }, svg); t.textContent = String(hr).padStart(2, '0'); }
        c.querySelector('.heatkey').innerHTML = `<span>Faster</span>${[0.15, 0.35, 0.55, 0.8].map((o) => `<i style="width:16px;height:9px;border-radius:2px;background:${sig};opacity:${o}"></i>`).join('')}<span>Slower</span><i style="width:16px;height:9px;border-radius:2px;background:${flag};opacity:.78;margin-left:8px"></i><span>Over ${ms(hi)} ms</span><span style="margin-left:auto">Usual ${ms(median)} ms</span>`;
      },
    };
  };

  const strip = (slots) => `<div class="strip" aria-hidden="true">${(slots || Array(48).fill(null)).map((x) => `<i class="${x == null ? 'none' : x[0] >= 0.999 ? '' : x[0] > 0.5 ? 'warn' : 'bad'}"></i>`).join('')}</div>`;
  const svcLevel = (s) => s.up === true ? 'ok' : s.up === false ? 'bad' : s.failures > 0 ? 'warn' : 'off';
  const cardServices = (m) => {
    if (!m.services.length) return null;
    const up = m.services.filter((s) => s.up === true).length, hs = (H && H.services) || {};
    const pctUp = (s) => hs[s.name] && hs[s.name].up != null ? (hs[s.name].up >= 0.9995 ? '100%' : (hs[s.name].up * 100).toFixed(1) + '%') : '–';
    const trend = (s) => mini(((hs[s.name] && hs[s.name].slots) || []).map((x) => x && x[1]), css('--signal'));
    const sorted = m.services.slice().sort((a, b) => (b.up === false) - (a.up === false));
    const body = dense()
      ? `<div class="tw svc"><table><thead><tr><th></th><th>Service</th><th>Last 24 hours</th><th class="n">Up</th><th class="n">Answer</th><th class="n">Trend</th></tr></thead><tbody>${sorted.map((s) => `<tr><td style="width:14px">${dot(svcLevel(s))}</td><td><div class="name">${see('service', s.name, esc(s.name))}</div><div class="meta mono">${esc(s.target)}</div></td><td style="width:38%">${strip(hs[s.name] && hs[s.name].slots)}</td><td class="n">${pctUp(s)}</td><td class="n">${s.up === false ? '<span style="color:var(--bad)">Down</span>' : ms(s.rtt_ms) + ' ms'}</td><td class="n">${trend(s)}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="rows">${sorted.map((s) => `<div class="row">${dot(svcLevel(s))}<div><div class="name">${see('service', s.name, esc(s.name))}</div><div class="meta mono">${esc(s.target)}</div>${strip(hs[s.name] && hs[s.name].slots)}</div><span class="val">${s.up === false ? '<span style="color:var(--bad)">Down</span>' : ms(s.rtt_ms) + ' ms'}<br><span class="faint" style="font-size:11.5px">${pctUp(s)} up</span></span></div>`).join('')}</div>`;
    const down = m.services.filter((s) => s.up === false);
    return {
      id: 'services', span: 's7', key: JSON.stringify([m.services, hs, density]),
      html: `<div class="head"><h2>Services</h2>${tag(`${up} of ${m.services.length} up`, down.length ? 'bad' : up === m.services.length ? 'ok' : '')}</div>${body}${down.map((s) => s.detail ? `<p class="note bad">${esc(s.name)}: ${esc(sentence(s.detail))}</p>` : '').join('')}`,
    };
  };

  const cardContainers = (m) => {
    const d = m.docker;
    if (!d) return null;
    if (d.error) return { id: 'containers', span: 's7', key: d.error, html: `<div class="head"><h2>Containers</h2>${d.setup ? tag('Not set up') : tag('Not reachable', 'warn')}</div><p class="note${d.setup ? '' : ' warn'}">${esc(d.error)}</p>${d.setup ? `<p class="note">Paste this into Terminal once, on the probe’s computer:</p><p class="note mono" style="overflow-wrap:anywhere;user-select:all">${esc(d.setup)}</p>` : ''}` };
    const res = d.resources && m.containers.some((c) => c.cpu != null || c.memory != null);
    const list = m.containers.slice().sort((a, b) => (b.problem - a.problem) || ((b.state === 'running') - (a.state === 'running')) || (res ? (b.cpu || 0) - (a.cpu || 0) : a.name.localeCompare(b.name)));
    const n = open.containers ? list.length : Math.min(list.length, dense() ? 8 : 6);
    const running = list.filter((c) => c.state === 'running').length;
    const cpu = list.reduce((t, c) => t + (c.cpu || 0), 0), mem = list.reduce((t, c) => t + (c.memory || 0), 0);
    const lvl = (c) => c.problem ? 'bad' : c.state === 'running' ? 'ok' : 'off';
    const mtr = (v, max, warn) => `<span class="meter${warn ? ' warn' : ''}"><span style="width:${Math.min(100, max ? (v / max) * 100 : 0)}%"></span></span>`;
    const cpuMax = Math.max(0.05, ...list.map((c) => c.cpu || 0));
    const memMax = d.memory_total || Math.max(1, ...list.map((c) => c.memory || 0));
    const rows = list.slice(0, n);
    const body = dense()
      ? `<div class="tw ctr${res ? ' res' : ''}"><table><thead><tr><th></th><th>Container</th>${res ? '<th>CPU</th><th>Memory</th><th class="n">Network</th>' : '<th>State</th>'}${res ? '<th class="n">Up for</th>' : ''}</tr></thead><tbody>${rows.map((c) => `<tr><td style="width:14px">${dot(lvl(c))}</td><td><div class="name mono" style="font-size:12.5px">${see('container', c.name, esc(c.name))}</div><div class="meta">${esc(c.image)}</div></td>${res ? `<td>${c.cpu != null ? mtr(c.cpu, cpuMax, c.cpu > 0.5) + `<span class="n" style="font-size:12px">${pct(c.cpu, 1)}%</span>` : '<span class="faint">–</span>'}</td><td>${c.memory != null ? mtr(c.memory, memMax) + `<span class="n" style="font-size:12px">${bytes(c.memory)}</span>` : '<span class="faint">–</span>'}</td><td class="n">${c.rx_bps != null ? perSec(c.rx_bps + c.tx_bps) : '–'}</td>` : `<td class="dim">${esc(c.status)}</td>`}${res ? `<td class="n dim">${esc((c.status.match(/^Up (.+?)( \(|$)/) || [])[1] || '')}</td>` : ''}</tr>`).join('')}</tbody></table></div>`
      : `<div class="rows">${rows.map((c) => `<div class="row" style="grid-template-columns:auto minmax(0,1fr) auto">${dot(lvl(c))}<div><div class="name mono" style="font-size:13px">${see('container', c.name, esc(c.name))}</div>${res && c.cpu != null ? `<div class="bar${c.cpu > 0.5 ? ' warn' : ''}"><span style="width:${Math.min(100, (c.cpu / cpuMax) * 100)}%"></span></div>` : `<div class="meta">${esc(c.status)}</div>`}</div><span class="val">${res ? `${c.cpu != null ? pct(c.cpu, 1) + '%' : '–'}<span class="faint"> · ${bytes(c.memory)}</span>` : ''}</span></div>`).join('')}</div>`;
    return {
      id: 'containers', span: 's7', key: JSON.stringify([d, open.containers, density]),
      html: `<div class="head"><h2>Containers</h2>${tag(`${running} running`, list.some((c) => c.problem) ? 'warn' : 'ok')}${res ? tag(`CPU ${pct(cpu)}%`) + tag(d.memory_total ? `${bytes(mem)} of ${bytes(d.memory_total)}` : bytes(mem)) : ''}</div>
        ${res && !dense() ? `<div class="minis"><div><b class="n">${pct(cpu)}%</b><span>CPU, all</span></div><div><b class="n">${bytes(mem)}</b><span>memory</span></div><div><b class="n">${list.filter((c) => c.problem).length}</b><span>in trouble</span></div></div>` : ''}
        ${list.length ? body : '<p class="empty">No containers on this host.</p>'}${showMore('containers', list.length, dense() ? 8 : 6)}
        ${d.resources ? (res ? (d.cpus ? `<p class="note">CPU is a share of all ${d.cpus} of the host's processors.</p>` : '') : '<p class="note">CPU and memory show from the next reading, in a minute.</p>') : '<p class="note">CPU, memory and network for each container come with a key on a paid plan. Add it in Settings.</p>'}`,
    };
  };

  // Plex and Jellyfin: who's watching, and whether each stream is converted on the fly.
  const cardMedia = (m) => {
    const servers = m.i.media || [];
    if (!servers.length) return null;
    const mbps = (k) => k == null ? '' : `${(k / 1000).toFixed(k < 10000 ? 1 : 0)} Mb/s`;
    const one = (s) => {
      const playing = s.streams || [];
      const converting = playing.filter((x) => x.transcode).length;
      const head = `<div class="head"><h2>${see('media', s.id, s.id === 'plex' ? 'Plex' : 'Jellyfin')}</h2>${s.up ? tag(playing.length ? `${playing.length} watching` : 'Nothing playing', 'ok') : tag('Not reachable', 'bad')}${converting ? tag(`${converting} converting`, 'warn') : ''}${s.remote_access === true ? tag('Reachable away', 'ok') : s.remote_access === false ? tag('Not reachable away', 'bad') : ''}</div>`;
      if (!s.up) return head + `<p class="note bad">${esc(s.error || '')}</p>`;
      const n = open['media-' + s.id] ? playing.length : Math.min(playing.length, 5);
      const rows = playing.slice(0, n).map((x) => `<div class="row" style="grid-template-columns:auto minmax(0,1fr) auto">${dot(x.transcode ? 'warn' : 'ok')}<div><div class="name">${see('media', s.id, esc(x.title))}</div><div class="meta">${esc([x.user, x.player, x.away ? 'away from home' : '', x.state === 'playing' ? '' : x.state].filter(Boolean).join(' · '))}</div></div><span class="val">${x.transcode ? 'Converting' : 'Direct'}<span class="faint">${x.bandwidth_kbps ? ' · ' + mbps(x.bandwidth_kbps) : ''}</span></span></div>`).join('');
      return head + (playing.length ? `<div class="rows">${rows}</div>${showMore('media-' + s.id, playing.length, 5)}` : '')
        + (converting ? `<p class="note">Converting works ${esc(s.name)} hard. If playback stutters, set the player to play the original quality.</p>` : '')
        + (s.remote_access === false ? `<p class="note bad">People away from home can't watch${s.remote_error ? ` (${esc(s.remote_error)})` : ''}. Check Remote Access in Plex's settings, and the router.</p>` : '')
        + (s.error ? `<p class="note warn">${esc(s.error)}</p>` : '')
        + (s.update_available ? `<p class="note">An update for ${esc(s.name)} is waiting.</p>` : '');
    };
    return { id: 'media', span: 's5', key: JSON.stringify([servers, open, density]), html: servers.map((s) => `<div class="whole">${one(s)}</div>`).join('<hr class="split-hr">') };
  };

  const evLevel = (k) => /down|failed|on_battery|exposed|outside_open|port_open|loss/.test(k) ? 'bad' : /high|expiring|ip_changed|resolver_changed|wan_|force/.test(k) ? 'warn' : /config|rolled|cert_issued|ddns_updated/.test(k) ? 'info' : '';
  const cardTimeline = (m) => {
    const ev = D.events || [], n = open.events ? ev.length : Math.min(ev.length, dense() ? 8 : 6);
    const body = !ev.length ? '<p class="empty">Nothing yet. Changes and problems show here.</p>'
      : dense() ? `<div class="log">${ev.slice(0, n).map((e) => `<div><time>${clock(e.at)}</time><span class="dot ${evLevel(e.kind)}"></span><p>${see('event', e.id, esc(e.message))}</p></div>`).join('')}</div>`
        : `<div>${ev.slice(0, n).map((e) => `<div class="ev"><span class="ic"><i class="${evLevel(e.kind)}"></i></span><div><p>${see('event', e.id, esc(e.message))}</p><time>${ago(e.at)}</time></div></div>`).join('')}</div>`;
    return { id: 'timeline', span: 's5', key: JSON.stringify([ev.map((e) => e.id), open.events, density, Math.floor(now() / 60)]), html: `<div class="head"><h2>Timeline</h2></div>${body}${showMore('events', ev.length, dense() ? 8 : 6)}` };
  };

  const cardDevices = (m) => {
    const lan = m.l.lan;
    if (!lan) return null;
    const devs = lan.devices.slice().sort((a, b) => b.first_seen - a.first_seen);
    const fresh = devs.filter((d) => d.first_seen > now() - 86400).length;
    const kinds = new Map();
    for (const d of devs) { const k = d.private_mac ? 'Private addresses' : d.vendor || 'Unknown makers'; kinds.set(k, (kinds.get(k) || 0) + 1); }
    let top = [...kinds].sort((a, b) => b[1] - a[1]);
    if (top.length > 5) top = top.slice(0, 4).concat([['Other', top.slice(4).reduce((t, x) => t + x[1], 0)]]);
    const shades = [1, 0.72, 0.5, 0.32, 0.18];
    const n = open.devices ? devs.length : Math.min(devs.length, dense() ? 4 : 5);
    return {
      id: 'devices', span: 's4', key: JSON.stringify([devs, open.devices, density]),
      html: `<div class="head"><h2>Devices on the network</h2>${tag(fresh ? `${fresh} new today` : esc(lan.subnet))}</div>
        ${devs.length ? '' : '<p class="empty">No devices seen yet. The probe looks every 5 minutes, and needs to be on the same network as them, with host networking in Docker.</p>'}
        <div class="split" style="margin-bottom:8px;${devs.length ? '' : 'display:none'}"><svg class="ring" width="${dense() ? 84 : 104}" height="${dense() ? 84 : 104}" aria-hidden="true"></svg><div class="lg">${top.map(([k, v], j) => `<div><span class="dot" style="opacity:${shades[j]}"></span>${esc(k)}<span class="n">${v}</span></div>`).join('')}</div></div>
        <div class="rows">${devs.slice(0, n).map((d) => `<div class="row">${dot(d.first_seen > now() - 86400 ? 'ok' : 'off')}<div><div class="name">${see('device', d.mac, esc(d.name || d.vendor || 'Unknown device'))}</div><div class="meta">${esc(d.name && d.vendor ? d.vendor + ' · ' : d.private_mac ? 'Private address · ' : '')}<span class="mono">${esc(d.ip)}</span></div></div>${d.first_seen > now() - 86400 ? tag('New', 'ok') : `<span class="val plain dim">${ago(d.first_seen)}</span>`}</div>`).join('')}</div>${showMore('devices', devs.length, dense() ? 4 : 5)}`,
      draw: (c) => ring(c.querySelector('svg'), top.map(([, v], j) => [v / Math.max(1, devs.length), `color-mix(in oklab, ${css('--signal')} ${shades[j] * 100}%, transparent)`]), String(devs.length), 'devices'),
    };
  };

  const cardTailscale = (m) => {
    const t = m.i.tailscale;
    if (!t) return null;
    if (t.error) return { id: 'tailscale', span: 's5', key: t.error, html: `<div class="head"><h2>Tailscale</h2>${tag(t.state === 'Stopped' ? 'Off' : 'Not reachable', 'warn')}</div><p class="note warn">${esc(t.error)}</p>` };
    const peers = t.peers.slice().sort((a, b) => (b.online - a.online) || a.name.localeCompare(b.name));
    const online = peers.filter((p) => p.online).length;
    const n = open.tailscale ? peers.length : Math.min(peers.length, dense() ? 7 : 6);
    const path = (p) => !p.online ? tag('Offline') : p.direct ? tag('Direct') : tag(p.relay ? `Relay ${p.relay}` : 'Relayed', 'warn');
    const self = t.host ? [{ name: t.host, os: 'This probe', ip: t.ip, here: true }] : [];
    const rows = self.concat(peers.slice(0, n));
    const body = dense()
      ? `<div class="tw"><table><thead><tr><th></th><th>Machine</th><th>Address</th><th>Path</th><th class="n">Round trip</th></tr></thead><tbody>${rows.map((p) => `<tr><td style="width:14px">${dot(p.here || p.online ? 'ok' : 'off')}</td><td><div class="name mono" style="font-size:12.5px">${see('peer', p.name, esc(p.name))}</div><div class="meta">${esc(p.os || '')}${p.exit_node ? ' · exit node' : ''}</div></td><td class="mono dim" style="font-size:12px">${esc(p.ip || '–')}</td><td>${p.here ? tag('Here') : path(p)}</td><td class="n">${p.here ? '–' : p.online ? ms(p.rtt_ms) + ' ms' : ''}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="rows">${rows.map((p) => `<div class="row">${dot(p.here || p.online ? 'ok' : 'off')}<div><div class="name mono" style="font-size:14px">${see('peer', p.name, esc(p.name))}</div><div class="meta">${esc(p.os || '')}</div></div><span class="val">${p.here ? tag('Here') : `${p.online ? ms(p.rtt_ms) + ' ms ' : ''}${path(p)}`}</span></div>`).join('')}</div>`;
    return {
      id: 'tailscale', span: 's5', key: JSON.stringify([t, open.tailscale, density]),
      html: `<div class="head"><h2>Tailscale</h2>${tag(`${online} online`, t.state === 'Running' ? 'ok' : 'warn')}${t.exit_node ? tag(`Exit node ${t.exit_node}`) : ''}</div>${t.state && t.state !== 'Running' ? `<p class="note warn">${t.state === 'Stopped' ? "Tailscale is off on the probe's computer." : t.state === 'Starting' ? "Tailscale is connecting on the probe's computer." : `Tailscale is ${esc(t.state)} on this machine.`}</p>` : ''}${body}${showMore('tailscale', peers.length, dense() ? 7 : 6)}`,
    };
  };

  const cardDns = (m) => {
    const rs = m.l.resolvers || [], fs = m.i.dns_filters || [];
    if (!rs.length && !fs.length) return null;
    const max = Math.max(20, ...rs.map((r) => r.ms || 0));
    const rewrites = rs.some((r) => r.rewrites_missing === true);
    const filters = fs.map((f, j) => f.error ? `<p class="note warn">${see('filter', f.name, esc(f.name), 'link')}: ${esc(f.error)}</p>` : `<div class="whole"><div class="sub">${see('filter', f.name, `${esc(f.name)} today`)}</div><div class="split"><svg class="ring" data-ring="${j}" width="72" height="72" aria-hidden="true"></svg><div class="lg"><div>Lookups<span class="n">${(f.queries ?? 0).toLocaleString()}</span></div><div>Blocked<span class="n">${(f.blocked ?? 0).toLocaleString()}</span></div>${f.top_clients[0] ? `<div>Busiest<span class="n">${esc(f.top_clients[0].client)}</span></div>` : ''}</div></div>${f.blocking === false ? `<p class="note warn">${f.paused_until ? `Blocking is paused for ${span(f.paused_until - now())}.` : 'Blocking is off.'}</p>` : ''}</div>`).join('');
    return {
      id: 'dns', span: 's4', key: JSON.stringify([rs, fs, density]),
      html: `<div class="head"><h2>DNS</h2>${rs.length ? tag(rewrites ? 'Answers changed' : 'No tampering', rewrites ? 'warn' : 'ok') : ''}</div>
        ${rs.length ? `<div class="rows">${rs.map((r) => `<div class="row" style="grid-template-columns:minmax(0,1fr) auto"><div><div class="name mono" style="font-size:13px">${see('resolver', r.address, esc(r.address))}</div>${r.error ? `<div class="meta" style="color:var(--bad)">${esc(r.error)}</div>` : `<div class="bar${r.ms > SLOW_DNS ? ' warn' : ''}"><span style="width:${Math.min(100, ((r.ms || 0) / max) * 100)}%"></span></div>`}</div><span class="val">${r.error ? '' : ms(r.ms) + ' ms'}</span></div>`).join('')}</div>` : ''}${filters}`,
      draw: (c) => fs.forEach((f, j) => { const s = c.querySelector(`[data-ring="${j}"]`); if (s) ring(s, [[f.blocked_share || 0, css('--signal')]], pct(f.blocked_share) + '%'); }),
    };
  };

  // Each machine: this probe's, those that report to it, and Macs running Dotquad Net.
  const MACHINE_KIND = { probe: 'This probe', reporter: 'Reports to this probe', mac: 'Mac with Dotquad Net', exporter: 'Read from its exporter' };
  // Thermal and memory levels, as macOS names them, in plain words.
  const HEAT = { fair: 'Warm', serious: 'Hot', critical: 'Very hot' };
  const MEMORY = { warning: 'Memory tight', critical: 'Memory very tight' };
  // What this browser shows of each machine. Choosing changes only this page, not what's read.
  const SHOW = [['apps', 'Busiest apps'], ['signed_in', 'Who’s signed in'], ['temperatures', 'Temperatures'], ['power', 'Power and batteries'], ['disks', 'Disk speed, health and filling'], ['network', 'Network health'], ['waiting', 'Waiting'], ['graphics', 'Graphics cards'], ['updates', 'Updates and restarts'], ['listening', 'Listening ports'], ['connected', 'Connected devices'], ['clock', 'Clock'], ['containers', 'Containers']];
  const SHARE = { apps: 'busiest apps', signed_in: 'who’s signed in', temperatures: 'temperatures', power: 'power and batteries', disk_io: 'disk speed', disk_health: 'disk health', network_health: 'network health', strain: 'waiting', gpu: 'graphics cards', updates: 'updates', listening: 'listening ports', connected: 'connected devices', clock: 'the clock' };
  const hiddenParts = new Set(JSON.parse(store.get('dq-machines-hide') || '[]'));
  const shows = (k) => !hiddenParts.has(k);
  // Each opened machine's last day, read when its details open and again every five minutes.
  const days = {};
  const readDay = async (id) => {
    const d = days[id] || (days[id] = { at: 0, points: null });
    if (d.busy || Date.now() - d.at < 300000) return;
    d.busy = true;
    try {
      const res = await fetch(`/machine.json?host=${encodeURIComponent(id)}`, { cache: 'no-store', credentials: 'same-origin' });
      if (res.ok) d.points = (await res.json()).points;
    } catch { /* The next try is in five minutes; the last chart stays. */ }
    d.at = Date.now(); d.busy = false;
    render();
  };
  const drawDay = (svg, points) => {
    const w = svg.clientWidth || 280, h = 104, L = 34, B = 20, T = 6;
    const X = (k) => L + (k / (points.length - 1)) * (w - L - 4), Y = (v) => T + (1 - Math.min(1, v)) * (h - T - B);
    svg.innerHTML = '';
    for (const v of [0, 0.5, 1]) {
      el('line', { x1: L, x2: w, y1: Y(v), y2: Y(v), stroke: 'var(--grid)', 'stroke-dasharray': v ? '2 4' : null }, svg);
      el('text', { x: L - 6, y: Y(v) + 4, 'text-anchor': 'end', class: 'axis' }, svg).textContent = v * 100 + '%';
    }
    for (const [f, a] of [[0, 'start'], [0.5, 'middle'], [1, 'end']]) {
      const k = Math.round(f * (points.length - 1));
      el('text', { x: X(k), y: h - 4, 'text-anchor': a, class: 'axis' }, svg).textContent = f === 1 ? 'now' : new Date(points[k][0] * 1000).toTimeString().slice(0, 5);
    }
    for (const [i, color] of [[2, '--quiet'], [1, '--signal']])
      for (const r of runs(points.map((p, k) => [X(k), p[i] == null ? null : Y(p[i])])))
        if (r.length > 1) el('path', { d: smooth(r), stroke: css(color), 'stroke-width': 1.75, fill: 'none' }, svg);
  };
  const cardMachines = (m) => {
    const all = m.l.resources || [];
    if (!all.length) return null;
    // Names for the addresses connected to a machine: Tailscale's, then the network's own.
    const known = new Map();
    for (const p of (m.i.tailscale && m.i.tailscale.peers) || []) if (p.ip) known.set(p.ip, esc(p.name));
    for (const d of (m.l.lan && m.l.lan.devices) || []) known.set(d.ip, see('device', d.mac, esc(d.name || d.vendor || 'Unknown device')));
    const t = now();
    const bar = (label, v, text, warn) => `<div class="mstat"><span>${label}</span><div class="bar${warn ? ' warn' : ''}"><span style="width:${Math.min(100, Math.max(0, (v || 0) * 100))}%"></span></div><b class="n">${text}</b></div>`;
    const one = (x, k) => {
      const r = x.reading || {}, live = x.kind === 'probe' || (r.at && t - r.at <= 120);
      const tot = (r.memory_total || 0) + (r.swap_total || 0);
      const mem = tot ? ((r.memory_used || 0) + (r.swap_used || 0)) / tot : null;
      const disk = (r.disks || []).reduce((a, d) => (!a || d.used / d.total > a.used / a.total ? d : a), null);
      const hot = shows('temperatures') ? (r.temperatures || [])[0] : null;
      const apps = shows('apps') ? r.apps || [] : [], who = shows('signed_in') ? r.signed_in || [] : [];
      const key = 'machine-' + x.id, more = open[key];
      const pw = shows('power') ? r.power : null, own = pw ? (pw.batteries || []).filter((b) => !b.device) : [], gadgets = pw ? (pw.batteries || []).filter((b) => b.device) : [];
      const disksOn = shows('disks');
      const io = disksOn ? r.disk_io || [] : [], gpus = shows('graphics') ? r.gpus || [] : [], ports = shows('listening') ? (r.listening || []).filter((p) => !p.local_only) : [], health = disksOn ? r.disk_health || [] : [];
      const guests = {};
      for (const c of shows('connected') ? r.connected || [] : []) (guests[c.address] = guests[c.address] || []).push(c.service || `Port ${c.port}`);
      const linked = Object.entries(guests);
      const st = shows('waiting') ? r.strain || {} : {}, up = shows('updates') ? r.updates : null;
      const filling = disksOn ? (r.disks || []).filter((d) => d.days_left != null && d.days_left < 30) : [];
      const sick = health.filter((h) => !h.ok);
      const off = shows('clock') && r.clock_offset_ms != null && Math.abs(r.clock_offset_ms) >= 1000 ? r.clock_offset_ms : null;
      const boxes = shows('containers') && x.kind === 'probe' && m.i.docker ? (m.i.docker.containers || []) : [];
      const waits = [['Processor', st.cpu], ['Memory', st.memory], ['Disks', st.io]].filter(([, v]) => v != null);
      const nets = shows('network') ? (r.interfaces || []).filter((i) => i.speed_mbps || i.signal_dbm || i.errors || i.drops) : [];
      const kept = (x.withheld || []).map((w) => SHARE[w]).filter(Boolean);
      const flags = [
        pw && pw.on_battery ? tag('On battery', 'bad') : '',
        up && up.restart_needed ? tag('Restart needed', 'warn') : '',
        sick.length ? tag(sick.length === 1 ? 'Disk failing' : `${sick.length} disks failing`, 'bad') : '',
        filling.some((d) => d.days_left < 7) ? tag('Disk filling', 'warn') : '',
        off != null ? tag('Clock wrong', 'warn') : '',
        st.thermal && HEAT[st.thermal] ? tag(HEAT[st.thermal], st.thermal === 'fair' ? '' : 'warn') : '',
        st.memory_level && MEMORY[st.memory_level] ? tag(MEMORY[st.memory_level], st.memory_level === 'critical' ? 'bad' : 'warn') : '',
      ].join('');
      const temps = shows('temperatures') ? r.temperatures || [] : [], heat = shows('temperatures') && r.strain ? r.strain.thermal : null;
      const offset = shows('clock') ? r.clock_offset_ms : null;
      const day = more && r.at ? days[x.id] : null, charted = day && day.points && day.points.filter((p) => p[1] != null).length > 1;
      const sec = (title, body) => `<h3 class="msub">${title}</h3>${body}`;
      const kv = (a, b) => `<div class="row" style="grid-template-columns:minmax(0,1fr) auto"><div>${a}</div><span class="val plain">${b}</span></div>`;
      const batt = (b) => kv(`<div class="name">${esc(b.name)}</div><div class="meta">${b.ups ? 'UPS · ' : b.device ? 'Device · ' : ''}${b.charging ? 'Charging' : b.minutes_left ? 'About ' + span(b.minutes_left * 60) + ' left' : b.device ? 'Its own battery' : 'Not charging'}</div>`, `<span${b.percent <= 20 && !b.charging ? ' style="color:var(--bad)"' : ''}>${Math.round(b.percent)}%</span>`);
      const away = live ? '' : ` · ${x.kind === 'mac' ? 'Away. Last heard' : 'Last heard'} ${ago(r.at).toLowerCase()}`;
      const app = (a) => `<tr><td><div class="name">${esc(a.name)}</div><div class="meta">${esc(a.user || '')}${a.processes > 1 ? `${a.user ? ' · ' : ''}${a.processes} processes` : ''}</div></td><td class="n">${pct(a.cpu, 1)}%</td><td class="n">${bytes(a.memory)}</td><td class="n">${a.disk_read_per_sec + a.disk_write_per_sec >= 1e3 ? perSec(a.disk_read_per_sec + a.disk_write_per_sec) : '–'}</td></tr>`;
      const person = (s) => `<div class="row" style="grid-template-columns:minmax(0,1fr) auto"><div><div class="name">${esc(s.user)}</div><div class="meta">${s.from ? 'From ' + esc(s.from) : s.line === 'console' ? 'At the machine' : esc(s.line)}${s.sessions > 1 ? ` · ${s.sessions} sessions` : ''}</div></div><span class="val plain">Since ${clock(s.since)}</span></div>`;
      return `<div class="machine${live ? '' : ' quiet'}">
        <div class="mhead">${dot(live ? 'ok' : 'off')}<div><div class="name">${esc(x.name)}</div><div class="meta">${esc(MACHINE_KIND[x.kind] || '')}${x.os ? ' · ' + esc(x.os) : ''}${away}</div></div></div>
        ${flags ? `<div class="mflags">${flags}</div>` : ''}
        ${kept.length ? `<p class="meta mnote">Kept on the machine: ${esc(kept.join(', '))}.</p>` : ''}
        ${r.at ? `<div class="mstats">${bar('CPU', r.cpu, pct(r.cpu) + '%', r.cpu > 0.9)}${bar('Memory', mem, pct(mem) + '%', mem > 0.9)}${disk ? bar(esc(disk.mount), disk.used / disk.total, bytes(disk.total - disk.used) + ' free', disk.used / disk.total > 0.9) : ''}</div>
        <div class="mline"><span>↓ ${perSec(r.rx_per_sec)}</span><span>↑ ${perSec(r.tx_per_sec)}</span>${r.load ? `<span>Load ${r.load[0].toFixed(2)}</span>` : ''}${hot ? `<span${hot.celsius >= 85 ? ' class="hot"' : ''}>${esc(hot.label)} ${Math.round(hot.celsius)} °C</span>` : ''}${r.uptime_secs ? `<span>Up ${span(r.uptime_secs)}</span>` : ''}${own[0] ? `<span${own[0].percent <= 20 && !own[0].charging ? ' class="hot"' : ''}>${pw.on_battery ? 'Battery' : own[0].charging ? 'Charging' : 'Battery'} ${Math.round(own[0].percent)}%</span>` : ''}${gpus[0] ? `<span>GPU ${pct(gpus[0].busy)}%</span>` : ''}${off != null ? `<span class="hot">Clock ${(Math.abs(off) / 1000).toFixed(1)} s ${off > 0 ? 'behind' : 'ahead'}</span>` : ''}${filling[0] ? `<span${filling[0].days_left < 7 ? ' class="hot"' : ''}>${esc(filling[0].mount)} full in ${filling[0].days_left < 1 ? Math.max(1, Math.round(filling[0].days_left * 24)) + ' h' : plural(Math.round(filling[0].days_left), 'day')}</span>` : ''}${boxes.length ? `<span>${plural(boxes.filter((c) => c.state === 'running').length, 'container')} running${boxes.some((c) => c.problem) ? `, ${boxes.filter((c) => c.problem).length} with a problem` : ''}</span>` : ''}</div>` : '<p class="empty">No reading yet.</p>'}
        ${r.at ? `<button type="button" class="more" data-more="${key}" aria-expanded="${!!more}">${more ? 'Hide details' : 'Details'}</button>` : ''}
        ${more && r.at ? sec('Last 24 hours', charted ? `<div class="legend daylg"><span><i style="background:var(--signal)"></i>Processor</span><span><i style="background:var(--quiet)"></i>Memory</span></div><svg class="day" data-day="${esc(x.id)}" width="100%" height="104" role="img" aria-label="Processor and memory over the last 24 hours"></svg>` : `<div class="meta mnote">${day && day.at ? 'The chart shows after about 20 minutes of readings.' : 'Loading the history…'}</div>`) : ''}
        ${more && r.swap_total ? sec('Memory', `<div class="mstats">${bar('Memory', r.memory_used / r.memory_total, `${bytes(r.memory_used)} of ${bytes(r.memory_total)}`, r.memory_used / r.memory_total > 0.9)}${bar('Swap', r.swap_used / r.swap_total, `${bytes(r.swap_used)} of ${bytes(r.swap_total)}`, r.swap_used / r.swap_total > 0.9)}</div>`) : ''}
        ${more && (r.disks || []).length ? sec('Disk space', `<div class="mstats">${r.disks.map((d) => bar(esc(d.mount), d.total ? d.used / d.total : 0, `${bytes(d.total - d.used)} free of ${bytes(d.total)}`, d.total && d.used / d.total > 0.9)).join('')}</div>`) : ''}
        ${more && (temps.length || heat) ? sec('Temperatures', `<div class="ports">${heat ? `<span>Heat <i>${HEAT[heat] || 'Normal'}</i></span>` : ''}${temps.map((c) => `<span>${esc(c.label)} <i${c.celsius >= Math.min(c.critical || 85, 100) ? ' style="color:var(--flag)"' : ''}>${Math.round(c.celsius)} °C</i></span>`).join('')}</div>`) : ''}
        ${more && (r.load || offset != null) ? sec('System', `<div class="rows">${r.load ? kv('<div class="name">Load</div><div class="meta">Over 1, 5 and 15 minutes</div>', r.load.map((v) => v.toFixed(2)).join(' · ')) : ''}${offset != null ? kv('<div class="name">Clock</div>', Math.abs(offset) < 1000 ? 'Right' : `<span style="color:var(--flag)">${(Math.abs(offset) / 1000).toFixed(1)} s ${offset > 0 ? 'behind' : 'ahead'}</span>`) : ''}</div>`) : ''}
        ${more && apps.length ? sec('Busiest apps', '') : ''}
        ${more && apps.length ? `<div class="tw"><table><thead><tr><th>App</th><th class="n">CPU</th><th class="n">Memory</th><th class="n">Disk</th></tr></thead><tbody>${apps.map(app).join('')}</tbody></table></div>` : ''}
        ${more && who.length ? `<h3 class="msub">Signed in</h3><div class="rows">${who.map(person).join('')}</div>` : ''}
        ${more && pw && (pw.batteries || []).length ? sec('Power', `<div class="rows">${kv('<div class="name">Power</div>', pw.on_battery ? 'On battery' : 'On mains')}${own.concat(gadgets).map(batt).join('')}</div>`) : ''}
        ${more && waits.length ? sec('Waiting', `<div class="meta mnote">How much of the time work waited for each. Above 20% the machine feels slow.</div><div class="mstats">${waits.map(([n, v]) => bar(n, v, pct(v) + '%', v > 0.2)).join('')}</div>`) : ''}
        ${more && (io.length || health.length || filling.length) ? sec('Disks', `<div class="rows">${io.map((d) => kv(`<div class="name mono">${esc(d.name)}</div><div class="meta">Read ${perSec(d.read_per_sec)} · Write ${perSec(d.write_per_sec)}</div>`, `${pct(d.busy)}% busy`)).join('')}${health.map((h) => kv(`<div class="name mono">${esc(h.name)}</div><div class="meta">${esc(h.model || '')}${h.celsius != null ? ` · ${Math.round(h.celsius)} °C` : ''}${h.worn_percent != null ? ` · ${Math.round(h.worn_percent)}% worn` : ''}</div>`, h.ok ? tag('Healthy', 'ok') : tag('Failing', 'bad'))).join('')}${filling.map((d) => kv(`<div class="name mono">${esc(d.mount)}</div><div class="meta">${bytes(d.total - d.used)} free, at the last day’s pace</div>`, `Full in ${d.days_left < 1 ? Math.max(1, Math.round(d.days_left * 24)) + ' h' : plural(Math.round(d.days_left), 'day')}`)).join('')}</div>`) : ''}
        ${more && nets.length ? sec('Network', `<div class="rows">${r.interfaces.map((i) => kv(`<div class="name mono">${esc(i.name)}</div><div class="meta">↓ ${perSec(i.rx_per_sec)} · ↑ ${perSec(i.tx_per_sec)}${i.signal_dbm ? ` · Wi‑Fi ${i.signal_dbm} dBm` : ''}${i.errors || i.drops ? ` · <span style="color:var(--flag)">${plural(i.errors, 'error')}, ${i.drops} dropped</span>` : ''}</div>`, i.speed_mbps ? (i.speed_mbps >= 1000 ? `${i.speed_mbps / 1000} Gb/s` : `${i.speed_mbps} Mb/s`) : '')).join('')}</div>`) : ''}
        ${more && gpus.length ? sec('Graphics', `<div class="mstats">${gpus.map((g) => bar(esc(g.name), g.busy, pct(g.busy) + '%', g.busy > 0.9)).join('')}</div><div class="mline">${gpus.map((g) => `<span>${esc(g.name)}: ${g.memory_total ? bytes(g.memory_used) + ' of ' + bytes(g.memory_total) : ''}${g.celsius != null ? ` · ${Math.round(g.celsius)} °C` : ''}</span>`).join('')}</div>`) : ''}
        ${more && up && (up.pending != null || up.restart_needed) ? sec('Updates', `<div class="rows">${up.pending != null ? kv('<div class="name">Waiting to install</div>', `${up.pending}${up.security ? ` · ${up.security} security` : ''}`) : ''}${up.restart_needed ? kv('<div class="name">Restart</div>', 'Needed') : ''}</div>`) : ''}
        ${more && ports.length ? sec('Listening', `<div class="meta mnote">Ports other devices on the network can reach.</div><div class="ports">${ports.map((p) => `<span class="mono">${p.port}${p.service ? ` <i>${esc(p.service)}</i>` : ''}</span>`).join('')}</div>`) : ''}
        ${more && linked.length ? sec('Connected devices', `<div class="rows">${linked.map(([ip, uses]) => kv(`<div class="name">${known.get(ip) || `<span class="mono">${esc(ip)}</span>`}</div><div class="meta">${esc([...new Set(uses)].join(', '))}</div>`, known.has(ip) ? `<span class="mono">${esc(ip)}</span>` : '')).join('')}</div>`) : ''}
      </div>`;
    };
    const opened = all.filter((x) => open['machine-' + x.id] && x.reading && x.reading.at);
    opened.forEach((x) => readDay(x.id));
    const quiet = all.filter((x) => x.kind === 'reporter' && x.reading && t - x.reading.at > 120).length;
    return {
      id: 'machines', span: 's8', key: JSON.stringify([all, Object.keys(open).filter((k) => k.startsWith('machine-') && open[k]), open.mshow, [...hiddenParts], density, Math.floor(t / 30), opened.map((x) => (days[x.id] || {}).at)]),
      html: `<div class="head"><h2>Machines</h2>${tag(plural(all.length, 'machine'), quiet ? 'warn' : 'ok')}<button type="button" class="small mshow-btn" data-mshow-menu aria-expanded="${!!open.mshow}">Show${hiddenParts.size ? ` · ${SHOW.length - hiddenParts.size} of ${SHOW.length}` : ''}</button></div>${open.mshow ? `<div class="mshow"><p class="meta mnote">What this browser shows of each machine. It changes only this page.</p>${SHOW.map(([k, l]) => `<button type="button" data-mshow="${k}" aria-pressed="${shows(k)}">${shows(k) ? '✓ ' : ''}${esc(l)}</button>`).join('')}</div>` : ''}<div class="machines">${all.map(one).join('')}</div>`,
      draw: (c) => c.querySelectorAll('[data-day]').forEach((svg) => drawDay(svg, days[svg.dataset.day].points)),
    };
  };

  const cardPower = (m) => {
    if (!m.i.nut) return null;
    const n = m.i.nut;
    if (n.error && !m.ups.length) return { id: 'power', span: 's3', key: n.error, html: `<div class="head"><h2>Power</h2>${tag('Not reachable', 'warn')}</div><p class="note warn">${esc(n.error)}</p>` };
    return {
      id: 'power', span: 's3', key: JSON.stringify([m.ups, density]),
      html: m.ups.map((u, j) => `<div class="whole"><div class="head"><h2>${see('ups', u.name, esc(m.ups.length > 1 ? u.model || u.name : 'Power'))}</h2>${tag(u.on_battery ? 'On battery' : 'On mains', u.on_battery ? 'bad' : 'ok')}</div><div class="split"><svg class="ring" data-ups="${j}" width="${dense() ? 72 : 84}" height="${dense() ? 72 : 84}" aria-hidden="true"></svg><div class="lg"><div>Battery<span class="n">${pct(u.charge)}%</span></div><div>Load<span class="n">${pct(u.load)}%</span></div><div>Would last<span class="n">${u.runtime_seconds ? span(u.runtime_seconds) : '–'}</span></div></div></div>${u.replace_battery ? '<p class="note bad">Replace the battery.</p>' : ''}</div>`).join(''),
      draw: (c) => m.ups.forEach((u, j) => ring(c.querySelector(`[data-ups="${j}"]`), [[u.charge || 0, css(u.on_battery ? '--bad' : '--signal')]], pct(u.charge) + '%')),
    };
  };

  const cardCerts = (m) => {
    const cs = m.l.certificates || [], ds = m.l.domains || [];
    if (!cs.length && !ds.length) return null;
    const soon = cs.filter((c) => c.days_left != null && c.days_left < 14).length;
    const lv = certLevel;
    return {
      id: 'certs', span: 's4', key: JSON.stringify([cs, ds]),
      html: `<div class="head"><h2>Certificates and domains</h2>${soon ? tag(`${soon} end${soon === 1 ? 's' : ''} soon`, 'warn') : tag('All current', 'ok')}</div>
        <div class="rows">${cs.map((c) => `<div class="row" style="grid-template-columns:minmax(0,1fr) auto"><div><div class="name mono" style="font-size:13px">${see('cert', c.host, esc(c.host))}</div>${c.error ? `<div class="meta" style="color:var(--bad)">${esc(c.error)}</div>` : `<div class="bar ${lv(c.days_left) === 'ok' ? '' : 'warn'}"><span style="width:${Math.min(100, Math.max(2, (c.days_left / 90) * 100))}%"></span></div>${c.untrusted_reason ? `<div class="meta" style="color:var(--flag)">${esc(c.untrusted_reason)}</div>` : ''}`}</div><span class="val" style="${lv(c.days_left) === 'ok' ? '' : `color:var(--${lv(c.days_left) === 'bad' ? 'bad' : 'flag'})`}">${c.days_left == null ? '' : c.days_left < 0 ? 'Expired' : plural(c.days_left, 'day')}</span></div>`).join('')}
        ${ds.map((d) => `<div class="row" style="grid-template-columns:minmax(0,1fr) auto"><div><div class="name mono" style="font-size:13px">${see('domain', d.domain, esc(d.domain))}</div><div class="meta">${d.error ? esc(d.error) : `Domain · ${plural(d.problems || 0, 'problem')}`}</div></div><span class="val">${d.grade ? tag(d.grade, gradeLevel(d.grade)) : ''}</span></div>`).join('')}</div>`,
    };
  };

  const cardProviders = (m) => {
    const sp = m.l.status_pages || [];
    if (!sp.length) return null;
    const lv = providerLevel;
    return {
      id: 'providers', span: 's4', key: JSON.stringify(sp),
      html: `<div class="head"><h2>Providers</h2></div><div class="rows">${sp.map((s) => `<div class="row">${dot(lv(s))}<div><div class="name">${see('provider', s.id, esc(s.name))}</div><div class="meta">${esc(s.error || s.description || '')}</div></div><span></span></div>`).join('')}</div>`,
    };
  };

  const cardAdd = (m) => {
    const l = m.l, i = m.i, missing = [];
    if (!m.services.length) missing.push(['Services', 'your media server, NAS or anything with an address']);
    if (!i.docker) missing.push(['Docker', "this host's containers and their health"]);
    if (!i.tailscale) missing.push(['Tailscale', 'machines on your tailnet']);
    if (!(i.dns_filters || []).length) missing.push(['Pi-hole or AdGuard Home', 'lookups and blocking']);
    if (!(i.routers || []).length) missing.push(['Your router', 'UniFi or OPNsense, for traffic and clients']);
    if (!i.nut) missing.push(['A UPS', 'battery and power cuts, through NUT']);
    if (!(i.media || []).length) missing.push(['Plex or Jellyfin', "who's watching, and whether it's struggling"]);
    if (!l.ddns) missing.push(['Dynamic DNS', 'names that follow your address']);
    if (!(l.certificates || []).length) missing.push(['Certificates', 'a warning before one ends']);
    const off = l.off || [];
    if (!missing.length && !off.length) return null;
    return {
      id: 'add', span: 's4', key: JSON.stringify([missing, off]),
      html: `<div class="head"><h2>Add to this page</h2><a class="small" href="/settings">Settings</a></div>${missing.length ? `<ul class="addlist">${missing.slice(0, 6).map(([a, b]) => `<li>${dot('off')}<div>${esc(a)} <span>· ${esc(b)}</span></div></li>`).join('')}</ul>` : ''}${off.map((o) => `<p class="note">${esc(o.reason)}</p>`).join('')}`,
    };
  };

  // ------------------------------------------------------------------ details
  // Everything on the page that has a state opens this panel: what's wrong, what to do about it,
  // and every reading the probe has. It's drawn again with each update, so it stays current.
  const when = (t) => t ? new Date(t * 1000).toLocaleString(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : null;
  const h3 = (t) => `<h3>${esc(t)}</h3>`;
  // Name and value, leaving out what isn't known. Values are HTML.
  const facts = (rows) => { const r = rows.filter(([, v]) => v != null && v !== ''); return r.length ? `<dl class="facts">${r.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''; };
  const code = (v) => v ? `<span class="mono">${esc(v)}</span>` : null;
  const wrong = (level, text) => text ? `<p class="lead ${level}">${dot(level)}<span>${esc(sentence(text))}</span></p>` : '';
  const todo = (...steps) => { const s = steps.filter(Boolean); return s.length ? h3('What to do') + (s.length === 1 ? `<p>${esc(s[0])}</p>` : `<ol>${s.map((x) => `<li>${esc(x)}</li>`).join('')}</ol>`) : ''; };
  const past = (...targets) => {
    const ev = (D.events || []).filter((e) => targets.includes(e.target)).slice(0, 8);
    return ev.length ? h3('Recent changes') + `<ul class="past">${ev.map((e) => `<li>${dot({ bad: 'bad', warn: 'warn' }[evLevel(e.kind)] || 'ok')}<div><p>${esc(e.message)}</p><time>${when(e.at)}</time></div></li>`).join('')}</ul>` : '';
  };
  const out = (url, text) => `<p><a href="${esc(url)}" target="_blank" rel="noreferrer">${esc(text)}</a></p>`;
  const settings = (section, text) => `<p><a href="/settings#s-${section}">${esc(text)}</a></p>`;
  const rowsOf = (items) => `<div class="rows">${items.map(([level, kind, id, name, meta, val]) => `<div class="row">${dot(level)}<div><div class="name">${see(kind, id, esc(name))}</div>${meta ? `<div class="meta">${esc(meta)}</div>` : ''}</div><span class="val plain">${val || ''}</span></div>`).join('')}</div>`;
  const yes = (v, a, b) => v == null ? null : v ? a : b;

  const serviceSteps = (s) => {
    const d = s.detail || '';
    if (/refused/.test(d)) return ['The machine is on, but nothing answers at this address. Start the program again.', 'If it is running, check that the port is right in Settings › Services.'];
    if (/certificate/.test(d)) return ['If you made the certificate yourself, turn on Self-signed for this service in Settings › Services.', 'If not, the certificate may have run out, or be for another name. Renew it.'];
    if (/HTTP 40[13]/.test(d)) return ['The program is running, but asks for a sign-in at this address. Use an address that opens without one, such as its health page, in Settings › Services.'];
    if (/HTTP 404/.test(d)) return ['The program is running, but has no page at this address. Check the address in Settings › Services.'];
    if (/HTTP 5/.test(d)) return ['The program answers, but with an error of its own. Restart it, and look at its log if the error comes back.'];
    if (/couldn't find/.test(d)) return ['The name in the address leads nowhere. Check its spelling in Settings › Services, or use the IP address.'];
    return ['Check that the machine it runs on is on and connected.', 'Check that the program is running, and restart it.', "If both are fine, a firewall may be blocking the probe."];
  };
  const NEXT = {
    link_down: 'If it happens often, note the times below and give them to your provider.', loss_high: "If the router was fine at the time, it's likely your provider. Call them and say you see packet loss.", latency_high: 'Check for a big download or backup at that time. If there was none, ask your provider.',
    new_device: "If you don't know this device, change your Wi‑Fi password.", rogue_dhcp: 'Find the device at this address. If it isn\'t yours, unplug it: it can send your devices to the wrong place.',
    port_open: "If you didn't open it on purpose, close it in your router's settings.", probe_exposed: "In your router's settings, remove the port forward that leads to this probe.",
    cert_unexpected: "If neither you nor your web host asked for this certificate, change your domain account's password and tell the company that issued it.",
    ip_changed: 'If something uses the old address, such as a firewall rule or a VPN, change it there.', dns_tampering: "Setting your router's DNS server to 1.1.1.1 stops it.",
    remote_access_down: "Check Remote Access in Plex's settings, and the router.",
  };
  const evFind = (m, e) => {
    const l = m.l, t = e.target, k = e.kind;
    if (/^service/.test(k) && m.services.some((s) => s.name === t)) return ['service', t];
    if (/^container/.test(k) && m.containers.some((c) => c.name === t)) return ['container', t];
    if (k === 'new_device' && l.lan && l.lan.devices.some((d) => d.mac === t)) return ['device', t];
    if (k === 'cert_expiring' && (l.certificates || []).some((c) => c.host === t)) return ['cert', t];
    if (/^ddns/.test(k) && (l.ddns || []).some((r) => r.name === t)) return ['ddns', t];
    if (/^ups/.test(k) && m.ups.some((u) => u.name === t)) return ['ups', t];
    if (/^provider/.test(k)) { const s = (l.status_pages || []).find((x) => x.name === t || x.id === t); if (s) return ['provider', s.id]; }
    if (/latency|loss/.test(k)) return ['quality', k === 'loss_high' ? 'loss' : 'latency'];
    if (/^link|^wan/.test(k)) return ['link', ''];
    if (/^port_open|^probe_exposed/.test(k) && l.outside) return ['outside', ''];
    return null;
  };

  const QUALITY = {
    latency: ['Latency', 'How long a message takes to reach the internet and come back. Lower is better: under 50 ms, everything feels instant.'],
    jitter: ['Jitter', 'How much the round trip varies from one message to the next. Under 5 ms is steady. Above 30 ms, calls and games break up.'],
    loss: ['Loss', 'Messages that never got an answer. A healthy connection loses none. From about 1%, calls break up and pages stall.'],
    calls: ['Calls', 'How a voice or video call would hold up right now. Good is under 150 ms, 30 ms jitter and 1% loss.'],
  };

  // Each kind of thing gives a title, a tag and its HTML; null when it's gone from the readings.
  const DETAIL = {
    domain: (m, id) => {
      const d = (m.l.domains || []).find((x) => x.domain === id);
      if (!d) return null;
      const all = (d.sections || []).flatMap((s) => (s.findings || []).map((f) => ({ ...f, area: s.title })));
      const first = all.filter((f) => f.level === 'fail').sort((a, b) => b.points - a.points), rest = all.filter((f) => f.level !== 'fail').sort((a, b) => b.points - a.points);
      const group = (title, list, lv) => list.length ? h3(`${title} (${list.length})`) + `<ul class="find">${list.map((f) => `<li>${dot(lv)}<div><b>${esc(f.title)}</b><span class="meta">${esc(f.area)}</span>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}</div></li>`).join('')}</ul>` : '';
      const here = d.points_to && (d.points_to === m.l.public.ipv4 ? 'your public address' : null);
      return {
        title: d.domain, tag: d.grade ? tag(`Grade ${d.grade}`, gradeLevel(d.grade)) : '',
        html: (d.error ? wrong('warn', d.error) : all.length ? '' : d.problems ? `<p>The list comes with the next check, within a day.</p>` : wrong('ok', 'Nothing to fix'))
          + group('Fix first', first, 'bad') + group('Worth fixing', rest, 'warn')
          + ((d.sections || []).length ? h3('What was checked') + `<div class="rows">${d.sections.map((s) => `<div class="row two"><div><div class="name">${esc(s.title)}</div><div class="meta">${esc(s.summary)}</div></div><span class="val">${s.grade ? tag(s.grade, gradeLevel(s.grade)) : ''}</span></div>`).join('')}</div>` : '')
          + facts([['Score', d.score == null ? null : `${d.score} of 100`], ['Points to', d.points_to ? code(d.points_to) + (here ? `, ${here}` : '') : null], ['Checked', when(d.checked_at)]])
          + out(`https://dotquad.app/check/${encodeURIComponent(d.domain)}`, 'Check it again on dotquad.app') + past(d.domain),
      };
    },
    cert: (m, id) => {
      const c = (m.l.certificates || []).find((x) => x.host === id);
      if (!c) return null;
      const lv = c.error ? 'bad' : certLevel(c.days_left), gone = c.days_left != null && c.days_left < 0;
      return {
        title: c.host, tag: c.error ? tag('Not read', 'bad') : c.days_left == null ? '' : tag(gone ? 'Expired' : `${plural(c.days_left, 'day')} left`, lv),
        html: (c.error ? wrong('bad', c.error) + todo('Check that the site is up and the address is right in Settings › Certificates and domains.')
          : lv !== 'ok' ? wrong(lv, gone ? 'It has expired, so visitors see a warning' : `It ends in ${plural(c.days_left, 'day')}. After that, visitors see a warning`) + todo('Renew it with the company or program that issued it.', "If it should renew by itself, look at that program's log to see why it didn't.") : '')
          + (c.untrusted_reason ? wrong('warn', c.untrusted_reason) + `<p>Browsers warn about it unless the device was told to trust it. That's normal for one you made yourself.</p>` : '')
          + facts([['For', code(c.subject)], ['Issued by', c.issuer && esc(c.issuer)], ['Ends', when(c.expires_at)], ['Trusted by browsers', yes(c.trusted, 'Yes', 'No')], ['Checked', when(c.checked_at)]]) + past(c.host),
      };
    },
    service: (m, id) => {
      const s = m.services.find((x) => x.name === id);
      if (!s) return null;
      const h = ((H && H.services) || {})[s.name], lv = svcLevel(s);
      return {
        title: s.name, tag: tag({ ok: 'Up', bad: 'Down', warn: 'Not answering', off: 'Not checked yet' }[lv], lv === 'off' ? '' : lv),
        html: (lv === 'bad' || lv === 'warn' ? wrong(lv, s.detail || (s.up == null ? "It hasn't answered yet" : 'It stopped answering')) + todo(...serviceSteps(s)) : '')
          + (h && h.slots ? h3('Last 24 hours') + strip(h.slots) + '<div class="ends"><span>24 h ago</span><span>Now</span></div>' : '')
          + facts([['Address', code(s.target)], [s.up === false ? 'Down for' : 'Up for', s.up != null && s.since ? span(now() - s.since) : null], ['Up, last 24 hours', h && h.up != null ? (h.up * 100).toFixed(h.up >= 0.9995 ? 0 : 1) + '%' : null], ['Answers in', s.rtt_ms != null && s.up !== false ? ms(s.rtt_ms) + ' ms' : null], ['Answer', s.up !== false && s.detail ? esc(s.detail) : null], ['Checked by', s.source === 'uptime_kuma' ? 'Uptime Kuma' : 'This probe'], ['Checked', when(s.checked_at)]]) + past(s.name),
      };
    },
    container: (m, id) => {
      const c = m.containers.find((x) => x.name === id);
      if (!c) return null;
      const why = c.health === 'unhealthy' ? "It's running, but fails its own health check" : c.state === 'restarting' ? 'It keeps stopping and starting again' : 'It stopped with an error';
      return {
        title: c.name, tag: tag(c.problem ? 'In trouble' : c.state === 'running' ? 'Running' : 'Stopped', c.problem ? 'bad' : c.state === 'running' ? 'ok' : ''),
        html: (c.problem ? wrong('bad', why) + todo('Restart it.', `If it happens again, read the end of its log: open the container in your Docker app, or run “docker logs --tail 50 ${c.name}”. The last lines usually say why.`) : '')
          + facts([['State', esc(c.status || c.state)], ['Health check', c.health ? esc({ healthy: 'Passing', unhealthy: 'Failing', starting: 'Starting' }[c.health] || c.health) : 'None set'], ['Image', code(c.image)], ['Processor', c.cpu != null ? pct(c.cpu, 1) + '%' : null], ['Memory', c.memory != null ? bytes(c.memory) + (c.memory_limit ? ` of ${bytes(c.memory_limit)}` : '') : null], ['Network in', c.rx_bps != null ? perSec(c.rx_bps) : null], ['Network out', c.tx_bps != null ? perSec(c.tx_bps) : null], ['Since', when(c.since)]]) + past(c.name),
      };
    },
    containers: (m) => ({
      title: 'Containers', tag: tag(`${m.containers.filter((c) => c.state === 'running').length} of ${m.containers.length} running`),
      html: rowsOf(m.containers.slice().sort((a, b) => (b.problem - a.problem) || a.name.localeCompare(b.name)).map((c) => [c.problem ? 'bad' : c.state === 'running' ? 'ok' : 'off', 'container', c.name, c.name, c.status])),
    }),
    device: (m, id) => {
      const d = m.l.lan && m.l.lan.devices.find((x) => x.mac === id);
      if (!d) return null;
      const fresh = d.first_seen > now() - 86400;
      return {
        title: d.name || d.vendor || 'Unknown device', tag: fresh ? tag('New today', 'ok') : '',
        html: (fresh || (!d.name && !d.vendor) ? h3("Don't recognise it?") + `<ol><li>Look for its address on your own phones, computers and smart devices: it's in their Wi‑Fi settings.</li><li>If it isn't yours, change your Wi‑Fi password. Every device then has to sign in again.</li></ol>` : '')
          + facts([['Name', d.name ? esc(d.name) : 'It doesn\'t give one'], ['Maker', d.vendor ? esc(d.vendor) : d.private_mac ? 'Hidden by its private address' : 'Not known'], ['IP address', code(d.ip)], ['Hardware address', /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(d.mac) ? code(d.mac) : null], ['First seen', when(d.first_seen)], ['Last seen', when(d.last_seen)]])
          + (d.private_mac ? '<p class="quiet">Phones and laptops use a private address on Wi‑Fi so they can\'t be followed between networks. It can change, and then the device shows here as new.</p>' : '') + past(d.mac),
      };
    },
    devices: (m) => m.l.lan && ({
      title: 'Devices on the network', tag: tag(plural(m.l.lan.devices.length, 'device')),
      html: rowsOf(m.l.lan.devices.slice().sort((a, b) => b.first_seen - a.first_seen).map((d) => [d.first_seen > now() - 86400 ? 'ok' : 'off', 'device', d.mac, d.name || d.vendor || 'Unknown device', d.ip, d.first_seen > now() - 86400 ? tag('New', 'ok') : esc(ago(d.first_seen))])) + facts([['Network', code(m.l.lan.subnet)], ['Checked', when(m.l.lan.checked_at)]]),
    }),
    resolver: (m, id) => {
      const r = (m.l.resolvers || []).find((x) => x.address === id);
      if (!r) return null;
      const slow = r.ms > SLOW_DNS, filter = dnsFilterAt(m.i, r);
      const steps = dnsSteps(m.i, r, m.issues.some((x) => x.key === 'link')), why = dnsWhy(r).map((x) => `<p>${esc(x)}</p>`).join('');
      return {
        title: `DNS server ${r.address}`, tag: r.error ? tag('Not answering', 'bad') : r.rewrites_missing ? tag('Changes answers', 'warn') : slow ? tag('Slow', 'warn') : tag('Working', 'ok'),
        html: (r.error ? wrong('bad', r.error) + why + todo(...steps) : '')
          + (slow ? wrong('warn', `It takes ${ms(r.ms)} ms to look a name up, so every new site waits that long before it starts to load`) + why + todo(...steps) : '')
          + (r.rewrites_missing ? wrong('warn', "Names that don't exist get an answer anyway, usually because your provider sends them to a search page") + todo(filter ? `In ${filter.name}'s settings, choose 1.1.1.1 as its upstream DNS server.` : "Set your router's DNS server to 1.1.1.1.") : '')
          + '<p class="quiet">A DNS server turns a name such as example.com into an address your device can connect to.</p>'
          + facts([['Answers in', r.ms != null ? ms(r.ms) + ' ms' : null], ['Usual', r.usual_ms != null ? ms(r.usual_ms) + ' ms' : null], ['Slow since', slow ? when(r.slow_since) : null], ['A name it already knows', r.known_ms != null ? ms(r.known_ms) + ' ms' : null], [r.compared ? `${r.compared.address}, to compare` : '', r.compared ? (r.compared.ms != null ? ms(r.compared.ms) + ' ms' : 'No answer') : null], ["Names that don't exist", yes(r.rewrites_missing == null ? null : !r.rewrites_missing, 'Correctly reported as missing', 'Answered anyway')], ['Checked', when(r.checked_at)]]) + past(r.address),
      };
    },
    dns: (m) => {
      const rs = m.l.resolvers || [];
      if (rs.length === 1) return DETAIL.resolver(m, rs[0].address);
      return { title: 'DNS servers', tag: '', html: rowsOf(rs.map((r) => [r.error ? 'bad' : r.rewrites_missing || r.ms > SLOW_DNS ? 'warn' : 'ok', 'resolver', r.address, r.address, r.error || (r.rewrites_missing ? 'Changes answers' : r.ms > SLOW_DNS ? 'Slow' : ''), r.ms != null ? ms(r.ms) + ' ms' : ''])) };
    },
    filter: (m, id) => {
      const f = (m.i.dns_filters || []).find((x) => x.name === id);
      if (!f) return null;
      return {
        title: f.name, tag: f.error ? tag('Not reachable', 'warn') : f.blocking === false ? tag('Not blocking', 'warn') : tag('Blocking', 'ok'),
        html: (f.error ? wrong('warn', f.error) + todo(`Check that ${f.name} is running, and that its address and password are right in Settings › Integrations.`) : '')
          + (f.blocking === false ? wrong('warn', f.paused_until ? `Blocking is paused for ${span(f.paused_until - now())}` : 'Blocking is off, so ads and trackers get through') + (f.paused_until ? '' : todo(`Turn blocking back on in ${f.name}.`)) : '')
          + facts([['Lookups today', f.queries != null ? f.queries.toLocaleString() : null], ['Blocked', f.blocked != null ? `${f.blocked.toLocaleString()} (${pct(f.blocked_share)}%)` : null], ['Checked', when(f.checked_at)]])
          + ((f.top_clients || []).length ? h3('Busiest devices') + facts(f.top_clients.map((c) => [c.client, c.queries != null ? c.queries.toLocaleString() : ''])) : '') + past(f.name, f.id),
      };
    },
    router: (m, id) => {
      const r = (m.i.routers || []).find((x) => x.name === id), a = m.router;
      if (!r && !a) return null;
      const s = a && a.last, bad = s && s.sent && s.lost === s.sent;
      const lv = bad ? 'bad' : r && (r.error || r.failover || r.devices_offline.length || (r.gateways || []).some((g) => g.state === 'down' || g.state === 'degraded')) ? 'warn' : a && (a.loss_high || a.latency_high) ? 'warn' : 'ok';
      const lines = r ? r.gateways || [] : [];
      return {
        title: r ? r.name : 'Router', tag: lv === 'ok' ? tag('Working', 'ok') : tag('Has a problem', lv),
        html: (r && r.error ? wrong('warn', r.error) + todo('Check the address and key in Settings › Integrations.') : '')
          + (bad ? wrong('bad', "It isn't answering") + todo('Check that the router is on and its cables are in.', 'Turn it off, wait 10 seconds, and turn it on again.')
            : a && a.loss_high ? wrong('warn', 'Some of what the probe sends to it gets lost') + todo('Check the cable between this probe and the router, or try another one.', 'Restart the router.')
              : a && a.latency_high ? wrong('warn', 'It answers slower than usual') + todo('Pause big downloads and uploads.', 'If it lasts, restart the router.') : '')
          + (r && r.failover ? wrong('warn', 'The main internet line is down, and the router switched to its second one') + todo("Check that the main line's modem is on, or call its provider.") : '')
          + (r && r.devices_offline.length ? wrong('bad', `Offline: ${r.devices_offline.join(', ')}`) + todo('Check that they have power and that their cables are in.') : '')
          + (a && a.note ? `<p>${esc(sentence(a.note))}</p>` : '')
          + facts([['Address', a && code(a.ip)], ['Round trip', s && s.avg_ms != null ? ms(s.avg_ms) + ' ms' : null], ['Usually', a && a.median_ms != null ? ms(a.median_ms) + ' ms' : null], ['Lost, last minute', s ? `${s.lost} of ${s.sent}` : null], ['Download now', r && r.download_bps != null ? mbps(r.download_bps) + ' Mbps' : null], ['Upload now', r && r.upload_bps != null ? mbps(r.upload_bps) + ' Mbps' : null], ['Connected devices', r && r.clients != null ? r.clients : null]])
          + lines.map((g) => h3(`Line: ${g.name}`) + (g.state !== 'down' && g.state !== 'degraded' ? '' : wrong(g.state === 'down' ? 'bad' : 'warn', g.state === 'down' ? 'This line is down' : g.detail || g.state) + todo("Check that its modem is on. If it is, call this line's provider.")) + facts([['State', esc({ online: 'Working', degraded: 'Struggling', down: 'Down' }[g.state] || 'Not known')], ['Address', code(g.address)], ['Round trip', g.rtt_ms != null ? ms(g.rtt_ms) + ' ms' : null], ['Lost', g.loss != null ? pct(g.loss, 1) + '%' : null], ['Since', when(g.since)]])).join('')
          + past('router', ...(r ? [r.name, ...lines.map((g) => g.name), ...r.devices_offline] : [])),
      };
    },
    link: (m) => {
      const l = m.l, p = l.public, issue = m.issues.find((x) => x.key === 'link');
      return {
        title: 'Your connection', tag: tag(!l.link.up ? 'Down' : issue ? 'Has a problem' : 'Up', !l.link.up ? 'bad' : issue ? issue.level : 'ok'),
        html: (issue ? wrong(issue.level, issue.title) + h3('What to do') + `<p>${esc(issue.detail)}</p>` : '')
          + facts([[l.link.up ? 'Up for' : 'Down for', span(now() - l.link.since)], ['Provider', p.network && esc(p.network)], ['Public address', code(p.ipv4)], ['IPv6', code(p.ipv6)], ['Address unchanged for', D.ip_since ? span(now() - D.ip_since) : null], ['Address checked', when(p.checked_at)]])
          + (p.error ? wrong('warn', p.error) : '') + anchorTable(m) + past('internet', 'IPv4', 'IPv6', 'ipv4', 'ipv6', ...m.internet.map((a) => a.name)),
      };
    },
    quality: (m, id) => {
      const [title, about] = QUALITY[id] || QUALITY.latency, a = m.main, s = a && a.last, issue = m.issues.find((x) => x.key === 'link');
      const lo = a ? (m.loss(a) || 0) * 100 : 0, some = lo >= 1 && (id === 'loss' || id === 'calls');
      const calls = id === 'calls' && s && s.avg_ms != null ? callGrade(s, lo, s.jitter_ms || 0) : null;
      const jitter = s && s.jitter_ms >= 30, lossy = a ? ((H && H.latency[a.name]) || []).filter((b) => b[3] > 0).slice(-8).reverse() : [];
      return {
        title, tag: calls ? tag(calls[0], calls[1]) : issue ? tag('Has a problem', issue.level) : !s ? '' : some ? tag('Some loss', 'warn') : jitter && id !== 'latency' ? tag('Uneven', 'warn') : tag('Normal', 'ok'),
        html: `<p>${esc(about)}</p>` + (issue ? wrong(issue.level, issue.title) + h3('What to do') + `<p>${esc(issue.detail)}</p>` : jitter && id !== 'latency' ? wrong('warn', 'The round trip varies a lot right now') + todo('If this device is on Wi‑Fi, move closer to the router or use a cable.', 'Pause big downloads and uploads.')
            : some ? wrong('warn', `${s.lost} of ${s.sent} messages got no answer in the last minute`) + todo('One bad minute now and then is normal. Look again in a few minutes.', 'If it lasts, restart the router. If that changes nothing, call your provider and say you see packet loss.') : '')
          + (a ? facts([['Round trip now', s && s.avg_ms != null ? ms(s.avg_ms) + ' ms' : null], ['Usually', a.median_ms != null ? ms(a.median_ms) + ' ms' : null], ['Quickest and slowest', s && s.min_ms != null ? `${ms(s.min_ms)} to ${ms(s.max_ms)} ms` : null], ['Jitter', s && s.jitter_ms != null ? ms(s.jitter_ms) + ' ms' : null], ['Lost, last minute', s ? `${s.lost} of ${s.sent}` : null]]) : '')
          + anchorTable(m)
          + (lossy.length ? h3(`Loss to ${a.name}, last ${H.hours < 48 ? plural(H.hours, 'hour') : plural(H.hours / 24, 'day')}`) + facts(lossy.map((b) => [when(b[0]), pct(b[3], 1) + '% lost'])) : '')
          + past(...m.anchors.map((x) => x.name)),
      };
    },
    outside: (m) => {
      const o = m.l.outside;
      if (!o) return null;
      const lv = o.exposed.length ? 'bad' : o.open.length ? 'warn' : 'ok';
      return {
        title: 'Open to the internet', tag: o.error ? tag('Not checked') : tag(o.open.length ? `${plural(o.open.length, 'port')} open` : 'Nothing open', lv),
        html: (o.error ? wrong('warn', o.error) : '')
          + (o.exposed.length ? wrong('bad', `Anyone on the internet can try to open this probe, on port ${o.exposed.join(' and ')}`) + todo("In your router's settings, remove the port forward that leads to this probe.") : '')
          + (o.open.length ? h3('Open ports') + `<ul class="find">${o.open.map((p) => `<li>${dot({ high: 'bad', medium: 'warn' }[p.risk] || 'off')}<div><b>${p.port} · ${esc(p.service)}</b><span class="meta">${esc({ high: 'High risk', medium: 'Medium risk', low: 'Low risk' }[p.risk] || p.risk)}</span><p>${esc(p.why)}</p></div></li>`).join('')}</ul>` + todo("Keep the ones you opened on purpose. For any other, open your router's settings, find Port forwarding, and remove its entry.", 'If it comes back, turn off UPnP on the router. It lets devices open ports by themselves.') : o.error ? '' : `<p>None of the ${o.checked} ports checked answer from the internet.</p>`)
          + (o.hosting ? '<p class="quiet">This address belongs to a cloud provider, likely a VPN, so this checked the VPN\'s server and not your home.</p>' : '')
          + facts([['Address', code(o.ip)], ['Ports checked', o.checked || null], ['Checked', when(o.checked_at)]]) + past(o.ip, ...o.open.map((p) => `${o.ip}:${p.port}`)),
      };
    },
    ddns: (m, id) => {
      const r = (m.l.ddns || []).find((x) => x.name === id);
      if (!r) return null;
      return {
        title: r.name, tag: r.error ? tag('Not updating', 'warn') : tag('Up to date', 'ok'),
        html: (r.error ? wrong('warn', r.error) + todo('Check that this record exists in Cloudflare. The probe changes records, but never creates them.', 'Check that the Cloudflare token in Settings › Dynamic DNS is right and may edit DNS.') : '')
          + facts([['Points to', code(r.content)], ['Follows', r.tailscale ? `${esc(r.tailscale)} on Tailscale` : r.local ? `${esc(r.local)}, on this network` : 'Your public address'], ['Last changed', when(r.updated_at)], ['Checked', when(r.checked_at)]]) + past(r.name),
      };
    },
    peer: (m, id) => {
      const t = m.i.tailscale, p = t && (t.host === id ? { name: t.host, ip: t.ip, online: true, here: true } : t.peers.find((x) => x.name === id));
      if (!p) return null;
      return {
        title: p.name, tag: p.here ? tag('This probe', 'ok') : !p.online ? tag('Offline') : p.direct ? tag('Direct', 'ok') : tag('Relayed', 'warn'),
        html: (!p.online ? todo('Check that the machine is on. If it is, open Tailscale on it and check that it\'s signed in and connected.') : '')
          + (p.online && !p.direct && !p.here ? wrong('warn', `Traffic to it goes through Tailscale's relay${p.relay ? ` in ${p.relay.toUpperCase()}` : ''}, which is slower`) + todo('It works as it is. For a faster, direct connection, turn on UPnP or NAT-PMP on the router at each end.') : '')
          + facts([['Address', code(p.ip)], ['System', p.os && esc(p.os)], ['Round trip', p.online && p.rtt_ms != null ? ms(p.rtt_ms) + ' ms' : null], ['Exit node', p.exit_node ? 'Yes' : null], ['Tailnet', t.tailnet && esc(t.tailnet)], ['Checked', when(t.checked_at)]]),
      };
    },
    ups: (m, id) => {
      const u = m.ups.find((x) => x.name === id);
      if (!u) return null;
      return {
        title: u.model || u.name, tag: tag(u.on_battery ? 'On battery' : 'On mains', u.on_battery ? 'bad' : 'ok'),
        html: (u.on_battery ? wrong('bad', u.low_battery ? 'The power is out and the battery is nearly empty' : 'The power is out') + todo(`Save your work and shut machines down${u.runtime_seconds ? `. The battery lasts about ${span(u.runtime_seconds)}` : ''}.`) : '')
          + (u.replace_battery ? wrong('bad', 'Its battery is worn out and may not last through a power cut') + todo('Order a new battery for this model and swap it.') : '')
          + facts([['Battery', u.charge != null ? pct(u.charge) + '%' : null], ['Load', u.load != null ? pct(u.load) + '%' : null], ['Would last', u.runtime_seconds ? 'About ' + span(u.runtime_seconds) : null], ['Name', code(u.name)], ['Checked', m.i.nut && when(m.i.nut.checked_at)]]) + past(u.name),
      };
    },
    provider: (m, id) => {
      const s = (m.l.status_pages || []).find((x) => x.id === id);
      if (!s) return null;
      const lv = providerLevel(s);
      return {
        title: s.name, tag: tag({ ok: 'No incidents', warn: 'Minor problem', bad: 'Major problem', off: 'Not read' }[lv], lv === 'off' ? '' : lv),
        html: (s.error ? wrong('warn', s.error) : wrong(lv, s.description || (lv === 'ok' ? 'Everything is working' : 'It reports a problem')))
          + (lv === 'warn' || lv === 'bad' ? todo("It's on their side, so there's nothing to fix at home. Their status page says what's affected and when it's over.") : '')
          + out(s.url, `Open ${s.name}'s status page`) + facts([['Checked', when(s.checked_at)]]) + past(s.name, s.id),
      };
    },
    providers: (m) => {
      const sp = m.l.status_pages || [];
      return sp.length === 1 ? DETAIL.provider(m, sp[0].id) : { title: 'Providers', tag: '', html: rowsOf(sp.map((s) => [providerLevel(s), 'provider', s.id, s.name, s.error || s.description])) };
    },
    media: (m, id) => {
      const s = (m.i.media || []).find((x) => x.id === id);
      if (!s) return null;
      const conv = (s.streams || []).filter((x) => x.transcode).length;
      return {
        title: s.name, tag: s.up ? tag('Running', 'ok') : tag('Not reachable', 'bad'),
        html: (!s.up ? wrong('bad', s.error || "It isn't answering") + todo('Check that the server is on and the program is running.', 'Check its address and key in Settings › Integrations.') : s.error ? wrong('warn', s.error) : '')
          + (s.remote_access === false ? wrong('bad', `People away from home can't watch${s.remote_error ? ` (${s.remote_error})` : ''}`) + todo("Open Remote Access in Plex's settings and press Retry.", 'If it fails again, check the port forward on your router.') : '')
          + (conv ? wrong('warn', `${plural(conv, 'stream is', 'streams are')} being converted, which works the server hard`) + todo('If playback stutters, set the player to play the original quality.') : '')
          + ((s.streams || []).length ? h3('Playing now') + s.streams.map((x) => `<div class="play"><b>${esc(x.title)}</b>${facts([['Who', esc(x.user)], ['On', esc(x.player) + (x.away ? ', away from home' : '')], ['State', esc({ playing: 'Playing', paused: 'Paused', buffering: 'Buffering' }[x.state] || x.state)], ['Quality', x.transcode ? 'Converted by the server' : 'Original'], ['Uses', x.bandwidth_kbps ? `${(x.bandwidth_kbps / 1000).toFixed(1)} Mbps` : null]])}</div>`).join('') : '')
          + facts([['Version', s.version && esc(s.version)], ['Update', s.update_available ? 'One is waiting' : null], ['Address', code(s.url)], ['Watch away from home', yes(s.remote_access, 'Yes', 'No')], ['Checked', when(s.checked_at)]]) + past(s.name, s.id),
      };
    },
    event: (m, id) => {
      const e = (D.events || []).find((x) => String(x.id) === id);
      if (!e) return null;
      const to = evFind(m, e), lv = evLevel(e.kind);
      return {
        title: e.title || 'Change', tag: '',
        html: wrong(lv === 'info' ? 'off' : lv || 'ok', e.message) + todo(NEXT[e.kind]) + facts([['When', when(e.at)], ['About', code(e.target)]])
          + (to && DETAIL[to[0]](m, to[1]) ? `<p>${see(to[0], to[1], 'See how it is now', 'link')}</p>` : ''),
      };
    },
    machine: (m, id) => {
      const x = (m.l.resources || []).find((y) => y.id === id), r = x && x.reading;
      if (!r) return null;
      const live = x.kind === 'probe' || now() - r.at <= 120, full = (r.disks || []).filter((d) => d.total && d.used / d.total > 0.9);
      return {
        title: x.name, tag: live ? tag('Reporting', 'ok') : tag('Not reporting', 'warn'),
        html: (live ? '' : wrong('warn', `The probe last heard from it ${ago(r.at).toLowerCase()}`) + todo("Check that it's on and connected.", "Check that Dotquad is still running on it."))
          + (full.length ? wrong('warn', `${full.length === 1 ? 'A disk is' : `${full.length} disks are`} nearly full`) + todo("Delete files you don't need, or move some to another disk.", 'Empty the trash. Deleted files take up space until then.') : '')
          + ((r.disks || []).length ? h3('Disk space') + facts(r.disks.map((d) => [d.mount, `${bytes(d.total - d.used)} free of ${bytes(d.total)}`])) : '')
          + facts([['System', x.os && esc(x.os)], ['Processor', r.cpu != null ? pct(r.cpu) + '%' : null], ['Last heard', when(r.at)]]) + '<p class="quiet">Details on its card, under Machines, shows everything else it reports.</p>' + past(x.name, x.id),
      };
    },
    probe: (m) => {
      const l = m.l, u = l.usage;
      return {
        title: D.name, tag: tag('Running', 'ok'),
        html: facts([['Version', esc(l.version)], ['Running for', span(now() - l.started_at)], ['Measures with', l.latency_method === 'tcp' ? 'TCP connections' : 'Pings'], ['Plan', u ? esc(u.plan) : null], ['Requests this month', u ? `${u.requests_used.toLocaleString()} of ${u.requests_quota.toLocaleString()}` : null]])
          + ((l.off || []).length ? h3('Checks that are off') + l.off.map((o) => `<p>${esc(sentence(o.reason))}</p>`).join('') : '') + settings('probe', 'Change its settings') + past('settings', 'config'),
      };
    },
    // One problem about several things: what it is, and each of them.
    issue: (m, id) => {
      const x = m.issues.find((y) => y.key === id);
      return x && { title: x.title, tag: '', html: `<p>${esc(x.detail)}</p>` + rowsOf(x.refs.map(([kind, rid]) => { const d = DETAIL[kind](m, rid); return [x.level, kind, rid, d ? d.title : rid, '', d ? d.tag : '']; })) };
    },
  };
  const anchorTable = (m) => {
    const list = m.anchors.filter((a) => a.last || a.note);
    return list.length ? h3('Measured to') + `<div class="rows">${list.map((a) => `<div class="row">${dot(!a.last ? 'off' : a.loss_high ? 'bad' : a.latency_high ? 'warn' : 'ok')}<div><div class="name">${a.name === 'router' ? 'Router' : esc(a.name)}</div><div class="meta">${a.last ? `${a.last.lost} of ${a.last.sent} lost${a.last.jitter_ms != null ? ` · jitter ${ms(a.last.jitter_ms)} ms` : ''}` : esc(a.note)}</div></div><span class="val">${a.last ? ms(a.last.avg_ms) + ' ms' : ''}</span></div>`).join('')}</div>` : '';
  };

  // Outside #app, which is laid out again now and then: the panel stays open through that.
  const panel = document.createElement('dialog');
  panel.className = 'panel';
  panel.setAttribute('aria-labelledby', 'panel-title');
  panel.innerHTML = `<div class="phead"><button type="button" class="pbtn" data-panel="back" aria-label="Back"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg></button><h2 id="panel-title" tabindex="-1"></h2><span class="ptag"></span><button type="button" class="pbtn" data-panel="close" aria-label="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div><div class="pbody"></div>`;
  document.body.append(panel);
  let trail = [], opener = null;
  const drawPanel = (m, fresh) => {
    if (!trail.length) return;
    const [kind, id] = trail[trail.length - 1], body = panel.querySelector('.pbody');
    const d = (DETAIL[kind] && DETAIL[kind](m, id)) || { title: panel.querySelector('h2').textContent || 'Details', tag: '', html: '<p>It isn\'t in the latest readings any more.</p>' };
    panel.querySelector('h2').textContent = d.title;
    panel.querySelector('.ptag').innerHTML = d.tag;
    panel.querySelector('[data-panel=back]').hidden = trail.length < 2;
    if (panel.dataset.html !== d.html || fresh) {
      const a = document.activeElement, held = body.contains(a) ? [...body.querySelectorAll('a,button')].indexOf(a) : -1;
      body.innerHTML = panel.dataset.html = d.html;
      if (held >= 0 && !fresh) { const n = body.querySelectorAll('a,button')[held]; if (n) n.focus({ preventScroll: true }); }
    }
    if (fresh) { body.scrollTop = 0; panel.querySelector('h2').focus(); }
  };
  const openPanel = (kind, id) => {
    if (!panel.open) { opener = focused(); trail = []; panel.showModal(); }
    trail.push([kind, id]);
    drawPanel(model(), true);
  };
  // The browser gives focus back to what opened it; refocus covers a card drawn again meanwhile.
  panel.addEventListener('close', () => { if (panel.open) return; trail = []; panel.dataset.html = ''; refocus(opener); opener = null; });
  // A click on the page behind it closes it.
  panel.addEventListener('click', (e) => { if (e.target === panel) panel.close(); });

  // ------------------------------------------------------------------ layout
  const ICONS = {
    dashboard: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
    settings: '<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>',
    devices: '<rect x="3" y="5" width="13" height="9" rx="1.5"/><path d="M7 18h5"/><rect x="17.5" y="9" width="4" height="10" rx="1"/>',
  };
  // The logo, as shell.rs draws it: the mark alone, and the whole drawing with its letters.
  const MARK = '<svg class="mark" width="21" height="20" viewBox="0 0 14.6 14" aria-hidden="true"><g fill="currentColor" stroke="none"><circle cx="4.8" cy="9.2" r="4.8"/><circle cx="12.6" cy="2" r="2"/><circle cx="12.6" cy="7" r="2"/><circle cx="12.6" cy="12" r="2" fill="var(--logo-bead)"/></g></svg>';
  const LOGO = '<span class="logo"><svg class="word" viewBox="0 0 76.96 17.65" role="img" aria-label="Dotquad"><g fill="currentColor"><circle cx="4.8" cy="9.2" r="4.8"/><circle cx="12.6" cy="2" r="2"/><circle cx="12.6" cy="7" r="2"/><path d="M21.21 14Q19.87 14 18.78 13.36Q17.68 12.72 17.04 11.62Q16.4 10.53 16.4 9.19Q16.4 7.84 17.04 6.77Q17.68 5.7 18.78 5.05Q19.87 4.41 21.21 4.41Q22.58 4.41 23.67 5.04Q24.76 5.68 25.4 6.76Q26.05 7.84 26.05 9.19Q26.05 10.53 25.4 11.62Q24.76 12.72 23.67 13.36Q22.58 14 21.21 14ZM21.21 11.97Q22 11.97 22.6 11.61Q23.21 11.26 23.54 10.62Q23.88 9.99 23.88 9.19Q23.88 8.38 23.53 7.77Q23.19 7.15 22.59 6.8Q22 6.44 21.21 6.44Q20.45 6.44 19.84 6.8Q19.24 7.15 18.9 7.77Q18.57 8.38 18.57 9.19Q18.57 9.99 18.9 10.62Q19.24 11.26 19.84 11.61Q20.45 11.97 21.21 11.97ZM29.5 13.81V0.77H31.61V13.81ZM27.3 6.52V4.6H33.82V6.52ZM39.5 14Q38.25 14 37.24 13.37Q36.24 12.73 35.65 11.65Q35.07 10.57 35.07 9.22Q35.07 7.86 35.65 6.78Q36.24 5.7 37.24 5.05Q38.25 4.41 39.5 4.41Q40.55 4.41 41.37 4.86Q42.18 5.31 42.66 6.1Q43.14 6.88 43.14 7.88V10.53Q43.14 11.53 42.67 12.31Q42.2 13.1 41.38 13.55Q40.55 14 39.5 14ZM39.84 12.01Q41.01 12.01 41.73 11.22Q42.45 10.43 42.45 9.21Q42.45 8.38 42.12 7.75Q41.8 7.12 41.21 6.76Q40.63 6.41 39.84 6.41Q39.08 6.41 38.49 6.76Q37.91 7.12 37.57 7.75Q37.23 8.38 37.23 9.21Q37.23 10.03 37.57 10.66Q37.91 11.3 38.49 11.65Q39.08 12.01 39.84 12.01ZM42.32 17.64V11.55L42.68 9.32L42.32 7.08V4.6H44.43V17.64ZM50.63 14Q49.46 14 48.55 13.48Q47.64 12.96 47.13 12.05Q46.63 11.14 46.63 9.95V4.6H48.74V9.86Q48.74 10.53 48.96 11Q49.18 11.47 49.61 11.72Q50.04 11.97 50.63 11.97Q51.55 11.97 52.04 11.42Q52.53 10.87 52.53 9.86V4.6H54.64V9.95Q54.64 11.16 54.13 12.07Q53.63 12.98 52.72 13.49Q51.82 14 50.63 14ZM60.82 14Q59.58 14 58.57 13.37Q57.56 12.73 56.98 11.65Q56.39 10.57 56.39 9.22Q56.39 7.86 56.98 6.78Q57.56 5.7 58.57 5.05Q59.58 4.41 60.82 4.41Q61.88 4.41 62.69 4.86Q63.51 5.31 63.99 6.1Q64.47 6.88 64.47 7.88V10.53Q64.47 11.53 64 12.31Q63.53 13.1 62.7 13.55Q61.88 14 60.82 14ZM61.17 12.01Q62.34 12.01 63.06 11.22Q63.78 10.43 63.78 9.21Q63.78 8.38 63.45 7.75Q63.12 7.12 62.54 6.76Q61.95 6.41 61.17 6.41Q60.4 6.41 59.82 6.76Q59.23 7.12 58.9 7.75Q58.56 8.38 58.56 9.21Q58.56 10.03 58.9 10.66Q59.23 11.3 59.82 11.65Q60.4 12.01 61.17 12.01ZM63.64 13.81V11.33L64.01 9.09L63.64 6.87V4.6H65.75V13.81ZM72.03 14Q70.78 14 69.78 13.37Q68.77 12.73 68.19 11.65Q67.6 10.57 67.6 9.22Q67.6 7.86 68.19 6.78Q68.77 5.7 69.78 5.05Q70.78 4.41 72.03 4.41Q73.09 4.41 73.9 4.86Q74.72 5.31 75.2 6.1Q75.68 6.88 75.68 7.88V10.53Q75.68 11.53 75.21 12.31Q74.74 13.1 73.91 13.55Q73.09 14 72.03 14ZM72.38 12.01Q73.16 12.01 73.75 11.65Q74.33 11.3 74.66 10.66Q74.98 10.03 74.98 9.21Q74.98 8.38 74.66 7.75Q74.33 7.12 73.75 6.76Q73.16 6.41 72.4 6.41Q71.61 6.41 71.02 6.76Q70.44 7.12 70.1 7.75Q69.77 8.38 69.77 9.21Q69.77 10.03 70.1 10.66Q70.44 11.3 71.02 11.65Q71.61 12.01 72.38 12.01ZM76.96 13.81H74.85V11.33L75.22 9.09L74.85 6.87V0H76.96Z"/><circle cx="12.6" cy="12" r="2" fill="var(--logo-bead)"/></g></svg> Probe</span>';
  const shell = (m) => {
    const v = verdict(m);
    return `<div class="app"><nav class="side" aria-label="Pages">${MARK}<a href="/" aria-current="page" title="Dashboard" aria-label="Dashboard"><svg viewBox="0 0 24 24">${ICONS.dashboard}</svg></a><a href="/settings" title="Settings" aria-label="Settings"><svg viewBox="0 0 24 24">${ICONS.settings}</svg></a><a href="/settings/devices" title="Devices" aria-label="Devices"><svg viewBox="0 0 24 24">${ICONS.devices}</svg></a></nav><div>
      <header class="top"><div class="in">
        <details class="menu"><summary aria-label="Pages"><svg class="i-open" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg><svg class="i-close" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></summary><nav aria-label="Pages"><a href="/" aria-current="page"><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.dashboard}</svg>Dashboard</a><a href="/settings"><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.settings}</svg>Settings</a><a href="/settings/devices"><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS.devices}</svg>Devices</a></nav></details>
        <div class="brand">${dense() ? '<span>Dotquad Probe</span>' : LOGO}<small id="name">${esc(D.name)}</small></div>
        <div class="pill ${v.level === 'ok' ? '' : v.level}" id="pill"><span class="dot"></span><span>${esc(v.title)}</span></div>
        <nav class="tabs" aria-label="Pages"><a href="/" aria-current="page">Dashboard</a><a href="/settings">Settings</a><a href="/settings/devices">Devices</a></nav>
        <span class="grow"></span>${THEME_SWITCH}
        <div class="live" id="live"><span class="dot" aria-hidden="true"></span><span id="livetext" role="status"></span><span class="ago faint" id="ago"></span></div>
        ${SESSION ? `<form method="post" action="/signout" class="out"><button type="submit" title="${esc(SESSION.name)} is signed in">Sign out</button></form>` : ''}
      </div></header>
      <main id="main"></main>
      <footer id="foot"></footer></div></div>`;
  };
  // Roomy: big verdict and address, four tiles, the chart, then everything else in columns.
  // Dense: one twelve-column grid, filled in order, with more tiles and tables.
  const arrange = (m) => {
    const c = (f) => f(m);
    if (dense()) return [[c(cardVerdict)], [c(cardStats)], [c(cardLatency), c(cardAddress), c(cardHeat), { stack: [c(cardNetwork), c(cardCalls)], span: 's4' }, c(cardServices), c(cardTimeline), c(cardMachines), c(cardContainers), c(cardMedia), c(cardTailscale), c(cardDevices), c(cardDns), c(cardCerts), c(cardPower), c(cardProviders), c(cardAdd)]];
    return [
      { cls: 'hero', cards: [c(cardVerdict), c(cardAddress)] },
      { cls: 'kpis-wrap', cards: [c(cardStats)] },
      { cls: 'main2', cards: [c(cardLatency), { stack: [c(cardNetwork), c(cardCalls)] }] },
      { cls: 'rest', cards: [c(cardServices), c(cardMachines), c(cardContainers), c(cardMedia), c(cardTimeline), c(cardDevices), c(cardTailscale), c(cardDdns), c(cardDns), c(cardPower), c(cardCerts), c(cardProviders), c(cardAdd)] },
    ];
  };

  // Dense: cards in rows that fill all twelve columns. A card that doesn't fit narrows a little
  // to end its row, or starts the next; the cards in a short row widen to fill it. Cards in a
  // row are as tall as each other, so nothing leaves a hole beneath it.
  const pack = (list) => {
    const items = list.filter((x) => x && (!x.stack || x.stack.some(Boolean))).map((x) => x.stack ? { ...x, stack: x.stack.filter(Boolean) } : x);
    // Below 1280 pixels cards go two to a row, a wide one beside a narrow one. Below 1000 a card
    // takes half the width or all of it; below 760, all of it.
    const narrow = matchMedia('(max-width: 1000px)').matches, mid = matchMedia('(max-width: 1280px)').matches;
    const want = (x) => { const n = Number((x.span || 's4').slice(1)); return n === 12 ? 12 : narrow ? (n >= 7 ? 12 : 6) : mid ? (n >= 7 ? 7 : 5) : n; };
    const least = (n) => n >= 5 ? n - 1 : 3;
    const rows = [];
    let row = [];
    const used = () => row.reduce((t, r) => t + r.w, 0);
    for (const card of items) {
      const n = want(card), left = 12 - used();
      if (n <= left) { row.push({ card, w: n }); continue; }
      if (row.length && left >= least(n)) { row.push({ card, w: left }); rows.push(row); row = []; continue; }
      if (row.length) rows.push(row);
      row = [{ card, w: n }];
    }
    if (row.length) rows.push(row);
    for (const r of rows) {
      for (let left = 12 - r.reduce((t, x) => t + x.w, 0); left > 0; left--) {
        r.reduce((a, b) => (b.w < a.w ? b : a)).w++;
      }
    }
    return rows.flat();
  };

  const drawn = new Map();
  let shape = '';
  const node = (card, inGrid) => {
    const e = document.createElement('section');
    e.className = (card.bare ? '' : 'card ') + (card.cls || '') + (inGrid ? ' ' + (card.span || 's4') : '');
    e.dataset.card = card.id;
    e.innerHTML = card.html;
    return e;
  };
  // Cards are drawn again with new HTML, which would drop the keyboard's place: note which
  // control has it, and give it back after.
  const focused = () => {
    const a = document.activeElement;
    if (!a || a === document.body || !$('app').contains(a)) return null;
    const name = (x) => `[${x.name}="${CSS.escape(x.value)}"]`;
    const at = [...a.attributes].filter((x) => x.name === 'href' || (x.name.startsWith('data-') && x.name !== 'data-mode')).map(name).join('');
    const card = a.closest('[data-card]');
    return at || a.matches('summary') ? `${card ? `[data-card="${CSS.escape(card.dataset.card)}"] ` : ''}${a.localName}${at}` : null;
  };
  const refocus = (held) => {
    if (!held || (document.activeElement && document.activeElement !== document.body)) return;
    const e = [...document.querySelectorAll(held)].find((x) => x.getClientRects().length);
    if (e) e.focus({ preventScroll: true });
  };
  const render = (force) => {
    const held = focused();
    const m = model();
    const plan = arrange(m);
    const ids = JSON.stringify([density, plan.map((g) => (g.cards || g).flatMap((x) => x ? (x.stack ? x.stack.filter(Boolean).map((s) => s.id) : [x.id]) : []))]);
    const app = $('app');
    if (force || ids !== shape || !$('main')) {
      shape = ids;
      drawn.clear();
      app.innerHTML = shell(m);
      if (window.dqThemeSync) window.dqThemeSync();
      // Cards rise in once, when the page is laid out, and not with every update after.
      app.classList.add('enter');
      setTimeout(() => app.classList.remove('enter'), 700);
      const main = $('main');
      if (dense()) {
        main.append(node(plan[0][0]));
        main.append(node(plan[1][0]));
        const g = document.createElement('div'); g.className = 'g';
        for (const { card, w } of pack(plan[2])) {
          let e;
          if (card.stack) {
            e = document.createElement('div');
            e.className = 'dstack ' + (card.span || 's4');
            for (const x of card.stack) e.append(node(x));
          } else e = node(card, true);
          e.style.setProperty('--span', w);
          g.append(e);
        }
        main.append(g);
      } else {
        for (const group of plan) {
          const g = document.createElement('div'); g.className = group.cls;
          for (const card of group.cards) {
            if (!card) continue;
            if (card.stack) { const s = document.createElement('div'); s.className = 'stack'; for (const x of card.stack) if (x) s.append(node(x)); if (s.children.length) g.append(s); continue; }
            g.append(node(card));
          }
          if (g.children.length) main.append(g);
        }
      }
    }
    // Only what changed is drawn again, so a chart being read doesn't jump.
    const cards = plan.flatMap((g) => (g.cards || g)).flatMap((x) => x ? (x.stack ? x.stack.filter(Boolean) : [x]) : []);
    for (const card of cards) {
      const e = document.querySelector(`[data-card="${card.id}"]`);
      if (!e) continue;
      if (drawn.get(card.id) !== card.key) {
        if (drawn.has(card.id)) e.innerHTML = card.html;
        if (card.draw) card.draw(e);
        drawn.set(card.id, card.key);
      }
    }
    const v = verdict(m);
    const pill = $('pill');
    pill.className = `pill ${v.level === 'ok' ? '' : v.level}`;
    pill.lastElementChild.textContent = v.title;
    $('name').textContent = D.name;
    document.title = `${D.name} · Dotquad Probe`;
    const u = m.l.usage;
    $('foot').innerHTML = `<span>Dotquad Probe ${esc(m.l.version)}</span><span>Running for ${span(now() - m.l.started_at)}</span>${u ? `<span>${esc(u.plan)} plan · ${u.requests_used.toLocaleString()} of ${u.requests_quota.toLocaleString()} requests this month</span>` : ''}<a href="/?view=simple">Simple page</a><a href="/assets/OFL.txt">Fonts</a>`;
    refocus(held);
    drawPanel(m);
    tickLive();
  };

  const tickLive = () => {
    const s = Math.round((Date.now() - lastOk) / 1000), stale = s > 35;
    const live = $('live'); if (!live) return;
    live.classList.toggle('stale', stale);
    // Only when it changes: a screen reader reads this line out, and the seconds beside it stay quiet.
    const say = stale ? "Can't reach the probe" : '';
    if ($('livetext').textContent !== say) $('livetext').textContent = say;
    $('ago').textContent = stale ? `· last update ${span(s)} ago` : '';
  };

  // ------------------------------------------------------------------ keeping up
  const remember = () => {
    const l = D.live, i = l.integrations || {};
    const r = (i.routers || []).find((x) => x.download_bps != null);
    if (r) { push(seen.down, r.download_bps / 1e6); push(seen.up, r.upload_bps / 1e6); }
    const dns = (l.resolvers || []).find((x) => x.ms != null); if (dns) push(seen.dns, dns.ms);
    if (l.lan) push(seen.devices, l.lan.devices.length);
    if (i.docker && i.docker.resources) push(seen.cpu, (i.docker.containers || []).reduce((t, c) => t + (c.cpu || 0), 0) * 100);
  };
  let busy = false;
  const fetchData = async (withHistory) => {
    if (busy) return;
    busy = true;
    try {
      const res = await fetch(`/overview.json${withHistory ? `?history=1&hours=${hours}` : ''}`, { cache: 'no-store', credentials: 'same-origin' });
      // Signed out, or the session expired: sign in again, then come back.
      if (res.status === 401) { location.replace('/signin?next=%2F'); return; }
      if (!res.ok) throw new Error(res.status);
      const next = await res.json();
      D = next;
      if (next.history) H = next.history;
      skew = D.now * 1000 - Date.now();
      lastOk = Date.now();
      remember();
      render();
    } catch {
      tickLive();
    } finally {
      busy = false;
    }
  };

  document.addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.see) {
      openPanel(b.dataset.see, b.dataset.id || '');
    } else if (b.dataset.panel === 'close') {
      panel.close();
    } else if (b.dataset.panel === 'back') {
      trail.pop(); drawPanel(model(), true);
    } else if (b.dataset.range) {
      hours = Number(b.dataset.range); store.set('dq-hours', String(hours));
      document.querySelectorAll('[data-range]').forEach((x) => x.setAttribute('aria-pressed', x === b));
      if (H && H.hours !== hours) fetchData(true);
    } else if (b.dataset.series) {
      const id = b.dataset.series;
      if (hidden.has(id)) hidden.delete(id); else hidden.add(id);
      render();
    } else if (b.dataset.more) {
      open[b.dataset.more] = !open[b.dataset.more];
      render();
    } else if (b.dataset.mshowMenu !== undefined) {
      open.mshow = !open.mshow;
      render();
    } else if (b.dataset.mshow) {
      const k = b.dataset.mshow;
      if (hiddenParts.has(k)) hiddenParts.delete(k); else hiddenParts.add(k);
      store.set('dq-machines-hide', JSON.stringify([...hiddenParts]));
      render();
    }
  });

  let width = 0;
  new ResizeObserver(() => {
    const w = document.body.clientWidth;
    if (Math.abs(w - width) < 2) return;
    width = w; drawn.clear(); render();
  }).observe(document.body);
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { drawn.clear(); render(); });
  for (const w of [1000, 1280]) matchMedia(`(max-width: ${w}px)`).addEventListener('change', () => { if (dense()) render(true); });
  // Charts take their colours when drawn: draw them again in the theme just chosen.
  window.addEventListener('dq-theme', () => { drawn.clear(); render(true); });

  root.dataset.density = density;
  remember();
  render(true);
  if (!H || H.hours !== hours) fetchData(true);
  setInterval(() => fetchData(false), 10000);
  setInterval(() => fetchData(true), 60000);
  setInterval(tickLive, 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) fetchData(true); });
})();
