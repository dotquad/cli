// The probe's sign-in page: a QR code for Dotquad Net, or a code or token typed in. Without
// this script the form still works; the QR code needs it.
(() => {
  'use strict';
  const D = JSON.parse(document.getElementById('dq-signin').textContent);
  const $ = (s) => document.querySelector(s);
  const KEY = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="6" width="20" height="12" rx="2.5"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/></svg>';
  const QR = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M14 14h3v3M21 14v.01M17 21h4v-4M14 21v.01"/></svg>';
  const TICK = '<div class="tick"><svg viewBox="0 0 24 24"><path d="M5 12l5 5 9-10"/></svg></div>';

  // Show and hide the token.
  const eye = $('#eye');
  eye.hidden = false;
  eye.addEventListener('click', () => {
    const i = $('#secret');
    const show = i.type === 'password';
    i.type = show ? 'text' : 'password';
    eye.setAttribute('aria-label', show ? 'Hide' : 'Show');
  });

  // On an iPhone, iPad or Mac, Dotquad Net can be on this device: a button opens it, instead
  // of scanning this screen. A Mac's Safari says "Macintosh"; an iPad's may too, with touch.
  const apple = /iPhone|iPad|iPod|Macintosh/.test(navigator.userAgent);
  const phone = /iPhone|iPad|iPod/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
  const here = $('#here');
  here.addEventListener('click', (e) => {
    if (!req) return e.preventDefault();
    // Net approves on this device and opens the finish link here, with Keep me signed in.
    here.href = `${req.link}&here=1${$('#keep').checked ? '&keep=1' : ''}`;
    state('<span class="dot pulse"></span>Waiting for Dotquad Net', 'Approve in Dotquad Net. It brings you back here, signed in.');
  });

  // The first sign-in: no phone can approve yet, so the code comes first.
  let view = D.qr && !D.error && !D.first ? 'scan' : 'code';
  let req = null, left = 0, tick = 0, poller = 0, busy = false, done = false;

  const state = (html, help) => {
    $('#state').innerHTML = html;
    if (help != null) $('#help').textContent = help;
  };
  const over = (html) => {
    const o = $('#over');
    o.innerHTML = html || '';
    o.classList.toggle('on', !!html);
  };
  const ring = () => {
    $('#ring').style.strokeDasharray = `${Math.max(0, (left / D.seconds) * 100)} 100`;
    $('#timer').textContent = req && left > 0 ? `New code in 0:${String(left).padStart(2, '0')}` : '';
  };
  const stop = () => {
    clearInterval(tick);
    clearInterval(poller);
    tick = poller = 0;
  };

  const fresh = async () => {
    stop();
    if (view !== 'scan' || done) return;
    req = null;
    over('');
    state('<span class="dot pulse"></span>Getting a code');
    try {
      const r = await fetch('/signin/request', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
      if (!r.ok) throw new Error(await r.text());
      req = await r.json();
    } catch (e) {
      state('<span class="dot warn"></span>No code to scan', String(e.message || e).trim() || "The probe didn't answer. Use a code or token instead.");
      return;
    }
    $('#qr').innerHTML = req.qr;
    here.hidden = !apple || !D.secure;
    if (!here.hidden) {
      here.href = `${req.link}&here=1`;
      here.classList.toggle('quiet', !phone);
      $('#scansub').textContent = phone
        ? 'Dotquad Net on this device? Open it. On another phone, scan the code.'
        : 'Open Dotquad Net on this Mac, or scan the code with a phone that has it.';
    }
    left = req.seconds;
    ring();
    state('<span class="dot pulse"></span>Waiting for your phone', D.secure
      ? 'The phone needs Dotquad Net paired with this probe. You choose there what this browser can do.'
      : "The phone needs Dotquad Net paired with this probe. This page isn't encrypted, so this browser can only view.");
    tick = setInterval(() => {
      left--;
      ring();
      if (left <= 0 && !req.scanned) fresh();
    }, 1000);
    poller = setInterval(check, 1500);
  };

  const check = async () => {
    if (!req || busy || document.hidden) return;
    busy = true;
    try {
      const keep = $('#keep').checked ? 1 : 0;
      const r = await fetch(`/signin/request?id=${encodeURIComponent(req.id)}&poll=${encodeURIComponent(req.poll)}&keep=${keep}`, { cache: 'no-store' });
      const j = await r.json();
      if (j.state === 'scanned' && !req.scanned) {
        req.scanned = true;
        clearInterval(tick);
        left = 0;
        ring();
        over(`<div class="num">${Number(j.number)}</div><div class="cap">Tap this number on your phone</div>`);
        state('<span class="dot pulse"></span>Scanned in Dotquad Net', 'Check the number matches, then tap it on your phone.');
      } else if (j.state === 'approved') {
        done = true;
        stop();
        over(`${TICK}<div class="cap">Signed in</div>`);
        state(j.role === 'admin' ? 'Signed in as an admin' : 'Signed in to view', 'Opening the page…');
        setTimeout(() => location.replace(D.next), 600);
      } else if (j.state === 'elsewhere') {
        // Approved in Dotquad Net on this device, which opened the page signed in. This tab
        // follows: in the same browser it's signed in too; in another, it asks again.
        done = true;
        stop();
        over(`${TICK}<div class="cap">Approved in Dotquad Net</div>`);
        state('Approved in Dotquad Net', 'Opening the page…');
        setTimeout(() => location.replace(D.next), 1200);
      } else if (j.state === 'denied') {
        state('<span class="dot warn"></span>Not approved', 'It was cancelled on the phone, or the wrong number was tapped. Here is a new code.');
        stop();
        setTimeout(fresh, 2500);
      } else if (j.state === 'expired') {
        fresh();
      }
    } catch {
      // The probe may be restarting: try again on the next tick.
    } finally {
      busy = false;
    }
  };

  const alt = $('#alt');
  const show = (v) => {
    view = v;
    const scan = v === 'scan';
    $('#scan').hidden = !scan;
    $('#code').hidden = scan;
    const sw = $('#switch');
    sw.hidden = !D.qr;
    sw.innerHTML = scan ? KEY : QR;
    sw.title = scan ? 'Use a code or token' : 'Scan with Dotquad Net';
    sw.setAttribute('aria-label', sw.title);
    alt.hidden = !D.qr;
    alt.innerHTML = scan
      ? 'No phone with Dotquad Net? <button type="button" data-view="code">Use a code or token</button>'
      : 'Have Dotquad Net? <button type="button" data-view="scan">Scan a code instead</button>';
    if (scan) fresh();
    else {
      stop();
      $('#secret').focus();
    }
  };
  $('#switch').addEventListener('click', () => show(view === 'scan' ? 'code' : 'scan'));
  alt.addEventListener('click', (e) => {
    const b = e.target.closest('[data-view]');
    if (b) show(b.dataset.view);
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && view === 'scan' && req) check();
  });
  show(view);
})();
