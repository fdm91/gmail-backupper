/* Refresh only server-rendered, same-origin status regions; no mail/API requests. */
(() => {
  'use strict';
  const page = document.querySelector('[data-live-page]');
  const status = document.querySelector('[data-live-status]');
  if (!page || !status) return;
  const strings = status.dataset;
  const interval = 4000;
  let busy = false, stopped = false, timer;
  const schedule = () => {
    clearTimeout(timer);
    if (!stopped && !document.hidden) timer = setTimeout(refresh, interval);
  };
  async function refresh() {
    if (busy || stopped || document.hidden) return;
    busy = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(window.location.href, {credentials: 'same-origin', cache: 'no-store', headers: {'X-GB-Live': '1', 'X-GB-Language': strings.lang}, signal: controller.signal, redirect: 'manual'});
      if (response.type === 'opaqueredirect' || response.status === 401 || response.status === 403) {
        stopped = true;
        status.textContent = strings.expired;
        return;
      }
      if (!response.ok) throw new Error('HTTP');
      const next = new DOMParser().parseFromString(await response.text(), 'text/html');
      const marker = next.querySelector('[data-live-page]');
      if (!marker || marker.dataset.livePage !== page.dataset.livePage) throw new Error('Unexpected page');
      if (stopped || document.hidden) return;
      // Match the exact region IDs; never insert scripts or replace the whole page.
      for (const current of page.querySelectorAll('[data-live]')) {
        const incoming = Array.from(marker.querySelectorAll('[data-live]')).find(el => el.dataset.live === current.dataset.live);
        if (!incoming) throw new Error('Missing region');
        if (current.innerHTML !== incoming.innerHTML) current.replaceChildren(...Array.from(incoming.childNodes).map(node => document.importNode(node, true)));
      }
      // Preserve the open/closed state of the notification dropdown.
      if (typeof document.getElementById === 'function' && typeof next.getElementById === 'function') {
        const panel = document.getElementById('gb-notifications');
        const incoming = next.getElementById('gb-notifications');
        if (panel && incoming && panel.innerHTML !== incoming.innerHTML) {
          panel.replaceChildren(...Array.from(incoming.childNodes).map(node => document.importNode(node, true)));
        }
      }
      status.textContent = strings.updated + ' ' + new Date().toLocaleTimeString(strings.lang);
    } catch (_) {
      status.textContent = strings.unavailable;
    } finally {
      clearTimeout(timeout);
      busy = false;
      schedule();
    }
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearTimeout(timer);
    else if (!busy && !stopped) refresh();
  });
  // Stop polling on form submission; do not race a user action or resubmit it.
  document.addEventListener('submit', () => { stopped = true; clearTimeout(timer); });
  window.addEventListener('pagehide', () => { stopped = true; clearTimeout(timer); });
  window.addEventListener('pageshow', event => { if (event.persisted) { stopped = false; schedule(); } });
  status.textContent = strings.active;
  schedule();
})();
