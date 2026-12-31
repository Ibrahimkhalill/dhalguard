/* DhalGuard — ad hiding, page side (isolated world).
 * Collects the class and id names the page uses and sends the NEW ones to our own background,
 * which injects only the matching EasyList hiding rules into this frame (src/blocklist/adhide.js).
 * Only names go to the background, never text or addresses, and nothing leaves the device.
 * Off when settings.adblock is off; the background also answers {on:false} on never-hide sites
 * (banks, MFS, telcos, crypto, gov, payment gateways), and then this script stops.
 */
(() => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  const S = globalThis.HamyraSettings;
  if (!api?.runtime?.sendMessage || !S || !/^https?:$/.test(location.protocol)) return;

  const seenC = new Set(), seenI = new Set();
  let stopped = false, pending = null, observer = null, first = true;
  const NAME = /^[A-Za-z0-9_-]{1,80}$/;

  function collect(rootEl, outC, outI, deep = true) {
    const els = deep && rootEl.querySelectorAll ? rootEl.querySelectorAll("[class],[id]") : [];
    const visit = (el) => {
      const id = el.id;
      if (id && typeof id === "string" && !seenI.has(id) && NAME.test(id)) { seenI.add(id); outI.push(id); }
      const cl = el.classList;
      if (cl) for (const c of cl) if (!seenC.has(c) && NAME.test(c)) { seenC.add(c); outC.push(c); }
    };
    if (rootEl.nodeType === 1) visit(rootEl);
    for (const el of els) visit(el);
  }

  function send(classes, ids) {
    const site = first;
    first = false;
    if (!site && !classes.length && !ids.length) return;
    // after an extension update this old copy keeps running on open pages; its context is then gone
    // and sendMessage throws synchronously ("Extension context invalidated"): stop quietly
    let p;
    try { p = api.runtime?.id ? api.runtime.sendMessage({ type: "adhide", site, classes, ids }) : null; } catch (_) { p = null; }
    if (!p) { stop(); return; }
    Promise.resolve(p).then((r) => {
      if (r && r.on === false) stop();
    }).catch(() => {});
  }

  function stop() {
    stopped = true;
    if (observer) observer.disconnect();
  }

  function flush(nodes) {
    pending = null;
    if (stopped) return;
    const c = [], i = [];
    for (const [n, deep] of nodes) if (n.isConnected) collect(n, c, i, deep);
    send(c, i);
  }

  // node -> deep? (an added subtree is walked; a class / id change looks at that element only)
  const queue = new Map();
  function schedule(node, deep) {
    if (!queue.get(node)) queue.set(node, deep);
    if (pending) return;
    pending = setTimeout(() => { const nodes = [...queue]; queue.clear(); flush(nodes); }, 400);
  }

  function start() {
    if (stopped) return;
    const c = [], i = [];
    collect(document.documentElement, c, i);
    send(c, i);
    observer = new MutationObserver((muts) => {
      for (const m of muts) {
        if (m.type === "attributes") schedule(m.target, false);
        else for (const n of m.addedNodes) if (n.nodeType === 1) schedule(n, true);
      }
    });
    observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "id"] });
  }

  api.storage.local.get({ [S.KEY]: {} }).then((r) => {
    if (!S.normalize(r[S.KEY]).adblock) return;
    // per-site rules as early as possible, generic names once the page has its markup
    send([], []);
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
    else start();
  }).catch(() => {});
})();
