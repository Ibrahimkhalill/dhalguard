/* DhalGuard — the page the browser shows instead of a known dangerous site.
 * The original URL arrives in the fragment (#https://…), set by the DNR redirect rule; it is
 * never sent anywhere. "Continue anyway" allows that host for this browser session only. */
(async () => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  const T = globalThis.HamyraTheme;
  const I = globalThis.HamyraI18n;
  const $ = (id) => document.getElementById(id);
  for (const [k, v] of Object.entries({ cyan: T.CYAN, ink: T.INK, danger: T.DANGER })) {
    document.documentElement.style.setProperty(`--${k}`, v);
  }

  // Framed by some other page (possible: blocked.html must be web-accessible for the DNR redirect).
  // Our real block page is always the top-level page: when framed, offer nothing to click and count nothing.
  if (window.top !== window) {
    document.body.textContent = "";
    return;
  }

  let target = null;
  try {
    const u = new URL(location.hash.slice(1));
    if (u.protocol === "http:" || u.protocol === "https:") target = u;
  } catch (_) { target = null; }

  const settings = await globalThis.HamyraSettings.load(api).catch(() => ({ lang: "auto" }));
  const lang = I.pick(settings.lang, navigator.language);
  document.documentElement.lang = lang;
  for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = I.t(lang, el.dataset.i18n);
  document.title = "DhalGuard — " + I.t(lang, "blocked.title");
  $("host").textContent = target ? target.hostname : "—";
  $("url").textContent = target ? target.href : "";

  // A site on the user's OWN block list (rule adds ?r=custom): say so, and offer to remove it
  // instead of "continue anyway". Not counted as a caught threat: it was the user's choice.
  const reason = new URLSearchParams(location.search).get("r");
  const custom = reason === "custom";
  // A direct navigation to a malvertising / pop-under ad-network domain (rule adds ?r=ad).
  const ad = reason === "ad";
  if (custom) {
    for (const [id, key] of [["title", "blocked.customTitle"], ["body", "blocked.customBody"], ["continue", "blocked.customRemove"]]) $(id).textContent = I.t(lang, key);
    document.title = "DhalGuard — " + I.t(lang, "blocked.customTitle");
    $("why").hidden = true;
    document.querySelector("#more .small").textContent = I.t(lang, "blocked.customDetails");
  } else if (ad) {
    for (const [id, key] of [["title", "blocked.adTitle"], ["body", "blocked.adBody"]]) $(id).textContent = I.t(lang, key);
    document.title = "DhalGuard — " + I.t(lang, "blocked.adTitle");
    $("why").hidden = true;
  }

  // count it like any other block (badge + totals); reset the tab count first, as for a new page
  if (!custom) try {
    api.runtime.sendMessage({ type: "page-start" }).catch(() => {});
    api.runtime.sendMessage({ type: "detection", kind: "dangerous-site", level: "block", detail: { rule: "DNR", host: target ? target.hostname : "" } }).catch(() => {});
  } catch (_) { /* ignore */ }

  $("back").addEventListener("click", async () => {
    // This page is usually reached by a redirect or pop-under, so history.back() loops straight back
    // onto the dangerous site. Close the tab instead: window.close() handles a script-opened pop-under
    // window; otherwise the background closes the tab; if it's the only tab, blank it so we don't shut
    // the whole browser.
    try { window.close(); } catch (_) { /* not script-opened */ }
    const closed = await api.runtime.sendMessage({ type: "close-tab" }).catch(() => false);
    if (!closed) location.replace("about:blank");
  });
  $("details").addEventListener("click", () => { $("more").hidden = !$("more").hidden; });
  $("continue").disabled = !target;
  $("continue").addEventListener("click", async () => {
    if (!target) return;
    const ok = await api.runtime.sendMessage({ type: custom ? "unblock-custom" : "allow-host", host: target.hostname }).catch(() => false);
    if (ok) location.replace(target.href);
  });
  $("back").focus();
})();
