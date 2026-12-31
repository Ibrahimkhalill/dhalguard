/* DhalGuard — the "Check with DhalGuard" page (opened from the right-click menu on selected text).
 * The selected text arrives through storage.session (kept in memory only, removed once read). */
(async () => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  const CUI = globalThis.HamyraCheckUI, S = globalThis.HamyraSettings, I18N = globalThis.HamyraI18n;
  const $ = (id) => document.getElementById(id);
  const s = await S.load(api).catch(() => S.DEFAULTS);
  const lang = I18N.pick(s.lang, navigator.language);
  document.documentElement.lang = lang;
  for (const e of document.querySelectorAll("[data-mc]")) e.textContent = CUI.t(lang, e.dataset.mc);
  for (const e of document.querySelectorAll("[data-mc-placeholder]")) e.placeholder = CUI.t(lang, e.dataset.mcPlaceholder);
  document.title = "DhalGuard · " + CUI.t(lang, "h");

  const lookup = (hosts) => api.runtime.sendMessage({ type: "check-hosts", hosts });
  const run = async () => CUI.render($("mc-result"), await CUI.analyze($("mc-text").value, lookup), lang);
  $("mc-run").addEventListener("click", run);
  $("mc-clear").addEventListener("click", () => { $("mc-text").value = ""; $("mc-result").textContent = ""; $("mc-text").focus(); });

  const { pendingCheck } = await api.storage.session.get({ pendingCheck: "" }).catch(() => ({ pendingCheck: "" }));
  if (pendingCheck) {
    await api.storage.session.remove("pendingCheck").catch(() => {});
    $("mc-text").value = pendingCheck;
    await run();
  } else $("mc-text").focus();
})();
