/* DhalGuard: explanation page for a risky download (opened by the background worker, which
 * paused the download). Two choices: delete the file, or keep it. Nothing is sent anywhere. */
(async () => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  const T = globalThis.HamyraTheme, I = globalThis.HamyraI18n;
  const $ = (id) => document.getElementById(id);
  for (const [k, v] of Object.entries({ cyan: T.CYAN, ink: T.INK, danger: T.DANGER })) document.documentElement.style.setProperty(`--${k}`, v);
  const settings = await globalThis.HamyraSettings.load(api).catch(() => ({ lang: "auto" }));
  const lang = I.pick(settings.lang, navigator.language);
  const L = (k, p) => I.t(lang, k, p);
  document.documentElement.lang = lang;
  for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = L(el.dataset.i18n);

  const id = Number(location.hash.slice(1));
  const key = `dl:${id}`;
  const v = Number.isInteger(id) ? (await api.storage.session.get({ [key]: null }))[key] : null;
  const close = async () => { try { const t = await api.tabs.getCurrent(); api.tabs.remove(t.id); } catch (_) { window.close(); } };
  $("close").addEventListener("click", close);
  const finish = (msgKey) => {
    $("actions").hidden = true; $("done-early").hidden = true;
    $("status").textContent = L(msgKey); $("status").hidden = false; $("close").hidden = false; $("close").focus();
    api.storage.session.remove(key).catch(() => {});
  };
  if (!v) { $("title").textContent = L("dl.gone"); $("advice").hidden = true; $("actions").hidden = true; $("close").hidden = false; return; }

  $("card").dataset.level = v.level;
  $("title").textContent = L(v.level === "block" ? "dl.titleBlock" : "dl.titleWarn");
  document.title = "DhalGuard — " + $("title").textContent;
  $("file").textContent = v.name;
  $("from").textContent = v.from ? L("dl.from", { host: v.from }) : "";
  $("reason").textContent = L(`dl.reason.${v.reason}`);
  const item = async () => (await api.downloads.search({ id }).catch(() => []))[0];
  const it0 = await item();
  if (!it0) { finish("dl.gone"); return; }
  if (it0.state === "complete") $("done-early").hidden = false;

  $("delete").addEventListener("click", async () => {
    const it = await item();
    try {
      if (it && it.state === "complete") { if (it.exists !== false) await api.downloads.removeFile(id); }
      else if (it) await api.downloads.cancel(id);
      if (it) await api.downloads.erase({ id });
      finish("dl.deleted");
    } catch (_) { finish("dl.deleteFailed"); }
  });
  $("keep").addEventListener("click", async () => {
    const it = await item();
    if (it && it.state === "in_progress" && it.paused) await api.downloads.resume(id).catch(() => {});
    finish("dl.kept");
  });
  $("delete").focus();
})();
