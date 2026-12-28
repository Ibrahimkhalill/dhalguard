/* DhalGuard: back up / restore settings (src/shared/backup.js does the checking).
 * A full page, not the popup: a file picker closes the toolbar popup in some browsers. */
(async () => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  const T = globalThis.HamyraTheme, I = globalThis.HamyraI18n, S = globalThis.HamyraSettings, B = globalThis.HamyraBackup;
  const $ = (id) => document.getElementById(id);
  for (const [k, v] of Object.entries({ cyan: T.CYAN, ink: T.INK })) document.documentElement.style.setProperty(`--${k}`, v);
  const settings = await S.load(api);
  const lang = I.pick(settings.lang, navigator.language);
  const L = (k, p) => I.t(lang, k, p);
  document.documentElement.lang = lang;
  for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = L(el.dataset.i18n);
  document.title = "DhalGuard — " + L("backup.h");
  const DEFAULTS = { trustedHosts: [], popupAllowHosts: [], customBlock: [], trustedExtensions: {} };
  const state = async () => ({ settings: await S.load(api), ...(await api.storage.local.get(DEFAULTS)) });

  $("export").addEventListener("click", async () => {
    const text = B.build(await state());
    const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url; a.download = `dhalguard-settings-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    $("exported").hidden = false;
  });

  let pending = null;
  const reset = () => { pending = null; $("preview").hidden = true; $("file").value = ""; };
  $("cancel").addEventListener("click", reset);
  $("file").addEventListener("change", async () => {
    $("error").hidden = true; $("applied").hidden = true; $("preview").hidden = true;
    const f = $("file").files[0];
    if (!f) return;
    const text = f.size > B.MAX_BYTES ? null : await f.text();
    const r = text == null ? { ok: false, error: "too-big" } : B.parse(text, await state(), S);
    if (!r.ok) { $("error").textContent = L(`backup.err.${r.error}`); $("error").hidden = false; return; }
    pending = r.next;
    const s = r.summary, ul = $("changes");
    const li = (text, hosts) => {
      const e = document.createElement("li"); e.textContent = text;
      if (hosts && hosts.length) { e.append(": "); hosts.slice(0, 20).forEach((h, i) => { if (i) e.append(", "); const c = document.createElement("code"); c.textContent = h; e.append(c); }); if (hosts.length > 20) e.append(` … (+${hosts.length - 20})`); }
      return e;
    };
    const items = [li(L("backup.preview.lang", { lang: L(s.lang === "auto" ? "popup.lang.auto" : s.lang === "bn" ? "backup.lang.bn" : "backup.lang.en") }))];
    items.push(li(s.off.length ? L("backup.preview.off", { list: s.off.map((g) => L(`popup.guard.${g}.name`)).join(", ") }) : L("backup.preview.allOn")));
    for (const k of B.LISTS) if (s.added[k].length) items.push(li(L(`backup.preview.${k}`, { n: s.added[k].length }), s.added[k]));
    if (s.added.trustedExtensions.length) items.push(li(L("backup.preview.trustedExtensions", { n: s.added.trustedExtensions.length })));
    ul.replaceChildren(...items);
    $("trust-warn").hidden = !(s.off.length || s.added.trustedHosts.length || s.added.popupAllowHosts.length || s.added.trustedExtensions.length);
    $("preview").hidden = false;
    $("apply").focus();
  });
  $("apply").addEventListener("click", async () => {
    if (!pending) return;
    const { settings: next, ...lists } = pending;
    await api.storage.local.set({ [S.KEY]: next, ...lists });
    reset();
    $("applied").hidden = false;
  });
})();
