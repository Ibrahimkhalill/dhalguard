/* DhalGuard — toolbar popup. Reads local state only; nothing is sent anywhere.
 * Layout: header, one scrolling view, bottom tabs (Home / Protection / Check / Settings).
 * First open: a short welcome (what Hamyra does, language, optional extension check).
 * Design rules come from docs/research/popup-ux-research.md: red only for confirmed danger,
 * at most one action card on Home, optional permissions asked on the click that needs them. */
(async () => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  const T = globalThis.HamyraTheme;
  const S = globalThis.HamyraSettings;
  const A = globalThis.HamyraAudit;
  const I18N = globalThis.HamyraI18n;
  const $ = (id) => document.getElementById(id);
  const isFirefox = api.runtime.getURL("").startsWith("moz-extension:");
  let lang = "en";
  const L = (key, params) => I18N.t(lang, key, params);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const chip = (text, kind) => el("span", "chip" + (kind ? " " + kind : ""), text);

  function applyI18n() {
    document.documentElement.lang = lang;
    for (const e of document.querySelectorAll("[data-i18n]")) e.textContent = L(e.dataset.i18n);
    for (const e of document.querySelectorAll("[data-i18n-aria]")) e.setAttribute("aria-label", L(e.dataset.i18nAria));
    const CUI = globalThis.HamyraCheckUI;
    if (CUI) {
      for (const e of document.querySelectorAll("[data-mc]")) e.textContent = CUI.t(lang, e.dataset.mc);
      for (const e of document.querySelectorAll("[data-mc-placeholder]")) e.placeholder = CUI.t(lang, e.dataset.mcPlaceholder);
    }
  }
  for (const [k, v] of Object.entries({ cyan: T.CYAN, "cyan-dark": T.CYAN_DARK, ink: T.INK, danger: T.DANGER, warn: T.WARN })) {
    document.documentElement.style.setProperty(`--${k}`, v);
  }
  $("version").textContent = "v" + api.runtime.getManifest().version;
  // Feedback: opens our public issue page in a new tab only when the user clicks. Nothing is sent
  // automatically; the user writes what they want to share.
  const FEEDBACK_URL = "https://github.com/Ibrahimkhalill/dhalguard/issues/new/choose";
  $("feedback-open").addEventListener("click", () => { api.tabs.create({ url: FEEDBACK_URL }).catch(() => {}); });

  // ---------------------------------------------------------------- message check (Check tab)
  // The pasted text is checked here, in the popup; only the link hosts go to our own background
  // for the bundled dangerous-site list. Nothing leaves the device.
  {
    const CUI = globalThis.HamyraCheckUI;
    const lookup = (hosts) => api.runtime.sendMessage({ type: "check-hosts", hosts });
    $("mc-run").addEventListener("click", async () => {
      const r = await CUI.analyze($("mc-text").value, lookup);
      CUI.render($("mc-result"), r, lang);
    });
    $("mc-clear").addEventListener("click", () => { $("mc-text").value = ""; $("mc-result").textContent = ""; $("mc-text").focus(); });
  }

  // ---------------------------------------------------------------- views / tabs
  const VIEWS = ["home", "protect", "check", "settings"];
  function show(view) {
    for (const v of [...VIEWS, "welcome"]) $(`view-${v}`).hidden = v !== view;
    $("tabs").hidden = view === "welcome";
    for (const b of document.querySelectorAll("#tabs button")) b.setAttribute("aria-selected", String(b.dataset.view === view));
    $("views").scrollTop = 0;
    if (view === "check") markSitesSeen();
  }
  let navigated = false;   // a tab clicked before start-up finished wins over the default view
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => { navigated = true; show(b.dataset.view); });

  // ---------------------------------------------------------------- current tab
  // activeTab gives us this tab's URL only while the popup is open (no "tabs" permission).
  let tab = null, host = null;
  try {
    [tab] = await api.tabs.query({ active: true, currentWindow: true });
    const u = tab && tab.url ? new URL(tab.url) : null;
    if (u && (u.protocol === "http:" || u.protocol === "https:")) host = u.hostname;
  } catch (_) { /* no tab info */ }

  async function renderPage() {
    const hero = $("hero"), icon = $("hero-icon"), count = $("page-count");
    $("page-host").textContent = host || L("popup.page.unsupportedH");
    count.replaceChildren(); count.className = "";
    if (!tab || !host) { hero.dataset.state = "na"; icon.textContent = "–"; count.textContent = L("popup.page.unsupported"); return; }
    const key = `tab:${tab.id}`;
    const cur = (await api.storage.session.get({ [key]: null }))[key];
    if (!cur || !cur.count) { hero.dataset.state = "ok"; icon.textContent = "✓"; count.textContent = L("popup.page.none"); count.className = "muted"; return; }
    // only stopped pop-ups / redirects on this page: a calm note, not a red alarm
    const nuisanceOnly = (cur.nuisance || 0) >= cur.count;
    $("popups-allow").hidden = !nuisanceOnly || !(cur.kinds || {}).popup;
    if (nuisanceOnly) {
      hero.dataset.state = "info"; icon.textContent = "⊘";
      count.textContent = L("popup.page.stopped", { n: cur.count });
      if (cur.popTo) count.append(el("small", "kinds", " " + L("popup.page.popTo", { host: cur.popTo })));
      return;
    }
    const danger = cur.count - (cur.nuisance || 0);
    hero.dataset.state = cur.block ? "block" : "warn"; icon.textContent = "!";
    count.textContent = cur.block ? L("popup.page.blocked", { n: cur.block }) : L("popup.page.warned", { n: danger });
    count.className = cur.block ? "danger" : "warn";
    const what = Object.entries(cur.kinds || {}).map(([k, n]) => {
      const label = L(`kind.${k}`);
      return (label === `kind.${k}` ? k : label) + (n > 1 ? ` ×${n}` : "");
    });
    if (what.length) count.append(el("small", "kinds", " — " + what.join(", ")));
  }

  // ---------------------------------------------------------------- activity
  let range = "1";   // always opens on Today (owner decision 2026-12-26)
  const dayKey = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  async function renderStats() {
    const { activity } = await api.storage.local.get({ activity: { days: {}, total: {} } });
    let p = 0, pw = 0, pb = 0, pp = 0;
    for (let i = 0; i < Number(range); i++) {
      const d = activity.days[dayKey(new Date(Date.now() - i * 86400000))];
      if (d) { p += d.p || 0; pw += d.pw || 0; pb += d.pb || 0; pp += d.pp || 0; }
    }
    $("stat-pop").hidden = !pp; $("stat-pop-n").textContent = pp || 0;
    pw = Math.max(0, pw); pb = Math.max(0, pb);
    const safe = Math.max(0, p - pw - pb), total = Math.max(p, pw + pb);
    $("stat-pages").textContent = p.toLocaleString("en-US");
    $("stat-safe").textContent = safe; $("stat-warn").textContent = pw; $("stat-block").textContent = pb;
    const pct = (n) => (total ? `${(100 * n) / total}%` : "0");
    const bar = $("act-bar");
    bar.querySelector(".s").style.width = pct(safe);
    bar.querySelector(".w").style.width = pct(pw);
    bar.querySelector(".b").style.width = pct(pb);
    for (const btn of document.querySelectorAll("#act-range button")) btn.setAttribute("aria-selected", String(btn.dataset.range === range));
  }
  for (const btn of document.querySelectorAll("#act-range button")) btn.addEventListener("click", () => { range = btn.dataset.range; renderStats(); });

  // ---------------------------------------------------------------- guards + language
  async function renderGuards() {
    const s = await S.load(api);
    lang = I18N.pick(s.lang, navigator.language);
    $("lang").value = s.lang; $("welcome-lang").value = s.lang;
    applyI18n();
    for (const g of Object.keys(S.GROUPS)) $(`guard-${g}`).checked = S.groupOn(s, g);
    const on = S.anyGuardOn(s), all = S.GUARDS.every((g) => s[g]);
    const pill = $("status");
    pill.textContent = L(on ? (all ? "popup.status.on" : "popup.status.partial") : "popup.status.off");
    pill.className = "pill " + (on ? (all ? "on" : "partial") : "off");
    $("logo").src = on ? "/icons/icon-48.png" : "/icons/icon-off-48.png";
  }
  // Saves are read-modify-write: run them one after another, or two quick switch flips can lose one.
  let saveQueue = Promise.resolve();
  const saveSetting = (patch) => (saveQueue = saveQueue.then(() => S.save(api, patch)).catch(() => {}));
  for (const g of Object.keys(S.GROUPS)) {
    $(`guard-${g}`).addEventListener("change", async (e) => { await saveSetting(S.groupPatch(g, e.target.checked)); await renderGuards(); });
  }
  async function setLang(v) {
    await saveSetting({ lang: v });
    await renderGuards();
    await Promise.all([renderPage(), renderTrusted(), renderMyBlock(), renderSites(), lastAudit ? renderAudit(lastAudit) : null]);
    renderHomeAction();
  }
  $("lang").addEventListener("change", (e) => setLang(e.target.value));
  $("welcome-lang").addEventListener("change", (e) => setLang(e.target.value));

  // ---------------------------------------------------------------- trusted sites / popups
  async function setTrusted(list) { await api.storage.local.set({ trustedHosts: list }); await renderTrusted(); }
  async function renderTrusted() {
    const { trustedHosts } = await api.storage.local.get({ trustedHosts: [] });
    const ul = $("trusted-list");
    ul.replaceChildren(...trustedHosts.map((h) => {
      const li = el("li"); li.append(el("span", null, h));
      const btn = el("button", "btn small", L("popup.trusted.remove")); btn.type = "button";
      btn.setAttribute("aria-label", L("popup.trusted.removeAria", { host: h }));
      btn.addEventListener("click", () => setTrusted(trustedHosts.filter((x) => x !== h)));
      li.append(btn); return li;
    }));
    $("trusted-empty").hidden = trustedHosts.length > 0;
    $("trusted-count").textContent = trustedHosts.length ? String(trustedHosts.length) : "";
    $("page-trusted").hidden = !(host && trustedHosts.includes(host));
  }
  async function renderPopupAllow() {
    const { popupAllowHosts } = await api.storage.local.get({ popupAllowHosts: [] });
    $("page-popups").hidden = !(host && popupAllowHosts.includes(host));
  }
  $("popups-allow").addEventListener("click", async () => {
    const { popupAllowHosts } = await api.storage.local.get({ popupAllowHosts: [] });
    if (host && !popupAllowHosts.includes(host)) await api.storage.local.set({ popupAllowHosts: [...popupAllowHosts, host] });
    $("popups-allow").hidden = true;
    await renderPopupAllow();
  });
  $("popups-block-again").addEventListener("click", async () => {
    const { popupAllowHosts } = await api.storage.local.get({ popupAllowHosts: [] });
    await api.storage.local.set({ popupAllowHosts: popupAllowHosts.filter((x) => x !== host) });
    await renderPopupAllow();
  });
  $("untrust-current").addEventListener("click", async () => {
    const { trustedHosts } = await api.storage.local.get({ trustedHosts: [] });
    await setTrusted(trustedHosts.filter((x) => x !== host));
  });

  // ---------------------------------------------------------------- my blocked sites
  // The user's own block list (background turns it into browser rules: src/blocklist/dnr.js).
  const NH = globalThis.HamyraBlocklist.normalizeHost;
  async function renderMyBlock() {
    const { customBlock } = await api.storage.local.get({ customBlock: [] });
    $("myblock-list").replaceChildren(...customBlock.map((h) => {
      const li = el("li"); li.append(el("span", null, h));
      const btn = el("button", "btn small", L("popup.trusted.remove")); btn.type = "button";
      btn.setAttribute("aria-label", L("popup.myblock.removeAria", { host: h }));
      btn.addEventListener("click", async () => { await api.storage.local.set({ customBlock: customBlock.filter((x) => x !== h) }); renderMyBlock(); });
      li.append(btn); return li;
    }));
    $("myblock-count").textContent = customBlock.length ? String(customBlock.length) : "";
    const here = host && NH(host);
    const btn = $("myblock-this");
    btn.hidden = !here || customBlock.some((d) => here === d || here.endsWith("." + d));
    if (here) btn.textContent = L("popup.myblock.this", { host: here });
  }
  async function addMyBlock(input) {
    const msg = $("myblock-msg");
    const h = NH(input);
    msg.hidden = true;
    if (!h) { msg.textContent = L("popup.myblock.invalid"); msg.hidden = false; return false; }
    const { customBlock } = await api.storage.local.get({ customBlock: [] });
    if (customBlock.includes(h)) { msg.textContent = L("popup.myblock.already", { host: h }); msg.hidden = false; return false; }
    if (customBlock.length >= 1000) { msg.textContent = L("popup.myblock.full"); msg.hidden = false; return false; }
    await api.storage.local.set({ customBlock: [...customBlock, h] });
    await renderMyBlock();
    return true;
  }
  $("myblock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (await addMyBlock($("myblock-input").value)) $("myblock-input").value = "";
  });
  $("myblock-input").placeholder = "example.com";
  $("myblock-this").addEventListener("click", async () => {
    if (await addMyBlock(host) && tab) api.tabs.reload(tab.id).catch(() => {});
  });
  $("backup-open").addEventListener("click", () => { api.runtime.openOptionsPage(); window.close(); });

  // ---------------------------------------------------------------- extension check
  // "management" is OPTIONAL: asked only on the click. permissions.request must be the first call
  // in the handler (Firefox drops the user gesture after any await).
  const MGMT = { permissions: ["management"] };
  let lists = null, lastAudit = null;
  async function loadLists() {
    if (lists) return lists;
    const get = async (f) => { try { return ((await (await fetch(api.runtime.getURL(`src/audit/${f}`))).json()).extensions || []); } catch (_) { return []; } };
    const [bad, good] = await Promise.all([get("known-bad.json"), get("known-good.json")]);
    const knownBadNotes = {};
    for (const e of bad) if (e.en) knownBadNotes[e.id] = { en: e.en, bn: e.bn || e.en };
    lists = { knownBad: bad.map((e) => e.id), knownGood: good.map((e) => e.id), knownBadNotes };
    return lists;
  }
  async function setExtTrust(id, sig) {
    const { trustedExtensions } = await api.storage.local.get({ trustedExtensions: {} });
    if (sig) trustedExtensions[id] = sig; else delete trustedExtensions[id];
    await api.storage.local.set({ trustedExtensions });
    await runAudit();
  }
  function actButton(label, act, onClick, kind) {
    const b = el("button", "btn small" + (kind ? " " + kind : ""), label); b.type = "button"; b.dataset.act = act;
    b.addEventListener("click", onClick); return b;
  }
  function extItem(e) {
    const li = el("li", "ext"); li.dataset.id = e.id; li.dataset.risk = e.risk;
    const head = el("div", "item-head");
    head.append(el("span", "name", e.name));
    const tags = el("span", "tags");
    if (e.risk === "high") tags.append(chip(L("popup.audit.risk.high"), "danger"));
    else if (e.risk === "medium") tags.append(chip(L("popup.audit.risk.medium"), "warn"));
    else if (e.trusted) tags.append(chip(L("popup.audit.trustedTag")));
    if (!e.enabled) tags.append(chip(L("popup.audit.off")));
    head.append(tags);
    // what it can do, as neutral facts (grey). Login-cookie access is the session-stealer route.
    const chips = el("div", "chips");
    if (e.session) {
      const s = e.session.sites;
      chips.append(chip(e.session.all ? L("popup.ext.loginsAll")
        : L("popup.ext.loginsSome", { sites: s.slice(0, 3).join(", ") + (s.length > 3 ? ` +${s.length - 3}` : "") })));
    }
    for (const r of e.reasons) if (["clipboard", "proxy", "native", "management"].includes(r.code)) chips.append(chip(L(`popup.ext.cap.${r.code}`)));
    const why = el("details", "why");
    why.append(el("summary", null, L("popup.ext.why")));
    const ul = el("ul"); for (const r of e.reasons) ul.append(el("li", null, r[lang] || r.en)); why.append(ul);
    const acts = el("div", "acts");
    const disable = () => actButton(L("popup.audit.disable"), "disable", async () => { await api.management.setEnabled(e.id, false); await runAudit(); });
    const remove = (kind) => actButton(L("popup.audit.remove"), "remove", async () => {
      try { await api.management.uninstall(e.id, { showConfirmDialog: true }); } catch (_) { /* cancelled */ }
      await runAudit();
    }, kind);
    // The browser's own page for this extension: "Site access" can be set to On click or chosen
    // sites there (one extension can't change another's access). Not openable on Firefox.
    const access = () => actButton(L("popup.ext.siteAccess"), "details", () => api.tabs.create({ url: `chrome://extensions/?id=${encodeURIComponent(e.id)}` }).catch(() => {}));
    if (!e.mayDisable) acts.append(el("span", "muted small", L("popup.audit.policy")));
    else if (e.risk === "high") { acts.append(remove("danger")); if (e.enabled) acts.append(disable()); }
    else if (e.risk === "medium") { if (!isFirefox) acts.append(access()); if (e.enabled) acts.append(disable()); acts.append(remove()); }
    else if (!isFirefox && (e.session || e.reasons.some((r) => r.code === "all_sites"))) acts.append(access());
    if (e.mayDisable && !e.knownBad && (e.risk === "high" || e.risk === "medium")) {
      acts.append(actButton(L("popup.ext.trust"), "trust", () => setExtTrust(e.id, e.sig)));
    }
    if (e.trusted) acts.append(actButton(L("popup.ext.untrust"), "untrust", () => setExtTrust(e.id, null)));
    li.append(head);
    if (chips.childElementCount) li.append(chips);
    li.append(why);
    if (acts.childElementCount) li.append(acts);
    return li;
  }
  function renderAudit(res) {
    const flagged = res.filter((e) => e.risk === "high" || e.risk === "medium");
    const info = res.filter((e) => e.risk === "info");
    const high = flagged.filter((e) => e.risk === "high").length;
    $("audit-list").replaceChildren(...flagged.map(extItem));
    $("audit-info-list").replaceChildren(...info.map(extItem));
    $("audit-info").hidden = !info.length;
    $("audit-info-sum").textContent = L("popup.audit.infoSum", { n: info.length });
    const sum = $("audit-summary");
    if (high) { sum.textContent = L("popup.audit.high", { n: high }); sum.className = "summary danger"; }
    else if (flagged.length) { sum.textContent = L("popup.audit.flagged", { n: flagged.length }); sum.className = "summary warn"; }
    else { sum.textContent = L("popup.audit.none", { n: res.length }); sum.className = "summary ok"; }
    $("audit-intro").hidden = true; $("audit-result").hidden = false;
  }
  async function runAudit() {
    const [all, self, kl, st] = await Promise.all([api.management.getAll(), api.management.getSelf(), loadLists(), api.storage.local.get({ trustedExtensions: {} })]);
    lastAudit = A.auditAll(all, { selfId: self.id, ...kl, trusted: st.trustedExtensions });
    renderAudit(lastAudit);
    renderHomeAction();
  }
  const askAudit = () => api.permissions.request(MGMT).then((ok) => { $("audit-denied").hidden = ok; return ok ? runAudit().then(() => true) : false; })
    .catch(() => { $("audit-denied").hidden = false; return false; });
  $("audit-run").addEventListener("click", () => { askAudit(); });
  $("audit-rerun").addEventListener("click", () => runAudit());
  $("audit-revoke").addEventListener("click", async () => {
    let removed = false;
    try { removed = await api.permissions.remove(MGMT); } catch (_) { removed = false; }
    if (removed) { lastAudit = null; $("audit-result").hidden = true; $("audit-intro").hidden = false; renderHomeAction(); }
    else {
      const b = $("audit-revoke"); b.textContent = L("popup.audit.revokeFailed"); b.removeAttribute("data-i18n"); b.disabled = true;
    }
  });

  // ---------------------------------------------------------------- sites to clean up
  // siteMemory (written by the background): hosts where Hamyra caught something, 30 days, this
  // device only. The user can clear cookies and site storage for chosen ones. browsingData is an
  // OPTIONAL permission, asked on that click and given back right after.
  const BDATA = { permissions: ["browsingData"] };
  let sites = [];
  const realSite = (e) => Object.keys(e.kinds || {}).some((k) => !["popup", "dangerous-site", "dismissed", "download", "redirect"].includes(k));
  const real = realSite;
  const ago = (t) => { const d = Math.floor((Date.now() - t) / 86400000); return d <= 0 ? L("popup.sites.today") : L("popup.sites.daysAgo", { n: d }); };
  async function renderSites() {
    const { siteMemory, trustedHosts } = await api.storage.local.get({ siteMemory: {}, trustedHosts: [] });
    // entries written by older versions for a pop-up block or search badges only are not shown
    sites = Object.entries(siteMemory).filter(([h, e]) => !trustedHosts.includes(h) && real(e)).sort((a, b) => b[1].last - a[1].last);
    $("sites-empty").hidden = sites.length > 0;
    $("sites-result").hidden = !sites.length;
    $("sites-list").replaceChildren(...sites.map(([h, e]) => {
      const li = el("li"); const lab = el("label");
      // ticked only where Hamyra BLOCKED something; a warning-only site is the user's call
      const cb = el("input"); cb.type = "checkbox"; cb.checked = (e.block || 0) > 0; cb.value = h;
      const txt = el("span"); txt.append(el("span", "site", h));
      const kinds = Object.entries(e.kinds || {}).map(([k, n]) => { const t = L(`kind.${k}`); return (t === `kind.${k}` ? k : t) + (n > 1 ? ` ×${n}` : ""); });
      txt.append(el("span", "why-site", `${kinds.join(", ")} · ${ago(e.last)}`));
      lab.append(cb, txt); li.append(lab); return li;
    }));
  }
  async function markSitesSeen() { await api.storage.local.set({ sitesSeenAt: Date.now() }); $("check-dot").hidden = true; }
  $("sites-clear").addEventListener("click", () => {
    const chosen = [...document.querySelectorAll("#sites-list input:checked")].map((c) => c.value);
    const msg = $("sites-msg");
    if (!chosen.length) return;
    api.permissions.request(BDATA).then(async (ok) => {
      if (!ok) throw new Error(L("popup.sites.denied"));
      if (isFirefox) {
        await api.browsingData.remove({ hostnames: chosen }, { cookies: true, localStorage: true, indexedDB: true, serviceWorkers: true });
      } else {
        const origins = chosen.flatMap((h) => [`https://${h}`, `http://${h}`]);
        await api.browsingData.remove({ origins }, { cookies: true, localStorage: true, indexedDB: true, cacheStorage: true, serviceWorkers: true });
      }
      api.permissions.remove(BDATA).catch(() => {});
      const { siteMemory } = await api.storage.local.get({ siteMemory: {} });
      for (const h of chosen) delete siteMemory[h];
      await api.storage.local.set({ siteMemory });
      msg.textContent = L("popup.sites.done", { n: chosen.length }); msg.className = "small summary ok"; msg.hidden = false;
      await renderSites(); renderHomeAction();
    }).catch((err) => { msg.textContent = (err && err.message) || L("popup.sites.failed"); msg.className = "small summary warn"; msg.hidden = false; });
  });
  $("data-forget").addEventListener("click", async () => {
    await api.storage.local.set({ siteMemory: {} });
    $("data-forgot").hidden = false;
    await renderSites(); renderHomeAction();
  });

  // ---------------------------------------------------------------- home action card
  // At most one, only when the user has something to do: a dangerous extension first, then
  // sites caught since the user last looked.
  // ---------------------------------------------------------------- report this site
  // Shown only when the report endpoint is configured (HamyraConfig.reportUrl) and the tab is a web
  // page. The user sees exactly what will be sent before anything leaves the device.
  function setupReport() {
    const card = $("report-card"), R = globalThis.HamyraReport, C = globalThis.HamyraConfig;
    const url = R && tab && tab.url ? R.clean(tab.url) : null;
    if (!C || !C.reportUrl() || !url) { card.hidden = true; return; }
    card.hidden = false;
    const result = $("report-result");
    $("report-note").placeholder = L("popup.report.note");
    $("report-open").addEventListener("click", () => {
      $("report-url").textContent = url;
      $("report-confirm").hidden = false; $("report-open").hidden = true; result.hidden = true;
    });
    $("report-cancel").addEventListener("click", () => { $("report-confirm").hidden = true; $("report-open").hidden = false; });
    $("report-send").addEventListener("click", async () => {
      const btn = $("report-send"); btn.disabled = true;
      // Firefox: its own data-sharing prompt, asked from this click (a user action is required)
      if (globalThis.browser && browser.runtime && browser.runtime.getBrowserInfo) {
        const ok = await browser.permissions.request({ data_collection: ["browsingActivity"] }).catch(() => false);
        if (!ok) { btn.disabled = false; result.hidden = false; result.textContent = L("popup.report.consent"); return; }
      }
      const r = await api.runtime.sendMessage({ type: "report-send", kind: "scam", url: tab.url, note: $("report-note").value }).catch(() => null);
      btn.disabled = false;
      result.hidden = false;
      result.textContent = r && r.ok ? L("popup.report.done") : L(r && r.error === "rate" ? "popup.report.limit" : "popup.report.failed");
      if (r && r.ok) { $("report-confirm").hidden = true; $("report-note").value = ""; }
    });
  }

  async function renderHomeAction() {
    const card = $("home-action"), txt = $("home-action-text"), btn = $("home-action-btn");
    const high = lastAudit ? lastAudit.filter((e) => e.risk === "high" && e.enabled).length : 0;
    const { sitesSeenAt, siteMemory, trustedHosts } = await api.storage.local.get({ sitesSeenAt: 0, siteMemory: {}, trustedHosts: [] });
    const fresh = Object.entries(siteMemory).filter(([h, e]) => e.last > sitesSeenAt && !trustedHosts.includes(h) && realSite(e)).length;
    $("check-dot").hidden = !(high || fresh);
    if (high) { txt.textContent = L("popup.home.extDanger", { n: high }); btn.textContent = L("popup.home.review"); }
    else if (fresh) { txt.textContent = L("popup.home.sites", { n: fresh }); btn.textContent = L("popup.home.seeSites"); }
    card.hidden = !(high || fresh);
    card.className = "card action";
  }
  $("home-action-btn").addEventListener("click", () => show("check"));

  // ---------------------------------------------------------------- first run
  let step = 1;
  $("welcome-next").addEventListener("click", () => {
    step = 2;
    document.querySelector("#view-welcome .welcome").hidden = true;
    $("welcome-step2").hidden = false;
    $("welcome-next").hidden = true; $("welcome-check").hidden = false;
  });
  const finishWelcome = async (view) => { await api.storage.local.set({ onboarded: true }); show(view); };
  $("welcome-skip").addEventListener("click", () => finishWelcome("home"));
  $("welcome-check").addEventListener("click", () => {
    askAudit().then((ok) => finishWelcome(ok ? "check" : "home"));   // request first: keeps the user gesture
  });

  // ---------------------------------------------------------------- start
  await renderGuards();   // sets the language first
  const { onboarded } = await api.storage.local.get({ onboarded: false });
  if (!onboarded) show("welcome");
  else if (!navigated) show("home");
  if (await api.permissions.contains(MGMT)) runAudit().catch(() => {});
  setupReport();
  // Settings > Report a problem: the main action is our own report (no account needed); GitHub stays
  // as "other feedback". The report form lives on Home, filled with this tab's address.
  (() => {
    const btn = $("feedback-report"), card = $("report-card");
    if (card.hidden) { btn.disabled = true; $("feedback-noweb").hidden = false; return; }
    btn.addEventListener("click", () => {
      navigated = true;
      show("home");
      if ($("report-confirm").hidden) $("report-open").click();
      card.scrollIntoView({ block: "center" });
      $("report-note").focus();
    });
  })();
  await Promise.all([renderPage(), renderStats(), renderTrusted(), renderMyBlock(), renderPopupAllow(), renderSites()]);
  renderHomeAction();
})();
