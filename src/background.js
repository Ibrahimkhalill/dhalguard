/* DhalGuard — background (Chrome: MV3 service worker; Firefox: event page).
 * Jobs: answer URL-reputation checks (local module, currently a stub), keep the per-tab
 * warning count on the toolbar badge, aggregate counters for the popup, and show the grey
 * "paused" icon when every guard is switched off. No network calls, no history stored.
 */
/* global HamyraReputation, HamyraTheme, HamyraSettings, HamyraBlocklist, HamyraDownloads, importScripts */
if (typeof HamyraReputation === "undefined" && typeof importScripts === "function") {
  // Chrome service worker; Firefox loads these via manifest background.scripts
  importScripts("shared/theme.js", "shared/settings.js", "shared/intel.js", "shared/config.js", "shared/report.js", "reputation/webrisk.js", "blocklist/dnr.js", "blocklist/adhide.js", "shared/downloads.js", "shared/features.js", "shared/model.js");
}
const api = globalThis.browser || globalThis.chrome;
const T = HamyraTheme;
const S = HamyraSettings;

// Per-tab counts live in storage.session: memory-only (never written to disk), but they
// survive the service worker going to sleep, unlike a plain Map.
const tabKey = (id) => `tab:${id}`;

// Storage updates are read-modify-write: run them one at a time so two detections arriving
// together cannot lose a count.
let queue = Promise.resolve();
const serial = (fn) => (queue = queue.then(fn, fn).catch(() => {}));

async function resetTab(tabId) {
  await api.storage.session.remove(tabKey(tabId));
  await api.action.setBadgeText({ tabId, text: "" });
}

// Stopped pop-up / ad tabs and held redirects are a nuisance, not danger: they get their own count,
// a cyan badge and no place in the red "blocked" totals (colour rule: red = confirmed danger only).
const NUISANCE = new Set(["popup", "redirect"]);
async function bumpTab(tabId, level, kind, detail) {
  const key = tabKey(tabId);
  const cur = (await api.storage.session.get({ [key]: { count: 0, block: 0 } }))[key];
  const danger = !NUISANCE.has(kind);
  const pages = cur.count - (cur.nuisance || 0);   // danger detections so far on this page
  // page outcome for the activity bar: each page counted once, as "warned" or "blocked"
  if (danger && pages === 0) bumpActivity(level === "block" ? "pb" : "pw");
  else if (danger && !cur.block && level === "block") { bumpActivity("pb"); bumpActivity("pw", -1); }
  cur.count += 1;
  if (!danger) {
    cur.nuisance = (cur.nuisance || 0) + 1;
    const to = detail && typeof detail.to === "string" ? detail.to.slice(0, 120) : "";
    if (to) cur.popTo = to;
  } else if (level === "block") cur.block += 1;
  cur.kinds = cur.kinds || {};   // what it was, so the popup can say "pop-up ad tab" etc.
  cur.kinds[kind] = (cur.kinds[kind] || 0) + 1;
  await api.storage.session.set({ [key]: cur });
  await api.action.setBadgeBackgroundColor({ tabId, color: cur.block ? T.DANGER : T.CYAN });
  await api.action.setBadgeText({ tabId, text: String(cur.count) });
}

async function bumpStats(kind, level) {
  const { stats } = await api.storage.local.get({ stats: {} });
  const key = `${kind}:${level}`;
  stats[key] = (stats[key] || 0) + 1;
  await api.storage.local.set({ stats });
}

// Activity for the popup ("today / 7 days / 30 days"): per-day COUNTS only (pages checked,
// warnings, blocks), never URLs or hosts. Buffered in memory and written at most every 2 s.
const dayKey = (d = new Date()) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
let actBuf = null, actTimer = null;
function bumpActivity(field, by = 1) {
  actBuf = actBuf || { p: 0, w: 0, b: 0, pw: 0, pb: 0, pp: 0 };
  actBuf[field] += by;
  if (!actTimer) actTimer = setTimeout(() => { actTimer = null; serial(flushActivity); }, 2000);
}
async function flushActivity() {
  const add = actBuf; actBuf = null;
  if (!add) return;
  const { activity } = await api.storage.local.get({ activity: { days: {}, total: { p: 0, w: 0, b: 0 } } });
  const today = dayKey();
  const d = activity.days[today] || { p: 0, w: 0, b: 0, pw: 0, pb: 0, pp: 0 };
  for (const k of ["p", "w", "b", "pw", "pb", "pp"]) { d[k] = (d[k] || 0) + add[k]; activity.total[k] = (activity.total[k] || 0) + add[k]; }
  activity.days[today] = d;
  const keep = dayKey(new Date(Date.now() - 40 * 86400000));
  for (const k of Object.keys(activity.days)) if (k < keep) delete activity.days[k];
  await api.storage.local.set({ activity });
}

// Sites where Hamyra caught a scam (fake login, ClickFix, skimmer, drainer…), so the popup can
// offer to clear THOSE sites' cookies and storage. Only hosts with a detection are kept, never
// normal browsing; on this device only; 30 days; at most 200 hosts; the user can clear it.
// A blocked pop-up ad tab or a search page showing dangerous results says nothing about the site
// itself, and clearing its cookies would only sign the user out (YouTube and the owner's own site
// were listed after a pop-up block, 2026-12-27): those kinds are not remembered.
const SITE_DAYS = 30, SITE_MAX = 200;
// A flagged download is about the FILE (its type, its name), not the site's cookies: only a download
// from a site on the dangerous-site list is remembered, as "download-listed" (flow.google.com was
// listed after ordinary downloads, 2026-12-28).
const NOT_A_SITE_PROBLEM = new Set(["popup", "dangerous-site", "dismissed", "download", "redirect"]);
// Detections that say something about the PAGE itself. A blocked pop-up ad tab, search badges or a
// plain-http warning do not make the page's own files suspicious.
const PAGE_SUSPECT = (kinds) => Object.keys(kinds || {}).some((k) => !["popup", "dangerous-site", "insecure"].includes(k));
let siteBuf = [], siteTimer = null;
function rememberSite(host, kind, level) {
  if (NOT_A_SITE_PROBLEM.has(kind) || level === "dismissed") return;
  if (!/^[a-z0-9.-]{3,253}$/i.test(host || "") || /^localhost$|^127\.|^\[/.test(host)) return;
  siteBuf.push({ host: host.toLowerCase().replace(/\.$/, ""), kind, level });
  if (!siteTimer) siteTimer = setTimeout(() => { siteTimer = null; serial(flushSites); }, 2000);
}
async function flushSites() {
  const add = siteBuf; siteBuf = [];
  if (!add.length) return;
  const { siteMemory } = await api.storage.local.get({ siteMemory: {} });
  const now = Date.now();
  for (const { host, kind, level } of add) {
    const e = siteMemory[host] || { first: now, last: now, kinds: {}, block: 0 };
    e.last = now; e.kinds[kind] = (e.kinds[kind] || 0) + 1; if (level === "block") e.block += 1;
    siteMemory[host] = e;
  }
  const cutoff = now - SITE_DAYS * 86400000;
  const keep = Object.entries(siteMemory).filter(([, e]) => e.last >= cutoff).sort((a, b) => b[1].last - a[1].last).slice(0, SITE_MAX);
  await api.storage.local.set({ siteMemory: Object.fromEntries(keep) });
}
const hostOf = (u) => { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.hostname : ""; } catch (_) { return ""; } };

async function refreshIcon() {
  const settings = await S.load(api);
  const on = S.anyGuardOn(settings);
  const sizes = [16, 32, 48, 128];
  const path = Object.fromEntries(sizes.map((s) => [s, `/icons/${on ? "icon" : "icon-off"}-${s}.png`]));
  await api.action.setIcon({ path });
  await api.action.setTitle({ title: on ? "DhalGuard — protection on" : "DhalGuard — paused" });
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return false;

  if (msg.type === "adhide" && sender.tab && typeof sender.tab.id === "number" && globalThis.HamyraAdhide) {
    let host = "";
    try { host = new URL(sender.url || "").hostname; } catch { /* ignore */ }
    const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === "string").slice(0, globalThis.HamyraAdhide.MAX_TOKENS) : []);
    S.load(api).then((s) => {
      if (!s.adblock || !host) return { on: false };
      return globalThis.HamyraAdhide.inject(api, { tabId: sender.tab.id, frameId: sender.frameId || 0, host,
        site: msg.site === true, classes: list(msg.classes), ids: list(msg.ids) });
    }).then(sendResponse, () => sendResponse({ on: true, n: 0 }));
    return true;
  }

  if (msg.type === "check-url" && typeof msg.url === "string") {
    HamyraReputation.checkUrl(msg.url)
      .then(sendResponse)
      .catch(() => sendResponse({ verdict: "unknown", source: "error" }));
    return true; // async response
  }

  if (sender.id !== api.runtime.id || !sender.tab) return false;

  // ML1: the content script sends a hashed feature vector (numbers only, no text or URL); the model
  // stays here so its weights are not injected into every page.
  if (msg.type === "ml-score" && Array.isArray(msg.idx) && Array.isArray(msg.val) && msg.idx.length === msg.val.length && msg.idx.length <= 5000) {
    const F = globalThis.HamyraFeatures, M = globalThis.HamyraModel && globalThis.HamyraModel.MODEL;
    if (!F || !M || !msg.idx.every((i) => Number.isInteger(i) && i >= 0 && i < F.DIM) || !msg.val.every((x) => Number.isFinite(x))) {
      sendResponse({ p: 0, threshold: 1 }); return false;
    }
    sendResponse({ p: F.score({ idx: msg.idx, val: msg.val }, M), threshold: M.threshold });
    return false;
  }

  // "Continue anyway" on our blocked page (an extension page, so sender.url is ours).
  // frameId 0 only: blocked.html is web-accessible, so a site could frame it and trick a click on
  // "Continue anyway" (clickjacking) to allow a listed host. Our real block page is always top-level.
  if (msg.type === "allow-host" && typeof msg.host === "string" && sender.frameId === 0 &&
      (sender.url || "").startsWith(api.runtime.getURL("src/blocked/"))) {
    globalThis.HamyraBlocklist.allowHost(api, msg.host).then(sendResponse, () => sendResponse(false));
    return true;
  }

  // "Remove from my block list" on our blocked page (same top-level-only rule as above).
  if (msg.type === "unblock-custom" && typeof msg.host === "string" && sender.frameId === 0 &&
      (sender.url || "").startsWith(api.runtime.getURL("src/blocked/"))) {
    const h = msg.host.toLowerCase();
    api.storage.local.get({ customBlock: [] })
      .then(({ customBlock }) => api.storage.local.set({ customBlock: customBlock.filter((d) => !(h === d || h.endsWith("." + d))) }))
      .then(() => syncCustom()).then(() => sendResponse(true), () => sendResponse(false));
    return true;
  }

  // "Leave this page" on our blocked page: close the tab outright. The block page is often reached by
  // a redirect / pop-under, so history.back() just loops straight back onto the dangerous site. If it
  // is the only tab in its window we don't close it (that would shut the whole browser) — we answer
  // false and the page blanks itself instead. Same top-level-only guard as "Continue anyway".
  if (msg.type === "close-tab" && sender.frameId === 0 &&
      (sender.url || "").startsWith(api.runtime.getURL("src/blocked/"))) {
    const tab = sender.tab;
    api.tabs.query({ windowId: tab.windowId })
      .then((tabs) => ((tabs && tabs.length > 1) ? api.tabs.remove(tab.id).then(() => true) : false))
      .then(sendResponse, () => sendResponse(false));
    return true;
  }

  // Search-result badges: which of these result hosts are in the bundled dangerous-site list?
  // Local lookup only; the reply is the subset that is listed. Top frame of our own content script.
  const ownPage = sender.id === api.runtime.id && String(sender.url || "").startsWith(api.runtime.getURL(""));
  // ---- user reports (src/shared/report.js): only after the user clicked Report. A page's warning
  // banner may only report that page itself; extension pages (popup) name the address.
  if (msg.type === "report-enabled") { sendResponse({ enabled: !!globalThis.HamyraConfig.reportUrl() }); return; }
  if (msg.type === "report-send" && (ownPage || (sender.tab && sender.frameId === 0)) && globalThis.HamyraReport) {
    const url = ownPage ? msg.url : sender.url;
    reportConsent().then((ok) => (ok
      ? globalThis.HamyraReport.send(globalThis.HamyraConfig.reportUrl(), { ...msg, url }, api.runtime.getManifest().version)
      : { ok: false, error: "consent" }))
      .then(sendResponse, () => sendResponse({ ok: false, error: "failed" }));
    return true;
  }
  if (msg.type === "check-hosts" && Array.isArray(msg.hosts) && (sender.frameId === 0 || ownPage)) {
    const hosts = msg.hosts.filter((h) => typeof h === "string" && /^[a-z0-9.-]{3,253}$/i.test(h)).slice(0, 80);
    S.load(api).then((s) => (s.blocklist ? HamyraBlocklist.lookupHosts(api, hosts) : []))
      .then(sendResponse, () => sendResponse([]));
    return true;
  }

  // A new top-level page started in this tab (sent by content.js at document_start).
  // Done this way because tabs.onUpdated only reports URLs with the "tabs" permission.
  if (msg.type === "page-start" && sender.frameId === 0) {
    serial(() => resetTab(sender.tab.id));
    bumpActivity("p");
  }

  if (msg.type === "detection" && ["warn", "block"].includes(msg.level) &&
      ["clickfix", "lookalike", "seed", "insecure", "exfil", "gov", "telco", "scam", "invest", "skimmer", "shop", "wallet", "consentfix", "reputation", "scareware", "bitb", "dangerous-site", "popup", "redirect"].includes(msg.kind)) {
    serial(() => bumpTab(sender.tab.id, msg.level, msg.kind, msg.detail));
    serial(() => bumpStats(msg.kind, msg.level));
    bumpActivity(NUISANCE.has(msg.kind) ? "pp" : msg.level === "block" ? "b" : "w");
    const fromBlockedPage = (sender.url || "").startsWith(api.runtime.getURL("src/blocked/"));
    rememberSite(fromBlockedPage ? String((msg.detail && msg.detail.host) || "") : hostOf(sender.url), msg.kind, msg.level);
  }
  return false;
});

// ---- Pop-up / pop-under safety net. A new tab opened BY a page (openerTabId) is checked with
// the opener's top frame, which knows what the user really clicked (content.js "popup-check").
// Ad tabs that slipped past the page hooks are closed and the user is put back on the page.
// The URL is visible here only through our existing http/https host access; nothing is stored.
const watchTabs = new Map();   // new tabId -> { opener, t, first, done }
api.tabs.onCreated?.addListener((tab) => {
  if (tab.openerTabId == null || tab.openerTabId === api.tabs.TAB_ID_NONE) return;
  const start = tab.pendingUrl || tab.url || "";
  if (BROWSER_PAGE.test(start) && !start.startsWith("about:blank")) return;   // the user's own new tab
  watchTabs.set(tab.id, { opener: tab.openerTabId, t: Date.now(), first: true });
  setTimeout(() => watchTabs.delete(tab.id), 4000);
  if (tab.pendingUrl) checkNewTab(tab.id, tab.pendingUrl);
});
api.tabs.onUpdated?.addListener((tabId, change) => { if (change.url) checkNewTab(tabId, change.url); });
// The browser's own new-tab page (Ctrl+T, the + button): the USER opened this tab, even when Chrome
// records the current tab as its opener. Whatever they then type or paste there is theirs, never a
// pop-up (FP 2026-12-28: copy on chatgpt.com, Ctrl+T, paste, Enter within 4 s -> tab was closed).
const BROWSER_PAGE = /^(chrome|edge|brave|opera|vivaldi|about|chrome-search|moz-extension|chrome-extension):/;
async function checkNewTab(tabId, url) {
  const w = watchTabs.get(tabId);
  if (!w || w.done) return;
  if (BROWSER_PAGE.test(url) && !url.startsWith("about:blank")) { w.done = true; watchTabs.delete(tabId); return; }
  if (Date.now() - w.t > 4000 || !/^(https?:|about:blank)/.test(url)) return;
  // A tab opened by script often shows about:blank for a moment before its real address (YouTube's
  // outbound links do). Judge the real address; a tab that stays blank is the page hook's job.
  if (url.startsWith("about:")) return;
  const first = w.first; w.first = false;
  const s = await S.load(api).catch(() => null);
  if (!s || !s.popups) { watchTabs.delete(tabId); return; }
  let res = null;
  try { res = await api.tabs.sendMessage(w.opener, { type: "popup-check", url, first }, { frameId: 0 }); } catch (_) { res = null; }
  if (res && res.block) {
    watchTabs.delete(tabId);
    api.tabs.remove(tabId).catch(() => {});
    api.tabs.update(w.opener, { active: true }).catch(() => {});
  } else if (!url.startsWith("about:")) {
    w.done = true;   // a real destination was allowed: stop watching this tab
    // A new-tab link's first tab may land elsewhere (a redirector), so it is allowed. But when the
    // link's OWN tab then opens too, that first tab was an extra one a script added to the click
    // (an ad): close it. A lone redirector tab is never touched.
    const now = Date.now(), prev = oddTabs.get(w.opener);
    if (res && res.reason === "link-new-tab") oddTabs.set(w.opener, { tabId, t: now });
    else if (res && res.reason === "link-target" && prev && prev.tabId !== tabId && now - prev.t < 2500) {
      oddTabs.delete(w.opener);
      api.tabs.remove(prev.tabId).catch(() => {});
      api.tabs.sendMessage(w.opener, { type: "popup-closed-extra" }, { frameId: 0 }).catch(() => {});
    }
  }
}
const oddTabs = new Map();   // opener tabId -> { tabId, t } of a tab allowed as "link-new-tab"

// ---- Risky downloads (src/shared/downloads.js decides; local only, nothing is sent anywhere).
// A flagged download is paused and our explanation page opens with two choices: delete the file or
// keep it. We never delete without the user's choice. Ordinary installers are not flagged.
const dlSeen = new Set();
let dlOpened = [];   // tab-open times: at most 3 warning pages a minute, whatever a page tries
api.downloads?.onCreated.addListener((item) => { checkDownload(item).catch(() => {}); });
api.downloads?.onChanged.addListener((d) => {
  if (!d.filename || !d.filename.current || dlSeen.has(d.id)) return;
  api.downloads.search({ id: d.id }).then(([it]) => it && checkDownload(it)).catch(() => {});
});
async function checkDownload(item) {
  if (!item || dlSeen.has(item.id) || item.state === "interrupted" || item.byExtensionId === api.runtime.id) return;
  const s = await S.load(api);
  if (!s.downloads) return;
  const url = item.finalUrl || item.url || "";
  const srcHost = hostOf(url);
  const pageHost = hostOf(item.referrer || "");
  let listed = false, flagged = false;
  if (s.blocklist && (srcHost || pageHost)) {
    listed = (await HamyraBlocklist.lookupHosts(api, [srcHost, pageHost].filter(Boolean)).catch(() => [])).length > 0;
  }
  // "Hamyra already warned on the page that started it": the active tab, when it is that page.
  try {
    const [tab] = await api.tabs.query({ active: true, lastFocusedWindow: true });
    if (tab && pageHost && hostOf(tab.url || "") === pageHost) {
      const cur = (await api.storage.session.get({ [tabKey(tab.id)]: null }))[tabKey(tab.id)];
      flagged = !!(cur && cur.count > 0 && PAGE_SUSPECT(cur.kinds));
    }
  } catch (_) { /* no tab */ }
  const v = HamyraDownloads.downloadVerdict({ filename: item.filename, url: item.url, finalUrl: item.finalUrl, referrer: item.referrer, listed, flagged });
  if (!v) { if (item.filename) dlSeen.add(item.id); return; }
  if (dlSeen.has(item.id)) return;
  dlSeen.add(item.id);
  if (item.state === "in_progress") await api.downloads.pause(item.id).catch(() => {});
  await api.storage.session.set({ [`dl:${item.id}`]: { ...v, id: item.id, from: pageHost || srcHost } });
  const now = Date.now();
  dlOpened = dlOpened.filter((t) => now - t < 60000);
  if (dlOpened.length < 3) {
    dlOpened.push(now);
    api.tabs.create({ url: api.runtime.getURL(`src/download/download.html#${item.id}`), active: true }).catch(() => {});
  }
  serial(() => bumpStats("download", v.level));
  bumpActivity(v.level === "block" ? "b" : "w");
  if (v.reason === "listed-site") rememberSite(pageHost || srcHost, "download-listed", v.level);
}

api.tabs.onRemoved.addListener((tabId) => { api.storage.session.remove(tabKey(tabId)).catch(() => {}); });
// Known-dangerous-site rules (DNR). Serialised so a settings flip during install can't race.
let dnrQueue = Promise.resolve();
const syncBlocklist = () => (dnrQueue = dnrQueue.then(async () => {
  if (!globalThis.HamyraBlocklist) return;
  const s = await S.load(api);
  // the stored signed config (its blocklist change) must be loaded first: the worker may have just woken up
  if (globalThis.HamyraConfig) await globalThis.HamyraConfig.loadStored(api);
  await globalThis.HamyraBlocklist.sync(api, s.blocklist);
}).catch((e) => console.warn("DhalGuard: blocklist sync failed", e)));
// The user's own block list (Settings > My blocked sites), in the same queue.
const syncCustom = () => (dnrQueue = dnrQueue.then(async () => {
  if (!globalThis.HamyraBlocklist) return;
  const { customBlock } = await api.storage.local.get({ customBlock: [] });
  await globalThis.HamyraBlocklist.syncCustom(api, customBlock);
}).catch((e) => console.warn("DhalGuard: custom block list sync failed", e)));
// Malvertising / pop-under ad-network block (settings.adblock), in the same queue.
const syncAdnet = () => (dnrQueue = dnrQueue.then(async () => {
  if (!globalThis.HamyraBlocklist) return;
  const s = await S.load(api);
  await globalThis.HamyraBlocklist.syncAdnet(api, s.adblock);
}).catch((e) => console.warn("DhalGuard: ad-network block sync failed", e)));
// Ad hiding + YouTube ad module (registered content scripts), serialised the same way.
let adhideQueue = Promise.resolve();
const syncAdhide = () => (adhideQueue = adhideQueue.then(async () => {
  if (!globalThis.HamyraAdhide) return;
  const s = await S.load(api);
  await globalThis.HamyraAdhide.sync(api, { adblock: s.adblock, ytads: s.ytads, fbads: s.fbads });
}).catch((e) => console.warn("DhalGuard: ad hiding sync failed", e)));

api.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[S.KEY]) {
    refreshIcon().catch(() => {});
    const o = changes[S.KEY].oldValue || {}, n = changes[S.KEY].newValue || {};
    if (o.blocklist !== n.blocklist) syncBlocklist();
    if (o.adblock !== n.adblock) syncAdnet();
    if (o.adblock !== n.adblock || o.ytads !== n.ytads || o.fbads !== n.fbads) syncAdhide();
  }
  if (area === "local" && changes.customBlock) syncCustom();
});
// Firefox asks the user before an extension sends data (manifest data_collection_permissions): a
// report carries the page address, declared as optional "browsingActivity". The popup asks with
// permissions.request on the Send click; without that consent nothing is sent. Chrome has no such
// API, and there the confirm step in our own UI is the consent.
const REPORT_DATA = { data_collection: ["browsingActivity"] };
async function reportConsent() {
  if (!(globalThis.browser && browser.runtime && browser.runtime.getBrowserInfo)) return true;
  try { return await browser.permissions.contains(REPORT_DATA); } catch (_) { return false; }
}

// Signed remote intel config: refresh at install/startup and once a day (no-op until the
// owner sets CONFIG_URL + PUBLIC_KEY in src/shared/config.js).
// a newer signed config may carry dangerous sites found after this release: rebuild the rules then
const refreshConfig = () => globalThis.HamyraConfig.refresh(api).then((r) => { if (r && r.ok) syncBlocklist(); }).catch(() => {});
api.alarms?.onAlarm.addListener((a) => { if (a.name === "hs-config") refreshConfig(); });
api.runtime.onStartup?.addListener(() => { makeMenu(); refreshIcon().catch(() => {}); refreshConfig(); syncBlocklist(); syncCustom(); syncAdnet(); syncAdhide(); });
// Right-click on selected text -> "Check with DhalGuard": the text is handed to our check page
// through storage.session (memory only) and checked there, on the device.
const MENU_ID = "dg-check-text";
function makeMenu() {
  if (!api.contextMenus) return;
  api.contextMenus.removeAll(() => {
    const title = api.i18n.getUILanguage().toLowerCase().startsWith("bn") ? "DhalGuard দিয়ে মেসেজ যাচাই করুন" : "Check with DhalGuard";
    api.contextMenus.create({ id: MENU_ID, title, contexts: ["selection"] }, () => void api.runtime.lastError);
  });
}
api.contextMenus?.onClicked.addListener((info) => {
  if (info.menuItemId !== MENU_ID) return;
  const text = String(info.selectionText || "").slice(0, 5000);
  api.storage.session.set({ pendingCheck: text })
    .then(() => api.tabs.create({ url: api.runtime.getURL("src/check/check.html") }))
    .catch(() => {});
});

api.runtime.onInstalled.addListener(() => {
  makeMenu();
  refreshIcon().catch(() => {});
  refreshConfig();
  syncBlocklist();
  syncCustom();
  syncAdnet();
  syncAdhide();
  api.alarms?.create("hs-config", { periodInMinutes: 24 * 60 });
});
