/* DhalGuard — dangerous-site blocking BEFORE the page loads (declarativeNetRequest).
 *
 * Same idea as uBlock Origin's "strict blocking", applied only to known phishing / scam /
 * malware domains (never ads): the browser itself redirects a top-level navigation to one of
 * those domains to our warning page (src/blocked/blocked.html) before any byte of it loads,
 * and silently blocks it inside iframes.
 *
 * Data: src/blocklist/domains.txt, built by tools/gen-blocklist.mjs from the merged feed export
 * (only sources whose license allows shipping the data in a product; see NOTICE.txt there).
 *
 * Packing: one rule holds CHUNK domains in condition.requestDomains (matched with a hash set by
 * the browser, so 100k+ domains are cheap). Rules live in the DYNAMIC ruleset because the
 * redirect target needs this install's extension URL (regexSubstitution). Chrome allows
 * 30,000 dynamic rules (5,000 "unsafe" = redirects) and 1,000 regex rules; we use ~2 per chunk.
 *
 * "Continue anyway" adds a SESSION allow rule for that host (higher priority; gone after a
 * browser restart), like the browser's own "visit this unsafe site" button.
 */
(function (root) {
  "use strict";
  const BASE_ID = 100000;     // our dynamic blocklist rules: BASE_ID .. BASE_ID + 2*chunks
  const MAX_ID = 199999;
  const ALLOW_BASE = 1;       // session allow rules: 1 .. 4999
  const CHUNK = 5000;
  const VERSION_KEY = "blocklistVersion";
  const RULES_REV = "2";      // bump when buildRules changes shape, so installed rules are rebuilt

  // Industry test URLs. Security vendors agree to block these exact pages so a user can check
  // that anti-phishing is switched on (AMTSO Feature Settings Check). The pages are harmless; only
  // the exact path is matched, never the rest of amtso.org.
  const TEST_URLS = [
    "^https?://(www\\.)?amtso\\.org(:\\d+)?/check-desktop-phishing-page/?([?#].*)?$",
  ];

  /** Pure: domain list -> DNR rules. `blockedPage` is the absolute URL of blocked.html. */
  function buildRules(domains, blockedPage, chunk = CHUNK) {
    const rules = [];
    let id = BASE_ID;
    for (let i = 0; i < domains.length; i += chunk) {
      const requestDomains = domains.slice(i, i + chunk);
      rules.push({
        id: id++, priority: 1,
        action: { type: "redirect", redirect: { regexSubstitution: blockedPage + "#\\0" } },
        condition: { regexFilter: "^https?://.*", requestDomains, resourceTypes: ["main_frame"] },
      });
      rules.push({
        id: id++, priority: 1,
        action: { type: "block" },
        condition: { requestDomains, resourceTypes: ["sub_frame"] },
      });
    }
    for (const regexFilter of TEST_URLS) {
      rules.push({
        id: id++, priority: 1,
        action: { type: "redirect", redirect: { regexSubstitution: blockedPage + "#\\0" } },
        condition: { regexFilter, resourceTypes: ["main_frame"] },
      });
    }
    if (id > MAX_ID) throw new Error("blocklist too large for the reserved rule-id range");
    return rules;
  }

  function parseList(text) {
    const out = [];
    for (const line of String(text).split(/\r?\n/)) {
      const d = line.trim().toLowerCase();
      if (d && !d.startsWith("#") && /^[a-z0-9.-]+$/.test(d) && d.includes(".")) out.push(d);
    }
    return out;
  }

  /** Pure: bundled list + signed change -> list (removals first, then additions, no duplicates). */
  function applyDelta(domains, delta) {
    if (!delta) return domains;
    const set = new Set(domains);
    for (const d of delta.remove || []) set.delete(d);
    for (const d of delta.add || []) set.add(d);
    return [...set];
  }

  const ourIds = (rules) => rules.map((r) => r.id).filter((id) => id >= BASE_ID && id <= MAX_ID);

  /** Install / refresh / remove the dynamic rules to match `enabled` and the bundled list. */
  async function sync(api, enabled) {
    const dnr = api.declarativeNetRequest;
    if (!dnr) return { ok: false, reason: "no-dnr" };
    const existing = ourIds(await dnr.getDynamicRules());
    if (!enabled) {
      if (existing.length) await dnr.updateDynamicRules({ removeRuleIds: existing });
      await api.storage.local.remove(VERSION_KEY);
      return { ok: true, installed: 0 };
    }
    const meta = await (await fetch(api.runtime.getURL("src/blocklist/meta.json"))).json();
    const held = (await api.storage.local.get({ [VERSION_KEY]: null }))[VERSION_KEY];
    // dangerous sites added after this release, from the signed remote config (config.js)
    const delta = root.HamyraConfig && root.HamyraConfig.blocklistDelta ? root.HamyraConfig.blocklistDelta(meta.version) : null;
    const want = `${meta.version}+r${RULES_REV}${delta ? `+c${delta.version}` : ""}`;
    if (held === want && existing.length) return { ok: true, installed: existing.length, unchanged: true };
    const domains = applyDelta(parseList(await (await fetch(api.runtime.getURL("src/blocklist/domains.txt"))).text()), delta);
    const rules = buildRules(domains, api.runtime.getURL("src/blocked/blocked.html"));
    await dnr.updateDynamicRules({ removeRuleIds: existing, addRules: rules });
    await api.storage.local.set({ [VERSION_KEY]: want });
    return { ok: true, installed: rules.length, domains: domains.length };
  }

  /** "Continue anyway": allow this host for the rest of the browser session. */
  async function allowHost(api, host) {
    const dnr = api.declarativeNetRequest;
    if (!dnr || !/^[a-z0-9.-]+$/i.test(host || "")) return false;
    const rules = await dnr.getSessionRules();
    if (rules.some((r) => (r.condition.requestDomains || []).includes(host))) return true;
    const used = new Set(rules.map((r) => r.id));
    let id = ALLOW_BASE;
    while (used.has(id) && id < 4999) id++;
    await dnr.updateSessionRules({ addRules: [{
      id, priority: 2, action: { type: "allow" },
      condition: { requestDomains: [host.toLowerCase()], resourceTypes: ["main_frame", "sub_frame"] },
    }] });
    return true;
  }

  // ---- The user's own block list ("My blocked sites"). Separate rule ids, and a higher priority
  // than the session "Continue anyway" allow rules: a site the user blocked stays blocked until they
  // remove it. Works whether or not the bundled dangerous-site list is switched on.
  const CUSTOM_BASE = 200000, CUSTOM_MAX = 200009, CUSTOM_LIMIT = 1000;

  /** Pure: "https://www.Shop.com/x" | "shop.com" -> "shop.com" (punycode), or null if not a host. */
  function normalizeHost(input) {
    let t = String(input || "").trim().toLowerCase();
    if (!t || t.length > 300) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//.test(t)) t = "http://" + t;
    let h;
    try { h = new URL(t).hostname; } catch (_) { return null; }
    h = h.replace(/\.$/, "").replace(/^www\./, "");
    if (!/^[a-z0-9.-]{1,253}$/.test(h) || !h.includes(".") || h.startsWith(".") || h.includes("..")) return null;
    return h;
  }

  /** Pure: user's domains -> DNR rules (redirect to our page with ?r=custom; block in frames). */
  function buildCustomRules(domains, blockedPage) {
    const requestDomains = [...new Set(domains)].slice(0, CUSTOM_LIMIT);
    if (!requestDomains.length) return [];
    return [
      { id: CUSTOM_BASE, priority: 3,
        action: { type: "redirect", redirect: { regexSubstitution: blockedPage + "?r=custom#\\0" } },
        condition: { regexFilter: "^https?://.*", requestDomains, resourceTypes: ["main_frame"] } },
      { id: CUSTOM_BASE + 1, priority: 3, action: { type: "block" },
        condition: { requestDomains, resourceTypes: ["sub_frame"] } },
    ];
  }

  async function syncCustom(api, domains) {
    const dnr = api.declarativeNetRequest;
    if (!dnr) return false;
    const existing = (await dnr.getDynamicRules()).map((r) => r.id).filter((id) => id >= CUSTOM_BASE && id <= CUSTOM_MAX);
    const list = (Array.isArray(domains) ? domains : []).map(normalizeHost).filter(Boolean);
    await dnr.updateDynamicRules({ removeRuleIds: existing, addRules: buildCustomRules(list, api.runtime.getURL("src/blocked/blocked.html")) });
    return true;
  }

  // ---- Malvertising / pop-under ad-network block (settings.adblock). The pop-up and forced-
  // redirect scripts on piracy / streaming / gambling / adult sites are served by a handful of ad
  // networks (src/blocklist/adnet.txt). Blocking the network's REQUEST (its script or iframe) stops
  // the pop before it can run — the same thing uBlock Origin does — so no secret field is needed and
  // cross-origin ad iframes (which the in-page hook cannot reach) are covered too. Separate rule-id
  // range and its own toggle; the dangerous-site list and the user's block list are untouched.
  // Two bundled lists feed this: the hand-curated seed (adnet.txt — pop-under / malvertising nets) and
  // the generated EasyList ad-network list (adnet-ads.txt — banner / video / pop-under ad servers).
  // For BOTH, a top-level navigation to the ad domain is REDIRECTED to our own "scam-ad blocked" page
  // (not left to the browser's raw ERR_BLOCKED_BY_CLIENT screen, which unhelpfully tells the user to
  // disable their extensions). This is what actually kills forced redirects and pop-unders: the pop
  // script navigates the tab (or a new tab) to a loader like luugy.com, which 302s on to a gambling /
  // scam page; catching that main_frame request breaks the chain at hop one, and our page shows why
  // and offers "Leave". Seed rules start at ADNET_BASE, ad rules at ADNET_ADS.
  const ADNET_BASE = 210000, ADNET_ADS = 211000, ADNET_MAX = 219999, ADNET_VERSION_KEY = "adnetVersion", ADNET_RULES_REV = "4";
  // Everything the pop can arrive as, except main_frame (handled separately so the user sees why).
  const ADNET_RES = ["sub_frame", "script", "xmlhttprequest", "image", "object", "ping", "websocket", "media", "font", "stylesheet", "other"];

  /** Pure: ad-network domains -> DNR rules. Sub-resources are always blocked; mainFrame true also
   * redirects a top-level navigation to the domain to our "scam-ad blocked" page (so a forced
   * redirect / pop-under lands there, not on the gambling site); false leaves main_frame alone. */
  function buildAdnetRules(domains, blockedPage, { startId = ADNET_BASE, mainFrame = true, chunk = CHUNK } = {}) {
    const rules = [];
    let id = startId;
    for (let i = 0; i < domains.length; i += chunk) {
      const requestDomains = domains.slice(i, i + chunk);
      rules.push({
        id: id++, priority: 1,
        action: { type: "block" },
        condition: { requestDomains, resourceTypes: ADNET_RES },
      });
      if (mainFrame) {
        rules.push({
          id: id++, priority: 1,
          action: { type: "redirect", redirect: { regexSubstitution: blockedPage + "?r=ad#\\0" } },
          condition: { regexFilter: "^https?://.*", requestDomains, resourceTypes: ["main_frame"] },
        });
      }
      if (id > ADNET_MAX) throw new Error("adnet list too large for the reserved rule-id range");
    }
    return rules;
  }

  const adnetIds = (rules) => rules.map((r) => r.id).filter((id) => id >= ADNET_BASE && id <= ADNET_MAX);
  const fetchList = async (api, p) => parseList(await (await fetch(api.runtime.getURL(p))).text());

  /** Install / refresh / remove the ad-network block rules to match `enabled` and the bundled lists. */
  async function syncAdnet(api, enabled) {
    const dnr = api.declarativeNetRequest;
    if (!dnr) return { ok: false, reason: "no-dnr" };
    const existing = adnetIds(await dnr.getDynamicRules());
    if (!enabled) {
      if (existing.length) await dnr.updateDynamicRules({ removeRuleIds: existing });
      await api.storage.local.remove(ADNET_VERSION_KEY);
      return { ok: true, installed: 0 };
    }
    const seed = await fetchList(api, "src/blocklist/adnet.txt");
    const ads = await fetchList(api, "src/blocklist/adnet-ads.txt").catch(() => []);
    const want = `r${ADNET_RULES_REV}+s${seed.length}+a${ads.length}`;
    const held = (await api.storage.local.get({ [ADNET_VERSION_KEY]: null }))[ADNET_VERSION_KEY];
    if (held === want && existing.length) return { ok: true, installed: existing.length, unchanged: true };
    const page = api.runtime.getURL("src/blocked/blocked.html");
    const rules = [
      ...buildAdnetRules(seed, page, { startId: ADNET_BASE, mainFrame: true }),
      ...buildAdnetRules(ads, page, { startId: ADNET_ADS, mainFrame: true }),
    ];
    await dnr.updateDynamicRules({ removeRuleIds: existing, addRules: rules });
    await api.storage.local.set({ [ADNET_VERSION_KEY]: want });
    return { ok: true, installed: rules.length, domains: seed.length + ads.length };
  }

  /** Pure: is `host` or one of its parent domains in the set? (same match as DNR requestDomains) */
  function listedIn(set, host) {
    const labels = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
    for (let i = 0; i < labels.length - 1; i++) if (set.has(labels.slice(i).join("."))) return true;
    return false;
  }

  // Search-result badges: hosts are looked up in the BUNDLED list, inside the extension. Nothing
  // is sent over the network. The set (~511k names) is built on first use and dropped when idle.
  let setPromise = null, dropTimer = null;
  async function lookupHosts(api, hosts) {
    if (!setPromise) {
      setPromise = Promise.all([fetch(api.runtime.getURL("src/blocklist/domains.txt")).then((r) => r.text()),
        fetch(api.runtime.getURL("src/blocklist/meta.json")).then((r) => r.json()).catch(() => ({}))])
        .then(([t, meta]) => new Set(applyDelta(parseList(t), root.HamyraConfig && root.HamyraConfig.blocklistDelta ? root.HamyraConfig.blocklistDelta(meta.version) : null)));
      setPromise.catch(() => { setPromise = null; });
    }
    clearTimeout(dropTimer);
    dropTimer = setTimeout(() => { setPromise = null; }, 120000);
    const set = await setPromise;
    return hosts.filter((h) => listedIn(set, h));
  }

  const mod = { buildRules, parseList, applyDelta, sync, allowHost, listedIn, lookupHosts, TEST_URLS, CHUNK, BASE_ID, VERSION_KEY,
    normalizeHost, buildCustomRules, syncCustom, CUSTOM_BASE, CUSTOM_LIMIT,
    buildAdnetRules, syncAdnet, adnetIds, ADNET_BASE, ADNET_ADS, ADNET_MAX, ADNET_VERSION_KEY, ADNET_RES };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraBlocklist = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
