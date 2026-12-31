/* DhalGuard — ad hiding (cosmetic filters) and the YouTube ad module, background side.
 *
 * Three parts, all off when their setting is off:
 *  1. Generic complex rules (adhide-generic.css): a registered content-script stylesheet on
 *     every site except the never-hide hosts (banks, MFS, telcos, crypto, gov, gateways) and the
 *     sites EasyList marks $generichide.
 *  2. Generic class / id rules and per-site rules (adhide.json): the page's content script
 *     (src/content/adhide.js) reports which class and id names it uses; only the matching rules
 *     are injected into that frame with scripting.insertCSS. 13k rules are never all loaded into
 *     a page, so ordinary pages stay fast.
 *  3. YouTube (settings.ytads): src/content/yt-ads.js in the page's own JS world removes the ad
 *     entries from the player data before the player reads them; yt-ads.css hides ad slots.
 *     YouTube serves ads from the same hosts as videos, so domain blocking cannot do this.
 *  4. Facebook (settings.fbads): src/content/fb-ads.js hides feed posts marked "Sponsored".
 * Nothing leaves the device: the class / id names go from the page to our own background only.
 */
(function (root) {
  "use strict";
  const GEN_ID = "dg-adhide", YT_ID = "dg-yt", FB_ID = "dg-fb";
  const FB_MATCHES = ["*://*.facebook.com/*"];
  const YT_MATCHES = ["*://*.youtube.com/*", "*://*.youtube-nocookie.com/*"];
  const DATA = "src/blocklist/adhide.json";
  const MAX_TOKENS = 4000;

  /** Pure: is host h (or a parent of it) in the set? */
  function under(h, set) {
    for (let c = String(h || "").toLowerCase(); c; ) {
      if (set.has(c)) return true;
      const i = c.indexOf(".");
      if (i < 0) return false;
      c = c.slice(i + 1);
    }
    return false;
  }

  /** Pure: host -> match patterns that cover it and every subdomain. */
  const patterns = (hosts) => hosts.flatMap((h) => [`*://${h}/*`, `*://*.${h}/*`]);

  /** Pure: CSS-escape a class / id name ([A-Za-z0-9_-] only reach here). */
  function ident(name) {
    if (/^[0-9]/.test(name)) return "\\3" + name[0] + " " + name.slice(1);
    if (/^-[0-9]/.test(name)) return "-\\3" + name[1] + " " + name.slice(2);
    return name;
  }

  /** Pure: raw adhide.json -> lookup index. */
  function index(raw) {
    const toSets = (o) => new Map(Object.entries(o || {}).map(([k, v]) => [k, new Set(v)]));
    return {
      version: raw.version,
      classes: new Set(raw.classes || []),
      ids: new Set(raw.ids || []),
      sites: toSets(raw.sites),
      unhide: toSets(raw.unhide),
      never: new Set(raw.never || []),
      noGeneric: new Set(raw.noGeneric || []),
    };
  }

  /** Pure: does any ad rule apply on this host at all? */
  const hidingAllowed = (ix, host) => !!host && !under(host, ix.never);

  function hostChain(host) {
    const out = [];
    for (let c = String(host).toLowerCase(); c; ) {
      out.push(c);
      const i = c.indexOf(".");
      if (i < 0) break;
      c = c.slice(i + 1);
    }
    return out;
  }

  function unhiddenFor(ix, host) {
    const u = new Set();
    for (const h of hostChain(host)) for (const s of ix.unhide.get(h) || []) u.add(s);
    return u;
  }

  /** Pure: selectors for this host's own (per-site) rules. */
  function siteSelectors(ix, host) {
    if (!hidingAllowed(ix, host)) return [];
    const u = unhiddenFor(ix, host), out = [];
    for (const h of hostChain(host)) for (const s of ix.sites.get(h) || []) if (!u.has(s)) out.push(s);
    return out;
  }

  /** Pure: generic selectors matching the class / id names a page reported. */
  function genericSelectors(ix, host, classes, ids) {
    if (!hidingAllowed(ix, host) || under(host, ix.noGeneric)) return [];
    const u = unhiddenFor(ix, host), out = [];
    for (const c of (classes || []).slice(0, MAX_TOKENS)) {
      if (typeof c !== "string" || !ix.classes.has(c)) continue;
      const sel = "." + ident(c);
      if (!u.has("." + c)) out.push(sel);
    }
    for (const i of (ids || []).slice(0, MAX_TOKENS)) {
      if (typeof i !== "string" || !ix.ids.has(i)) continue;
      const sel = "#" + ident(i);
      if (!u.has("#" + i)) out.push(sel);
    }
    return out;
  }

  /** Pure: selectors -> stylesheet, one rule each (a selector the browser rejects drops only itself). */
  const toCss = (sels) => sels.map((s) => `${s}{display:none!important}`).join("\n");

  let ixPromise = null;
  function load(api) {
    if (!ixPromise) {
      ixPromise = fetch(api.runtime.getURL(DATA)).then((r) => r.json()).then(index)
        .catch((e) => { ixPromise = null; throw e; });
    }
    return ixPromise;
  }

  /** Register / update / unregister the content scripts that follow the settings. A script that
   *  is already registered is updated in place, never removed and re-added, so pages opening at
   *  browser start-up are not left without it for a moment. */
  async function sync(api, { adblock, ytads, fbads }) {
    const sc = api.scripting;
    if (!sc || !sc.registerContentScripts) return;
    const have = new Set((await sc.getRegisteredContentScripts()).map((c) => c.id));
    const want = [];
    if (adblock) {
      const ix = await load(api);
      want.push({ id: GEN_ID, matches: ["http://*/*", "https://*/*"], excludeMatches: patterns([...ix.never, ...ix.noGeneric]),
        css: ["src/blocklist/adhide-generic.css"], allFrames: true, runAt: "document_start" });
    }
    if (ytads) {
      want.push({ id: YT_ID, matches: YT_MATCHES, js: ["src/content/yt-ads.js"], css: ["src/content/yt-ads.css"],
        allFrames: true, runAt: "document_start", world: "MAIN" });
    }
    if (fbads) want.push({ id: FB_ID, matches: FB_MATCHES, js: ["src/content/fb-ads.js"], allFrames: false, runAt: "document_idle" });
    const ids = new Set(want.map((w) => w.id));
    const drop = [GEN_ID, YT_ID, FB_ID].filter((id) => have.has(id) && !ids.has(id));
    if (drop.length) await sc.unregisterContentScripts({ ids: drop });
    const add = want.filter((w) => !have.has(w.id)), upd = want.filter((w) => have.has(w.id));
    if (upd.length) await sc.updateContentScripts(upd);
    if (add.length) await sc.registerContentScripts(add);
  }

  /** A frame reported its host (and class / id names): inject the matching rules into it. */
  async function inject(api, { tabId, frameId, host, classes, ids, site }) {
    const ix = await load(api);
    if (!hidingAllowed(ix, host)) return { on: false };
    const sels = [...(site ? siteSelectors(ix, host) : []), ...genericSelectors(ix, host, classes, ids)];
    if (sels.length) await api.scripting.insertCSS({ target: { tabId, frameIds: [frameId] }, css: toCss(sels), origin: "USER" });
    return { on: true, n: sels.length };
  }

  const mod = { sync, inject, load, index, under, patterns, ident, hidingAllowed, siteSelectors, genericSelectors, toCss,
    GEN_ID, YT_ID, FB_ID, YT_MATCHES, FB_MATCHES, MAX_TOKENS };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraAdhide = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
