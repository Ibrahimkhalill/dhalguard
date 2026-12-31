/* DhalGuard — signed remote config with bundled fallback.
 *
 * The extension ships with src/shared/intel.js. When the update server is deployed, the
 * background worker fetches   <CONFIG_URL>  and  <CONFIG_URL>.sig   once a day, verifies the
 * Ed25519 signature against PUBLIC_KEY (WebCrypto), refuses anything older than what it
 * holds (rollback protection), and stores it in storage.local. Content scripts read the
 * stored copy. Nothing about the user is sent: it is a plain GET of a public file.
 *
 * Remote config shape (all keys optional; missing keys keep the bundled value):
 *   { "schema": 1, "version": "2027-01-15T00:00:00Z",
 *     "intel": { tenantHosts, userContentHosts, tlds, exfilEndpoints, redirectors, govOfficial },
 *     "disabledRules": ["R6"],          // kill-switch for a rule that misfires in the field
 *     "brandsAdd": [ {...brand...} ],   // extra protected brands (verified before publishing)
 *     "blocklist": { "base": "<meta.version of the bundled list>", "add": ["new-phish.example"], "remove": ["fixed-fp.example"] } }
 *       Dangerous sites found AFTER this release, as a change to the bundled list (tools/publish-config.mjs).
 *       Applied only on top of the exact bundled list it was made for; a newer extension brings a new base.
 *
 * Until the owner deploys the endpoint and generates a key, CONFIG_URL and PUBLIC_KEY are
 * null and the bundled defaults are used. See clients/extension/README.md.
 */
(function (root) {
  "use strict";
  const CONFIG_URL = null;   // e.g. "https://intel.<your-domain>/ext/config.json"  (set before enabling)
  const PUBLIC_KEY = null;   // base64 raw 32-byte Ed25519 public key               (set before enabling)
  // "Report this site" endpoint (DhalGuard's report service). null = every report button stays hidden.
  const REPORT_URL = "https://dhalguard-report.hamyra.xyz/v1/report";   // since 2026-12-31
  const STORE_KEY = "remoteConfig";
  const RULES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R11", "R12", "R13", "R14", "R15", "R16", "CT1", "ML1", "http"];

  const bundled = () => root.HamyraIntel || (typeof require === "function" ? require("./intel.js") : {});
  let current = null;   // last verified remote config (object) or null

  function merge(base, remote) {
    const out = { ...base };
    if (remote && remote.intel && typeof remote.intel === "object") {
      for (const [k, v] of Object.entries(remote.intel)) {
        if (k in base && typeof v === typeof base[k] && Array.isArray(v) === Array.isArray(base[k])) out[k] = v;
        else if ((k === "govOfficial" || k === "paymentGateways") && Array.isArray(v)) out[k] = v;
      }
    }
    out.disabledRules = Array.isArray(remote && remote.disabledRules)
      ? remote.disabledRules.filter((r) => RULES.includes(r)) : [];
    out.version = (remote && remote.version) || base.version;
    return out;
  }

  /** Effective intel tables (sync). Bundled until a verified remote config is loaded. */
  const intel = () => merge(bundled(), current);
  const brandsAdd = () => (current && Array.isArray(current.brandsAdd) ? current.brandsAdd : []);
  const HOST_RE = /^[a-z0-9.-]{3,253}$/;
  const MAX_DELTA = 300000;
  /** The list change for this bundled list version, or null. Hosts are validated; sizes capped. */
  function blocklistDelta(bundledVersion) {
    const b = current && current.blocklist;
    if (!b || typeof b !== "object" || b.base !== bundledVersion) return null;
    const clean = (xs) => (Array.isArray(xs) ? xs : []).slice(0, MAX_DELTA).map((h) => String(h).toLowerCase()).filter((h) => HOST_RE.test(h) && h.includes("."));
    return { add: clean(b.add), remove: clean(b.remove), version: current.version };
  }

  // ---------------------------------------------------------------- verification
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  async function verify(bodyBytes, sigBytes, publicKeyB64) {
    const key = await crypto.subtle.importKey("raw", b64(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
    return crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, bodyBytes);
  }

  /**
   * Validate a downloaded config. Returns {ok, config?, reason?}. Pure apart from WebCrypto.
   * @param {Uint8Array} body  exact bytes of config.json
   * @param {Uint8Array} sig   64-byte Ed25519 signature over body
   * @param {string|null} heldVersion  version currently stored (rollback protection)
   */
  async function accept(body, sig, heldVersion, publicKeyB64 = PUBLIC_KEY) {
    if (!publicKeyB64) return { ok: false, reason: "no-public-key" };
    let ok = false;
    try { ok = await verify(body, sig, publicKeyB64); } catch (_) { ok = false; }
    if (!ok) return { ok: false, reason: "bad-signature" };
    let cfg;
    try { cfg = JSON.parse(new TextDecoder().decode(body)); } catch (_) { return { ok: false, reason: "bad-json" }; }
    if (!cfg || cfg.schema !== 1 || typeof cfg.version !== "string") return { ok: false, reason: "bad-schema" };
    if (heldVersion && cfg.version <= heldVersion) return { ok: false, reason: "not-newer" };
    return { ok: true, config: cfg };
  }

  // ---------------------------------------------------------------- browser glue
  async function loadStored(api) {
    try {
      const r = await api.storage.local.get({ [STORE_KEY]: null });
      current = r[STORE_KEY];
    } catch (_) { current = null; }
    return current;
  }

  /** Background only: fetch + verify + store. Safe to call when not configured (no-op). */
  async function refresh(api, fetchImpl = (typeof fetch === "function" ? fetch : null)) {
    if (!CONFIG_URL || !PUBLIC_KEY || !fetchImpl) return { ok: false, reason: "not-configured" };
    try {
      const [b, s] = await Promise.all([
        fetchImpl(CONFIG_URL, { cache: "no-store", credentials: "omit" }),
        fetchImpl(CONFIG_URL + ".sig", { cache: "no-store", credentials: "omit" }),
      ]);
      if (!b.ok || !s.ok) return { ok: false, reason: "http" };
      const held = (await loadStored(api)) || null;
      const res = await accept(new Uint8Array(await b.arrayBuffer()), new Uint8Array(await s.arrayBuffer()), held && held.version);
      if (res.ok) { await api.storage.local.set({ [STORE_KEY]: res.config }); current = res.config; }
      return res;
    } catch (_) { return { ok: false, reason: "network" }; }
  }

  function watch(api) {
    loadStored(api);
    api.storage.onChanged.addListener((ch, area) => {
      if (area === "local" && ch[STORE_KEY]) current = ch[STORE_KEY].newValue || null;
    });
  }

  const reportUrl = () => REPORT_URL;
  const mod = { intel, brandsAdd, blocklistDelta, accept, merge, refresh, loadStored, watch, STORE_KEY, RULES, reportUrl,
                configured: () => !!(CONFIG_URL && PUBLIC_KEY), _set: (c) => { current = c; } };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraConfig = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
