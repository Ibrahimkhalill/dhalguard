/* DhalGuard — user settings (storage.local), shared by content scripts, background
 * and popup. One key, with defaults merged in, so adding a setting never breaks old installs.
 */
(function (root) {
  "use strict";
  const KEY = "settings";
  const DEFAULTS = Object.freeze({
    clickfix: true,     // ClickFix guard (fake "I'm not a robot" paste-a-command pages)
    lookalike: true,    // look-alike login guard (bKash/Nagad/bank/Google/FB imitations)
    blocklist: true,    // known dangerous sites blocked before they load (declarativeNetRequest)
    adblock: true,      // ad networks blocked (adnet*.txt, declarativeNetRequest) + ad slots hidden (EasyList cosmetic)
    ytads: true,        // YouTube ads removed from the player data (src/content/yt-ads.js)
    fbads: true,        // Facebook feed posts marked "Sponsored" hidden (src/content/fb-ads.js)
    popups: true,       // pop-up / pop-under ad tabs opened by a click anywhere on the page
    downloads: true,    // risky-download check (disguised extensions, script types, stealer lures)
    lang: "auto",       // UI language: "auto" (browser language) | "en" | "bn"
  });
  const LANGS = ["auto", "en", "bn"];
  const GUARDS = ["clickfix", "lookalike", "blocklist", "adblock", "ytads", "fbads", "popups", "downloads"];
  // What the popup shows: one switch per job, like other security tools (owner decision 2026-12-31).
  // Storage keeps the finer keys, so old installs and exported settings files keep working; a switch
  // is on only when every key in its group is on, and flipping it sets them all.
  const GROUPS = Object.freeze({
    scam: ["clickfix", "lookalike"],                  // in-page scam warnings: fake logins, fake fixes, paste-a-command
    blocklist: ["blocklist"],                         // known dangerous sites, blocked before they load
    adblock: ["adblock", "ytads", "fbads", "popups"], // every ad: networks, ad boxes, YouTube, Facebook, pop-up tabs
    downloads: ["downloads"],
  });

  function normalize(raw) {
    const out = { ...DEFAULTS };
    if (raw && typeof raw === "object") {
      for (const k of Object.keys(DEFAULTS)) if (typeof raw[k] === typeof DEFAULTS[k]) out[k] = raw[k];
    }
    if (!LANGS.includes(out.lang)) out.lang = "auto";
    return out;
  }

  async function load(api) {
    const r = await api.storage.local.get({ [KEY]: {} });
    return normalize(r[KEY]);
  }

  async function save(api, patch) {
    const next = normalize({ ...(await load(api)), ...patch });
    await api.storage.local.set({ [KEY]: next });
    return next;
  }

  const anyGuardOn = (s) => GUARDS.some((g) => s[g]);

  const groupOn = (s, g) => GROUPS[g].every((k) => s[k]);
  const groupPatch = (g, on) => Object.fromEntries(GROUPS[g].map((k) => [k, !!on]));

  const mod = { KEY, DEFAULTS, GUARDS, GROUPS, normalize, load, save, anyGuardOn, groupOn, groupPatch };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraSettings = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
