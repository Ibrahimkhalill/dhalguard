/* DhalGuard — settings backup file (export / import). Pure: used by src/backup/ and unit tests.
 *
 * What is in the file: settings (guards + language), trusted sites, sites allowed to open pop-ups,
 * the user's own blocked sites, and trusted extensions. What is NOT: activity counts, the list of
 * sites where something was caught, or anything about browsing. The file is plain JSON on the
 * user's disk; nothing is uploaded.
 *
 * An imported file is untrusted input (someone could send a victim a file that trusts a phishing
 * site or turns protection off), so: strict size/shape checks, every host re-validated, lists capped,
 * and parse() returns a summary the page shows BEFORE anything is applied. Lists are merged with
 * what is already there (an import never deletes the user's own entries); settings are replaced.
 */
(function (root) {
  "use strict";
  const FORMAT = "hamyra-shield-settings";
  const VERSION = 1;
  const MAX_BYTES = 256 * 1024;
  const LIST_CAP = 1000;
  const LISTS = ["trustedHosts", "popupAllowHosts", "customBlock"];

  function normalizeHost(input) {
    const B = root.HamyraBlocklist || (typeof require === "function" ? require("../blocklist/dnr.js") : null);
    return B.normalizeHost(input);
  }
  const cleanList = (a) => [...new Set((Array.isArray(a) ? a : []).filter((x) => typeof x === "string").map(normalizeHost).filter(Boolean))].slice(0, LIST_CAP);
  function cleanExt(o) {
    const out = {};
    if (!o || typeof o !== "object" || Array.isArray(o)) return out;
    for (const [id, sig] of Object.entries(o).slice(0, 500)) {
      if (/^[A-Za-z0-9@._{}-]{1,80}$/.test(id) && typeof sig === "string" && sig.length <= 8000) out[id] = sig;
    }
    return out;
  }

  /** state = { settings, trustedHosts, popupAllowHosts, customBlock, trustedExtensions } -> JSON text */
  function build(state, now = new Date()) {
    const out = { format: FORMAT, version: VERSION, exported: now.toISOString().slice(0, 10), settings: state.settings || {} };
    for (const k of LISTS) out[k] = cleanList(state[k]);
    out.trustedExtensions = cleanExt(state.trustedExtensions);
    return JSON.stringify(out, null, 2);
  }

  /**
   * text, current state, Settings module -> { ok:false, error } | { ok:true, next, summary }
   * next = the state to write; summary = what changes, for the confirmation screen.
   */
  function parse(text, current, S) {
    if (typeof text !== "string" || text.length > MAX_BYTES) return { ok: false, error: "too-big" };
    let d;
    try { d = JSON.parse(text); } catch (_) { return { ok: false, error: "not-json" }; }
    if (!d || typeof d !== "object" || d.format !== FORMAT) return { ok: false, error: "not-ours" };
    if (typeof d.version !== "number" || d.version > VERSION) return { ok: false, error: "newer" };
    const settings = S.normalize(d.settings);
    const next = { settings };
    const summary = { lang: settings.lang, off: Object.keys(S.GROUPS).filter((g) => !S.groupOn(settings, g)), added: {} };
    for (const k of LISTS) {
      const have = cleanList(current[k]);
      const add = cleanList(d[k]).filter((h) => !have.includes(h));
      next[k] = [...have, ...add].slice(0, LIST_CAP);
      summary.added[k] = add;
    }
    const ext = cleanExt(d.trustedExtensions);
    next.trustedExtensions = { ...cleanExt(current.trustedExtensions), ...ext };
    summary.added.trustedExtensions = Object.keys(ext).filter((id) => !(current.trustedExtensions || {})[id]);
    return { ok: true, next, summary };
  }

  const mod = { build, parse, FORMAT, VERSION, MAX_BYTES, LISTS };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraBackup = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
