/* DhalGuard — Public Suffix List lookup (rules from psl-data.js, MPL-2.0).
 *
 *   HamyraPSL.parse("login.bkash-bonus.pages.dev")
 *     -> { suffix: "pages.dev", registrable: "bkash-bonus.pages.dev", isPrivate: true,
 *          icannRegistrable: "pages.dev" }
 *
 *   registrable       the "site" — what we score, allow or trust (PSL private section applied,
 *                     so every tenant of a shared platform is its own site).
 *   icannRegistrable  the domain the platform itself owns (pages.dev): tells us WHICH platform.
 *
 * The rule sets are built lazily on first use, so frames that never check a host pay nothing.
 */
(function (root) {
  "use strict";
  let sets = null;

  function load() {
    if (sets) return sets;
    const data = root.HamyraPSLData || (typeof require === "function" ? require("./psl-data.js") : null);
    const build = (str) => {
      const rules = new Set(), wild = new Set(), except = new Set();
      for (const r of str.split(" ")) {
        if (!r) continue;
        if (r.startsWith("!")) except.add(r.slice(1));
        else if (r.startsWith("*.")) wild.add(r.slice(2));
        else rules.add(r);
      }
      return { rules, wild, except };
    };
    sets = { icann: build(data.icann), priv: build(data.private), version: data.version };
    return sets;
  }

  // Longest matching public suffix under one rule set; returns its label count (0 = none).
  function suffixLen(labels, set) {
    let best = 0;
    for (let i = 0; i < labels.length; i++) {
      const cand = labels.slice(i).join(".");
      const n = labels.length - i;
      if (set.except.has(cand)) return Math.max(best, n - 1);   // exception: parent is the suffix
      if (set.rules.has(cand)) best = Math.max(best, n);
      if (i > 0 && set.wild.has(cand)) best = Math.max(best, n + 1); // *.cand matches one more label
    }
    return best;
  }

  function parse(host) {
    const h = String(host || "").toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
    if (!h || !h.includes(".") || /^[\d.]+$/.test(h) || h.includes(":")) {
      return { suffix: null, registrable: h || null, isPrivate: false, icannRegistrable: h || null };
    }
    const s = load();
    const labels = h.split(".");
    const icannN = Math.max(suffixLen(labels, s.icann), 1);        // default rule "*" = TLD
    const privN = suffixLen(labels, s.priv);
    const n = Math.max(icannN, privN);
    const pick = (k) => (labels.length > k ? labels.slice(-(k + 1)).join(".") : null);
    return {
      suffix: labels.slice(-n).join("."),
      registrable: pick(n),
      isPrivate: privN > icannN,
      icannRegistrable: pick(icannN),
    };
  }

  const api = { parse, version: () => load().version };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HamyraPSL = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
