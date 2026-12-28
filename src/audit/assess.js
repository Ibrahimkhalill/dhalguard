/* DhalGuard — installed-extension risk assessment (pure logic, no browser APIs).
 *
 * Input: one ExtensionInfo object from management.getAll() (Chrome or Firefox shape).
 * Output: { risk: 'high' | 'medium' | 'low', source, reasons: [{code, bn, en}] }
 *
 * This is a heuristic, not a malware verdict. The thinking:
 *   - Malicious extensions that steal clipboards, cookies or sessions mostly arrive OUTSIDE the
 *     official store: loaded unpacked / with --load-extension by another program ("development"),
 *     sideloaded by an installer ("sideload"), or self-hosted with a non-store update URL.
 *   - The dangerous capabilities are: reading the clipboard, reading cookies or traffic on every
 *     site, the debugger, talking to a local program, controlling the proxy, and turning other
 *     extensions off.
 *   - Off-store + dangerous capability = high. A match in the known-bad list = high.
 *   - Store-installed: a single powerful permission is normal for its kind (a password manager
 *     reads the clipboard, Grammarly reads cookies, an AI agent uses the debugger…), so that is
 *     "info": listed, folded away, no alarm. "medium" (Review) only for the combinations that
 *     let one extension watch everything AND hide it: proxy + traffic/cookies/management (the
 *     free-VPN data-harvesting pattern, e.g. Urban VPN 2025), management + traffic, clipboard +
 *     traffic/cookies, or the debugger from an unknown publisher.
 *   - Well-known store extensions (known-good.json, matched by store ID, only when installed
 *     from the store: an unpacked copy can fake an ID) are always "info".
 *   - Everything else = low.
 */
(function (root) {
  "use strict";

  const STORE_UPDATE_URLS = [
    "https://clients2.google.com/service/update2/crx",            // Chrome Web Store
    "https://edge.microsoft.com/extensionwebstorebase/v1/crx",    // Edge Add-ons
  ];

  const R = {
    known_bad:   { bn: "আমাদের হুমকি তালিকায় এটি ক্ষতিকর হিসেবে আছে।", en: "On the DhalGuard known-bad extension list." },
    known_good:  { bn: "পরিচিত প্রকাশকের এক্সটেনশন, অফিসিয়াল স্টোর থেকে।", en: "Well-known publisher, installed from the official store." },
    unpacked:    { bn: "স্টোর থেকে নয়: developer mode বা অন্য প্রোগ্রাম দিয়ে লোড করা (unpacked)।",
                   en: "Not from a store: loaded unpacked or by another program (--load-extension)." },
    sideload:    { bn: "অন্য কোনো সফটওয়্যার এটি ইনস্টল করেছে (sideload); আপনি স্টোর থেকে নেননি।",
                   en: "Installed by another program (sideloaded), not from the store." },
    offstore_update: { bn: "অফিসিয়াল স্টোরের বাইরের সার্ভার থেকে আপডেট নেয়।", en: "Updates from a server outside the official store." },
    clipboard:   { bn: "আপনার ক্লিপবোর্ড পড়তে পারে (কপি করা ওয়ালেট ঠিকানা, পাসওয়ার্ড)।", en: "Can read your clipboard." },
    cookies:     { bn: "সব সাইটের কুকি বা লগইন সেশন পড়তে পারে।", en: "Can read cookies (login sessions) on every site." },
    traffic:     { bn: "সব সাইটের নেটওয়ার্ক অনুরোধ দেখতে বা বদলাতে পারে।", en: "Can see or change network requests on every site." },
    debugger:    { bn: "debugger ব্যবহার করে: পেজের সবকিছু নিয়ন্ত্রণ করতে পারে।", en: "Uses the debugger API (full control of pages)." },
    native:      { bn: "কম্পিউটারে ইনস্টল করা অন্য প্রোগ্রামের সাথে যোগাযোগ করে (nativeMessaging)।", en: "Talks to a program installed on your computer (nativeMessaging)." },
    proxy:       { bn: "ব্রাউজারের ইন্টারনেট ট্রাফিক অন্য সার্ভার দিয়ে ঘোরাতে পারে (proxy)।", en: "Can route browser traffic through a proxy." },
    management:  { bn: "অন্য এক্সটেনশন (নিরাপত্তা এক্সটেনশনও) বন্ধ করতে পারে।", en: "Can disable other extensions, including security ones." },
    all_sites:   { bn: "সব ওয়েবসাইটের তথ্য পড়তে ও বদলাতে পারে।", en: "Can read and change data on all websites." },
    trusted:     { bn: "আপনি এটিকে বিশ্বাসযোগ্য হিসেবে চিহ্নিত করেছেন (অনুমতি বদলালে আবার দেখানো হবে)।",
                   en: "You marked this as trusted (shown again if its permissions change)." },
    policy:      { bn: "আপনার অফিস বা অ্যাডমিন পলিসি দিয়ে ইনস্টল করা।", en: "Installed by an administrator policy." },
  };

  function isBroadHost(pattern) {
    if (pattern === "<all_urls>") return true;
    const m = /^(\*|https?|wss?|ftp|file):\/\/([^/]*)\//.exec(pattern);
    return !!m && (m[2] === "*" || m[2] === "*.*");
  }

  function installSource(info) {
    switch (info.installType) {
      case "development": return "unpacked";
      case "sideload": return "sideload";
      case "admin": return "policy";
      default: break;
    }
    if (info.updateUrl && !STORE_UPDATE_URLS.includes(info.updateUrl)) return "offstore_update";
    return "store";
  }

  function reason(code) { return { code, ...R[code] }; }

  /**
   * @param {object} info  ExtensionInfo
   * @param {{knownBad?: Set<string>|string[]}} [opts]
   */
  function assessExtension(info, opts = {}) {
    const perms = new Set(info.permissions || []);
    const broad = (info.hostPermissions || []).some(isBroadHost);
    const known = opts.knownBad instanceof Set ? opts.knownBad : new Set(opts.knownBad || []);
    const good = opts.knownGood instanceof Set ? opts.knownGood : new Set(opts.knownGood || []);
    const source = installSource(info);
    const storeUpdates = !info.updateUrl || STORE_UPDATE_URLS.includes(info.updateUrl);
    // Chrome itself pre-installs some Google extensions as "sideload" from the store (Docs Offline).
    const isGood = good.has(info.id) && (source === "store" || source === "policy" || (source === "sideload" && storeUpdates));
    const offStore = !isGood && (source === "unpacked" || source === "sideload" || source === "offstore_update");

    const danger = [];
    if (perms.has("clipboardRead")) danger.push("clipboard");
    if (perms.has("cookies") && broad) danger.push("cookies");
    if (broad && ["webRequest", "webRequestBlocking", "declarativeNetRequestWithHostAccess"].some((p) => perms.has(p))) danger.push("traffic");
    if (perms.has("debugger")) danger.push("debugger");
    if (perms.has("nativeMessaging")) danger.push("native");
    if (perms.has("proxy")) danger.push("proxy");
    if (perms.has("management")) danger.push("management");

    const reasons = [];
    const bad = known.has(info.id);
    if (bad) reasons.push(opts.knownBadNotes && opts.knownBadNotes[info.id] ? { code: "known_bad", ...opts.knownBadNotes[info.id] } : reason("known_bad"));
    if (isGood && !bad) reasons.push(reason("known_good"));
    if (source !== "store" && !(isGood && source === "sideload")) reasons.push(reason(source));
    for (const d of danger) reasons.push(reason(d));
    if (broad && !danger.length) reasons.push(reason("all_sites"));

    const has = (d) => danger.includes(d);
    const combo = has("debugger") ||
      (has("proxy") && (has("traffic") || has("cookies") || has("management"))) ||
      (has("management") && has("traffic")) ||
      (has("clipboard") && (has("traffic") || has("cookies")));

    let risk = "low";
    if (bad || (offStore && danger.length)) risk = "high";
    else if (isGood) risk = danger.length || broad ? "info" : "low";
    else if (offStore || combo) risk = "medium";
    else if (danger.length) risk = "info";

    return { risk, source, reasons };
  }

  // Which extensions can read login sessions (the cookies that keep you signed in), and where.
  // This is the access a session-stealer needs: with it, an attacker can open your accounts
  // without your password or OTP. Three routes:
  //   cookies   "cookies" permission + host access: reads cookies directly, including HttpOnly ones
  //   headers   webRequest + host access: sees the Cookie header of every request
  //   debugger  the debugger API: everything in a tab, cookies included
  // Returns null when none applies. sites = the hosts it covers when it is not "all sites".
  function siteOf(pattern) {
    const m = /^(\*|https?|wss?):\/\/([^/]+)\//.exec(pattern || "");
    if (!m) return "";
    return m[2].replace(/^\*\./, "").replace(/:\d+$/, "");
  }
  function sessionAccess(info) {
    const perms = new Set(info.permissions || []);
    const hosts = (info.hostPermissions || []).filter((h) => h === "<all_urls>" || /^(\*|https?|wss?):\/\//.test(h));
    const via = [];
    if (perms.has("cookies") && hosts.length) via.push("cookies");
    if (hosts.length && (perms.has("webRequest") || perms.has("webRequestBlocking"))) via.push("headers");
    if (perms.has("debugger")) via.push("debugger");
    if (!via.length) return null;
    const all = perms.has("debugger") || hosts.some(isBroadHost);
    const sites = all ? [] : [...new Set(hosts.map(siteOf).filter(Boolean))].sort();
    return { all, sites, via };
  }

  // What the user trusted is tied to the permissions at that moment: if an update adds
  // permissions (a common way bought or hijacked extensions turn bad), the trust lapses.
  function permSignature(info) {
    return [...(info.permissions || [])].sort().join(",") + "|" + [...(info.hostPermissions || [])].sort().join(",");
  }

  const RANK = { high: 0, medium: 1, info: 2, low: 3 };

  /** Assess every relevant extension and sort: high first, enabled before disabled. */
  function auditAll(list, { selfId, knownBad, knownGood, knownBadNotes, trusted = {} } = {}) {
    const bad = new Set(knownBad || []);
    return list
      .filter((e) => e.id !== selfId && e.type !== "theme" && !e.isApp)
      .map((e) => {
        const a = assessExtension(e, { knownBad, knownGood, knownBadNotes });
        const sig = permSignature(e);
        const isTrusted = !bad.has(e.id) && trusted[e.id] === sig;
        if (isTrusted && (a.risk === "high" || a.risk === "medium")) { a.risk = "info"; a.reasons = [reason("trusted"), ...a.reasons]; }
        return { id: e.id, name: e.name, enabled: e.enabled !== false, mayDisable: e.mayDisable !== false,
                 session: sessionAccess(e), sig, trusted: isTrusted, knownBad: bad.has(e.id), ...a };
      })
      .sort((a, b) => RANK[a.risk] - RANK[b.risk] || Number(b.enabled) - Number(a.enabled) || a.name.localeCompare(b.name));
  }

  const api = { assessExtension, auditAll, sessionAccess, permSignature, isBroadHost, installSource, REASONS: R };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HamyraAudit = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
