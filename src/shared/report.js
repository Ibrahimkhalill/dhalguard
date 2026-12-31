/* DhalGuard — "Report this site as a scam" / "Wrong warning? Report it".
 *
 * Sent ONLY when the user clicks Report and confirms, to DhalGuard's report service (REPORT_URL in
 * config.js). What is sent, and nothing else:
 *   kind   "scam" | "wrong_warning"
 *   url    scheme://host/path. The query string and #fragment are dropped here (phishing links
 *          often carry the victim's e-mail or a session token there); the Worker drops them again.
 *   rule, reason, brand   which DhalGuard rule fired (wrong_warning only)
 *   v      extension version
 *   note   optional, typed by the user, up to 280 characters
 * No cookies (credentials: "omit"), no referrer, no account, no device ID.
 * While HamyraConfig.reportUrl() is null (Worker not deployed) every report button stays hidden.
 */
(function (root) {
  "use strict";
  const KINDS = ["scam", "wrong_warning"];

  /** scheme://host/path, or null when it is not an http(s) address. */
  function clean(raw) {
    let u;
    try { u = new URL(String(raw || "")); } catch (_) { return null; }
    if (u.protocol !== "http:" && u.protocol !== "https:" || !u.hostname.includes(".")) return null;
    return `${u.protocol}//${u.hostname.toLowerCase()}${u.port ? ":" + u.port : ""}${u.pathname.slice(0, 300)}`;
  }

  const cut = (v, n) => String(v).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);

  /** The exact body that will be sent, or null for bad input. */
  function payload(input, version) {
    const i = input || {};
    if (!KINDS.includes(i.kind)) return null;
    const url = clean(i.url);
    if (!url) return null;
    const p = { kind: i.kind, url, v: cut(version || "", 20) };
    if (i.kind === "wrong_warning") {
      if (i.rule) p.rule = cut(i.rule, 40);
      if (i.reason) p.reason = cut(i.reason, 80);
      if (i.brand) p.brand = cut(i.brand, 60);
    }
    if (i.note && cut(i.note, 280)) p.note = cut(i.note, 280);
    return p;
  }

  /** POST the report. Resolves {ok:true} or {ok:false, error}; never throws. */
  async function send(endpoint, input, version, fetchImpl = (typeof fetch === "function" ? fetch.bind(root) : null)) {
    if (!endpoint || !fetchImpl) return { ok: false, error: "not-configured" };
    const p = payload(input, version);
    if (!p) return { ok: false, error: "bad-input" };
    try {
      const r = await fetchImpl(endpoint, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(p),
        credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer",
      });
      const j = await r.json().catch(() => ({}));
      if (r.ok && j && j.ok) return { ok: true };
      return { ok: false, error: (j && j.error) || `http-${r.status}` };
    } catch (_) {
      return { ok: false, error: "network" };
    }
  }

  const mod = { clean, payload, send, KINDS };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraReport = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
