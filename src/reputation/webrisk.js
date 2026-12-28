/* DhalGuard — full-URL reputation module. Currently a stub.
 *
 * Interface (stable; background.js depends only on this):
 *   HamyraReputation.checkUrl(url) -> Promise<{verdict, source?}>
 *     verdict: 'malicious' | 'suspicious' | 'unknown'
 *   'unknown' is NEVER blocked. Only 'malicious' shows the block overlay.
 *
 * A future version may match URL hash prefixes locally (Web Risk Update API style), so that no
 * URL leaves the device; only a hash prefix would ever be confirmed, never the URL.
 */
(function (root) {
  "use strict";

  async function checkUrl(url) {
    // Stub: no reputation data yet. Never guess: unknown is not blocked.
    void url;
    return { verdict: "unknown", source: "stub" };
  }

  const api = { checkUrl, version: "stub-0" };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HamyraReputation = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
