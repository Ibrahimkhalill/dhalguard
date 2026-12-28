/* DhalGuard — brand constants. THE single place to change colours.
 * Loaded by content scripts, the background worker and the popup.
 */
(function (root) {
  "use strict";
  const theme = Object.freeze({
    CYAN: "#06b6d4",        // brand cyan
    CYAN_DARK: "#0e7490",   // text/borders on white that need more contrast than CYAN
    INK: "#04222a",         // text on a cyan background
    DANGER: "#dc2626",      // block overlay accent + badge for blocks
    WARN: "#f59e0b",        // warn banner accent
  });
  if (typeof module !== "undefined" && module.exports) module.exports = theme;
  else root.HamyraTheme = theme;
})(typeof globalThis !== "undefined" ? globalThis : this);
