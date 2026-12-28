/* DhalGuard — risky-download check (pure; used by the background worker, unit-tested).
 *
 * Low-noise by design: an ordinary installer (.exe/.msi) from an ordinary site is NOT flagged;
 * the browser's own download protection judges reputation, and a warning on every installer
 * would teach people to click through. We flag only tricks that are rarely innocent:
 *
 *   block (strong)  - right-to-left / invisible characters that disguise the real extension
 *                     ("invoice\u202Efdp.exe" shows as "invoiceexe.pdf")
 *                   - a document extension in front of a program ("report.pdf.exe"),
 *                     or a long run of spaces hiding the real one ("photo.jpg        .scr")
 *                   - a program or script from a site on the dangerous-site list
 *   warn            - script / shortcut / disk-image types that normal people almost never
 *                     download (.hta .vbs .js .bat .ps1 .lnk .iso …): the delivery types of
 *                     malspam, ClickFix and info-stealers
 *                   - a program, archive or disk image named like cracked software
 *                     ("crack", "keygen", "activator", "KMSpico") or with a password in its
 *                     name ("Setup_Pass_2026.zip"): the classic info-stealer lure
 *                   - a program, archive or disk image built inside the page (blob:/data:,
 *                     "HTML smuggling") or served from a bare IP address
 *                   - a program, archive or disk image started from a page where Hamyra
 *                     already warned or blocked something
 *                   - an Android app (.apk) named after a bank or mobile-money brand
 *                     (fake bKash/Nagad/bank "update" apps)
 * Nothing about a download leaves the device.
 */
(function (root) {
  "use strict";
  const PROGRAM = new Set(["exe", "msi", "msix", "msixbundle", "appx", "appxbundle", "scr", "pif", "com", "cpl", "bat", "cmd",
    "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url", "reg", "jar", "msc", "scf", "iqy", "slk",
    "xll", "application", "appref-ms", "gadget", "inf", "chm", "dll", "sys", "py", "pyw", "sh", "command", "dmg", "pkg", "app"]);
  // Rarely downloaded on purpose by ordinary users; the usual first stage of malware.
  const SCRIPT = new Set(["scr", "pif", "cpl", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "lnk", "url", "reg", "msc", "scf", "iqy", "slk", "xll", "chm", "application", "appref-ms", "gadget", "inf"]);
  const DISK = new Set(["iso", "img", "vhd", "vhdx"]);
  const ARCHIVE = new Set(["zip", "rar", "7z", "cab", "gz", "tgz", "tar", "xz", "bz2", "zst", "arj", "ace"]);
  const APK = new Set(["apk", "xapk", "apks", "apkm"]);
  const DOC = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif",
    "bmp", "webp", "heic", "mp3", "mp4", "mkv", "avi", "mov", "wav", "html", "htm", "odt", "ods"]);
  // eslint-disable-next-line no-misleading-character-class
  const BIDI = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;
  const CRACK = /(^|[^a-z])(crack(ed)?|keygen|key[\s_-]?gen|kms[\s_-]?(pico|auto|tools?)|activator|serial[\s_-]?key|warez|nulled|cheat[\s_-]?(engine|menu|loader))([^a-z]|$)/i;
  const PASSWORD = /(^|[^a-z])(pass(word)?|pwd|pw)[\s_.:=-]*[a-z]{0,4}\d[a-z0-9]{0,10}([^a-z0-9]|$)/i;   // "Pass_2026", "password 1234"; not "Password_Manager"
  const MONEY = /(bkash|nagad|rocket|upay|tap[\s_-]?pay|islami[\s_-]?bank|dutch[\s_-]?bangla|dbbl|brac[\s_-]?bank|sonali|janata|agrani|pubali|city[\s_-]?bank|ebl|bank|wallet|binance|payoneer|paypal)/i;

  /** Last path segment of a download target ("C:\\Users\\x\\Downloads\\a.zip" or a URL path). */
  function baseName(s) {
    const t = String(s || "");
    return t.slice(Math.max(t.lastIndexOf("/"), t.lastIndexOf("\\")) + 1);
  }
  function nameFromUrl(url) {
    try {
      const u = new URL(url);
      if (!/^https?:$/.test(u.protocol)) return "";
      return decodeURIComponent(baseName(u.pathname));
    } catch (_) { return ""; }
  }
  const extOf = (name) => { const m = /\.([a-z0-9-]{1,12})$/i.exec(name.trim()); return m ? m[1].toLowerCase() : ""; };
  const hostOf = (url) => { try { return new URL(url).hostname.toLowerCase(); } catch (_) { return ""; } };
  // A PUBLIC bare IP. Loopback, private and link-local addresses (a router, a NAS, a dev server) are not suspicious.
  function isPublicIp(h) {
    if (h.startsWith("[")) return !/^\[(::1|f[cd]|fe80)/i.test(h);
    const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(h);
    if (!m) return false;
    const a = +m[1], b = +m[2];
    return !(a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127));
  }

  /**
   * o = { filename, url, finalUrl, referrer, listed (bool: source host is on the dangerous-site
   *       list), flagged (bool: Hamyra warned/blocked on the page that started it) }
   * -> null, or { level: "block"|"warn", reason, name, ext, host }
   */
  function downloadVerdict(o) {
    o = o || {};
    const url = String(o.finalUrl || o.url || "");
    const name = baseName(o.filename) || nameFromUrl(url) || "";
    if (!name) return null;
    const ext = extOf(name);
    const proto = (/^([a-z][a-z0-9+.-]*):/i.exec(url) || [, ""])[1].toLowerCase();
    const host = hostOf(url) || hostOf(o.referrer);
    const risky = PROGRAM.has(ext) || DISK.has(ext) || ARCHIVE.has(ext);
    const out = (level, reason) => ({ level, reason, name: name.slice(0, 200), ext, host });

    if (BIDI.test(name)) return out("block", "hidden-extension");
    const parts = name.toLowerCase().split(".");
    if (PROGRAM.has(ext) && parts.length >= 3 && DOC.has(parts[parts.length - 2].trim())) return out("block", "double-extension");
    if (PROGRAM.has(ext) && /[\s_]{6,}\.[a-z0-9-]{1,12}$/i.test(name)) return out("block", "padded-extension");
    if ((PROGRAM.has(ext) || DISK.has(ext) || APK.has(ext)) && o.listed) return out("block", "listed-site");

    if (SCRIPT.has(ext) || DISK.has(ext)) return out("warn", "script-type");
    if (risky && CRACK.test(name)) return out("warn", "cracked-software");
    if ((PROGRAM.has(ext) || ARCHIVE.has(ext)) && PASSWORD.test(name)) return out("warn", "password-archive");
    // HTML smuggling: a program or disk image built inside a page, or an archive built inside a page
    // that is not a website (an .html attachment opened from disk). Web apps on real sites build zips
    // in the page all the time (Google Photos/Drive/Flow "download all", Canva, Figma exports).
    const fromWeb = /^https?:/i.test(String(o.referrer || "")) || (proto === "blob" && /^blob:https?:/i.test(url));
    if ((proto === "blob" || proto === "data") && (PROGRAM.has(ext) || DISK.has(ext) || (ARCHIVE.has(ext) && !fromWeb))) return out("warn", "built-in-page");
    if (risky && isPublicIp(hostOf(url))) return out("warn", "ip-address");
    if ((risky || APK.has(ext)) && o.flagged) return out("warn", "flagged-page");
    if (APK.has(ext) && MONEY.test(name)) return out("warn", "money-app");
    return null;
  }

  const mod = { downloadVerdict, baseName, extOf };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraDownloads = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
