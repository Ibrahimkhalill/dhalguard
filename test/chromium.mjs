// Locates a Chromium binary for the e2e test and the icon generator:
// HS_CHROMIUM if set, otherwise the newest Chromium in Playwright's browser cache.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export function findChromium() {
  if (process.env.HS_CHROMIUM) return process.env.HS_CHROMIUM;
  const base = process.env.PLAYWRIGHT_BROWSERS_PATH ||
    (process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, "ms-playwright")
      : path.join(os.homedir(), ".cache", "ms-playwright"));
  const dirs = fs.existsSync(base) ? fs.readdirSync(base).filter((d) => /^chromium-\d+$/.test(d)).sort() : [];
  for (const d of dirs.reverse()) {
    for (const rel of ["chrome-win64/chrome.exe", "chrome-win/chrome.exe", "chrome-linux64/chrome", "chrome-linux/chrome",
                       "chrome-mac/Chromium.app/Contents/MacOS/Chromium"]) {
      const p = path.join(base, d, rel);
      if (fs.existsSync(p)) return p;
    }
  }
  throw new Error("No Chromium found: set HS_CHROMIUM to a Chromium/Chrome-for-Testing binary");
}
