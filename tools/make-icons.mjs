// Renders icons/icon.svg to the PNG sizes the manifest needs, in two states:
//   icons/icon-<size>.png       protection on  (Hamyra cyan, from src/shared/theme.js)
//   icons/icon-off-<size>.png   protection paused (grey)
// Re-run after changing the brand colour:   npm run icons
// Uses the same Chromium as the e2e test (HS_CHROMIUM or Playwright's cache).
import { chromium } from "playwright-core";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const theme = createRequire(import.meta.url)(path.join(root, "src/shared/theme.js"));
const svg = fs.readFileSync(path.join(root, "icons/icon.svg"), "utf8");

const SIZES = [16, 32, 48, 128];
const STATES = {
  "icon": { TOP: theme.CYAN, BOTTOM: theme.CYAN_DARK },
  "icon-off": { TOP: "#94a3b8", BOTTOM: "#475569" },
};

const browser = await chromium.launch({ executablePath: findChromium() });
const page = await browser.newPage();
for (const [name, colours] of Object.entries(STATES)) {
  for (const size of SIZES) {
    // thicker tick at small sizes so it stays visible at 16 px
    const stroke = size <= 16 ? 20 : size <= 32 ? 16 : 13;
    const src = svg.replace("{{TOP}}", colours.TOP).replace("{{BOTTOM}}", colours.BOTTOM)
      .replace("{{STROKE}}", String(stroke));
    await page.setViewportSize({ width: size, height: size });
    await page.setContent(`<html><body style="margin:0;background:transparent">
      <img style="display:block;width:${size}px;height:${size}px"
           src="data:image/svg+xml;base64,${Buffer.from(src).toString("base64")}"></body></html>`);
    await page.locator("img").evaluate((img) => img.decode());
    const out = path.join(root, "icons", `${name}-${size}.png`);
    await page.screenshot({ path: out, omitBackground: true });
    console.log("wrote", path.relative(root, out));
  }
}
await browser.close();
