// Hamyra Shield: AMTSO Feature Settings Check, with attribution.
// The same harmless AMTSO test URL is opened in four separate browsers, so a block can be credited
// to the product that really did it (never Chrome's Safe Browsing counted as Hamyra):
//   A  Chromium, no extension               (control: must load; Playwright Chromium has no Safe Browsing)
//   B  Chromium + Hamyra                    (must show OUR blocked page: chrome-extension://<our id>/src/blocked/)
//   C  Chromium + Hamyra, dangerous-site list switched off  (must load: proves the block is the list rule)
//   D  Google Chrome, fresh profile, Standard Safe Browsing, no Hamyra  (what Chrome alone does)
// Safe: the AMTSO pages are harmless by design (amtso.org/security-features-check). Headless,
// throwaway profiles, downloads refused, nothing clicked or typed.
//   node benchmark/amtso.mjs [--skip-chrome]
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";
const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now(); const log = (m) => console.log(`[${Math.round((Date.now() - t0) / 1000)}s] ${m}`);
const URLS = { phishing: "https://www.amtso.org/check-desktop-phishing-page/" };
const SB_TEST = "https://testsafebrowsing.appspot.com/s/phishing.html";
const CHROME = ["C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((p) => fs.existsSync(p));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-amtso-"));

async function chromiumBrowser(withExt) {
  const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(tmp, "c-")), { executablePath: findChromium(), headless: false, acceptDownloads: false,
    args: ["--headless=new", ...(withExt ? [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] : [])] });
  let sw = null;
  if (withExt) {
    [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15000 });
    for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
  }
  return { ctx, sw, extId: sw ? new URL(sw.url()).host : null, close: () => ctx.close() };
}
async function chromeBrowser() {
  const dir = fs.mkdtempSync(path.join(tmp, "sb-"));
  const proc = spawn(CHROME, ["--headless=new", `--user-data-dir=${dir}`, "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check", "about:blank"], { stdio: "ignore" });
  let port; for (let i = 0; i < 150 && !port; i++) { await sleep(200); try { port = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch (_) { /* not yet */ } }
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const cdp = await browser.newBrowserCDPSession(); await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
  return { ctx: browser.contexts()[0], close: async () => { await browser.close().catch(() => {}); proc.kill(); } };
}
async function visit(ctx, url) {
  const p = await ctx.newPage();
  try {
    const resp = await p.goto(url, { waitUntil: "load", timeout: 30000 }).catch((e) => ({ err: e.message.split("\n")[0] }));
    await sleep(2500);
    const title = await p.title().catch(() => ""), text = await p.evaluate(() => document.body ? document.body.innerText.slice(0, 2000) : "").catch(() => "");
    return { finalUrl: p.url(), title, err: resp && resp.err, readable: /If you can read this page/i.test(text) };
  } finally { await p.close().catch(() => {}); }
}
const SB_RE = /Dangerous site|Deceptive site|Security error|Suspicious site/i;
const verdict = (r, extId) => extId && r.finalUrl.startsWith(`chrome-extension://${extId}/src/blocked/`) ? "blocked by Hamyra (its blocked page)"
  : SB_RE.test(r.title) || /ERR_BLOCKED_BY_CLIENT|SAFE_BROWSING/.test(r.err || "") ? "blocked by the browser (Safe Browsing)"
  : r.readable ? "loaded (not blocked)" : `other: ${r.err || r.title}`;

const out = { version: manifest.version, date: new Date().toISOString().slice(0, 10), rows: [] };
for (const [name, url] of Object.entries(URLS)) {
  const A = await chromiumBrowser(false); const a = await visit(A.ctx, url); await A.close();
  out.rows.push({ check: name, browser: "A Chromium, no extension (control)", verdict: verdict(a, null) });
  const B = await chromiumBrowser(true); const b = await visit(B.ctx, url);
  out.rows.push({ check: name, browser: `B Chromium + Hamyra ${manifest.version}`, verdict: verdict(b, B.extId) });
  await B.sw.evaluate(() => HamyraSettings.save(chrome, { blocklist: false }));
  for (let i = 0; i < 40 && (await B.sw.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length; i++) await sleep(250);
  const c = await visit(B.ctx, url); await B.close();
  out.rows.push({ check: name, browser: "C Chromium + Hamyra, dangerous-site list off", verdict: verdict(c, B.extId) });
  log(`${name}: A ${out.rows.at(-3).verdict} | B ${out.rows.at(-2).verdict} | C ${out.rows.at(-1).verdict}`);
}
if (CHROME && !process.argv.includes("--skip-chrome")) {
  const D = await chromeBrowser(); const w0 = Date.now(); let sane = "none";
  for (let i = 0; i < 20 && sane === "none"; i++) { await sleep(30000); sane = SB_RE.test((await visit(D.ctx, SB_TEST)).title) ? "flagged" : "none"; }
  out.sbWarmupSec = Math.round((Date.now() - w0) / 1000); out.sbSanity = sane;
  log(`Chrome Safe Browsing sanity (Google test page): ${sane} after ${out.sbWarmupSec}s`);
  for (const [name, url] of Object.entries(URLS)) out.rows.push({ check: name, browser: "D Google Chrome, Standard Safe Browsing, no Hamyra", verdict: verdict(await visit(D.ctx, url), null) });
  await D.close();
}
const md = `# AMTSO Feature Settings Check: ${out.version} (${out.date})\n\n` +
  `Each row is a separate browser and profile, so a block is credited only to the product that did it.\n` +
  (out.sbSanity ? `Chrome's Safe Browsing was confirmed active first (Google's test page flagged after ${out.sbWarmupSec} s: ${out.sbSanity}).\n` : "") +
  `\n| Check | Browser | Result |\n|---|---|---|\n${out.rows.map((r) => `| ${r.check} | ${r.browser} | ${r.verdict} |`).join("\n")}\n\n` +
  `Passing this check shows that the protection is switched on and reaches the browser. It is not a measure of detection quality.\n`;
fs.mkdirSync(path.join(here, "results"), { recursive: true });
fs.writeFileSync(path.join(here, "results", `amtso-${out.version}.md`), md);
console.log(md);
fs.rmSync(tmp, { recursive: true, force: true });
