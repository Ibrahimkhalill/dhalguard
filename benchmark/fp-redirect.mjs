// Hamyra Shield — real-site false-positive check for the redirect rules (2026-12-28).
//
//   node benchmark/fp-redirect.mjs                   (Part A ~250 institution sites, Part B ~250 click tests)
//   node benchmark/fp-redirect.mjs --inst 60 --click 60
//
// Part A  P3 "institution site redirects you away by itself": real gov / edu / ac sites from the
//         Tranco list (all Bangladesh ones first). Every P3 warning is listed with where the site
//         tried to send the visitor, so each one can be judged by hand (hacked site = true; SSO,
//         a moved site = false positive).
// Part B  P2 "a click and a script sends this tab elsewhere": real popular and long-tail sites.
//         We click ordinary text (a paragraph, never a link, button or form) like a reader would,
//         and list every navigation the extension held, with its destination.
//
// Safety: real, ranked sites only (Tranco; listed dangerous domains are skipped). Headless
// Chromium, throw-away profile, downloads refused, nothing typed. Never the owner's browser.
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const D = require("../src/shared/detect.js");
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const INST_N = Number(opt("--inst", 250)), CLICK_N = Number(opt("--click", 250));
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(0)}s]`, ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hash = (s) => crypto.createHash("sha1").update(s).digest().readUInt32BE(0);
const pick = (arr, n, seed) => [...arr].sort((a, b) => hash(a + seed) - hash(b + seed)).slice(0, n);
const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => { throw new Error("timeout"); })]);

// ------------------------------------------------------------------ inputs
const listed = new Set(fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").filter(Boolean));
const isListed = (h) => { for (let c = h; c; c = c.includes(".") ? c.slice(c.indexOf(".") + 1) : "") if (listed.has(c)) return true; return false; };
const zip = path.resolve(extDir, "benchmark/cache/tranco-top-1m.csv.zip");
if (!fs.existsSync(zip)) { console.error(`missing ${zip}`); process.exit(2); }
const tar = process.platform === "win32" ? path.join(process.env.SystemRoot || "C:/Windows", "System32", "tar.exe") : "bsdtar";
const rows = execFileSync(tar, ["-xOf", zip], { maxBuffer: 64 * 1024 * 1024 }).toString("utf8").split("\n")
  .map((l) => l.split(",")).filter((x) => x[1]).map(([r, d]) => [Number(r), d.trim().toLowerCase()]).filter(([, d]) => !isListed(d));
const inst = rows.filter(([, d]) => D.isInstitution(d)).map(([, d]) => d);
const instBd = inst.filter((d) => d.endsWith(".bd"));
const instSites = [...instBd.slice(0, Math.round(INST_N * 0.6)), ...pick(inst.filter((d) => !d.endsWith(".bd")), INST_N, "inst")]
  .slice(0, INST_N);
const clickSites = [...pick(rows.filter(([r]) => r <= 3000).map(([, d]) => d), Math.round(CLICK_N * 0.5), "top"),
  ...pick(rows.filter(([r, d]) => r > 10000 && !D.isInstitution(d)).map(([, d]) => d), CLICK_N - Math.round(CLICK_N * 0.5), "tail")];
log(`institution sites in Tranco: ${inst.length} (${instBd.length} .bd); testing ${instSites.length}; click sites ${clickSites.length}`);

// ------------------------------------------------------------------ browser
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "hs-redir-"));
const ctx = await chromium.launchPersistentContext(profile, {
  executablePath: findChromium(), headless: false, viewport: { width: 1280, height: 860 }, acceptDownloads: false,
  userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0 Safari/537.36",
  args: ["--headless=new", `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] });
let [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 20000 });
for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
// record, in the page, every navigation it starts and every one the extension held
await ctx.addInitScript(() => {
  const s = (window.__hsRec = { held: 0, navs: [] });
  try {
    new MutationObserver((ms) => { for (const m of ms) if (m.attributeName === "data-hamyra-popup-block" && m.oldValue === "1") s.held++; })
      .observe(document.documentElement, { attributes: true, attributeOldValue: true, attributeFilter: ["data-hamyra-popup-block"] });
    // the extension's own hook sets the flag then removes it; record the flag being SET too
    const root = document.documentElement, set = root.setAttribute;
    void set;
    if (window.navigation) window.navigation.addEventListener("navigate", (e) => s.navs.push({ url: e.destination.url, user: e.userInitiated, t: Date.now() }));
  } catch (_) { /* ignore */ }
});
ctx.on("page", (p) => { if (p.url().startsWith("chrome-extension://")) return; });
const reg = (u) => { try { return D.registrableDomain(new URL(u).hostname); } catch (_) { return ""; } };

async function partA(domain) {
  const p = await ctx.newPage();
  const out = { domain, loaded: false, p3: false, held: 0, to: [], final: "" };
  try {
    await withTimeout(p.goto(`https://${domain}/`, { waitUntil: "domcontentloaded", timeout: 20000 }), 22000);
    out.loaded = true;
    await sleep(9000);   // timed / onload redirects
    const st = await withTimeout(p.evaluate(() => {
      const a = document.querySelector("hamyra-shield-alert");
      const r = window.__hsRec || { held: 0, navs: [] };
      return { rule: a ? a.getAttribute("data-rule") : "", reason: a ? a.getAttribute("data-reason") : "", held: r.held, navs: r.navs };
    }), 5000).catch(() => ({ rule: "", held: 0, navs: [] }));
    out.p3 = st.reason === "institution-auto-redirect";
    out.held = st.held;
    out.to = [...new Set(st.navs.filter((n) => !n.user && reg(n.url) !== reg(`https://${domain}/`)).map((n) => new URL(n.url).hostname))];
    out.final = new URL(p.url()).hostname;
  } catch (e) { out.error = e.message.split("\n")[0].slice(0, 80); }
  await p.close().catch(() => {});
  return out;
}

async function partB(domain) {
  const p = await ctx.newPage();
  const out = { domain, loaded: false, clicked: false, held: 0, navs: [], left: "" };
  try {
    await withTimeout(p.goto(`https://${domain}/`, { waitUntil: "load", timeout: 25000 }), 27000).catch(async () => {
      if (!p.url().startsWith("http")) throw new Error("no page");
    });
    out.loaded = true;
    await sleep(2500);
    const start = p.url();
    const pt = await withTimeout(p.evaluate(() => {
      const bad = "a, button, input, select, textarea, label, summary, video, iframe, [onclick], [role=button], [role=link], [contenteditable]";
      for (const el of document.querySelectorAll("p, li, h2, h3, span, td")) {
        if ((el.innerText || "").trim().length < 25 || el.closest(bad) || el.querySelector(bad)) continue;
        const r = el.getBoundingClientRect();
        if (r.width < 60 || r.height < 12 || r.top < 0 || r.bottom > innerHeight || getComputedStyle(el).cursor === "pointer") continue;
        return { x: r.left + Math.min(40, r.width / 2), y: r.top + r.height / 2 };
      }
      return null;
    }), 5000).catch(() => null);
    if (!pt) return out;
    const before = await p.evaluate(() => (window.__hsRec || { held: 0 }).held).catch(() => 0);
    out.clicked = true;
    const tBefore = Date.now();
    await p.mouse.click(pt.x, pt.y);
    await sleep(3000);
    const st = await withTimeout(p.evaluate(() => window.__hsRec || { held: 0, navs: [] }), 4000).catch(() => ({ held: 0, navs: [] }));
    out.held = st.held - before;
    out.navs = st.navs.filter((n) => n.t >= tBefore && !n.user).map((n) => n.url.slice(0, 140));
    if (reg(p.url()) !== reg(start)) out.left = new URL(p.url()).hostname;
  } catch (e) { out.error = e.message.split("\n")[0].slice(0, 80); }
  await p.close().catch(() => {});
  return out;
}

async function pool(items, fn, n = 4) {
  const res = []; let i = 0;
  await Promise.all(Array.from({ length: n }, async () => {
    while (i < items.length) { const k = i++; res[k] = await withTimeout(fn(items[k]), 60000).catch((e) => ({ domain: items[k], error: e.message })); if (k % 25 === 0) log(`${k}/${items.length}`); }
  }));
  return res;
}

const A = await pool(instSites, partA);
log("part A done");
const B = await pool(clickSites, partB);
log("part B done");
await ctx.close();
fs.rmSync(profile, { recursive: true, force: true });

// ------------------------------------------------------------------ report
const aLoaded = A.filter((r) => r.loaded), aP3 = aLoaded.filter((r) => r.p3);
const aAuto = aLoaded.filter((r) => r.to.length);
const bClicked = B.filter((r) => r.clicked), bHeld = bClicked.filter((r) => r.held > 0), bLeft = bClicked.filter((r) => r.left);
const day = new Date().toISOString().slice(0, 10);
const md = `# Redirect rules on real sites (${day})

Written for: the Hamyra team, checking that the P2 / P3 redirect rules do not get in the way of real sites.

Extension ${JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8")).version}, headless Chromium, throw-away profile.

## Part A: institution sites (P3, redirect away by itself)
- Sites tried ${A.length}, loaded ${aLoaded.length} (${aLoaded.filter((r) => r.domain.endsWith(".bd")).length} Bangladesh).
- Sites that tried to send the visitor to another site by script, with no click: **${aAuto.length}**.
- P3 warnings shown: **${aP3.length}**. Each one, to be judged by hand:

${aP3.length ? `| Site | Tried to go to | Final page |\n|---|---|---|\n${aP3.map((r) => `| ${r.domain} | ${r.to.join(", ")} | ${r.final} |`).join("\n")}` : "None."}

${aAuto.filter((r) => !r.p3).length ? `Script redirects that were NOT held (allowed as SSO / official / institution / gateway):\n\n| Site | Went to |\n|---|---|\n${aAuto.filter((r) => !r.p3).map((r) => `| ${r.domain} | ${r.to.join(", ")} |`).join("\n")}` : ""}

## Part B: clicking ordinary text (P2, click-hijack)
- Sites tried ${B.length}, loaded ${B.filter((r) => r.loaded).length}, text found and clicked ${bClicked.length}.
- Clicks after which the extension held a navigation: **${bHeld.length}**.
- Clicks after which the page left for another site anyway: ${bLeft.length}.

${bHeld.length ? `| Site | Navigation(s) started by the page after the click |\n|---|---|\n${bHeld.map((r) => `| ${r.domain} | ${r.navs.join("<br>") || "(new tab)"} |`).join("\n")}` : "No navigation was held."}

${bLeft.length ? `Pages that left after the click:\n\n| Site | Now on |\n|---|---|\n${bLeft.map((r) => `| ${r.domain} | ${r.left} |`).join("\n")}` : ""}
`;
const outFile = path.join(here, "results", `redirect-fp-${day}.md`);
fs.writeFileSync(outFile, md);
fs.writeFileSync(path.join(here, "results", `redirect-fp-${day}.json`), JSON.stringify({ A, B }, null, 1));
log(`report: ${outFile}`);
log(`A: ${aLoaded.length} loaded, ${aAuto.length} auto-redirects, ${aP3.length} P3 warnings | B: ${bClicked.length} clicked, ${bHeld.length} held, ${bLeft.length} left`);
