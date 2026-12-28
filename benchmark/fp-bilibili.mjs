// Hamyra Shield: false-positive recheck on bilibili.com (reported intermittent warning, 2026-12-26).
// Opens the homepage, 8 video pages linked from it and 3 search pages, REPEAT times each, in Chromium
// with Hamyra; opens the site's own login pop-up when it is not shown (that pop-up is what made the
// warning intermittent), and records every Hamyra detection. A legitimate site only.
//   node benchmark/fp-bilibili.mjs [repeat=3]
import { createRequire } from "node:module"; import fs from "node:fs"; import os from "node:os"; import path from "node:path";
const { fileURLToPath } = await import("node:url");
const extDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."); const require = createRequire(path.join(extDir, "package.json"));
const { chromium } = require("playwright-core"); const { findChromium } = await import("file:///" + path.join(extDir, "test/chromium.mjs").replace(/\\/g, "/"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const REPEAT = Number(process.argv[2] || 3);
const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), "bili-")), { executablePath: findChromium(), headless: false, viewport: { width: 1280, height: 800 },
  userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0 Safari/537.36",
  args: ["--headless=new", `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] });
let [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker");
for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
await sw.evaluate(() => { self.__h = []; chrome.runtime.onMessage.addListener((m, s) => { if (m.type === "detection") self.__h.push({ url: s.url, kind: m.kind, level: m.level, d: m.detail }); }); });
const probe = () => {
  const brandy = /facebook|instagram|google|microsoft|paypal|whatsapp|bkash|nagad/i;
  const parts = [];
  for (const h of document.querySelectorAll("h1, h2, form label, img[alt]")) { const t = h.alt || h.textContent || ""; if (brandy.test(t) || brandy.test(document.title)) parts.push({ tag: h.tagName, alt: !!h.alt, text: t.trim().slice(0, 90), inForm: !!h.closest("form"), cls: String(h.className).slice(0, 40) }); }
  const pw = [...document.querySelectorAll("input")].filter((i) => /password/i.test(i.type) || /pass|pwd/i.test(i.name || i.id || "")).length;
  return { title: document.title.slice(0, 80), pw, parts: parts.slice(0, 12), alert: document.querySelector("hamyra-shield-alert")?.getAttribute("data-level") || null };
};
const urls = ["https://www.bilibili.com/"];
{ const p = await ctx.newPage(); await p.goto(urls[0], { waitUntil: "load", timeout: 30000 }).catch(() => {}); await sleep(3000);
  const v = await p.evaluate(() => [...new Set([...document.querySelectorAll("a[href*='/video/BV']")].map((a) => a.href.split("?")[0]))].slice(0, 8)); urls.push(...v);
  const s = await p.evaluate(() => [...new Set([...document.querySelectorAll("a[href*='search.bilibili.com']")].map((a) => a.href))].slice(0, 1)); await p.close(); }
urls.push("https://search.bilibili.com/all?keyword=facebook", "https://search.bilibili.com/all?keyword=facebook%20login", "https://search.bilibili.com/all?keyword=instagram");
const out = [];
for (let rep = 0; rep < REPEAT; rep++) for (const u of urls) {
  const p = await ctx.newPage(); p.on("dialog", (d) => d.dismiss().catch(() => {}));
  await p.goto(u, { waitUntil: "load", timeout: 30000 }).catch(() => {}); await sleep(4000);
  await p.mouse.wheel(0, 3000).catch(() => {}); await sleep(1500);
  if (!(await p.evaluate(() => !!document.querySelector("input[type=password]")).catch(() => false))) {
    await p.evaluate(() => { const el = [...document.querySelectorAll("a,button,div,span")].find((e) => /^\s*(log ?in|登录)\s*$/i.test(e.textContent || "") && e.getBoundingClientRect().width > 0); if (el) el.click(); }).catch(() => {});
    await sleep(2500);
    await p.evaluate(() => { const el = [...document.querySelectorAll("div,span,a")].find((e) => /^\s*(password login|密码登录)\s*$/i.test(e.textContent || "")); if (el) el.click(); }).catch(() => {});
    await sleep(2500);
  }
  const r = await p.evaluate(probe).catch((e) => ({ err: e.message }));
  out.push({ rep, u, ...r }); await p.close();
}
await sleep(2500);
const hits = await sw.evaluate(() => self.__h);
console.log(JSON.stringify({ visits: out.length, withAlert: out.filter((o) => o.alert).length, hits, sample: out.filter((o) => o.parts && o.parts.length || o.alert || o.pw).slice(0, 15) }, null, 1));
await ctx.close();
