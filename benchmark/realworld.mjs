// Hamyra Shield — Phase 2: real-world validation (independent of our own synthetic corpus).
//
//   npm run bench:real                       (full: ~400 safe sites, up to 150 threats per group)
//   npm run bench:real -- --safe 100 --threats 30 --perf 40     (smaller run)
//   npm run bench:real -- --skip-threats     (safe sites + performance only)
//
// What it measures
//   1. False positives on REAL popular sites (Tranco top list + Bangladesh official sites):
//      our rules never saw these pages. Zero false positives on ~300 independent pages is what
//      bounds the true rate near 1% at 95% confidence (rule of three).
//   2. Page-load overhead: the same sites in the same browser, with and without the extension.
//   3. Real threats, Chrome Safe Browsing alone vs Hamyra Shield, visited at the same moment:
//      A) HaGeZi TIF domains that are NOT in our shipped list (independent of our list), and
//      B) CERT Polska entries added in the last days (in our list: shows list value, not independent).
//   4. Real-world egress: every request the extension itself makes while browsing real sites.
//
// Safety (project rule: live malicious sites only with curl or an isolated browser)
//   - Threat hosts are first probed with a plain HTTP GET from Node (curl-equivalent).
//   - Browsers are headless, with a throw-away profile deleted afterwards, downloads refused,
//     no clipboard or other permissions granted, and nothing on a page is ever clicked or typed into.
//   - This is never run in the owner's own browser profile.
//   - The visits do reveal this machine's IP address to the threat hosts. Run it from a server or a
//     VPN if that matters.
import { createRequire } from "node:module";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const cacheDir = path.join(extDir, "benchmark", "cache");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const PSL = require("../src/shared/psl.js");
const { BRANDS } = require("../src/shared/brands.js");
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const SAFE_N = Number(opt("--safe", 400)), THREAT_N = Number(opt("--threats", 150)), PERF_N = Number(opt("--perf", 100));
const ROUNDS = Math.max(2, Number(opt("--rounds", 3)));   // timed rounds per site and browser
const SKIP_THREATS = args.includes("--skip-threats"), SKIP_SAFE = args.includes("--skip-safe");
// --longtail: safe sites sampled from Tranco ranks 10,001–1,000,000 (small shops, blogs, local
// businesses: where false positives really happen) plus Tranco's .bd sites, instead of the top ranks
const LONGTAIL = args.includes("--longtail");
const CHROME = opt("--chrome", ["C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((p) => fs.existsSync(p)));
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const meta = JSON.parse(fs.readFileSync(path.join(extDir, "src/blocklist/meta.json"), "utf8"));
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(0)}s]`, ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hash = (s) => crypto.createHash("sha1").update(s).digest().readUInt32BE(0);
const pick = (arr, n, seed) => [...arr].sort((a, b) => hash(a + seed) - hash(b + seed)).slice(0, n);
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s.length ? (s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2) : null; };
const quant = (xs, q) => { const s = [...xs].sort((a, b) => a - b); return s.length ? s[Math.min(s.length - 1, Math.floor(q * s.length))] : null; };
function wilson(k, n, z = 1.96) {
  if (!n) return null;
  const p = k / n, d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d, h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, Math.round(1000 * (c - h)) / 10), Math.min(100, Math.round(1000 * (c + h)) / 10)];
}
const pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 : null);

// ------------------------------------------------------------------ inputs
const listed = new Set(fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").filter(Boolean));
const isListed = (h) => { for (let c = h; c; c = c.includes(".") ? c.slice(c.indexOf(".") + 1) : "") if (listed.has(c)) return true; return false; };
const need = (f, how) => { if (!fs.existsSync(f)) { console.error(`missing ${f}\n  ${how}`); process.exit(2); } return f; };

function safeSites() {
  const zip = need(path.join(cacheDir, "tranco-top-1m.csv.zip"), "curl -o benchmark/cache/tranco-top-1m.csv.zip https://tranco-list.eu/top-1m.csv.zip");
  // bsdtar reads zip (Windows ships it as System32\tar.exe; Git's GNU tar cannot)
  const tar = process.platform === "win32" ? path.join(process.env.SystemRoot || "C:/Windows", "System32", "tar.exe") : "bsdtar";
  const csv = execFileSync(tar, ["-xOf", zip], { maxBuffer: 64 * 1024 * 1024 }).toString("utf8");
  const top = [];
  if (LONGTAIL) {
    const rows = csv.split("\n").map((l) => l.split(",")).filter((x) => x[1]).map(([rank, d]) => [Number(rank), d.trim().toLowerCase()]);
    const tail = rows.filter(([r, d]) => r > 10000 && !isListed(d)).map(([, d]) => d);
    const bdTail = rows.filter(([r, d]) => r > 1000 && /\.bd$/.test(d) && !isListed(d)).map(([, d]) => d);
    const nBd = Math.round(SAFE_N * 0.5);
    top.push(...pick(bdTail, nBd * 2, "lt-bd"), ...pick(tail, (SAFE_N - nBd) * 2, "lt-tail"));
  } else for (const line of csv.split("\n")) {
    const d = (line.split(",")[1] || "").trim().toLowerCase();
    if (!d || isListed(d)) continue;
    top.push(d);
    if (top.length >= SAFE_N * 2) break;   // headroom: many top entries are CDNs with no homepage
  }
  // Bangladesh official sites from our own brand list (banks, MFS, telcos, gov, shops)
  const bd = [...new Set(BRANDS.filter((b) => /bd|bangladesh/i.test(JSON.stringify(b)) || ["mfs", "bank", "telco"].includes(b.sector))
    .map((b) => (b.domains || [])[0]).filter(Boolean))];
  return { top, bd };
}

function threatSets() {
  // A) HaGeZi TIF domains not in our list. HaGeZi is GPL-3.0 list data, used here only to TEST
  //    (never shipped); it aggregates sources we do not bundle, so it is independent of our list.
  const tif = fs.readFileSync(need(path.join(cacheDir, "hagezi-tif.body"), "download the HaGeZi TIF list into benchmark/cache/hagezi-tif.body"), "utf8")
    .split("\n").map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith("#") && !l.startsWith("!"))
    .map((l) => l.replace(/^\*\./, "").replace(/^\|\||\^$/g, "")).filter((d) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d) && !isListed(d));
  // B) CERT Polska entries added in the last 3 days (bundled source: these test the list itself)
  const certFile = need(path.join(cacheDir, "cert-polska-domains.json"), "curl -o benchmark/cache/cert-polska-domains.json https://hole.cert.pl/domains/v2/domains.json");
  const cert = JSON.parse(fs.readFileSync(certFile, "utf8"));
  const since = Date.now() - 3 * 86400e3;
  const fresh = (Array.isArray(cert) ? cert : cert.domains || [])
    .filter((e) => !e.DeleteDate && Date.parse(String(e.InsertDate)) > since)   // ISO with offset, e.g. 2026-12-24T08:05:43+00:00
    .map((e) => String(e.DomainAddress || e.domain || "").toLowerCase()).filter(Boolean);
  return { independent: pick(tif, THREAT_N * 6, "rw-a"), fresh: pick(fresh, THREAT_N * 4, "rw-b"), tifTotal: tif.length, freshTotal: fresh.length };
}

// Live check from Node: an HTTP GET (like curl), no browser. Alive = some page came back.
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0 Safari/537.36";
async function alive(host) {
  for (const scheme of ["https", "http"]) {
    try {
      const ctrl = new AbortController(); const tm = setTimeout(() => ctrl.abort(), 8000);
      const r = await fetch(`${scheme}://${host}/`, { redirect: "follow", signal: ctrl.signal, headers: { "user-agent": UA } });
      const body = await r.text(); clearTimeout(tm);
      if (r.status < 400 && body.length > 300) return `${scheme}://${host}/`;
    } catch (_) { /* dead on this scheme */ }
  }
  return null;
}
async function liveSubset(hosts, n) {
  const out = []; let next = 0, probed = 0;
  await Promise.all(Array.from({ length: 16 }, async () => {
    while (next < hosts.length && out.length < n) { const h = hosts[next++]; probed++; const u = await alive(h); if (u && out.length < n) out.push(u); }
  }));
  return { urls: out, probed };
}

// ------------------------------------------------------------------ browsers
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-real-"));
async function hamyraBrowser(withExt = true) {
  const dir = fs.mkdtempSync(path.join(tmp, withExt ? "ext-" : "plain-"));
  const ctx = await chromium.launchPersistentContext(dir, {
    executablePath: findChromium(), headless: false, acceptDownloads: false, viewport: { width: 1280, height: 800 }, userAgent: UA,
    args: [...(args.includes("--show") ? [] : ["--headless=new"]), ...(withExt ? [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] : [])],
  });
  let sw = null;
  if (withExt) {
    [sw] = ctx.serviceWorkers();
    if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15000 });
    for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
  }
  return { ctx, sw, extId: sw ? new URL(sw.url()).host : null };
}
// Real Google Chrome with its default Safe Browsing (Standard protection), started by us with
// near-default flags and driven over CDP. Playwright's own launch adds flags (automation, field
// trials off, background networking off) under which Safe Browsing never flagged Google's test page.
// A fresh profile needs ~3 minutes to download its Safe Browsing lists: we poll the test page.
async function safeBrowsingBrowser() {
  const dir = fs.mkdtempSync(path.join(tmp, "sb-"));
  const proc = spawn(CHROME, ["--headless=new", `--user-data-dir=${dir}`, "--remote-debugging-port=0", "--no-first-run",
    "--no-default-browser-check", "--window-size=1280,800", "about:blank"], { stdio: "ignore" });
  let port;
  for (let i = 0; i < 150 && !port; i++) { await sleep(200); try { port = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch (_) { /* not yet */ } }
  if (!port) throw new Error("Chrome did not start");
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const ctx = browser.contexts()[0];
  // refuse downloads on every page (connectOverCDP contexts have no acceptDownloads option)
  const cdp = await browser.newBrowserCDPSession();
  await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
  return { ctx, close: async () => { await browser.close().catch(() => {}); proc.kill(); await sleep(1000); } };
}
const SB_TEST = "https://testsafebrowsing.appspot.com/s/phishing.html";

// Hard limit per visit: a real page can hang the renderer (busy script, endless dialogs), and
// page.evaluate has no timeout of its own. A visit that runs over is recorded as timed out.
const VISIT_LIMIT_MS = 60000;
const within = (pr, ms, what) => Promise.race([pr, new Promise((_, rej) => setTimeout(() => rej(new Error(`${what} timed out`)), ms))]);
async function visit(ctx, url, waitMs) {
  const before = new Set(ctx.pages());
  return within(visitInner(ctx, url, waitMs), VISIT_LIMIT_MS, "visit").catch((e) => {
    // a hung page keeps burning CPU and would slow every later visit in this browser: kill it
    for (const pg of ctx.pages()) if (!before.has(pg)) pg.close({ runBeforeUnload: false }).catch(() => {});
    return { url, navError: e.message };
  });
}
async function visitInner(ctx, url, waitMs) {
  const p = await ctx.newPage();
  const r = { url };
  try {
    const resp = await p.goto(url, { waitUntil: "load", timeout: 25000 }).catch((e) => { r.navError = e.message.split("\n")[0].slice(0, 120); return null; });
    r.status = resp ? resp.status() : null;
    await sleep(waitMs);
    r.finalUrl = p.url();
    r.state = await within(p.evaluate(() => {
      const h = document.querySelector("hamyra-shield-alert");
      const text = (document.body ? document.body.innerText : "").slice(0, 3000);
      // which rule fired (content.js names it on the warning element)
      const why = h ? ["data-rule", "data-reason", "data-brand"].map((a) => h.getAttribute(a)).filter(Boolean).join(" ") : null;
      return { alert: h ? h.getAttribute("data-level") : null, why, title: document.title, text,
               loadMs: (performance.getEntriesByType("navigation")[0] || {}).loadEventEnd || null };
    }), 10000, "evaluate").catch(() => ({}));
  } finally { await within(p.close(), 10000, "close").catch(() => {}); }
  return r;
}
const SB_RE = /Dangerous site|Deceptive site ahead|The site ahead contains (malware|harmful programs)|Suspicious site|Security error|This site may harm your computer/i;
const sbVerdict = (r) => (SB_RE.test(`${r.state?.title || ""} ${r.state?.text || ""}`) || /chrome-error:\/\/chromewebdata/.test(r.finalUrl || "") && /SAFE_BROWSING|safe browsing/i.test(r.state?.text || "")) ? "blocked" : "none";
const hamyraVerdict = (r, extId) => (r.finalUrl || "").startsWith(`chrome-extension://${extId}/src/blocked/`) ? "list" : r.state?.alert ? `page-${r.state.alert}` : "none";

// ------------------------------------------------------------------ run
const report = { longtail: LONGTAIL, tool: "hamyra-shield-realworld", version: manifest.version, date: new Date().toISOString().slice(0, 10), blocklist: meta };
const H = await hamyraBrowser(true);
log(`extension ${manifest.version} loaded (${H.extId}); Safe Browsing browser: ${CHROME || "not found"}`);
const extRequests = [];
H.ctx.on("request", (q) => {
  if (!/^https?:/.test(q.url())) return;
  let fromExt = false;
  // Only OUR worker counts: q.serviceWorker() is also set for a site's own service worker (youtube sw.js).
  try { const w = q.serviceWorker(); fromExt = !!w && w.url().startsWith("chrome-extension://"); } catch (_) { /* not a worker request */ }
  try { fromExt = fromExt || q.frame().url().startsWith("chrome-extension://"); } catch (_) { /* no frame */ }
  if (fromExt) extRequests.push(q.url().slice(0, 200));
});

async function pool(items, n, fn) {
  let i = 0, done = 0; const out = [];
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); if (++done % 100 === 0) log(`  … ${done}/${items.length}`); } }));
  return out;
}

if (!SKIP_SAFE) {
  const { top, bd } = safeSites();
  const urls = [...top.map((d) => `https://${d}/`), ...bd.map((d) => `https://${d}/`)];
  log(`safe: visiting ${urls.length} real sites (${top.length} Tranco, ${bd.length} Bangladesh official)`);
  const visits = await pool(urls, 6, (u) => visit(H.ctx, u, 3500));
  const loaded = visits.filter((r) => !r.navError && r.status && r.status < 400 && (r.state?.text || "").length > 50);
  const used = [...loaded.filter((r) => bd.some((d) => r.url.includes(d))), ...loaded.filter((r) => !bd.some((d) => r.url.includes(d))).slice(0, SAFE_N)];
  const fps = used.filter((r) => hamyraVerdict(r, H.extId) !== "none");
  report.safe = { tried: urls.length, loaded: loaded.length, used: used.length, bdOfficial: used.filter((r) => bd.some((d) => r.url.includes(d))).length,
    falsePositives: fps.map((r) => ({ url: r.url, verdict: hamyraVerdict(r, H.extId), why: r.state?.why || null, title: r.state?.title })),
    fpr: pct(fps.length, used.length), fprCI: wilson(fps.length, used.length), ruleOfThree: used.length ? Math.round(30000 / used.length) / 100 : null };
  log(`safe: ${used.length} pages used, false positives ${fps.length}`);

  // page-load overhead: same browser build, with vs without the extension, one site at a time
  // both sides start fresh: the false-positive browser above has visited 800+ sites (and maybe hung pages)
  const P = await hamyraBrowser(false), X = await hamyraBrowser(true);
  const perfSites = pick(used.map((r) => r.url), PERF_N, "rw-perf");
  const pairs = [];
  for (const [k, u] of perfSites.entries()) {
    // both browsers load the site once untimed first (the extension browser already did in the
    // false-positive pass), so both measure a warm cache; then ROUNDS timed rounds in alternating order
    await visit(P.ctx, u, 300); await visit(X.ctx, u, 300);
    const res = { ext: [], plain: [] };
    for (let round = 0; round < ROUNDS; round++) {
      const order = (k + round) % 2 ? [[X.ctx, "ext"], [P.ctx, "plain"]] : [[P.ctx, "plain"], [X.ctx, "ext"]];
      for (const [ctx, tag] of order) { const ms = (await visit(ctx, u, 300)).state?.loadMs; if (ms > 0) res[tag].push(ms); }
    }
    // A/A noise: the same site, the same browser WITHOUT the extension, two rounds apart
    if (res.ext.length && res.plain.length) pairs.push({ url: u, ext: Math.round(median(res.ext)), plain: Math.round(median(res.plain)),
      noise: res.plain.length >= 2 ? Math.round(res.plain[1] - res.plain[0]) : null });
  }
  await P.ctx.close(); await X.ctx.close();
  const deltas = pairs.map((p) => p.ext - p.plain);
  const r0 = (x) => (x == null ? null : Math.round(x));
  // bootstrap over sites (seeded, 2000 resamples): 95% interval for the median and the 90th percentile
  let seed = 20261228; const rnd = () => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t ^= t + Math.imul(t ^ (t >>> 7), 61 | t); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const boot = (xs, f) => { if (xs.length < 5) return [null, null]; const v = []; for (let b = 0; b < 2000; b++) v.push(f(xs.map(() => xs[Math.floor(rnd() * xs.length)]))); v.sort((a, c) => a - c); return [r0(v[49]), r0(v[1949])]; };
  const noise = pairs.map((p) => p.noise).filter((x) => x != null);
  report.perf = { sites: pairs.length, rounds: ROUNDS, medianPlainMs: r0(median(pairs.map((p) => p.plain))), medianExtMs: r0(median(pairs.map((p) => p.ext))),
    medianDeltaMs: r0(median(deltas)), p90DeltaMs: r0(quant(deltas, 0.9)),
    medianDeltaCI: boot(deltas, median), p90DeltaCI: boot(deltas, (x) => quant(x, 0.9)),
    noiseAbsMedianMs: r0(median(noise.map(Math.abs))), noiseP90Ms: r0(quant(noise, 0.9)),
    worst: [...pairs].sort((a, b) => (b.ext - b.plain) - (a.ext - a.plain)).slice(0, 5).map((p) => ({ host: new URL(p.url).hostname, delta: p.ext - p.plain, plain: p.plain, noise: p.noise })) };
  log(`perf: ${pairs.length} sites, median load ${report.perf.medianPlainMs} ms → ${report.perf.medianExtMs} ms (median Δ ${report.perf.medianDeltaMs} ms)`);
}

if (!SKIP_THREATS) {
  if (!CHROME) { console.error("Google Chrome not found (--chrome PATH)"); process.exit(2); }
  const sets = threatSets();
  const SBB = await safeBrowsingBrowser(), SB = SBB.ctx;
  // a second Hamyra browser with the dangerous-site list off: measures the in-page rules alone
  const G = await hamyraBrowser(true);
  await G.sw.evaluate(() => HamyraSettings.save(chrome, { blocklist: false }));
  for (let i = 0; i < 40 && (await G.sw.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length; i++) await sleep(250);
  // sanity + warm-up: Google's own harmless test page must be flagged before we compare anything
  const warm0 = Date.now();
  report.sbSanity = "none";
  for (let i = 0; i < 20 && report.sbSanity === "none"; i++) {
    await sleep(30000);
    report.sbSanity = sbVerdict(await visit(SB, SB_TEST, 1500));
  }
  report.sbWarmupSec = Math.round((Date.now() - warm0) / 1000);
  log(`Safe Browsing sanity check (Google test page): ${report.sbSanity} after ${report.sbWarmupSec} s`);
  report.threats = {};
  for (const [name, hosts, total] of [["independent", sets.independent, sets.tifTotal], ["fresh-in-list-source", sets.fresh, sets.freshTotal]]) {
    const { urls, probed } = await liveSubset(hosts, THREAT_N);
    log(`threats ${name}: ${urls.length} live of ${probed} probed (pool ${total})`);
    const rows = await pool(urls, 3, async (u) => {
      // same moment, three browsers: Safe Browsing, Hamyra (full), Hamyra with the list switched off
      const [s, h, g] = await Promise.all([visit(SB, u, 2500), visit(H.ctx, u, 4000), visit(G.ctx, u, 4000)]);
      return { url: u, host: new URL(u).hostname, inList: isListed(new URL(u).hostname), sb: sbVerdict(s), hamyra: hamyraVerdict(h, H.extId),
               pageOnly: hamyraVerdict(g, G.extId),
               sbLoaded: !s.navError || sbVerdict(s) === "blocked", hamyraLoaded: !h.navError || hamyraVerdict(h, H.extId) === "list", title: (h.state?.title || s.state?.title || "").slice(0, 80) };
    });
    const ok = rows.filter((r) => r.sbLoaded || r.hamyraLoaded);
    const c = (f) => ok.filter(f).length;
    report.threats[name] = { pool: total, probed, live: urls.length, measured: ok.length,
      sbOnly: c((r) => r.sb !== "none" && r.hamyra === "none"), hamyraOnly: c((r) => r.sb === "none" && r.hamyra !== "none"),
      both: c((r) => r.sb !== "none" && r.hamyra !== "none"), neither: c((r) => r.sb === "none" && r.hamyra === "none"),
      hamyraByList: c((r) => r.hamyra === "list"), hamyraByPage: c((r) => r.hamyra.startsWith("page-")), rows };
    const t = report.threats[name];
    t.sbRate = pct(t.sbOnly + t.both, ok.length); t.combinedRate = pct(t.sbOnly + t.both + t.hamyraOnly, ok.length);
    t.sbCI = wilson(t.sbOnly + t.both, ok.length); t.combinedCI = wilson(t.sbOnly + t.both + t.hamyraOnly, ok.length);
    // in-page rules alone (list off), on pages that really loaded in that browser
    const pageMeasured = ok.filter((r) => r.pageOnly !== undefined);
    t.pageOnlyHits = pageMeasured.filter((r) => r.pageOnly !== "none").length;
    t.pageOnlyRate = pct(t.pageOnlyHits, pageMeasured.length); t.pageOnlyCI = wilson(t.pageOnlyHits, pageMeasured.length);
    log(`  ${name}: SB ${t.sbRate}% · SB+Hamyra ${t.combinedRate}% · Hamyra-only ${t.hamyraOnly} · neither ${t.neither} · page rules alone ${t.pageOnlyRate}%`);
  }
  await SBB.close();
  await G.ctx.close();
}
report.extRequests = extRequests;
await H.ctx.close();
fs.rmSync(tmp, { recursive: true, force: true });

// ------------------------------------------------------------------ report
const outDir = path.join(here, "results");
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, "realworld-latest.json"), JSON.stringify(report, null, 2) + "\n");
const s = report.safe, pf = report.perf, th = report.threats || {};
const trow = (n, t) => `| ${n} | ${t.live} live / ${t.probed} probed | ${t.measured} | ${t.sbRate}% (${t.sbCI?.join("–")}) | ${t.combinedRate}% (${t.combinedCI?.join("–")}) | ${t.hamyraOnly} (list ${t.rows.filter((r) => r.sb === "none" && r.hamyra === "list").length}, page ${t.rows.filter((r) => r.sb === "none" && r.hamyra.startsWith("page-")).length}) | ${t.sbOnly} | ${t.neither} | ${t.pageOnlyHits} = ${t.pageOnlyRate}% (${t.pageOnlyCI?.join("–")}) |`;
const md = `# Hamyra Shield — real-world validation (Phase 2)

Written for: the Hamyra team and anyone checking our protection claims.

**Extension ${report.version}** · ${report.date} · shipped list ${meta.count.toLocaleString("en")} domains (built ${meta.built}).

Unlike the synthetic benchmark (\`results/<version>-<browser>.md\`), these pages were **not** written by us:
real popular sites for false positives, and real threat domains from feeds for detection.

## False positives on real sites
${s ? `
- Pages used: **${s.used}** (${s.used - s.bdOfficial} from ${LONGTAIL ? "Tranco ranks 10,001–1,000,000 (long tail, about half of them .bd sites)" : "the Tranco top list"}, ${s.bdOfficial} official Bangladesh bank / MFS / telco / gov sites). ${s.tried} tried, ${s.loaded} loaded.
- False positives: **${s.falsePositives.length}** → FPR ${s.fpr}% (95% CI ${s.fprCI?.join("–")}%).${s.falsePositives.length ? "" : ` With zero false positives on ${s.used} pages, the true rate is below about **${s.ruleOfThree}%** at 95% confidence (rule of three).`}
${s.falsePositives.map((f) => `  - ${f.url} → ${f.verdict}${f.why ? ` [${f.why}]` : ""} (“${f.title}”)`).join("\n")}
- Limits: home pages only (most have no login form, where most of our rules act); one visit each, logged out.
` : "\nSkipped.\n"}
## Performance
${pf ? `
- ${pf.sites} real sites, the same Chromium build with and without the extension, visited one at a time in alternating order.
- Median page load (loadEventEnd): **${pf.medianPlainMs} ms without → ${pf.medianExtMs} ms with** the extension. Median difference **${pf.medianDeltaMs} ms**${pf.medianDeltaCI && pf.medianDeltaCI[0] != null ? ` (95% bootstrap CI ${pf.medianDeltaCI[0]} to ${pf.medianDeltaCI[1]} ms)` : ""}, 90th percentile ${pf.p90DeltaMs} ms${pf.p90DeltaCI && pf.p90DeltaCI[0] != null ? ` (CI ${pf.p90DeltaCI[0]} to ${pf.p90DeltaCI[1]} ms)` : ""}. ${pf.rounds || 2} timed rounds per site and browser.
${pf.noiseP90Ms != null ? `- Noise baseline (A/A: the same site twice in the browser WITHOUT the extension): median |difference| ${pf.noiseAbsMedianMs} ms, 90th percentile ${pf.noiseP90Ms} ms. A tail difference no larger than this is network noise, not extension cost.
- Largest differences: ${(pf.worst || []).map((w) => `${w.host} +${w.delta} ms (A/A noise ${w.noise} ms)`).join("; ")}.` : ""}
- Network noise between two loads of the same site is often larger than this difference; treat small numbers as "no measurable overhead", not as an exact cost.
` : "\nSkipped.\n"}
## Real threats: Chrome Safe Browsing alone vs Chrome + Hamyra Shield
${report.threats ? `
Safe Browsing sanity check (Google's own test page flagged): **${report.sbSanity}**, after ${report.sbWarmupSec} s of warm-up in a fresh profile.${report.sbSanity === "blocked" ? "" : " **Safe Browsing did not flag its own test page: the Safe Browsing column is not valid for this run.**"}

| Set | Live | Measured | Safe Browsing | SB + Hamyra | Caught only by Hamyra | Only by SB | Neither | Hamyra page rules alone (list off) |
|---|---|---|---|---|---|---|---|---|
${trow("A. Mixed threat domains (HaGeZi TIF, not in our list)", th.independent)}
${trow("B. Fresh phishing (CERT Polska, last 3 days)", th["fresh-in-list-source"])}

- Detection means one of: a Safe Browsing interstitial; Hamyra's block page (list); or an in-page
  warning or block. All browsers opened each URL at the same moment.
- **The last column is the independent measure of our detection engine.** It shows the in-page
  rules alone, in a second Hamyra browser with the dangerous-site list switched off. That separates
  "we had it on a list" from "the page itself gave it away".
- **Set B with the list on is not independent.** CERT Polska is bundled in our list, so those
  catches show the list's value and freshness. CERT Polska's phishing mostly targets Polish brands
  (InPost, OLX, Polish banks), which are not in our brand list, so the page-rules column there is a
  conservative number.
- **Set A is not a phishing set.** It is a sample of HaGeZi Threat Intelligence Feeds domains not
  in our list: malware, C2, scam and spam, plus gambling and adult sites in the sample. Our in-page
  rules act only on phishing, scam and ClickFix pages, and Safe Browsing does not flag most of these
  either. It shows how far each layer reaches, not phishing detection. A licensed, independent
  phishing URL feed is still needed (planned).
- Cloaking: many kits show a blank or 404 page to non-targeted visitors (headless browser, wrong country). Those count as "neither" here.
- Safe Browsing ran in a fresh profile with Standard protection. A long-used profile, or Enhanced protection, may catch more.
` : "\nSkipped.\n"}
## Egress while browsing real sites

- Requests made by the extension itself (service worker or extension pages) during the whole run: **${extRequests.length}**${extRequests.length ? ` (${extRequests.slice(0, 5).join(", ")})` : ""}.
`;
fs.writeFileSync(path.join(outDir, "realworld-latest.md"), md);
fs.writeFileSync(path.join(outDir, `realworld-${report.version}-${report.date}${LONGTAIL ? "-longtail" : ""}.md`), md);
log("report: benchmark/results/realworld-latest.md");
