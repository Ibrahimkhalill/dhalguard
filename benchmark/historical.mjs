// Hamyra Shield: historical threat-dataset benchmark (independent validation).
//
// Part 1, in-page detection on REAL phishing HTML, and false positives on real benign HTML.
//   Data: PhreshPhish test split (Dalton et al., OpenText, 2025, CC BY 4.0, "for anti-phishing
//   research"; https://huggingface.co/datasets/phreshphish/phreshphish). Each row is a URL plus the
//   raw HTML captured when the page was live. Phishing URLs came from PhishTank, the APWG eCrime
//   eXchange and Netcraft; benign pages from Webroot telemetry and Google results for targeted brands.
//   None of these are Hamyra sources, so this is independent of how Hamyra was built.
//
//   SAFETY: no real site is contacted. Every hostname resolves to 127.0.0.1 (--host-resolver-rules)
//   and every request is caught by the harness: the main document is answered from memory with the
//   stored HTML, every other request (scripts, images, forms, exfiltration endpoints, iframes,
//   redirects) is aborted. Downloads are refused. HTML is never written to disk.
//   Browsers: B = Chromium + Hamyra (everything on), C = Chromium + Hamyra with the dangerous-site
//   list off (in-page rules only), D = Google Chrome with Standard Safe Browsing (URL reputation
//   today, for the same URLs; optional).
//
// Part 2, domain coverage on independent lists (lookup over the whole list, no browser):
//   PhishDestroy DestroyList (CC0) and the phishunt.io live feed (CC0).
//
//   node benchmark/historical.mjs --data <dir with test-*.parquet, phishdestroy-*.json, phishunt-feed.json>
//        [--phish-n 1000] [--benign-n 1000] [--skip-chrome] [--pool 6]
import { createRequire } from "node:module";
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";
const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = process.argv.includes("--ext") ? path.resolve(process.argv[process.argv.indexOf("--ext") + 1]) : path.resolve(here, "..");
const repo = path.resolve(extDir, "..", "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const meta = JSON.parse(fs.readFileSync(path.join(extDir, "src/blocklist/meta.json"), "utf8"));
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const DATA = opt("--data", process.env.HS_HIST_DIR || "");
const PHISH_N = Number(opt("--phish-n", 1000)), BENIGN_N = Number(opt("--benign-n", 1000)), POOL = Number(opt("--pool", 6));
const WAIT_MS = 2500;
if (!DATA || !fs.existsSync(DATA)) { console.error("give --data <dir> (see the header of this file)"); process.exit(2); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now(); const log = (m) => console.log(`[${Math.round((Date.now() - t0) / 1000)}s] ${m}`);
const CHROME = ["C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((p) => fs.existsSync(p));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-hist-"));

// ------------------------------------------------------------------ Hamyra's list (lookup)
const listedSet = new Set(fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").map((s) => s.trim()).filter(Boolean));
const suffixIn = (set, h) => { const p = h.split("."); for (let i = 0; i < p.length - 1; i++) if (set.has(p.slice(i).join("."))) return true; return false; };
const isListed = (h) => suffixIn(listedSet, h);
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/^www\./, ""); } catch (_) { return ""; } };

// ------------------------------------------------------------------ Part 1 data
const parquets = fs.readdirSync(DATA).filter((f) => /^(test|train)-\d+\.parquet$/.test(f)).sort().map((f) => path.join(DATA, f));
const rows = [];
if (parquets.length) {
  const py = spawn("python", ["-I", path.join(here, "phreshphish_sample.py"), "--phish", String(PHISH_N), "--benign", String(BENIGN_N), ...parquets], { stdio: ["ignore", "pipe", "inherit"] });
  // --only-hosts a.com,b.org: re-run just these pages (debugging a result); controls are still added
  const ONLY = args.includes("--only-hosts") ? new Set(args[args.indexOf("--only-hosts") + 1].split(",").map((h) => h.trim().replace(/^www\./, ""))) : null;
  for await (const line of readline.createInterface({ input: py.stdout })) if (line.trim()) { const r = JSON.parse(line); if (!ONLY || ONLY.has(hostOf(r.url))) rows.push(r); }
  const code = await new Promise((r) => py.on("close", r));
  if (code !== 0) { console.error("sampler failed"); process.exit(1); }
}
// Harness controls: synthetic pages from our own corpus that Hamyra must catch on load. They go
// through the same serving path; if they are not caught, the harness (not Hamyra) is broken.
const { buildCorpus } = await import("./corpus.mjs");
const controls = buildCorpus().filter((x) => x.label === "threat" && x.html && !x.action && x.expect !== "none")
  .filter((x, i, a) => a.findIndex((y) => y.feature === x.feature) === i || i % 9 === 0).slice(0, 8)
  .map((x) => ({ sha: x.id, url: `${x.scheme}://${x.host}/`, label: "control", target: x.feature, date: "", lang: "", html: x.html }));
rows.push(...controls);
const normUrl = (u) => { try { const x = new URL(u); x.hash = ""; return x.href; } catch (_) { return u; } };
const byUrl = new Map(); for (const r of rows) { byUrl.set(r.url, r); byUrl.set(normUrl(r.url), r); }
log(`PhreshPhish sample: ${rows.filter((r) => r.label === "phish").length} phishing, ${rows.filter((r) => r.label === "benign").length} benign, from ${parquets.map((p) => path.basename(p)).join(", ")}`);

// ------------------------------------------------------------------ browsers
const REAL_DNS = ["*.googleapis.com", "*.gstatic.com", "*.google.com", "testsafebrowsing.appspot.com", "*.gvt1.com"];
const RESOLVER_ALL = "--host-resolver-rules=MAP * 127.0.0.1";
const RESOLVER_SB = `--host-resolver-rules=MAP * 127.0.0.1, ${REAL_DNS.map((h) => `EXCLUDE ${h}`).join(", ")}`;

// Answer only the stored main document; abort everything else. Returns counters for the report.
async function contain(ctx, allow = () => false) {
  const c = { served: 0, aborted: 0, unmatched: [] };
  await ctx.route("**/*", (route) => {
    const req = route.request();
    if (allow(req.url())) return route.continue();
    const row = req.isNavigationRequest() && req.frame() === req.frame().page().mainFrame() ? byUrl.get(req.url()) || byUrl.get(normUrl(req.url())) : null;
    if (row && !req.redirectedFrom()) { c.served++; return route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: row.html }); }
    if (req.isNavigationRequest() && req.frame() === req.frame().page().mainFrame() && !req.redirectedFrom()) c.unmatched.push(req.url());
    c.aborted++; return route.abort("blockedbyclient");
  });
  return c;
}
// The detection messages the content script sends ({type:"detection", kind, level, detail.rule}),
// collected in the service worker so each page's rule can be credited.
const HOOK = () => {
  if (self.__hsHook) return 0;
  self.__hsHook = true; self.__hsHits = [];
  chrome.runtime.onMessage.addListener((m, s) => { if (m && m.type === "detection") self.__hsHits.push({ url: s.url || (s.tab && s.tab.url), kind: m.kind, level: m.level, rule: m.detail && m.detail.rule, brand: m.detail && m.detail.brand, reason: m.detail && m.detail.reason }); });
  return 1;
};
async function hamyraBrowser(listOff) {
  const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(tmp, "h-")), {
    executablePath: findChromium(), headless: false, acceptDownloads: false, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 },
    args: ["--headless=new", RESOLVER_ALL, "--ignore-certificate-errors", `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] });
  let [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15000 });
  for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
  if (listOff) {
    await sw.evaluate(() => HamyraSettings.save(chrome, { blocklist: false }));
    for (let i = 0; i < 60 && (await sw.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length; i++) await sleep(250);
  }
  await sw.evaluate(() => chrome.storage.local.set({ onboarded: true })).catch(() => {});
  const counters = await contain(ctx);
  const st = { ctx, extId: new URL(sw.url()).host, counters, hooks: 0, hits: [] };
  st.drain = async () => {
    let w = ctx.serviceWorkers()[0]; if (!w) return;
    try { st.hooks += await w.evaluate(HOOK); st.hits.push(...await w.evaluate(() => self.__hsHits.splice(0))); } catch (_) { /* worker restarting */ }
  };
  await st.drain();
  return st;
}
async function chromeBrowser() {
  const dir = fs.mkdtempSync(path.join(tmp, "sb-"));
  const proc = spawn(CHROME, ["--headless=new", `--user-data-dir=${dir}`, "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check",
    "--window-size=1280,800", RESOLVER_SB, "--ignore-certificate-errors", "about:blank"], { stdio: "ignore" });
  let port; for (let i = 0; i < 150 && !port; i++) { await sleep(200); try { port = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch (_) { /* not yet */ } }
  if (!port) throw new Error("Chrome did not start");
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const cdp = await browser.newBrowserCDPSession();
  await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
  const ctx = browser.contexts()[0];
  const counters = await contain(ctx, (u) => u.startsWith("https://testsafebrowsing.appspot.com/"));
  return { ctx, counters, close: async () => { await browser.close().catch(() => {}); proc.kill(); await sleep(1000); } };
}

const LIMIT = 45000;
const within = (pr, ms) => Promise.race([pr, new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), ms))]);
async function visit(ctx, url) {
  const before = new Set(ctx.pages());
  return within(visitInner(ctx, url), LIMIT).catch((e) => {
    for (const pg of ctx.pages()) if (!before.has(pg)) pg.close({ runBeforeUnload: false }).catch(() => {});
    return { url, err: e.message };
  });
}
async function visitInner(ctx, url) {
  const p = await ctx.newPage();
  p.on("dialog", (d) => d.dismiss().catch(() => {}));
  const r = { url };
  try {
    await p.goto(url, { waitUntil: "load", timeout: 20000 }).catch((e) => { r.err = e.message.split("\n")[0].slice(0, 120); });
    await sleep(WAIT_MS);
    r.finalUrl = p.url();
    const st = await within(p.evaluate(() => {
      const h = document.querySelector("hamyra-shield-alert");
      return { alert: h ? h.getAttribute("data-level") : null, title: document.title, len: (document.body ? document.body.innerText : "").trim().length };
    }), 8000).catch(() => ({}));
    Object.assign(r, st);
  } finally { await within(p.close({ runBeforeUnload: false }), 8000).catch(() => {}); }
  return r;
}
async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0, done = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); if (++done % 200 === 0) log(`  ${done}/${items.length}`); } }));
  return out;
}
const SB_RE = /Security error|Dangerous site|Deceptive site|The site ahead contains (malware|harmful programs)|Suspicious site|This site may harm your computer/i;

// One browser per configuration; if a page takes the whole browser down (it happens with some kits),
// a fresh browser is started and that page is tried once more. Restarts are reported.
async function runHamyra(listOff) {
  let H = await hamyraBrowser(listOff), gen = 0, restarting = null;
  const hits = [], crashes = [];
  const info = { served: 0, aborted: 0, hookInstalls: 0, restarts: 0 };
  const retire = async (h) => { await h.drain().catch(() => {}); hits.push(...h.hits); info.served += h.counters.served; info.aborted += h.counters.aborted; info.hookInstalls += h.hooks; await h.ctx.close().catch(() => {}); };
  const dead = (r) => /closed|crash|Target page|has been disconnected/i.test(r.err || "");
  async function restart(myGen) {
    if (gen !== myGen) return restarting;
    gen++; info.restarts++;
    restarting = (async () => { const old = H; await retire(old); H = await hamyraBrowser(listOff); })();
    await restarting; restarting = null;
  }
  const out = await pool(rows, POOL, async (row) => {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (restarting) await restarting;
      const myGen = gen, h = H;
      let r;
      try { r = await visit(h.ctx, row.url); } catch (e) { r = { url: row.url, err: e.message }; }
      if (!dead(r)) { await h.drain(); return r; }
      crashes.push(row.url); await restart(myGen);
    }
    return { url: row.url, err: "browser crashed twice on this page" };
  });
  await sleep(2500); await retire(H);
  const hitsByUrl = new Map();
  for (const h of hits) { const k = normUrl(h.url || ""); (hitsByUrl.get(k) || hitsByUrl.set(k, []).get(k)).push(h); }
  const extIds = new Set([H.extId]);
  const res = out.map((r, i) => {
    const hs = hitsByUrl.get(normUrl(rows[i].url)) || [];
    const list = /^chrome-extension:\/\/[a-p]{32}\/src\/blocked\//.test(r.finalUrl || "");
    const levels = [r.alert, ...hs.map((h) => h.level)].filter(Boolean);
    const level = list ? "block" : levels.includes("block") ? "block" : levels.length ? "warn" : null;
    return { level, list, rules: [...new Set(hs.map((h) => h.rule || h.kind))], why: [...new Set(hs.filter((h) => h.brand || h.reason).map((h) => [h.brand, h.reason].filter(Boolean).join(" ")))], len: r.len ?? 0, err: r.err || null };
  });
  info.crashPages = [...new Set(crashes)].length;
  info.errors = res.filter((r) => r.err).length;
  return { res, info };
}

let B = null, C = null, D = null, sbWarm = null, sbSanity = "not run";
if (rows.length) {
  log("B: Chromium + Hamyra (all on)"); B = await runHamyra(false); log("B done");
  log("C: Chromium + Hamyra, list off"); C = await runHamyra(true); log("C done");
  if (CHROME && !args.includes("--skip-chrome")) {
    const warm = async (g) => { const w0 = Date.now(); let ok = "none";
      for (let i = 0; i < 20 && ok === "none"; i++) { await sleep(30000); ok = SB_RE.test((await visit(g.ctx, "https://testsafebrowsing.appspot.com/s/phishing.html")).title || "") ? "flagged" : "none"; }
      return [ok, Math.round((Date.now() - w0) / 1000)]; };
    let G = await chromeBrowser(); [sbSanity, sbWarm] = await warm(G);
    log(`D: Chrome Safe Browsing sanity: ${sbSanity} after ${sbWarm}s`);
    const dInfo = { served: 0, aborted: 0, restarts: 0 }; let restarting = null;
    const out = await pool(rows, 4, async (row) => {
      for (let a = 0; a < 2; a++) {
        if (restarting) await restarting;
        const g = G; const r = await visit(g.ctx, row.url);
        if (!/closed|crash|Target page|has been disconnected/i.test(r.err || "")) return r;
        if (G === g && !restarting) restarting = (async () => { dInfo.restarts++; dInfo.served += g.counters.served; dInfo.aborted += g.counters.aborted; await g.close(); G = await chromeBrowser(); await warm(G); })().finally(() => { restarting = null; });
      }
      return { url: row.url, err: "browser crashed twice on this page" };
    });
    D = { res: out.map((r) => ({ sb: SB_RE.test(`${r.title || ""}`) || /SAFE_BROWSING/.test(r.err || ""), err: r.err || null })), info: dInfo };
    await G.close(); log(`D done (restarts ${dInfo.restarts}, errors ${out.filter((r) => r.err).length})`);
  }
}

// ------------------------------------------------------------------ Part 2: independent domain lists
const readJson = (f) => { const p = path.join(DATA, f); return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : null; };
const bundledSets = {};
for (const [id, files] of Object.entries({ "CERT Polska": ["cert-polska.body"], "Phishing.Database": ["phishing-database.0.body", "phishing-database.1.body"], "polkadot-js": ["polkadot-js-phishing.body"], "HaGeZi TIF (not bundled)": ["hagezi-tif.body"] })) {
  const s = new Set();
  for (const f of files) {
    const p = path.join(repo, "benchmark/cache", f); if (!fs.existsSync(p)) continue;
    const txt = fs.readFileSync(p, "utf8");
    if (f.startsWith("polkadot")) { try { for (const d of JSON.parse(txt).deny || []) s.add(String(d).toLowerCase()); } catch (_) { /* skip */ } continue; }
    for (const l of txt.split("\n")) { const d = l.trim().toLowerCase().replace(/^\*\./, "").replace(/^\|\||\^$/g, ""); if (d && !d.startsWith("#") && !d.startsWith("!")) s.add(d); }
  }
  bundledSets[id] = s;
}
function domainStats(name, hosts, note) {
  const hs = [...new Set(hosts.map((h) => String(h).toLowerCase().replace(/^www\./, "")).filter((h) => /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(h)))];
  const n = hs.length, inList = hs.filter(isListed).length;
  const overlap = Object.fromEntries(Object.entries(bundledSets).map(([k, s]) => [k, hs.filter((h) => suffixIn(s, h)).length]));
  return { name, n, inList, overlap, note };
}
const dom = [];
const pd = readJson("phishdestroy-list.json"), pda = readJson("phishdestroy-active.json"), pu = readJson("phishunt-feed.json");
if (pd) dom.push(domainStats("PhishDestroy DestroyList, all entries", pd, "includes many dead domains"));
if (pda) dom.push(domainStats("PhishDestroy, domains that still resolve", pda, "DNS-active at download time"));
if (pu) {
  dom.push(domainStats("phishunt.io live feed (last 24 h)", pu.map((e) => e.domain), "all verdicts"));
  dom.push(domainStats("phishunt.io, verdict high", pu.filter((e) => e.verdict === "high").map((e) => e.domain), ""));
}
const puGsb = pu ? pu.filter((e) => e.malicious_google).length : 0;
const phHosts = rows.filter((r) => r.label === "phish").map((r) => hostOf(r.url));
if (rows.length) dom.push(domainStats("PhreshPhish phishing URLs in this sample (Sep–Dec 2025)", phHosts, "historical, one year old"));

// ------------------------------------------------------------------ report
function wilson(k, n, z = 1.96) { if (!n) return [0, 0]; const p = k / n, d = 1 + z * z / n, c = p + z * z / (2 * n), m = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return [Math.max(0, (c - m) / d), Math.min(1, (c + m) / d)]; }
const pct = (k, n) => (n ? `${((100 * k) / n).toFixed(1)}%` : "–");
const ci = (k, n) => { const [lo, hi] = wilson(k, n); return `${(100 * lo).toFixed(1)}–${(100 * hi).toFixed(1)}%`; };
const kci = (k, n) => `${k}/${n} (${pct(k, n)}, CI ${ci(k, n)})`;
const date = new Date().toISOString().slice(0, 10);
let md = `# Historical threat dataset: Hamyra Shield ${manifest.version} (${date})

Independent validation on data Hamyra was not built from. Hamyra's list: ${meta.count} domains (${meta.version}).

`;
const json = { version: manifest.version, date, phishN: PHISH_N, benignN: BENIGN_N, dom, puGsb };
if (rows.length) {
  const idx = (lab) => rows.map((r, i) => [r, i]).filter(([r]) => r.label === lab).map(([, i]) => i);
  const P = idx("phish"), N = idx("benign"), K = idx("control");
  const rendered = (i) => B.res[i].len >= 40 || C.res[i].len >= 40;
  const Pr = P.filter(rendered), Nr = N.filter(rendered);
  const det = (R, ii, lvl) => ii.filter((i) => (lvl ? R.res[i].level === lvl : R.res[i].level)).length;
  const any = (ii) => ii.filter((i) => B.res[i].level || (D && D.res[i].sb)).length;
  // D counts only if Chrome flagged Google's own test page first; otherwise the list never loaded.
  const dOk = D && sbSanity === "flagged";
  const dRow = (ii) => (!D ? "not run" : dOk ? kci(ii.filter((i) => D.res[i].sb).length, ii.length) : "not valid*");
  md += `## Part 1. Real phishing and benign pages (PhreshPhish, captured Sep–Dec 2025)

Data: PhreshPhish (test split unless the file names say train), files ${parquets.map((p) => path.basename(p)).join(" + ")}, a seeded random sample of
${P.length} phishing and ${N.length} benign pages (distinct URLs). Each page's stored HTML was served from
memory at its original URL; every other request (scripts, images, iframes, form posts, redirects) was
aborted, and every hostname resolved to 127.0.0.1. No real site was contacted: ${B.info.served} documents
served, ${B.info.aborted} other requests aborted in B.

Harness check: ${det(B, K)}/${K.length} synthetic control pages (from our own corpus, served the same way)
were caught in B and ${det(C, K)}/${K.length} in C. They are not counted below.

| | Pages | **B Hamyra (all on)** | of which blocked | C Hamyra, list off (in-page rules only) | D Chrome Safe Browsing (today) | Hamyra or Chrome |
|---|---|---|---|---|---|---|
| Phishing, all | ${P.length} | **${kci(det(B, P), P.length)}** | ${det(B, P, "block")} | ${kci(det(C, P), P.length)} | ${dRow(P)} | ${dOk ? kci(any(P), P.length) : "–"} |
| Phishing, page rendered text | ${Pr.length} | **${kci(det(B, Pr), Pr.length)}** | ${det(B, Pr, "block")} | ${kci(det(C, Pr), Pr.length)} | ${dRow(Pr)} | ${dOk ? kci(any(Pr), Pr.length) : "–"} |
| Benign, all (false positives) | ${N.length} | **${kci(det(B, N), N.length)}** | ${det(B, N, "block")} | ${kci(det(C, N), N.length)} | ${dRow(N)} | – |
| Benign, page rendered text | ${Nr.length} | **${kci(det(B, Nr), Nr.length)}** | ${det(B, Nr, "block")} | ${kci(det(C, Nr), Nr.length)} | ${dRow(Nr)} | – |

`;
  // by rule
  const ruleCount = (ii, R) => { const m = {}; for (const i of ii) for (const r of R.res[i].rules.length ? R.res[i].rules : (R.res[i].list ? ["list"] : R.res[i].level ? ["(overlay, rule not reported)"] : [])) m[r] = (m[r] || 0) + 1; return Object.entries(m).sort((a, b) => b[1] - a[1]); };
  md += `### What caught the phishing pages (C, in-page rules only)\n\n| Rule | Pages |\n|---|---|\n${ruleCount(P, C).map(([r, k]) => `| ${r} | ${k} |`).join("\n") || "| – | 0 |"}\n\n`;
  // by target
  const tg = {}; for (const i of P) { const t = rows[i].target || "(unknown)"; (tg[t] ||= []).push(i); }
  const tops = Object.entries(tg).sort((a, b) => b[1].length - a[1].length).slice(0, 20);
  md += `### By impersonated brand (top 20 in the sample)\n\n| Target | Pages | B Hamyra | C in-page only | D Chrome |\n|---|---|---|---|---|\n${tops.map(([t, ii]) => `| ${t} | ${ii.length} | ${pct(det(B, ii), ii.length)} | ${pct(det(C, ii), ii.length)} | ${dOk ? pct(ii.filter((i) => D.res[i].sb).length, ii.length) : "–"} |`).join("\n")}\n\n`;
  // by month
  const mo = {}; for (const i of P) (mo[rows[i].date.slice(0, 7)] ||= []).push(i);
  md += `### By capture month\n\n| Month | Pages | B Hamyra | C in-page only | D Chrome |\n|---|---|---|---|---|\n${Object.keys(mo).sort().map((m) => `| ${m} | ${mo[m].length} | ${pct(det(B, mo[m]), mo[m].length)} | ${pct(det(C, mo[m]), mo[m].length)} | ${dOk ? pct(mo[m].filter((i) => D.res[i].sb).length, mo[m].length) : "–"} |`).join("\n")}\n\n`;
  // false positives
  const fps = N.filter((i) => B.res[i].level || C.res[i].level);
  md += `### False positives on benign pages (host only)\n\n${fps.length ? fps.map((i) => `- ${hostOf(rows[i].url)}: B ${B.res[i].level || "none"}, C ${C.res[i].level || "none"}; rules ${[...new Set([...B.res[i].rules, ...C.res[i].rules])].join(", ") || (B.res[i].list ? "list" : "?")}${(B.res[i].why || []).length ? ` (${B.res[i].why.join("; ")})` : ""}`).join("\n") : "None."}\n\n`;
  md += `Notes:
- A page "rendered text" when it showed at least 40 characters of visible text with external resources
  blocked. Kits that build the page from an external script show nothing here, so the "rendered" rows are
  the fairer measure of in-page rules; the "all" rows are the conservative one.
- Rules that act only when the user does something (typing a password and submitting to a Telegram bot
  or another site, pasting a command, connecting a wallet) cannot fire on a page that nobody uses, so
  this measures what Hamyra shows when a page **opens**, which is the lower bound.
- The list column (B minus C) is Hamyra's list **today** against URLs from a year ago; dead phishing
  domains are routinely dropped from lists, which lowers B and D without making anyone less safe.
${D && !dOk ? `- *D is not valid in this run: Chrome did not flag Google's own Safe Browsing test page
  (testsafebrowsing.appspot.com) after ${sbWarm}s, so its list was not active; D's numbers are left out.\n` : ""}- D asks Google Safe Browsing **today** about these URLs; its list-based protection is meant for live
  sites, and its client-side phishing model needs the live page, so D is not a fair test of Chrome as it
  was when the page was live.
- Harness: browser restarts after a page crashed it: B ${B.info.restarts}, C ${C.info.restarts} (each such page tried once more).
  Visits that ended in an error (page did not finish loading, timed out): B ${B.info.errors}, C ${C.info.errors}; they stay in the
  totals as "not detected". SW detection hook installed ${B.info.hookInstalls} time(s) in B, ${C.info.hookInstalls} in C (one per browser
  start is expected; more means the worker restarted and a hit could be missing from the rule table, never from the totals).

`;
  json.rows = rows.map((r, i) => ({ sha: r.sha, label: r.label, target: r.target, date: r.date, B: B.res[i], C: C.res[i], D: D ? D.res[i] : null }));
  json.part1 = { controls: { n: K.length, B: det(B, K), C: det(C, K) }, P: P.length, N: N.length, Pr: Pr.length, Nr: Nr.length, B: { p: det(B, P), n: det(B, N), pr: det(B, Pr), nr: det(B, Nr) }, C: { p: det(C, P), n: det(C, N), pr: det(C, Pr), nr: det(C, Nr) },
    D: D ? { p: P.filter((i) => D.res[i].sb).length, n: N.filter((i) => D.res[i].sb).length } : null, sbWarm, sbSanity,
    fps: fps.map((i) => ({ host: hostOf(rows[i].url), B: B.res[i], C: C.res[i] })), rulesC: ruleCount(P, C) };
}
md += `## Part 2. Domain coverage on independent lists (whole list, lookup)

| List | Domains | **In Hamyra's list** | ${Object.keys(bundledSets).map((k) => `also in ${k}`).join(" | ")} | Note |
|---|---|---|${Object.keys(bundledSets).map(() => "---").join("|")}|---|
${dom.map((d) => `| ${d.name} | ${d.n} | **${d.inList} (${pct(d.inList, d.n)})** | ${Object.values(d.overlap).map((k) => `${k} (${pct(k, d.n)})`).join(" | ")} | ${d.note} |`).join("\n")}

- PhishDestroy (CC0, https://phishdestroy.io) and phishunt.io (CC0, https://phishunt.io) are not Hamyra
  sources. The "also in" columns show how much of each list Hamyra's bundled sources (CERT Polska,
  Phishing.Database, polkadot-js) already contain, and HaGeZi TIF for reference.${pu ? `
- phishunt's own data marks ${puGsb} of its ${pu.length} entries as flagged by Google Safe Browsing (phishunt's check, not ours).` : ""}
- Lists measure the domain layer only. Feeds of the day: ${["phishdestroy-list.json", "phishunt-feed.json"].filter((f) => fs.existsSync(path.join(DATA, f))).map((f) => `${f} (${fs.statSync(path.join(DATA, f)).mtime.toISOString().slice(0, 10)})`).join(", ")}.

## What this shows and what it does not

- Allowed claim: results on an independent, historical dataset (numbers above) and "independent validation ongoing".
- Not shown: protection on live pages in general, behaviour on user actions, or any claim of "100%"
  or "better than Chrome".

Data credit: PhreshPhish, T. Dalton et al., OpenText, 2025, CC BY 4.0 (https://huggingface.co/datasets/phreshphish/phreshphish), used only to test.
`;
fs.mkdirSync(path.join(here, "results"), { recursive: true });
// --tag fresh -> historical-<ver>-fresh.md / historical-fresh-latest.json (a second sample never overwrites the first)
const TAG = args.includes("--tag") ? args[args.indexOf("--tag") + 1].replace(/[^a-z0-9-]/gi, "") : "";
const outFile = path.join(here, "results", `historical-${manifest.version}${TAG ? "-" + TAG : ""}.md`);
fs.writeFileSync(outFile, md);
fs.writeFileSync(path.join(here, "results", `historical-${TAG ? TAG + "-" : ""}latest.json`), JSON.stringify(json, null, 1));
console.log(md);
fs.rmSync(tmp, { recursive: true, force: true });
