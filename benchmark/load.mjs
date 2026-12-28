// Hamyra Shield: performance under browsing load (P1).
// Same Chromium build, two fresh profiles (with / without the extension), started by us and driven
// over CDP so the browser's own process list is readable (SystemInfo.getProcessInfo).
// Each round opens BATCH real sites at once in new tabs (a busy user), waits for all to load, and
// records: wall time of the batch, each page's loadEventEnd, total browser CPU seconds, and the
// total working-set memory of every browser process. Rounds alternate which browser goes first.
// Also measures the search-badge lookup (the 511k-domain set is built on first use): time and memory.
// Real sites only (Tranco top, not on our list, checked alive from Node first); nothing is clicked.
//   node benchmark/load.mjs [--sites 24] [--batch 8] [--rounds 3]
import { createRequire } from "node:module";
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";
const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const args = process.argv.slice(2), opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? Number(args[i + 1]) : d; };
const SITES = opt("--sites", 24), BATCH = opt("--batch", 8), ROUNDS = opt("--rounds", 3);
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now(); const log = (m) => console.log(`[${Math.round((Date.now() - t0) / 1000)}s] ${m}`);
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s.length ? (s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2) : null; };
const quant = (xs, q) => { const s = [...xs].sort((a, b) => a - b); return s.length ? s[Math.min(s.length - 1, Math.floor(q * s.length))] : null; };
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0 Safari/537.36";

// ---- sites: Tranco top, not listed, alive (HTTP GET from Node, like curl)
const listed = new Set(fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").filter(Boolean));
const tar = process.platform === "win32" ? path.join(process.env.SystemRoot || "C:/Windows", "System32", "tar.exe") : "bsdtar";
const csv = execFileSync(tar, ["-xOf", path.resolve(extDir, "benchmark/cache/tranco-top-1m.csv.zip")], { maxBuffer: 64 << 20 }).toString();
const cand = csv.split("\n").slice(0, 400).map((l) => (l.split(",")[1] || "").trim()).filter((d) => d && !listed.has(d));
const sites = [];
await Promise.all(Array.from({ length: 12 }, async () => {
  while (cand.length && sites.length < SITES) {
    const d = cand.shift();
    try { const c = new AbortController(); setTimeout(() => c.abort(), 8000);
      const r = await fetch(`https://${d}/`, { signal: c.signal, headers: { "user-agent": UA } }); const b = await r.text();
      if (r.status < 400 && b.length > 2000 && /<html/i.test(b) && sites.length < SITES) sites.push(`https://${d}/`); } catch (_) { /* skip */ }
  }
}));
log(`${sites.length} live sites`);

// ---- browsers
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-load-"));
async function start(withExt) {
  const dir = fs.mkdtempSync(path.join(tmp, withExt ? "ext-" : "plain-"));
  const proc = spawn(findChromium(), ["--headless=new", `--user-data-dir=${dir}`, "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check",
    `--user-agent=${UA}`, ...(withExt ? [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] : []), "about:blank"], { stdio: "ignore" });
  let port; for (let i = 0; i < 150 && !port; i++) { await sleep(200); try { port = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch (_) { /* not yet */ } }
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const cdp = await browser.newBrowserCDPSession();
  await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
  const ctx = browser.contexts()[0];
  let sw = null;
  if (withExt) {
    for (let i = 0; i < 60 && !sw; i++) { sw = ctx.serviceWorkers().find((w) => /^chrome-extension:\/\/[a-p]{32}\/src\/background\.js$/.test(w.url())); if (!sw) await sleep(250); }
    for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
  }
  const procs = async () => (await cdp.send("SystemInfo.getProcessInfo")).processInfo;
  return { ctx, sw, procs, pid: proc.pid, close: async () => { await browser.close().catch(() => {}); proc.kill(); await sleep(800); } };
}
// working set (MB) of the given PIDs, from the OS
function memMB(pids) {
  if (process.platform !== "win32") return null;
  const out = execFileSync("powershell", ["-NoProfile", "-Command", `(Get-Process -Id ${pids.join(",")} -ErrorAction SilentlyContinue | Measure-Object WorkingSet64 -Sum).Sum`]).toString().trim();
  return Math.round(Number(out) / 1048576);
}
const cpuSec = (ps) => ps.reduce((a, p) => a + p.cpuTime, 0);
async function batch(B, urls) {
  const c0 = cpuSec(await B.procs()), w0 = Date.now();
  const loads = await Promise.all(urls.map(async (u) => {
    const p = await B.ctx.newPage();
    try { await p.goto(u, { waitUntil: "load", timeout: 30000 }); await sleep(1500);
      return await p.evaluate(() => (performance.getEntriesByType("navigation")[0] || {}).loadEventEnd || null); }
    catch (_) { return null; } finally { /* keep the tab open until the batch ends: real load */ }
  }));
  const wall = Date.now() - w0;
  const ps = await B.procs();
  const mem = memMB([B.pid, ...ps.map((p) => p.id)]);
  const cpu = cpuSec(ps) - c0;
  for (const p of B.ctx.pages()) if (p.url() !== "about:blank") await p.close().catch(() => {});
  return { wall, cpu, mem, loads: loads.filter((x) => x > 0) };
}

const E = await start(true), P = await start(false);
// warm both caches once
for (let i = 0; i < sites.length; i += BATCH) { await batch(E, sites.slice(i, i + BATCH)); await batch(P, sites.slice(i, i + BATCH)); }
const res = { ext: [], plain: [] };
for (let r = 0; r < ROUNDS; r++) {
  for (let i = 0; i < sites.length; i += BATCH) {
    const urls = sites.slice(i, i + BATCH);
    const order = (r + i / BATCH) % 2 ? [[E, "ext"], [P, "plain"]] : [[P, "plain"], [E, "ext"]];
    for (const [B, tag] of order) res[tag].push(await batch(B, urls));
  }
  log(`round ${r + 1}/${ROUNDS} done`);
}
// search-badge lookup cost: first call builds the 511k set, the next one reuses it
const extPids = async () => [E.pid, ...(await E.procs()).map((p) => p.id)];
const m0 = memMB(await extPids());
const l1 = await E.sw.evaluate(async () => { const t = performance.now(); await HamyraBlocklist.lookupHosts(chrome, ["example.com", "www.wikipedia.org"]); return performance.now() - t; });
const l2 = await E.sw.evaluate(async () => { const t = performance.now(); await HamyraBlocklist.lookupHosts(chrome, Array.from({ length: 60 }, (_, i) => `site${i}.example.com`)); return performance.now() - t; });
const m1 = memMB(await extPids());
await E.close(); await P.close(); fs.rmSync(tmp, { recursive: true, force: true });

const sum = (tag) => { const b = res[tag]; const loads = b.flatMap((x) => x.loads);
  return { batches: b.length, wallMedian: median(b.map((x) => x.wall)), loadMedian: Math.round(median(loads)), loadP90: Math.round(quant(loads, 0.9)),
           cpuMedian: Math.round(median(b.map((x) => x.cpu)) * 100) / 100, memMedian: median(b.map((x) => x.mem)) }; };
const S = { ext: sum("ext"), plain: sum("plain") };
const d = (k) => S.ext[k] - S.plain[k], pc = (k) => Math.round((100 * d(k)) / S.plain[k]);
const md = `# Performance under browsing load: ${manifest.version} (${new Date().toISOString().slice(0, 10)})

${sites.length} real sites (Tranco top, not on our list), opened ${BATCH} at a time in new tabs, ${ROUNDS} timed rounds after a warm-up,
same Chromium build, alternating which browser goes first. Home network; numbers are noisy, compare the medians.

| Metric (median) | Without extension | With Hamyra ${manifest.version} | Difference |
|---|---|---|---|
| Time for a batch of ${BATCH} tabs to load | ${S.plain.wallMedian} ms | ${S.ext.wallMedian} ms | ${d("wallMedian")} ms (${pc("wallMedian")}%) |
| Page load (loadEventEnd), median | ${S.plain.loadMedian} ms | ${S.ext.loadMedian} ms | ${d("loadMedian")} ms (${pc("loadMedian")}%) |
| Page load, 90th percentile | ${S.plain.loadP90} ms | ${S.ext.loadP90} ms | ${d("loadP90")} ms (${pc("loadP90")}%) |
| Browser CPU time per batch (all processes) | ${S.plain.cpuMedian} s | ${S.ext.cpuMedian} s | ${Math.round(d("cpuMedian") * 100) / 100} s (${pc("cpuMedian")}%) |
| Memory, all browser processes, ${BATCH} tabs open | ${S.plain.memMedian} MB | ${S.ext.memMedian} MB | ${d("memMedian")} MB (${pc("memMedian")}%) |

Search-result badges: the first lookup builds the 511k-domain set in the background worker in ${Math.round(l1)} ms;
a lookup of 60 result hosts afterwards takes ${Math.round(l2 * 10) / 10} ms. Browser memory went from ${m0} MB to ${m1} MB (${m1 - m0} MB) while
the set is held; it is dropped after 2 idle minutes. Only search result pages trigger it.
`;
fs.writeFileSync(path.join(here, "results", `load-${manifest.version}.md`), md);
console.log(md);
