// Feature extraction for the on-device model (ML1), run with the extension's OWN code.
//
// Reads PhreshPhish rows (JSON lines from benchmark/phreshphish_sample.py) and, for each stored page,
// parses the HTML with DOMParser inside headless Chromium (no page script runs, nothing is fetched),
// then calls src/shared/features.js summarize() + vector() exactly as content.js does on a live page.
// Writes one JSON line per page: {sha, label, target, host, asks, idx, val}. Feature vectors only:
// no HTML is written to disk.
//
//   python -I benchmark/phreshphish_sample.py --phish 99999 --benign 99999 train-*.parquet \
//     | node benchmark/ml/extract.mjs --out feats.jsonl
//
// Limits: a live page is summarized after its scripts ran; a stored page is the HTML as captured.
// Pages built entirely by script look emptier here than in the browser.
import { createRequire } from "node:module";
import fs from "node:fs"; import path from "node:path"; import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { findChromium } from "../../test/chromium.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const ext = path.resolve(here, "..", "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const args = process.argv.slice(2);
const opt = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const OUT = opt("--out", "feats.jsonl");
const POOL = Number(opt("--pool", 4));

const libs = ["src/shared/psl-data.js", "src/shared/psl.js", "src/shared/detect.js", "src/shared/features.js"]
  .map((f) => fs.readFileSync(path.join(ext, f), "utf8")).join("\n;\n");

const browser = await chromium.launch({ executablePath: findChromium(), headless: true, args: ["--disable-gpu"] });
const ctx = await browser.newContext({ javaScriptEnabled: true, offline: true });
await ctx.route("**/*", (r) => r.abort());
const pages = [];
for (let i = 0; i < POOL; i++) {
  const p = await ctx.newPage();
  await p.setContent("<!doctype html><title>x</title>");
  await p.addScriptTag({ content: libs });
  pages.push(p);
}
const extractIn = (p, html, url) => p.evaluate(([html, url]) => {
  const doc = new DOMParser().parseFromString(html, "text/html");
  const F = globalThis.HamyraFeatures, D = globalThis.HamyraDetect;
  const s = F.summarize(doc, url);
  const v = F.vector(s, D.registrableDomain);
  return { asks: F.asksSecret(s), idx: v.idx, val: v.val.map((x) => Math.round(x * 1e4) / 1e4) };
}, [html, url]);

const out = fs.createWriteStream(OUT);
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let n = 0, errs = 0; const t0 = Date.now();
const queue = [];
async function worker(p) {
  for (;;) {
    const row = queue.shift();
    if (!row) { if (done) return; await new Promise((r) => setTimeout(r, 20)); continue; }
    try {
      const f = await extractIn(p, row.html, row.url);
      let host = ""; try { host = new URL(row.url).hostname; } catch (_) { /* bad url */ }
      out.write(JSON.stringify({ sha: row.sha, label: row.label, target: row.target, date: row.date, host, ...f }) + "\n");
    } catch (e) { errs++; }
    if (++n % 1000 === 0) console.error(`[${Math.round((Date.now() - t0) / 1000)}s] ${n} pages, ${errs} errors`);
  }
}
let done = false;
const workers = pages.map(worker);
for await (const line of rl) {
  if (!line.trim()) continue;
  queue.push(JSON.parse(line));
  while (queue.length > 200) await new Promise((r) => setTimeout(r, 10));
}
done = true;
await Promise.all(workers);
out.end();
await browser.close();
console.error(`done: ${n} pages, ${errs} errors -> ${OUT}`);
