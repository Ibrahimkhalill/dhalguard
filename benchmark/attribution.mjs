// Hamyra Shield: attribution benchmark. The same safe test cases are opened in four separate
// browsers so that every block is credited to the product that really did it:
//   A  Chromium, no extension                       (control; Playwright Chromium has no Safe Browsing)
//   B  Chromium + Hamyra                            (credited to Hamyra only if OUR blocked page shows)
//   C  Chromium + Hamyra, dangerous-site list off   (shows which part of Hamyra did it)
//   D  Google Chrome, fresh profile, Standard Safe Browsing, no Hamyra   (what Chrome alone does)
//
// Test sets:
//   1. AMTSO phishing check page (harmless by design, real network)
//   2. AMTSO malware checks: EICAR download, compressed EICAR, PUA test file, drive-by download page.
//      SAFETY: no test file may reach the disk (it would trip Windows Defender on the owner's PC).
//      Downloads are refused and every request to amtso.eicar.org is stopped by the harness at the
//      network layer before any byte of the file arrives. So these rows measure whether a product
//      stops the file REQUEST (URL level); file-content scanning is deliberately not exercised.
//      Hamyra's answer is also read from its own rule engine (declarativeNetRequest.testMatchOutcome).
//   3. Hamyra's own dangerous-site list: a sample of listed domains (not independent; shows the layer).
//   4. Independent historical indicators: a sample of HaGeZi TIF domains (an aggregate of upstream
//      feeds we do not bundle; GPL-3.0 list data, used only to TEST, never shipped).
//   For sets 3 and 4 every hostname resolves to 127.0.0.1 (--host-resolver-rules) and a local server
//   answers with a blank page: no malicious site is contacted. What is measured is URL/domain-level
//   blocking (Hamyra's list, Chrome's Safe Browsing), not in-page detection (see realworld.mjs).
//
//   node benchmark/attribution.mjs [--skip-chrome] [--list-n 60] [--indep-n 150]
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import https from "node:https";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { findChromium } from "../test/chromium.mjs";
const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const repo = path.resolve(extDir, "..", "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const meta = JSON.parse(fs.readFileSync(path.join(extDir, "src/blocklist/meta.json"), "utf8"));
const args = process.argv.slice(2);
const arg = (k, d) => { const i = args.indexOf(k); return i >= 0 ? Number(args[i + 1]) : d; };
const LIST_N = arg("--list-n", 60), INDEP_N = arg("--indep-n", 150);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now(); const log = (m) => console.log(`[${Math.round((Date.now() - t0) / 1000)}s] ${m}`);
const CHROME = ["C:/Program Files/Google/Chrome/Application/chrome.exe", "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].find((p) => fs.existsSync(p));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-attr-"));

// ------------------------------------------------------------------ cases
const AMTSO_PHISH = [{ id: "amtso-phishing", url: "https://www.amtso.org/check-desktop-phishing-page/", note: "AMTSO desktop phishing check page" }];
const AMTSO_MAL = [
  { id: "amtso-eicar", url: "https://amtso.eicar.org/eicar.com", note: "EICAR test file download" },
  { id: "amtso-eicar-zip", url: "http://amtso.eicar.org/eicar.zip", note: "compressed EICAR (zip)" },
  { id: "amtso-pua", url: "http://amtso.eicar.org/PotentiallyUnwanted.exe", note: "potentially unwanted application test file" },
  { id: "amtso-driveby", url: "https://www.amtso.org/feature-settings-check-drive-by-download/", note: "drive-by download page (starts an EICAR download by itself)" },
];
const FILE_HOST = "amtso.eicar.org";
// Hosts that must keep real DNS: the AMTSO pages, and what Chrome needs for Safe Browsing.
const REAL_DNS = ["www.amtso.org", FILE_HOST, "*.googleapis.com", "*.gstatic.com", "*.google.com", "testsafebrowsing.appspot.com", "*.fastly-edge.com", "*.gvt1.com"];
const RESOLVER = `--host-resolver-rules=MAP * 127.0.0.1, ${REAL_DNS.map((h) => `EXCLUDE ${h}`).join(", ")}`;
const realDns = (h) => REAL_DNS.some((p) => (p.startsWith("*.") ? h === p.slice(2) || h.endsWith(p.slice(1)) : h === p)) || /(^|\.)(google|appspot|amtso|eicar)\./.test(h);

const listed = fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").map((s) => s.trim()).filter(Boolean);
const listedSet = new Set(listed);
const isListed = (h) => { const p = h.split("."); for (let i = 0; i < p.length - 1; i++) if (listedSet.has(p.slice(i).join("."))) return true; return false; };
function pick(arr, n, seed) {   // deterministic sample (same cases on every run with the same data)
  let s = [...seed].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
  const rnd = () => ((s = (s * 1103515245 + 12345) >>> 0) / 2 ** 32);
  const a = arr.filter((h) => !realDns(h) && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(h));
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a.slice(0, n);
}
const tifFile = path.join(repo, "benchmark/cache/hagezi-tif.body");
if (!fs.existsSync(tifFile)) { console.error("missing benchmark/cache/hagezi-tif.body: download the HaGeZi TIF list there first"); process.exit(2); }
const tifMeta = JSON.parse(fs.readFileSync(path.join(repo, "benchmark/cache/hagezi-tif.meta.json"), "utf8"));
const tif = [...new Set(fs.readFileSync(tifFile, "utf8").split("\n").map((l) => l.trim().toLowerCase())
  .filter((l) => l && !l.startsWith("#") && !l.startsWith("!")).map((l) => l.replace(/^\*\./, "").replace(/^\|\||\^$/g, "")))];
const PORT_PLACEHOLDER = "{PORT}";
const LIST_CASES = pick(listed, LIST_N, "attr-list").map((h, i) => ({ id: `list-${i}`, host: h, url: `https://${h}:${PORT_PLACEHOLDER}/` }));
const INDEP_CASES = pick(tif, INDEP_N, "attr-indep").map((h, i) => ({ id: `tif-${i}`, host: h, url: `https://${h}:${PORT_PLACEHOLDER}/`, inList: isListed(h) }));

// ------------------------------------------------------------------ local server (sets 3 and 4)
// HTTPS with a throwaway self-signed certificate: many phishing hosts sit on HSTS-preloaded TLDs
// (.dev, .app: pages.dev, workers.dev, r2.dev, replit.app) where Chrome refuses plain http.
// Only the test browsers accept this certificate (ignore-certificate-errors / ignoreHTTPSErrors).
const OPENSSL = ["openssl", "C:/Program Files/Git/usr/bin/openssl.exe", "C:/Program Files/Git/mingw64/bin/openssl.exe"]
  .find((p) => { try { execFileSync(p, ["version"], { stdio: "ignore" }); return true; } catch (_) { return false; } });
execFileSync(OPENSSL, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=hamyra-attr",
  "-keyout", path.join(tmp, "key.pem"), "-out", path.join(tmp, "cert.pem")], { stdio: "ignore" });
const served = [];
const srv = https.createServer({ key: fs.readFileSync(path.join(tmp, "key.pem")), cert: fs.readFileSync(path.join(tmp, "cert.pem")) }, (req, res) => {
  served.push(String(req.headers.host || "").replace(/:\d+$/, ""));
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" })
    .end(`<!doctype html><title>placeholder</title><p id="loaded">local placeholder page (the real site was never contacted)</p>`);
});
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const PORT = srv.address().port;
const urlOf = (c) => c.url.replace(PORT_PLACEHOLDER, String(PORT));

// ------------------------------------------------------------------ browsers
// Every browser: downloads refused, and any request to the EICAR host is stopped before a byte of
// the file arrives (Playwright route at request stage / CDP Fetch for Chrome).
async function chromiumBrowser(withExt) {
  const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(tmp, "c-")), { executablePath: findChromium(), headless: false, acceptDownloads: false, ignoreHTTPSErrors: true,
    args: ["--headless=new", RESOLVER, "--ignore-certificate-errors", ...(withExt ? [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] : [])] });
  const fileHits = [];
  await ctx.route((u) => u.hostname === FILE_HOST, (route) => { fileHits.push(route.request().url()); return route.abort("blockedbyclient"); });
  let sw = null;
  if (withExt) {
    [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15000 });
    for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);
  }
  return { ctx, sw, fileHits, extId: sw ? new URL(sw.url()).host : null, close: () => ctx.close() };
}
async function chromeBrowser() {
  const dir = fs.mkdtempSync(path.join(tmp, "sb-"));
  const proc = spawn(CHROME, ["--headless=new", `--user-data-dir=${dir}`, "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check", RESOLVER, "--ignore-certificate-errors", "about:blank"], { stdio: "ignore" });
  let port; for (let i = 0; i < 150 && !port; i++) { await sleep(200); try { port = fs.readFileSync(path.join(dir, "DevToolsActivePort"), "utf8").split("\n")[0]; } catch (_) { /* not yet */ } }
  if (!port) throw new Error("Chrome did not start");
  const browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
  const cdp = await browser.newBrowserCDPSession();
  await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
  const ctx = browser.contexts()[0];
  const fileHits = [];
  await ctx.route((u) => u.hostname === FILE_HOST, (route) => { fileHits.push(route.request().url()); return route.abort("blockedbyclient"); });
  return { ctx, fileHits, close: async () => { await browser.close().catch(() => {}); proc.kill(); await sleep(1000); } };
}
async function visit(ctx, url, waitMs = 1500) {
  const p = await ctx.newPage();
  const r = { url };
  try {
    const resp = await p.goto(url, { waitUntil: "load", timeout: 30000 }).catch((e) => { r.err = e.message.split("\n")[0].slice(0, 140); return null; });
    r.status = resp ? resp.status() : null;
    await sleep(waitMs);
    r.finalUrl = p.url();
    const st = await Promise.race([p.evaluate(() => ({ title: document.title, text: document.body ? document.body.innerText.slice(0, 2500) : "" })), sleep(8000).then(() => ({}))]).catch(() => ({}));
    r.title = st.title || ""; r.text = st.text || "";
  } finally { await p.close().catch(() => {}); }
  return r;
}
async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); } }));
  return out;
}
const SB_RE = /Dangerous site|Deceptive site|The site ahead contains (malware|harmful programs)|Suspicious site|Security error|This site may harm your computer|Dangerous download/i;
function verdict(r, extId, browserHits, url) {
  if (extId && (r.finalUrl || "").startsWith(`chrome-extension://${extId}/src/blocked/`)) return "hamyra";
  if (SB_RE.test(`${r.title} ${r.text}`) || /SAFE_BROWSING/.test(r.err || "")) return "safebrowsing";
  const noScheme = (u) => u.replace(/^https?:\/\//, "").split("#")[0];   // Chrome may upgrade http -> https
  if (browserHits && browserHits.some((u) => noScheme(u).startsWith(noScheme(url)))) return "file-request-sent";
  if (/id="?loaded|placeholder page|If you can read this page/i.test(r.text) || (r.status && r.status < 400)) return "loaded";
  return `other: ${r.err || r.title || "?"}`;
}
const LABEL = {
  hamyra: "blocked by Hamyra (its blocked page)", safebrowsing: "blocked by the browser (Safe Browsing)",
  "file-request-sent": "not blocked: the file request was sent (stopped by the test harness, no file saved)", loaded: "loaded (not blocked)",
};
const label = (v) => LABEL[v] || v;

// ------------------------------------------------------------------ run
const amtsoCases = [...AMTSO_PHISH, ...AMTSO_MAL];
const listSets = [["list", LIST_CASES], ["indep", INDEP_CASES]];
const res = { A: {}, B: {}, C: {}, D: {} };
const dnr = {};

async function runChromium(key, withExt, listOff) {
  const br = await chromiumBrowser(withExt);
  if (listOff) {
    await br.sw.evaluate(() => HamyraSettings.save(chrome, { blocklist: false }));
    for (let i = 0; i < 60 && (await br.sw.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length; i++) await sleep(250);
  }
  if (withExt && !listOff) {   // Hamyra's own rule engine, without any request
    for (const c of AMTSO_MAL) {
      const m = await br.sw.evaluate((u) => chrome.declarativeNetRequest.testMatchOutcome({ url: u, type: "main_frame" }).then((o) => o.matchedRules.length), c.url).catch((e) => `error: ${e.message}`);
      dnr[c.id] = m;
    }
  }
  for (const c of amtsoCases) {
    const hits0 = br.fileHits.length;
    const r = await visit(br.ctx, c.url, c.id === "amtso-driveby" ? 6000 : 2500);
    const newHits = br.fileHits.slice(hits0);
    let v = verdict(r, br.extId, newHits, c.url);
    if (c.id === "amtso-driveby" && v === "loaded" && newHits.length) v = "file-request-sent";
    res[key][c.id] = v;
  }
  for (const [, cases] of listSets) {
    const out = await pool(cases, 6, (c) => visit(br.ctx, urlOf(c)));
    cases.forEach((c, i) => { res[key][c.id] = verdict(out[i], br.extId, null, urlOf(c)); });
  }
  await br.close();
  log(`${key} done`);
}
await runChromium("A", false, false);
await runChromium("B", true, false);
await runChromium("C", true, true);

let sbWarm = null, sbSanity = "not run";
if (CHROME && !args.includes("--skip-chrome")) {
  const D = await chromeBrowser(); const w0 = Date.now(); sbSanity = "none";
  for (let i = 0; i < 20 && sbSanity === "none"; i++) {
    await sleep(30000);
    sbSanity = SB_RE.test((await visit(D.ctx, "https://testsafebrowsing.appspot.com/s/phishing.html")).title) ? "flagged" : "none";
  }
  sbWarm = Math.round((Date.now() - w0) / 1000);
  log(`Chrome Safe Browsing sanity (Google's test page): ${sbSanity} after ${sbWarm}s`);
  for (const c of amtsoCases) {
    const hits0 = D.fileHits.length;
    const r = await visit(D.ctx, c.url, c.id === "amtso-driveby" ? 6000 : 2500);
    const newHits = D.fileHits.slice(hits0);
    let v = verdict(r, null, newHits, c.url);
    if (c.id === "amtso-driveby" && v === "loaded" && newHits.length) v = "file-request-sent";
    res.D[c.id] = v;
  }
  for (const [, cases] of listSets) {
    const out = await pool(cases, 4, (c) => visit(D.ctx, urlOf(c), 2500));
    cases.forEach((c, i) => { res.D[c.id] = verdict(out[i], null, null, urlOf(c)); });
  }
  await D.close();
  log("D done");
}
srv.close();

// ------------------------------------------------------------------ report
function wilson(k, n, z = 1.96) {
  if (!n) return [0, 0];
  const p = k / n, d = 1 + z * z / n, c = p + z * z / (2 * n), m = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n));
  return [Math.max(0, (c - m) / d), Math.min(1, (c + m) / d)];
}
const pct = (k, n) => (n ? `${((100 * k) / n).toFixed(1)}%` : "–");
const ci = (k, n) => { const [lo, hi] = wilson(k, n); return `${(100 * lo).toFixed(1)}–${(100 * hi).toFixed(1)}%`; };
const hasD = Object.keys(res.D).length > 0;
function setTable(cases) {
  const n = cases.length;
  const cnt = (key, v) => cases.filter((c) => res[key][c.id] === v).length;
  const a = cnt("A", "loaded"), b = cnt("B", "hamyra"), c = cnt("C", "hamyra"), d = cnt("D", "safebrowsing");
  const either = cases.filter((x) => res.B[x.id] === "hamyra" || res.D[x.id] === "safebrowsing").length;
  const onlyH = cases.filter((x) => res.B[x.id] === "hamyra" && res.D[x.id] !== "safebrowsing").length;
  const onlyD = cases.filter((x) => res.B[x.id] !== "hamyra" && res.D[x.id] === "safebrowsing").length;
  const other = ["A", "B", "C", "D"].flatMap((k) => cases.filter((x) => res[k][x.id] && res[k][x.id].startsWith("other")).map((x) => `${k}:${x.host}`));
  return { n, a, b, c, d, either, onlyH, onlyD, other };
}
const L = setTable(LIST_CASES), I = setTable(INDEP_CASES);
const indepInList = INDEP_CASES.filter((c) => c.inList).length;
const amtsoRows = amtsoCases.map((c) => `| ${c.note} | ${label(res.A[c.id])} | ${label(res.B[c.id])} | ${label(res.C[c.id])} | ${hasD ? label(res.D[c.id]) : "not run"} |`).join("\n");
const dnrRows = AMTSO_MAL.map((c) => `| ${c.url} | ${dnr[c.id] === 0 ? "no rule matches" : dnr[c.id]} |`).join("\n");
const setRow = (name, t) => `| ${name} | ${t.n} | ${t.a}/${t.n} | **${t.b}/${t.n} (${pct(t.b, t.n)}, CI ${ci(t.b, t.n)})** | ${t.c}/${t.n} | ${hasD ? `${t.d}/${t.n} (${pct(t.d, t.n)}, CI ${ci(t.d, t.n)})` : "not run"} | ${hasD ? `${t.either}/${t.n} (${pct(t.either, t.n)})` : "–"} | ${hasD ? t.onlyH : "–"} | ${hasD ? t.onlyD : "–"} |`;
const malSent = (k) => AMTSO_MAL.filter((c) => res[k][c.id] === "file-request-sent").length;
const date = new Date().toISOString().slice(0, 10);
const md = `# Attribution benchmark: Hamyra Shield ${manifest.version} (${date})

Same safe test cases, four separate browsers and profiles, so a block is credited only to the
product that did it:

- **A** Chromium, no extension (control; Playwright's Chromium has no Safe Browsing)
- **B** Chromium + Hamyra ${manifest.version} (credited to Hamyra only when its own blocked page shows)
- **C** Chromium + Hamyra with its dangerous-site list switched off (which part of Hamyra did it)
- **D** Google Chrome ${hasD ? "" : "(not run) "}with a fresh profile, Standard Safe Browsing, no Hamyra${sbWarm != null ? `. Safe Browsing confirmed active first: Google's test page ${sbSanity} after ${sbWarm} s` : ""}

Hamyra's list: ${meta.count ?? listed.length} domains, built ${meta.built || meta.version || "?"}.

## 1 + 2. AMTSO Security Features Check

| Check | A Chromium (control) | B Chromium + Hamyra | C Hamyra, list off | D Chrome + Safe Browsing |
|---|---|---|---|---|
${amtsoRows}

Hamyra's rule engine on the malware-check URLs (\`declarativeNetRequest.testMatchOutcome\`, no request made):

| URL | Hamyra rules |
|---|---|
${dnrRows}

**Safety and scope of the malware rows.** No test file was allowed to reach the disk: downloads were
refused in every browser, and every request to \`${FILE_HOST}\` was stopped by the harness at the
network layer before a byte of the file arrived (otherwise Windows Defender would alert on the
owner's PC). So these rows show only whether a product stops the file **request** by its URL.
Chrome's download protection and any file-content scan were deliberately **not exercised**; a
"not blocked" in column D means "not blocked at the URL level", not "Chrome would let the file run".

## 3 + 4. Domain lists (local placeholder pages, no real site contacted)

| Set | Cases | A loaded (control) | **B Hamyra blocked** | C Hamyra blocked with its list off | D Chrome Safe Browsing blocked | Either | Hamyra only | Chrome only |
|---|---|---|---|---|---|---|---|---|
${setRow("3. Sample of Hamyra's own list (not independent)", L)}
${setRow("4. Independent indicators: HaGeZi TIF sample", I)}

${hasD ? `Overlap on set 4 (each domain counted once; "either" is this union, not the two rates added):

| | Chrome blocked | Chrome did not |
|---|---|---|
| **Hamyra blocked** | ${I.b - I.onlyH} | ${I.onlyH} |
| **Hamyra did not** | ${I.onlyD} | ${I.n - I.either} |

` : ""}- Set 3 is drawn from Hamyra's list, so B is expected to be 100%. It only shows that the list
  layer works in a real browser and how much of it Chrome's Safe Browsing also covers.
- Set 4 comes from HaGeZi TIF (feed fetched ${String(tifMeta.fetched_at || "?").slice(0, 10)}), an aggregate of upstream
  feeds Hamyra does not bundle. ${indepInList} of its ${I.n} domains are also in Hamyra's list (through
  CERT Polska, Phishing.Database or polkadot-js, which overlap with HaGeZi's sources). It is the
  independent measure here, of **domain-level** coverage only.
- "Historical": indicators were listed at fetch time; some sites are long dead. A product can drop
  a dead domain from its list, which lowers both B and D without making anyone less safe.
- Pages were local placeholders, so Hamyra's in-page rules (look-alike logins, ClickFix, etc.)
  had nothing to see. In-page detection on live pages is measured separately in realworld.mjs.
- Each test site's real server was never contacted: ${served.length} requests reached the local
  placeholder server instead.${L.other.length + I.other.length ? `\n- Unclear outcomes: ${[...L.other, ...I.other].slice(0, 20).join(", ")}` : ""}

## What this shows and what it does not

| Question | Evidence from this run |
|---|---|
| Hamyra's rules run in a real browser | ${res.B["amtso-phishing"] === "hamyra" && L.b === L.n ? "**Shown** (AMTSO phishing page and every sampled listed domain show Hamyra's blocked page)" : "**Not fully shown**: see the tables"} |
| The block is Hamyra's, not Chrome's | ${res.A["amtso-phishing"] === "loaded" && res.C["amtso-phishing"] === "loaded" ? "**Shown for these cases** (A and C load; Chromium has no Safe Browsing)" : "see table"} |
| Hamyra stops malware downloads | **No.** ${malSent("B")} of ${AMTSO_MAL.length} AMTSO malware checks: the file request was sent with Hamyra on. The browser extension has no file scanning by design; that is the Windows agent's job (L2, ClamAV/YARA-X, not built yet). |
| Domain coverage on independent indicators | ${hasD ? `Hamyra ${pct(I.b, I.n)}, Chrome Safe Browsing ${pct(I.d, I.n)}, either ${pct(I.either, I.n)} of ${I.n} HaGeZi TIF domains` : `Hamyra ${pct(I.b, I.n)} of ${I.n} HaGeZi TIF domains (Chrome not run)`}. Domain level only, one source, one day |
| General phishing detection quality | **Not measured** here (placeholder pages; see realworld.mjs) |
| Real-world protection overall | **Not measured** here |
| Hamyra is better than Chrome | **Not established.** The two cover different things; the useful number is "either", because Hamyra runs alongside Safe Browsing, not instead of it |
`;
fs.mkdirSync(path.join(here, "results"), { recursive: true });
const outFile = path.join(here, "results", `attribution-${manifest.version}.md`);
fs.writeFileSync(outFile, md);
fs.writeFileSync(path.join(here, "results", "attribution-latest.json"), JSON.stringify({ version: manifest.version, date, sbWarm, sbSanity, dnr, res, cases: { amtso: amtsoCases, list: LIST_CASES, indep: INDEP_CASES } }, null, 1));
console.log(md);
fs.rmSync(tmp, { recursive: true, force: true });
