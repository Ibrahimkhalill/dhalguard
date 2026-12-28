// Hamyra Shield: real-site false-positive check in REAL Firefox (the add-on as built for Firefox).
// Same site selection as realworld.mjs (Tranco top or --longtail, plus Bangladesh official sites from
// our brand list), visited in the installed Firefox with a throwaway profile and the add-on loaded as
// a temporary add-on. Only well-ranked, unlisted legitimate sites are opened; no threat site.
// Firefox's own Safe Browsing is switched off so any warning seen is Hamyra's.
//   npm run build && node benchmark/realworld-firefox.mjs [--safe 200] [--longtail] [--firefox PATH]
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto"; import fs from "node:fs"; import path from "node:path";
import { fileURLToPath } from "node:url";
const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const cacheDir = path.resolve(extDir, "..", "..", "feeds", "cache");
const require = createRequire(import.meta.url);
const puppeteer = require("puppeteer-core");
const { BRANDS } = require("../src/shared/brands.js");
const args = process.argv.slice(2), opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const SAFE_N = Number(opt("--safe", 200)), LONGTAIL = args.includes("--longtail");
const FIREFOX = opt("--firefox", ["C:/Program Files/Mozilla Firefox/firefox.exe", "C:/Program Files (x86)/Mozilla Firefox/firefox.exe",
  "/usr/bin/firefox", "/Applications/Firefox.app/Contents/MacOS/firefox"].find((p) => fs.existsSync(p)));
if (!FIREFOX) { console.error("Firefox not found (--firefox PATH)"); process.exit(2); }
if (!fs.existsSync(path.join(extDir, "dist/firefox/manifest.json"))) { console.error("run npm run build first"); process.exit(2); }
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now(); const log = (m) => console.log(`[${Math.round((Date.now() - t0) / 1000)}s] ${m}`);
const hash = (s) => crypto.createHash("sha1").update(s).digest().readUInt32BE(0);
const pick = (arr, n, seed) => [...arr].sort((a, b) => hash(a + seed) - hash(b + seed)).slice(0, n);
const listed = new Set(fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").filter(Boolean));
const isListed = (h) => { for (let c = h; c; c = c.includes(".") ? c.slice(c.indexOf(".") + 1) : "") if (listed.has(c)) return true; return false; };

// ---- sites (same seeds as realworld.mjs, so the two browsers see the same candidates)
const tar = process.platform === "win32" ? path.join(process.env.SystemRoot || "C:/Windows", "System32", "tar.exe") : "bsdtar";
const csv = execFileSync(tar, ["-xOf", path.join(cacheDir, "tranco-top-1m.csv.zip")], { maxBuffer: 64 * 1024 * 1024 }).toString("utf8");
const rows = csv.split("\n").map((l) => l.split(",")).filter((x) => x[1]).map(([r, d]) => [Number(r), d.trim().toLowerCase()]);
let top;
if (LONGTAIL) {
  const nBd = Math.round(SAFE_N * 0.5);
  top = [...pick(rows.filter(([r, d]) => r > 1000 && /\.bd$/.test(d) && !isListed(d)).map(([, d]) => d), nBd * 2, "lt-bd"),
         ...pick(rows.filter(([r, d]) => r > 10000 && !isListed(d)).map(([, d]) => d), (SAFE_N - nBd) * 2, "lt-tail")];
} else top = rows.map(([, d]) => d).filter((d) => !isListed(d)).slice(0, SAFE_N * 2);
const bd = [...new Set(BRANDS.filter((b) => /bd|bangladesh/i.test(JSON.stringify(b)) || ["mfs", "bank", "telco"].includes(b.sector)).map((b) => (b.domains || [])[0]).filter(Boolean))];

// ---- Firefox + add-on
const UUID = "0d1e5a17-4a3b-4c2d-9e8f-5a6b7c8d9e0f";
const EXT = `moz-extension://${UUID}`;
async function launch() {
  const b = await puppeteer.launch({
    browser: "firefox", executablePath: FIREFOX, headless: true,
    extraPrefsFirefox: {
      "extensions.webextensions.uuids": JSON.stringify({ "shield@hamyra.invalid": UUID }),
      "extensions.originControls.grantByDefault": true,
      "browser.safebrowsing.malware.enabled": false, "browser.safebrowsing.phishing.enabled": false,
      "browser.download.useDownloadDir": false, "browser.download.always_ask_before_handling_new_types": true,
      "dom.disable_open_during_load": true,
    },
  });
  await b.installExtension(path.join(extDir, "dist/firefox"));
  await sleep(15000);   // the background installs the list as DNR rules
  return b;
}
let browser = await launch(), restarts = 0, relaunching = null;
const ver = await browser.version();
log(`Firefox ${ver} with Hamyra ${manifest.version}`);
async function newPage() {
  for (let i = 0; i < 3; i++) {
    if (relaunching) await relaunching;
    const b = browser;
    try { return await b.newPage(); } catch (e) {
      if (!b.connected && !relaunching) { restarts++; relaunching = (async () => { await b.close().catch(() => {}); browser = await launch(); })().finally(() => { relaunching = null; }); }
      await sleep(2000);
    }
  }
  throw new Error("could not open a tab");
}

const within = (pr, ms) => Promise.race([pr, new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), ms))]);
async function visit(u) {
  const r = { url: u };
  let p; try { p = await newPage(); } catch (e) { r.err = e.message; return r; }
  try {
    await within(p.goto(u, { waitUntil: "load", timeout: 25000 }), 30000).catch((e) => { r.err = String(e.message).split("\n")[0].slice(0, 100); });
    await sleep(3000);
    await within(p.evaluate(() => window.scrollBy(0, 2500)), 5000).catch(() => {});
    await sleep(1500);
    const st = await within(p.evaluate(() => ({ href: location.href, title: document.title, len: (document.body ? document.body.innerText : "").trim().length,
      alert: (document.querySelector("hamyra-shield-alert") || { getAttribute: () => null }).getAttribute("data-level"),
      // which rule fired (content.js names it on the warning element)
      why: ((h) => (h ? ["data-rule", "data-reason", "data-brand"].map((a) => h.getAttribute(a)).filter(Boolean).join(" ") : null))(document.querySelector("hamyra-shield-alert")) })), 8000).catch(() => ({}));
    Object.assign(r, st);
  } finally { await within(p.close(), 8000).catch(() => {}); }
  return r;
}
async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0, done = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); if (++done % 50 === 0) log(`  ${done}/${items.length}`); } }));
  return out;
}
const urls = [...bd.map((d) => `https://${d}/`), ...top.map((d) => `https://${d}/`)];
const res = await pool(urls, 4, visit);
await browser.close();

const verdict = (r) => ((r.href || "").startsWith(`${EXT}/src/blocked/`) ? "list" : r.alert ? `page-${r.alert}` : "none");
const loaded = res.filter((r) => !r.err && r.len > 50 && !(r.href || "").startsWith("about:"));
const used = [...loaded.filter((r) => bd.some((d) => r.url.includes(d))), ...loaded.filter((r) => !bd.some((d) => r.url.includes(d))).slice(0, SAFE_N)];
const fps = used.filter((r) => verdict(r) !== "none");
const n = used.length, k = fps.length;
const date = new Date().toISOString().slice(0, 10);
const md = `# Real sites in Firefox: Hamyra Shield ${manifest.version} (${date})

Firefox ${ver}, throwaway profile, Hamyra loaded as a temporary add-on (dist/firefox), Firefox's own
Safe Browsing off so any warning is Hamyra's. Sites: ${LONGTAIL ? "Tranco long tail (ranks above 10,000, half .bd)" : "Tranco top"}
plus ${bd.length} Bangladesh official sites from Hamyra's brand list, homepage only, scrolled once.

| | Count |
|---|---|
| Candidates tried | ${urls.length} |
| Visits that ended in an error (not counted) | ${res.filter((r) => r.err).length}; browser restarts: ${restarts} |
| Loaded with visible text | ${loaded.length} |
| Used (all BD official that loaded + ${SAFE_N} others) | ${n} |
| **False positives (any Hamyra warning or block)** | **${k}** (${n ? ((100 * k) / n).toFixed(2) : "–"}%${k === 0 && n ? `, rule of three: below ${(300 / n).toFixed(2)}%` : ""}) |

${fps.length ? fps.map((r) => `- ${r.url} → ${verdict(r)}${r.why ? ` [${r.why}]` : ""} (“${(r.title || "").slice(0, 60)}”)`).join("\n") : "No false positives."}
`;
fs.mkdirSync(path.join(here, "results"), { recursive: true });
fs.writeFileSync(path.join(here, "results", `realworld-firefox-${manifest.version}-${date}${LONGTAIL ? "-longtail" : ""}.md`), md);
console.log(md);
