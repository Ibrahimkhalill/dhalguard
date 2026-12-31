// DhalGuard: runtime test in REAL Firefox (not a simulation).
// Loads dist/firefox as a temporary add-on into the installed Firefox through WebDriver BiDi
// (puppeteer-core), with a throwaway profile (the user's own Firefox profile is never touched).
// Every hostname resolves to 127.0.0.1 (network.dns.forceResolve) and a local HTTPS server serves
// the same synthetic pages as the Chromium benchmark, so nothing real is visited.
//   npm run build && node test/firefox-e2e.mjs [--firefox PATH]
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import https from "node:https";
import { fileURLToPath } from "node:url";
import { buildCorpus, blocklistCases } from "../benchmark/corpus.mjs";
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const require = createRequire(import.meta.url);
const puppeteer = require("puppeteer-core");
const args = process.argv.slice(2), opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const FIREFOX = opt("--firefox", ["C:/Program Files/Mozilla Firefox/firefox.exe", "C:/Program Files (x86)/Mozilla Firefox/firefox.exe",
  "/usr/bin/firefox", "/Applications/Firefox.app/Contents/MacOS/firefox"].find((p) => fs.existsSync(p)));
if (!FIREFOX) { console.error("Firefox not found (--firefox PATH)"); process.exit(2); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  — ${detail}` : ""}`); };

// ---- local HTTPS server with the benchmark's synthetic pages
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-ff-"));
const OPENSSL = ["openssl", "C:/Program Files/Git/usr/bin/openssl.exe", "C:/Program Files/Git/mingw64/bin/openssl.exe"]
  .find((p) => { try { execFileSync(p, ["version"], { stdio: "ignore" }); return true; } catch (_) { return false; } });
execFileSync(OPENSSL, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=hamyra-ff",
  "-keyout", path.join(tmp, "key.pem"), "-out", path.join(tmp, "cert.pem")], { stdio: "ignore" });
const listedAll = fs.readFileSync(path.join(root, "src/blocklist/domains.txt"), "utf8").split(/\r?\n/).filter((d) => d && d.split(".").length <= 3);
const listed = listedAll.filter((_, i) => i % 9973 === 0).slice(0, 48);
const cases = [...buildCorpus(), ...blocklistCases(listed, ["www.random-blog.dev"])];
const byId = new Map(cases.map((c) => [c.id, c]));
let PORT;
const served = [];   // every host that reached this server: a blocked site must never appear here
const srv = https.createServer({ key: fs.readFileSync(path.join(tmp, "key.pem")), cert: fs.readFileSync(path.join(tmp, "cert.pem")) }, (req, res) => {
  served.push(String(req.headers.host || "").replace(/:\d+$/, "").toLowerCase() + req.url);
  if (req.url === "/fixture/wallet-drainer.html") {   // harmless fake-provider page (test/fixtures)
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(fs.readFileSync(path.join(here, "fixtures/wallet-drainer.html")));
    return;
  }
  const m = /^\/case\/([\w.-]+)/.exec(req.url), c = m && byId.get(m[1]);
  if (c && c.redirectTo) { const to = new URL(c.redirectTo); to.port = String(PORT); res.writeHead(302, { location: to.href }).end(); return; }
  const body = c ? c.html.replace(/https:\/\/([a-z0-9.-]+\.[a-z]{2,})(?=[/"'?])/g, (s, h) => c.navHosts?.includes(h) || c.frameHost === h ? `${s}:${PORT}` : s)
    : `<!doctype html><title>fixture</title><p id="loaded">fixture page</p>`;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }).end(body);
});
await new Promise((r) => srv.listen(0, "127.0.0.1", r)); PORT = srv.address().port;
async function nav(u) {
  await page.goto("about:blank").catch(() => {});
  await page.evaluate((x) => { location.href = x; }, u).catch(() => {});
  let cur = ""; for (let i = 0; i < 40; i++) { await sleep(150); cur = await page.evaluate(() => location.href).catch(() => cur); if (cur && cur !== "about:blank" && !cur.startsWith(u.slice(0, 20)) || i > 25) break; }
  return { url: cur || page.url(), title: await page.title().catch(() => "") };
}
const url = (c) => `https://${c.host}:${PORT}/case/${c.id}`;

// ---- Firefox with the add-on
const UUID = "0d1e5a17-4a3b-4c2d-9e8f-5a6b7c8d9e0f";
const EXT = `moz-extension://${UUID}`;
const browser = await puppeteer.launch({
  browser: "firefox", executablePath: FIREFOX, headless: true, acceptInsecureCerts: true,
  // lets the test read and screenshot our own moz-extension:// pages (blocked page); throwaway profile only
  env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
  extraPrefsFirefox: {
    "network.dns.forceResolve": "127.0.0.1",            // every hostname -> this machine
    "network.trr.mode": 5,
    "extensions.webextensions.uuids": JSON.stringify({ "shield@hamyra.invalid": UUID }),   // fixed moz-extension:// origin                               // no DNS-over-HTTPS
    "extensions.originControls.grantByDefault": true,    // MV3 host access granted at install, as a store install asks
    "browser.safebrowsing.malware.enabled": false, "browser.safebrowsing.phishing.enabled": false,  // so only Hamyra can block
  },
});
const ver = await browser.version();
const extId = await browser.installExtension(path.join(root, "dist/firefox"));
const page = await browser.newPage();
check("Add-on installs in real Firefox", !!extId, ver);
// the background installs the 511k-domain list as DNR rules; read the count from an extension page
await sleep(Math.max(0, 15000));   // give the background time to install the list (count not readable from BiDi)
async function alertLevel() {
  for (let i = 0; i < 30; i++) {
    await sleep(100);
    const lv = await page.evaluate(() => { const h = document.querySelector("hamyra-shield-alert"); return h ? h.getAttribute("data-level") || "shown" : null; }).catch(() => null);
    if (lv) return lv;
  }
  return "none";
}
async function runPage(id, expect) {
  const c = byId.get(id);
  if (!c) { check(id, false, "case missing"); return; }
  await page.goto(url(c), { waitUntil: "load" }).catch(() => {});
  if (c.action?.click) { await sleep(300); await page.click(c.action.click).catch(() => {}); }
  if (c.action?.fill) { await sleep(300); await page.type(c.action.fill, c.action.text).catch(() => {}); await page.evaluate(() => document.activeElement && document.activeElement.blur()).catch(() => {}); }
  const lv = await alertLevel();
  const ok = expect === "none" ? lv === "none" : expect === "detect" ? lv !== "none" : lv === expect;
  check(`${id} (${c.note || c.label}) -> ${expect}`, ok, `got ${lv}`);
}
// in-page rules: one or more of each kind, plus safe pages
for (const [id, ex] of [
  ["cf-cf-steps-en-0", "block"], ["ph-kw-bkash", "block"], ["ph-typo-nagod", "block"], ["ph-r2-nagad-bn", "block"], ["ph-seed-textarea", "block"],
  ["ph-idp-ms", "block"], ["ph-bitb-google", "block"], ["ph-scare-call", "block"], ["ph-copy-pl-bank", "block"], ["ph-copy-plain-com", "warn"],
  ["sc-invest-ai", "block"], ["sc-shop-watch", "warn"], ["sk-fetch", "block"], ["sk-image", "block"],
  ["ok-official-bkash", "none"], ["ok-sk-stripe", "none"], ["ok-sk-own-site", "none"], ["ok-sc-news-ai-scam", "none"], ["ok-sc-shop-delivery-fee", "none"],
]) await runPage(id, ex);

// dangerous-site list (declarativeNetRequest) -> our blocked page, before the site loads
for (const id of ["dnr-https-0", "dnr-sub-0", "dnr-redirect-0"]) {
  const c = byId.get(id);
  const target = new URL(c.redirectTo || url(c)).hostname;
  served.length = 0; await nav(url(c)); await sleep(500);
  const reached = served.some((s) => s.startsWith(target));
  const at = await page.evaluate(() => [location.href, document.title, (document.getElementById("host") || {}).textContent || ""]).catch(() => ["?", "", ""]);
  check(`${id} (${c.note}) -> never loaded, our blocked page shown`, !reached && at[0].startsWith(`${EXT}/src/blocked/blocked.html`),
    reached ? `site was loaded: ${served.join(" ")}` : `0 requests reached ${target}; "${at[1]}" shows host "${at[2]}"`);
}
{ const c = byId.get("dnr-allow-0"); await page.goto(url(c)).catch(() => {}); await sleep(500);
  check("unlisted site loads normally", (await page.$("#loaded")) !== null, page.url().slice(0, 80)); }
// AMTSO test-URL rule (navigation is mapped to the local server; the rule matches the path only)
{ served.length = 0; await nav(`https://www.amtso.org:${PORT}/check-desktop-phishing-page/`); await sleep(500);
  const at = await page.evaluate(() => location.href).catch(() => "?");
  check("AMTSO phishing test URL -> our blocked page", !served.some((s) => s.includes("check-desktop-phishing-page")) && at.startsWith(`${EXT}/src/blocked/`), served.join(" ") || "0 requests"); }
// search result badges
{ const c = byId.get("search-badges"); await page.goto(url(c), { waitUntil: "load" }).catch(() => {});
  let n = 0; for (let i = 0; i < 40 && n < 3; i++) { await sleep(100); n = await page.evaluate(() => document.querySelectorAll("[data-hamyra-badge]").length).catch(() => 0); }
  const kinds = await page.evaluate(() => [...document.querySelectorAll("[data-hamyra-badge]")].map((b) => b.getAttribute("data-hamyra-badge")).sort().join(",")).catch(() => "");
  check("search badges (2 dangerous, 1 official)", kinds === "danger,danger,official", kinds || "none"); }
// R16 wallet drainer: fake EIP-1193 provider on the page; the request must wait for the user
{ await page.goto(`https://claim-airdrop.example:${PORT}/fixture/wallet-drainer.html`, { waitUntil: "load" }).catch(() => {});
  await sleep(800);
  await page.click("#approve").catch(() => {});
  const lv = await alertLevel();
  const before = await page.evaluate(() => window.__reached.includes("eth_sendTransaction")).catch(() => true);
  await page.keyboard.press("Enter").catch(() => {});   // primary button: cancel
  let res = null; for (let i = 0; i < 30 && !res; i++) { await sleep(100); res = await page.evaluate(() => window.__result).catch(() => null); }
  check("R16 wallet: unlimited approve asked first; Cancel -> wallet never sees it", lv === "block" && !before && res === "err:4001", `level ${lv}, reached-before ${before}, result ${res}`); }
// popup UI opens and renders
{ await page.goto(`${EXT}/src/popup/popup.html`).catch(() => {}); await sleep(800);
  const txt = await page.evaluate(() => document.body ? document.body.innerText.length : 0).catch(() => 0);
  check("popup page renders", txt > 20, `${txt} chars`); }

await browser.close(); srv.close(); fs.rmSync(tmp, { recursive: true, force: true });
const failed = results.filter((r) => !r.ok).length;
console.log(`RESULT: ${results.length - failed} passed, ${failed} failed (Firefox ${ver})`);
process.exit(failed ? 1 : 0);
