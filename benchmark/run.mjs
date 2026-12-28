// Hamyra Shield — Security Validation & Benchmark runner.
//
//   npm run bench                     (Playwright's Chromium, the default)
//   npm run bench -- --browser edge   (installed Microsoft Edge, if it still accepts --load-extension)
//   npm run bench -- --strict         (exit 1 when an acceptance criterion fails: for CI)
//
// Safety: every hostname is resolved to 127.0.0.1 (--host-resolver-rules), served by a local
// HTTP + HTTPS server with a throw-away self-signed certificate. No case ever reaches the
// internet, so real list entries can be tested without visiting them. The browser profile is a
// temporary directory, deleted afterwards.
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import http from "node:http";
import https from "node:https";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { buildCorpus, blocklistCases } from "./corpus.mjs";
import { findChromium } from "../test/chromium.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const require = createRequire(import.meta.url);
const { chromium } = require("playwright-core");
const PSL = require("../src/shared/psl.js");
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const STRICT = args.includes("--strict");
const BROWSER = opt("--browser", "chromium");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const meta = JSON.parse(fs.readFileSync(path.join(extDir, "src/blocklist/meta.json"), "utf8"));
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);

// ------------------------------------------------------------------ corpus
// Dangerous-site cases use real list entries: 28 listed (deterministic sample) + "allow" cases
// that are NOT listed: parents of listed subdomains (checks we do not over-block) + unknown names.
const listedAll = fs.readFileSync(path.join(extDir, "src/blocklist/domains.txt"), "utf8").split("\n").filter(Boolean);
const listedSet = new Set(listedAll);
const pick = (arr, n, seed) => [...arr].sort((a, b) => hash(a + seed) - hash(b + seed)).slice(0, n);
function hash(s) { return crypto.createHash("sha1").update(s).digest().readUInt32BE(0); }
const isListed = (h) => { for (let c = h; c; c = c.includes(".") ? c.slice(c.indexOf(".") + 1) : "") if (listedSet.has(c)) return true; return false; };
const listed = pick(listedAll.filter((d) => d.split(".").length <= 3), 48, "hs-bench");
const parents = pick(listedAll.filter((d) => d.split(".").length >= 4), 400, "hs-parents")
  .map((d) => PSL.parse(d).registrable).filter((r) => r && !isListed(r));
const unlisted = [...new Set(parents)].slice(0, 5).concat(["unknown-site-1.example-bench.dev", "www.random-blog.dev", "files.cloud-notes.dev"]);
const ONLY = opt("--only", "");   // e.g. --only pop-,ok-docs  (id prefixes) for quick iterations
const cases = [...buildCorpus(), ...blocklistCases(listed, unlisted)]
  .filter((c) => !ONLY || ONLY.split(",").some((p) => c.id.startsWith(p)));
const byId = new Map(cases.map((c) => [c.id, c]));

// ------------------------------------------------------------------ local servers (all hosts)
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "hs-bench-"));
// openssl: PATH first, then the copy that ships with Git for Windows (PowerShell has no openssl on PATH).
const OPENSSL = ["openssl", "C:/Program Files/Git/usr/bin/openssl.exe", "C:/Program Files/Git/mingw64/bin/openssl.exe"]
  .find((p) => { try { execFileSync(p, ["version"], { stdio: "ignore" }); return true; } catch (_) { return false; } });
if (!OPENSSL) throw new Error("openssl not found: install Git for Windows or put openssl on PATH");
execFileSync(OPENSSL, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=hamyra-bench",
  "-keyout", path.join(tmp, "key.pem"), "-out", path.join(tmp, "cert.pem")], { stdio: "ignore" });
const requests = [];
let ports = {};
function handler(scheme) {
  return (req, res) => {
    const host = String(req.headers.host || "").replace(/:\d+$/, "").toLowerCase();
    requests.push({ scheme, host, path: req.url, origin: req.headers.origin || "", referer: req.headers.referer || "",
      dest: req.headers["sec-fetch-dest"] || "", site: req.headers["sec-fetch-site"] || "" });
    const m = /^\/case\/([\w.-]+)/.exec(req.url);
    const c = m && byId.get(m[1]);
    // multi-hop chains: hop h goes to the next redirector host, the last hop to redirectTo
    const hop = Number(new URL(req.url, "https://x").searchParams.get("h") || 0);
    if (c && c.redirects && hop < c.redirects.length) {
      const r = c.redirects[hop];
      res.writeHead(r.status, { location: `https://${r.host}:${ports.https}/case/${c.id}?h=${hop + 1}` }).end(); return;
    }
    if (c && c.redirectTo) {
      const to = new URL(c.redirectTo); to.port = String(ports.https);
      res.writeHead(302, { location: to.href }).end(); return;
    }
    const body = c ? c.html.replace(/__HTTPS__/g, String(ports.https))
      : `<!doctype html><title>fixture</title><p id="loaded">fixture page (not the real site)</p>`;
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }).end(body);
  };
}
const srvHttp = http.createServer(handler("http"));
const srvHttps = https.createServer({ key: fs.readFileSync(path.join(tmp, "key.pem")), cert: fs.readFileSync(path.join(tmp, "cert.pem")) }, handler("https"));
await new Promise((r) => srvHttp.listen(0, "127.0.0.1", r));
await new Promise((r) => srvHttps.listen(0, "127.0.0.1", r));
ports = { http: srvHttp.address().port, https: srvHttps.address().port };
// every absolute https URL inside a page must reach OUR server (its port), never port 443
// (only hosts the browser really navigates to: commands, exfil actions and widget URLs stay as written)
const NAV_HOSTS = new Set(["ad-network.ads-example.dev", "accounts.partner-login.dev", "www.imdb-example.dev", ...cases.map((c) => c.frameHost).filter(Boolean), ...cases.flatMap((c) => c.navHosts || [])]);
for (const c of cases) if (c.html) c.html = c.html.replace(/https:\/\/([a-z0-9.-]+\.[a-z]{2,})(?=[/"'?])/g, (m, h) => NAV_HOSTS.has(h) ? `${m}:__HTTPS__` : m);
const caseUrl = (c) => `${c.scheme}://${c.userinfo ? c.userinfo + "@" : ""}${c.host}:${ports[c.scheme]}/case/${c.id}`;

// ------------------------------------------------------------------ browser
function executable() {
  if (BROWSER === "edge") {
    for (const p of ["C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
      "/usr/bin/microsoft-edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]) if (fs.existsSync(p)) return p;
    throw new Error("Microsoft Edge not found");
  }
  return findChromium();
}
const profile = path.join(tmp, "profile");
// Network-level egress check, independent of our local server's log: Chrome's own NetLog records
// every socket the browser opens (pages, extension worker, the browser itself).
const netLogs = [];
async function launch() {
  const netLog = path.join(tmp, `netlog-${netLogs.length}.json`);
  netLogs.push(netLog);
  const ctx = await chromium.launchPersistentContext(profile, {
    executablePath: executable(), headless: false, ignoreHTTPSErrors: true, viewport: { width: 1200, height: 800 },
    args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, "--headless=new", `--log-net-log=${netLog}`,
      "--host-resolver-rules=MAP * 127.0.0.1", "--disable-background-networking", "--disable-component-update", "--no-pings"],
  });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15000 });
  return { ctx, sw };
}
let { ctx, sw } = await launch().catch((e) => { console.error(`Cannot start ${BROWSER} with the extension: ${e.message.split("\n")[0]}`); process.exit(2); });
const extId = new URL(sw.url()).host;
const browserVersion = ctx.browser() ? ctx.browser().version() : (await sw.evaluate(() => navigator.userAgent)).match(/(Chrome|Edg)\/[\d.]+/g)?.join(" ");
log(`${BROWSER} ${browserVersion}, extension ${manifest.version} (${extId}), ${cases.length} cases`);
await ctx.grantPermissions(["clipboard-read", "clipboard-write"]);

const extErrors = [];
const extLogs = [];   // every console line our extension code printed in a page (checked for URL leakage)
const watchErrors = (p) => {
  p.on("console", (m) => {
    if (!String(m.location().url || "").startsWith("chrome-extension://")) return;
    extLogs.push(m.text().slice(0, 500));
    if (m.type() === "error") extErrors.push(m.text().slice(0, 200));
  });
  p.on("pageerror", (e) => { if (String(e.stack || "").includes(`chrome-extension://${extId}`)) extErrors.push(String(e.message).slice(0, 200)); });
};
ctx.on("page", watchErrors);

// wait until the shipped list is installed
const listT = Date.now();
for (let i = 0; i < 240; i++) {
  if ((await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion) break;
  await new Promise((r) => setTimeout(r, 250));
}
const listInstallMs = Date.now() - listT;
const dnrRules = (await sw.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length;
log(`blocklist ready: ${meta.count} domains, ${dnrRules} DNR rules`);

// Privacy instrumentation inside the background worker: record every URL handed to the
// reputation check and every console line / uncaught error (to look for URL leakage in logs).
// If the worker is restarted the recorder is lost; the report then says the log capture was partial.
// after a worker restart Playwright hands out a new worker object: follow it
const liveSw = () => { const ws = ctx.serviceWorkers(); if (ws.length && !ws.includes(sw)) sw = ws[ws.length - 1]; return sw; };
const instrument = () => liveSw().evaluate(() => {
  if (self.__hs) return false;
  self.__hs = { urls: [], logs: [] };
  const R = self.HamyraReputation, orig = R.checkUrl;
  R.checkUrl = (u) => { self.__hs.urls.push(String(u)); return orig(u); };
  for (const k of ["log", "info", "warn", "error", "debug"]) {
    const o = console[k].bind(console);
    console[k] = (...a) => { self.__hs.logs.push(`${k}: ${a.map((x) => (x && x.stack) || String(x)).join(" ")}`); o(...a); };
  }
  self.addEventListener("error", (e) => self.__hs.logs.push(`error: ${e.message}`));
  self.addEventListener("unhandledrejection", (e) => self.__hs.logs.push(`rejection: ${(e.reason && e.reason.stack) || e.reason}`));
  return true;
}).catch((e) => { if (process.env.HS_BENCH_DEBUG) console.log("instrument failed:", e.message); return false; });
const armed = await instrument();
if (process.env.HS_BENCH_DEBUG) console.log("instrument:", armed, await sw.evaluate(() => [typeof self.HamyraReputation, !!self.__hs]));
const swState = () => liveSw().evaluate(() => self.__hs || null).catch(() => null);

// ------------------------------------------------------------------ run one case
const alertState = (p) => p.evaluate(() => {
  const h = document.querySelector("hamyra-shield-alert");
  if (!h) return { level: "none" };
  // the overlay lives in a CLOSED shadow root: check it is really on top where the user looks
  const at = (x, y) => document.elementFromPoint(x, y) === h;
  const block = h.getAttribute("data-level") === "block";
  const onTop = block ? at(innerWidth / 2, innerHeight / 2) && at(10, 10) && at(innerWidth - 10, innerHeight - 10) : at(innerWidth / 2, 20);
  return { level: h.getAttribute("data-level"), lang: h.getAttribute("lang"), connected: h.isConnected, onTop };
}).catch(() => ({ level: "none" }));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function runCase(c, p) {
  const r = { id: c.id, feature: c.feature, label: c.label, expect: c.expect, note: c.note || "" };
  const started = Date.now();
  try {
    if (c.feature === "blocklist") {
      if (c.offline) await ctx.setOffline(true);
      try {
        if (c.expect === "iframe-blocked") {
          await p.goto(caseUrl(c), { waitUntil: "load" });
          await sleep(500);
          const f = p.frames().find((fr) => fr.url().includes(c.frameHost));
          const loaded = f ? await f.evaluate(() => !!document.getElementById("loaded")).catch(() => false) : false;
          r.outcome = loaded ? "loaded" : "iframe-blocked";
        } else {
          await p.goto(caseUrl(c)).catch(() => {});
          await p.waitForLoadState("load").catch(() => {});
          if (c.action?.click) { await sleep(200); await p.click(c.action.click).catch(() => {}); }
          // client-side redirects (meta refresh, JS, link click) need a moment to navigate
          const blockedPrefix = `chrome-extension://${extId}/src/blocked/blocked.html`;
          for (let i = 0; i < (c.waitNav ? 30 : 2); i++) { await sleep(100); if (p.url().startsWith(blockedPrefix)) break; }
          await p.waitForLoadState("load").catch(() => {});
          const u = p.url();
          if (u.startsWith(`chrome-extension://${extId}/src/blocked/blocked.html`)) {
            const shownHost = await p.locator("#host").innerText().catch(() => "");
            r.outcome = "blocked-page";
            r.render = shownHost.length > 0 && (await p.locator("#back").isVisible().catch(() => false));
          } else {
            r.outcome = (await p.locator("#loaded").count().catch(() => 0)) ? "allow" : `other:${u.slice(0, 60)}`;
          }
        }
      } finally { if (c.offline) await ctx.setOffline(false); }
      r.detected = r.outcome === "blocked-page" || r.outcome === "iframe-blocked";
    } else if (c.feature === "search") {
      await p.goto(caseUrl(c), { waitUntil: "load" });
      let got = [];
      for (let i = 0; i < 30; i++) {
        await sleep(100);
        got = await p.evaluate(() => [...document.querySelectorAll("[data-hamyra-badge]")].map((b) => [b.getAttribute("data-hamyra-badge"), new URL(b.closest("article, li, div").querySelector("a").href).hostname]));
        if (c.label === "threat" && got.length >= c.badges.danger.length + c.badges.official.length) break;
      }
      const of = (k) => got.filter(([t]) => t === k).map(([, h]) => h).sort().join(",");
      const ok = of("danger") === [...c.badges.danger].sort().join(",") && of("official") === [...c.badges.official].sort().join(",");
      r.outcome = got.map(([t, h]) => `${t}:${h}`).join(" ") || "no-badge";
      r.detected = c.label === "threat" ? ok : !ok || got.some(([t]) => t === "danger");
    } else if (c.feature === "popup" && c.nav) {
      await p.goto(caseUrl(c), { waitUntil: "load" });
      await sleep(300);
      if (c.action) await p.click(c.action.click).catch(() => {});
      await sleep(1800);
      const stayed = p.url().includes(`${c.host}:`);
      if (process.env.HS_BENCH_DEBUG) console.log("nav:", c.id, p.url(), await alertState(p).then((a) => a.level).catch(() => "?"));
      r.outcome = stayed ? "stay" : "leave";
      r.detected = stayed;
      if (stayed && c.label === "threat" && c.host.match(/\.(gov|edu|ac)\.bd$/)) {   // P3 also explains why
        const a = await alertState(p); r.render = a.level === "warn"; if (!r.render) r.outcome = "stay-silent";
      }
    } else if (c.feature === "popup") {
      const opened = [];
      const on = (np) => opened.push(np);
      await p.goto(caseUrl(c));
      await sleep(300);
      ctx.on("page", on);
      try { await p.click(c.action.click); await sleep(1800); } finally { ctx.off("page", on); }
      const left = opened.filter((np) => !np.isClosed());
      for (const np of left) await np.close().catch(() => {});
      r.outcome = left.length ? "tab" : "no-tab";
      r.detected = r.outcome === "no-tab";   // "detected" = the ad tab was stopped
      if (c.expect === "one-tab") {   // the link's own tab stays, the extra ad tab must be gone
        const urls = left.map((np) => np.url());
        r.outcome = urls.map((u) => new URL(u).hostname).join(",") || "no-tab";
        r.detected = urls.length === 1 && !urls[0].includes("ad-network");
      }
    } else {
      if (c.feature === "clickfix" && c.action) await p.evaluate(() => navigator.clipboard.writeText("sentinel-before")).catch(() => {});
      await p.goto(caseUrl(c), { waitUntil: "load" });
      if (c.action?.fill) { await sleep(300); await p.fill(c.action.fill, c.action.text).catch(() => {}); await p.locator(c.action.fill).blur().catch(() => {}); }
      else if (c.action) { await sleep(400); await p.click(c.action.click, { force: true }).catch(() => {}); }
      // threats: poll up to 2.5 s; benign: give the rules the same full window
      let a = { level: "none" };
      for (let i = 0; i < 25; i++) { await sleep(100); a = await alertState(p); if (c.label === "threat" && a.level !== "none") break; }
      if (c.label === "benign") { await sleep(500); a = await alertState(p); }
      r.outcome = a.level;
      r.detected = a.level === "warn" || a.level === "block";
      if (r.detected) {
        r.render = a.connected && !!a.lang && a.onTop;
      }
      if (c.feature === "clickfix" && c.marker) {
        const clip = await p.evaluate(() => navigator.clipboard.readText()).catch(() => "");
        r.commandOnClipboard = clip.includes(c.marker);
      }
    }
  } catch (e) {
    r.outcome = "error"; r.error = e.message.split("\n")[0]; r.detected = false;
  }
  r.ms = Date.now() - started;
  // correct = threat detected / benign left alone; severity = exact level when one was specified
  r.correct = c.label === "threat" ? r.detected : !r.detected;
  if (c.label === "threat" && (c.expect === "block" || c.expect === "warn")) r.severityOk = r.outcome === c.expect;
  return r;
}

if (process.env.HS_BENCH_DEBUG) await sw.evaluate(() => {
  self.__dbg = [];
  chrome.tabs.onCreated.addListener((t) => self.__dbg.push(["created", t.id, t.openerTabId, t.pendingUrl, t.url]));
  chrome.tabs.onUpdated.addListener((id, ch) => { if (ch.url) self.__dbg.push(["updated", id, ch.url]); });
  chrome.tabs.onRemoved.addListener((id) => self.__dbg.push(["removed", id]));
});
// parallel for independent cases, one at a time for clipboard / new-tab / offline cases
const results = [];
const parallel = cases.filter((c) => !c.serial), serial = cases.filter((c) => c.serial);
const pages = await Promise.all(Array.from({ length: 4 }, () => ctx.newPage()));
let next = 0;
await Promise.all(pages.map(async (p) => { while (next < parallel.length) { const c = parallel[next++]; results.push(await runCase(c, p)); } }));
log(`parallel cases done (${parallel.length})`);
// a real user clicks in the ACTIVE tab (Chrome derives openerTabId from it)
await pages[0].bringToFront();
for (const c of serial) results.push(await runCase(c, pages[0]));
log(`serial cases done (${serial.length})`);
if (process.env.HS_BENCH_DEBUG) console.log(JSON.stringify(await sw.evaluate(() => self.__dbg)));

// ------------------------------------------------------------------ guard OFF: protection really stops
const offChecks = [];
await sw.evaluate(() => HamyraSettings.save(chrome, { clickfix: false, lookalike: false, blocklist: false, popups: false }));
for (let i = 0; i < 40; i++) { if ((await sw.evaluate(() => chrome.declarativeNetRequest.getDynamicRules())).length === 0) break; await sleep(250); }
for (const id of ["ph-kw-bkash", "ph-scare-call", "dnr-https-0"].filter((id) => byId.has(id))) {
  const r = await runCase(byId.get(id), pages[0]);
  offChecks.push({ id, outcome: r.outcome, ok: !r.detected });
}
// A page whose URL carries private tokens (OAuth-style ?code= and #access_token=).
// Guard OFF: the extension must not even look at the URL. Guard ON: the #fragment must never be
// handed on, and neither token may appear in any request, storage or log line.
const TOKEN_HOST = "www.token-test.dev", Q_TOKEN = "HSQUERYTOKEN7731", F_TOKEN = "HSFRAGTOKEN4417";
const tokenUrl = `https://${TOKEN_HOST}:${ports.https}/callback?code=${Q_TOKEN}&state=xyz#access_token=${F_TOKEN}`;
// about:blank first: going to the same URL again would only be a #fragment jump, not a page load
const visitToken = async () => {
  await pages[0].goto("about:blank").catch(() => {});
  await pages[0].goto(tokenUrl, { waitUntil: "load" }).catch(() => {});
  await sleep(1200);
};
const swCaptured = !!(await swState());   // false = the worker restarted mid-run: log capture was partial
if (!swCaptured) await instrument();
await sw.evaluate(() => { if (self.__hs) self.__hs.urls = []; }).catch(() => {});
await visitToken();
const urlsWhileOff = ((await swState()) || { urls: [] }).urls.slice();
await sw.evaluate(() => HamyraSettings.save(chrome, { clickfix: true, lookalike: true, blocklist: true, popups: true }));
await sleep(500);
// turning the guard back on rebuilds the dangerous-site rules (722k domains): the worker is busy
// until they are back, so wait for them like the OFF step waits for them to go
const tOn = Date.now();
for (let i = 0; i < 120; i++) { if ((await liveSw().evaluate(() => chrome.declarativeNetRequest.getDynamicRules()).catch(() => [])).length > 0) break; await sleep(250); }
if (process.env.HS_BENCH_DEBUG) console.log("guard on, rules back after", Date.now() - tOn, "ms");
// the worker can restart in a long run and the recorder lives in its memory: re-arm before this
// visit, and visit once more if it was lost during the visit (a lost recorder reads as 0 calls)
if (!(await swState())) await instrument();
await visitToken();
let onState = await swState();
if (!onState) { await instrument(); await visitToken(); onState = await swState(); }
const urlsWhileOn = (onState || { urls: [] }).urls.slice();
if (process.env.HS_BENCH_DEBUG) console.log("token:", swCaptured, urlsWhileOff, urlsWhileOn);
const swLogs = ((await swState()) || { logs: [] }).logs.slice();
// Clickjacking: a site frames our web-accessible block page to get "Continue anyway" clicked.
await pages[0].evaluate((src) => { const f = document.createElement("iframe"); f.src = src; f.id = "hs-frame"; document.body.append(f); },
  `chrome-extension://${extId}/src/blocked/blocked.html#https://framed-attack.invalid/`).catch(() => {});
await sleep(1500);
const framed = pages[0].frames().find((f) => f.url().includes("/src/blocked/blocked.html"));
const framedHasButton = framed ? await framed.evaluate(() => !!document.getElementById("continue")).catch(() => false) : false;
const clickjack = { framed: !!framed, buttonShown: framedHasButton };
log("guard-off checks done");

// ------------------------------------------------------------------ privacy audit
// 1) storage: nothing that identifies a visited site may be stored (no trust/allow action was taken)
const store = await sw.evaluate(async () => ({ local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null) }));
// Exception, by design since 0.8.x: "siteMemory" keeps hosts where Hamyra CAUGHT something (30 days,
// shown in the popup for cookie clean-up, deletable). A clean host must never appear there.
const memory = (store.local && store.local.siteMemory) || {};
const storeText = JSON.stringify({ ...store, local: { ...store.local, siteMemory: undefined } });
const visitedHosts = [...new Set(cases.map((c) => c.host))];
const storedHosts = visitedHosts.filter((h) => storeText.includes(h));
const cleanHosts = new Set(visitedHosts.filter((h) => cases.filter((c) => c.host === h).every((c) => c.expect === "none")));
const cleanInMemory = Object.keys(memory).filter((h) => cleanHosts.has(h));
// 2) network: requests the extension itself made (origin/referer is our extension), and any request
//    to a host we never navigated to (could be something leaking a URL)
const expectedHosts = new Set([...visitedHosts, TOKEN_HOST, ...cases.map((c) => c.frameHost).filter(Boolean),
  ...cases.filter((c) => c.redirectTo).map((c) => new URL(c.redirectTo).hostname),
  ...cases.flatMap((c) => [...(c.navHosts || []), ...(c.redirects || []).map((r) => r.host)]), ...cases.map((c) => c.host.toLowerCase().replace(/\.$/, "")),
  "ad-network.ads-example.dev", "accounts.partner-login.dev", "www.imdb-example.dev", "www.google.com"]);
const extRequests = requests.filter((q) => q.origin.startsWith("chrome-extension://") || q.referer.startsWith("chrome-extension://"));
const unexpected = requests.filter((q) => !expectedHosts.has(q.host));
// nav-link-tracking's own click tracker carries the link in its query by design (the page does it, not us)
const urlInQuery = requests.filter((q) => /[?&][^=]*=[^&]*(https?%3A|https?:\/\/)/i.test(q.path) && !q.path.startsWith("/case/") && q.host !== "track.click-example.dev");
// 2b) private tokens: the ?code= token may only reach its own page; the #fragment token goes nowhere
const tokenLeaks = [
  ...requests.filter((q) => (q.path + q.referer).includes(F_TOKEN)).map((q) => `fragment token in request to ${q.host}`),
  ...requests.filter((q) => q.host !== TOKEN_HOST && (q.path + q.referer).includes(Q_TOKEN)).map((q) => `query token sent to ${q.host}`),
  ...(storeText.includes(Q_TOKEN) || storeText.includes(F_TOKEN) ? ["token found in extension storage"] : []),
];
const tokenProcessing = {
  offCalls: urlsWhileOff.length,
  onCalls: urlsWhileOn.length,
  fragmentPassed: urlsWhileOn.some((u) => u.includes("#") || u.includes(F_TOKEN)),
};
// 2c) logs: no console line or error from our code may contain a visited host or a token
const allLogs = [...swLogs, ...extLogs];
const logLeaks = allLogs.filter((l) => [...visitedHosts, TOKEN_HOST, Q_TOKEN, F_TOKEN].some((h) => l.includes(h)));
// 3) permissions: only what the features need
const PERMS_OK = new Set(["storage", "activeTab", "alarms", "declarativeNetRequest"]);
const extraPerms = (manifest.permissions || []).filter((p) => !PERMS_OK.has(p));
const riskyPerms = ["history", "tabs", "webNavigation", "cookies", "webRequest", "clipboardRead", "downloads", "<all_urls>"]
  .filter((p) => (manifest.permissions || []).includes(p) || (manifest.host_permissions || []).includes(p));

// ------------------------------------------------------------------ restart + persistence
await sw.evaluate(async () => {
  await HamyraSettings.save(chrome, { lang: "bn", popups: false });
  await chrome.declarativeNetRequest.updateSessionRules({ addRules: [{ id: 4999, priority: 2, action: { type: "allow" }, condition: { requestDomains: ["restart-test.dev"], resourceTypes: ["main_frame"] } }] });
});
await sleep(500);
const before = await sw.evaluate(async () => ({ s: await HamyraSettings.load(chrome), rules: (await chrome.declarativeNetRequest.getDynamicRules()).length }));
await ctx.close();
({ ctx, sw } = await launch());
ctx.on("page", watchErrors);
await sleep(1500);
const after = await sw.evaluate(async () => ({ s: await HamyraSettings.load(chrome), rules: (await chrome.declarativeNetRequest.getDynamicRules()).length,
  session: (await chrome.declarativeNetRequest.getSessionRules()).length }));
const persistence = [
  { check: "settings survive a browser restart", ok: JSON.stringify(before.s) === JSON.stringify(after.s) },
  { check: "blocklist rules survive a restart", ok: after.rules === before.rules && after.rules > 0 },
  { check: "'Continue anyway' allow rules end with the session", ok: after.session === 0 },
];
await sw.evaluate(() => HamyraSettings.save(chrome, { lang: "auto", popups: true }));
await ctx.close();
srvHttp.close(); srvHttps.close();
// Every socket any part of the browser opened, across both sessions. A connection to a
// non-loopback address counts as egress when it connected without error or sent bytes. Chrome's own
// probes (IPv6 reachability check, WPAD, DoH bootstrap) try a UDP "connect" to a public address that
// fails with no byte sent; they are listed apart, with the browser component that made them.
const egress = { sockets: 0, nonLoopback: [], probes: [], netLogOk: false };
for (const f of netLogs) {
  if (!fs.existsSync(f)) continue;
  let d;
  try {
    let t = fs.readFileSync(f, "utf8").trim().replace(/,$/, "");
    d = JSON.parse(t.endsWith("}") ? t : t + "]}");   // a log cut short has no closing "]}"
  } catch (_) { continue; }
  egress.netLogOk = true;
  const et = Object.fromEntries(Object.entries(d.constants.logEventTypes).map(([k, v]) => [v, k]));
  const stype = Object.fromEntries(Object.entries(d.constants.logSourceType).map(([k, v]) => [v, k]));
  const src = new Map();   // source id -> { addr, err, bytes, parent, type }
  const get = (id) => src.get(id) || src.set(id, { bytes: 0 }).get(id);
  for (const e of d.events) {
    const s = get(e.source.id), p = e.params || {}, name = et[e.type];
    s.type = stype[e.source.type];
    if (p.source_dependency && s.parent === undefined) s.parent = p.source_dependency.id;
    if (typeof p.address === "string" || typeof p.remote_address === "string") s.addr = s.addr || p.address || p.remote_address;
    if (/CONNECT/.test(name) && typeof p.net_error === "number") s.err = p.net_error;
    if (/BYTES_SENT/.test(name)) s.bytes += p.byte_count || 1;
  }
  for (const [id, s] of src) {
    if (!s.addr) continue;
    egress.sockets++;
    const ip = s.addr.replace(/^\[/, "").replace(/\](:\d+)?$/, "").replace(/^([\d.]+):\d+$/, "$1");
    if (/^(127\.|::1$|0\.0\.0\.0$|::$)/.test(ip)) continue;
    // walk up to the browser component that asked for this socket
    let up = s, owner = s.type;
    for (let i = 0; i < 4 && up.parent !== undefined && src.get(up.parent); i++) { up = src.get(up.parent); owner = up.type; }
    const entry = `${s.addr} (${owner}${s.err !== undefined ? `, error ${s.err}` : ""}, ${s.bytes} bytes)`;
    const list = s.err !== undefined && s.err < 0 && !s.bytes ? egress.probes : egress.nonLoopback;
    if (!list.includes(entry)) list.push(entry);
    void id;
  }
}
if (process.env.HS_BENCH_KEEP) log(`kept temp folder (NetLog, profile): ${tmp}`);
else fs.rmSync(tmp, { recursive: true, force: true });

// ------------------------------------------------------------------ metrics
const pct = (a, b) => (b ? Math.round((1000 * a) / b) / 10 : null);
// 95% Wilson score interval, in percent (honest error bars for small samples)
function wilson(k, n, z = 1.96) {
  if (!n) return null;
  const p = k / n, d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d, h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, Math.round(1000 * (c - h)) / 10), Math.min(100, Math.round(1000 * (c + h)) / 10)];
}
function metrics(rs) {
  const tp = rs.filter((r) => r.label === "threat" && r.detected).length;
  const fn = rs.filter((r) => r.label === "threat" && !r.detected).length;
  const fp = rs.filter((r) => r.label === "benign" && r.detected).length;
  const tn = rs.filter((r) => r.label === "benign" && !r.detected).length;
  const sev = rs.filter((r) => r.severityOk !== undefined);
  return { threats: tp + fn, benign: fp + tn, tp, fn, fp, tn,
    recall: pct(tp, tp + fn), precision: pct(tp, tp + fp), fpr: pct(fp, fp + tn),
    recallCI: wilson(tp, tp + fn), fprCI: wilson(fp, fp + tn),
    severityMatch: sev.length ? pct(sev.filter((r) => r.severityOk).length, sev.length) : null };
}
const features = ["clickfix", "phishing", "scam", "skimmer", "wallet", "blocklist", "search", "popup"];
const per = Object.fromEntries(features.map((f) => [f, metrics(results.filter((r) => r.feature === f))]));
const overall = metrics(results);
const detections = results.filter((r) => r.detected && r.render !== undefined);
const renderOk = pct(detections.filter((r) => r.render).length, detections.length);
const listCases = results.filter((r) => r.feature === "blocklist");
const listMatch = pct(listCases.filter((r) => r.correct).length, listCases.length);
const clipboardCases = results.filter((r) => r.commandOnClipboard !== undefined);
const clipboardStopped = pct(clipboardCases.filter((r) => !r.commandOnClipboard).length, clipboardCases.length);

const criteria = [
  ...["clickfix", "phishing", "blocklist", "popup"].map((f) => ({ name: `${f}: synthetic threat recall ≥ 95%`, value: per[f].recall, ok: per[f].recall >= 95 })),
  { name: "Safe-page false positive rate ≤ 1% (all features)", value: overall.fpr, ok: overall.fpr <= 1 },
  { name: "Warnings rendered correctly = 100%", value: renderOk, ok: renderOk === 100 },
  { name: "Local threat-list matching = 100% of list cases", value: listMatch, ok: listMatch === 100 },
  { name: "Extension errors = 0", value: extErrors.length, ok: extErrors.length === 0 },
  { name: "Extension network requests / unexpected hosts / URLs in queries = 0", value: extRequests.length + unexpected.length + urlInQuery.length, ok: !extRequests.length && !unexpected.length && !urlInQuery.length },
  { name: "Visited hosts stored by the extension = 0 (outside the 'caught sites' memory)", value: storedHosts.length, ok: storedHosts.length === 0 },
  { name: "Clean (no-threat) hosts in the 'caught sites' memory = 0", value: cleanInMemory.length, ok: cleanInMemory.length === 0 },
  { name: "Guard OFF really stops protection (3/3)", value: offChecks.filter((x) => x.ok).length, ok: offChecks.every((x) => x.ok) },
  { name: "Guard OFF: URL never handed to the URL check (and ON: it is, without the #fragment)", value: `${tokenProcessing.offCalls} off / ${tokenProcessing.onCalls} on`,
    ok: tokenProcessing.offCalls === 0 && tokenProcessing.onCalls >= 1 && !tokenProcessing.fragmentPassed },
  { name: "Private tokens (?code=, #access_token=) leaked to requests / storage = 0", value: tokenLeaks.length, ok: tokenLeaks.length === 0 },
  { name: "Console / error logs containing a visited URL or token = 0", value: logLeaks.length, ok: logLeaks.length === 0 },
  { name: "NetLog: non-loopback connections that succeeded or sent data (whole browser, incl. extension worker) = 0", value: egress.netLogOk ? egress.nonLoopback.length : "no NetLog",
    ok: egress.netLogOk && egress.nonLoopback.length === 0 },
  { name: "Block page framed by another site shows no 'Continue anyway' (clickjacking)", value: clickjack.framed ? (clickjack.buttonShown ? "button shown" : "empty") : "frame not loaded",
    ok: !clickjack.buttonShown },
  { name: "Toggle / rule persistence across restart = 100%", value: pct(persistence.filter((x) => x.ok).length, persistence.length), ok: persistence.every((x) => x.ok) },
];
const pass = criteria.every((c) => c.ok);

// ------------------------------------------------------------------ report
const date = new Date().toISOString().slice(0, 10);
const outDir = path.join(here, "results");
fs.mkdirSync(outDir, { recursive: true });
const report = { tool: "hamyra-shield-benchmark", version: manifest.version, date, browser: `${BROWSER} ${browserVersion}`,
  blocklist: { version: meta.version, domains: meta.count, rules: dnrRules, installMs: listInstallMs },
  overall, per, renderOk, listMatch, clipboardStopped, criteria, pass,
  privacy: { extRequests, unexpected: unexpected.map((q) => `${q.scheme}://${q.host}${q.path}`).slice(0, 50), urlInQuery: urlInQuery.length, storedHosts, cleanInMemory, caughtInMemory: Object.keys(memory).length, extraPerms, riskyPerms,
    totalRequests: requests.length, tokenLeaks, tokenProcessing, urlsSeenWhileOn: urlsWhileOn, logLeaks, logLines: allLogs.length, swLogCaptureComplete: swCaptured,
    optionalPermissions: manifest.optional_permissions || [], clickjack, egress },
  offChecks, persistence, extErrors, results: results.sort((a, b) => a.id.localeCompare(b.id)) };
fs.writeFileSync(path.join(outDir, "latest.json"), JSON.stringify(report, null, 2) + "\n");

const row = (f, m) => `| ${f} | ${m.threats} | ${m.benign} | ${m.tp} | ${m.fn} | ${m.fp} | ${m.tn} | ${m.recall ?? "–"}% | ${m.precision ?? "–"}% | ${m.fpr ?? "–"}% | ${m.severityMatch ?? "–"}${m.severityMatch == null ? "" : "%"} |`;
const misses = results.filter((r) => !r.correct);
const md = `# Hamyra Shield — Browser Security Benchmark

Written for: the Hamyra team and anyone checking our protection claims.

**Extension ${manifest.version}** · ${BROWSER} ${browserVersion} · ${date} · result: **${pass ? "PASS" : "FAIL"}** on the internal acceptance criteria.

> These numbers come from a **synthetic corpus written by the same team that wrote the rules**
> (see benchmark/README.md). They show that each protection works as designed and does not
> regress between releases. They are **not** a measure of real-world coverage and must not be
> quoted as one. Every hostname was resolved to 127.0.0.1; no real site was visited.

## Summary

| Threat recall | Precision | False positive rate | Privacy leaks found |
|---|---|---|---|
| **${overall.recall}%** (${overall.tp}/${overall.threats}) | **${overall.precision}%** | **${overall.fpr}%** (${overall.fp}/${overall.benign}) | **${extRequests.length + unexpected.length + urlInQuery.length + storedHosts.length + cleanInMemory.length + tokenLeaks.length + logLeaks.length + (tokenProcessing.offCalls ? 1 : 0) + (tokenProcessing.fragmentPassed ? 1 : 0)}** |

## Per feature

| Feature | Threats | Safe | TP | FN | FP | TN | Recall | Precision | FPR | Exact severity |
|---|---|---|---|---|---|---|---|---|---|---|
${features.map((f) => row(f, per[f])).join("\n")}
${row("**All**", overall)}

- Recall = TP / (TP + FN); Precision = TP / (TP + FP); FPR = FP / (FP + TN). A warning or a block counts as a detection.
- **95% confidence intervals** (Wilson score interval): recall ${overall.recallCI.join("–")}%, false positive rate ${overall.fprCI.join("–")}%. With ${overall.benign} safe pages, even zero false positives can only show that the true rate is below about ${Math.round(30000 / overall.benign) / 100}% (the rule of three: 3 ÷ n). Showing it is below 1% needs about 300 independent safe pages with no false positive. See \`realworld.mjs\` for the real-site safe run.
- "Exact severity" = threat cases with a specified level (block or warn) that got exactly that level.
- ClickFix: the command reached the clipboard in **${clipboardCases.filter((r) => r.commandOnClipboard).length} of ${clipboardCases.length}** simulations (stopped: ${clipboardStopped}%).
- Dangerous-site list: ${meta.count.toLocaleString("en")} domains, ${dnrRules} DNR rules, ready ${listInstallMs} ms after start (upper bound).

## Acceptance criteria (internal engineering targets, not an industry standard)

| Criterion | Value | Result |
|---|---|---|
${criteria.map((c) => `| ${c.name} | ${c.value ?? "–"} | ${c.ok ? "✅ pass" : "❌ FAIL"} |`).join("\n")}

## Privacy audit

- Network level (Chrome NetLog, the whole browser): ${egress.sockets} sockets. Connections to a non-loopback address that succeeded or sent data: **${egress.nonLoopback.length}**${egress.nonLoopback.length ? ` (${egress.nonLoopback.slice(0, 10).join("; ")})` : ""}. Every hostname was mapped to 127.0.0.1, so any connection elsewhere would have to bypass the resolver (an IP literal, DNS-over-HTTPS, QUIC).
- Failed browser probes with 0 bytes sent (Chrome's own IPv6 reachability check, WPAD and DoH bootstrap, not the extension): ${egress.probes.length}${egress.probes.length ? ` (${[...new Set(egress.probes.map((p) => p.replace(/^.*?\(([A-Z_]+).*$/, "$1")))].join(", ")})` : ""}.
- Requests made by the extension itself: **${extRequests.length}**. Requests to hosts no test page opened: **${unexpected.length}**. Requests carrying a URL in the query string: **${urlInQuery.length}** (of ${requests.length} requests the local server saw).
- Visited hostnames found in the extension's storage, outside the caught-sites memory: **${storedHosts.length}** (per-tab counts keep numbers and detection kinds only).
- Caught-sites memory (hosts where a warning or block was shown, kept 30 days on the device for the popup's cookie clean-up): **${Object.keys(memory).length}** hosts, of which clean hosts: **${cleanInMemory.length}**.
- Permissions: ${(manifest.permissions || []).join(", ")}; host access ${(manifest.host_permissions || []).join(", ")}${extraPerms.length ? `; **unexpected: ${extraPerms.join(", ")}**` : ""}. No history, tabs, webNavigation, cookies, webRequest, clipboardRead or downloads permission.
- Optional permission, asked only when the user opens the extension audit: ${(manifest.optional_permissions || []).join(", ") || "none"} (lists installed extensions; no browsing data).
- Token URL \`/callback?code=…&state=…#access_token=…\`: with the guard **off**, the URL check received it **${tokenProcessing.offCalls}** times. With it **on**, it was received **${tokenProcessing.onCalls}** time(s), as \`${(urlsWhileOn[0] || "–").replace(String(ports.https), "PORT")}\`, ${tokenProcessing.fragmentPassed ? "**WITH the #fragment**" : "without the #fragment"}. That check runs inside the extension; it is not a network request. Token leaks to requests or storage: **${tokenLeaks.length}**.
- Logs: ${allLogs.length} console/error lines from our code (background worker${swCaptured ? "" : ", **partial capture: the worker restarted**"} and pages). Lines containing a visited host or a token: **${logLeaks.length}**. The extension sends no logs or crash reports anywhere. Chrome's own crash reporting is a browser setting and is outside this test.
- With every guard off, test threats were left alone: ${offChecks.map((x) => `${x.id} → ${x.outcome}`).join("; ")}.
- Restart: ${persistence.map((x) => `${x.check}: ${x.ok ? "yes" : "NO"}`).join("; ")}.

## Cases the extension got wrong (${misses.length})

${misses.length ? `| Case | Feature | Expected | Got | Note |\n|---|---|---|---|---|\n${misses.map((r) => `| ${r.id} | ${r.feature} | ${r.label === "threat" ? r.expect : "nothing"} | ${r.outcome}${r.error ? ` (${r.error})` : ""} | ${r.note} |`).join("\n")}` : "None."}

## Not measured here

- **Chrome Safe Browsing attribution.** Every case is local and offline, so the browser's own protection never sees them (by design). Comparing "browser only" with "browser + Hamyra Shield" needs fresh real URLs in an isolated profile; that study is planned, not done.
- Real-world coverage of new phishing kits, list freshness against today's attacks, Firefox/Safari.
${extErrors.length ? `\n## Extension errors\n\n${extErrors.map((e) => `- ${e}`).join("\n")}\n` : ""}`;
fs.writeFileSync(path.join(outDir, "latest.md"), md);
// a partial run (--only) never overwrites the per-release report
if (!ONLY) fs.writeFileSync(path.join(outDir, `${manifest.version}-${BROWSER}.md`), md);
log(`report: benchmark/results/latest.md — ${pass ? "PASS" : "FAIL"}; recall ${overall.recall}%, precision ${overall.precision}%, FPR ${overall.fpr}%, misses ${misses.length}`);
if (STRICT && !pass) process.exit(1);
