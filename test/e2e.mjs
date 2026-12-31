// End-to-end test: loads the UNPACKED extension into a real Chromium and drives the
// harmless fixture pages in test/fixtures/. Local pages only; no external site is opened.
//
//   npm install            (dev dependency: playwright-core, no browser download)
//   npm run e2e            (uses HS_CHROMIUM, else Playwright's cached Chromium)
import { chromium } from "playwright-core";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { findChromium } from "./chromium.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const fixtures = path.join(here, "fixtures");

const server = http.createServer((req, res) => {
  const name = path.basename(new URL(req.url, "http://x").pathname);
  const file = path.join(fixtures, name);
  // /dl/<name>: a harmless text file served as a download under that name (risky-download tests)
  if (req.url.startsWith("/dl/")) {
    res.writeHead(200, { "content-type": "application/octet-stream", "content-disposition": `attachment; filename="${name}"` }).end("Harmless DhalGuard test file.\n");
    return;
  }
  if (!name.endsWith(".html") || !fs.existsSync(file)) { res.writeHead(404).end(); return; }
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(fs.readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "hs-e2e-"));
const ctx = await chromium.launchPersistentContext(userDataDir, {
  executablePath: findChromium(),
  headless: false,
  // HS_HEADED=1 shows the browser window (to watch the run); default is the hidden new headless mode
  args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, ...(process.env.HS_HEADED ? [] : ["--headless=new"])],
  slowMo: process.env.HS_HEADED ? 150 : 0,
});

const results = [];
async function check(name, fn) {
  try { await fn(); results.push(["PASS", name, ""]); }
  catch (e) { results.push(["FAIL", name, e.message.split("\n").filter((l) => !/^\s*$/.test(l)).slice(0, 3).join(" / ")]); }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }
const alertLevel = (page) => page.evaluate(() => document.querySelector("hamyra-shield-alert")?.getAttribute("data-level") || "none");

for (const origin of [`http://127.0.0.1:${port}`, `http://bkash-bonus.localhost:${port}`]) {
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin });
}

// Wait until the extension's service worker is up (proves the manifest loaded).
let [sw] = ctx.serviceWorkers();
if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 10000 });
results.push(["PASS", "extension loaded (service worker running)", sw.url().split("/").slice(0, 3).join("/")]);

const page = await ctx.newPage();

await check("ClickFix lure text alone -> warn banner on load", async () => {
  await page.goto(`http://127.0.0.1:${port}/clickfix-demo.html`);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "warn", `level=${await alertLevel(page)}`);
});

await check("ClickFix button -> block overlay AND command never reaches clipboard", async () => {
  await page.evaluate(() => navigator.clipboard.writeText("sentinel-before"));
  await page.click("#robot", { force: true });
  await page.waitForTimeout(800);
  assert((await alertLevel(page)) === "block", `level=${await alertLevel(page)}`);
  const clip = await page.evaluate(() => navigator.clipboard.readText());
  assert(!clip.includes("HAMYRA-TEST-ONLY"), `clipboard holds the command: ${clip.slice(0, 40)}`);
});

await check("Normal docs copy button -> no warning, copy works", async () => {
  await page.goto(`http://127.0.0.1:${port}/docs-copy-button.html`);
  await page.click("#copy");
  await page.waitForTimeout(1000);
  assert((await alertLevel(page)) === "none", `level=${await alertLevel(page)}`);
  const clip = await page.evaluate(() => navigator.clipboard.readText());
  assert(clip === "npm install --save-dev typescript", `clipboard=${clip}`);
});

await check("Look-alike host bkash-bonus.localhost with PIN field -> block", async () => {
  await page.goto(`http://bkash-bonus.localhost:${port}/login-form.html`);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "block", `level=${await alertLevel(page)}`);
});

await check("Same login form on an unbranded host -> no warning", async () => {
  await page.goto(`http://127.0.0.1:${port}/login-form.html`);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "none", `level=${await alertLevel(page)}`);
});

// ---- research-plan rules (R3 / R4 / R5 / R6 / R7) on harmless local pages ------------------
// Safety net: nothing may ever reach the real Telegram API from a test page.
let telegramHits = 0;
await ctx.route(/api\.telegram\.org/, (route) => { telegramHits++; return route.abort(); });
const expectLevel = (file, host, level) => async () => {
  await page.goto(`http://${host}:${port}/${file}`);
  await page.waitForTimeout(1500);
  const got = await alertLevel(page);
  assert(got === level, `level=${got}, wanted ${level}`);
};
await check("Fake Cloudflare 'I'm not a robot' (ClickFix stage 1, before any click) -> block", expectLevel("fake-cloudflare.html", "mangaarb.localhost", "block"));
await check("Real-style Cloudflare interstitial (names this site, challenge script) -> no warning", expectLevel("real-cloudflare-like.html", "shop.localhost", "none"));
await check("Hacked-site overlay: full-page 'Verify you are human' box with no real CAPTCHA, long page underneath -> block", expectLevel("robot-overlay.html", "riverside.localhost", "block"));
await check("R2 Bangla 'Nagad Eid bonus' page asking the Nagad PIN on another site -> block", expectLevel("demo-nagad.html", "eid-bonus.localhost", "block"));
await check("R3 seed phrase box -> block", expectLevel("seed-phrase.html", "wallet-sync.localhost", "block"));
await check("R5 Microsoft sign-in DOM on a non-Microsoft host -> block", expectLevel("ms-login-clone.html", "doc-share.localhost", "block"));
await check("R6 traffic-fine page asking for a card -> warn", expectLevel("gov-fine.html", "dmp-fine.localhost", "warn"));
await check("R7 'free GB' page asking phone + OTP -> warn", expectLevel("telco-offer.html", "gift.localhost", "warn"));
await check("'Continue with Google' forum login -> no warning", expectLevel("social-login.html", "forum.localhost", "none"));
await check("R4 form posting to a Telegram bot -> warn on load", expectLevel("telegram-exfil.html", "verify.localhost", "warn"));
await check("R4 runtime: typed password + fetch to Telegram bot -> request cancelled + block", async () => {
  await page.fill("#pw", "not-a-real-password");
  const before = telegramHits;
  await page.click("#send", { force: true });
  await page.waitForTimeout(1000);
  const sent = await page.evaluate(() => window.__sent);
  assert(sent === "blocked", `__sent=${sent}`);
  assert(telegramHits === before, "request reached the network layer");
  assert((await alertLevel(page)) === "block", `level=${await alertLevel(page)}`);
});

await check("R8 fake 'accounts.google.com' popup drawn in the page -> block", expectLevel("bitb.html", "free-game.localhost", "block"));
await check("R8 tutorial with a code-sample URL beside an iframe -> no warning", expectLevel("tutorial-url.html", "docs.localhost", "none"));
await check("R9 fake virus alert with a call-support number -> block", expectLevel("scareware-call.html", "alert-pc.localhost", "block"));
await check("R9 security article quoting scam words -> no warning", expectLevel("security-article.html", "blog.localhost", "none"));
await check("R9 scare text -> warn; clicking 'Scan now' (fullscreen + keyboard lock) -> block and fullscreen undone", async () => {
  await expectLevel("scareware.html", "defender-alert.localhost", "warn")();
  await page.click("#fix", { force: true });
  await page.waitForTimeout(1200);
  assert((await alertLevel(page)) === "block", `level=${await alertLevel(page)}`);
  const fs = await page.evaluate(() => !!document.fullscreenElement);
  assert(!fs, "page is still fullscreen");
});

await check("Browser locker (no scam text): click -> full screen + keyboard lock -> block, browser released", async () => {
  await expectLevel("browser-locker.html", "oq6.clickarb.localhost", "none")();
  await page.click("#play", { force: true });
  await page.waitForTimeout(1200);
  assert((await alertLevel(page)) === "block", `level=${await alertLevel(page)}`);
  assert(!(await page.evaluate(() => !!document.fullscreenElement)), "page is still fullscreen");
});

await check("URL reputation stub answers 'unknown' (never blocks unknown)", async () => {
  const r = await sw.evaluate(() => HamyraReputation.checkUrl("https://example.com/"));
  assert(r.verdict === "unknown", JSON.stringify(r));
});

// ------------------------------------------------------------------ dangerous-site blocker (DNR)
// The shipped list is installed at first run; we then add ONE test domain with the same rule
// shape (ids outside the shipped range) instead of ever opening a real listed domain.
const blocklistMeta = JSON.parse(fs.readFileSync(path.join(extDir, "src/blocklist/meta.json"), "utf8"));
await check(`Shipped blocklist installed as DNR rules (${blocklistMeta.count} domains)`, async () => {
  const t0 = Date.now();
  let st;
  while (Date.now() - t0 < 60000) {
    st = await sw.evaluate(async () => ({
      v: (await chrome.storage.local.get("blocklistVersion")).blocklistVersion,
      n: (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id >= HamyraBlocklist.BASE_ID && r.id <= 199999).length,
      ad: (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id >= HamyraBlocklist.ADNET_BASE && r.id <= HamyraBlocklist.ADNET_MAX).length,
    }));
    if (st.v) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  const want = 2 * Math.ceil(blocklistMeta.count / (await sw.evaluate(() => HamyraBlocklist.CHUNK))) + (await sw.evaluate(() => HamyraBlocklist.TEST_URLS.length));
  assert(String(st.v).startsWith(blocklistMeta.version + "+r") && st.n === want, `state=${JSON.stringify(st)} want ${want} rules`);
  let ad = st.ad;
  for (let i = 0; i < 120 && !ad; i++) {
    await new Promise((r) => setTimeout(r, 250));
    ad = await sw.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id >= HamyraBlocklist.ADNET_BASE && r.id <= HamyraBlocklist.ADNET_MAX).length);
  }
  assert(ad > 0, "ad-network rules not installed");
  results.push(["INFO", "blocklist install time (since worker start, upper bound)", `${Date.now() - t0} ms`]);
});

const TEST_BAD = "listed-phish.localhost";
await sw.evaluate(async (host) => {
  const rules = HamyraBlocklist.buildRules([host], chrome.runtime.getURL("src/blocked/blocked.html"))
    .map((r, i) => ({ ...r, id: 900000 + i }));
  await chrome.declarativeNetRequest.updateDynamicRules({ addRules: rules });
}, TEST_BAD);

await check("Listed domain -> browser shows our blocked page BEFORE the site loads", async () => {
  await page.goto(`http://${TEST_BAD}:${port}/login-form.html?x=1`).catch(() => {});
  await page.waitForSelector("#host", { timeout: 5000 }).catch(() => { throw new Error("no blocked page; url=" + page.url()); });
  assert(page.url().startsWith(`chrome-extension://${new URL(sw.url()).host}/src/blocked/blocked.html#`), page.url());
  assert((await page.locator("#host").innerText()) === TEST_BAD, await page.locator("#host").innerText());
  assert((await page.locator("#title").innerText()) === "Dangerous site blocked", await page.locator("#title").innerText());
  const served = await page.evaluate(() => document.body.innerText.includes("PIN"));
  assert(served, "blocked page text missing");
  const counts = Object.values(await sw.evaluate(() => chrome.storage.session.get(null)));
  assert(counts.some((c) => c.block === 1), `tab count: ${JSON.stringify(counts)}`);
});

await check("Listed domain inside an iframe -> blocked silently", async () => {
  await page.goto(`http://127.0.0.1:${port}/docs-copy-button.html`);
  await page.evaluate((src) => { const f = document.createElement("iframe"); f.src = src; document.body.append(f); },
    `http://${TEST_BAD}:${port}/login-form.html`);
  await page.waitForTimeout(800);
  const f = page.frames().find((fr) => fr.url().includes(TEST_BAD));
  const loaded = f ? await f.evaluate(() => !!document.querySelector("form")).catch(() => false) : false;
  assert(!loaded, "iframe content loaded");
});

await check("ML1: the model loads in the background and scores a feature vector from a page", async () => {
  const r = await sw.evaluate(() => {
    const M = globalThis.HamyraModel && globalThis.HamyraModel.MODEL, F = globalThis.HamyraFeatures;
    if (!M || !F) return null;
    const v = F.vector({ url: "https://a.localhost/", host: "a.localhost", path: "/", protocol: "https:", title: "x", text: "", fields: [], forms: [], links: { total: 0, ext: 0, same: 0, empty: 0 } });
    return { thr: M.threshold, p: F.score(v, M) };
  });
  assert(r && r.thr > 0.9 && r.p >= 0 && r.p <= 1, JSON.stringify(r));
});

await check("Signed remote update: a site added after release (config blocklist change) is blocked after the rules rebuild", async () => {
  const DELTA = "delta-phish.localhost";
  // the stored config is what refresh() keeps after verifying the signature (verification: unit tests)
  await sw.evaluate(async ([host, base]) => {
    await chrome.storage.local.set({ remoteConfig: { schema: 1, version: "2099-01-01T00:00:00Z", blocklist: { base, add: [host], remove: [] } } });
    await HamyraConfig.loadStored(chrome);
    await HamyraBlocklist.sync(chrome, true);
  }, [DELTA, blocklistMeta.version]);
  await page.goto(`http://${DELTA}:${port}/login-form.html`).catch(() => {});
  await page.waitForSelector("#host", { timeout: 15000 }).catch(() => { throw new Error("not blocked; url=" + page.url()); });
  assert((await page.locator("#host").innerText()) === DELTA);
  const v = await sw.evaluate(async () => (await chrome.storage.local.get("blocklistVersion")).blocklistVersion);
  assert(String(v).includes("+c2099-01-01"), v);
  await sw.evaluate(async () => { await chrome.storage.local.remove("remoteConfig"); await HamyraConfig.loadStored(chrome); await HamyraBlocklist.sync(chrome, true); });
});

await check("Blocked page 'Continue anyway' -> allowed for this session, opens the original URL", async () => {
  await page.goto(`http://${TEST_BAD}:${port}/login-form.html?x=2`).catch(() => {});
  await page.waitForSelector("#details", { timeout: 5000 });
  await page.click("#details");
  await Promise.all([page.waitForURL(`http://${TEST_BAD}:${port}/login-form.html?x=2`), page.click("#continue")]);
  const n = (await sw.evaluate(() => chrome.declarativeNetRequest.getSessionRules())).length;
  assert(n === 1, `session allow rules: ${n}`);
  await sw.evaluate(async () => {
    const ids = (await chrome.declarativeNetRequest.getSessionRules()).map((r) => r.id);
    await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: ids });
  });
});

await check("Blocked page in Bangla when the language is বাংলা", async () => {
  await sw.evaluate(() => HamyraSettings.save(chrome, { lang: "bn" }));
  try {
    await page.goto(`http://${TEST_BAD}:${port}/login-form.html`).catch(() => {});
    await page.waitForSelector("#title", { timeout: 5000 });
    const t = await page.locator("#title").innerText();
    assert(t === "বিপজ্জনক সাইট আটকানো হয়েছে", t);
  } finally {
    await sw.evaluate(() => HamyraSettings.save(chrome, { lang: "auto" }));
  }
});

// ------------------------------------------------------------------ pop-up ad tabs (P1)
// Counts the new tabs the page manages to open during `fn`.
async function newTabsDuring(fn) {
  const opened = [];
  const on = (p) => opened.push(p);
  ctx.on("page", on);
  try { await fn(); await page.waitForTimeout(900); } finally { ctx.off("page", on); }
  for (const p of opened) await p.close().catch(() => {});
  return opened.length;
}
const toastShown = () => page.evaluate(() => !!document.querySelector("hamyra-shield-toast"));
const POP = `http://movies.localhost:${port}/popunder.html`;

await check("P1 click on page text -> ad tab NOT opened, small notice shown", async () => {
  await page.goto(POP);
  const n = await newTabsDuring(() => page.click("#text"));
  assert(n === 0, `tabs opened: ${n}`);
  assert(await toastShown(), "no toast");
  assert((await alertLevel(page)) === "none", "a big warning was shown for a pop-up");
  const counts = Object.values(await sw.evaluate(() => chrome.storage.session.get(null)));
  assert(counts.some((c) => c.kinds && c.kinds.popup >= 1), `tab kinds: ${JSON.stringify(counts)}`);
});

await check("P1 clicking a real link while an ad script opens another site -> ad tab blocked", async () => {
  await page.goto(POP);
  const n = await newTabsDuring(() => page.click("#ownlink"));
  assert(n === 0, `tabs opened: ${n}`);
});

await check("P1 a real button (sign-in pop-up) and a clickable card still open their tab", async () => {
  await page.goto(POP);
  let n = await newTabsDuring(() => page.click("#signin"));
  assert(n === 1, `button: tabs opened: ${n}`);
  n = await newTabsDuring(() => page.click("#card"));
  assert(n === 1, `card: tabs opened: ${n}`);
});

await check("P1 invisible full-page ad link over a player -> click blocked, next click reaches the page", async () => {
  await page.goto(`http://movies.localhost:${port}/popunder-overlay.html`);
  const n = await newTabsDuring(() => page.mouse.click(200, 200));
  assert(n === 0, `tabs opened: ${n}`);
  assert(await toastShown(), "no toast");
  const under = await page.evaluate(() => document.elementFromPoint(200, 200).id);
  assert(under === "player", `top element after the block: ${under}`);
});

const TRICKS = `http://movies.localhost:${port}/popunder-tricks.html`;
// Tabs still open (not closed by the safety net) a moment after the click.
async function tabsLeftAfter(fn) {
  const opened = [];
  const on = (p) => opened.push(p);
  ctx.on("page", on);
  try { await fn(); await page.waitForTimeout(1800); } finally { ctx.off("page", on); }
  const left = opened.filter((p) => !p.isClosed());
  for (const p of left) await p.close().catch(() => {});
  return left.length;
}
await check("P1 trick: pristine window.open from a fresh iframe -> blocked", async () => {
  await page.goto(TRICKS);
  const n = await tabsLeftAfter(() => page.click("#t-iframe"));
  assert(n === 0, `tabs left: ${n}`);
});
await check("P1 trick: hidden form target=_blank (no page hook) -> safety net closes the ad tab", async () => {
  await page.goto(TRICKS);
  const n = await tabsLeftAfter(() => page.click("#t-form"));
  assert(n === 0, `tabs left: ${n}`);
  assert(page.url() === TRICKS, page.url());
});
await check("P1 trick: tab-under -> this tab stays on the page, not sent to the ad", async () => {
  await page.goto(TRICKS);
  await tabsLeftAfter(() => page.click("#t-under"));
  assert(page.url() === TRICKS, `tab was moved to ${page.url()}`);
});

await check("P1 'Allow on this site' -> that site's pop-ups open again; removed afterwards", async () => {
  await page.goto(POP);
  await newTabsDuring(() => page.click("#text"));
  await sw.evaluate(() => chrome.storage.local.set({ popupAllowHosts: ["movies.localhost"] }));
  await page.waitForTimeout(200);
  const n = await newTabsDuring(() => page.click("#text"));
  await sw.evaluate(() => chrome.storage.local.set({ popupAllowHosts: [] }));
  assert(n === 1, `tabs opened after allowing: ${n}`);
  const { stats } = await sw.evaluate(() => chrome.storage.local.get({ stats: {} }));
  assert(stats["popup:block"] >= 1, JSON.stringify(stats));
});

await check("P1 user's own new tab (Ctrl+T) after selecting text on a page is never closed (FP chatgpt.com 2026-12-28)", async () => {
  await page.goto(`http://127.0.0.1:${port}/login-form.html`);
  const box = await page.evaluate(() => { const r = (document.querySelector("h1, p, label") || document.body).getBoundingClientRect(); return { x: r.x, y: r.y + r.height / 2, w: r.width }; });
  await page.mouse.move(box.x + 2, box.y); await page.mouse.down(); await page.mouse.move(box.x + Math.min(200, box.w - 2), box.y, { steps: 5 }); await page.mouse.up();
  // what Ctrl+T does: a new-tab page whose opener is the current tab; the user pastes and presses Enter
  const id = await sw.evaluate(async () => {
    const [cur] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const t = await chrome.tabs.create({ url: "chrome://newtab/", openerTabId: cur.id });
    await new Promise((r) => setTimeout(r, 400));
    await chrome.tabs.update(t.id, { url: "http://example-pasted.localhost:" + location.port });
    return t.id;
  }).catch(() => null);
  await page.waitForTimeout(1800);
  const alive = await sw.evaluate((tid) => chrome.tabs.get(tid).then(() => true, () => false), id);
  if (alive) await sw.evaluate((tid) => chrome.tabs.remove(tid), id);
  assert(id != null && alive, "the user's new tab was closed as a pop-up");
});

// ------------------------------------------------------------------ R16 wallet drainer
// Fake EIP-1193 provider defined by the fixture page itself: no real wallet, no key, no network.
const WALLET = `http://claim-airdrop.localhost:${port}/wallet-drainer.html`;
const walletState = () => page.evaluate(() => ({ result: window.__result, reached: window.__reached }));
await check("R16 wallet: connect passes untouched; unlimited approve is asked first, Cancel -> wallet never sees it (4001)", async () => {
  await page.goto(WALLET);
  await page.waitForTimeout(800);
  await page.click("#accounts");
  await page.waitForFunction(() => window.__result);
  assert((await walletState()).result.startsWith("acc:"), JSON.stringify(await walletState()));
  assert((await alertLevel(page)) === "none", "warned on connect");
  await page.evaluate(() => { window.__result = null; });
  await page.click("#approve");
  await page.waitForTimeout(600);
  assert((await alertLevel(page)) === "block", `level=${await alertLevel(page)}`);
  assert(!(await walletState()).reached.includes("eth_sendTransaction"), "reached the wallet before the user decided");
  await page.keyboard.press("Enter");   // focus is on the primary button: "Cancel the request"
  await page.waitForFunction(() => window.__result);
  const st = await walletState();
  assert(st.result === "err:4001" && !st.reached.includes("eth_sendTransaction"), JSON.stringify(st));
});
await check("R16 wallet: 'I trust this site, continue' -> the request goes on to the wallet", async () => {
  await page.evaluate(() => { window.__result = null; });
  await page.click("#approve");
  await page.waitForTimeout(600);
  assert((await alertLevel(page)) === "block", "not asked");
  await page.keyboard.press("Tab");     // to the secondary button
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => window.__result);
  const st = await walletState();
  assert(st.result === "ok:0xok" && st.reached.includes("eth_sendTransaction"), JSON.stringify(st));
});

// ------------------------------------------------------------------ popup + settings
const extId = new URL(sw.url()).host;
const popupUrl = `chrome-extension://${extId}/src/popup/popup.html`;
const popupText = (p, id) => p.locator(`#${id}`).innerText();

const tabCounts = async () => Object.values(await sw.evaluate(() => chrome.storage.session.get(null)));
await check("Per-tab count: block counted, then reset when the tab opens a new page", async () => {
  await page.goto(`http://bkash-bonus.localhost:${port}/login-form.html`);
  await page.waitForTimeout(1500);
  let counts = await tabCounts();
  assert(counts.length === 1 && counts[0].block === 1 && counts[0].count === 1, `on block page: ${JSON.stringify(counts)}`);
  await page.goto(`http://127.0.0.1:${port}/login-form.html`);
  await page.waitForTimeout(1500);
  counts = await tabCounts();
  assert(counts.length === 0, `after navigating to a clean page: ${JSON.stringify(counts)}`);
});

// ---- new look-alike name from CT logs (src/shared/ct-recent.js) + report card off by default -----
// The listed address is answered by a Playwright route: no real site is contacted.
{
  const CT = createRequire(import.meta.url)("../src/shared/ct-recent.js");
  const [ctHost, [ctBrand, ctSeen]] = Object.entries(CT.hosts).sort((x, y) => (x[1][1] < y[1][1] ? 1 : -1))[0] || ["", ["", ""]];
  const fresh = ctHost && (Date.now() - Date.parse(ctSeen + "T00:00:00Z")) / 86400000 <= 30;
  await check("CT list: a newly seen look-alike name -> warn banner, no form needed", async () => {
    if (!fresh) { results.push(["PASS", "  (CT check skipped: bundled list older than 30 days, rebuild it)", ""]); return; }
    const route = `http://${ctHost}/`;
    const handler = (r) => r.fulfill({ status: 200, contentType: "text/html; charset=utf-8",
      body: "<!doctype html><title>Welcome</title><h1>Download the app</h1><p>Get started in minutes.</p>" });
    await ctx.route(route, handler);
    try {
      await page.goto(route);
      await page.waitForFunction(() => document.querySelector("hamyra-shield-alert"), null, { timeout: 6000 });
      const lvl = await alertLevel(page);
      assert(lvl === "warn", `level ${lvl} on ${ctHost} (${ctBrand})`);
    } finally { await ctx.unroute(route, handler); }
  });
  await check("Report send: background posts only the cleaned report to REPORT_URL (routed, not the real Worker)", async () => {
    const url = await sw.evaluate(() => HamyraConfig.reportUrl());
    assert(/^https:\/\/dhalguard-report\.hamyra\.xyz\//.test(url || ""), `REPORT_URL ${url}`);
    let seen = null;
    const handler = (r) => { seen = { body: r.request().postData(), method: r.request().method() };
      return r.fulfill({ status: 200, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: '{"ok":true}' }); };
    await ctx.route(url, handler);
    try {
      const res = await sw.evaluate((u) => HamyraReport.send(u, { kind: "scam", url: "https://bkash-kyc.top/v?email=a@b.c#x", note: "e2e" }, "0.0.0-e2e"), url);
      assert(seen, "request was not routed (would have reached the real Worker)");
      assert(res.ok, JSON.stringify(res));
      const body = JSON.parse(seen.body);
      assert(seen.method === "POST" && body.url === "https://bkash-kyc.top/v" && !("cookie" in body), seen.body);
    } finally { await ctx.unroute(url, handler); }
  });
  await check("Report card stays hidden when the tab is not a web page", async () => {
    const p = await ctx.newPage();
    await p.goto(popupUrl);
    await p.waitForTimeout(800);
    const shown = await p.evaluate(() => { const c = document.getElementById("report-card"); return !!c && !c.hidden && getComputedStyle(c).display !== "none"; });
    const fb = await p.evaluate(() => ({ dis: document.getElementById("feedback-report").disabled, note: !document.getElementById("feedback-noweb").hidden }));
    await p.close();
    assert(!shown, "report card is visible");
    assert(fb.dis && fb.note, `Settings report button on a non-web tab: ${JSON.stringify(fb)}`);
  });
}

// ---- ad hiding (EasyList element-hiding rules) + YouTube ad module ------------------------------
// Pages are local fixtures; the youtube.com / unb.com.bd / bkash.com addresses are answered by
// Playwright routes, so no real site is contacted.
{
  const AD_HTML = fs.readFileSync(path.join(fixtures, "ad-page.html"), "utf8");
  const YT_HTML = fs.readFileSync(path.join(fixtures, "yt-watch.html"), "utf8");
  const FB_HTML = fs.readFileSync(path.join(fixtures, "fb-feed.html"), "utf8");
  const FB_ROUTE = /^http:\/\/www\.facebook\.com\/fbtest/;
  const fbRoute = (r) => r.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: FB_HTML });
  await ctx.route(FB_ROUTE, fbRoute);
  const AD_JSON = JSON.stringify({ videoDetails: { videoId: "abc" }, adPlacements: [1], playerAds: [2], adSlots: [3] });
  const AD_ROUTE = /^http:\/\/(unb\.com\.bd|www\.bkash\.com)\/adtest/;
  const YT_ROUTE = /^http:\/\/www\.youtube\.com\//;
  const adRoute = (r) => r.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: AD_HTML });
  const ytRoute = (r) => r.request().url().includes("/youtubei/v1/")
    ? r.fulfill({ status: 200, contentType: "application/json", body: AD_JSON })
    : r.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: YT_HTML });
  await ctx.route(AD_ROUTE, adRoute);
  await ctx.route(YT_ROUTE, ytRoute);
  const hidden = (p, sel) => p.evaluate((s) => { const e = document.querySelector(s); return !!e && getComputedStyle(e).display === "none"; }, sel);
  const waitHidden = async (p, sel, want = true, ms = 6000) => {
    const t0 = Date.now(); let h;
    while (Date.now() - t0 < ms) { h = await hidden(p, sel); if (h === want) return true; await p.waitForTimeout(150); }
    return h === want;
  };
  const setSetting = (patch) => sw.evaluate(async (pt) => { const r = await chrome.storage.local.get("settings"); await chrome.storage.local.set({ settings: { ...r.settings, ...pt } }); }, patch);
  const registered = () => sw.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).map((c) => c.id).sort().join(","));
  const waitRegistered = async (want) => { let r; for (let i = 0; i < 80; i++) { r = await registered(); if (r === want) return; await page.waitForTimeout(100); } throw new Error(`registered=${r} want ${want}`); };
  const ytOut = async () => { await page.waitForFunction(() => document.getElementById("out")?.textContent, null, { timeout: 8000 }); return JSON.parse(await page.textContent("#out")); };

  await check("Ad hiding: generic class / id / attribute ads and an ad added later are hidden; article text stays", async () => {
    await waitRegistered("dg-adhide,dg-fb,dg-yt");
    await page.goto(`http://127.0.0.1:${port}/ad-page.html`);
    for (const sel of ["#g-class", "#top_ad", "#g-complex"]) assert(await waitHidden(page, sel), `${sel} not hidden`);
    assert(await waitHidden(page, "#late"), "ad added later not hidden");
    assert(!(await hidden(page, "#content")), "article text hidden");
    assert(!(await hidden(page, "#s-site")), "a site-only rule was applied on another site");
  });

  await check("Ad hiding: a site's own EasyList rules apply on that site (unb.com.bd##.ads)", async () => {
    await page.goto("http://unb.com.bd/adtest");
    assert(await waitHidden(page, "#s-site"), "site rule not applied");
  });

  await check("Ad hiding: nothing is hidden on a bank / MFS site (bkash.com)", async () => {
    await page.goto("http://www.bkash.com/adtest");
    await page.waitForTimeout(2500);
    for (const sel of ["#g-class", "#top_ad", "#g-complex", "#late", "#s-site"]) assert(!(await hidden(page, sel)), `${sel} hidden on bkash.com`);
  });

  await check("YouTube: ad data removed from first load, fetch, XHR and JSON.parse; ad slot hidden; video data kept", async () => {
    await page.goto("http://www.youtube.com/watch?v=abc");
    const out = await ytOut();
    for (const k of ["initial", "fetch", "xhr", "parse"]) assert(JSON.stringify(out[k]) === '["videoDetails"]', `${k}: ${JSON.stringify(out[k])}`);
    assert(await waitHidden(page, "#slot"), "feed ad slot visible");
    assert(!(await hidden(page, "#video-title")), "video title hidden");
    assert(await waitHidden(page, "#toast-nag"), "'Experiencing interruptions?' toast visible");
    assert(!(await hidden(page, "#toast-ok")), "an ordinary toast was hidden");
    await page.waitForSelector("#toast-reused", { state: "attached", timeout: 5000 });
    assert(await waitHidden(page, "#toast-reused", false), "the reused toast stayed hidden for an ordinary message");
    const req = await page.evaluate(() => [
      JSON.stringify({ context: { client: { clientScreen: "WATCH" } }, playbackContext: { contentPlaybackContext: {} } }),
      JSON.stringify({ context: { client: { clientScreen: "WATCH" } } }),
      (() => { const n = document.createElement("yt-notification-action-renderer"); n.id = "toast-new"; n.textContent = "Experiencing interruptions?"; document.body.append(n); return ""; })(),
    ]);
    assert(req[0].includes('"clientScreen":"ADUNIT"'), `player request not rewritten: ${req[0]}`);
    assert(req[1].includes('"clientScreen":"WATCH"'), `non-player JSON changed: ${req[1]}`);
    assert(await waitHidden(page, "#toast-new"), "toast in the newer element is visible");
  });

  await check("YouTube ad blocker OFF -> the player data is left alone; ON again removes ads", async () => {
    await setSetting({ ytads: false });
    await waitRegistered("dg-adhide,dg-fb");
    await page.goto("http://www.youtube.com/watch?v=abc");
    const off = await ytOut();
    assert(off.initial.includes("adPlacements") && off.fetch.includes("adPlacements"), JSON.stringify(off));
    await setSetting({ ytads: true });
    await waitRegistered("dg-adhide,dg-fb,dg-yt");
    await page.goto("http://www.youtube.com/watch?v=abc");
    const on = await ytOut();
    assert(JSON.stringify(on.fetch) === '["videoDetails"]', JSON.stringify(on));
  });

  await check("Ad blocker OFF -> page ads are shown again; ON restores hiding", async () => {
    await setSetting({ adblock: false });
    await waitRegistered("dg-fb,dg-yt");
    await page.goto(`http://127.0.0.1:${port}/ad-page.html`);
    await page.waitForTimeout(2500);
    for (const sel of ["#g-class", "#top_ad", "#g-complex"]) assert(!(await hidden(page, sel)), `${sel} still hidden with the ad blocker off`);
    await setSetting({ adblock: true });
    await waitRegistered("dg-adhide,dg-fb,dg-yt");
  });

  await check("Facebook: posts marked Sponsored (about-ads link, split label with decoys, aria-labelledby, SVG, added later) hidden; friend and normal posts stay", async () => {
    await page.goto("http://www.facebook.com/fbtest");
    for (const sel of ["#ad-link", "#ad-split", "#ad-aria", "#ad-svg"]) assert(await waitHidden(page, sel), `${sel} not hidden`);
    assert(await waitHidden(page, "#ad-late"), "ad added later not hidden");
    assert(!(await hidden(page, "#friend")), "a friend's post that mentions 'sponsored' was hidden");
    assert(!(await hidden(page, "#normal")), "an ordinary post was hidden");
  });

  await check("Facebook sponsored posts OFF -> ads are shown again", async () => {
    await setSetting({ fbads: false });
    await waitRegistered("dg-adhide,dg-yt");
    await page.goto("http://www.facebook.com/fbtest");
    await page.waitForTimeout(2000);
    assert(!(await hidden(page, "#ad-link")), "still hidden with the switch off");
    await setSetting({ fbads: true });
    await waitRegistered("dg-adhide,dg-fb,dg-yt");
  });

  await ctx.unroute(FB_ROUTE, fbRoute);
  await ctx.unroute(AD_ROUTE, adRoute);
  await ctx.unroute(YT_ROUTE, ytRoute);
}

await check("Totals (storage.local) count every kind of block", async () => {
  const { stats } = await sw.evaluate(() => chrome.storage.local.get({ stats: {} }));
  assert(stats["clickfix:block"] >= 1 && stats["lookalike:block"] >= 1, `stats=${JSON.stringify(stats)}`);
});
await check("Site memory: hosts where something was caught are kept (for cookie clean-up); clean pages are not", async () => {
  await page.waitForTimeout(2500);   // background writes in batches
  const { siteMemory } = await sw.evaluate(() => chrome.storage.local.get({ siteMemory: {} }));
  const m = siteMemory["bkash-bonus.localhost"];
  assert(m && m.kinds.lookalike >= 1 && m.block >= 1, JSON.stringify(siteMemory).slice(0, 300));
  assert(!siteMemory["127.0.0.1"], "a loopback/clean host was remembered");
});

const popup = await ctx.newPage();
const tabTo = (p, v) => p.click(`#tabs [data-view=${v}]`);
await check("First open: short welcome (protection already on), Skip -> Home; not shown again", async () => {
  await popup.goto(popupUrl);
  await popup.waitForSelector("#view-welcome:not([hidden])");
  assert(await popup.isHidden("#tabs"), "tabs shown during welcome");
  assert((await popupText(popup, "status")) === "Protection on", "protection not on before setup");
  await popup.click("#welcome-next");
  assert(await popup.isVisible("#welcome-check"), "no optional extension-check step");
  await popup.click("#welcome-skip");
  await popup.waitForSelector("#view-home:not([hidden])");
  const granted = await sw.evaluate(() => chrome.permissions.contains({ permissions: ["management"] }));
  assert(granted === false, "skip still asked for management");
  await popup.reload();
  await popup.waitForSelector("#view-home:not([hidden])");
});
await check("Popup renders: status on, both guards on, totals shown", async () => {
  await popup.goto(popupUrl);
  await popup.waitForSelector("#status.on");
  assert((await popupText(popup, "status")) === "Protection on", await popupText(popup, "status"));
  assert(await popup.isChecked("#guard-scam") && await popup.isChecked("#guard-blocklist") && await popup.isChecked("#guard-adblock") && await popup.isChecked("#guard-downloads") && (await popup.$$(".toggle input[id^=guard-]")).length === 4, "guards not on");
  assert(Number(await popupText(popup, "stat-block")) >= 2, `blocks=${await popupText(popup, "stat-block")}`);
  // shipped build: "management" is optional and not granted, so the audit waits for a click
  await tabTo(popup, "check");
  assert(await popup.isVisible("#audit-run") && await popup.isHidden("#audit-result"), "audit ran without consent");
  await tabTo(popup, "home");
  const granted = await sw.evaluate(() => chrome.permissions.contains({ permissions: ["management"] }));
  assert(granted === false, "management granted at install");
});

// The popup normally opens over the page the user is on. Automation can't click the toolbar,
// so the popup is opened as a tab with tabs.query stubbed to return a real page tab.
async function popupOver(url) {
  await page.goto(url);
  await page.waitForTimeout(1500);
  const id = await sw.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => t.url === u).id, url);
  const p = await ctx.newPage();
  const errors = [];
  p.on("pageerror", (e) => errors.push(String(e)));
  await p.addInitScript(({ id, url }) => {
    const orig = chrome.tabs.query.bind(chrome.tabs);
    chrome.tabs.query = async (q) => (q && q.active ? [{ id, url }] : orig(q));
  }, { id, url });
  await p.goto(popupUrl);
  await p.waitForSelector("#status.on");
  await p.waitForTimeout(400);
  return { p, errors };
}
await check("Popup over a real page with a block: names the host, says what was found, no script error", async () => {
  const { p, errors } = await popupOver(`http://bkash-bonus.localhost:${port}/login-form.html`);
  assert((await popupText(p, "page-host")) === "bkash-bonus.localhost", await popupText(p, "page-host"));
  assert((await p.getAttribute("#page-count", "class")) === "danger", `class=${await p.getAttribute("#page-count", "class")}`);
  assert(await p.locator("#page-count .kinds").count() === 1, "no kind listed");
  assert(Number(await popupText(p, "stat-pages")) >= 1, `pages today=${await popupText(p, "stat-pages")}`);
  assert(!errors.length, errors.join(" | "));
  await p.close();
});
await check("Popup over a clean page (nothing found): 'nothing found', no script error (the old cur=null crash)", async () => {
  const { p, errors } = await popupOver(`http://127.0.0.1:${port}/security-article.html`);
  assert((await popupText(p, "page-host")) === "127.0.0.1", await popupText(p, "page-host"));
  assert((await p.getAttribute("#page-count", "class")) === "muted", `class=${await p.getAttribute("#page-count", "class")}`);
  assert(!errors.length, errors.join(" | "));
  await p.click("#act-range button[data-range='1']");
  assert((await p.getAttribute("#act-range button[data-range='1']", "aria-selected")) === "true", "range tab not selected");
  // each page counted once: safe + warned + blocked never exceeds pages checked
  const [pg, sf, wn, bl] = await Promise.all(["stat-pages", "stat-safe", "stat-warn", "stat-block"].map(async (i) => Number((await popupText(p, i)).replace(/,/g, ""))));
  assert(bl >= 2 && sf + wn + bl === Math.max(pg, wn + bl), `pages ${pg}, safe ${sf}, warned ${wn}, blocked ${bl}`);
  await p.close();
});

await check("Scam page warning OFF in popup -> demo page shows nothing (applies without reload)", async () => {
  await page.goto(`http://127.0.0.1:${port}/clickfix-demo.html`);
  await page.waitForTimeout(1200);
  assert((await alertLevel(page)) === "warn", "precondition: warn while guard is on");
  await tabTo(popup, "protect");
  await popup.click("label:has(#guard-scam)");
  await popup.waitForSelector("#status:has-text('Partly on')");
  await page.goto(`http://127.0.0.1:${port}/clickfix-demo.html`);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "none", `level=${await alertLevel(page)}`);
});

await check("All guards OFF -> status 'Protection off' + grey logo + DNR rules removed; ON again restores", async () => {
  await tabTo(popup, "protect");
  await popup.click("label:has(#guard-blocklist)");
  await popup.click("label:has(#guard-adblock)");
  await popup.click("label:has(#guard-downloads)");
  await popup.waitForSelector("#status.off");
  const off = (await sw.evaluate(() => chrome.storage.local.get("settings"))).settings;
  assert(!off.adblock && !off.ytads && !off.fbads && !off.popups && !off.clickfix && !off.lookalike, JSON.stringify(off));
  assert((await popup.getAttribute("#logo", "src")).includes("icon-off"), "logo not grey");
  const ourRules = () => sw.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id < 900000).length);
  let n = -1;
  for (let i = 0; i < 40 && n !== 0; i++) { n = await ourRules(); if (n) await popup.waitForTimeout(250); }
  assert(n === 0, `blocklist rules still installed: ${n}`);
  await popup.click("label:has(#guard-scam)");
  await popup.click("label:has(#guard-blocklist)");
  await popup.click("label:has(#guard-adblock)");
  await popup.click("label:has(#guard-downloads)");
  await popup.waitForSelector("#status.on:has-text('Protection on')");
  for (let i = 0; i < 240 && n === 0; i++) { n = await ourRules(); if (!n) await popup.waitForTimeout(250); }
  assert(n > 0, "blocklist rules not reinstalled");
  const s = await sw.evaluate(() => chrome.storage.local.get("settings"));
  assert(["clickfix", "lookalike", "blocklist", "adblock", "ytads", "fbads", "popups", "downloads"].every((k) => s.settings[k]), JSON.stringify(s));
});

await check("'Trust this site' on the overlay -> listed in popup -> Remove brings the warning back", async () => {
  const lookalike = `http://bkash-bonus.localhost:${port}/login-form.html`;
  await page.goto(lookalike);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "block", "precondition: block");
  await page.locator("hamyra-shield-alert").evaluate(() => {}); // closed shadow root: click via keyboard
  await page.keyboard.press("Tab");   // focus moves from primary ("Leave") to secondary ("trust")
  await page.keyboard.press("Enter");
  await page.waitForTimeout(300);
  assert((await alertLevel(page)) === "none", "overlay did not close");
  await popup.reload();
  await tabTo(popup, "settings");
  await popup.waitForSelector("#trusted-list li");
  assert((await popupText(popup, "trusted-list")).includes("bkash-bonus.localhost"), "host not listed");
  await page.goto(lookalike);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "none", "trusted host still warned");
  await popup.click("#trusted-list li button");
  await popup.waitForSelector("#trusted-empty:not([hidden])");
  await page.goto(lookalike);
  await page.waitForTimeout(1500);
  assert((await alertLevel(page)) === "block", `after remove level=${await alertLevel(page)}`);
});

await check("Language: switch to বাংলা in the popup -> popup and warnings in Bangla; back to automatic -> English", async () => {
  await popup.goto(popupUrl);
  await tabTo(popup, "settings");
  await popup.selectOption("#lang", "bn");
  await popup.waitForSelector("#status:has-text('সুরক্ষা চালু')");
  await page.goto(`http://bkash-bonus.localhost:${port}/login-form.html`);
  await page.waitForTimeout(1500);
  const lang = await page.evaluate(() => document.querySelector("hamyra-shield-alert")?.getAttribute("lang"));
  assert(lang === "bn", `overlay lang=${lang}`);
  await popup.selectOption("#lang", "auto");
  await popup.waitForSelector("#status:has-text('Protection on')");
});

// ------------------------------------------------------------------ risky downloads
const startDownload = (name) => page.evaluate((n) => { const a = document.createElement("a"); a.href = "/dl/" + n; a.download = n; document.body.append(a); a.click(); a.remove(); }, name);
await check("Risky download: 'Payment.pdf.exe' -> warning page explains, 'Delete the file' removes it", async () => {
  await page.goto(`http://127.0.0.1:${port}/login-form.html`);
  const opened = ctx.waitForEvent("page", { predicate: (p) => p.url().includes("/src/download/download.html"), timeout: 10000 });
  await startDownload("Payment.pdf.exe");
  const w = await opened;
  await w.waitForSelector("#title:not(:empty)");
  assert((await w.locator("#title").innerText()).includes("Dangerous download"), await w.locator("#title").innerText());
  assert((await w.locator("#file").innerText()).includes("Payment.pdf.exe"), "file name not shown");
  assert((await w.locator("#reason").innerText()).includes("program"), "no reason");
  await w.click("#delete");
  await w.waitForSelector("#status:not([hidden])");
  const left = await sw.evaluate(() => chrome.downloads.search({ urlRegex: "Payment" }));
  assert(left.length === 0, `still listed: ${JSON.stringify(left.map((d) => [d.filename, d.state, d.exists]))}`);
  await w.close();
});
await check("Ordinary download (an installer from a normal page) is not interrupted", async () => {
  let warned = false;
  const on = (p) => { if (p.url().includes("/src/download/")) warned = true; };
  ctx.on("page", on);
  await startDownload("vlc-3.0.21-win64.exe");
  await page.waitForTimeout(2500);
  ctx.off("page", on);
  assert(!warned, "a warning page opened for a normal installer");
  const [d] = await sw.evaluate(() => chrome.downloads.search({ urlRegex: "vlc-3" }));
  assert(d && d.state === "complete", JSON.stringify(d));
});
await check("Risky download warning OFF -> a script file downloads without a warning", async () => {
  await sw.evaluate(async () => { const r = await chrome.storage.local.get("settings"); await chrome.storage.local.set({ settings: { ...r.settings, downloads: false } }); });
  let warned = false;
  const on = (p) => { if (p.url().includes("/src/download/")) warned = true; };
  ctx.on("page", on);
  await startDownload("fix.hta");
  await page.waitForTimeout(2500);
  ctx.off("page", on);
  await sw.evaluate(async () => { const r = await chrome.storage.local.get("settings"); await chrome.storage.local.set({ settings: { ...r.settings, downloads: true } }); });
  assert(!warned, "warned while switched off");
});

// ------------------------------------------------------------------ my blocked sites
await check("My blocked sites: add in the popup -> the site shows 'You blocked this site' -> remove and open", async () => {
  await popup.goto(popupUrl);
  await tabTo(popup, "settings");
  await popup.fill("#myblock-input", "https://www.blocked-by-me.localhost/anything");
  await popup.click("#myblock-form button[type=submit]");
  await popup.waitForSelector("#myblock-list li");
  assert((await popup.locator("#myblock-list").innerText()).includes("blocked-by-me.localhost"), "not listed");
  await popup.fill("#myblock-input", "not a site");
  await popup.click("#myblock-form button[type=submit]");
  await popup.waitForSelector("#myblock-msg:not([hidden])");
  let rule = null;
  for (let i = 0; i < 60 && !rule; i++) { rule = await sw.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).find((r) => r.id === 200000)); if (!rule) await page.waitForTimeout(250); }
  assert(rule, "custom block rule not installed: " + JSON.stringify(await sw.evaluate(() => chrome.storage.local.get("customBlock"))));
  await page.goto(`http://shop.blocked-by-me.localhost:${port}/login-form.html`).catch(() => {});
  await page.waitForSelector("#title:not(:empty)");
  assert(page.url().includes("/src/blocked/blocked.html?r=custom"), page.url());
  assert((await page.locator("#title").innerText()).includes("You blocked this site"), await page.locator("#title").innerText());
  await page.click("#details");
  await page.click("#continue");
  await page.waitForURL(/blocked-by-me\.localhost:\d+\/login-form\.html/);
  const { customBlock } = await sw.evaluate(() => chrome.storage.local.get({ customBlock: [] }));
  assert(customBlock.length === 0, JSON.stringify(customBlock));
});

// ------------------------------------------------------------------ backup / restore
await check("Backup: export file has settings + lists only; import shows what changes, then applies", async () => {
  await sw.evaluate(() => chrome.storage.local.set({ customBlock: ["mine.example"], trustedHosts: [] }));
  const b = await ctx.newPage();
  b.on("pageerror", (x) => console.log("BACKUP PAGEERROR", String(x).slice(0, 300)));
  b.on("console", (m) => { if (m.type() === "error") console.log("BACKUP CONSOLE", m.text().slice(0, 300)); });
  await b.goto(`chrome-extension://${extId}/src/backup/backup.html`);
  await b.waitForFunction(() => document.title.includes("Back up"));   // handlers are attached right after the title
  // capture the file the page hands to the browser (Playwright does not report downloads from extension pages)
  await b.evaluate(() => { const o = URL.createObjectURL; URL.createObjectURL = (blob) => { window.__blob = blob; return o.call(URL, blob); };
    const c = HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click = function () { window.__name = this.download; return c.call(this); }; });
  await b.click("#export");
  await b.waitForSelector("#exported:not([hidden])", { timeout: 6000 }).catch(async () => {
    const diag = await b.evaluate(async () => { try { const s = await HamyraSettings.load(chrome); const t = HamyraBackup.build({ settings: s }); return "build ok " + t.length + " blob=" + !!window.__blob + " name=" + window.__name; } catch (x) { return "ERR " + x.stack; } });
    throw new Error("export did not finish: " + diag);
  });
  const name = await b.evaluate(() => window.__name);
  assert(/^dhalguard-settings-\d{4}-\d{2}-\d{2}\.json$/.test(name), name);
  const exported = JSON.parse(await b.evaluate(() => window.__blob.text()));
  assert(exported.format === "hamyra-shield-settings" && exported.customBlock.includes("mine.example"), JSON.stringify(exported).slice(0, 200));
  assert(!("activity" in exported) && !("siteMemory" in exported) && !("stats" in exported), "browsing data in the backup");
  const evil = { ...exported, settings: { ...exported.settings, popups: false }, trustedHosts: ["imported.example"], customBlock: ["other.example"] };
  await b.setInputFiles("#file", { name: "backup.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(evil)) });
  await b.waitForSelector("#preview:not([hidden])");
  const pv = await b.locator("#changes").innerText();
  assert(pv.includes("Turn OFF") && pv.includes("imported.example") && pv.includes("other.example"), pv);
  assert(await b.locator("#trust-warn").isVisible(), "no warning for a file that turns protection off");
  await b.click("#apply");
  await b.waitForSelector("#applied:not([hidden])");
  const st = await sw.evaluate(() => chrome.storage.local.get(["settings", "customBlock", "trustedHosts"]));
  assert(st.settings.popups === false && st.customBlock.join() === "mine.example,other.example" && st.trustedHosts.join() === "imported.example", JSON.stringify(st));
  await b.setInputFiles("#file", { name: "x.json", mimeType: "application/json", buffer: Buffer.from("{\"format\":\"something-else\"}") });
  await b.waitForSelector("#error:not([hidden])");
  await sw.evaluate(async () => { const r = await chrome.storage.local.get("settings"); await chrome.storage.local.set({ settings: { ...r.settings, popups: true }, customBlock: [], trustedHosts: [] }); });
  await b.close();
});

await ctx.close();
server.close();
fs.rmSync(userDataDir, { recursive: true, force: true });

// ------------------------------------------------------------------ extension audit
// Second browser: a copy of our extension with "management" granted up front (a permission
// prompt cannot be clicked in automation), next to a code-free fixture extension that only
// requests clipper-like permissions and is loaded unpacked.
{
  const auditDir = fs.mkdtempSync(path.join(os.tmpdir(), "hs-ext-audit-"));
  fs.cpSync(extDir, auditDir, { recursive: true, filter: (src) => !/[\\/](node_modules|test)([\\/]|$)/.test(src.slice(extDir.length)) });
  const man = JSON.parse(fs.readFileSync(path.join(auditDir, "manifest.json"), "utf8"));
  man.permissions.push("management", "browsingData");
  fs.writeFileSync(path.join(auditDir, "manifest.json"), JSON.stringify(man));
  const fake = path.join(fixtures, "suspicious-extension");
  const cookieFake = path.join(fixtures, "cookie-extension");
  const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), "hs-e2e-audit-"));
  const ctx2 = await chromium.launchPersistentContext(dir2, {
    executablePath: findChromium(), headless: false,
    args: [`--disable-extensions-except=${auditDir},${fake},${cookieFake}`, `--load-extension=${auditDir},${fake},${cookieFake}`, "--headless=new"],
  });
  let [sw2] = ctx2.serviceWorkers();
  if (!sw2) sw2 = await ctx2.waitForEvent("serviceworker", { timeout: 10000 });
  const p2 = await ctx2.newPage();
  p2.on("pageerror", (e) => console.log("P2 PAGEERROR", String(e).slice(0, 300)));
  p2.on("console", (m) => { if (m.type() === "error") console.log("P2 CONSOLE", m.text().slice(0, 300)); });
  await sw2.evaluate(() => chrome.storage.local.set({ onboarded: true }));
  await p2.goto(`chrome-extension://${new URL(sw2.url()).host}/src/popup/popup.html`);
  await p2.click("#tabs [data-view=check]");

  await check("Audit: unpacked clipper-like extension flagged HIGH with reasons; our own extension not listed", async () => {
    await p2.waitForSelector("#audit-list li", { timeout: 5000 });
    const items = await p2.$$eval("#audit-list > li", (lis) => lis.map((li) => ({
      name: li.querySelector(".name").textContent, risk: li.dataset.risk,
      why: [...li.querySelectorAll(".why li")].map((x) => x.textContent).join(" | ") })));
    const fakeItem = items.find((i) => i.name.startsWith("HS test fixture: fake clipper"));
    assert(fakeItem, `fixture not listed: ${JSON.stringify(items)}`);
    assert(fakeItem.risk.includes("high"), `risk=${fakeItem.risk}`);
    assert(/unpacked/.test(fakeItem.why) && /clipboard/.test(fakeItem.why), `why=${fakeItem.why}`);
    assert(!items.some((i) => i.name === "DhalGuard"), "audit lists itself");
    assert((await p2.locator("#audit-summary").getAttribute("class")) === "summary danger", "summary not danger");
  });

  await check("Login access shown as a neutral fact on the extension (no separate red section)", async () => {
    const chips = await p2.$$eval("#audit-list > li", (lis) => Object.fromEntries(lis.map((li) => [li.querySelector(".name").textContent,
      [...li.querySelectorAll(".chips .chip")].map((c) => `${c.className}:${c.textContent}`)])));
    const cookie = Object.entries(chips).find(([n]) => n.startsWith("HS test fixture: fake session reader"));
    const clip = Object.entries(chips).find(([n]) => n.startsWith("HS test fixture: fake clipper"));
    assert(cookie && cookie[1].includes("chip:Can read logins on all sites"), JSON.stringify(chips));
    assert(clip && !clip[1].some((c) => /logins/.test(c)), JSON.stringify(clip));
    assert(await p2.locator("#sess-list").count() === 0, "old sessions section still there");
  });

  await check("Sites to clean up: clears cookies of the chosen caught site only; other sites and Hamyra data stay", async () => {
    await ctx2.addCookies([{ name: "sid", value: "x", url: "http://scam-shop.test/" }, { name: "sid", value: "y", url: "http://bank-i-use.test/" }]);
    await sw2.evaluate(() => chrome.storage.local.set({ trustedHosts: ["keep.example"],
      siteMemory: { "scam-shop.test": { first: Date.now(), last: Date.now(), kinds: { shop: 1 }, block: 0 },
        // a blocked pop-up ad tab is not a problem with the site: never offered for cookie clean-up
        "www.youtube.com": { first: Date.now(), last: Date.now(), kinds: { popup: 2 }, block: 2 },
        "flow.google.com": { first: Date.now(), last: Date.now(), kinds: { download: 5 }, block: 0 } } }));
    await p2.reload(); await p2.click("#tabs [data-view=check]");
    await p2.waitForSelector("#sites-list li", { timeout: 8000 }).catch(async () => {
      console.log("DBG p2 url", p2.url(), "views:", await p2.evaluate(() => [...document.querySelectorAll(".view")].map((v) => v.id + (v.hidden ? ":h" : ":V")).join(" ")));
      console.log("DBG check text", (await p2.locator("#view-check").innerText()).slice(0, 600).replace(/\n+/g, " | "));
      throw new Error("sites list empty");
    });
    const listText = await p2.locator("#sites-list").innerText();
    assert(listText.includes("scam-shop.test"), "caught site not listed");
    assert(!listText.includes("youtube"), "a pop-up-only site was offered for cookie clean-up");
    assert(!listText.includes("flow.google"), "a site with only file-download warnings was offered for cookie clean-up");
    // a warning-only site is the user's call: not ticked by default
    const box = p2.locator('#sites-list input[value="scam-shop.test"]');
    assert(!(await box.isChecked()), "warning-only site ticked by default");
    await box.check();
    await p2.click("#sites-clear");
    await p2.waitForSelector("#sites-msg:not([hidden])", { timeout: 10000 });
    assert((await ctx2.cookies("http://scam-shop.test/")).length === 0, "caught site's cookie still there");
    assert((await ctx2.cookies("http://bank-i-use.test/")).length === 1, "another site's cookie was deleted");
    const st = await sw2.evaluate(() => chrome.storage.local.get(["trustedHosts", "siteMemory"]));
    assert(st.trustedHosts[0] === "keep.example" && !st.siteMemory["scam-shop.test"], JSON.stringify(st));
  });

  await check("Audit: 'Bondho koro' really disables the flagged extension", async () => {
    const id = await p2.locator("#audit-list > li", { hasText: "HS test fixture: fake clipper" }).getAttribute("data-id");
    await p2.locator(`#audit-list > li[data-id="${id}"] button[data-act=disable]`).click();
    await p2.waitForSelector(`#audit-list > li[data-id="${id}"] .tags .chip:text("Off")`);
    const info = await p2.evaluate((x) => chrome.management.get(x), id);
    assert(info.enabled === false, `enabled=${info.enabled}`);
  });

  await check("'I trust this' moves an extension out of the flagged list; trust lapses if its permissions change", async () => {
    const id = await p2.locator("#audit-list > li", { hasText: "fake session reader" }).getAttribute("data-id");
    await p2.locator(`#audit-list > li[data-id="${id}"] button[data-act=trust]`).click();
    await p2.waitForSelector(`#audit-info-list > li[data-id="${id}"]`, { state: "attached" });
    const { trustedExtensions } = await p2.evaluate(() => chrome.storage.local.get("trustedExtensions"));
    assert(trustedExtensions[id] && trustedExtensions[id].includes("cookies"), JSON.stringify(trustedExtensions));
    const lapsed = await p2.evaluate(([x]) => HamyraAudit.auditAll([{ id: x, name: "n", permissions: ["cookies", "debugger"], hostPermissions: ["<all_urls>"], installType: "development" }],
      { trusted: { [x]: "cookies|<all_urls>" } })[0].risk, [id]);
    assert(lapsed === "high", `after a permission change: ${lapsed}`);
  });

  await check("Audit: 'Permission ferot nin' reports when the browser refuses (test build has it as required)", async () => {
    // The shipped build asks for "management" as OPTIONAL, so remove() succeeds there. This test
    // copy has it REQUIRED (no prompt in automation), which the browser refuses to remove: the
    // popup must say so instead of silently doing nothing.
    await p2.click("#audit-revoke");
    await p2.waitForSelector("#audit-revoke[disabled]");
    assert((await p2.locator("#audit-revoke").innerText()).includes("didn't allow"), "no failure message");
  });

  await ctx2.close();
  fs.rmSync(dir2, { recursive: true, force: true });
  fs.rmSync(auditDir, { recursive: true, force: true });
}

for (const [s, n, d] of results) console.log(`${s.padEnd(5)} ${n}${d ? "  — " + d : ""}`);
const failed = results.filter((r) => r[0] === "FAIL").length;
console.log(`RESULT: ${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
