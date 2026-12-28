// Hamyra Shield: false positives on REAL Bangladesh login, payment and checkout pages (2026-12-28).
//
//   node benchmark/fp-bd-login.mjs
//
// Why: the real-world runs so far used home pages, where most rules never act. Our rules act where
// a page asks for a password, PIN, OTP, wallet number or card: exactly the pages of BD banks, MFS,
// telco self-care, payment gateways and shops. A wrong warning there is the worst false positive.
//
// Sample (NEW: none of these pages was used to build or tune a rule; the four BD sites of the
// social-login run, daraz / rokomari / bikroy / chaldal, are left out):
//   - the official home page of every BD bank, MFS, telco and shop in our brand list, plus well-known
//     BD shops, payment gateways and banks that are not in it;
//   - from each home page, up to 3 links the site itself offers for log in / internet banking /
//     self-care / cart / checkout (any domain: banks often use a separate internet-banking domain);
//   - on a page without a visible password field, the page's own "Log in" button is clicked.
// Expected verdict everywhere: no warning. Every warning is listed with the rule that fired.
// Safety: legitimate sites only, nothing typed, headless Chromium with a throw-away profile.
import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(here, "..");
const require = createRequire(path.join(extDir, "package.json"));
const { chromium } = require("playwright-core");
const { findChromium } = await import("file:///" + path.join(extDir, "test/chromium.mjs").replace(/\\/g, "/"));
const { BRANDS } = require("./src/shared/brands.js");
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now();
const log = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(0)}s]`, ...a);
const within = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), ms))]);

const USED_BEFORE = /(^|\.)(daraz\.com\.bd|rokomari\.com|bikroy\.com|chaldal\.com)$/;
const fromBrands = BRANDS.filter((b) => ["mfs", "bank", "telco", "ecommerce"].includes(b.sector))
  .map((b) => ({ sector: b.sector, host: b.domains[0] })).filter((s) => !USED_BEFORE.test(s.host));
const EXTRA = [
  ["ecommerce", "www.pickaboo.com"], ["ecommerce", "www.othoba.com"], ["ecommerce", "www.shajgoj.com"], ["ecommerce", "www.foodpanda.com.bd"],
  ["ecommerce", "pathao.com"], ["ecommerce", "www.startech.com.bd"], ["ecommerce", "www.ryans.com"], ["ecommerce", "www.aarong.com"],
  ["ecommerce", "www.waltonplaza.com.bd"], ["ecommerce", "www.ajkerdeal.com"], ["ecommerce", "www.shohoz.com"], ["ecommerce", "www.gozayaan.com"],
  ["ecommerce", "www.bdtickets.com"], ["ecommerce", "www.bdjobs.com"], ["ecommerce", "www.sheba.xyz"], ["ecommerce", "www.apex4u.com"],
  ["gateway", "www.sslcommerz.com"], ["gateway", "aamarpay.com"], ["gateway", "www.shurjopay.com.bd"], ["gateway", "portwallet.com"],
  ["mfs", "www.upaybd.com"], ["bank", "www.dutchbanglabank.com"], ["bank", "www.bracbank.com"], ["bank", "www.thecitybank.com"],
  ["bank", "www.islamibankbd.com"], ["bank", "www.pubalibangla.com"], ["bank", "www.bankasia-bd.com"], ["bank", "www.onebank.com.bd"],
  ["bank", "www.nccbank.com.bd"], ["bank", "www.jamunabank.com.bd"], ["bank", "www.citytouch.com.bd"], ["bank", "www.standardbankbd.com"],
].map(([sector, host]) => ({ sector, host }));
const seen = new Set();
const SEEDS = [...fromBrands, ...EXTRA].filter((s) => { const k = s.host.replace(/^www\./, ""); if (seen.has(k)) return false; seen.add(k); return true; });

const LINK_RE = /\b(log ?in|sign ?in|internet banking|online banking|e-?banking|i-?banking|net ?banking|my ?account|self ?care|merchant (portal|login)|cart|checkout|my ?gp|my ?robi|my ?bl)\b|লগ ?ইন|লগইন|সাইন ?ইন|ইন্টারনেট ব্যাংকিং|কার্ট/i;
const LOGIN_TRIGGER = /^\s*(log ?in|sign ?in|login|log in \/ sign up|login \/ register|লগ ?ইন|লগইন|সাইন ?ইন)\s*$/i;

const probe = () => {
  const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const inputs = [...document.querySelectorAll("input")].filter(vis);
  const pw = inputs.filter((i) => i.type === "password").length;
  const secret = inputs.filter((i) => /tel|number/.test(i.type) || /otp|pin|phone|mobile|wallet|account|card/i.test(`${i.name} ${i.id} ${i.placeholder} ${i.getAttribute("aria-label") || ""}`)).length;
  const h = document.querySelector("hamyra-shield-alert");
  const a = (n) => (h ? h.getAttribute(n) : null);
  return { title: document.title.slice(0, 60), href: location.href.slice(0, 160), pw, secret,
    level: a("data-level"), rule: a("data-rule"), reason: a("data-reason"), brand: a("data-brand") };
};
const links = (src) => {
  const re = new RegExp(src, "i"), out = [];
  for (const a of document.querySelectorAll("a[href]")) {
    const t = `${(a.textContent || "").trim().slice(0, 60)} ${a.getAttribute("aria-label") || ""} ${a.title || ""}`;
    if (!/^https?:/.test(a.href) || a.href.includes("#") && a.href.split("#")[0] === location.href.split("#")[0]) continue;
    if (re.test(t) || /\/(login|signin|sign-in|auth|account|cart|checkout|ibanking|internet-?banking)\b/i.test(new URL(a.href).pathname)) out.push(a.href.split("#")[0]);
  }
  return [...new Set(out)].slice(0, 3);
};

const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), "hs-bdlogin-")), {
  executablePath: findChromium(), headless: false, locale: "en-US", viewport: { width: 1280, height: 860 }, acceptDownloads: false,
  userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0 Safari/537.36",
  args: ["--headless=new", `--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`] });
let [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 20000 });
for (let i = 0; i < 240 && !(await sw.evaluate(() => chrome.storage.local.get("blocklistVersion"))).blocklistVersion; i++) await sleep(250);

async function open(url, { follow = false, clickLogin = true } = {}) {
  const p = await within(ctx.newPage(), 15000).catch(() => null);
  if (!p) return { url, err: "newPage" };
  p.on("dialog", (d) => d.dismiss().catch(() => {}));
  const r = { url };
  try {
    await within(p.goto(url, { waitUntil: "load", timeout: 25000 }), 30000).catch((e) => { r.err = String(e.message).split("\n")[0].slice(0, 80); });
    await sleep(3500);
    if (follow) r.next = await within(p.evaluate(links, LINK_RE.source), 6000).catch(() => []);
    if (clickLogin && !(await within(p.evaluate(() => !!document.querySelector("input[type=password]")), 5000).catch(() => true))) {
      r.clicked = await within(p.evaluate((src) => { const re = new RegExp(src, "i");
        const el = [...document.querySelectorAll("a,button,[role=button],span,div")].find((e) => e.children.length <= 2 && re.test(e.textContent || "") && e.getBoundingClientRect().width > 0);
        if (el && !(el.tagName === "A" && el.target === "_blank")) { el.click(); return true; } return false; }, LOGIN_TRIGGER.source), 6000).catch(() => false);
      if (r.clicked) await sleep(3500);
    }
    Object.assign(r, await within(p.evaluate(probe), 8000).catch(() => ({})));
  } catch (e) { r.err = e.message.slice(0, 80); }
  await within(p.close(), 8000).catch(() => {});
  return r;
}

const rows = [];
let k = 0;
await Promise.all(Array.from({ length: 3 }, async () => {
  while (k < SEEDS.length) {
    const s = SEEDS[k++];
    const home = await within(open(`https://${s.host}/`, { follow: true, clickLogin: false }), 80000).catch(() => ({ url: s.host, err: "cap" }));
    rows.push({ ...s, kind: "home", ...home });
    for (const u of home.next || []) rows.push({ ...s, kind: "login/checkout", ...(await within(open(u), 80000).catch(() => ({ url: u, err: "cap" }))) });
    log(`${s.host}: ${1 + (home.next || []).length} pages`);
  }
}));
await ctx.close();

// ------------------------------------------------------------------ report
const loaded = rows.filter((r) => r.href && !r.err?.startsWith("net::"));
const cred = loaded.filter((r) => r.pw > 0 || r.secret > 0);
const fp = loaded.filter((r) => r.level === "warn" || r.level === "block");
const n = cred.length, k0 = fp.filter((r) => r.pw > 0 || r.secret > 0).length;
const wilsonHi = (k1, n1) => { if (!n1) return null; const z = 1.96, p = k1 / n1, d = 1 + z * z / n1; return ((p + z * z / (2 * n1) + z * Math.sqrt(p * (1 - p) / n1 + z * z / (4 * n1 * n1))) / d) * 100; };
const day = new Date().toISOString().slice(0, 10);
const by = (sec) => cred.filter((r) => r.sector === sec).length;
const md = `# Bangladesh login, payment and checkout pages: false positives (${day})

Written for: the Hamyra team, checking that real BD bank / MFS / telco / shop sign-in pages get no warning.

Extension ${manifest.version}, headless Chromium, throw-away profile. Sample written before the run; none of these pages was used to build or tune a rule.

- Sites (seeds): **${SEEDS.length}** (${SEEDS.filter((s) => s.sector === "bank").length} banks, ${SEEDS.filter((s) => s.sector === "mfs").length} MFS, ${SEEDS.filter((s) => s.sector === "telco").length} telcos, ${SEEDS.filter((s) => s.sector === "ecommerce").length} shops, ${SEEDS.filter((s) => s.sector === "gateway").length} payment gateways).
- Pages opened: ${rows.length}; loaded: ${loaded.length}.
- Pages that ask for a password, PIN, OTP, phone / wallet / account or card number: **${n}** (banks ${by("bank")}, MFS ${by("mfs")}, telcos ${by("telco")}, shops ${by("ecommerce")}, gateways ${by("gateway")}).
- Warnings or blocks on those pages: **${k0}**${n ? ` → ${(100 * k0 / n).toFixed(1)}% (95% upper bound ${wilsonHi(k0, n).toFixed(1)}%${k0 === 0 ? `; rule of three: below ${(300 / n).toFixed(1)}%` : ""})` : ""}.
- Warnings on any page of the run (home pages included): **${fp.length}**.

${fp.length ? `| Page | Level | Rule | Reason | Brand |\n|---|---|---|---|---|\n${fp.map((r) => `| ${r.href} | ${r.level} | ${r.rule} | ${r.reason || ""} | ${r.brand || ""} |`).join("\n")}` : "No warning on any page."}

## Pages with a sign-in, payment or checkout form

| Sector | Page | Password | Other secret fields |
|---|---|---|---|
${cred.map((r) => `| ${r.sector} | ${r.href} | ${r.pw} | ${r.secret} |`).join("\n")}

Limits: logged out, one visit each, pages a script can reach from the home page (some banks put internet
banking in an app only). Payment-gateway checkout pages need a live order, so gateways were tested on
their own sites and merchant sign-in pages only.
`;
const out = path.join(here, "results", `bd-login-${manifest.version}-${day}.md`);
fs.writeFileSync(out, md);
log(`report: ${out}`);
log(`seeds ${SEEDS.length}, pages ${rows.length}, loaded ${loaded.length}, credential pages ${n}, FP on them ${k0}, any FP ${fp.length}`);
