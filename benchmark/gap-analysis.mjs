#!/usr/bin/env node
/* Hamyra Shield — why did the historical benchmark miss each phishing page?
 *
 * Reads results/historical-latest.json (per-page results of benchmark/historical.mjs), re-draws the
 * SAME PhreshPhish sample (same sampler, same sizes), and sorts every phishing page that Hamyra did
 * not flag (B = all on) into one cause, first match wins:
 *
 *   1. structure   the page shows no text without its external scripts (nothing to analyse)
 *   2. behaviour   the page asks for nothing secret when it opens: no password / login / card /
 *                  seed field (support-number spam, gambling, shop, airdrop, document lure…)
 *   3. brand-intel a credential page for a brand that is not in Hamyra's brand list
 *   4. visual      a credential page for a known brand that names it nowhere in text (logo only)
 *   5. rule-gap    a credential page that names a known brand in text and still was not flagged
 *   6. generic     a credential page with no brand target (generic webmail / "document" login)
 *
 * and, separately, whether the page's domain was on another feed (HaGeZi TIF, PhishDestroy): a
 * miss that domain intelligence elsewhere had. Feature extraction is regex-based on the stored HTML
 * (a static view, like the benchmark itself). HTML stays in memory; the report lists hosts only.
 *
 *   node benchmark/gap-analysis.mjs --data <dir with test-*.parquet [, phishdestroy-list.json]>
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(HERE, "..");
const args = process.argv.slice(2);
const DATA = args[args.indexOf("--data") + 1];
if (!args.includes("--data") || !DATA) { console.error("usage: --data <dir>"); process.exit(2); }
const TAG = args.includes("--tag") ? args[args.indexOf("--tag") + 1].replace(/[^a-z0-9-]/gi, "") : "";
const J = JSON.parse(fs.readFileSync(path.join(HERE, "results", `historical-${TAG ? TAG + "-" : ""}latest.json`), "utf8"));
if (!J.rows) { console.error("historical-latest.json has no per-page rows"); process.exit(2); }
const { BRANDS } = require(path.join(EXT, "src/shared/brands.js"));

// ---- other feeds (domain intelligence that exists elsewhere)
const clean = (s) => String(s || "").trim().toLowerCase().replace(/^\*\./, "");
const lines = (p) => (fs.existsSync(p) ? fs.readFileSync(p, "utf8").split(/\r?\n/).map((l) => clean(l.replace(/#.*/, ""))).filter(Boolean) : []);
const ours = new Set(lines(path.join(EXT, "src/blocklist/domains.txt")));
const hagezi = new Set(lines(path.resolve(EXT, "benchmark/cache/hagezi-tif.body")));
const pdPath = path.join(DATA, "phishdestroy-list.json");
const pd = new Set(fs.existsSync(pdPath) ? JSON.parse(fs.readFileSync(pdPath, "utf8")).map(clean) : []);
const covers = (set, host) => { let h = clean(host); for (;;) { if (set.has(h)) return true; const i = h.indexOf("."); if (i < 0 || !h.slice(i + 1).includes(".")) return false; h = h.slice(i + 1); } };
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch (_) { return ""; } };

// ---- brand lookup for PhreshPhish "target" labels
const norm = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
const brandIndex = new Map();
for (const b of BRANDS) for (const k of [b.id, b.name, ...(b.keywords || []), ...(b.claims || [])]) brandIndex.set(norm(k), b);
const brandFor = (target) => {
  const t = norm(target); if (!t || /^(generic|unknown|other|none)/.test(t)) return null;
  if (brandIndex.has(t)) return brandIndex.get(t);
  for (const [k, b] of brandIndex) if (k.length >= 4 && (t.startsWith(k) || k.startsWith(t))) return b;
  return null;
};
const genericTarget = (t) => !t || /generic|webmail|unknown|^other|document|office ?file/i.test(t);

// ---- features from static HTML
const visible = (h) => h.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;|&#160;/g, " ").replace(/\s+/g, " ").trim();
function features(html) {
  const h = html.toLowerCase();
  const inputs = h.match(/<input\b[^>]*>/g) || [];
  const attr = (i, a) => ((i.match(new RegExp(`\\b${a}\\s*=\\s*["']?([^"'\\s>]+)`)) || [])[1] || "");
  const pass = inputs.filter((i) => attr(i, "type") === "password").length;
  const login = inputs.filter((i) => /^(email|tel)$/.test(attr(i, "type")) || /user|email|login|phone|mobile|account|wallet/.test(attr(i, "name") + attr(i, "id") + attr(i, "placeholder") + attr(i, "autocomplete"))).length;
  const card = inputs.filter((i) => /cc-|card|cvv|cvc|expir/.test(attr(i, "name") + attr(i, "id") + attr(i, "autocomplete") + attr(i, "placeholder"))).length;
  const text = visible(html); const t = text.toLowerCase();
  const seed = /seed phrase|recovery phrase|secret phrase|mnemonic|12.word|24.word|private key/.test(t);
  const exfil = /api\.telegram\.org|discord(app)?\.com\/api\/webhooks|formspree\.io|getform\.io|submit-form\.com|script\.google\.com\/macros/.test(h);
  const lure =
    /customer (service|support)|help ?line|support number|toll.?free|call (us|now)|\(?\+?1[\s-]?\(?8\d\d\)?[\s.-]?\d{3}[\s.-]?\d{4}/.test(t) ? "support-number spam" :
    /casino|slot|jackpot|betting|bonus|free spins|sportsbook|1xbet|betwinner|melbet/.test(t) ? "gambling / betting" :
    /airdrop|claim (your )?(reward|token)|connect (your )?wallet|walletconnect|metamask/.test(t) ? "crypto airdrop / wallet connect" :
    /add to cart|checkout|free shipping|in stock|sale|discount|\$\s?\d+\.\d\d/.test(t) ? "shop" :
    /robux|free (v-?bucks|gems|coins)|generator/.test(t) ? "game currency generator" :
    /view (the )?document|shared (a )?(file|document)|docusign|onedrive|sharepoint|pdf/.test(t) ? "document lure" :
    "other / unclear";
  // a login box alone (newsletter, shop account, search) is not enough: it must come with sign-in wording
  const signIn = /sign ?in|log ?in|password|verify your (account|identity)|account (is )?(locked|suspended|limited)|one.time (code|password)|\botp\b|\bpin\b/.test(t);
  const secret = pass > 0 || card > 0 || seed || (login > 0 && signIn && !/^(shop|gambling)/.test(lure));
  return { pass, login, card, seed, exfil, text, lure, secret };
}

// ---- re-draw the same sample
const parquets = fs.readdirSync(DATA).filter((f) => /^test-.*\.parquet$/.test(f)).map((f) => path.join(DATA, f));
const bySha = new Map(J.rows.map((r) => [r.sha, r]));
const py = spawn("python", ["-I", path.join(HERE, "phreshphish_sample.py"), "--phish", String(J.phishN), "--benign", String(J.benignN), ...parquets], { stdio: ["ignore", "pipe", "inherit"] });
const rl = readline.createInterface({ input: py.stdout });
const out = [];
for await (const line of rl) {
  if (!line.trim()) continue;
  const p = JSON.parse(line); const r = bySha.get(p.sha);
  if (!r || p.label !== "phish") continue;
  const host = hostOf(p.url);
  const caught = !!r.B.level;
  const f = features(p.html || "");
  const brand = brandFor(p.target);
  const named = brand ? [brand.name, ...(brand.claims || brand.keywords || [])].some((k) => f.text.toLowerCase().includes(String(k).toLowerCase())) : false;
  const len = Math.max(r.B.len || 0, r.C.len || 0);
  let cause = null;
  if (!caught) {
    cause = len < 40 || r.B.err ? "1 structure" : !f.secret ? "2 behaviour" : genericTarget(p.target) ? "6 generic" : !brand ? "3 brand-intel" : !named ? "4 visual" : "5 rule-gap";
  }
  out.push({ host, target: p.target || "(none)", caught, cause, lure: f.lure, exfil: f.exfil, pass: f.pass > 0, brand: brand && brand.id,
    elsewhere: covers(hagezi, host) || covers(pd, host), inOurs: covers(ours, host), freeHost: false });
}

// ---- report
const P = out, M = out.filter((o) => !o.caught);
const pct = (k, n) => (n ? `${k} (${((100 * k) / n).toFixed(1)}%)` : "0");
const by = (arr, key) => { const m = {}; for (const o of arr) { const k = typeof key === "function" ? key(o) : o[key]; (m[k] ||= []).push(o); } return Object.entries(m).sort((a, b) => b[1].length - a[1].length); };
const causes = {
  "1 structure": "Unsupported page structure: no visible text without the page's external scripts (the stored HTML is a shell; the live page drew itself with JavaScript)",
  "2 behaviour": "Not a credential page at open: no password, login, card or seed field. Outside what the page-open rules look for",
  "3 brand-intel": "Credential page for a brand not in Hamyra's brand list (missing brand intelligence)",
  "4 visual": "Credential page for a known brand that names it nowhere in text (brand only in a logo or image)",
  "5 rule-gap": "Credential page that names a known brand in text and was still not flagged (rule gap: investigate)",
  "6 generic": "Credential page with no brand target (generic webmail / document login)",
};
const today = new Date().toISOString().slice(0, 10);
let md = `# Gap analysis: phishing pages Hamyra ${J.version} missed in the historical benchmark (${today})

From \`historical-latest.json\` (${J.date}): ${P.length} PhreshPhish phishing pages, ${P.length - M.length} flagged by Hamyra
(all on), **${M.length} missed**. Each miss is put in one cause, first match wins. Features come from the
stored HTML with simple pattern checks, so treat small counts as approximate.

| Cause | Missed pages | Domain was on another feed (HaGeZi TIF or PhishDestroy) |
|---|---|---|
${Object.keys(causes).map((c) => { const ii = M.filter((o) => o.cause === c); return `| **${c.slice(2)}**: ${causes[c]} | ${pct(ii.length, M.length)} | ${pct(ii.filter((o) => o.elsewhere).length, ii.length)} |`; }).join("\n")}
| **All misses** | ${M.length} | ${pct(M.filter((o) => o.elsewhere).length, M.length)} |

Domain intelligence: ${pct(M.filter((o) => o.elsewhere).length, M.length)} of the missed pages' domains were on HaGeZi TIF or
PhishDestroy as downloaded in December 2026 (neither ships in the extension; HaGeZi is GPL list data and
belongs on DNS-level filtering). ${pct(M.filter((o) => o.exfil).length, M.length)} of the misses post to a Telegram bot, Discord webhook or
form relay in their HTML: Hamyra's R4 stops that when someone types and submits, which this static test
cannot do.

### "Not a credential page": what the pages are

| Lure | Pages |
|---|---|
${by(M.filter((o) => o.cause === "2 behaviour"), "lure").map(([k, v]) => `| ${k} | ${v.length} |`).join("\n")}

### Missed credential pages: brands (top 15)

| Target | Missed | In Hamyra's brand list |
|---|---|---|
${by(M.filter((o) => /^[3-6]/.test(o.cause || "")), "target").slice(0, 15).map(([k, v]) => `| ${k} | ${v.length} | ${v[0].brand ? "yes" : "no"} |`).join("\n")}

### Rule gaps to investigate (hosts only)

${M.filter((o) => o.cause === "5 rule-gap").slice(0, 25).map((o) => `- ${o.host} (${o.target}${o.pass ? ", password field" : ""})`).join("\n") || "None."}

Notes:
- "Missed" means Hamyra showed nothing when the page **opened** with its external resources blocked. Rules
  that need the visitor to act (typing, submitting, pasting, connecting a wallet) are not exercised.
- Brand matching maps PhreshPhish's target label to Hamyra's brand list by name; labels such as
  "genericwebmailphishing" count as no brand.
- Do not tune rules on this test sample: use the PhreshPhish train split for development and keep
  test shards for measurement.
`;
const outFile = path.join(HERE, "results", `gap-analysis-${J.version}${TAG ? "-" + TAG : ""}.md`);
fs.writeFileSync(outFile, md);
console.log(`wrote ${path.relative(EXT, outFile)}: ${P.length} phishing, ${M.length} missed`);
console.log(Object.keys(causes).map((c) => `${c}: ${M.filter((o) => o.cause === c).length}`).join(" · "));
