// Builds src/blocklist/adnet-ads.txt — the general banner / video ad-network block list used by
// the malvertising blocker (src/blocklist/dnr.js, syncAdnet, settings.adblock), from EasyList
// "domain-anchor" rules (||domain^). Blocking these third-party ad-network domains
// removes banner and video-ad network requests the way uBlock Origin does.
//
// First-party ads are intentionally NOT targeted: YouTube and Facebook/Meta domains are on the
// allowlist below (project decision 2026-12-28), and third-party blocking never touches same-origin
// ads anyway. Brand, payment-gateway, government, user-content and URL-shortener domains are
// screened out too, so an ad rule can never take down a real site.
//
// License: EasyList is dual-licensed GPLv3 and CC-BY-SA 3.0. The extracted domain
// data is shipped under CC-BY-SA 3.0 with attribution (src/blocklist/adnet-NOTICE.txt). Project
// approved bundling 2026-12-28.
//
//   node tools/gen-adnet.mjs            # downloads the current EasyList
//   node tools/gen-adnet.mjs --in DIR   # reads easylist.txt from DIR instead
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { BRANDS } = require("../src/shared/brands.js");
const INTEL = require("../src/shared/intel.js");

// EasyList only: the ad-network list (banner + video ad servers). EasyPrivacy (tracking/analytics)
// is deliberately NOT included — the goal is blocking ads, not trackers, and it adds ~100k noisy
// per-site tracking FQDNs. Add it here later only on an explicit tracking-blocking decision.
const SOURCES = [
  { id: "easylist", url: "https://easylist.to/easylist/easylist.txt", file: "easylist.txt" },
];

// First-party ads we deliberately keep (scope: block banner/video ad NETWORKS, not YouTube/Facebook),
// plus a few Google-core hosts whose removal would break ordinary pages. Every subdomain is kept too.
const FIRST_PARTY = [
  "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com", "ggpht.com",
  "facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "instagram.com", "cdninstagram.com",
  "whatsapp.com", "whatsapp.net", "messenger.com",
  "gstatic.com", "googleapis.com", "google.com", "googleusercontent.com", "gstaticadssl.l.google.com",
];

// Ad-serving domains that are also listed as a brand's related hosts in brands.js (so a Google
// login page there is not called a fake). For AD blocking they are still ad servers: EasyList's
// rules under them are kept. (AdSense / Ad Manager: pagead2. and tpc.googlesyndication.com.)
const AD_SERVING = ["googlesyndication.com", "googleadservices.com", "doubleclick.net"];

function getText(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { "user-agent": "DhalGuard-adnet-build" } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume(); return resolve(getText(res.headers.location));
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`${url}: HTTP ${res.statusCode}`)); }
      let body = ""; res.setEncoding("utf8");
      res.on("data", (c) => (body += c)); res.on("end", () => resolve(body));
    }).on("error", reject);
  });
}

/** Pure: an ABP filter list -> { block:Set, exceptions:Set } of whole-domain (||domain^) rules. */
export function parseEasylist(text, block = new Set(), exceptions = new Set()) {
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line[0] === "!" || line[0] === "[") continue;         // comment / header
    if (/#[@?$]?#/.test(line)) continue;                                // cosmetic / scriptlet rule
    const exception = line.startsWith("@@");
    const body = exception ? line.slice(2) : line;
    if (!body.startsWith("||")) continue;                               // only domain-anchor rules
    // host runs from after || up to the separator ^; a path (/) or wildcard (*) before ^ means this
    // is a URL rule, not a whole-domain block — skip it.
    const m = body.slice(2).match(/^([a-z0-9][a-z0-9.-]*\.[a-z0-9-]{2,})\^(\$(.*))?$/i);
    if (!m) continue;
    const host = m[1].toLowerCase();
    const opts = m[3] || "";
    if (opts.includes("domain=")) continue;                            // scoped to specific sites
    if (/(^|,)~third-party(,|$)/.test(opts)) continue;                 // first-party-only: not an ad host
    if (host.includes("*") || !host.includes(".") || host.length > 253) continue;
    (exception ? exceptions : block).add(host);
  }
  return { block, exceptions };
}

/** Pure: is `d` the same as, or a subdomain of, any name in `set`? */
function underAny(d, set) {
  for (let cur = d; ; ) {
    if (set.has(cur)) return true;
    const i = cur.indexOf(".");
    if (i < 0) return false;
    cur = cur.slice(i + 1);
  }
}

/** Pure: raw block/exception sets + the screens -> the final sorted ad-domain list. */
export function screen({ block, exceptions }, { seed = new Set() } = {}) {
  const keep = new Set(FIRST_PARTY);
  for (const b of BRANDS) for (const d of [...(b.domains || []), ...(b.related || []), ...(b.legit || [])]) keep.add(d);
  for (const d of [...INTEL.userContentHosts, ...INTEL.paymentGateways, ...INTEL.govOfficial, ...INTEL.redirectors]) keep.add(d);
  for (const d of Object.keys(INTEL.tenantHosts)) keep.add(d);
  const out = [];
  for (const d of block) {
    if (exceptions.has(d)) continue;          // EasyList itself un-blocks it
    if (underAny(d, keep) && !underAny(d, new Set(AD_SERVING))) continue;   // first-party / brand / gateway / gov / shared-host
    if (underAny(d, seed)) continue;          // already in the hand-curated seed (adnet.txt)
    out.push(d);
  }
  return out.sort();
}

function parseSeed(text) {
  const s = new Set();
  for (const line of String(text).split(/\r?\n/)) {
    const d = line.trim().toLowerCase();
    if (d && !d.startsWith("#") && /^[a-z0-9.-]+$/.test(d) && d.includes(".")) s.add(d);
  }
  return s;
}

async function main() {
  const inIdx = process.argv.indexOf("--in");
  const inDir = inIdx >= 0 ? process.argv[inIdx + 1] : null;
  const acc = { block: new Set(), exceptions: new Set() };
  const versions = {};
  for (const s of SOURCES) {
    const text = inDir ? fs.readFileSync(path.join(inDir, s.file), "utf8") : await getText(s.url);
    const ver = (text.match(/^! Version:\s*(.+)$/m) || [])[1] || "unknown";
    versions[s.id] = ver.trim();
    parseEasylist(text, acc.block, acc.exceptions);
    console.log(`${s.id}: version ${versions[s.id]}, ${acc.block.size} block hosts so far`);
  }
  const seed = parseSeed(fs.readFileSync(path.join(root, "src/blocklist/adnet.txt"), "utf8"));
  const domains = screen(acc, { seed });

  const outDir = path.join(root, "src/blocklist");
  const header = [
    "# DhalGuard — general banner / video ad-network block list (settings.adblock).",
    "# GENERATED by tools/gen-adnet.mjs from EasyList. Do not edit by hand;",
    "# hand-added networks go in adnet.txt (the seed). YouTube / Facebook ads are handled in-page (yt-ads.js, fb-ads.js).",
    `# Source: EasyList ${versions.easylist}. See adnet-NOTICE.txt.`,
    "",
  ].join("\n");
  fs.writeFileSync(path.join(outDir, "adnet-ads.txt"), header + domains.join("\n") + "\n");

  const notice = [
    "Third-party ad-network domains in adnet-ads.txt are extracted from:",
    "",
    "  EasyList — https://easylist.to/   (||domain^ network rules only)",
    "",
    "EasyList is dual-licensed under the GNU General Public License v3.0",
    "and the Creative Commons Attribution-ShareAlike 3.0 Unported License (CC BY-SA 3.0):",
    "https://creativecommons.org/licenses/by-sa/3.0/ . This data is distributed under CC BY-SA 3.0.",
    "Changes: only whole-domain (||domain^) rules were extracted; cosmetic, path, exception and",
    "site-scoped rules were dropped, and brand, payment-gateway, government, user-content and",
    "first-party (YouTube, Facebook/Meta) domains were removed. Domains normalized and deduplicated.",
    `Built ${new Date().toISOString().slice(0, 10)} from EasyList ${versions.easylist}.`,
    "",
    "The ad-hiding data in adhide.json and adhide-generic.css is extracted from EasyList's",
    "element-hiding (##) rules under the same CC BY-SA 3.0 terms. Changes: only plain CSS rules kept;",
    "extended, scriptlet and HTML rules dropped; rules for bank, mobile-banking, telco, crypto,",
    "freelance-payment, government and payment-gateway sites removed. Built by tools/gen-adhide.mjs.",
    "",
  ].join("\n");
  fs.writeFileSync(path.join(outDir, "adnet-NOTICE.txt"), notice);
  fs.writeFileSync(path.join(outDir, "adnet-meta.json"), JSON.stringify({
    built: new Date().toISOString().slice(0, 10), sources: versions, count: domains.length,
  }, null, 2) + "\n");

  console.log(`\nadnet-ads.txt: ${domains.length} ad-network domains (seed ${seed.size} kept separate).`);
}

main().catch((e) => { console.error(e); process.exit(1); });
