// Builds the shipped dangerous-site list for the DNR blocker (src/blocklist/dnr.js):
//   in : ext-blocklist.txt + ext-NOTICE.txt from the merged feed export (only sources licensed for bundling
//        sources only: their licenses allow shipping the data inside a product)
//   out: src/blocklist/domains.txt, NOTICE.txt, meta.json
//
// A false positive here blocks a whole site before it loads, so it is screened harder than the
// DNS list: anything we know is legitimate (brand official domains, gateways, gov portals,
// shared platforms' apexes, user-content hosts, shorteners) is dropped, and so are public
// suffixes. `--top FILE` (a Tranco CSV "rank,domain", used at build time only, never shipped)
// drops every entry whose registrable domain is popular, EXCEPT tenants of hosting platforms
// where anyone can get a subdomain (PLATFORMS below + intel.js tenantHosts): measured on the
// 2026-12-24 build, the public lists contained ~1,000 top-100k sites (gravatar.com,
// app.primevideo.com, cdn.ampproject.org, mercadolibre.com.ar …) that would have been blocked.
//
//   node tools/gen-blocklist.mjs [--in <feed-export-dir>] [--top top-1m.csv --top-n 100000]
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { BRANDS } = require("../src/shared/brands.js");
const INTEL = require("../src/shared/intel.js");
const PSL = require("../src/shared/psl.js");

// Hosting platforms whose subdomains belong to customers (phishing kits live there), so a
// popular apex does not clear its tenants. Apexes themselves are never blocked.
export const PLATFORMS = [
  "b-cdn.net", "mybluehost.me", "tumblr.com", "squarespace.com", "myqcloud.com", "aliyuncs.com",
  "firebaseio.com", "odoo.com", "app.link", "sslip.io", "nip.io", "webhostbox.net", "zendesk.com",
  "web.fc2.com", "free.fr", "home.pl", "ovh.net", "oraclecloud.com", "myhuaweicloud.com",
  "azurecontainerapps.io", "wixstudio.io", "mystrikingly.com", "jimdosite.com", "site123.me",
  "yolasite.com", "webnode.page", "ukit.me", "tilda.ws", "notion.site", "typedream.app",
  "my.id", "hostingersite.com", "byethost.com", "epizy.com", "infinityfreeapp.com", "freenom.com",
];

/** Pure: returns { kept, dropped: {reason: count} }. */
export function screen(domains, { top = new Set() } = {}) {
  const covered = new Set();           // these and every subdomain are never blocked
  for (const b of BRANDS) for (const d of [...(b.domains || []), ...(b.related || [])]) covered.add(d);
  for (const d of [...INTEL.userContentHosts, ...INTEL.paymentGateways, ...INTEL.govOfficial, ...INTEL.redirectors]) covered.add(d);
  const exact = new Set(Object.keys(INTEL.tenantHosts));   // platform apex only; tenants stay
  const legit = BRANDS.flatMap((b) => b.legit || []);
  const platforms = new Set([...PLATFORMS, ...Object.keys(INTEL.tenantHosts)]);
  const onPlatform = (d) => {
    for (let i = d.indexOf("."); i >= 0; i = d.indexOf(".", i + 1)) if (platforms.has(d.slice(i + 1))) return true;
    return false;
  };

  const isCovered = (d) => {
    for (let i = 0, cur = d; ; ) {
      if (covered.has(cur)) return true;
      i = cur.indexOf(".");
      if (i < 0) return false;
      cur = cur.slice(i + 1);
    }
  };

  const kept = new Set();
  const dropped = {};
  const drop = (r) => { dropped[r] = (dropped[r] || 0) + 1; };
  for (const raw of domains) {
    const d = raw.trim().toLowerCase().replace(/\.$/, "");
    if (!d || !/^[a-z0-9.-]+$/.test(d) || !d.includes(".")) { drop("invalid"); continue; }
    if (d === "gov.bd" || d.endsWith(".gov.bd")) { drop("gov.bd"); continue; }
    if (isCovered(d)) { drop("known-legit"); continue; }
    if (exact.has(d)) { drop("platform-apex"); continue; }
    const p = PSL.parse(d);
    if (!p.registrable || p.suffix === d) { drop("public-suffix"); continue; }
    if (legit.some((re) => re.test(p.registrable) || re.test(d))) { drop("brand-legit"); continue; }
    if (top.has(p.registrable) && !(d !== p.registrable && onPlatform(d))) { drop("popular"); continue; }
    if (platforms.has(d)) { drop("platform-apex"); continue; }
    kept.add(d);
  }
  return { kept: [...kept].sort(), dropped };
}

function readTop(file, n) {
  const top = new Set();
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const [rank, dom] = line.split(",");
    if (dom && Number(rank) <= n) top.add(dom.trim().toLowerCase());
  }
  return top;
}

function main() {
  const args = process.argv.slice(2);
  const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
  const inDir = path.resolve(root, opt("--in", "feed-export"));
  const topFile = opt("--top", null);
  const top = topFile ? readTop(topFile, Number(opt("--top-n", "100000"))) : new Set();

  const src = fs.readFileSync(path.join(inDir, "ext-blocklist.txt"), "utf8").split(/\r?\n/).filter((l) => l && !l.startsWith("#"));
  const notice = fs.readFileSync(path.join(inDir, "ext-NOTICE.txt"), "utf8");
  const { kept, dropped } = screen(src, { top });

  // --out DIR: build somewhere else (tools/publish-config.mjs compares a fresh build with the shipped list)
  const outDir = path.resolve(root, opt("--out", path.join("src", "blocklist")));
  fs.mkdirSync(outDir, { recursive: true });
  const body = kept.join("\n") + "\n";
  const version = crypto.createHash("sha256").update(body).digest("hex").slice(0, 16);
  fs.writeFileSync(path.join(outDir, "domains.txt"), body);
  fs.writeFileSync(path.join(outDir, "NOTICE.txt"), notice);
  const sources = [...notice.matchAll(/^== (.+?) ==$/gm)].map((m) => m[1]);
  fs.writeFileSync(path.join(outDir, "meta.json"), JSON.stringify({
    version, count: kept.length, sources, built: new Date().toISOString().slice(0, 10),
    popularityFilter: topFile ? path.basename(topFile) : null,
  }, null, 2) + "\n");
  console.log(`blocklist: ${src.length} in -> ${kept.length} shipped (version ${version})`);
  console.log("dropped:", dropped);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
