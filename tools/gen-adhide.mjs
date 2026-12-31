// Builds the ad-HIDING data (cosmetic filters) from EasyList's element-hiding rules:
//
//   src/blocklist/adhide.json         generic class/id names (matched on the page, see
//                                     src/content/adhide.js), per-site selectors, exceptions,
//                                     and the hosts where nothing is ever hidden
//   src/blocklist/adhide-generic.css  the few hundred generic selectors that are not a plain
//                                     class or id (attribute / compound), one rule each
//
// Network blocking of ad domains is a separate list (tools/gen-adnet.mjs -> adnet-ads.txt).
// Only plain CSS "##" rules are used. Extended / procedural rules (#?#, #$#, +js(...), :-abp-*,
// :has-text, :xpath ...) and HTML filters (##^) are dropped: they need a filtering engine.
//
// Never hidden: banks, MFS, telcos, crypto exchanges, freelance payment sites (brands.js), the
// government and payment-gateway hosts (intel.js), and every site EasyList marks $generichide /
// $elemhide for generic rules. A money or login page must never lose an element to an ad rule.
//
// License: EasyList is dual-licensed GPLv3 and CC-BY-SA 3.0. The extracted data ships under
// CC-BY-SA 3.0 with attribution (src/blocklist/adnet-NOTICE.txt).
//
//   node tools/gen-adhide.mjs            # downloads the current EasyList
//   node tools/gen-adhide.mjs --in DIR   # reads easylist.txt from DIR instead
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { BRANDS } = require("../src/shared/brands.js");
const INTEL = require("../src/shared/intel.js");

const URL_ = "https://easylist.to/easylist/easylist.txt";
const NEVER_SECTORS = new Set(["mfs", "bank", "telco", "crypto", "freelance"]);

function getText(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { "user-agent": "DhalGuard-adhide-build" } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume(); return resolve(getText(res.headers.location));
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`${url}: HTTP ${res.statusCode}`)); }
      let body = ""; res.setEncoding("utf8");
      res.on("data", (c) => (body += c)); res.on("end", () => resolve(body));
    }).on("error", reject);
  });
}

/** Hosts where no ad rule (generic or site) is ever applied. */
export function neverHosts() {
  const s = new Set();
  for (const b of BRANDS) if (NEVER_SECTORS.has(b.sector)) for (const d of b.domains || []) s.add(d);
  for (const d of [...INTEL.govOfficial, ...INTEL.paymentGateways]) s.add(d);
  s.add("gov.bd");
  return s;
}

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
const SIMPLE_RE = /^([.#])([A-Za-z_-][A-Za-z0-9_-]*|[0-9][A-Za-z0-9_-]*)$/;
// Selector features a browser stylesheet cannot do (they belong to ABP/uBO procedural engines).
const EXTENDED_RE = /:-abp-|:has-text|:contains|:xpath|:matches-css|:upward|:remove|:style\(|:watch-attr|:min-text-length|:others|:matches-path|:matches-attr|:matches-prop|:if\(|:if-not|\+js\(|^\^/;

/** Pure: does this look like a selector a stylesheet will accept? (A rule that slips through
 *  still only drops itself: every selector is written as its own rule.) */
export function plainSelector(sel) {
  if (!sel || sel.length > 400) return false;
  if (EXTENDED_RE.test(sel)) return false;
  if (/[{}]|\/\*|<|^\s|\s$/.test(sel)) return false;
  let depth = 0;
  for (const ch of sel) { if (ch === "(" || ch === "[") depth++; else if (ch === ")" || ch === "]") depth--; if (depth < 0) return false; }
  return depth === 0;
}

/** Pure: CSS-escape a class or id name (only [A-Za-z0-9_-] reaches here). */
export function cssIdent(name) {
  if (/^[0-9]/.test(name)) return "\\3" + name[0] + " " + name.slice(1);
  if (/^-[0-9]/.test(name)) return "-\\3" + name[1] + " " + name.slice(2);
  return name;
}

/** Pure: EasyList text -> cosmetic data. */
export function parseCosmetic(text, never = neverHosts()) {
  const genClasses = new Set(), genIds = new Set(), genComplex = new Set();
  const sites = new Map();            // host -> Set(selector)
  const unhide = new Map();           // host -> Set(selector)   (domain#@#selector)
  const globalUnhide = new Set();     // #@#selector with no domain
  const noGeneric = new Set();        // @@||host^$generichide / $elemhide
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line[0] === "!" || line[0] === "[") continue;
    const gh = /^@@\|\|([a-z0-9.-]+)\^?\$(?:.*,)?(generichide|elemhide)(,|$)/i.exec(line);
    if (gh) { if (HOST_RE.test(gh[1].toLowerCase())) noGeneric.add(gh[1].toLowerCase()); continue; }
    const m = /^([^#]*?)(##|#@#)(.+)$/.exec(line);
    if (!m) continue;                                   // network rule, or #?# / #$# (extended)
    const [, domPart, sep, sel] = m;
    if (!plainSelector(sel)) continue;
    const doms = domPart ? domPart.split(",").map((d) => d.trim().toLowerCase()).filter(Boolean) : [];
    const pos = doms.filter((d) => d[0] !== "~"), neg = doms.filter((d) => d[0] === "~");
    if (sep === "#@#") {
      if (!doms.length) { globalUnhide.add(sel); continue; }
      for (const d of pos) if (HOST_RE.test(d)) (unhide.get(d) || unhide.set(d, new Set()).get(d)).add(sel);
      continue;
    }
    if (!doms.length) {                                  // generic
      const s = SIMPLE_RE.exec(sel);
      if (s) (s[1] === "." ? genClasses : genIds).add(s[2]);
      else genComplex.add(sel);
      continue;
    }
    if (neg.length) continue;                            // "a.com,~b.a.com##x": skip rather than over-hide
    for (const d of pos) {
      if (!HOST_RE.test(d)) continue;                    // entity rules (google.*), IPs, wildcards
      (sites.get(d) || sites.set(d, new Set()).get(d)).add(sel);
    }
  }
  for (const sel of globalUnhide) {
    genComplex.delete(sel);
    const s = SIMPLE_RE.exec(sel);
    if (s) (s[1] === "." ? genClasses : genIds).delete(s[2]);
    for (const set of sites.values()) set.delete(sel);
  }
  const under = (h, set) => { for (let c = h; ; ) { if (set.has(c)) return true; const i = c.indexOf("."); if (i < 0) return false; c = c.slice(i + 1); } };
  for (const h of [...sites.keys()]) if (under(h, never)) sites.delete(h);
  for (const h of [...unhide.keys()]) if (under(h, never)) unhide.delete(h);
  const sortObj = (map) => Object.fromEntries([...map.keys()].sort().map((k) => [k, [...map.get(k)].sort()]));
  return {
    classes: [...genClasses].sort(),
    ids: [...genIds].sort(),
    complex: [...genComplex].sort(),
    sites: sortObj(sites),
    unhide: sortObj(unhide),
    never: [...never].sort(),
    noGeneric: [...noGeneric].sort(),
  };
}

/** Pure: generic complex selectors -> stylesheet, one rule per selector. */
export function complexCss(complex, version) {
  return `/* DhalGuard: generic ad-hiding rules from EasyList ${version} (CC BY-SA 3.0, see adnet-NOTICE.txt).\n` +
    " * GENERATED by tools/gen-adhide.mjs. Do not edit by hand. */\n" +
    complex.map((s) => `${s}{display:none!important}`).join("\n") + "\n";
}

async function main() {
  const inIdx = process.argv.indexOf("--in");
  const text = inIdx >= 0 ? fs.readFileSync(path.join(process.argv[inIdx + 1], "easylist.txt"), "utf8") : await getText(URL_);
  const version = ((text.match(/^! Version:\s*(.+)$/m) || [])[1] || "unknown").trim();
  const d = parseCosmetic(text);
  const out = path.join(root, "src/blocklist");
  fs.writeFileSync(path.join(out, "adhide.json"), JSON.stringify({ version, built: new Date().toISOString().slice(0, 10), ...d }) + "\n");
  fs.writeFileSync(path.join(out, "adhide-generic.css"), complexCss(d.complex, version));
  console.log(`EasyList ${version}: ${d.classes.length} classes, ${d.ids.length} ids, ${d.complex.length} complex, ` +
    `${Object.keys(d.sites).length} sites, ${d.never.length} never-hide hosts, ${d.noGeneric.length} generichide hosts`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
