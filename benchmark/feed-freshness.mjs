#!/usr/bin/env node
/* Hamyra Shield — threat-feed freshness and overlap check (domain layer only).
 *
 * Questions it answers, with measurements rather than claims:
 *   1. How old is the list inside the extension, and how fast do the upstream feeds change?
 *      (bundle build date; CERT Polska insert dates; domains added upstream since our build)
 *   2. How many listed domains still resolve today? (DNS only; "no longer resolves" is the
 *      closest free proxy for expired / taken down)
 *   3. How much of a FRESH independent feed (phishunt.io, entries first seen after our build)
 *      does the shipped list catch, and how much would a list rebuilt today catch?
 *   4. How much do the sources overlap?
 *
 * SAFETY: no page is opened. Only DNS lookups (A/AAAA) through the system resolver, and, with
 * --refresh, plain downloads of the commercial-OK upstream lists (CERT Polska, Phishing.Database)
 * into --data (outside the repo).
 *
 *   node benchmark/feed-freshness.mjs --data <dir with phishunt-feed.json, phishdestroy-*.json> [--refresh] [--dns-n 400]
 */
import fs from "node:fs";
import path from "node:path";
import dns from "node:dns";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(HERE, "..");
const REPO = path.resolve(EXT, "../..");
const CACHE = path.join(REPO, "feeds", "cache");
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const DATA = opt("--data");
if (!DATA) { console.error("usage: --data <dir>"); process.exit(2); }
const DNS_N = Number(opt("--dns-n", 400));
const REFRESH = args.includes("--refresh");
const t0 = Date.now(); const log = (m) => console.log(`[${Math.round((Date.now() - t0) / 1000)}s] ${m}`);

// ---- list loading
const clean = (s) => String(s || "").trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
const okHost = (h) => /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(h) && !/^\d+\.\d+\.\d+\.\d+$/.test(h);
const domainsFromText = (t) => new Set(t.split(/\r?\n/).map((l) => clean(l.replace(/#.*/, "").split(/\s+/).pop())).filter(okHost));
const readText = (p) => (fs.existsSync(p) ? fs.readFileSync(p, "utf8") : null);
const readJson = (p) => { const t = readText(p); return t ? JSON.parse(t) : null; };

const L = {};
const meta = readJson(path.join(EXT, "src/blocklist/meta.json"));
L.bundle = domainsFromText(readText(path.join(EXT, "src/blocklist/domains.txt")) || "");
L["cert-polska"] = domainsFromText(readText(path.join(CACHE, "cert-polska.body")) || "");
L["phishing-database"] = new Set([...domainsFromText(readText(path.join(CACHE, "phishing-database.0.body")) || ""), ...domainsFromText(readText(path.join(CACHE, "phishing-database.1.body")) || "")]);
const pk = readJson(path.join(CACHE, "polkadot-js-phishing.body"));
L["polkadot-js"] = new Set((pk ? pk.deny : []).map(clean).filter(okHost));
const hzText = readText(path.join(CACHE, "hagezi-tif.body")) || "";
L["hagezi-tif"] = domainsFromText(hzText);
const pdAll = readJson(path.join(DATA, "phishdestroy-list.json"));
const pdAct = readJson(path.join(DATA, "phishdestroy-active.json"));
if (pdAll) L["phishdestroy"] = new Set(pdAll.map(clean).filter(okHost));
if (pdAct) L["phishdestroy-active"] = new Set(pdAct.map(clean).filter(okHost));
const pu = readJson(path.join(DATA, "phishunt-feed.json")) || [];
log(`loaded: ${Object.entries(L).map(([k, v]) => `${k} ${v.size}`).join(", ")}, phishunt ${pu.length}`);

// a host is covered when it or any parent domain is listed (the way DNR requestDomains match)
const covers = (set, host) => { let h = clean(host); for (;;) { if (set.has(h)) return true; const i = h.indexOf("."); if (i < 0) return false; h = h.slice(i + 1); if (!h.includes(".")) return false; } };
const share = (set, hosts) => hosts.filter((h) => covers(set, h)).length;
const pct = (k, n) => (n ? `${k}/${n} (${((100 * k) / n).toFixed(1)}%)` : "–");

// ---- optional: fetch today's upstream lists (commercial-OK sources only)
const fresh = {};
if (REFRESH) {
  const get = async (u) => { const r = await fetch(u, { headers: { "user-agent": "hamyra-feed-check" } }); if (!r.ok) throw new Error(`${u}: ${r.status}`); return r.text(); };
  try {
    const t = await get("https://hole.cert.pl/domains/v2/domains.txt"); fs.writeFileSync(path.join(DATA, "today-cert-polska.txt"), t); fresh["cert-polska"] = domainsFromText(t);
    const a = await get("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE1.txt");
    const b = await get("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE2.txt");
    fs.writeFileSync(path.join(DATA, "today-phishing-database.txt"), a + "\n" + b); fresh["phishing-database"] = domainsFromText(a + "\n" + b);
    log(`today: cert-polska ${fresh["cert-polska"].size}, phishing-database ${fresh["phishing-database"].size}`);
  } catch (e) { log(`refresh failed: ${e.message}`); }
}

// ---- 1. age and change rate
const built = meta ? meta.built : "?";
const builtMs = Date.parse(`${built}T00:00:00Z`);
const daysOld = ((Date.now() - builtMs) / 864e5).toFixed(1);
const cpj = readJson(path.join(CACHE, "cert-polska-domains.json")) || [];
const cpActive = cpj.filter((r) => !r.DeleteDate);
const ageBands = [7, 30, 90, 180, 365].map((d) => [d, cpActive.filter((r) => Date.now() - Date.parse(r.InsertDate) <= d * 864e5).length]);
const cpByDay = {}; for (const r of cpj) { const d = String(r.InsertDate).slice(0, 10); cpByDay[d] = (cpByDay[d] || 0) + 1; }
const last14 = Object.keys(cpByDay).sort().slice(-15, -1); // whole days only
const cpPerDay = last14.length ? Math.round(last14.reduce((s, d) => s + cpByDay[d], 0) / last14.length) : 0;
const hzExpires = (hzText.match(/^# Expires: (.*)$/m) || [])[1] || "?";
const hzModified = (hzText.match(/^# Last modified: (.*)$/m) || [])[1] || "?";
const churn = Object.entries(fresh).map(([k, s]) => {
  const old = L[k]; let added = 0, removed = 0;
  for (const d of s) if (!old.has(d)) added++;
  for (const d of old) if (!s.has(d)) removed++;
  return { k, old: old.size, now: s.size, added, removed };
});

// ---- 2. DNS liveness on a deterministic sample of each list
function hash(s) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
const sample = (set, n) => [...set].sort((a, b) => hash(a + "|s") - hash(b + "|s") || (a < b ? -1 : 1)).slice(0, n);
// Unfiltered public resolver (1.1.1.1): a filtering one (Quad9, the OS resolver behind a blocker) would
// answer NXDOMAIN for listed domains and fake a "gone" result.
const DNS_SERVER = opt("--dns-server", "1.1.1.1");
const R = new dns.promises.Resolver({ timeout: 4000, tries: 2 }); R.setServers([DNS_SERVER]);
async function liveness(host) {
  const one = async (fn) => { try { return (await fn(host)).length ? "ok" : "empty"; } catch (e) { return e.code || "ERR"; } };
  const a = await one((h) => R.resolve4(h));
  if (a === "ok") return "resolves";
  const aaaa = await one((h) => R.resolve6(h));
  if (aaaa === "ok") return "resolves";
  if (a === "ENOTFOUND" && aaaa === "ENOTFOUND") return "gone";        // NXDOMAIN
  if (a === "ENODATA" || aaaa === "ENODATA") return "no-address";     // name exists, no A/AAAA
  return "failed";                                                     // SERVFAIL, timeout, refused
}
async function pool(items, n, fn) { const out = new Array(items.length); let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); } })); return out; }
const dnsRows = [];
const dnsTargets = [["bundle", L.bundle], ["cert-polska", L["cert-polska"]], ["phishing-database", L["phishing-database"]], ["polkadot-js", L["polkadot-js"]], ["hagezi-tif", L["hagezi-tif"]], ["phishdestroy", L.phishdestroy], ["phishunt (last 24 h)", new Set(pu.map((e) => clean(e.domain)).filter(okHost))]];
for (const [name, set] of dnsTargets) {
  if (!set || !set.size) continue;
  const s = sample(set, DNS_N); log(`DNS ${name}: ${s.length}`);
  const res = await pool(s, 32, liveness);
  const c = (v) => res.filter((r) => r === v).length;
  dnsRows.push({ name, n: s.length, resolves: c("resolves"), gone: c("gone"), noaddr: c("no-address"), failed: c("failed") });
}

// ---- 3. coverage of a fresh independent feed
const puAfter = pu.filter((e) => Date.parse(e.first_seen || e.date) >= builtMs + 864e5);
const puHosts = (rows) => [...new Set(rows.map((e) => clean(e.domain)).filter(okHost))];
const puSets = [["phishunt, all entries", puHosts(pu)], ["phishunt, first seen after our build", puHosts(puAfter)], ["phishunt, verdict high", puHosts(pu.filter((e) => e.verdict === "high"))]];
const rebuilt = fresh["cert-polska"] ? new Set([...fresh["cert-polska"], ...(fresh["phishing-database"] || []), ...L["polkadot-js"]]) : null;
const covRows = puSets.map(([name, hosts]) => ({ name, n: hosts.length, bundle: share(L.bundle, hosts), rebuilt: rebuilt ? share(rebuilt, hosts) : null, hagezi: share(L["hagezi-tif"], hosts), gsb: null }));
const pdActHosts = pdAct ? sample(L["phishdestroy-active"], 20000) : [];

// ---- 4. overlap matrix (row covered by column), on a sample of each row list
const mNames = ["cert-polska", "phishing-database", "polkadot-js", "hagezi-tif", "phishdestroy"].filter((k) => L[k] && L[k].size);
const mSample = Object.fromEntries(mNames.map((k) => [k, sample(L[k], 20000)]));
const matrix = mNames.map((r) => mNames.map((c) => (r === c ? null : share(L[c], mSample[r]) / mSample[r].length)));
const onlyIn = mNames.map((k) => { const others = mNames.filter((o) => o !== k); return mSample[k].filter((h) => !others.some((o) => covers(L[o], h))).length / mSample[k].length; });

// ---- report
const today = new Date().toISOString().slice(0, 10);
let md = `# Threat-feed freshness and overlap (${today})

Domain layer only. No page was opened: DNS lookups and list comparisons. Shipped list: ${L.bundle.size.toLocaleString("en")} domains from
${meta ? meta.sources.join(", ") : "?"}, built **${built}** (${daysOld} days before this run).

## 1. Age and update rate

| | Value |
|---|---|
| Extension list built | ${built} (${daysOld} days old). The extension list changes only when a new extension version ships |
| CERT Polska, active entries added in the last 7 / 30 / 90 / 180 / 365 days | ${ageBands.map(([d, k]) => `${d} d: ${((100 * k) / Math.max(1, cpActive.length)).toFixed(1)}%`).join(" · ")} (of ${cpActive.length.toLocaleString("en")}) |
| CERT Polska, new domains per day (average of the last ${last14.length} whole days in our copy) | ${cpPerDay} |
| HaGeZi TIF header | last modified ${hzModified}, "Expires: ${hzExpires}" |
${churn.map((c) => `| ${c.k}: today vs our copy | ${c.now.toLocaleString("en")} now vs ${c.old.toLocaleString("en")}; **${c.added.toLocaleString("en")} added**, ${c.removed.toLocaleString("en")} removed since ${built} |`).join("\n")}

## 2. Do the listed domains still resolve? (${DNS_N} per list, deterministic sample, resolver ${DNS_SERVER})

| List | Sample | Resolves | NXDOMAIN (gone) | Name exists, no address | Lookup failed |
|---|---|---|---|---|---|
${dnsRows.map((r) => `| ${r.name} | ${r.n} | ${pct(r.resolves, r.n)} | ${pct(r.gone, r.n)} | ${pct(r.noaddr, r.n)} | ${pct(r.failed, r.n)} |`).join("\n")}

"Gone" is the closest free signal for an expired or taken-down domain. A domain that still resolves may
be parked or cleaned, so "resolves" is not "still dangerous".

## 3. Does the shipped list catch fresh phishing from an independent feed?

phishunt.io (CC0) feed downloaded ${pu.length ? fs.statSync(path.join(DATA, "phishunt-feed.json")).mtime.toISOString().slice(0, 10) : "?"}; covered = the host or a parent domain is on the list.

| Independent set | Hosts | Shipped list (${built}) | ${rebuilt ? "Same sources rebuilt today" : "Rebuilt today (run with --refresh)"} | HaGeZi TIF (server-side only, ${hzModified}) |
|---|---|---|---|---|
${covRows.map((r) => `| ${r.name} | ${r.n} | ${pct(r.bundle, r.n)} | ${r.rebuilt == null ? "–" : pct(r.rebuilt, r.n)} | ${pct(r.hagezi, r.n)} |`).join("\n")}
${pdAct ? `| PhishDestroy, domains that resolve (sample) | ${pdActHosts.length} | ${pct(share(L.bundle, pdActHosts), pdActHosts.length)} | ${rebuilt ? pct(share(rebuilt, pdActHosts), pdActHosts.length) : "–"} | ${pct(share(L["hagezi-tif"], pdActHosts), pdActHosts.length)} |` : ""}

## 4. Overlap between sources (row's domains covered by column; 20,000-domain sample per row)

| Row \\ column | ${mNames.join(" | ")} | Only in this list |
|---|${mNames.map(() => "---").join("|")}|---|
${mNames.map((r, i) => `| ${r} | ${matrix[i].map((v) => (v == null ? "–" : `${(100 * v).toFixed(1)}%`)).join(" | ")} | ${(100 * onlyIn[i]).toFixed(1)}% |`).join("\n")}

Notes:
- Bundled in the extension: CERT Polska, Phishing.Database, Polkadot.js and Hamyra's BD list. HaGeZi TIF
  (GPL list data) and PhishDestroy (CC0) are shown for comparison only and are not in the extension.
- phishunt's own flags are its checks, not ours.
- Sources: CERT Polska warning list (cert.pl), Phishing.Database (GitHub), polkadot-js/phishing,
  HaGeZi dns-blocklists, PhishDestroy (phishdestroy.io, CC0), phishunt.io (CC0).
`;
const outFile = path.join(HERE, "results", `feed-freshness-${today}.md`);
fs.writeFileSync(outFile, md);
log(`wrote ${path.relative(EXT, outFile)}`);
