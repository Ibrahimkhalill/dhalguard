// Ad hiding (EasyList cosmetic rules) and the YouTube ad module: pure parts.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const A = require("../src/blocklist/adhide.js");
const YT = require("../src/content/yt-ads.js");

const SAMPLE = [
  "! comment",
  "##.ad-banner",
  "###top_ad",
  "##.300x250",
  "##a[href^=\"https://syndication.exoclick.com/\"]",
  "##.sponsor-box",
  "#@#.sponsor-box",                       // globally un-hidden -> dropped
  "news.example##.side-promo",
  "news.example,shop.example##.promo-strip",
  "example.org,~sub.example.org##.mixed",  // has a negation -> skipped
  "google.*##.entity",                     // entity rule -> skipped
  "example.net#?#div:-abp-has(.ad)",       // extended -> skipped
  "example.net##+js(set-constant, x, 1)",  // scriptlet -> skipped
  "news.example#@#.ad-banner",             // generic un-hidden on one site
  "bkash.com##.offer",                     // never-hide host -> dropped
  "@@||jetzt.example^$generichide",
].join("\n");

async function gen() { return import("../tools/gen-adhide.mjs"); }

test("gen-adhide: generic class / id / complex split; extended, entity, negated and never-hide rules dropped", async () => {
  const { parseCosmetic } = await gen();
  const d = parseCosmetic(SAMPLE, new Set(["bkash.com"]));
  assert.deepEqual(d.classes, ["300x250", "ad-banner"]);
  assert.deepEqual(d.ids, ["top_ad"]);
  assert.deepEqual(d.complex, ['a[href^="https://syndication.exoclick.com/"]']);
  assert.deepEqual(d.sites, { "news.example": [".promo-strip", ".side-promo"], "shop.example": [".promo-strip"] });
  assert.deepEqual(d.unhide, { "news.example": [".ad-banner"] });
  assert.deepEqual(d.noGeneric, ["jetzt.example"]);
  assert.deepEqual(d.never, ["bkash.com"]);
});

test("gen-adhide: plainSelector refuses procedural syntax; never-hide covers banks, MFS and gov", async () => {
  const { plainSelector, neverHosts } = await gen();
  assert.equal(plainSelector(".ad"), true);
  assert.equal(plainSelector("div:has(> .ad)"), true);
  assert.equal(plainSelector("div:has-text(Sponsored)"), false);
  assert.equal(plainSelector("div:-abp-contains(x)"), false);
  assert.equal(plainSelector("div[x=\"1\""), false);
  const n = neverHosts();
  for (const h of ["bkash.com", "nagad.com.bd", "gov.bd", "bb.org.bd"]) assert.ok(n.has(h), h);
  for (const h of ["youtube.com", "facebook.com", "daraz.com.bd"]) assert.ok(!n.has(h), h);
});

test("adhide: only reported names get rules; site rules, un-hide and generichide respected", async () => {
  const { parseCosmetic } = await gen();
  const ix = A.index(parseCosmetic(SAMPLE, new Set(["bkash.com"])));
  assert.deepEqual(A.genericSelectors(ix, "blog.test", ["ad-banner", "content", "300x250"], ["top_ad", "main"]),
    [".ad-banner", ".\\33 00x250", "#top_ad"]);
  assert.deepEqual(A.genericSelectors(ix, "www.news.example", ["ad-banner"], []), []);   // un-hidden there
  assert.deepEqual(A.siteSelectors(ix, "www.news.example"), [".promo-strip", ".side-promo"]);
  assert.deepEqual(A.genericSelectors(ix, "jetzt.example", ["ad-banner"], []), []);      // $generichide
  assert.deepEqual(A.siteSelectors(ix, "m.bkash.com"), []);
  assert.equal(A.hidingAllowed(ix, "www.bkash.com"), false);
  assert.equal(A.toCss([".a", "#b"]), ".a{display:none!important}\n#b{display:none!important}");
  assert.deepEqual(A.patterns(["gov.bd"]), ["*://gov.bd/*", "*://*.gov.bd/*"]);
});

test("adhide: shipped data loads, never-hide includes BD banks/MFS/gov, YouTube has site rules", () => {
  const raw = JSON.parse(fs.readFileSync(path.join(__dirname, "../src/blocklist/adhide.json"), "utf8"));
  const ix = A.index(raw);
  assert.ok(ix.classes.size > 1000 && ix.ids.size > 500, "generic names present");
  for (const h of ["bkash.com", "nagad.com.bd", "dutchbanglabank.com"]) assert.equal(A.hidingAllowed(ix, "www." + h), false, h);
  assert.ok(A.siteSelectors(ix, "www.youtube.com").length > 0);
  const css = fs.readFileSync(path.join(__dirname, "../src/blocklist/adhide-generic.css"), "utf8");
  for (const line of css.split(/\r?\n/).filter((l) => l && !l.startsWith("/*") && !l.startsWith(" *"))) {
    assert.match(line, /\{display:none!important\}$/, line);
  }
});

test("yt-ads: ad keys removed from player responses (top level, nested, arrays); videos untouched", () => {
  const pr = { videoDetails: { videoId: "x" }, streamingData: { formats: [1] }, adPlacements: [1], playerAds: [2], adSlots: [3] };
  assert.equal(YT.prune(pr), true);
  assert.deepEqual(pr, { videoDetails: { videoId: "x" }, streamingData: { formats: [1] } });
  const nested = [{ playerResponse: { adPlacements: [1], videoDetails: {} } }, { response: { adSlots: [] } }];
  assert.equal(YT.prune(nested), true);
  assert.deepEqual(nested, [{ playerResponse: { videoDetails: {} } }, { response: {} }]);
  assert.equal(YT.prune({ videoDetails: {} }), false);
  assert.equal(YT.prune(null), false);
  assert.ok(YT.URL_RE.test("https://www.youtube.com/youtubei/v1/player?key=x"));
  assert.ok(YT.URL_RE.test("/youtubei/v1/next?prettyPrint=false"));
  assert.ok(!YT.URL_RE.test("https://www.youtube.com/youtubei/v1/browse"));
});

test("fb-ads: exact 'Sponsored' label only (case, spaces, invisible characters); sentences never match", () => {
  const FB = require("../src/content/fb-ads.js");
  assert.equal(FB.isLabel("Sponsored"), true);
  assert.equal(FB.isLabel("  spon\u200bsored "), true);
  assert.equal(FB.isLabel("স্পনসর্ড"), true);
  assert.equal(FB.isLabel("Sponsored by the local library"), false);
  assert.equal(FB.isLabel("Spons"), false);
  assert.equal(FB.isLabel(""), false);
});

test("adnet: Google AdSense / Ad Manager servers are blocked although googlesyndication.com is a Google related host", () => {
  const list = new Set(fs.readFileSync(path.join(__dirname, "../src/blocklist/adnet-ads.txt"), "utf8").split(/\r?\n/));
  for (const d of ["pagead2.googlesyndication.com", "tpc.googlesyndication.com", "doubleclick.net"]) assert.ok(list.has(d), d);
  for (const d of ["google.com", "youtube.com", "googlevideo.com", "gstatic.com", "googleapis.com", "facebook.com", "bkash.com"]) assert.ok(!list.has(d), d);
});

test("adhide page script: after an extension update (context invalidated) it stops quietly, no uncaught error", async () => {
  const vm = require("node:vm");
  const code = fs.readFileSync(path.join(__dirname, "../src/content/adhide.js"), "utf8");
  for (const mode of ["throws", "no-id", "no-runtime"]) {
    let alive = true, disconnected = false, calls = 0, onMutate = null;
    const errors = [];
    const el = (c) => ({ nodeType: 1, id: "", classList: [c], isConnected: true, querySelectorAll: () => [] });
    const ctx = {
      location: { protocol: "https:" },
      document: { readyState: "complete", documentElement: el("page") },
      MutationObserver: class { constructor(cb) { onMutate = cb; } observe() {} disconnect() { disconnected = true; } },
      HamyraSettings: { KEY: "settings", normalize: () => ({ adblock: true }) },
      setTimeout, Promise,
      chrome: {
        runtime: {
          get id() { return alive || mode === "throws" ? "ext" : undefined; },
          sendMessage: async () => { calls++; if (!alive) throw new Error("Extension context invalidated."); return { on: true }; },
        },
        storage: { local: { get: async () => ({ settings: {} }) } },
      },
    };
    // a dead context throws synchronously, before any promise exists
    const real = ctx.chrome.runtime.sendMessage;
    ctx.chrome.runtime.sendMessage = (m) => { if (!alive) { calls++; throw new Error("Extension context invalidated."); } return real(m); };
    ctx.globalThis = ctx;
    const onErr = (e) => errors.push(e);
    process.on("uncaughtException", onErr);
    try {
      vm.runInNewContext(code, ctx);
      await new Promise((r) => setTimeout(r, 30));
      assert.ok(onMutate, "observer started");
      alive = false;                                   // extension updated / reloaded
      if (mode === "no-runtime") ctx.chrome.runtime = undefined;   // seen 2026-12-31: "reading 'sendMessage'" of undefined
      const before = calls;
      onMutate([{ type: "childList", addedNodes: [el("ad-slot")] }]);
      await new Promise((r) => setTimeout(r, 500));    // the 400 ms batch runs send()
      assert.deepEqual(errors.map(String), [], mode);
      assert.ok(disconnected, `${mode}: still observing after the context was gone`);
      if (mode === "no-id") assert.equal(calls, before, "no sendMessage without runtime.id");
    } finally { process.off("uncaughtException", onErr); }
  }
});
