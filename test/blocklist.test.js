// Dangerous-site blocker: DNR rule building, list parsing, sync/allow against a fake DNR API,
// and the build-time false-positive screen.
const test = require("node:test");
const assert = require("node:assert/strict");
const B = require("../src/blocklist/dnr.js");

const PAGE = "chrome-extension://abc/src/blocked/blocked.html";

test("buildRules: two rules per chunk, redirect for pages, block for iframes", () => {
  const domains = Array.from({ length: 12 }, (_, i) => `evil${i}.example`);
  const rules = B.buildRules(domains, PAGE, 5);
  const T = B.TEST_URLS.length;
  assert.equal(rules.length, 6 + T);
  assert.deepEqual(rules.slice(0, 6).map((r) => r.id), [100000, 100001, 100002, 100003, 100004, 100005]);
  const [redir, block] = rules;
  assert.equal(redir.action.type, "redirect");
  assert.equal(redir.action.redirect.regexSubstitution, PAGE + "#\\0");
  assert.deepEqual(redir.condition.resourceTypes, ["main_frame"]);
  assert.equal(redir.condition.requestDomains.length, 5);
  assert.equal(block.action.type, "block");
  assert.deepEqual(block.condition.resourceTypes, ["sub_frame"]);
  assert.deepEqual(rules[4].condition.requestDomains, ["evil10.example", "evil11.example"]);
  assert.ok(!rules.some((r) => r.condition.resourceTypes.includes("script")), "never blocks ads/scripts");
  // AMTSO feature-settings check: only the exact test page, never the rest of amtso.org
  const amtso = rules[6];
  assert.equal(amtso.action.type, "redirect");
  assert.deepEqual(amtso.condition.resourceTypes, ["main_frame"]);
  const re = new RegExp(amtso.condition.regexFilter);
  assert.ok(re.test("https://www.amtso.org/check-desktop-phishing-page/"));
  for (const u of ["https://www.amtso.org/", "https://www.amtso.org/feature-settings-check-phishing-page/", "https://x.example/www.amtso.org/check-desktop-phishing-page/"])
    assert.ok(!re.test(u), u);
});

test("buildRules: refuses lists that overflow the reserved id range", () => {
  assert.throws(() => B.buildRules(Array.from({ length: 60000 }, (_, i) => `d${i}.x`), PAGE, 1));
});

test("parseList: skips comments, junk and bare words", () => {
  assert.deepEqual(B.parseList("# hdr\nEvil.Example\n\nlocalhost\nbad domain.com\nok.bd\r\n"), ["evil.example", "ok.bd"]);
});

function fakeApi(files) {
  const store = {};
  let dynamic = [], session = [];
  return {
    store,
    get dynamic() { return dynamic; },
    get session() { return session; },
    runtime: { getURL: (p) => "chrome-extension://abc/" + p },
    storage: { local: {
      get: async (d) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, k in store ? store[k] : v])),
      set: async (o) => Object.assign(store, o),
      remove: async (k) => { delete store[k]; },
    } },
    declarativeNetRequest: {
      getDynamicRules: async () => dynamic,
      getSessionRules: async () => session,
      updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
        dynamic = dynamic.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
      },
      updateSessionRules: async ({ removeRuleIds = [], addRules = [] }) => {
        session = session.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
      },
    },
    files,
  };
}

test("sync: installs, skips when unchanged, replaces on new version, removes when off", async () => {
  const files = { "meta.json": JSON.stringify({ version: "v1" }), "domains.txt": "a.example\nb.example\n" };
  global.fetch = async (url) => {
    const f = files[url.split("/").pop()];
    return { json: async () => JSON.parse(f), text: async () => f };
  };
  const api = fakeApi();
  let r = await B.sync(api, true);
  assert.equal(r.installed, 2 + B.TEST_URLS.length);
  assert.match(api.store.blocklistVersion, /^v1\+r/);
  r = await B.sync(api, true);
  assert.equal(r.unchanged, true);
  files["meta.json"] = JSON.stringify({ version: "v2" });
  files["domains.txt"] = "c.example\n";
  r = await B.sync(api, true);
  assert.deepEqual(api.dynamic[0].condition.requestDomains, ["c.example"]);
  assert.equal(api.dynamic.length, 2 + B.TEST_URLS.length);
  r = await B.sync(api, false);
  assert.equal(api.dynamic.length, 0);
  assert.ok(!("blocklistVersion" in api.store));
  delete global.fetch;
});

test("sync: no declarativeNetRequest (old browser / test fake) is a no-op", async () => {
  assert.deepEqual(await B.sync({}, true), { ok: false, reason: "no-dnr" });
});

test("buildAdnetRules: seed blocks the pop script/iframe AND redirects a direct nav; never main_frame-block", () => {
  const rules = B.buildAdnetRules(["popads.net", "monetag.com"], PAGE);   // defaults: seed, mainFrame
  assert.equal(rules.length, 2);                       // one chunk -> 1 block + 1 redirect
  const [block, redir] = rules;
  assert.equal(block.id, B.ADNET_BASE);
  assert.equal(block.action.type, "block");
  assert.ok(block.condition.resourceTypes.includes("script"), "blocks the pop-under script");
  assert.ok(block.condition.resourceTypes.includes("sub_frame"), "blocks the pop-under iframe");
  assert.ok(!block.condition.resourceTypes.includes("main_frame"), "main_frame is handled separately");
  assert.deepEqual(block.condition.requestDomains, ["popads.net", "monetag.com"]);
  assert.equal(redir.action.type, "redirect");
  assert.equal(redir.action.redirect.regexSubstitution, PAGE + "?r=ad#\\0");
  assert.deepEqual(redir.condition.resourceTypes, ["main_frame"]);
});

test("buildAdnetRules: the general ad list blocks sub-resources AND redirects a top-level nav to our page", () => {
  // Regression: a forced redirect / pop-under navigates the tab to an ad loader (e.g. luugy.com) that
  // 302s on to a gambling page. Sub-resource blocking alone misses that main_frame nav; redirect it to
  // our own page (not the browser's raw ERR_BLOCKED_BY_CLIENT, which tells users to disable extensions).
  const rules = B.buildAdnetRules(["doubleclick.net", "adnxs.com"], PAGE, { startId: B.ADNET_ADS });
  assert.equal(rules.length, 2);                       // one chunk -> block sub-resources + redirect main_frame
  const [block, nav] = rules;
  assert.equal(block.id, B.ADNET_ADS);
  assert.equal(block.action.type, "block");
  assert.ok(!block.condition.resourceTypes.includes("main_frame"), "sub-resource rule stays off main_frame");
  assert.equal(nav.action.type, "redirect", "the navigation goes to our scam-ad page, not a raw block");
  assert.equal(nav.action.redirect.regexSubstitution, PAGE + "?r=ad#\\0");
  assert.deepEqual(nav.condition.resourceTypes, ["main_frame"]);
  assert.deepEqual(nav.condition.requestDomains, ["doubleclick.net", "adnxs.com"]);
});

test("buildAdnetRules: mainFrame:false leaves navigation alone (opt-out still works)", () => {
  const rules = B.buildAdnetRules(["doubleclick.net"], PAGE, { startId: B.ADNET_ADS, mainFrame: false });
  assert.equal(rules.length, 1);
  assert.ok(!rules.some((r) => (r.condition.resourceTypes || []).includes("main_frame")));
});

test("buildAdnetRules: refuses lists that overflow the reserved id range", () => {
  assert.throws(() => B.buildAdnetRules(Array.from({ length: 60000 }, (_, i) => `d${i}.x`), PAGE, { chunk: 1 }));
});

test("syncAdnet: installs seed + ad list, skips when unchanged, removes when off", async () => {
  const files = { "adnet.txt": "# networks\npopads.net\nmonetag.com\n", "adnet-ads.txt": "# ads\ndoubleclick.net\nadnxs.com\n" };
  global.fetch = async (url) => { const f = files[url.split("/").pop()]; return { text: async () => f }; };
  const api = fakeApi();
  let r = await B.syncAdnet(api, true);
  assert.equal(r.installed, 4);                         // seed: block+redirect (2); ads: block+redirect (2)
  assert.equal(api.dynamic.length, 4);
  assert.ok(api.dynamic.some((x) => x.id >= B.ADNET_ADS && x.action.type === "redirect" && (x.condition.resourceTypes || []).includes("main_frame")), "ad list redirects top-level navs to our page");
  assert.match(api.store.adnetVersion, /^r\d+\+s2\+a2$/);
  r = await B.syncAdnet(api, true);
  assert.equal(r.unchanged, true);
  r = await B.syncAdnet(api, false);
  assert.equal(api.dynamic.length, 0);
  assert.ok(!("adnetVersion" in api.store));
  delete global.fetch;
});

test("syncAdnet: no declarativeNetRequest is a no-op", async () => {
  assert.deepEqual(await B.syncAdnet({}, true), { ok: false, reason: "no-dnr" });
});

test("allowHost: session allow rule outranks the block, once per host, rejects junk", async () => {
  const api = fakeApi();
  assert.equal(await B.allowHost(api, "evil.example"), true);
  assert.equal(await B.allowHost(api, "evil.example"), true);
  assert.equal(api.session.length, 1);
  assert.equal(api.session[0].action.type, "allow");
  assert.ok(api.session[0].priority > 1);
  assert.equal(await B.allowHost(api, "x.com/../../"), false);
  assert.equal(await B.allowHost(api, ""), false);
});

test("gen-blocklist screen: drops known-legit, platform apexes, suffixes; keeps tenants", async () => {
  const { screen } = await import("../tools/gen-blocklist.mjs");
  const { kept, dropped } = screen([
    "bkash.com", "payment.bkash.com", "sites.google.com", "docs.google.com", "pay.sslcommerz.com",
    "bit.ly", "nbr.gov.bd", "pages.dev", "evil-bkash.pages.dev", "com.bd", "amazon.co.uk",
    "bkash-bonus.xyz", "BKASH-BONUS.xyz", "bad domain", "popular.example",
    "help.popular.example", "phish.weebly.com", "weebly.com", "x.y.tumblr.com", "tumblr.com",
  ], { top: new Set(["popular.example", "weebly.com", "tumblr.com"]) });
  assert.deepEqual(kept, ["bkash-bonus.xyz", "evil-bkash.pages.dev", "phish.weebly.com", "x.y.tumblr.com"]);
  assert.equal(dropped["known-legit"], 6);
  assert.equal(dropped["gov.bd"], 1);
  assert.equal(dropped["platform-apex"], 2);
  assert.equal(dropped["brand-legit"], 1);
  assert.equal(dropped.popular, 3);
});

test("listedIn: a listed domain matches itself and its subdomains, never its parent", () => {
  const B = require("../src/blocklist/dnr.js");
  const set = new Set(["evil-login.top", "phish.pages.dev"]);
  assert.equal(B.listedIn(set, "evil-login.top"), true);
  assert.equal(B.listedIn(set, "www.evil-login.top"), true);
  assert.equal(B.listedIn(set, "a.phish.pages.dev"), true);
  assert.equal(B.listedIn(set, "pages.dev"), false);
  assert.equal(B.listedIn(set, "other.pages.dev"), false);
  assert.equal(B.listedIn(set, "top"), false);
});
