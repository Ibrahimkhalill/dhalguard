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
