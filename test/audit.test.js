// Unit tests for src/audit/assess.js. ExtensionInfo shapes mirror chrome.management.getAll().
const test = require("node:test");
const assert = require("node:assert/strict");
const A = require("../src/audit/assess.js");

const STORE = "https://clients2.google.com/service/update2/crx";
const ext = (o) => ({ id: "x".repeat(32), name: "Test", enabled: true, mayDisable: true, type: "extension",
                      installType: "normal", updateUrl: STORE, permissions: [], hostPermissions: [], ...o });
const codes = (r) => r.reasons.map((x) => x.code);

test("clipper-style: unpacked + clipboardRead + all sites -> high", () => {
  const r = A.assessExtension(ext({ installType: "development", updateUrl: undefined,
    permissions: ["clipboardRead", "clipboardWrite", "storage"], hostPermissions: ["<all_urls>"] }));
  assert.equal(r.risk, "high");
  assert.deepEqual(codes(r), ["unpacked", "clipboard"]);
});

test("stealer-style: sideloaded + cookies on every site -> high", () => {
  const r = A.assessExtension(ext({ installType: "sideload", permissions: ["cookies", "tabs"], hostPermissions: ["*://*/*"] }));
  assert.equal(r.risk, "high");
  assert.deepEqual(codes(r), ["sideload", "cookies"]);
});

test("self-hosted update URL + webRequest on all sites -> high", () => {
  const r = A.assessExtension(ext({ updateUrl: "https://updates.evil.example/crx",
    permissions: ["webRequest"], hostPermissions: ["http://*/*", "https://*/*"] }));
  assert.equal(r.risk, "high");
  assert.deepEqual(codes(r), ["offstore_update", "traffic"]);
});

test("store password manager (clipboardRead + all sites) -> info (normal for its kind), not Review", () => {
  const r = A.assessExtension(ext({ permissions: ["clipboardRead", "clipboardWrite", "storage"], hostPermissions: ["<all_urls>"] }));
  assert.equal(r.risk, "info");
  assert.equal(r.source, "store");
});

test("store ad blocker (declarativeNetRequest without host access) -> low with all-sites note", () => {
  const r = A.assessExtension(ext({ permissions: ["declarativeNetRequest", "storage"], hostPermissions: ["<all_urls>"] }));
  assert.equal(r.risk, "low");
  assert.deepEqual(codes(r), ["all_sites"]);
});

test("store extension on a few sites only -> low, no reasons", () => {
  const r = A.assessExtension(ext({ permissions: ["storage", "cookies"], hostPermissions: ["https://*.example.com/*"] }));
  assert.equal(r.risk, "low");
  assert.deepEqual(codes(r), []);
});

test("unpacked with no dangerous permission -> medium (worth a look, not alarming)", () => {
  const r = A.assessExtension(ext({ installType: "development", updateUrl: undefined, permissions: ["storage"] }));
  assert.equal(r.risk, "medium");
});

test("store: one powerful permission = info; debugger from an unknown maker = Review; off-store = high", () => {
  for (const p of ["debugger", "nativeMessaging", "proxy", "management"]) {
    assert.equal(A.assessExtension(ext({ permissions: [p] })).risk, p === "debugger" ? "medium" : "info", p);
    assert.equal(A.assessExtension(ext({ installType: "sideload", permissions: [p] })).risk, "high", p);
  }
});

test("admin policy install is reported but not treated as off-store", () => {
  const r = A.assessExtension(ext({ installType: "admin", permissions: ["storage"] }));
  assert.equal(r.risk, "low");
  assert.deepEqual(codes(r), ["policy"]);
});

test("known-bad id is high even from the store with no permissions", () => {
  const r = A.assessExtension(ext({ id: "a".repeat(32) }), { knownBad: ["a".repeat(32)] });
  assert.equal(r.risk, "high");
  assert.equal(codes(r)[0], "known_bad");
});

test("Firefox shape (no updateUrl, normal install) counts as store", () => {
  const r = A.assessExtension(ext({ updateUrl: undefined, permissions: ["clipboardRead"] }));
  assert.equal(r.source, "store");
  assert.equal(r.risk, "info");
});

const ALL = ["<all_urls>"];
test("free-VPN pattern: proxy + traffic + management from the store -> Review", () => {
  const r = A.assessExtension(ext({ permissions: ["proxy", "webRequest", "management"], hostPermissions: ALL }));
  assert.equal(r.risk, "medium");
  assert.equal(A.assessExtension(ext({ permissions: ["management", "webRequest"], hostPermissions: ALL })).risk, "medium");
  assert.equal(A.assessExtension(ext({ permissions: ["clipboardRead", "cookies"], hostPermissions: ALL })).risk, "medium");
  assert.equal(A.assessExtension(ext({ permissions: ["webRequest"], hostPermissions: ALL })).risk, "info");
});

test("known-good: store copy is info, unpacked copy with the same id is still high", () => {
  const id = "fcoeoabgfenejglbffodgkkbkcdhcgfn";
  const perms = { permissions: ["debugger", "nativeMessaging", "webRequest"], hostPermissions: ALL };
  const r = A.assessExtension(ext({ id, ...perms }), { knownGood: [id] });
  assert.equal(r.risk, "info");
  assert.equal(r.reasons[0].code, "known_good");
  const fake = A.assessExtension(ext({ id, installType: "development", updateUrl: undefined, ...perms }), { knownGood: [id] });
  assert.equal(fake.risk, "high");
  // Chrome pre-installs Google Docs Offline as "sideload" from the store
  const docs = A.assessExtension(ext({ id: "g".repeat(32), installType: "sideload" }), { knownGood: ["g".repeat(32)] });
  assert.equal(docs.risk, "low");
  const docsDanger = A.assessExtension(ext({ id: "g".repeat(32), installType: "sideload", permissions: ["cookies"], hostPermissions: ALL }), { knownGood: ["g".repeat(32)] });
  assert.equal(docsDanger.risk, "info");
});

test("known-bad wins over known-good and carries its public reason", () => {
  const id = "eppiocemhmnlbhjplcgkofciiegomcon";
  const r = A.assessExtension(ext({ id, permissions: ["proxy"] }), { knownBad: [id], knownGood: [id],
    knownBadNotes: { [id]: { en: "Reported to copy AI chats.", bn: "রিপোর্ট" } } });
  assert.equal(r.risk, "high");
  assert.equal(r.reasons[0].en, "Reported to copy AI chats.");
});

test("shipped lists: known-bad entries have a public source and both languages; ids are store-shaped", () => {
  const bad = require("../src/audit/known-bad.json").extensions;
  const good = require("../src/audit/known-good.json").extensions;
  for (const e of bad) {
    assert.match(e.id, /^[a-p]{32}$/); assert.match(e.source, /^https:\/\//); assert.ok(e.en && e.bn, e.id);
  }
  for (const e of good) assert.match(e.id, /^[a-p]{32}$/, e.name);
  assert.ok(!good.some((g) => bad.some((b) => b.id === g.id)), "an id is on both lists");
});

test("isBroadHost", () => {
  for (const p of ["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "wss://*/*"]) assert.ok(A.isBroadHost(p), p);
  for (const p of ["https://*.example.com/*", "https://bkash.com/*", "*://localhost/*"]) assert.ok(!A.isBroadHost(p), p);
});

test("auditAll skips self, themes and apps; sorts high -> low, enabled first", () => {
  const list = [
    ext({ id: "self", name: "DhalGuard", installType: "development" }),
    ext({ id: "theme", name: "Dark theme", type: "theme" }),
    ext({ id: "app", name: "Old app", isApp: true }),
    ext({ id: "low", name: "Zeta notes" }),
    ext({ id: "med", name: "Pass manager", permissions: ["clipboardRead"] }),
    ext({ id: "hi-off", name: "Bad but disabled", enabled: false, installType: "sideload", permissions: ["clipboardRead"] }),
    ext({ id: "hi", name: "Clipper", installType: "development", permissions: ["clipboardRead"] }),
  ];
  const out = A.auditAll(list, { selfId: "self" });
  assert.deepEqual(out.map((e) => e.id), ["hi", "hi-off", "med", "low"]);
  assert.equal(out[1].enabled, false);
});

test("every reason has Banglish and English text", () => {
  for (const [code, r] of Object.entries(A.REASONS)) {
    assert.ok(r.bn && r.en, code);
  }
});

test("sessionAccess: cookies on chosen sites lists them; on all sites says all", () => {
  assert.deepEqual(A.sessionAccess({ permissions: ["cookies"], hostPermissions: ["https://*.facebook.com/*", "https://mail.google.com/*"] }),
    { all: false, sites: ["facebook.com", "mail.google.com"], via: ["cookies"] });
  const s = A.sessionAccess({ permissions: ["cookies", "webRequest"], hostPermissions: ["<all_urls>"] });
  assert.equal(s.all, true); assert.deepEqual(s.via, ["cookies", "headers"]);
});

test("sessionAccess: debugger = all; no cookie route = null", () => {
  assert.equal(A.sessionAccess({ permissions: ["debugger"], hostPermissions: [] }).all, true);
  assert.equal(A.sessionAccess({ permissions: ["storage", "tabs"], hostPermissions: ["<all_urls>"] }), null);
  assert.equal(A.sessionAccess({ permissions: ["cookies"], hostPermissions: [] }), null);   // cookies with no host access reads nothing
  assert.equal(A.sessionAccess({ permissions: ["cookies"], hostPermissions: ["file:///*"] }), null);
});

test("auditAll attaches session access to each entry", () => {
  const res = A.auditAll([{ id: "x", name: "X", permissions: ["cookies"], hostPermissions: ["<all_urls>"], installType: "normal" }], { selfId: "me" });
  assert.equal(res[0].session.all, true);
});
