/* Settings backup (src/shared/backup.js) and the user's block list helpers (src/blocklist/dnr.js). */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const B = require("../src/shared/backup.js");
const S = require("../src/shared/settings.js");
const DNR = require("../src/blocklist/dnr.js");

test("normalizeHost accepts domains and URLs, rejects junk", () => {
  assert.equal(DNR.normalizeHost("https://www.Scam-Shop.com/path?x=1"), "scam-shop.com");
  assert.equal(DNR.normalizeHost("  bad.example  "), "bad.example");
  assert.equal(DNR.normalizeHost("sub.bad.example"), "sub.bad.example");
  assert.equal(DNR.normalizeHost("বিকাশ.com"), new URL("http://বিকাশ.com").hostname);
  for (const x of ["", "localhost", "not a host", "javascript:alert(1)", "a..b", ".x.com", "x".repeat(400)]) {
    assert.equal(DNR.normalizeHost(x), null, x);
  }
});

test("buildCustomRules: redirect + frame block, higher priority than 'continue anyway'", () => {
  assert.deepEqual(DNR.buildCustomRules([], "chrome-extension://x/b.html"), []);
  const r = DNR.buildCustomRules(["a.com", "a.com", "b.com"], "chrome-extension://x/b.html");
  assert.equal(r.length, 2);
  assert.deepEqual(r[0].condition.requestDomains, ["a.com", "b.com"]);
  assert.equal(r[0].action.redirect.regexSubstitution, "chrome-extension://x/b.html?r=custom#\\0");
  assert.ok(r.every((x) => x.priority === 3 && x.id >= DNR.CUSTOM_BASE && x.id < DNR.BASE_ID * 3));
});

const current = { trustedHosts: ["mybank.com.bd"], popupAllowHosts: [], customBlock: ["old.example"], trustedExtensions: { aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa: "sig1" } };

test("export then import round-trips and merges, never deleting what is there", () => {
  const text = B.build({ settings: S.normalize({ lang: "bn", popups: false }), trustedHosts: ["shop.com"], popupAllowHosts: ["meet.example"],
    customBlock: ["bad.example", "old.example"], trustedExtensions: { bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb: "sig2" } }, new Date("2026-12-26"));
  const d = JSON.parse(text);
  assert.equal(d.format, B.FORMAT); assert.equal(d.exported, "2026-12-26");
  assert.equal("activity" in d || "siteMemory" in d, false);
  const r = B.parse(text, current, S);
  assert.equal(r.ok, true);
  assert.deepEqual(r.next.trustedHosts, ["mybank.com.bd", "shop.com"]);
  assert.deepEqual(r.next.customBlock, ["old.example", "bad.example"]);
  assert.equal(r.next.settings.lang, "bn");
  assert.deepEqual(r.summary.off, ["adblock"]);   // popups is part of the Ad blocker switch
  assert.deepEqual(r.summary.added.trustedHosts, ["shop.com"]);
  assert.deepEqual(r.summary.added.customBlock, ["bad.example"]);
  assert.deepEqual(Object.keys(r.next.trustedExtensions).sort(), ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]);
});

test("hostile or broken files are refused or cleaned", () => {
  assert.equal(B.parse("{", current, S).error, "not-json");
  assert.equal(B.parse(JSON.stringify({ format: "other" }), current, S).error, "not-ours");
  assert.equal(B.parse(JSON.stringify({ format: B.FORMAT, version: 99 }), current, S).error, "newer");
  assert.equal(B.parse("x".repeat(B.MAX_BYTES + 1), current, S).error, "too-big");
  const r = B.parse(JSON.stringify({ format: B.FORMAT, version: 1, settings: { clickfix: "no", lang: "xx", evil: 1 },
    trustedHosts: ["javascript:alert(1)", 42, "ok.example", "<img>"], trustedExtensions: { "../x": "s", good: 5 } }), current, S);
  assert.equal(r.ok, true);
  assert.equal(r.next.settings.clickfix, true);          // wrong type -> default
  assert.equal(r.next.settings.lang, "auto");
  assert.equal("evil" in r.next.settings, false);
  assert.deepEqual(r.summary.added.trustedHosts, ["ok.example"]);
  assert.deepEqual(r.summary.added.trustedExtensions, []);
});
