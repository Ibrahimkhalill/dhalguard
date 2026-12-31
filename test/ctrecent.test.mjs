// New look-alike names from CT logs (tools/gen-ctrecent.mjs -> src/shared/ct-recent.js -> D.ctRecentVerdict)
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { build, render } from "../tools/gen-ctrecent.mjs";

const require = createRequire(import.meta.url);
const D = require("../src/shared/detect.js");
const { BRANDS } = require("../src/shared/brands.js");
const CT = require("../src/shared/ct-recent.js");
const day = (s) => Date.parse(s + "T12:00:00Z");

test("ct-recent: warn (never block) on a listed name for 30 days, then nothing", () => {
  const ct = { hosts: { "bkash-bonus.pages.dev": ["bkash", "2026-12-20"] } };
  const v = D.ctRecentVerdict("bkash-bonus.pages.dev", ct, BRANDS, day("2026-12-29"));
  assert.equal(v.level, "warn"); assert.equal(v.rule, "R11"); assert.equal(v.reason, "new-lookalike-cert");
  assert.equal(v.brand.id, "bkash"); assert.equal(v.token, 9);
  assert.equal(D.ctRecentVerdict("www.bkash-bonus.pages.dev", ct, BRANDS, day("2026-12-29")).token, 9);
  assert.equal(D.ctRecentVerdict("bkash-bonus.pages.dev", ct, BRANDS, day("2027-01-25")), null);   // 36 days
  assert.equal(D.ctRecentVerdict("bkash-bonus.pages.dev", ct, BRANDS, day("2026-12-10")), null);   // before first seen
  assert.equal(D.ctRecentVerdict("other.pages.dev", ct, BRANDS, day("2026-12-29")), null);
  assert.equal(D.ctRecentVerdict("bkash-bonus.pages.dev", null, BRANDS, day("2026-12-29")), null);
});

test("ct-recent: an official domain or unknown brand on the list never warns", () => {
  const ct = { hosts: { "www.bkash.com": ["bkash", "2026-12-28"], "x-foo.top": ["no-such-brand", "2026-12-28"] } };
  assert.equal(D.ctRecentVerdict("www.bkash.com", ct, BRANDS, day("2026-12-29")), null);
  assert.equal(D.ctRecentVerdict("x-foo.top", ct, BRANDS, day("2026-12-29")), null);
});

test("ct-recent build: screens legit and already-blocked names, keeps the newest sighting", () => {
  const { hosts, dropped } = build([
    { host: "bkash-bonus.pages.dev", brand: "bkash", seen: "2026-12-27" },
    { host: "bkash-bonus.pages.dev", brand: "bkash", seen: "2026-12-25" },
    { host: "webapi.bkash.com", brand: "bkash", seen: "2026-12-28" },
    { host: "pages.dev", brand: "bkash", seen: "2026-12-28" },
    { host: "nagad-gift.top", brand: "nagad", seen: "2026-12-28" },
    { host: "zz.top", brand: "nope", seen: "2026-12-28" },
    { host: "bad", brand: "bkash", seen: "yesterday" },
  ], { blocked: new Set(["nagad-gift.top"]) });
  assert.deepEqual(hosts, { "bkash-bonus.pages.dev": ["bkash", "2026-12-27"] });
  assert.equal(dropped["known-legit"], 1); assert.equal(dropped["already-blocked"], 1);
  assert.equal(dropped["unknown-brand"], 1); assert.equal(dropped.invalid, 1);
  // the rendered file loads and round-trips
  const mod = { exports: {} };
  new Function("module", render(hosts, "2026-12-29"))(mod);
  assert.deepEqual(mod.exports.hosts, hosts);
});

test("ct-recent: every bundled entry names a real brand and a valid date, and none is official", () => {
  const ids = new Map(BRANDS.map((b) => [b.id, b]));
  for (const [h, [b, d]] of Object.entries(CT.hosts)) {
    assert.ok(ids.has(b), `${h}: unknown brand ${b}`);
    assert.match(d, /^\d{4}-\d{2}-\d{2}$/);
    assert.equal(D.isOfficial(ids.get(b), h), false, h);
  }
});
