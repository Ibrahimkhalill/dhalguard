// Every UI string exists in English and Bangla with the same {placeholders}; the Bangla
// table is real Bangla script, not Banglish; language selection works.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const I = require("../src/shared/i18n.js");
const S = require("../src/shared/settings.js");
const A = require("../src/audit/assess.js");

const ph = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");

test("i18n: same keys and placeholders in en and bn", () => {
  const { en, bn } = I.STRINGS;
  assert.deepEqual(Object.keys(bn).sort(), Object.keys(en).sort());
  for (const k of Object.keys(en)) assert.equal(ph(bn[k]), ph(en[k]), k);
});

test("i18n: Bangla strings use Bangla script (no Banglish)", () => {
  const BANGLISH = /\b(korun|koro|kora|korte|ache|nei|apnar|bondho|chalu|shabdhan|bujhechi|dekhacche|chacche)\b/i;
  for (const [k, v] of Object.entries(I.STRINGS.bn)) {
    assert.ok(!BANGLISH.test(v), `${k}: ${v}`);
    if (!/^secret\.|^popup\.guard\.clickfix\.name$/.test(k)) assert.match(v, /[\u0980-\u09FF]/, k);
  }
  for (const [code, r] of Object.entries(A.REASONS)) assert.match(r.bn, /[\u0980-\u09FF]/, code);
});

test("i18n: every key used in the code exists", () => {
  const dir = path.join(__dirname, "../src");
  const used = new Set();
  for (const f of ["content/content.js", "popup/popup.js", "popup/popup.html"]) {
    const src = fs.readFileSync(path.join(dir, f), "utf8");
    for (const m of src.matchAll(/(?:\bL\(|data-i18n(?:-aria)?=)\s*["']([\w.-]+)["']/g)) used.add(m[1]);
  }
  assert.ok(used.size > 40, `only ${used.size} keys found`);
  for (const k of used) if (!k.endsWith(".")) assert.ok(k in I.STRINGS.en, k);   // "secret." + kind is dynamic
});

test("i18n: auto follows the browser, explicit choice wins, placeholders fill", () => {
  assert.equal(I.pick("auto", "bn-BD"), "bn");
  assert.equal(I.pick("auto", "en-US"), "en");
  assert.equal(I.pick("en", "bn"), "en");
  assert.equal(I.pick("bn", "en-US"), "bn");
  assert.equal(I.t("bn", "lookalike.block.title", { brand: "bKash" }), "এটি আসল bKash-এর সাইট নয়");
  assert.equal(I.t("bn", "no.such.key"), "no.such.key");
});

test("settings: lang defaults to auto and rejects unknown values", () => {
  assert.equal(S.normalize({}).lang, "auto");
  assert.equal(S.normalize({ lang: "bn" }).lang, "bn");
  assert.equal(S.normalize({ lang: "fr" }).lang, "auto");
  assert.equal(S.normalize({ lang: 5 }).lang, "auto");
});

test("store locales: name/description in en and bn, description <= 132 chars", () => {
  for (const l of ["en", "bn"]) {
    const m = JSON.parse(fs.readFileSync(path.join(__dirname, `../_locales/${l}/messages.json`), "utf8"));
    assert.ok(m.extName.message && m.extDescription.message.length <= 132, l);
  }
});
