// Unit tests for src/shared/settings.js and src/shared/theme.js (node:test, no dependencies).
const test = require("node:test");
const assert = require("node:assert/strict");
const S = require("../src/shared/settings.js");
const T = require("../src/shared/theme.js");

function fakeApi(initial = {}) {
  const store = { ...initial };
  return {
    store,
    storage: { local: {
      async get(defaults) { const out = {}; for (const k of Object.keys(defaults)) out[k] = k in store ? store[k] : defaults[k]; return out; },
      async set(obj) { Object.assign(store, JSON.parse(JSON.stringify(obj))); },
    } },
  };
}

test("defaults: every guard on for a fresh install", async () => {
  const s = await S.load(fakeApi());
  assert.deepEqual(s, { clickfix: true, lookalike: true, blocklist: true, adblock: true, ytads: true, fbads: true, popups: true, downloads: true, lang: "auto" });
  assert.equal(S.anyGuardOn(s), true);
});

test("normalize ignores unknown keys and wrong types (a corrupt store cannot disable a guard)", () => {
  assert.deepEqual(S.normalize({ clickfix: "no", lookalike: 0, evil: true }), { clickfix: true, lookalike: true, blocklist: true, adblock: true, ytads: true, fbads: true, popups: true, downloads: true, lang: "auto" });
  assert.deepEqual(S.normalize(null), { clickfix: true, lookalike: true, blocklist: true, adblock: true, ytads: true, fbads: true, popups: true, downloads: true, lang: "auto" });
  assert.deepEqual(S.normalize({ clickfix: false }), { clickfix: false, lookalike: true, blocklist: true, adblock: true, ytads: true, fbads: true, popups: true, downloads: true, lang: "auto" });
});

test("save merges a patch and persists only known keys", async () => {
  const api = fakeApi();
  await S.save(api, { clickfix: false, junk: 1 });
  assert.deepEqual(api.store.settings, { clickfix: false, lookalike: true, blocklist: true, adblock: true, ytads: true, fbads: true, popups: true, downloads: true, lang: "auto" });
  await S.save(api, { lookalike: false });
  assert.deepEqual(api.store.settings, { clickfix: false, lookalike: false, blocklist: true, adblock: true, ytads: true, fbads: true, popups: true, downloads: true, lang: "auto" });
  assert.equal(S.anyGuardOn(api.store.settings), true);
  await S.save(api, { blocklist: false, adblock: false, ytads: false, fbads: false, popups: false, downloads: false });
  assert.equal(S.anyGuardOn(api.store.settings), false);
});

test("theme colours are valid hex", () => {
  for (const [k, v] of Object.entries(T)) assert.match(v, /^#[0-9a-f]{6}$/i, k);
});
