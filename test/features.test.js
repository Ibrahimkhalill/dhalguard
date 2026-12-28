// ML1 feature vectors: deterministic, bounded, and scored the same way in every context.
const test = require("node:test");
const assert = require("node:assert/strict");
const F = require("../src/shared/features.js");
const D = require("../src/shared/detect.js");

const sample = {
  url: "https://secure-login.pages.dev/verify?id=1", host: "secure-login.pages.dev", path: "/verify?id=1", protocol: "https:",
  title: "Sign in to your account", text: "Verify your account to continue. Enter your password.",
  fields: [{ type: "email", label: "email" }, { type: "password", label: "password" }], hidden: 2,
  forms: [{ action: "https://api.telegram.org/bot1/sendMessage", method: "post" }],
  links: { total: 4, ext: 0, same: 0, empty: 4 }, scripts: 3, extScripts: 1, iframes: 0, images: 1, htmlLen: 5000,
};

test("ML1 vector is deterministic and inside the hashed space", () => {
  const a = F.vector(sample, D.registrableDomain), b = F.vector(sample, D.registrableDomain);
  assert.deepEqual(a, b);
  assert.equal(a.idx.length, a.val.length);
  assert.ok(a.idx.every((i) => Number.isInteger(i) && i >= 0 && i < F.DIM));
  assert.ok(a.val.every(Number.isFinite));
  assert.ok(new Set(a.idx).size === a.idx.length, "one entry per slot");
});

test("ML1 asksSecret: password / seed fields or wallet wording", () => {
  assert.equal(F.asksSecret(sample), true);
  assert.equal(F.asksSecret({ ...sample, fields: [{ type: "text", label: "search" }], text: "news" }), false);
  assert.equal(F.asksSecret({ ...sample, fields: [], text: "Enter your 12-word recovery phrase" }), true);
});

test("ML1 score: sigmoid over the weights; wrong or missing model scores 0", () => {
  const v = F.vector(sample, D.registrableDomain);
  assert.equal(F.score(v, null), 0);
  assert.equal(F.score(v, { dim: 123, bias: 5, w: {} }), 0);
  assert.ok(Math.abs(F.score(v, { dim: F.DIM, bias: 0, w: {} }) - 0.5) < 1e-9);
  const w = { [v.idx[0]]: 10 / (v.val[0] || 1) };
  assert.ok(F.score(v, { dim: F.DIM, bias: 0, w }) > 0.99 || v.val[0] === 0);
});

test("ML1 model file (if trained) is well formed", () => {
  const { MODEL } = require("../src/shared/model.js");
  if (!MODEL) return;
  assert.equal(MODEL.dim, F.DIM);
  assert.ok(MODEL.threshold > 0.5 && MODEL.threshold < 1);
  assert.ok(Object.keys(MODEL.w).every((k) => Number(k) >= 0 && Number(k) < F.DIM));
});
