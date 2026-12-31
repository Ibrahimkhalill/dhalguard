// "Report this site" (src/shared/report.js): what leaves the device, and only that.
const test = require("node:test");
const assert = require("node:assert/strict");
const R = require("../src/shared/report.js");
const C = require("../src/shared/config.js");

test("report: the address loses its query string and #fragment; only allowed fields go out", () => {
  const p = R.payload({ kind: "scam", url: "https://BKash-KYC.top/verify/step1?email=victim@example.com&otp=1234#x",
    note: "  SMS e ashche\u0007 ", cookie: "a=b", tabId: 7, rule: "R11" }, "0.12.0");
  assert.deepEqual(p, { kind: "scam", url: "https://bkash-kyc.top/verify/step1", v: "0.12.0", note: "SMS e ashche" });
  const w = R.payload({ kind: "wrong_warning", url: "https://mybank.com.bd/login?x=1", rule: "R11", reason: "typo", brand: "City Bank" }, "0.12.0");
  assert.deepEqual(w, { kind: "wrong_warning", url: "https://mybank.com.bd/login", v: "0.12.0", rule: "R11", reason: "typo", brand: "City Bank" });
  for (const bad of [{ kind: "scam", url: "chrome://settings" }, { kind: "scam", url: "file:///c:/x" }, { kind: "spam", url: "https://a.com/" }, { kind: "scam", url: "http://localhost/" }])
    assert.equal(R.payload(bad, "1"), null, JSON.stringify(bad));
});

test("report: send posts JSON without cookies or referrer; errors never throw", async () => {
  let seen;
  const ok = await R.send("https://r.example/v1/report", { kind: "scam", url: "https://x-scam.top/a?b=c" }, "0.12.0",
    async (url, init) => { seen = { url, init }; return { ok: true, status: 200, json: async () => ({ ok: true }) }; });
  assert.deepEqual(ok, { ok: true });
  assert.equal(seen.init.credentials, "omit");
  assert.equal(seen.init.referrerPolicy, "no-referrer");
  assert.deepEqual(JSON.parse(seen.init.body), { kind: "scam", url: "https://x-scam.top/a", v: "0.12.0" });
  assert.deepEqual(await R.send("https://r.example/v1/report", { kind: "scam", url: "https://x.top/" }, "1",
    async () => ({ ok: false, status: 429, json: async () => ({ ok: false, error: "rate" }) })), { ok: false, error: "rate" });
  assert.deepEqual(await R.send("https://r.example/v1/report", { kind: "scam", url: "https://x.top/" }, "1", async () => { throw new Error("offline"); }), { ok: false, error: "network" });
  assert.deepEqual(await R.send(null, { kind: "scam", url: "https://x.top/" }, "1", async () => { throw new Error("must not be called"); }), { ok: false, error: "not-configured" });
});

test("report: the endpoint is our own Worker over https, and only /v1/report", () => {
  assert.match(C.reportUrl(), /^https:\/\/dhalguard-report\.hamyra\.xyz\/v1\/report$/);
});
