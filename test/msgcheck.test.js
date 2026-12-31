// Message check ("is this SMS / WhatsApp message a scam?"): scam messages must be caught, real
// OTP / transaction / everyday messages must not be called scams. Bangla, Banglish, English.
const test = require("node:test");
const assert = require("node:assert");
const M = require("../src/shared/msgcheck.js");
const CUI = require("../src/check/check-ui.js");
const { SCAM, SUSPICIOUS, LEGIT } = require("./fixtures/messages.js");

test("msgcheck: scam messages are 'scam'", () => {
  const miss = SCAM.filter((m) => M.check(m).level !== "scam").map((m) => `${M.check(m).level} ${M.check(m).score}: ${m}`);
  assert.deepEqual(miss, []);
});

test("msgcheck: suspicious messages are at least 'suspicious'", () => {
  const miss = SUSPICIOUS.filter((m) => M.check(m).level === "none").map((m) => m);
  assert.deepEqual(miss, []);
});

test("msgcheck: real OTP, transaction, operator and everyday messages are never 'scam' or 'suspicious'", () => {
  const fp = LEGIT.filter((m) => M.check(m).level !== "none").map((m) => { const r = M.check(m); return `${r.level} ${r.signals.map((s) => s.id)}: ${m}`; });
  assert.deepEqual(fp, []);
});

test("msgcheck: links are extracted (not amounts, e-mails or file names); phones normalised", () => {
  const l = M.extractLinks(M.normalize("Tk 500.00 paid. Visit bkash-help.top/x or https://www.bkash.com, mail a@b.com, file.pdf"));
  assert.deepEqual(l.map((x) => x.host), ["bkash-help.top", "www.bkash.com"]);
  assert.deepEqual(M.extractPhones(M.normalize("কল ০১৭১২-৩৪৫৬৭৮ or +8801812345678")), ["01712345678", "01812345678"]);
});

test("msgcheck: a listed link (from the extension's dangerous-site list) makes it a scam", () => {
  const r = M.check("Check this: example-gift.com/win", { listed: ["example-gift.com"] });
  assert.equal(r.level, "scam");
  assert.ok(r.signals.some((s) => s.id === "link_listed"));
});

test("msgcheck: empty input; result never says 'safe'", () => {
  assert.equal(M.check("   ").empty, true);
  assert.equal(M.check("hello").level, "none");
  for (const lang of ["en", "bn"]) assert.ok(!/\bsafe\b|নিরাপদ।?$/.test(CUI.t(lang, "level.none")));
});

test("check-ui: every signal and advice the engine can give has EN and BN text; BN is Bangla script", () => {
  const ids = [...M.RULES.map((r) => r.id), "link_listed", "link_lookalike", "link_brand_mismatch", "link_apk", "link_ip", "link_shortener",
    "link_risky_tld", "link_free_host", "link_fake_gov", "verify_with_link", "helpline_mobile", "brand_call_mobile", "brand_threat_contact", "delivery_with_link", "foreign_number"].filter((id) => id !== "share_notice");
  for (const id of ids) for (const lang of ["en", "bn"]) assert.ok(CUI.STR[lang]["sig." + id], `${lang} sig.${id}`);
  for (const a of ["never_share_secret", "dont_open_link", "mistaken_money", "no_fee", "call_known_number", "no_remote_app", "mfs_helpline", "check_sender", "gov_no_link", "loan_threat", "report"]) {
    for (const lang of ["en", "bn"]) assert.ok(CUI.STR[lang]["adv." + a], `${lang} adv.${a}`);
  }
  assert.deepEqual(Object.keys(CUI.STR.en).sort(), Object.keys(CUI.STR.bn).sort());
  for (const [k, v] of Object.entries(CUI.STR.bn)) {
    const latin = (v.replace(/\{\w+\}|DhalGuard|bKash|Nagad|NAGAD|OTP|PIN|SMS|AnyDesk|TeamViewer|\.apk|\.gov\.bd|IP/g, "").match(/[A-Za-z]/g) || []).length;
    assert.ok(latin <= 2, `bn ${k} looks like Banglish/English: ${v}`);
  }
});
