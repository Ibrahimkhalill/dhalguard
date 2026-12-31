/* DhalGuard — content script orchestrator (isolated world).
 * Wires page events to the pure detectors (shared/detect.js) and the warning UI.
 * Nothing about the page is sent anywhere: only verdict counts go to our own background
 * worker for the badge. The URL reputation check (background) is local-only too.
 */
(() => {
  "use strict";
  const api = globalThis.browser || globalThis.chrome;
  // After the extension is updated or reloaded, this copy keeps running in pages that stay open (YouTube)
  // but every extension call throws "Extension context invalidated" synchronously. send() never throws:
  // it resolves undefined once the context is gone (runtime.id is then undefined).
  const alive = () => { try { return !!(api && api.runtime && api.runtime.id); } catch (_) { return false; } };
  const send = (msg) => {
    if (!alive()) return Promise.resolve(undefined);
    try { return Promise.resolve(api.runtime.sendMessage(msg)).catch(() => undefined); } catch (_) { return Promise.resolve(undefined); }
  };
  const D = globalThis.HamyraDetect;
  const CFG = globalThis.HamyraConfig;
  if (CFG) CFG.watch(api);   // verified remote config (or bundled defaults)
  const brands = () => (CFG ? [...globalThis.HamyraBrands.BRANDS, ...CFG.brandsAdd()] : globalThis.HamyraBrands.BRANDS);
  const I18N = globalThis.HamyraI18n;
  const lang = () => I18N.pick(settings.lang, navigator.language);
  const L = (key, params) => I18N.t(lang(), key, params);
  // Every warning goes out in the user's language.
  const UI = { show: (o) => globalThis.HamyraOverlay.show({ lang: lang(), report: reportLink(), ...o }) };
  // Beta: "Wrong warning? Copy a report". Copies a short text the tester pastes to the team: the
  // site name only (never the full address or anything on the page), which rule fired, version, time.
  let lastDetail = null;
  // When the report endpoint is configured (HamyraConfig.reportUrl), the same link sends a
  // "wrong warning" report instead: this page's address (no query string), the rule, the version.
  const canSend = () => !!(globalThis.HamyraConfig && globalThis.HamyraConfig.reportUrl());
  function reportLink() {
    let copied = false;   // Firefox without the data-sharing consent: the report is copied instead
    return {
      get label() { return L(canSend() ? "report.send" : "report.link"); },
      get done() { return L(canSend() && !copied ? "report.sent" : "report.copied"); },
      get failed() { return L(canSend() ? "report.sendFailed" : "report.failed"); },
      onClick: async () => {
        if (!canSend()) return navigator.clipboard.writeText(problemReport());
        const d = lastDetail || {};
        const r = await send({ type: "report-send", kind: "wrong_warning", rule: d.rule, reason: d.reason, brand: d.brand });
        if (r && r.error === "consent") { copied = true; return navigator.clipboard.writeText(problemReport()); }
        if (!r || !r.ok) throw new Error((r && r.error) || "failed");
      },
    };
  }
  function problemReport() {
    const d = lastDetail || {};
    const ua = navigator.userAgentData && navigator.userAgentData.brands
      ? navigator.userAgentData.brands.filter((b) => !/not.?a.?brand/i.test(b.brand)).map((b) => `${b.brand} ${b.version}`).pop()
      : (/(Firefox|Edg|Chrome)\/[\d.]+/.exec(navigator.userAgent) || [""])[0];
    const t = new Date(); const pad = (n) => String(n).padStart(2, "0");
    return ["DhalGuard problem report",
      `Version: ${api.runtime.getManifest().version} · ${ua || "browser"}`,
      `Site: ${host}`,
      `DhalGuard showed: ${d.level || "?"} · ${d.kind || "?"} · rule ${d.rule || "?"}${d.reason ? " · " + d.reason : ""}${d.brand ? " · brand " + d.brand : ""}`,
      `When: ${t.getFullYear()}-${pad(t.getMonth() + 1)}-${pad(t.getDate())} ${pad(t.getHours())}:${pad(t.getMinutes())}`,
      "What was wrong: "].join("\n");
  }
  const EVT = "hamyra-shield:clipboard-write";
  const FLAG = "data-hamyra-cb-block";
  const host = location.hostname;

  const RANK = { none: 0, warn: 1, block: 2 };
  let clickfixLevel = "none";   // highest ClickFix level shown so far (warn can upgrade to block)
  let trustedHosts = [];
  let settings = { ...globalThis.HamyraSettings.DEFAULTS };
  const settingsReady = (api.storage?.local.get({ trustedHosts: [], [globalThis.HamyraSettings.KEY]: {} }) || Promise.resolve({})).then((r) => {
    trustedHosts = r.trustedHosts || [];
    settings = globalThis.HamyraSettings.normalize(r[globalThis.HamyraSettings.KEY]);
  }).catch(() => {});
  // Popup changes apply immediately, without reloading the page.
  api.storage?.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes.trustedHosts) trustedHosts = changes.trustedHosts.newValue || [];
    if (changes[globalThis.HamyraSettings.KEY]) {
      settings = globalThis.HamyraSettings.normalize(changes[globalThis.HamyraSettings.KEY].newValue);
    }
  });

  function pageText() {
    const b = document.body;
    return b ? (b.innerText || b.textContent || "").slice(0, 20000) : "";
  }

  function report(kind, level, detail) {
    send({ type: "detection", kind, level, detail });
    // Name the rule on the warning element itself (data-rule / data-reason / data-brand next to
    // data-level), so a false-positive report or a benchmark run says WHICH rule fired, in every
    // browser. No URL or page content is added; the page could already see that a warning is shown.
    const d = detail || {};
    if (level !== "dismissed") lastDetail = { kind, level, rule: d.rule || kind, reason: d.reason, brand: d.brand };
    setTimeout(() => {
      const h = document.querySelector("hamyra-shield-alert");
      if (!h || level === "dismissed") return;
      h.setAttribute("data-kind", kind);
      h.setAttribute("data-rule", String(d.rule || kind));
      if (d.reason) h.setAttribute("data-reason", String(d.reason));
      if (d.brand) h.setAttribute("data-brand", String(d.brand));
    }, 0);
  }

  function leavePage() {
    try { history.length > 1 ? history.back() : location.replace("about:blank"); }
    catch (_) { location.replace("about:blank"); }
  }

  // ------------------------------------------------------------------ ClickFix
  function showClickfix(v, blockedWrite) {
    if (RANK[v.level] <= RANK[clickfixLevel]) return;
    clickfixLevel = v.level;
    report("clickfix", v.level, { cmd: v.cmd.hits, lure: v.lure.hits, blockedWrite });
    const why = L("clickfix.why", { signals: [...v.cmd.hits, ...v.lure.hits].join(", ") }) +
      (blockedWrite ? " " + L("clickfix.why.blocked") : "");
    if (v.level === "block") {
      UI.show({
        level: "block",
        title: L("clickfix.block.title"),
        body: L("clickfix.block.body"),
        why,
        primary: { label: L("ui.leave"), onClick: leavePage },
        secondary: { label: L("ui.stay"), onClick: () => report("clickfix", "dismissed", {}) },
      });
    } else {
      UI.show({
        level: "warn",
        title: L("clickfix.warn.title"),
        body: L("clickfix.warn.body"),
        primary: { label: L("ui.ok"), onClick: () => {} },
      });
    }
  }

  // Synchronous verdict for the MAIN-world hook: set FLAG during dispatch to block the write.
  document.addEventListener(EVT, (e) => {
    let payload = {};
    try { payload = JSON.parse(e.detail); } catch (_) { return; }
    if (!settings.clickfix) return;
    const v = D.clickfixVerdict({ clipboardText: payload.text, pageText: pageText() });
    if (v.level === "block") document.documentElement.setAttribute(FLAG, "1");
    if (v.level !== "none") setTimeout(() => showClickfix(v, v.level === "block"), 0);
  }, true);

  // Page-modified copy events (page calls clipboardData.setData inside its copy handler).
  window.addEventListener("copy", (e) => {
    let text = "";
    try { text = e.clipboardData && e.clipboardData.getData("text/plain"); } catch (_) { /* ignore */ }
    const selected = String(document.getSelection() || "");
    if (!settings.clickfix || !text || text === selected) return; // plain user copy of visible text
    const v = D.clickfixVerdict({ clipboardText: text, pageText: pageText() });
    if (v.level === "block") {
      e.preventDefault();
      try { e.clipboardData.setData("text/plain", ""); } catch (_) { /* ignore */ }
      showClickfix(v, true);
    } else if (v.level === "warn") showClickfix(v, false);
  }, false);

  // Lure text alone (instructions visible, no clipboard write seen yet) -> banner.
  function scanLure() {
    if (!settings.clickfix || clickfixLevel !== "none" || !document.body) return;
    const text = pageText();
    const v = D.clickfixVerdict({ pageText: text, pageLength: text.length, hasCta: hasFixCta() });
    if (v.level !== "none") { showClickfix(v, false); return; }
    if (window.top === window && !trustedHosts.includes(host)) scanFakeCaptcha();
  }

  // A lure page has a button that copies the "fix" or "verifies" you; an article about ClickFix doesn't.
  function hasFixCta() {
    const re = /verif|fix|copy|not a robot|i'?m human|confirm|continue|যাচাই|কপি/i;
    for (const el of document.querySelectorAll("button, [role=button], input[type=button], input[type=submit], a.button, a.btn")) {
      const t = (el.innerText || el.value || el.getAttribute("aria-label") || "").trim();
      if (t && t.length < 60 && re.test(t)) return true;
    }
    return false;
  }

  // ClickFix stage 1: a fake Cloudflare / "I'm not a robot" screen, before any command is copied.
  // Real CAPTCHA and bot-protection providers: their widget or challenge always loads from their
  // own servers (Cloudflare, Google, hCaptcha, PerimeterX/HUMAN, DataDome, Arkose, GeeTest, AWS WAF,
  // Akamai, Imperva, Friendly Captcha, MTCaptcha, Yandex, Tencent). A page that draws its own
  // "I'm not a robot" box without any of them is not a real CAPTCHA.
  const REAL_CAPTCHA_RE = /^https:\/\/([a-z0-9-]+\.)*(challenges\.cloudflare\.com|google\.com\/recaptcha|gstatic\.com\/recaptcha|recaptcha\.net|hcaptcha\.com|px-cloud\.net|px-cdn\.net|perimeterx\.net|captcha-delivery\.com|arkoselabs\.com|funcaptcha\.com|geetest\.com|awswaf\.com|friendlycaptcha\.com|frcapi\.com|mtcaptcha\.com|smartcaptcha\.yandexcloud\.net|captcha\.qcloud\.com)\//;
  const VENDOR_PATH_RE = /\/cdn-cgi\/challenge-platform\/|\/_sec\/cp_challenge\/|\/_Incapsula_Resource/;
  // The text of a box laid over the whole viewport (fixed or absolute, >= 70% of width and height).
  function overlayText() {
    try {
      const seen = new Set();
      for (const [x, y] of [[0.5, 0.5], [0.5, 0.3], [0.5, 0.7]]) {
        for (let el = document.elementFromPoint(innerWidth * x, innerHeight * y); el && el !== document.body && el !== document.documentElement; el = el.parentElement) {
          if (seen.has(el)) break;
          seen.add(el);
          if (el.closest("hamyra-shield-alert, hamyra-shield-toast")) break;
          const cs = getComputedStyle(el);
          if (cs.position !== "fixed" && cs.position !== "absolute") continue;
          const r = el.getBoundingClientRect();
          if (r.width >= 0.7 * innerWidth && r.height >= 0.7 * innerHeight) return (el.innerText || "").slice(0, 3000);
        }
      }
    } catch (_) { /* ignore */ }
    return "";
  }
  function scanFakeCaptcha() {
    const frames = [...document.querySelectorAll("iframe")].map((f) => f.src || "");
    const scripts = [...document.scripts].map((x) => x.src || "");
    const v = D.fakeCaptchaVerdict({
      host, text: pageText(), overlayText: overlayText(),
      realCaptchaFrame: frames.some((u) => REAL_CAPTCHA_RE.test(u)) || scripts.some((u) => REAL_CAPTCHA_RE.test(u)),
      cfChallengeScript: scripts.some((u) => VENDOR_PATH_RE.test(u)) || frames.some((u) => VENDOR_PATH_RE.test(u)),
    });
    if (v.level === "none") return;
    clickfixLevel = v.level;
    report("clickfix", v.level, { rule: "R1-captcha", reason: v.reason });
    const why = L("clickfix.why", { signals: v.signals.join(", ") });
    if (v.level === "block") {
      UI.show({ level: "block", title: L("fakecaptcha.title"), body: L("fakecaptcha.body"), why,
        primary: { label: L("ui.leave"), onClick: leavePage },
        secondary: { label: L("ui.stay"), onClick: () => report("clickfix", "dismissed", {}) } });
    } else {
      UI.show({ level: "warn", title: L("fakecaptcha.title"), body: L("fakecaptcha.warn"), primary: { label: L("ui.ok"), onClick: () => {} } });
    }
  }

  // ------------------------------------------------------------------ credential theft (any site)
  const WORD_SLOT_RE = /^\s*(word\s*)?#?\s*\d{1,2}\s*[.:)]?\s*$|\bword[\s_-]*\d{1,2}\b/i;
  const ENTRY_TYPES = new Set(["", "text", "password", "email", "tel", "number"]);

  function visible(el) {
    if (el.disabled || el.type === "hidden") return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 || r.height > 0;
  }

  function hintsOf(el) {
    const labels = el.labels ? [...el.labels].map((l) => l.textContent) : [];
    return [el.name, el.id, el.placeholder, el.getAttribute("autocomplete"), el.getAttribute("aria-label"), ...labels]
      .filter(Boolean).join(" ");
  }

  // Text of the smallest box around a field that still reads like a form or dialog
  // (<= 600 chars). An article that merely mentions "seed phrase" is not included.
  // The text around a field, without the social-login buttons in it ("Google LINE Facebook" next to
  // the password box names identity providers, not the site: FP on dmm.com, 2026-12-27).
  let socialCache = null;
  const socialNow = () => {
    if (!socialCache || performance.now() - socialCache.t > 500) socialCache = { t: performance.now(), set: socialControls() };
    return socialCache.set;
  };
  function contextText(el) {
    let best = "";
    const social = socialNow();
    for (let n = el.parentElement, depth = 0; n && n !== document.body && depth < 8; n = n.parentElement, depth++) {
      let t = (n.innerText || "").trim();
      if (t.length > 600) break;
      for (const c of social) if (n.contains(c)) { const ct = (c.innerText || "").trim(); if (ct) t = t.replace(ct, " "); }
      best = t;
    }
    return best;
  }

  const KIND_RES = [
    ["card", /\b(card[-_\s]?(number|no)|cc[-_]?(number|num)|cvv|cvc|csc|security[-_\s]?code|expiry|exp[-_]?date)\b|কার্ড/i],
    ["pin", /\b(pin|passcode|mpin|m-pin)\b|পিন/i],
    ["otp", /\b(otp|one[-\s]?time|verification[-_\s]?code|sms[-_\s]?code|2fa|totp)\b|ওটিপি|ভেরিফিকেশন\s*কোড/i],
    ["password", /\b(password|passwd|pwd|pass)\b|পাসওয়ার্ড|গোপন/i],
  ];
  const PHONE_RE = /\b(phone|mobile|msisdn|cell|number)\b|মোবাইল|ফোন/i;

  function secretKind(el, hints) {
    const ac = el.getAttribute("autocomplete") || "";
    if (/^cc-(number|csc|exp)/.test(ac)) return "card";
    if (ac === "one-time-code") return "otp";
    for (const [k, re] of KIND_RES) if (re.test(hints)) return k;
    if (el.type === "password") return "password";
    return null;
  }

  // Login-form DOM of the big identity providers, copied by reverse-proxy (AiTM) kits.
  // Field ids/names below are the IdPs' own; a non-IdP site has no reason to use them together.
  function idpMarkers() {
    const out = [];
    const q = (sel) => document.querySelector(sel);
    if ((q("input#i0116") || q("input[name=loginfmt]")) && (q("input#i0118") || q("input[name=passwd]") || q("#idSIButton9"))) out.push("microsoft");
    if (q("input#identifierId") || (q("input[name=Passwd]") && q("#passwordNext"))) out.push("google");
    if (q("input[name=email]") && q("input[name=pass]") && (q("form#login_form") || q("button[name=login][data-testid=royal_login_button]") || q("[data-testid=royal_login_form]"))) out.push("facebook");
    return out;
  }

  function exfilHits(endpoints) {
    const hits = new Set();
    const check = (txt) => { if (!txt) return; for (const e of endpoints) if (txt.includes(e)) hits.add(e); };
    for (const f of document.forms) check((f.getAttribute("action") || "").toLowerCase());
    let budget = 400000;  // inline script text only; external scripts are caught at request time
    for (const sc of document.scripts) {
      if (sc.src) { check(sc.src.toLowerCase()); continue; }
      const t = sc.textContent || "";
      if ((budget -= t.length) < 0) break;
      check(t.toLowerCase());
    }
    return [...hits];
  }

  const CHAT_WIDGET_RE = /(^|[^a-z])chat(y|_|-|\b)|write (your|a) message|type (your|a) message|send (us )?a message/i;
  function collectFields() {
    const info = { hasCredentialField: false, hasPasswordField: false, hasPhoneField: false, entryFields: 0,
                   wordFields: 0, fieldText: "", secrets: [], filledSecret: false };
    const texts = new Set();
    let n = 0;
    for (const el of document.querySelectorAll("input, textarea")) {
      if (!visible(el)) continue;
      const isArea = el.tagName === "TEXTAREA";
      if (!isArea && !ENTRY_TYPES.has((el.getAttribute("type") || "").toLowerCase())) continue;
      if (++n > 60) break;   // bounded work on huge forms
      const hints = hintsOf(el);
      // chat / contact widgets ("WhatsApp Message", chaty_whatsapp_input) never hold a secret, and
      // their labels name a messenger, not the site's brand (FP on anker.com.bd)
      if (CHAT_WIDGET_RE.test(hints) && !secretKind(el, hints)) continue;
      info.entryFields++;
      if (el.type === "password") info.hasPasswordField = true;
      if (el.type === "tel" || PHONE_RE.test(hints)) info.hasPhoneField = true;
      const kind = isArea ? null : secretKind(el, hints);
      const ctx = texts.size < 40 ? contextText(el) : "";
      if (kind) {
        info.hasCredentialField = true;
        info.secrets.push({ kind, context: `${hints} \n ${ctx}`.slice(0, 1200) });
        if (el.value) info.filledSecret = true;
      }
      if (WORD_SLOT_RE.test(el.placeholder || "") || WORD_SLOT_RE.test(el.getAttribute("aria-label") || "") ||
          WORD_SLOT_RE.test(el.name || "")) info.wordFields++;
      texts.add(hints);
      if (ctx) texts.add(ctx);
    }
    info.fieldText = [...texts].join(" \n ").slice(0, 8000);
    return info;
  }

  // R13 input: where the page's links, images, styles, icon and secret-holding forms point.
  // Read only on pages with a secret field; bounded; nothing leaves the page.
  function siteProfile() {
    const links = [];
    let deadLinks = 0;
    for (const a of document.querySelectorAll("a")) {
      if (links.length + deadLinks >= 300) break;
      const raw = (a.getAttribute("href") || "").trim();
      if (!raw || raw === "#" || /^#|^javascript:/i.test(raw)) { deadLinks++; continue; }
      if (/^https?:/i.test(a.href)) links.push(a.href);
    }
    const resources = [];
    const push = (u) => { if (u && resources.length < 200 && /^https?:/i.test(u)) resources.push(u); };
    for (const im of document.images) push(im.currentSrc || im.src);
    for (const l of document.querySelectorAll("link[rel~=stylesheet][href]")) push(l.href);
    for (const sc of document.scripts) push(sc.src);
    const icon = document.querySelector("link[rel~=icon][href], link[rel=apple-touch-icon][href]");
    const credFormActions = [];
    for (const form of document.forms) {
      if (!form.querySelector("input[type=password], input[autocomplete=cc-number], input[name*=card i], input[name*=pin i], input[autocomplete=one-time-code]")) continue;
      const act = form.getAttribute("action");
      if (act) { try { credFormActions.push(new URL(act, location.href).href); } catch (_) { /* bad URL */ } }
    }
    const textLength = document.body ? (document.body.innerText || "").length : 0;
    return { links, deadLinks, resources, favicon: icon ? icon.href : null, credFormActions, textLength };
  }

  // App-store badges ("Get it on Google Play", "Roblox on Microsoft Store", "Download on the App
  // Store") name a platform, not the site's own brand: they are not a brand claim (FP seen on roblox.com).
  const STORE_BADGE_RE = /\b(get it on|download on|available (on|at|in)|on the|on)\s+(the\s+)?[\w .'-]{0,30}\b(store|appstore|play|appgallery|app gallery)\b/i;
  // payment-method badges at checkout / donate boxes ("paypal accepted", "We accept Visa"): FP on consumerreports.org
  const PAY_BADGE_RE = /\b(accepted|we accept|pay(ment)?s? (with|by|via)|payment (method|option|logo)s?|checkout with|donate with)\b/i;
  // A logo's alt is a short name ("Facebook", "Dutch-Bangla Bank logo"). Text without spaces (Chinese,
  // Japanese, Thai) defeats a word count, so length is measured too: a 20-character CJK alt or a
  // 40-character one is an item title, not a logo (FP on bilibili.com search results, 2026-12-27).
  const CJK_RE = /[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0e00-\u0e7f]/;
  const longAlt = (a) => { const t = a.trim(); return t.length > 40 || (CJK_RE.test(t) && t.length > 12); };
  // Social-login controls: the logo in a "Continue with Google" / "使用 Facebook 登录" button names the
  // identity provider, not the site (FP: an ordinary shop login with Google/Facebook/Apple buttons, on a
  // free host or in Chinese/Japanese/Korean/Bangla, 2026-12-27). A control counts when its own text is a
  // sign-in phrase, or when two or more different providers sit side by side as buttons (a kit copies
  // ONE brand). Footer / nav "follow us" icons are not such a row. The page title and headings are
  // untouched, so a kit's "Log in to Facebook" still counts.
  const IDP_ROW_RE = /(?<![a-z0-9])(google|facebook|apple|microsoft|github|linkedin|twitter|x|yahoo|amazon|line|kakao|naver|wechat|weibo|qq)(?![a-z0-9])/;
  const OAUTH_HREF_RE = /oauth|openid|[/_?&=-](sso|sns|social|auth|connect|login|signin|sign-in)([/_?&=-]|$)|accounts\.google\.com|appleid\.apple\.com|facebook\.com\/(v[\d.]+\/)?dialog/i;
  function socialControls() {
    const named = [];
    for (const e of document.querySelectorAll("a, button, [role=button]")) {
      if (e.closest("footer, nav")) continue;
      const t = `${e.getAttribute("aria-label") || ""} ${e.textContent || ""} ${[...e.querySelectorAll("img[alt]")].map((i) => i.alt).join(" ")}`.replace(/\s+/g, " ").trim();
      if (!t || t.length > 60) continue;
      const m = t.toLowerCase().match(IDP_ROW_RE);
      // the link's own address is a sign-in endpoint naming the provider ("/oauth?sns_type=facebook",
      // "/auth/google", accounts.google.com/o/oauth2, facebook.com/dialog/oauth): FP on dmm.com
      if (m) named.push({ e, t, id: m[1], oauth: OAUTH_HREF_RE.test(e.getAttribute("href") || "") && IDP_ROW_RE.test((e.getAttribute("href") || "").toLowerCase()) });
    }
    const row = new Set(named.map((x) => x.id)).size >= 2;
    return new Set(named.filter((x) => row || x.oauth || D.isSocialLoginText(x.t)).map((x) => x.e));
  }
  function titleText() {
    const parts = [document.title];
    const social = socialNow();
    // a page that lists many pictures (video / shop / news grid) names other things in them
    const listing = document.querySelectorAll("img[alt]").length > 12;
    for (const h of document.querySelectorAll("h1, h2, form label, img[alt]")) {
      if (h.alt && !h.closest("form") && (longAlt(h.alt) || (listing && !/logo|brand/i.test(`${h.className} ${h.id} ${h.getAttribute("src") || ""}`)))) continue;
      if (h.alt && (STORE_BADGE_RE.test(h.alt) || PAY_BADGE_RE.test(h.alt))) continue;
      if (h.alt && social.size && social.has(h.closest("a, button, [role=button]"))) continue;
      // a logo's alt is short ("Facebook", "Instagram logo"); product photos often carry their file
      // name ("product instagram post 20261027 230442"), which is not a brand claim (FP on extremegadgets.com.bd)
      if (h.alt && (/\d{6}/.test(h.alt) || h.alt.trim().split(/\s+/).length > 6)) continue;
      // Thumbnails on video / news / shop pages carry the item's title as alt ("Facebook ads tips
      // for creators"): content, not a logo (intermittent FP on bilibili.com). An alt counts only for
      // a logo-like image: inside the form, marked as a logo, or a short name (3 words or fewer).
      if (h.alt && !h.closest("form") && !/logo|brand/i.test(`${h.className} ${h.id} ${h.getAttribute("src") || ""}`) &&
          h.alt.trim().split(/\s+/).length > 3) continue;
      parts.push(h.alt || h.textContent || "");
      if (parts.length > 30) break;
    }
    return parts.join(" ").slice(0, 3000);
  }

  // The page's own name: title, the first headings and the site-name metadata. detect.js compares it
  // with the host ("Consumer Reports" on consumerreports.org) before the weakest brand warning.
  function selfText() {
    const meta = (sel) => (document.querySelector(sel) || {}).content || "";
    const hs = [...document.querySelectorAll("h1")].slice(0, 3).map((h) => h.textContent || "");
    return [document.title, ...hs, meta('meta[property="og:site_name"]'), meta('meta[name="application-name"]'),
            meta('meta[name="apple-mobile-web-app-title"]')].join(" \n ").replace(/\s+/g, " ").slice(0, 600);
  }

  // What the visitor searched for on this site (?q=, ?keyword=, …). Sites echo it in the title
  // ("instagram - bilibili search"); that is the visitor's word, not the site claiming the brand.
  const SEARCH_KEYS = /^(q|query|keyword|keywords|search|search_query|s|k|kw|wd|text|term|terms|searchterm)$/i;
  function searchTerms() {
    const out = [];
    try { for (const [k, v] of new URLSearchParams(location.search)) if (SEARCH_KEYS.test(k) && v && v.length <= 100) out.push(v.toLowerCase()); } catch (_) { /* no query */ }
    return out.slice(0, 5);
  }

  let credLevel = "none";
  const trust = () => {
    if (!trustedHosts.includes(host)) trustedHosts = [...trustedHosts, host];
    api.storage?.local.set({ trustedHosts }).catch(() => {});
  };
  const staySecondary = { get label() { return L("ui.trust"); }, onClick: trust };
  const leavePrimary = { get label() { return L("ui.leave"); }, onClick: leavePage };
  const okPrimary = (onClick = () => {}) => ({ label: L("ui.ok"), onClick });
  const secretName = (k) => L("secret." + String(k || "password"));

  function brandParams(v) {
    const p = { brand: v.brand.name, official: v.brand.domains[0], host, token: v.token, secret: secretName(v.token) };
    if (v.reason === "brand-on-risky-host") p.where = L(v.token === host.split(".").pop() ? "lookalike.where.tld" : "lookalike.where.platform");
    return p;
  }

  function showCredential(v) {
    if (v.kind === "seed") {
      UI.show({
        level: "block",
        title: L("seed.title"),
        body: L("seed.body"),
        why: v.reason === "word-grid" ? L("seed.why.grid") : L("seed.why.text", { token: v.token }),
        primary: leavePrimary, secondary: staySecondary,
      });
    } else if (v.kind === "exfil") {
      UI.show({ level: "warn", title: L("exfil.warn.title"), body: L("exfil.warn.body", { evidence: (v.evidence || []).join(", ") }), primary: okPrimary() });
    } else if (v.kind === "gov") {
      UI.show({ level: "warn", title: L("gov.title"), body: L("gov.body", { token: v.token }), primary: okPrimary() });
    } else if (v.kind === "telco") {
      UI.show({ level: "warn", title: L("telco.title", { brand: v.brand.name }),
                body: L("telco.body", { official: v.brand.domains[0] }), primary: okPrimary() });
    } else if (v.rule === "R13") {
      // brand-free: name the site the page copies, and say what gave it away
      const evidence = (v.evidence || []).map((h) => { const [code, x] = h.split("|"); return L("copied.ev." + code, { x }); }).join(" · ");
      const p = { target: v.token || "?", host, evidence };
      UI.show({
        level: v.level,
        title: L("copied.title", p),
        body: L("copied.body", p),
        why: L("copied.why", p),
        primary: v.level === "block" ? leavePrimary : okPrimary(),
        secondary: staySecondary,
      });
    } else if (v.kind === "scam") {
      UI.show({ level: "warn", title: L("parcel.title"), body: L("parcel.body"), primary: okPrimary() });
    } else if (v.kind === "insecure") {
      UI.show({ level: "warn", title: L("insecure.title"), body: L("insecure.body"), primary: okPrimary() });
    } else if (v.reason === "webmail-on-free-host") {
      const p = { platform: v.token || host, host };
      UI.show({ level: "block", title: L("webmail.title"), body: L("webmail.body", p), why: L("webmail.why", p),
                primary: leavePrimary, secondary: staySecondary });
    } else if (v.level === "block") {
      const p = brandParams(v);
      const specific = ["brand-on-risky-host", "brand-and-exfil", "idp-login-clone", "mfs-secret-wrong-origin"].includes(v.reason);
      UI.show({
        level: "block",
        title: L("lookalike.block.title", p),
        body: L(specific ? "lookalike.body." + v.reason : "lookalike.block.body", p),
        why: L(specific ? "lookalike.why." + v.reason : "lookalike.why", p),
        primary: leavePrimary, secondary: staySecondary,
      });
    } else if (v.reason === "mfs-identity-wrong-origin") {
      const p = brandParams(v);
      UI.show({ level: "warn", title: L("mfsid.title", p), body: L("mfsid.body", p), primary: okPrimary(trust) });
    } else if (v.reason === "new-lookalike-cert") {
      const p = { ...brandParams(v), age: v.token === 0 ? L("newlook.age.today") : L("newlook.age.days", { n: v.token }) };
      UI.show({ level: "warn", title: L("newlook.title", p), body: L("newlook.body", p), why: L("newlook.why", p), primary: okPrimary(trust) });
    } else if (v.reason === "lookalike-free-host") {
      UI.show({ level: "warn", title: L("lookfree.title", brandParams(v)), body: L("lookfree.body", brandParams(v)), primary: okPrimary(trust) });
    } else if (v.reason === "official-claim-free-host") {
      const p = { ...brandParams(v), platform: v.token || host };
      UI.show({ level: "warn", title: L("official.title", p), body: L("official.body", p), primary: okPrimary(trust) });
    } else {
      UI.show({ level: "warn", title: L("lookalike.warn.title"), body: L("lookalike.warn.body", brandParams(v)), primary: okPrimary(trust) });
    }
  }

  function scanPhishing() {
    if (!settings.lookalike || credLevel === "block" || trustedHosts.includes(host)) return;
    const f = collectFields();
    const intel = globalThis.HamyraConfig ? globalThis.HamyraConfig.intel() : globalThis.HamyraIntel;
    let referrerHost = "";
    try { referrerHost = document.referrer ? new URL(document.referrer).hostname : ""; } catch (_) { /* none */ }
    const page = { host, path: location.pathname, referrerHost, protocol: location.protocol, titleText: titleText(), selfText: selfText(), searchTerms: searchTerms(), ...f,
                   pageText: f.hasCredentialField ? pageText().slice(0, 4000) : "" };
    if (f.hasCredentialField) {
      page.idpMarkers = idpMarkers();
      page.exfilHits = exfilHits(intel.exfilEndpoints || []);
      Object.assign(page, siteProfile());
    }
    let v = D.assessPage(page, brands(), intel);
    // name first seen in CT logs in the last 30 days and shaped like a brand: warn, even without a form
    if (v.level === "none" && !["official", "linked-from-official"].includes(v.reason) &&
        !((intel && intel.disabledRules) || []).includes("CT1")) {
      v = D.ctRecentVerdict(host, globalThis.HamyraCtRecent, brands(), Date.now()) || v;
    }
    if (v.level === "none" && f.hasCredentialField) mlCheck(v, intel);
    if (RANK[v.level] <= RANK[credLevel]) return;   // a warning can still upgrade to a block
    credLevel = v.level;
    report(["seed", "insecure", "exfil", "gov", "telco"].includes(v.kind) ? v.kind : "lookalike", v.level,
      { brand: v.brand && v.brand.id, reason: v.reason, rule: v.rule });
    showCredential(v);
  }

  // ------------------------------------------------------------------ ML1 on-device model
  // Last, weakest check: when no rule fired on a page that asks for a secret, score the page's
  // hashed features (src/shared/features.js) with the model in the background. Warn only, once per
  // page. Not on the brand's own site, a site the user trusts, or a gov/edu site; off by remote switch.
  let mlAsked = false;
  function mlCheck(v, intel) {
    const F = globalThis.HamyraFeatures;
    if (mlAsked || !F || credLevel !== "none" || window.top !== window) return;
    if (["official", "linked-from-official"].includes(v.reason) || ((intel && intel.disabledRules) || []).includes("ML1")) return;
    if (D.isInstitution && D.isInstitution(host)) return;
    mlAsked = true;                       // once per page: summarize() reads the whole DOM
    let s;
    try { s = F.summarize(document, location.href); } catch (_) { return; }
    if (!F.asksSecret(s)) return;
    const vec = F.vector(s, D.registrableDomain);
    send({ type: "ml-score", idx: vec.idx, val: vec.val }).then((r) => {
      if (!r || !(r.p >= r.threshold) || credLevel !== "none") return;
      credLevel = "warn";
      report("lookalike", "warn", { reason: "ml-phish-like", rule: "ML1", score: Math.round(r.p * 1000) / 1000 });
      UI.show({ level: "warn", title: L("ml.title"), body: L("ml.body", { host }), primary: okPrimary() });
    }).catch(() => { /* worker asleep or model missing: no warning */ });
  }

  // ------------------------------------------------------------------ exfil guard (R4, runtime)
  // The MAIN-world hook asks before a request to a known collector (Telegram bot, webhook…).
  // Block it only if the user has typed into a secret field: that is the theft happening now.
  const EXFIL_EVT = "hamyra-shield:exfil";
  const EXFIL_FLAG = "data-hamyra-exfil-block";
  let exfilShown = false;

  function exfilVerdict(url) {
    if (!settings.lookalike || trustedHosts.includes(host)) return false;
    const f = collectFields();
    return f.filledSecret;
  }
  function showExfilBlock(url) {
    report("exfil", "block", { rule: "R4", via: "runtime" });
    if (exfilShown) return;
    exfilShown = true; credLevel = "block";
    UI.show({
      level: "block",
      title: L("exfil.block.title"),
      body: L("exfil.block.body", { target: url.split("/").slice(0, 3).join("/") }),
      why: L("exfil.block.why"),
      primary: leavePrimary,
      secondary: staySecondary,
    });
  }
  document.addEventListener(EXFIL_EVT, (e) => {
    let url = "";
    try { url = JSON.parse(e.detail).url || ""; } catch (_) { return; }
    if (exfilVerdict(url)) {
      document.documentElement.setAttribute(EXFIL_FLAG, "1");
      setTimeout(() => showExfilBlock(url), 0);
    }
  }, true);
  // Card skimmer (MAIN-world hook found a typed card number heading to a non-processor third site)
  const SKIM_EVT = "hamyra-shield:skim";
  const SKIM_FLAG = "data-hamyra-skim-block";
  let skimShown = false;
  document.addEventListener(SKIM_EVT, (e) => {
    let d = {};
    try { d = JSON.parse(e.detail); } catch (_) { return; }
    if (!settings.lookalike) return;   // the skimmer is stopped even on trusted sites: a trusted shop can be hacked
    document.documentElement.setAttribute(SKIM_FLAG, "1");
    setTimeout(() => {
      report("skimmer", "block", { rule: "skimmer", via: d.via });
      if (skimShown) return;
      skimShown = true; credLevel = "block";
      UI.show({
        level: "block",
        title: L("skim.title"),
        body: L("skim.body", { target: String(d.host || "?"), host }),
        why: L("skim.why"),
        primary: leavePrimary,
        secondary: { label: L("ui.stay"), onClick: () => {} },
      });
    }, 0);
  }, true);

  // ------------------------------------------------------------------ R16 wallet drainer
  // The MAIN-world hook shows us each signing request before the wallet opens. We decide
  // synchronously (WAL_FLAG = request id) and then ask the user; the answer goes back as an event.
  const WAL_EVT = "hamyra-shield:wallet";
  const WAL_REPLY = "hamyra-shield:wallet-reply";
  const WAL_FLAG = "data-hamyra-wallet-ask";
  let walPending = null;
  const walReply = (id, allow) => {
    try { document.dispatchEvent(new CustomEvent(WAL_REPLY, { detail: JSON.stringify({ id, allow }) })); } catch (_) { /* ignore */ }
  };
  const shortAddr = (a) => (/^0x[0-9a-f]{40}$/i.test(a || "") ? `${a.slice(0, 6)}…${a.slice(-4)}` : L("wallet.unknown"));
  document.addEventListener(WAL_EVT, (e) => {
    let d = null, params = [];
    try { d = JSON.parse(e.detail); params = JSON.parse(d.params || "[]"); } catch (_) { return; }
    if (!d || typeof d.id !== "string" || !settings.lookalike) return;
    const intel = globalThis.HamyraConfig ? globalThis.HamyraConfig.intel() : globalThis.HamyraIntel;
    if (((intel && intel.disabledRules) || []).includes("R16")) return;
    const v = D.walletVerdict({ method: d.method, params, host, dapps: (intel && intel.dapps) || [], trusted: trustedHosts.includes(host) });
    if (!v) return;
    document.documentElement.setAttribute(WAL_FLAG, d.id);
    setTimeout(() => {
      if (walPending) walReply(walPending, false);   // a newer request replaces an unanswered one
      walPending = d.id;
      report("wallet", v.level, { rule: "R16", reason: v.reason });
      const answer = (allow) => () => { if (walPending === d.id) walPending = null; walReply(d.id, allow); };
      UI.show({
        level: "block",
        title: L(`wallet.${v.reason}.title`),
        body: L(`wallet.${v.reason}.body`, { host, spender: shortAddr(v.spender), amount: L(v.amount === "limited" ? "wallet.amount.limited" : "wallet.amount.unlimited") }),
        why: L("wallet.why"),
        primary: { label: L("wallet.cancel"), onClick: answer(false) },
        secondary: { label: L("wallet.continue"), onClick: answer(true) },
      });
    }, 0);
  }, true);

  // Plain <form action="https://api.telegram.org/bot…"> submitted by the user.
  window.addEventListener("submit", (e) => {
    const form = e.target;
    const action = String((form && form.getAttribute && form.getAttribute("action")) || "").toLowerCase();
    const intel = globalThis.HamyraConfig ? globalThis.HamyraConfig.intel() : globalThis.HamyraIntel;
    if (!(intel.exfilEndpoints || []).some((x) => action.includes(x))) return;
    if (exfilVerdict(action)) { e.preventDefault(); e.stopImmediatePropagation(); showExfilBlock(action); }
  }, true);

  // ------------------------------------------------------------------ ConsentFix (R1 family)
  // Pasting a localhost URL that carries an OAuth code into a non-IdP page hands over the account.
  document.addEventListener("paste", (e) => {
    if (!settings.clickfix) return;
    let text = "";
    try { text = e.clipboardData.getData("text/plain"); } catch (_) { return; }
    const v = D.consentFixVerdict(text, host);
    if (v.level === "none") return;
    report("consentfix", "warn", { rule: "R1" });
    UI.show({
      level: "warn",
      title: L("consentfix.title"),
      body: L("consentfix.body"),
      primary: okPrimary(),
    });
  }, true);

  // ------------------------------------------------------------------ R8 browser-in-the-browser
  let bitbShown = false;
  function fakeBars() {
    const out = [];
    const looks = (t) => t && t.length >= 8 && t.length <= 160 && /[a-z0-9-]+\.[a-z]{2,}/i.test(t) && !/\s\S+\s\S+\s/.test(t.trim());
    // iframe counts only next to an input-style address bar: tutorials put "accounts.google.com"
    // in text right beside an embedded video.
    const hasLoginNear = (el, allowIframe) => {
      let a = el;
      for (let i = 0; i < 7 && a && a !== document.body; i++, a = a.parentElement) {
        if (a.querySelector && a.querySelector(allowIframe ? "input[type=password], iframe" : "input[type=password]")) {
          const r = a.getBoundingClientRect();
          // a popup-sized box, not the whole page
          return r.width > 150 && r.width < window.innerWidth * 0.95 && r.height < window.innerHeight * 1.2;
        }
      }
      return false;
    };
    // readonly inputs used as an address bar
    for (const inp of document.querySelectorAll("input[readonly], input[disabled]")) {
      if (out.length > 20) break;
      const v = inp.value || "";
      const r = inp.getBoundingClientRect();
      if (looks(v) && r.width > 0 && r.height > 0) out.push({ text: v, hasLogin: hasLoginNear(inp, true) });
    }
    // short text nodes that are only a URL
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let n = 0, node;
    while ((node = w.nextNode()) && n++ < 3000 && out.length <= 20) {
      const t = node.nodeValue;
      if (!looks(t) || !node.parentElement || !visible(node.parentElement)) continue;
      if (node.parentElement.closest("a, code, pre, kbd, samp")) continue;   // links and code samples show URLs too
      out.push({ text: t, hasLogin: hasLoginNear(node.parentElement, false) });
    }
    return out;
  }
  function scanBitb() {
    if (!settings.lookalike || bitbShown || !document.body || trustedHosts.includes(host)) return;
    const intel = CFG ? CFG.intel() : globalThis.HamyraIntel;
    if (((intel && intel.disabledRules) || []).includes("R8")) return;
    if (!document.querySelector("input[type=password], iframe")) return;   // cheap gate
    const v = D.bitbVerdict({ host, fakeBars: fakeBars() }, brands());
    if (v.level !== "block") return;
    bitbShown = true; credLevel = "block";
    report("bitb", "block", { rule: "R8" });
    UI.show({
      level: "block",
      title: L("bitb.title", { brand: v.brand.name }),
      body: L("bitb.body", { token: v.token, host }),
      why: L("bitb.why"),
      primary: leavePrimary,
      secondary: staySecondary,
    });
  }

  // ------------------------------------------------------------------ R15 investment-scam lead page
  let investLevel = "none";
  function scanInvest() {
    if (!settings.lookalike || window.top !== window || trustedHosts.includes(host) || RANK[investLevel] >= 2 || !document.body) return;
    const intel = CFG ? CFG.intel() : globalThis.HamyraIntel;
    if (((intel && intel.disabledRules) || []).includes("R15")) return;
    const hiddenNames = [...document.querySelectorAll("input[type=hidden][name]")].slice(0, 60).map((i) => i.name);
    // a lead form: asks for a phone number (or email) next to a name, without a password
    const leadForm = [...document.forms].some((f) =>
      !!f.querySelector("input[type=tel], input[name*=phone i], input[type=email], input[name*=email i]") &&
      !!f.querySelector("input[name*=name i], input[autocomplete*=name i], input[placeholder*=name i]"));
    const v = D.investmentScamVerdict({ host, path: location.pathname, text: `${document.title}\n${pageText()}`, hiddenNames, leadForm,
      hasPasswordField: !!document.querySelector("input[type=password]") }, intel);
    if (RANK[v.level] <= RANK[investLevel]) return;
    investLevel = v.level;
    report("invest", v.level, { rule: "R15" });
    const why = v.hits.map((h) => { const [code, x] = h.split("|"); return L("invest.ev." + code, { x }); }).join(" · ");
    UI.show({
      level: v.level,
      title: L("invest.title"),
      body: L("invest.body"),
      why: L("invest.why", { evidence: why }),
      primary: v.level === "block" ? leavePrimary : okPrimary(),
      secondary: staySecondary,
    });
  }

  // ------------------------------------------------------------------ R14 fake shop (advance payment)
  let shopShown = false;
  function scanShop() {
    if (!settings.lookalike || shopShown || window.top !== window || trustedHosts.includes(host) || !document.body) return;
    const intel = CFG ? CFG.intel() : globalThis.HamyraIntel;
    if (((intel && intel.disabledRules) || []).includes("R14")) return;
    const v = D.fakeShopVerdict({ host, path: location.pathname, text: `${document.title}\n${pageText()}` }, intel);
    if (v.level === "none") return;
    shopShown = true;
    report("shop", "warn", { rule: "R14" });
    UI.show({
      level: "warn",
      title: L("shop.title"),
      body: L("shop.body"),
      why: L("shop.why", { evidence: v.hits.map((h) => L("shop.ev." + h)).join(" · ") }),
      primary: okPrimary(),
      secondary: staySecondary,
    });
  }

  // ------------------------------------------------------------------ R19 game generator / R20 fake helpline
  let gameShown = false, helpShown = false;
  function scanScamPages() {
    if (!settings.lookalike || window.top !== window || trustedHosts.includes(host) || !document.body) return;
    const intel = CFG ? CFG.intel() : globalThis.HamyraIntel;
    const off = (intel && intel.disabledRules) || [];
    const text = `${document.title}\n${pageText()}`;
    if (!gameShown && !off.includes("R19")) {
      const g = D.gameGeneratorVerdict({ text, hasPasswordField: !!document.querySelector("input[type=password]") });
      if (g.level !== "none") {
        gameShown = true;
        report("scam", "warn", { rule: "R19", reason: "game-generator" });
        UI.show({ level: "warn", title: L("game.title"), body: L("game.body"), primary: okPrimary(), secondary: staySecondary });
        return;
      }
    }
    if (!helpShown && !off.includes("R20")) {
      const h = D.fakeHelplineVerdict({ host, path: location.pathname, selfText: selfText(), text }, brands(), intel);
      if (h.level !== "none") {
        helpShown = true;
        report("scam", "warn", { rule: "R20", reason: "fake-helpline", brand: h.brand.id });
        UI.show({ level: "warn", title: L("helpline.title", { brand: h.brand.name }),
                  body: L("helpline.body", { brand: h.brand.name, number: h.token, official: h.brand.domains[0] }), primary: okPrimary(), secondary: staySecondary });
      }
    }
  }

  // ------------------------------------------------------------------ search result badges
  // On Google / Bing / DuckDuckGo result pages: a red "Dangerous site" badge next to results whose
  // site is in our bundled list, and "Official" next to a protected brand's own domain. Never a
  // "safe" badge: not being listed does not make a site safe. Hosts are checked inside the
  // extension (background worker, bundled list); nothing leaves the device.
  const SEARCH = /(^|\.)google\.[a-z.]{2,6}$/.test(host) && location.pathname === "/search" ? "google"
    : /(^|\.)bing\.com$/.test(host) && location.pathname === "/search" ? "bing"
    : /(^|\.)duckduckgo\.com$/.test(host) ? "ddg" : "";
  const badged = new WeakSet();
  function resultLinks() {
    const sel = SEARCH === "google" ? "#search a:has(h3), #rso a:has(h3)"
      : SEARCH === "bing" ? "#b_results li.b_algo h2 a"
      : "a[data-testid=result-title-a], article h2 a";
    return [...document.querySelectorAll(sel)].filter((a) => !badged.has(a)).slice(0, 60);
  }
  function resultHost(a) {
    try {
      let u = new URL(a.href);
      if (SEARCH === "google" && u.hostname === host && u.pathname === "/url") u = new URL(u.searchParams.get("q") || u.searchParams.get("url") || "");
      return /^https?:$/.test(u.protocol) ? u.hostname.toLowerCase() : "";
    } catch (_) { return ""; }
  }
  function officialBrand(h) {
    const reg = globalThis.HamyraPSL ? globalThis.HamyraPSL.parse(h).registrable : h;
    return brands().find((b) => (b.domains || []).some((d) => h === d || h.endsWith("." + d) || reg === d));
  }
  function badge(a, kind, tip) {
    const hostEl = document.createElement("span");
    hostEl.setAttribute("data-hamyra-badge", kind);
    const root = hostEl.attachShadow({ mode: "closed" });
    const s = document.createElement("span");
    s.textContent = kind === "danger" ? "⚠ " + L("search.danger") : "✓ " + L("search.official");
    s.title = tip;
    s.style.cssText = "display:inline-block;margin:0 0 0 8px;padding:1px 7px;border-radius:10px;font:600 12px/18px system-ui,sans-serif;vertical-align:middle;white-space:nowrap;" +
      (kind === "danger" ? "background:#b3261e;color:#fff" : "background:#e0f7fa;color:#00616f;border:1px solid #4dd0e1");
    root.append(s);
    (a.querySelector("h3, h2") || a).after(hostEl);
  }
  let searchBusy = false;
  async function scanSearch() {
    if (!SEARCH || searchBusy || window.top !== window || !settings.blocklist && !settings.lookalike) return;
    const links = resultLinks();
    if (!links.length) return;
    searchBusy = true;
    try {
      const byHost = new Map();
      for (const a of links) { badged.add(a); const h = resultHost(a); if (h) (byHost.get(h) || byHost.set(h, []).get(h)).push(a); }
      let listed = [];
      if (settings.blocklist) listed = await send({ type: "check-hosts", hosts: [...byHost.keys()] }).catch(() => []) || [];
      for (const [h, as] of byHost) {
        if (listed.includes(h)) { as.forEach((a) => badge(a, "danger", L("search.danger.tip"))); continue; }
        const b = settings.lookalike && officialBrand(h);
        if (b) as.forEach((a) => badge(a, "official", L("search.official.tip", { brand: b.name })));
      }
      if (listed.length) report("dangerous-site", "warn", { rule: "search", n: listed.length });
    } finally { searchBusy = false; }
  }

  // ------------------------------------------------------------------ R9 scareware
  const traps = new Set();
  let scareLevel = "none";
  function scanScareware() {
    if (!settings.lookalike || window.top !== window || trustedHosts.includes(host) || RANK[scareLevel] >= 2) return;
    const intel = CFG ? CFG.intel() : globalThis.HamyraIntel;
    if (((intel && intel.disabledRules) || []).includes("R9")) return;
    const v = D.scarewareVerdict({ host, text: `${document.title}\n${pageText()}`, trap: [...traps] });
    if (RANK[v.level] <= RANK[scareLevel]) return;
    scareLevel = v.level;
    report("scareware", v.level, { rule: "R9", reason: v.reason });
    if (v.level === "block") {
      // Undo the trap so the user can actually leave.
      try { if (document.fullscreenElement) document.exitFullscreen(); } catch (_) { /* ignore */ }
      try { if (document.pointerLockElement) document.exitPointerLock(); } catch (_) { /* ignore */ }
      try { navigator.keyboard && navigator.keyboard.unlock(); } catch (_) { /* ignore */ }
      UI.show({
        level: "block",
        title: L(v.reason === "keyboard-lock-trap" ? "trap.block.title" : "scare.block.title"),
        body: L(v.reason === "keyboard-lock-trap" ? "trap.block.body" : "scare.block.body"),
        why: L("scare.why", { hits: (v.hits || []).join(" + ") }),
        primary: { label: L("ui.close"), onClick: leavePage },
        secondary: staySecondary,
      });
    } else {
      UI.show({
        level: "warn",
        title: L("scare.warn.title"),
        body: L("scare.warn.body"),
        primary: okPrimary(),
      });
    }
  }
  // The trap signal arrives BEFORE the browser enters fullscreen, and a scam page may try
  // again later: once R9 blocked, keep undoing every fullscreen / pointer lock.
  const untrap = () => {
    if (scareLevel !== "block") return;
    try { if (document.fullscreenElement) document.exitFullscreen().catch(() => {}); } catch (_) { /* ignore */ }
    try { if (document.pointerLockElement) document.exitPointerLock(); } catch (_) { /* ignore */ }
    try { navigator.keyboard && navigator.keyboard.unlock(); } catch (_) { /* ignore */ }
  };
  document.addEventListener("fullscreenchange", untrap, true);
  document.addEventListener("pointerlockchange", untrap, true);
  document.addEventListener("hamyra-shield:trap", (e) => {
    traps.add(String(e.detail || "").slice(0, 20));
    setTimeout(scanScareware, 0);
  }, true);

  // ------------------------------------------------------------------ pop-up / pop-under ad tabs
  // The MAIN-world hook asks before a new tab opens during a click (see clipboard-hook.js).
  const POP_EVT = "hamyra-shield:popup";
  const POP_FLAG = "data-hamyra-popup-block";
  let popupAllowHosts = [];
  let popBlocked = 0, popReported = 0;
  api.storage?.local.get({ popupAllowHosts: [] }).then((r) => { popupAllowHosts = r.popupAllowHosts || []; }).catch(() => {});
  api.storage?.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.popupAllowHosts) popupAllowHosts = changes.popupAllowHosts.newValue || [];
  });
  // The pop-up decision is about the top page's site (an ad iframe opening its advertiser on a
  // click on the ad itself is a normal ad click: kind "link" with the same destination).
  const popupOff = () => !settings.popups || popupAllowHosts.includes(topHost());
  function topHost() {
    try { return window.top.location.hostname; } catch (_) { return host; }   // cross-origin frame
  }
  function popupBlockedUi(reason, to, dest) {
    popBlocked++;
    // the destination host is kept in this tab's memory-only record, so the popup can say where the
    // stopped tab was going (and the user can tell an ad from the site's own feature)
    if (popReported < 3) { popReported++; report("popup", "block", { rule: reason.startsWith("same-tab") ? "P2" : "P1", reason, to: to || dest || "" }); }
    if (window.top !== window) return;   // the toast is shown by the top page only
    globalThis.HamyraOverlay.toast({
      lang: lang(),
      text: to ? L("redirect.toast", { to }) : L("popup.toast", { n: popBlocked }),
      action: { label: L("popup.toast.allow"), onClick: async () => {
        if (!alive()) return;
        const r = await api.storage.local.get({ popupAllowHosts: [] });
        const list = r.popupAllowHosts || [];
        if (!list.includes(host)) await api.storage.local.set({ popupAllowHosts: [...list, host] });
      } },
    });
  }
  document.addEventListener(POP_EVT, (e) => {
    let d;
    try { d = JSON.parse(e.detail); } catch (_) { return; }
    if (popupOff()) return;
    if (d.via === "auto") return autoRedirect(d.url);
    if ((d.via === "tab-under" || d.via === "same-tab") && d.kind === "control") return;   // a real button may open a tab AND move on (checkout)
    const v = D.popupVerdict({ pageHost: host, url: d.url, kind: d.kind, href: d.href, newTab: !!d.newTab, linkOpensToo: !!d.linkOpensToo, opens: d.opens });
    if (!v.block || (d.via === "same-tab" && v.reason === "blank-tab")) return;
    document.documentElement.setAttribute(POP_FLAG, "1");
    let to = "";
    if (d.via === "same-tab") { try { to = new URL(d.url).hostname; } catch (_) { /* ignore */ } }
    let dest = ""; try { dest = new URL(d.url).hostname; } catch (_) { /* about:blank */ }
    setTimeout(() => popupBlockedUi(d.via === "same-tab" ? "same-tab:" + v.reason : v.reason, to, dest), 0);
  }, true);
  // P3: an institution site (gov / edu) sending you to an unrelated site by itself, with no click.
  // Held with a warning; the user decides (detect.js autoRedirectVerdict explains why).
  let p3Shown = false;
  function autoRedirect(url) {
    const intel = globalThis.HamyraConfig ? globalThis.HamyraConfig.intel() : globalThis.HamyraIntel;
    const v = D.autoRedirectVerdict({ pageHost: host, url }, intel, brands());
    if (v.level !== "warn" || trustedHosts.includes(host)) return;
    document.documentElement.setAttribute(POP_FLAG, "1");
    if (p3Shown) return;
    p3Shown = true;
    const p = { from: host, to: v.token };
    setTimeout(() => {
      report("redirect", "warn", { rule: "P3", reason: v.reason, to: v.token });
      UI.show({ level: "warn", title: L("p3.title"), body: L("p3.body", p), why: L("p3.why", p),
        primary: okPrimary(() => { p3Shown = false; }),
        secondary: { label: L("p3.go", p), onClick: () => { document.documentElement.setAttribute("data-hamyra-nav-allow", url); location.assign(url); } } });
    }, 0);
  }
  // Safety net: the background asks this (top) frame about every new tab this tab opens, so a
  // trick that gets past the page hooks (a pristine window.open, a form target=_blank, a native
  // click on a planted link) still meets the same rule. Our own record of the last real gesture:
  const CONTROL = "button, input[type=button], input[type=submit], input[type=image], select, label, summary, " +
    "[role=button], [role=menuitem], [role=tab], [role=option], [onclick]";
  let lastGesture = null;
  const noteGesture = (e) => {
    if (!e.isTrusted) return;
    // selecting text (drag, double-click) or a right-click for the context menu is reading or
    // copying, never an ad click (FP 2026-12-28 on chatgpt.com: select + copy, then a new tab)
    const selecting = () => { try { const s = window.getSelection(); return !!(s && String(s).trim()); } catch (_) { return false; } };
    const fresh = e.type === "pointerdown" || e.type === "keydown" || !lastGesture || performance.now() - lastGesture.t > 1000;
    if (!fresh) { lastGesture.t = performance.now(); if (lastGesture.kind === "none" && (e.type === "click" || e.type === "auxclick") && selecting()) lastGesture.kind = "control"; return; }
    let kind = "none", href = "", newTab = false;
    try {
      const t = e.target && e.target.closest ? e.target : null;
      const a = t && t.closest("a[href]");
      if (a) {
        kind = "link"; href = a.href;
        const tg = (a.getAttribute("target") || (document.querySelector("base[target]") || { getAttribute: () => "" }).getAttribute("target") || "").toLowerCase();
        newTab = (!!tg && !["_self", "_top", "_parent"].includes(tg)) || !!(e.ctrlKey || e.metaKey || e.shiftKey || e.button === 1);
      }
      else if (t && t.closest(CONTROL)) kind = "control";
      else if (t && t.closest("input:not([type=button]):not([type=submit]):not([type=image]), textarea, [contenteditable=\"\"], [contenteditable=true], [role=textbox]")) kind = "control";
      else if (t && getComputedStyle(t).cursor === "pointer" && !t.closest("video, iframe, embed, object")) {
        const r = t.getBoundingClientRect();
        if (r.width * r.height < 0.5 * innerWidth * innerHeight) kind = "control";
      }
    } catch (_) { /* ignore */ }
    if (e.type === "keydown" && kind === "none") kind = "control";   // see clipboard-hook.js
    if (e.button === 2) kind = "control";
    lastGesture = { t: performance.now(), kind, href, newTab, tabs: 0 };
  };
  for (const type of ["pointerdown", "mousedown", "click", "auxclick", "touchend", "keydown"]) window.addEventListener(type, noteGesture, true);
  // Leaving the page (switching to another app or window) ends the click: a tab that opens later
  // came from somewhere else. Chrome can record the active tab as the opener of a link opened from
  // another app (FP 2026-12-28: links clicked in a chat app were closed as pop-ups on vercel.com).
  // A real pop-up also blurs the page, but only as its own tab appears, a moment before our check.
  window.addEventListener("blur", () => { if (lastGesture && !lastGesture.leftAt) lastGesture.leftAt = performance.now(); }, true);
  if (window.top === window) {
    api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (msg && msg.type === "popup-closed-extra" && sender.id === api.runtime.id) { popupBlockedUi("extra-tab:tab"); return false; }
      if (!msg || msg.type !== "popup-check" || sender.id !== api.runtime.id) return false;
      const g = lastGesture;
      // no recent real click here (e.g. the click was inside an ad iframe = a normal ad click): allow
      if (popupOff() || !g || performance.now() - g.t > 5500) { sendResponse({ block: false }); return false; }
      if (g.leftAt && performance.now() - g.leftAt > 1000) { sendResponse({ block: false, reason: "left-page" }); return false; }
      const v = D.popupVerdict({ pageHost: host, url: msg.url, kind: g.kind, href: g.href, newTab: !!g.newTab, opens: msg.first ? g.tabs : 0 });
      if (msg.first) g.tabs += 1;
      let dest = ""; try { dest = new URL(msg.url).hostname; } catch (_) { /* blank */ }
      if (v.block) setTimeout(() => popupBlockedUi(v.reason + ":tab", "", dest), 0);
      sendResponse({ block: v.block, reason: v.reason });
      return false;
    });
  }

  // Invisible page-wide link overlays: a transparent <a target=_blank href=ad> laid over a
  // video or the whole page, so the first click anywhere opens the ad.
  window.addEventListener("click", (e) => {
    if (!e.isTrusted || popupOff()) return;
    const a = e.target && e.target.closest && e.target.closest("a[href]");
    if (!a) return;
    const tgt = (a.getAttribute("target") || "").toLowerCase();
    if (!tgt || ["_self", "_top", "_parent"].includes(tgt)) return;
    if (D.popupVerdict({ pageHost: host, url: a.href, kind: "link", href: a.href, opens: 0 }).reason === "same-site") return;
    const r = a.getBoundingClientRect();
    const big = r.width * r.height >= 0.5 * innerWidth * innerHeight;
    let op = 1;
    for (let el = a; el && el.nodeType === 1; el = el.parentElement) op *= Number(getComputedStyle(el).opacity || 1);
    const empty = !(a.innerText || "").trim() && !a.querySelector("img, video, picture, svg, canvas");
    if (op < 0.05 || (big && empty)) {
      e.preventDefault(); e.stopImmediatePropagation();
      a.style.setProperty("pointer-events", "none", "important");   // let the next click reach the page
      popupBlockedUi("invisible-overlay");
    }
  }, true);

  // ------------------------------------------------------------------ URL reputation (local)
  // The URL goes only to this extension's own background worker (never to a server), and only
  // while the guard is on. The #fragment is dropped: it can hold OAuth/session tokens and is
  // never part of a reputation lookup (Web Risk canonicalization strips it too).
  async function checkUrl() {
    await settingsReady;
    if (!settings.lookalike || !/^https?:$/.test(location.protocol)) return;
    try {
      send({ type: "check-url", url: location.origin + location.pathname + location.search }).then((res) => {
        if (res && res.verdict === "malicious") {
          report("reputation", "block", { source: res.source });
          UI.show({
            level: "block",
            title: L("reputation.title"),
            body: L("reputation.body", { source: res.source || "reputation" }),
            primary: leavePrimary,
            secondary: { label: L("ui.stay"), onClick: () => {} },
          });
        }
      }).catch(() => {});
    } catch (_) { /* ignore */ }
  }

  // ------------------------------------------------------------------ scheduling
  let scans = 0, timer = null;
  function scheduleScan() {
    if (timer || scans > 20) return;          // bounded work on very dynamic pages
    timer = setTimeout(() => { timer = null; scans++; scanPhishing(); scanLure(); scanScareware(); scanBitb(); scanInvest(); scanShop(); scanScamPages(); scanSearch(); }, 600);
  }
  // New top-level page: reset this tab's badge count (background ignores sub-frames).
  if (window.top === window) {
    send({ type: "page-start" });
  }

  function start() {
    if (window.top === window) checkUrl();
    scheduleScan();
    new MutationObserver(scheduleScan).observe(document.documentElement, { childList: true, subtree: true });
    document.addEventListener("focusin", (e) => {
      if (e.target && e.target.tagName === "INPUT") scanPhishing();
    }, true);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})();
