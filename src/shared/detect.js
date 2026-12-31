/* DhalGuard — pure detection logic for the extension.
 * No DOM, no browser APIs: unit-testable in Node (test/detect.test.js) and loaded as a
 * plain content script in the browser (exposed as globalThis.HamyraDetect).
 *
 * Two detectors:
 *   1. ClickFix  — page puts a shell command on the clipboard and/or tells the user to
 *                  paste it into Run / PowerShell / Terminal.
 *   2. Look-alike credential page — a page asking for a password/PIN/OTP on a host that
 *                  imitates a protected brand (keyword, typo, homoglyph) but is not the
 *                  brand's official domain.
 * Heuristics, not proof: tuned to warn on strong signals and stay quiet on normal sites.
 */
(function (root) {
  "use strict";

  // ------------------------------------------------------------------ ClickFix
  // [regex, weight, label] — weights add up; see clickfixVerdict() for thresholds.
  const CMD_SIGNALS = [
    [/\b(powershell|pwsh)(\.exe)?\b/i, 3, "powershell"],
    [/\bmshta(\.exe)?\b/i, 4, "mshta"],
    [/\bcmd(\.exe)?\s+\/[ck]\b/i, 3, "cmd /c"],
    [/\b(iex|invoke-expression)\b/i, 3, "invoke-expression"],
    [/\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|net\.webclient|start-bitstransfer)\b/i, 2, "download"],
    [/\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i, 3, "encoded command"],
    [/\s-(w|windowstyle)\s+(h|hidden|1)\b/i, 2, "hidden window"],
    [/\s-(nop|noprofile|ep\s+bypass|executionpolicy\s+bypass)\b/i, 1, "policy bypass"],
    [/frombase64string/i, 2, "base64 decode"],
    [/\b(certutil(\.exe)?\s+-urlcache|bitsadmin(\.exe)?\s+\/transfer|rundll32(\.exe)?\s|regsvr32(\.exe)?\s|wscript(\.exe)?\s|cscript(\.exe)?\s|msiexec(\.exe)?\s+\/[iq])/i, 3, "LOLBin"],
    [/\b(curl|wget)\b[^\n]*\|\s*(ba|z|da)?sh\b/i, 4, "curl | sh"],
    [/\bbase64\s+(-d|--decode)\b[^\n]*\|\s*(ba|z)?sh\b/i, 3, "base64 | sh"],
    [/\bosascript\b/i, 3, "osascript"],
    // macOS kits (AMOS stealer): bash -c "$(curl -fsSL https://…)" — same shape as Homebrew's
    // installer, so weight 4: it needs a lure on the page to reach a block (no command-only warn).
    [/\b(ba|z)?sh\s+-c\s+["']?\$\(\s*(curl|wget)\b/i, 4, "sh -c $(curl)"],
    [/\bconhost(\.exe)?\s+--headless\b/i, 3, "headless conhost"],
    // The ClickFix trademark: the real command, then a long run of spaces and a fake
    // "verification" comment, so the Run box only shows the comment.
    [/(#|rem\s|::)\s*.{0,120}(robot|captcha|verif|human|cloudflare|ray\s*id)/i, 4, "fake-verification comment"],
    // FileFix (mr.d0x, 2025): the command is padded and ends in a fake FILE PATH comment, so
    // File Explorer's address bar shows "C:\\company\\HR\\policy.docx" instead of the command.
    [/(#|rem\s|::)\s*[a-z]:\\[^\n]{0,160}\.(docx?|xlsx?|pdf|pptx?|txt|csv|zip)\b/i, 4, "fake file-path comment"],
    [/\s{20,}\S/, 1, "whitespace padding"],
    [/https?:\/\/[^\s"']+/i, 1, "embedded URL"],
  ];

  const LURE_SIGNALS = [
    [/(\bwin(dows)?(\s*(logo\s*)?key)?\s*(\+|plus|and)\s*["'“]?r["'”]?(?![a-z])|⊞\s*(\+\s*)?r\b)/i, 3, "Win+R"],
    [/(\bwin(dows)?\s*(\+|plus)\s*x\b|open\s+(windows\s+)?(powershell|terminal|command\s+prompt|run\s+(dialog|box))|\brun\s+(dialog|box|window)\b)/i, 2, "open Run/PowerShell/Terminal"],
    [/(\b(ctrl|control|cmd|command)|⌘)\s*(\+|plus)?\s*["'“]?v["'”]?(?![a-z])/i, 2, "Ctrl+V"],
    [/\b(press|hit|tap)\s+(the\s+)?["'“]?enter\b/i, 1, "press Enter"],
    [/(verify|confirm|prove)\s+(that\s+)?you('|’)?\s*(a)?re\s+(a\s+)?human|i('|’)?\s*a?m\s+not\s+a\s+robot|captcha|verification\s+(id|step|code)/i, 1, "human verification"],
    [/copy\s+(the\s+)?(code|command|fix|script)|click\s+(the\s+)?["'“]?(fix|copy)|(fix|resolve)\s+(this|the)\s+(error|issue|problem)/i, 1, "copy the fix"],
    [/((command|cmd|⌘)\s*(\+|plus)\s*space)[^.]{0,60}terminal|\bopen\s+terminal\b/i, 2, "macOS Terminal"],
    // FileFix lure: "open File Explorer, click the address bar (Ctrl+L), paste".
    [/(file\s*explorer|win(dows)?\s*(\+|plus)\s*e\b)[^.]{0,120}(address\s*bar|ctrl\s*(\+|plus)\s*l\b|paste)/i, 3, "File Explorer address bar"],
    [/উইন্ডোজ|রান\s*(বক্স|ডায়ালগ)|পেস্ট|পাওয়ারশেল|চাপুন|কপি\s*করুন|এন্টার/, 1, "Bangla instructions"],
    // Banglish: "Win+R chapun", "paste korun", "enter chapun / din"
    [/\b(chap(un|en|o|ben)|press\s*kor(un|en|o)|paste\s*kor(un|en|o|ben)|enter\s*(chap\w*|di(n|en)))\b/i, 1, "Banglish instructions"],
  ];

  function scoreWith(signals, text) {
    const hits = [];
    let score = 0;
    if (!text) return { score, hits };
    const t = String(text).slice(0, 50000);
    for (const [re, w, label] of signals) {
      if (re.test(t)) { score += w; hits.push(label); }
    }
    return { score, hits };
  }

  const scoreCommand = (text) => scoreWith(CMD_SIGNALS, text);
  const scoreLure = (text) => scoreWith(LURE_SIGNALS, text);

  /**
   * @param {{clipboardText?: string, pageText?: string, pageWroteClipboard?: boolean}} input
   *   clipboardText       text the PAGE wrote to the clipboard (not what the user selected)
   * @returns {{level: 'block'|'warn'|'none', cmd, lure}}
   *   block: page programmatically put a command on the clipboard AND tells the user to run it
   *   warn : only one side present (instructions without a command seen, or a heavily
   *          obfuscated command without instructions) — legit how-to pages exist, so no block.
   */
  const STEALTH = new Set(["mshta", "encoded command", "hidden window", "base64 decode", "LOLBin", "osascript", "headless conhost",
    "fake-verification comment", "fake file-path comment", "whitespace padding"]);

  function clickfixVerdict(input) {
    const cmd = scoreCommand(input.clipboardText || "");
    const lure = scoreLure(input.pageText || "");
    let level = "none";
    // Lure text alone warns only on a lure-shaped page: a verify/fix/copy button, or a short page.
    // (Benchmark: a long article explaining ClickFix quotes "Win+R, Ctrl+V, Enter" too.)
    const lurePage = input.hasCta === undefined && input.pageLength === undefined
      ? true : !!input.hasCta || (input.pageLength || 0) < 800;  // real lure screens are ~200–600 chars
    if (cmd.score >= 3 && lure.score >= 3) level = "block";
    else if (cmd.score >= 6 && (cmd.hits.includes("fake-verification comment") || cmd.hits.includes("fake file-path comment"))) level = "block";
    // A command with no lure warns only when it also HIDES itself: real install docs (Chocolatey,
    // Scoop, rustup, Homebrew) use iex / curl|sh openly, ClickFix kits hide the window or encode it.
    else if (cmd.score >= 6 && cmd.hits.some((h) => STEALTH.has(h))) level = "warn";
    else if (lure.score >= 5 && lure.hits.includes("Win+R") && lurePage) level = "warn";
    return { level, cmd, lure };
  }

  // ConsentFix (Push Security, Dec 2025): the victim signs in to a REAL identity provider,
  // which redirects to a localhost URL carrying an OAuth code; the phishing page asks them
  // to copy that URL and paste it back. Pasting it anywhere but the IdP hands over the account.
  const CONSENTFIX_RE = /^\s*https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?\/\S*[?&#](code|id_token|access_token)=/i;
  const IDP_HOSTS = ["login.microsoftonline.com", "login.live.com", "accounts.google.com", "github.com",
    "login.microsoft.com", "appleid.apple.com", "facebook.com", "auth0.com", "okta.com"];
  function consentFixVerdict(pastedText, host) {
    if (!CONSENTFIX_RE.test(String(pastedText || ""))) return { level: "none" };
    const h = String(host || "").toLowerCase();
    if (IDP_HOSTS.some((d) => h === d || h.endsWith("." + d))) return { level: "none", reason: "idp" };
    if (/^(localhost|127\.0\.0\.1|\[::1\])$/.test(h)) return { level: "none", reason: "local" };
    return { level: "warn", reason: "oauth-code-paste" };
  }

  // ------------------------------------------------------------------ domains
  // Multi-label public suffixes + shared hosting platforms, so "x.vercel.app" and
  // "x.com.bd" are treated as registrable on their own.
  const MULTI_SUFFIXES = new Set([
    "com.bd", "net.bd", "org.bd", "gov.bd", "edu.bd", "ac.bd", "mil.bd", "info.bd",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "com.pk", "co.jp", "com.br",
    "com.my", "com.sg", "co.id", "com.tr", "com.cn",
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
    "web.app", "firebaseapp.com", "blogspot.com", "wordpress.com", "weebly.com",
    "wixsite.com", "glitch.me", "onrender.com", "herokuapp.com", "repl.co", "replit.dev",
    "000webhostapp.com", "ngrok-free.app", "ngrok.io", "trycloudflare.com", "r2.dev",
    "azurewebsites.net", "appspot.com", "square.site", "duckdns.org",
  ]);

  // Public Suffix List when loaded (src/shared/psl.js); the small table above is only a
  // fallback so this file still works on its own.
  const PSL = root.HamyraPSL || (typeof require === "function" ? (() => { try { return require("./psl.js"); } catch (_) { return null; } })() : null);

  function registrableDomain(host) {
    const h = String(host || "").toLowerCase().replace(/\.$/, "");
    if (PSL) { const r = PSL.parse(h); if (r.registrable) return r.registrable; }
    const labels = h.split(".");
    if (labels.length <= 2) return h;
    for (let take = 3; take >= 2; take--) {
      const suffix = labels.slice(-take).join(".");
      if (MULTI_SUFFIXES.has(suffix)) return labels.slice(-(take + 1)).join(".");
    }
    return labels.slice(-2).join(".");
  }

  function hostMatches(host, domain) {
    return host === domain || host.endsWith("." + domain);
  }

  // RFC 3492 Punycode decoder (for xn-- labels), so homoglyph domains can be folded.
  function punyDecode(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const adapt = (delta, numPoints, first) => {
      let k = 0;
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
      return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
    };
    const out = [];
    let n = 128, i = 0, bias = 72;
    let basic = input.lastIndexOf("-");
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
    for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) throw new RangeError("bad punycode");
        const cp = input.charCodeAt(idx++);
        const digit = cp >= 48 && cp <= 57 ? cp - 22 : cp >= 65 && cp <= 90 ? cp - 65 : cp >= 97 && cp <= 122 ? cp - 97 : base;
        if (digit >= base) throw new RangeError("bad punycode");
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const len = out.length + 1;
      bias = adapt(i - oldi, len, oldi === 0);
      n += Math.floor(i / len);
      i %= len;
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }

  function unicodeHost(host) {
    return host.split(".").map((l) => {
      if (!l.startsWith("xn--")) return l;
      try { return punyDecode(l.slice(4)); } catch (_) { return l; }
    }).join(".");
  }

  // Homoglyph + leetspeak folding to a Latin "skeleton".
  const CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "ε": "e", "β": "b",
    "ɡ": "g", "ı": "i", "ł": "l", "ɑ": "a", "ʙ": "b", "ᴋ": "k", "ɢ": "g",
  };
  const LEET = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };

  function skeleton(s) {
    let t = String(s).normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
    t = Array.from(t).map((c) => CONFUSABLES[c] || LEET[c] || c).join("");
    return t.replace(/rn/g, "m").replace(/vv/g, "w");
  }

  // Damerau-Levenshtein (optimal string alignment), early exit above `max`.
  function editDistance(a, b, max = 2) {
    if (Math.abs(a.length - b.length) > max) return max + 1;
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
    return d[a.length][b.length];
  }

  function isOfficial(brand, host) {
    const reg = registrableDomain(host);
    if (brand.domains.some((d) => hostMatches(host, d))) return true;
    return (brand.legit || []).some((re) => re.test(reg));
  }

  /**
   * Does `host` imitate one of `brands` without being its official domain?
   * @returns {null | {brand, reason: 'official'|'keyword'|'typo'|'homoglyph', token}}
   *   reason 'official' means the page IS the brand (no warning).
   */
  // Ordinary host labels that are one letter away from a brand keyword (mail ~ gmail, bank ~ …):
  // never a typo signal on their own. Found by the benchmark (mail.self-hosted.dev -> "Google").
  const COMMON_LABELS = new Set(["mail", "email", "webmail", "login", "logon", "secure", "account", "accounts", "portal",
    "admin", "cloud", "store", "shop", "pay", "payment", "bank", "online", "intranet", "update", "support", "service"]);

  function brandLookalike(rawHost, brands) {
    const host = String(rawHost || "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
    if (!host || !host.includes(".")) return null;
    for (const b of brands) if (isOfficial(b, host)) return { brand: b, reason: "official", token: host };

    const uhost = unicodeHost(host);
    const hadUnicode = uhost !== host;
    const reg = registrableDomain(host);
    // everything left of the public suffix (keeps subdomain tricks like bkash.com.evil.top)
    const suffixLen = reg.split(".").length - 1;
    const parts = uhost.split(".").slice(0, Math.max(1, uhost.split(".").length - suffixLen));
    const tokens = new Set();
    for (const p of parts) {
      tokens.add(p);
      for (const t of p.split(/[-_]/)) if (t) tokens.add(t);
    }
    tokens.add(parts.join(""));

    for (const b of brands) {
      if ((b.related || []).some((d) => hostMatches(host, d))) continue;
      for (const kw of b.keywords) {
        for (const tok of tokens) {
          const raw = tok.toLowerCase();
          const sk = skeleton(tok);
          if (raw.includes(kw)) return { brand: b, reason: "keyword", token: tok };
          if (sk.includes(kw)) return { brand: b, reason: hadUnicode ? "homoglyph" : "typo", token: tok };
          if (!b.noTypo && kw.length >= 5 && sk.length >= 4 && !(b.ignore || []).includes(sk) && !COMMON_LABELS.has(sk) && editDistance(sk, kw, 1) <= 1) {
            return { brand: b, reason: "typo", token: tok };
          }
        }
      }
      // short names (dhl, irs, att) only as a whole label; the caller also needs the page to name the brand
      for (const t of b.tokens || []) {
        for (const tok of tokens) if (tok === t || skeleton(tok) === t) return { brand: b, reason: "token", token: tok };
      }
    }
    return null;
  }

  /** Brand named in the page's own title/headings (weak signal; never blocks alone). */
  // Social-login buttons ("Login with Facebook", "Sign in with Google", "Continue with Apple") name
  // the identity provider, not the site's brand. Ordinary shops have them next to their own password
  // box (FPs on anker.com.bd, wefixfast.com.bd). Kits say "Sign in with your Google Account": kept.
  const SOCIAL_LOGIN_RE = /\b(log\s?in|sign\s?in|sign\s?up|continue|register|connect|join)\s+(with|using|via|through)\s+(google|facebook|apple|microsoft|twitter|x|linkedin|github|yahoo|amazon|tiktok|discord|steam|telegram|instagram)\b/gi;
  // "ePharma on Facebook", "Follow us on Instagram": a link to the shop's own social profile (FP on
  // epharma.com.bd). Kits say "Log in to Facebook" / "Facebook", which still count.
  const SOCIAL_PROFILE_RE = /\b[\w.-]+\s+on\s+(facebook|instagram|whatsapp|youtube|tiktok|linkedin|twitter|x|telegram)\b/gi;
  // A social-login button row written as a heading plus bare provider names, one per button:
  // "Other login methods / Google / Facebook / WeChat / Weibo / QQ" (intermittent FP on bilibili.com,
  // whose login pop-up shows next to the password box). The provider names right after such a cue
  // are buttons, not the site's brand. A kit that says "Facebook" or "Log in to Facebook" still counts.
  const SOCIAL_IDP = "google|facebook|apple|microsoft|twitter|x|linkedin|github|yahoo|amazon|tiktok|discord|steam|telegram|instagram|wechat|weibo|qq|line|kakao|naver|vk";
  // Cues in the languages such pop-ups use most: English, Chinese ("其他方式登录", bilibili's Chinese
  // pop-up), Japanese, Korean, Bangla, Spanish, Portuguese, French, German, Russian.
  const SOCIAL_LIST_RE = new RegExp("(\\b(?:other\\s+(?:log\\s?in|sign[\\s-]?in)\\s+(?:methods?|options?|ways)|other\\s+ways\\s+to\\s+(?:log|sign)\\s?in|" +
    "(?:or\\s+)?(?:log\\s?in|sign\\s?in|sign\\s?up|continue|register|connect)\\s+(?:with|using|via)|quick\\s+log\\s?in|third[\\s-]party\\s+(?:log\\s?in|accounts?)|social\\s+(?:log\\s?in|accounts?)|" +
    "(?:o\\s+)?(?:contin[uú]a|iniciar\\s+sesi[oó]n|reg[ií]strate|entrar|continuar|fazer\\s+login)\\s+(?:con|com)|(?:ou\\s+)?(?:se\\s+connecter|continuer|connexion)\\s+avec|" +
    "(?:oder\\s+)?(?:anmelden|weiter|fortfahren)\\s+mit)|(?:其他(?:方式)?登[录錄](?:方式)?|第三方(?:账号|帳號)?登[录錄]|其他登[录錄]方式|使用以下方式登[录錄]|" +
    "他の方法でログイン|ソーシャルログイン|다른\\s*방법으로\\s*로그인|간편\\s*로그인|অন্য(?:ভাবে|\\s+উপায়ে)\\s+লগ\\s?ইন|দিয়ে\\s+লগ\\s?ইন|войти\\s+(?:через|с\\s+помощью)))" +
    "[\\s:|/·,.-]*((?:(?:" + SOCIAL_IDP + ")(?:\\s+(?:id|account))?(?:[\\s,|/·]+|\\s+or\\s+|\\s+and\\s+|$)){1,8})", "gi");
  const stripSocialLists = (t) => t.replace(SOCIAL_LIST_RE, (m, cue, ...rest) => " " + String(cue) + " ");
  // The same buttons where the language puts the provider FIRST: "使用 Google 登录", "Googleでログイン",
  // "Google로 계속하기", "Google দিয়ে চালিয়ে যান" (FPs on our multilingual login controls, 2026-12-27).
  // The particle tells them apart from a kit's heading, which keeps counting: "登录 Facebook",
  // "Facebookにログイン" (に, not で), "Facebook에 로그인" (에, not 로), "Facebook-এ লগ ইন" (এ, not দিয়ে).
  const IDP_FIRST = "(?<![a-z0-9])(" + SOCIAL_IDP + ")(?![a-z0-9])";
  const SOCIAL_LOGIN_INTL_RE = new RegExp(
    "(?:使用|通过|通過|用|以)\\s*" + IDP_FIRST + "\\s*(?:账号|帐号|帳號|账户|帳戶|帐户)?\\s*(?:登录|登入|登錄|继续|繼續|注册|註冊)|" +
    IDP_FIRST + "\\s*(?:账号|帐号|帳號)\\s*(?:登录|登入|登錄)|" +
    IDP_FIRST + "\\s*(?:アカウント)?\\s*(?:のみ|だけ)?\\s*で\\s*(?:ログイン|サインイン|サインアップ|続ける|続行|登録|はじめる|始める)|" +
    // "Facebookログイン連携" / "Google 계정 연동" / "微信绑定": a note about linking the provider, not a claim
    IDP_FIRST + "\\s*(?:アカウント|계정|账号|帐号|帳號)?\\s*(?:ログイン|로그인|登录|登入)?\\s*(?:連携|연동|绑定|綁定|关联|關聯)|" +
    IDP_FIRST + "\\s*(?:계정|아이디)?\\s*(?:으로|로)\\s*(?:로그인|계속|시작|가입|회원가입)|" +
    IDP_FIRST + "[\\s-]*(?:অ্যাকাউন্ট|একাউন্ট)?\\s*(?:দিয়ে|দিয়ে|দ্বারা|এর\\s+মাধ্যমে)\\s*(?:লগ\\s?ইন|লগইন|চালিয়ে|চালিয়ে|সাইন|শুরু|নিবন্ধন|রেজিস্টার)", "gi");
  /** Is this short text a social-login control ("Continue with Google", "使用 Google 登录", …)? */
  const isSocialLoginText = (t) => { const s = String(t || "").toLowerCase();
    SOCIAL_LOGIN_RE.lastIndex = 0; SOCIAL_LOGIN_INTL_RE.lastIndex = 0;
    const r = SOCIAL_LOGIN_RE.test(s) || SOCIAL_LOGIN_INTL_RE.test(s); SOCIAL_LOGIN_RE.lastIndex = 0; SOCIAL_LOGIN_INTL_RE.lastIndex = 0; return r; };
  function brandClaims(text, brands) {
    // contact e-mail addresses ("shopname@gmail.com") are not a Gmail claim (FP on wefixfast.com.bd)
    const t = stripSocialLists(String(text || "").toLowerCase()).replace(SOCIAL_LOGIN_RE, " ").replace(SOCIAL_LOGIN_INTL_RE, " ").replace(SOCIAL_PROFILE_RE, " ").replace(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, " ")
      // "WhatsApp: +8801…" / "Viber 017…" is a shop's contact number, not a WhatsApp claim (FP on
      // wefixfast.com.bd). A "WhatsApp number" FIELD has no digits after it and still counts.
      .replace(/\b(whats\s?app|viber|imo|telegram|messenger)\b\s*(us|no\.?|number)?\s*[:\-–]?\s*\+?\d[\d\s-]{6,}/g, " ");
    return brands.filter((b) => (b.claims || [b.name.toLowerCase(), ...b.keywords]).some((k) => {
      const re = new RegExp("(^|[^a-z0-9])" + k.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&") + "([^a-z0-9]|$)", "i");
      return re.test(t);
    }));
  }

  /**
   * @param {{host: string, hasCredentialField: boolean, titleText?: string}} page
   * @returns {{level: 'block'|'warn'|'none', brand?, reason?}}
   */
  function phishingVerdict(page, brands) {
    if (!page.hasCredentialField) return { level: "none" };
    let m = brandLookalike(page.host, brands);
    if (m && m.reason === "token" && !brandClaims(page.titleText, [m.brand]).length) m = null;
    if (m && m.reason === "official") return { level: "none", brand: m.brand, reason: "official" };
    if (m) return { level: "block", brand: m.brand, reason: m.reason, token: m.token };
    const claims = brandClaims(page.titleText, brands);
    if (claims.length) return { level: "warn", brand: claims[0], reason: "brand-in-title" };
    return { level: "none" };
  }

  // ------------------------------------------------------------------ generic (any website)
  // Crypto wallet recovery phrase / private key. NO legitimate website ever asks for these:
  // wallets ask only inside their own app or extension. Brand-independent, so it protects
  // every wallet and every exchange, including ones we have never heard of.
  // Deliberately NOT matched: "secret key" / "API key" (developer dashboards), "recovery key"
  // (BitLocker, Apple), "passphrase" (PGP). "private key" alone is also used by hosting panels
  // for SSL certificates, so it needs a crypto word next to it.
  const SEED_RE = new RegExp([
    "\\b(seed|recovery|secret|backup|mnemonic|wallet)[\\s_-]*(phrase|words)\\b",
    "\\bmnemonic\\b",
    "\\b(12|24|twelve|twenty[\\s-]?four)[\\s-]*words?\\b",
    "\\b(import|restore|recover|validate|sync|rectify|unlock)[\\s_-]*(your[\\s_-]*)?wallet\\b",
    "সিড ফ্রেজ", "রিকভারি ফ্রেজ", "সিক্রেট ফ্রেজ",
  ].join("|"), "i");
  const PRIVKEY_RE = /\bprivate[\s_-]*key\b|প্রাইভেট কি/i;
  const CRYPTO_RE = /\b(wallet|crypto|bitcoin|btc|ethereum|eth|usdt|bnb|solana|tron|metamask|trust\s*wallet|phantom|ledger|token|airdrop|nft|web3|defi|dapp)\b/i;
  // Services that legitimately ask for THEIR OWN account recovery phrase on their website.
  const SECRET_PHRASE_OFFICIAL = ["proton.me", "protonmail.com"];

  /**
   * @param {{host?: string, fieldText: string, wordFields: number, entryFields: number}} page
   *   fieldText   labels / placeholders / names of visible inputs + text of their form + headings
   *   wordFields  visible inputs whose hint looks like "word 1", "#3", "Word 12"
   *   entryFields visible text inputs + textareas (where a phrase could be typed)
   */
  function secretPhraseVerdict(page) {
    if (!page.entryFields) return { level: "none" };
    if (page.host && SECRET_PHRASE_OFFICIAL.some((d) => hostMatches(String(page.host).toLowerCase(), d))) {
      return { level: "none", reason: "official" };
    }
    if (page.wordFields >= 12) return { level: "block", reason: "word-grid" };
    const text = page.fieldText || "";
    const m = SEED_RE.exec(text);
    if (m) return { level: "block", reason: "asks-secret", token: m[0] };
    const k = PRIVKEY_RE.exec(text);
    if (k && CRYPTO_RE.test(text)) return { level: "block", reason: "asks-private-key", token: k[0] };
    return { level: "none" };
  }

  // ------------------------------------------------------------------ host priors (data)
  // Weights come from src/shared/intel.js (bundled) or the signed remote config. They only
  // ADD weight to a page that already asks for a secret; they never block on their own.
  function hostPrior(host, intel, path) {
    // Blogger's country domains (x.blogspot.co.id, x.blogspot.ae) are the same platform as blogspot.com
    const h = String(host || "").toLowerCase().replace(/\.blogspot\.(?:com?\.)?[a-z]{2,3}$/, ".blogspot.com");
    const out = { tenant: 0, tld: 0, platform: null, userContent: false };
    if (!intel) return out;
    if ((intel.userContentHosts || []).some((d) => hostMatches(h, d))) out.userContent = true;
    for (const [d, w] of Object.entries(intel.tenantHosts || {})) {
      if (h !== d && h.endsWith("." + d) && w > out.tenant) { out.tenant = w; out.platform = d; }
    }
    // content addressed by path on an IPFS gateway (ipfs.io/ipfs/<cid>): anyone's upload
    if (path && /^\/ip[fn]s\/[^/]+/i.test(path) && (intel.ipfsGateways || []).some((d) => hostMatches(h, d)) && out.tenant < 2) {
      out.tenant = 2; out.platform = "IPFS";
    }
    const tld = h.split(".").pop();
    out.tld = (intel.tlds || {})[tld] || 0;
    return out;
  }
  const isFreeHost = (host, intel) => hostPrior(host, intel).tenant > 0;

  // R17: the page's own name says it is the brand's official site / app / sign-in / start page
  const OFFICIAL_CLAIM_RE = /\bofficial\b|®|™|\b[a-z0-9-]+\.(?:com|io)\s*\/\s*start\b|\blog ?in\b|\bsign ?in\b|\blogon\b|\bdownload (?:the )?(?:official )?(?:app|wallet|suite|extension)\b|\bgetting started\b|\bsecure access\b/i;
  // brands whose fake "official" pages steal money or accounts (not news / shop mentions of a phone brand)
  // What a kit's opening screen says next to the brand (R18). A fan blog ("Facebook marketing tips")
  // does not use these words in its own title / heading.
  const LOOKALIKE_ACTION_RE = /\blog ?in\b|\bsign ?in\b|\blogon\b|\bwallet\b|\bconnect\b|\bverif(y|ication)\b|\brecover(y)?\b|\brestore\b|\bsupport\b|\bhelp ?(desk|center|centre)\b|\bsecure\b|\baccount\b|\bunlock\b|\bsuspend(ed)?\b|\bconfirm\b|\bclaim\b|\bairdrop\b|\bsync\b|\bvalidat(e|ion)\b/i;
  const OFFICIAL_SECTORS = new Set(["crypto", "mfs", "bank", "email", "social", "freelance", "ecommerce", "global"]);

  // Does the page's own name (title, h1, og:site_name: `selfText`) name the site it is on?
  // "consumerreports.org" <- "Consumer Reports"; "unitedwaychestercounty.org" <- "Chester County United
  // Way"; "bcan.org" <- "Bladder Cancer Advocacy Network" (acronym). Only for the weakest R11 warning.
  // Never on a free-hosting tenant or user-content host (the attacker picks that name), never when the
  // site's name contains the claimed brand ("paypal-help.com"), and words a kit's domain is made of
  // ("login", "secure", "account" …) do not count.
  const SELF_GENERIC = new Set(["login", "log", "logon", "signin", "sign", "secure", "security", "account", "accounts",
    "verify", "verification", "support", "help", "service", "services", "online", "update", "auth", "portal", "web",
    "mail", "email", "my", "app", "center", "centre", "official", "the", "and", "of", "www", "home", "page", "site"]);
  function namesItself(host, selfText, brand, prior) {
    if (!selfText || prior.userContent || prior.tenant > 0) return false;
    const reg = registrableDomain(host) || "";
    const label = reg.split(".")[0].replace(/[^a-z0-9]/g, "");
    if (label.length < 3) return false;
    const fold = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    if ([brand.name, brand.id, ...(brand.keywords || []), ...(brand.claims || [])].some((w) => fold(w).length >= 3 && label.includes(fold(w)))) return false;
    const words = String(selfText).toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "").split(/[^a-z0-9]+/).filter(Boolean);
    // acronym: 3-6 consecutive words whose initials spell the label
    if (label.length >= 3 && label.length <= 6) {
      for (let i = 0; i + label.length <= words.length; i++) {
        if (words.slice(i, i + label.length).map((w) => w[0]).join("") === label) return true;
      }
    }
    // coverage: distinct non-generic words found in the label cover 80% of it, one of them 4+ letters
    let covered = 0, strong = false; const used = new Set(); let rest = label;
    for (const w of [...new Set(words)].sort((a, b) => b.length - a.length)) {
      if (w.length < 3 || SELF_GENERIC.has(w) || used.has(w) || !rest.includes(w)) continue;
      used.add(w); covered += w.length; if (w.length >= 4) strong = true;
      rest = rest.replace(w, "|");
    }
    return strong && covered >= 0.8 * label.length;
  }

  function isLocalHost(host) {
    const h = String(host).toLowerCase();
    return h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".test") ||
      /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || h === "[::1]";
  }

  // ------------------------------------------------------------------ content patterns
  // R6 government look-alikes (passport, e-Apostille, BRTA/DMP fines, NID, Bangladesh Bank loans).
  const GOV_RE = /গণপ্রজাতন্ত্রী\s*বাংলাদেশ\s*সরকার|government\s+of\s+the\s+people'?s\s+republic\s+of\s+bangladesh|bangladesh\s+police|dhaka\s+metropolitan\s+police|\bDMP\b|\bBRTA\b|bangladesh\s+road\s+transport|immigration\s+(and|&)\s+passports?|\be-?passport\b|election\s+commission|national\s+identity\s+card|bangladesh\s+bank|e-?apostille|ministry\s+of\s+\w+|traffic\s+(fine|violation|case)|জাতীয়\s*পরিচয়পত্র|বাংলাদেশ\s*পুলিশ|পাসপোর্ট|বিআরটিএ|ট্রাফিক\s*(জরিমানা|মামলা)|বাংলাদেশ\s*ব্যাংক|মন্ত্রণালয়/i;
  // R7 telco "free data" OTP capture.
  // Courier-fee smishing (global "USPS/DHL/Pathao parcel on hold, pay a small redelivery fee"):
  // a normal checkout says "delivery fee" too, so it needs the failed-delivery story as well.
  const PARCEL_HOLD_RE = /(parcel|package|shipment|courier|delivery|পার্সেল|ডেলিভারি)[^.\n]{0,80}(on hold|held|could not be delivered|undeliver|failed|re-?deliver|customs|incomplete address|আটকে|ব্যর্থ)|(re-?delivery|redeliver|customs)\s*(fee|charge)/i;
  const FEE_RE = /\b(fee|charge|pay|payment)\b|ফি|চার্জ|পরিশোধ/i;
  const TELCO_OFFER_RE = /(free|ফ্রি|বিনামূল্যে)\s*(internet|data|mb|gb|ইন্টারনেট|ডাটা)|\d+\s*(gb|জিবি)\s*(free|ফ্রি|bonus|বোনাস)|bonus\s*(data|gb|internet)|(internet|data)\s*(gift|offer|bonus)/i;

  // ------------------------------------------------------------------ R13 brand-free impersonation
  // Phishing kits are copies of a real login page: the copy keeps the original's links, logo,
  // favicon and images, which still point at the real site D. A page with a secret field that
  // mirrors ANOTHER site D is very likely a copy of D, whatever brand D is (works for brands that
  // are not in our list: Polish banks, a local co-op bank, a new wallet...). Everything is local.
  // Shared CDNs, fonts and social widgets are not "a site being copied".
  const CDN_DOMAINS = new Set(["cloudflare.com", "cloudflare.net", "cdnjs.com", "jsdelivr.net", "unpkg.com", "googleapis.com", "gstatic.com",
    "bootstrapcdn.com", "fontawesome.com", "jquery.com", "akamaihd.net", "akamaized.net", "fastly.net", "cloudfront.net", "azureedge.net",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net", "hotjar.com", "typekit.net", "wp.com", "wordpress.org", "w3.org",
    "gravatar.com", "recaptcha.net", "hcaptcha.com", "sentry.io", "segment.com", "intercom.io", "zendesk.com", "cookielaw.org", "onetrust.com",
    "googleusercontent.com", "ggpht.com", "ytimg.com", "fbcdn.net", "twimg.com", "imgur.com", "github.io", "githubusercontent.com"]);
  // big social / app-store sites that legit pages link to from every footer ("follow us")
  const SOCIAL_DOMAINS = new Set(["facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "youtube.com", "tiktok.com",
    "pinterest.com", "whatsapp.com", "t.me", "telegram.org", "apple.com", "google.com", "play.google.com", "microsoft.com"]);
  const mainLabel = (reg) => String(reg || "").split(".")[0];

  /**
   * @param {object} p  host, protocol, hasCredentialField,
   *   links      [href]   absolute hrefs of <a> on the page (bounded)
   *   deadLinks  number   anchors with "#", "javascript:" or no href
   *   resources  [url]    img / stylesheet / script / icon URLs (bounded)
   *   favicon    url|null
   *   credFormActions [url]  action of each form that holds a secret field
   *   exfil      boolean  an exfil endpoint was seen (R4)
   * @returns {{level, target?, score, hits[]}}
   */
  function impersonationVerdict(p, intel) {
    const none = { level: "none", score: 0, hits: [] };
    if (!p || !p.hasCredentialField) return none;
    const host = String(p.host || "").toLowerCase();
    const own = registrableDomain(host);
    const regOf = (u) => { try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? registrableDomain(x.hostname) : null; } catch (_) { return null; } };
    const related = (d) => d === own || mainLabel(d) === mainLabel(own) || CDN_DOMAINS.has(d);
    const count = (urls) => { const m = new Map(); for (const u of urls || []) { const d = regOf(u); if (d) m.set(d, (m.get(d) || 0) + 1); } return m; };
    const links = count(p.links), res = count(p.resources);
    const httpLinks = [...links.values()].reduce((a, b) => a + b, 0);
    const ownLinks = [...links].filter(([d]) => related(d)).reduce((a, [, n]) => a + n, 0);
    // the most-mirrored foreign site
    let target = null, best = 0;
    for (const d of new Set([...links.keys(), ...res.keys()])) {
      if (related(d) || SOCIAL_DOMAINS.has(d)) continue;
      const s = (links.get(d) || 0) + 2 * (res.get(d) || 0);
      if (s > best) { best = s; target = d; }
    }
    const hits = []; let score = 0;
    // hits are "code|arg": the UI translates them (copied.ev.<code>)
    const add = (w, code, arg = "") => { score += w; hits.push(`${code}|${arg}`); };
    if (target) {
      const tl = links.get(target) || 0, tr = res.get(target) || 0;
      if (tl >= 5 && tl >= 0.5 * httpLinks && ownLinks <= 0.2 * httpLinks) add(3, "links", target);
      if (tr >= 3) add(2, "res", target);
      if (p.favicon && regOf(p.favicon) === target) add(1, "favicon", target);
      if (mainLabel(target).length >= 4 && host.includes(mainLabel(target))) add(2, "name", mainLabel(target));
    }
    const prior = hostPrior(host, intel, p.path);
    const risky = prior.tenant >= 2 || prior.tld >= 2;
    const ipHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
    if (risky) add(2, prior.platform ? "freehost" : "tld", prior.platform || host.split(".").pop());
    if (ipHost) add(2, "ip");
    const crossForm = (p.credFormActions || []).map(regOf).find((d) => d && !related(d) && d !== target);
    if (crossForm) add(2, "form", crossForm);
    if (p.exfil) add(3, "exfil");
    const anchors = httpLinks + (p.deadLinks || 0);
    if (anchors >= 5 && (p.deadLinks || 0) >= 0.6 * anchors) add(1, "dead");

    // kits are login pages: short. A long page with a login box in its header (a deal blog full
    // of shop links and images) is not a copy of that shop.
    const loginShaped = p.textLength === undefined || p.textLength < 4000;
    const copies = loginShaped && hits.some((h) => /^(links|res|favicon)\|/.test(h));
    let level = "none";
    // block: it copies another site AND the host gives itself away (risky/IP) or the data leaves
    if (copies && score >= 7 && (risky || ipHost || p.exfil || crossForm)) level = "block";
    else if (copies && score >= 4) level = "warn";
    return { level, target: copies ? target : null, score, hits };
  }

  // ------------------------------------------------------------------ R15 investment-scam lead pages
  // Real-world finding (benchmark/realworld.mjs, 2026-12-24): about half of fresh CERT Polska
  // "phishing" entries were AI-trading / crypto investment lead pages: no password field, a
  // name + email + phone form, profit promises, and the same kit's hidden fields
  // (phone_country, only_countries, subid, form_token). The phone number goes to call centres
  // that push victims to deposit. Same pattern in Bangladesh (MTFE-style "daily income" apps).
  const INVEST_CLAIMS = [
    ["ai-trading", /\b(ai|a\.i\.|artificial intelligence|automated|algorithmic|quantum)\b[^.\n]{0,40}\b(trading|trader|invest(ing|ment)?|profits?|crypto|bitcoin|stocks?|returns?)\b/i],
    ["bot", /\b(trading|investment|crypto|bitcoin|forex)\s+(bot|robot|signals?)\b/i],
    ["daily-profit", /\b(earn|make|profit|income)\w*\s+(of\s+)?(up to\s+)?[$€£৳]\s?\d[\d,.]*\s*k?\s*(per|a|\/|every)\s*(day|daily|week|hour)|\d+(\.\d+)?\s?%\s*(daily|per day|a day|every day|weekly)|দৈনিক\s*(আয়|লাভ|ইনকাম|মুনাফা)|প্রতিদিন\s*[০-৯\d]+/i],
    ["guaranteed", /\bguaranteed\s+(returns?|profits?|income)\b|\b(no|zero)\s+risk\b[^.\n]{0,30}\b(invest|profit|return)|গ্যারান্টি(ড)?\s*(লাভ|মুনাফা|আয়)|ঝুঁকি\s*ছাড়া/i],
    ["passive", /\bpassive income\b|\bfinancial freedom\b|\bdouble your (money|bitcoin|crypto|investment)\b|টাকা\s*দ্বিগুণ/i],
    ["min-deposit", /\b(minimum|min\.?)\s+(deposit|investment)\b[^.\n]{0,20}[$€£৳]\s?\d+|\b(deposit|invest)\s+(only\s+|just\s+)?[$€£]\s?250\b/i],
  ];
  const CELEB_RE = /\b(elon musk|bill gates|warren buffett|jeff bezos|mark zuckerberg|richard branson|shakib al hasan|mashrafe)\b/i;
  const KIT_FIELDS = ["phone_country", "only_countries", "subid", "sub_id", "form_token", "js_seed", "clickid", "click_id", "aff_sub", "funnel"];

  /** @param p {host, text, hiddenNames[], leadForm, hasPasswordField} */
  function investmentScamVerdict(p, intel) {
    const text = String(p.text || "").slice(0, 20000);
    const claims = INVEST_CLAIMS.filter(([, re]) => re.test(text)).map(([k]) => k);
    const hidden = new Set((p.hiddenNames || []).map((n) => String(n).toLowerCase()));
    const kit = KIT_FIELDS.filter((k) => hidden.has(k));
    const prior = hostPrior(String(p.host || "").toLowerCase(), intel, p.path);
    const hits = []; let score = 0;
    const add = (w, code, arg = "") => { score += w; hits.push(`${code}|${arg}`); };
    if (claims.length) add(claims.length >= 2 ? 3 : 2, "claims", claims.join(","));
    if (kit.length >= 2) add(3, "kit", kit.slice(0, 3).join(","));
    if (p.leadForm && !p.hasPasswordField) add(1, "lead");
    if (CELEB_RE.test(text) && claims.length) add(1, "celeb", (CELEB_RE.exec(text) || [""])[0]);
    if (prior.tenant >= 2 || prior.tld >= 1) add(1, "host", host_tld(p.host));
    let level = "none";
    // the promise of profit is required: a lead form or a kit alone is ordinary marketing
    if (claims.length && p.leadForm && score >= 7 && kit.length >= 2) level = "block";
    else if (claims.length && p.leadForm && score >= 4) level = "warn";
    return { level, score, hits, claims };
  }
  const host_tld = (h) => String(h || "").split(".").pop();

  // ------------------------------------------------------------------ R14 fake shop (Bangladesh f-commerce)
  // Many REAL small shops take a ৳100–150 delivery charge in advance to a bKash personal number,
  // so that alone is never a signal. Fake shops ask for the FULL price in advance to a personal
  // number, refuse cash on delivery, show impossible discounts and countdowns, then vanish.
  const BN_DIGITS = (s) => String(s).replace(/[০-৯]/g, (c) => String(c.charCodeAt(0) - 0x09e6));
  const PERSONAL_PAY_RE = /(send\s*money|সেন্ড\s*মানি|personal|পার্সোনাল|ব্যক্তিগত)[^\n]{0,60}(bkash|nagad|rocket|upay|বিকাশ|নগদ|রকেট)|(bkash|nagad|rocket|upay|বিকাশ|নগদ|রকেট)[^\n]{0,40}(personal|পার্সোনাল|send\s*money|সেন্ড\s*মানি)/i;
  const MFS_NUMBER_RE = /(?:\+?88)?01[3-9]\d{2}[\s-]?\d{6}/;
  const SHOP_SIGNALS = [
    ["full-advance", /(full|100\s*%|সম্পূর্ণ|পুরো|পুরা)\s*(payment|price|amount|টাকা|মূল্য|দাম|পেমেন্ট)[^\n]{0,40}(advance|অগ্রিম|আগে|আগেই)|(advance|অগ্রিম)\s*(full|সম্পূর্ণ|পুরো)\s*(payment|টাকা|পেমেন্ট)/i],
    ["no-cod", /(no|not\s+available|unavailable)[^\n]{0,15}cash\s*on\s*delivery|cash\s*on\s*delivery[^\n]{0,15}(not\s+available|unavailable)|ক্যাশ\s*অন\s*ডেলিভারি[^\n]{0,15}(নেই|নাই|প্রযোজ্য\s*নয়|হবে\s*না|বন্ধ)|\bcod\b[^\n]{0,10}(not available|নেই|নাই)/i],
    ["discount", /\b([7-9]\d)\s?%\s*(off|discount|ছাড়|ডিসকাউন্ট)/i],
    ["urgency", /(offer|অফার)[^\n]{0,15}(ends|শেষ\s*হবে|শেষ\s*হচ্ছে)|limited\s*(stock|time|offer)|only\s*\d+\s*(left|pieces|items)|(মাত্র|আর)\s*\d+\s*(টি|পিস|টা)\s*(বাকি|অবশিষ্ট)|সীমিত\s*(সময়|স্টক)|\b\d{1,2}\s*:\s*\d{2}\s*:\s*\d{2}\b/i],
  ];

  /** @param p {host, text} */
  function fakeShopVerdict(p, intel) {
    const text = BN_DIGITS(String(p.text || "").slice(0, 20000));
    if (!PERSONAL_PAY_RE.test(text) || !MFS_NUMBER_RE.test(text)) return { level: "none", hits: [] };
    const hits = SHOP_SIGNALS.filter(([, re]) => re.test(text)).map(([k]) => k);
    const prior = hostPrior(String(p.host || "").toLowerCase(), intel, p.path);
    if (prior.tenant >= 1 || prior.tld >= 1) hits.push("host");
    return { level: hits.length >= 2 ? "warn" : "none", hits };
  }

  // ------------------------------------------------------------------ R19 game-currency generator
  // "Free Fire diamonds / Robux / UC generator": enter your player ID, then "human verification"
  // (an offer wall that earns the scammer money) or a Facebook / Google login that steals the
  // account. No such generator exists. Real BD top-up shops show a price and take payment, so a
  // price is an exclusion; "free" inside the game's own name ("Free Fire") is not counted.
  const GAME_RE = /\b(free\s*fire|garena|pubg|bgmi|roblox|robux|v-?bucks|fortnite|call\s+of\s+duty|cod\s+mobile|mobile\s+legends|genshin|brawl\s+stars|clash\s+of\s+clans|coin\s+master|minecraft|valorant|efootball)\b|ফ্রি\s*ফায়ার|পাবজি/i;
  const GAME_CURRENCY_RE = /\b(diamonds?|robux|uc|v-?bucks|cp|gems?|coins?|spins?|elite\s+pass|skins?)\b|ডায়মন্ড|ডাইমন্ড/i;
  const GENERATOR_RE = /\b(generator|generate|unlimited|hack|cheat|mod\s+menu|free\s+(diamonds?|robux|uc|v-?bucks|gems?|coins?|spins?|skins?|elite))\b|জেনারেটর|হ্যাক|ফ্রিতে|ফ্রি\s*(ডায়মন্ড|ডাইমন্ড)/i;
  const LOCKER_RE = /human\s+verification|verify\s+(that\s+)?you\s*('?re|\s+are)\s+(a\s+)?human|are\s+you\s+(a\s+)?human|complete\s+(one|an?|1|two|2)\s+(offers?|surveys?|tasks?)|anti-?bot\s+verification|verification\s+required|unlock\s+(your\s+)?(reward|resources)|মানুষ\s+কিনা\s+যাচাই/i;
  const PRICE_RE = /৳\s*\d|\b\d+\s*(tk|bdt|taka|টাকা)\b|\b(tk|bdt)\s*\d|\$\s*\d|\b(usd|price|add\s+to\s+cart|buy\s+now)\b|মূল্য|দাম/i;
  /** @param p {text, hasPasswordField} */
  function gameGeneratorVerdict(p) {
    const text = String(p.text || "").slice(0, 20000);
    if (!GAME_RE.test(text)) return { level: "none", hits: [] };
    const rest = text.replace(/free\s*fire/gi, " ");
    const hits = [];
    if (GAME_CURRENCY_RE.test(rest)) hits.push("currency");
    if (GENERATOR_RE.test(rest)) hits.push("generator");
    if (LOCKER_RE.test(rest)) hits.push("locker");
    if (p.hasPasswordField) hits.push("login");
    if (!hits.includes("currency") || !hits.includes("generator") || PRICE_RE.test(rest)) return { level: "none", hits };
    return { level: hits.includes("locker") || hits.includes("login") ? "warn" : "none", hits };
  }

  // ------------------------------------------------------------------ R20 fake customer-care number
  // A page about bKash / Nagad / a bank / a telco that gives an ordinary mobile number as the
  // brand's "customer care" or "helpline". The real helplines are short codes and numbers published on
  // the brand's own site; scammers post personal numbers, then ask callers for their PIN / OTP.
  // Agent and merchant numbers are excluded, and so is the brand's own domain.
  const HELPLINE_RE = /customer\s*(care|service|support)|help\s*line|hot\s*line|call\s+cent(er|re)|complain(t)?\s+(number|line)|contact\s+number|কাস্টমার\s*(কেয়ার|কেয়ার|সার্ভিস)|হেল্পলাইন|হটলাইন|অভিযোগ/i;
  const MOBILE_RE = /(?:\+?88)?01[3-9]\d{2}[\s-]?\d{6}/g;
  /** @param p {host, path, selfText, text} */
  function fakeHelplineVerdict(p, brands, intel) {
    const host = String(p.host || "").toLowerCase();
    const self = String(p.selfText || "");
    const text = BN_DIGITS(String(p.text || "").slice(0, 20000));
    const b = brandClaims(self, brands.filter((x) => ["mfs", "bank", "telco"].includes(x.sector)))[0];
    if (!b || isOfficial(b, host) || (b.related || []).some((d) => hostMatches(host, d))) return { level: "none" };
    if (((intel && intel.paymentGateways) || []).some((d) => hostMatches(host, d))) return { level: "none" };
    if (!HELPLINE_RE.test(self) && !HELPLINE_RE.test(text.slice(0, 3000))) return { level: "none" };
    // a mobile number within 80 characters after a helpline word, and not an agent / merchant number
    const re = new RegExp("(" + HELPLINE_RE.source + ")[^\\n]{0,80}?((?:\\+?88)?01[3-9]\\d{2}[\\s-]?\\d{6})", "ig");
    let m;
    while ((m = re.exec(text))) {
      const around = text.slice(Math.max(0, m.index - 40), m.index + m[0].length + 20);
      if (/agent|এজেন্ট|merchant|মার্চেন্ট|personal|পার্সোনাল|send\s*money/i.test(around)) continue;
      return { level: "warn", brand: b, token: m[m.length - 1].replace(/[\s-]/g, "") };
    }
    return { level: "none" };
  }

  // ------------------------------------------------------------------ the page verdict
  /**
   * Every credential-theft rule from the BD phishing plan, strongest first. Gate: nothing
   * fires unless the page has a place to type a secret (or a seed-phrase box).
   *
   * @param {object} page
   *   host, protocol, titleText, fieldText, entryFields, wordFields
   *   hasCredentialField, hasPasswordField
   *   secrets      [{kind: 'password'|'pin'|'otp'|'card', context: string}] one per secret field
   *   hasPhoneField
   *   idpMarkers   ['microsoft'|'google'|'facebook'] login-form DOM of that IdP (R5)
   *   exfilHits    endpoint strings found in form actions / scripts (R4)
   *   pageText     first few thousand chars (R6/R7 patterns)
   * @returns {{level, rule, kind, brand?, reason, token?, evidence?}}
   */
  function assessPage(page, brands, intel) {
    const host = String(page.host || "").toLowerCase();
    const none = { level: "none" };
    const off = new Set((intel && intel.disabledRules) || []);   // remote kill-switch
    const on = (r) => !off.has(r);

    // R3 seed phrase / private key — any website
    const seed = secretPhraseVerdict(page);
    if (seed.level === "block" && on("R3")) return { rule: "R3", kind: "seed", ...seed };

    // R17 "official site" page on a free host: "Official Site® | Trezor Suite", "Ledger Live Login",
    // "trezor.io/start" pages on pages.dev / blogspot / gitbook with NO form. They rank in search and
    // send visitors to a fake app download or a recovery-phrase page (SentinelOne "FreeDrain", 2025;
    // 90 of 136 brand misses in the PhreshPhish run were Trezor / Ledger pages like this). A warning,
    // because the page itself asks for nothing yet. Pages WITH a form go through the stronger rules below.
    if (on("R17") && !page.hasCredentialField) {
      const fp = hostPrior(host, intel, page.path);
      const self = `${page.selfText || page.titleText || ""}`;
      if (fp.tenant >= 1 && !fp.userContent && OFFICIAL_CLAIM_RE.test(self)) {
        const b = brandClaims(self, brands).find((x) => !isOfficial(x, host) && OFFICIAL_SECTORS.has(x.sector));
        if (b) return { rule: "R17", kind: "lookalike", level: "warn", brand: b, reason: "official-claim-free-host", token: fp.platform };
      }
    }
    // R18 brand look-alike tenant on a free host, no form yet: "ledgr-iologn.pages.dev" titled "Ledger
    // Live Login", "metamask-wallet-help.webflow.io". The site NAME copies the brand (keyword, one-letter
    // typo or homoglyph), the page names that brand with an account/wallet/support word, and it sits on
    // a free platform where the real company never hosts its login. Kits open with a "Connect" or
    // "Continue" button and ask for the secret on the next screen (47 of 886 PhreshPhish holdout misses,
    // mostly wallet brands). Warn only: nothing has been asked for yet.
    if (on("R18") && !page.hasCredentialField) {
      const fp = hostPrior(host, intel, page.path);
      if ((fp.tenant >= 1 || fp.tld >= 2) && !fp.userContent) {
        const lm = brandLookalike(host, brands);
        const self = `${page.selfText || page.titleText || ""}`;
        if (lm && ["keyword", "typo", "homoglyph", "token"].includes(lm.reason) && !(lm.brand.related || []).some((d) => hostMatches(host, d)) &&
            brandClaims(self, [lm.brand]).length && LOOKALIKE_ACTION_RE.test(self)) {
          return { rule: "R18", kind: "lookalike", level: "warn", brand: lm.brand, reason: "lookalike-free-host", token: lm.token };
        }
      }
    }
    // R2 (identity): the page presents ITSELF as bKash / Nagad / another MFS (its title, heading and
    // site name are the brand plus payment words: "bKash Payment Gateway") and asks for the wallet
    // number, off the brand's own domain and off a licensed gateway. That is how fake MFS payment
    // kits start (number first, OTP and PIN on the next steps). Warn only. Not when the page shows
    // the MFS as one payment option of a merchant or betting site (its own name is in the title), and
    // not a manual "send money, then enter your number and TrxID" form (merchant proof of payment).
    // Illegal-gambling classification is a separate policy (owner decision 2026-12-27), not this rule.
    if (on("R2") && !page.hasCredentialField && page.hasPhoneField) {
      const gw = ((intel && intel.paymentGateways) || []).some((d) => hostMatches(host, d));
      const self = String(page.selfText || page.titleText || "").toLowerCase();
      const mfs = brandClaims(self, brands).filter((b) => b.sector === "mfs" && !isOfficial(b, host));
      if (!gw && mfs.length === 1 && !TRXID_RE.test(page.fieldText || "")) {
        const b = mfs[0];
        const names = [b.name, ...(b.claims || []), ...(b.keywords || [])].map((x) => x.toLowerCase());
        let rest = self;
        for (const n of names.sort((x, y) => y.length - x.length)) rest = rest.split(n).join(" ");
        rest = rest.replace(MFS_PAY_WORDS_RE, " ").replace(/[^\p{L}\p{N}]+/gu, " ").trim();
        const asksNumber = new RegExp(`(${names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})[^\n]{0,40}(account|wallet|number|no\\b)|(account|wallet)\\s*(number|no)|নম্বর|একাউন্ট|অ্যাকাউন্ট`, "i").test(page.fieldText || "");
        if (!rest && asksNumber) return { rule: "R2", kind: "lookalike", level: "warn", brand: b, reason: "mfs-identity-wrong-origin", token: host };
      }
    }
    if (!page.hasCredentialField) return none;
    if (isLocalHost(host) && !/\.localhost$/.test(host)) return none;

    const prior = hostPrior(host, intel, page.path);
    // "related" hosts are other legit companies with a similar name (firstcash.com, telecash.de):
    // a brand's name on them is not a claim either.
    const officialFor = (b) => !prior.userContent && isOfficial(b, host);
    // For name CLAIMS only (never R5): a related host is another legit company with that name
    // (firstcash.com, telecash.de), not an impersonator. SharePoint stays covered by R5.
    const notClaimFor = (b) => officialFor(b) || (b.related || []).some((d) => hostMatches(host, d) && !prior.userContent);
    const secrets = page.secrets || [];
    const kinds = new Set(secrets.map((x) => x.kind));
    const byId = Object.fromEntries(brands.map((b) => [b.id, b]));
    // A payment gateway lists every MFS/bank by design: their names are not a claim there.
    const gateway = ((intel && intel.paymentGateways) || []).some((d) => hostMatches(host, d));
    const payBrand = (b) => b.sector === "mfs" || b.sector === "bank";

    // R5 IdP login DOM (Microsoft / Google / Facebook) served from a non-IdP origin (AiTM kits)
    for (const id of page.idpMarkers || []) {
      const b = byId[id];
      if (b && !officialFor(b) && on("R5")) return { rule: "R5", kind: "lookalike", level: "block", brand: b, reason: "idp-login-clone", token: id };
    }

    // R11 look-alike hostname (keyword / typo / homoglyph), gated on the secret field
    let m = brandLookalike(host, brands);
    // a whole-label short name (dhl-track.top) counts only when the page names that brand too
    if (m && m.reason === "token" && !brandClaims(`${page.titleText || ""} \n ${page.selfText || ""} \n ${page.fieldText || ""}`, [m.brand]).length) m = null;
    if (m && m.reason === "official" && !prior.userContent) return { level: "none", brand: m.brand, reason: "official" };
    // Arrived from the brand's own official site (the bank's home page links to its internet-banking
    // domain): a phishing page cannot get the real site to link to it. Banks often run internet banking
    // on a second domain (Janata Bank: jb.com.bd -> jbone.janatabank-bd.com, blocked in the 2026-12-28
    // BD login run). Residual risk: an open redirect on the official site; the domain lists stay the fix.
    if (m && m.reason !== "official" && page.referrerHost && !prior.userContent && isOfficial(m.brand, page.referrerHost)) {
      return { level: "none", brand: m.brand, reason: "linked-from-official" };
    }
    if (m && m.reason !== "official" && on("R11")) return { rule: "R11", kind: "lookalike", level: "block", brand: m.brand, reason: m.reason, token: m.token };

    // Self-hosted webmail (Zimbra, Roundcube, Horde…) login on a free host or IPFS: every organisation
    // runs these on its own mail server, never on a static/free host, so the page is a copy. BGD e-GOV
    // CIRT's 2025 landscape: fake Zimbra logins on Weebly, government staff 44% of phishing-related IDs.
    if (on("R11") && page.hasPasswordField && prior.tenant >= 1 && !prior.userContent &&
        WEBMAIL_RE.test(`${page.titleText || ""} \n ${page.selfText || ""} \n ${page.fieldText || ""}`)) {
      return { rule: "R11", kind: "lookalike", level: "block", brand: WEBMAIL_BRAND, reason: "webmail-on-free-host", token: prior.platform };
    }

    // R2 MFS / bank secret on the wrong origin: brand named right next to a PIN/OTP/card
    // (or bank password) field. Title alone is not enough (merchant pages show MFS logos).
    for (const sec of secrets) {
      const claimed = gateway ? [] : brandClaims(sec.context, brands).filter((b) => payBrand(b) && !notClaimFor(b));
      const b = claimed.find((c) => ["pin", "otp", "card"].includes(sec.kind) || ((c.sector === "bank" || c.bank) && sec.kind === "password"));
      if (b && on("R2")) return { rule: "R2", kind: "lookalike", level: "block", brand: b, reason: "mfs-secret-wrong-origin", token: sec.kind };
    }

    const exfil = (page.exfilHits || []).length > 0;
    let claims = brandClaims(`${page.titleText || ""} \n ${page.fieldText || ""}`, brands).filter((b) => !notClaimFor(b));
    // Several MFS/banks named together = a merchant "choose how to pay" page, not one brand
    // being impersonated (phishing kits copy ONE brand). R2 above still catches a PIN/OTP
    // field labelled with a specific brand.
    if (gateway || claims.filter(payBrand).length >= 2) claims = claims.filter((b) => !payBrand(b));
    const claim = claims[0];

    // Brand claim + risky host (free platform tenant / high-risk TLD) or exfil endpoint -> block
    if (claim && on("R11") && (prior.tenant >= 2 || prior.tld >= 2 || (exfil && on("R4")))) {
      return { rule: exfil ? "R4" : "R11", kind: "lookalike", level: "block", brand: claim,
               reason: exfil ? "brand-and-exfil" : "brand-on-risky-host", token: prior.platform || host.split(".").pop() };
    }

    // R13 brand-free impersonation: the page is a copy of another site (its links, logo and
    // images point there). Not on a payment gateway or a brand's own domain (checked above).
    if (on("R13") && !gateway && !prior.userContent) {
      const im = impersonationVerdict({ ...page, exfil }, intel);
      if (im.level !== "none") {
        return { rule: "R13", kind: "lookalike", level: im.level, reason: "copied-site", token: im.target, evidence: im.hits.slice(0, 4), score: im.score };
      }
    }

    // R4 credential exfil endpoint (Telegram bot, Discord webhook, Apps Script, EmailJS…)
    if (exfil && on("R4")) return { rule: "R4", kind: "exfil", level: "warn", reason: "exfil-endpoint", evidence: page.exfilHits.slice(0, 3) };

    // R6 government look-alike outside *.gov.bd and verified non-gov.bd portals
    const govText = `${page.titleText || ""} ${page.fieldText || ""} ${page.pageText || ""}`;
    const govOfficial = /(^|\.)gov\.bd$/.test(host) || ((intel && intel.govOfficial) || []).some((d) => hostMatches(host, d));
    if (on("R6") && !govOfficial && GOV_RE.test(govText) && (kinds.has("pin") || kinds.has("otp") || kinds.has("card") || kinds.has("password"))) {
      return { rule: "R6", kind: "gov", level: "warn", reason: "gov-lookalike", token: (GOV_RE.exec(govText) || [""])[0] };
    }

    // R7 telco "free GB" page capturing phone + OTP outside the operator's domain
    const telco = brands.filter((b) => b.sector === "telco" && !officialFor(b));
    if (on("R7") && kinds.has("otp") && page.hasPhoneField && TELCO_OFFER_RE.test(govText) && brandClaims(govText, telco).length) {
      return { rule: "R7", kind: "telco", level: "warn", brand: brandClaims(govText, telco)[0], reason: "telco-free-data-otp" };
    }

    // Weakest signal (a brand named on an ordinary host): words the visitor searched for on this
    // site (echoed in the title of a search page) are not the site's claim (FP on bilibili.com search
    // with its login pop-up open). The stronger checks above still see the full text.
    let weakClaim = claim;
    if (claim && (page.searchTerms || []).length) {
      let tt = `${page.titleText || ""} \n ${page.fieldText || ""}`.toLowerCase();
      for (const q of page.searchTerms) tt = tt.split(String(q).toLowerCase()).join(" ");
      weakClaim = brandClaims(tt, brands).filter((b) => !notClaimFor(b) && claims.includes(b))[0];
    }
    // A page that names ITSELF ("Consumer Reports" on consumerreports.org, "Bladder Cancer Advocacy
    // Network" on bcan.org) is that site, and another brand on it is a payment badge, a social
    // login or a "set up in Outlook" help line (1.5% FP on PhreshPhish benign pages, 2026-12-27).
    // Phishing kits title the page after the brand they copy, not after the host they sit on.
    if (weakClaim && namesItself(host, page.selfText, weakClaim, prior)) weakClaim = null;
    if (weakClaim && on("R11")) return { rule: "R11", kind: "lookalike", level: "warn", brand: weakClaim, reason: "brand-in-title" };

    // R12 parcel-on-hold fee page asking for a card / OTP (no brand needed: kits rotate couriers)
    if (on("R12") && (kinds.has("card") || kinds.has("otp")) && PARCEL_HOLD_RE.test(govText) && FEE_RE.test(govText)) {
      return { rule: "R12", kind: "scam", level: "warn", reason: "parcel-fee", token: (PARCEL_HOLD_RE.exec(govText) || [""])[0].slice(0, 60) };
    }

    if (on("http") && page.protocol === "http:" && page.hasPasswordField && !isLocalHost(host)) {
      return { rule: "http", kind: "insecure", level: "warn", reason: "password-over-http" };
    }
    return none;
  }

  // ------------------------------------------------------------------ R8 browser-in-the-browser
  // A fake popup drawn inside the page: a "title bar" showing a real sign-in URL
  // (accounts.google.com, login.microsoftonline.com …) around a login form or iframe.
  // A real browser popup's address bar is never part of the page's DOM, so a page that
  // draws one with another site's URL over a login box is lying.
  const FAKE_URL_RE = /^\s*(?:🔒\s*)?(https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?(\/\S*)?\s*$/i;
  /**
   * @param {{host: string, fakeBars: Array<{text: string, hasLogin: boolean}>}} page
   *   fakeBars  short text / readonly-input values that look like a bare URL, with whether
   *             the same small container also holds a password field or an iframe.
   */
  function bitbVerdict(page, brands) {
    const host = String(page.host || "").toLowerCase();
    for (const bar of page.fakeBars || []) {
      if (!bar.hasLogin) continue;
      const m = FAKE_URL_RE.exec(String(bar.text || ""));
      if (!m) continue;
      const shown = m[2].toLowerCase();
      const b = brands.find((x) => isOfficial(x, shown));
      if (!b) continue;
      if (isOfficial(b, host)) continue;                       // the brand's own page
      if (registrableDomain(shown) === registrableDomain(host)) continue;
      return { level: "block", reason: "bitb-fake-popup", brand: b, token: shown };
    }
    return { level: "none" };
  }

  // ------------------------------------------------------------------ R9 scareware
  // Fake virus / "your PC is blocked, call this number" pages (tech-support scams, often
  // reached from malicious ads). Security articles quote the same words, so a BLOCK needs
  // the scam's working parts: a phone number to call + urgency, or the page trapping the
  // browser (fullscreen / keyboard lock / pointer lock).
  const SCARE_INFECT_RE = new RegExp([
    "\\b(your|this) (computer|pc|device|system|windows|mac|iphone|phone|browser) (is|has been|may be|was) (infected|hacked|compromised|blocked|locked|damaged)",
    "\\bvirus(es)? (detected|found|alert)\\b", "\\b\\d+ virus(es)?\\b",
    "\\b(trojan|spyware|malware|ransomware|adware)[^.\\n]{0,40}\\b(detected|found|infected|infection)",
    "access to this (pc|computer|device) has been blocked", "windows (defender|security|firewall) (alert|warning)",
    "\\bsecurity (alert|warning|breach)\\b[^.\\n]{0,60}\\b(infected|virus|hack|blocked)",
    "apnar (phone|mobile|computer|pc)[^.\\n]{0,30}(virus|hack|block)",
    "(ফোন|মোবাইল|কম্পিউটার)[^।\\n]{0,30}(ভাইরাস|হ্যাক)",
  ].join("|"), "i");
  const SCARE_PHONE_RE = /(call|contact|dial|toll[\s-]?free|helpline|support|কল)[^.\n]{0,50}?(\+?\d[\d\s().-]{7,}\d)/i;
  const SCARE_URGENT_RE = /do not (close|restart|shut ?down|ignore|turn off)|immediately|within \d+ (minutes|hours)|(data|files|photos|passwords|bank(ing)? (details|information))[^.\n]{0,30}(will be|may be|are being|is being) (lost|deleted|stolen|exposed)|এখনই|সাথে সাথে/i;
  const SCARE_OFFICIAL = ["microsoft.com", "apple.com", "norton.com", "mcafee.com", "avast.com", "avg.com", "google.com"];
  // services that legitimately lock the keyboard in full screen (cloud gaming, remote desktop)
  const KEYLOCK_OK = ["xbox.com", "nvidia.com", "geforcenow.com", "amazon.com", "boosteroid.com", "now.gg", "shadow.tech",
    "parsec.app", "anydesk.com", "teamviewer.com", "rustdesk.com", "splashtop.com", "vmware.com", "citrix.com", "cloud.com", "azure.com", "windows365.microsoft.com"];

  /**
   * @param {{host: string, text: string, trap?: string[]}} page
   *   text  visible text (title + body, first ~20k chars); trap: 'fullscreen'|'keyboard-lock'|'pointer-lock'
   */
  function scarewareVerdict(page) {
    const host = String(page.host || "").toLowerCase();
    if (SCARE_OFFICIAL.some((d) => hostMatches(host, d))) return { level: "none", reason: "official" };
    const t = String(page.text || "");
    const trapList = (page.trap || []).filter(Boolean);
    // Keyboard lock (Esc, Alt+Tab, Ctrl+W, Ctrl+T captured while full screen) is how scam pages make
    // the browser look frozen: no other tab, Esc does nothing, only Task Manager closes it. Ordinary
    // sites never lock the keyboard; cloud-gaming and remote-desktop services do, and are listed.
    if (trapList.includes("keyboard-lock") && !KEYLOCK_OK.some((d) => hostMatches(host, d))) {
      return { level: "block", reason: "keyboard-lock-trap", hits: ["browser trap: " + trapList.join(", ")], phone: null };
    }
    const infect = SCARE_INFECT_RE.exec(t);
    if (!infect) return { level: "none" };
    const phone = SCARE_PHONE_RE.exec(t);
    const urgent = SCARE_URGENT_RE.test(t);
    const trap = (page.trap || []).filter(Boolean);
    const hits = [infect[0]];
    if (phone) hits.push("phone number to call");
    if (urgent) hits.push("urgency");
    if (trap.length) hits.push("browser trap: " + trap.join(", "));
    if ((phone && urgent) || trap.length) return { level: "block", reason: trap.length ? "scareware-trap" : "scareware-call", hits, phone: phone ? phone[2] : null };
    if (phone || urgent) return { level: "warn", reason: "scareware-text", hits };
    return { level: "none" };
  }

  /** Back-compat wrapper (older callers / tests). */
  function credentialVerdict(page, brands, intel) {
    return assessPage({ secrets: [], ...page }, brands, intel || root.HamyraIntel || null);
  }

  /**
   * Fake CAPTCHA / fake Cloudflare check: the first screen of ClickFix, shown BEFORE any command
   * is copied. page = { host, text, realCaptchaFrame, cfChallengeScript }.
   * Real Cloudflare interstitials name the site you are on ("example.com needs to review the
   * security of your connection") and load /cdn-cgi/challenge-platform/; real widgets live in an
   * iframe from challenges.cloudflare.com / google.com/recaptcha / hcaptcha.com.
   */
  function fakeCaptchaVerdict(page) {
    const text = String(page.text || "").slice(0, 6000);
    const low = text.toLowerCase();
    const host = String(page.host || "").toLowerCase();
    const reg = registrableDomain(host);
    const m = /([a-z0-9][a-z0-9.-]*\.[a-z]{2,})\s+needs to review the security of your connection/i.exec(text);
    if (m && registrableDomain(m[1].toLowerCase()) !== reg) {
      return { level: "block", reason: "claimed-host", claimed: m[1].toLowerCase(), signals: [`"${m[1]}" ≠ ${host}`] };
    }
    if (reg === "cloudflare.com" || page.realCaptchaFrame || page.cfChallengeScript) return { level: "none" };
    const BRAND_RE = /cloudflare|turnstile|recaptcha|hcaptcha|google captcha/i;
    const ASK_RE = /i['’]?m not a robot|i am not a robot|verify (that )?you are (a )?human|verifying you are human|human verification|confirm you are human|press & hold|আমি রোবট নই|আপনি মানুষ/i;
    // A box drawn over the whole page (position fixed, covering the viewport) that asks you to prove
    // you are human, with no real widget from a CAPTCHA provider: the hacked-site ClickFix overlay.
    // Its own text is judged, so the hacked site's long article underneath doesn't hide it. A real
    // CAPTCHA always comes from its provider (iframe or script), which returns "none" above.
    const overlay = String(page.overlayText || "").slice(0, 3000);
    if (overlay.trim() && overlay.trim().length <= 1500) {
      const oAsk = ASK_RE.exec(overlay.toLowerCase());
      if (oAsk) {
        const oBrand = BRAND_RE.exec(overlay.toLowerCase());
        return { level: "block", reason: oBrand ? "captcha-overlay" : "robot-check-overlay", signals: [oBrand ? oBrand[0] : "full-page cover", oAsk[0]] };
      }
    }
    const brand = BRAND_RE.exec(low);
    const ask = ASK_RE.exec(low);
    if (!brand || !ask) return { level: "none" };
    // only challenge-sized pages: an article ABOUT captchas is long and left alone
    if (text.trim().length > 1500) return { level: "none" };
    return { level: "block", reason: "captcha-without-widget", signals: [brand[0], ask[0]] };
  }

  /**
   * Pop-up / pop-under ad tabs. Called when a page opens a new tab during a user gesture.
   *   o = { pageHost, url, kind: "link"|"control"|"none", href, opens }
   * kind = what the user actually pressed: a link (href = its target), a button-like control,
   * or nothing interactive (a video, text, a blank area, an invisible overlay).
   * Returns { block, reason }. Never blocks: same-site tabs, tabs opened from a real button
   * (sign-in / payment / share pop-ups), or a link opening its own destination.
   */
  function carriesDest(href, dest) {
    let rest = "";
    try { const x = new URL(href); rest = x.pathname + x.search + x.hash; } catch (_) { return false; }
    for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(rest); i++) { try { rest = decodeURIComponent(rest); } catch (_) { break; } }
    const re = new RegExp("(^|[/.@=&?#:])" + dest.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&") + "([/:?&#]|$)", "i");
    return re.test(rest.toLowerCase());
  }
  const WEBMAIL_RE = /\b(zimbra|roundcube|horde|squirrelmail|rainloop|snappymail|sogo|cpanel webmail|webmail)\b/i;
  const WEBMAIL_BRAND = { id: "webmail", name: "Webmail", sector: "email", domains: [] };
  // merchant proof of a manual send-money payment (TrxID) — normal in BD f-commerce
  const TRXID_RE = /\btrx\s*id\b|\btxn\s*id\b|transaction\s*(id|no|number)|ট্রানজেকশন|ট্রানজ্যাকশন|লেনদেন\s*(আইডি|নম্বর)/i;
  // words a fake MFS page puts next to the brand in its own title (all languages it uses)
  const MFS_PAY_WORDS_RE = /\b(payment|payments|pay|gateway|checkout|check out|secure|merchant|online|official|account|wallet|verify|verification|login|log in|sign in|confirm|bd|bangladesh|limited|ltd|service|services|portal|page|cash ?back|offer|bonus|reward)\b|পেমেন্ট|গেটওয়ে|একাউন্ট|অ্যাকাউন্ট|লগইন|ভেরিফাই|অফার|ক্যাশব্যাক/giu;
  function popupVerdict(o) {
    const site = (u) => {
      try {
        const x = new URL(u);
        if (x.protocol === "about:" || x.protocol === "javascript:" || x.protocol === "data:" || x.protocol === "blob:") return x.protocol;
        return registrableDomain(x.hostname);
      } catch (_) { return null; }
    };
    const page = registrableDomain(o.pageHost || "");
    const dest = site(o.url);
    if (!dest) return { block: false, reason: "unparsed" };
    const blankish = dest.endsWith(":");                    // about:blank etc., filled in by script later
    if (!blankish && dest === page) return { block: false, reason: "same-site" };
    // The tab the clicked link itself points to is never "the extra one", even as the second tab
    // (an ad script's window.open runs before the link's own tab opens).
    const own = o.kind === "link" ? site(o.href) : null;
    if (o.kind === "link" && !blankish && own && own === dest) return { block: false, reason: "link-target" };
    if (o.opens > 0) return { block: true, reason: "second-tab" };   // one press, several tabs
    if (o.kind === "control") return { block: false, reason: "button" };
    if (o.kind === "link") {
      // Outbound-link redirectors: the link goes through the site's own redirect page with the real
      // address in it (youtube.com/redirect?q=, google.com/url?q=, l.facebook.com/l.php?u=,
      // linkedin.com/redir, steamcommunity.com/linkfilter/?url=, vk.com/away.php?to=…), and the new
      // tab lands on that address. The user clicked exactly that link (FP: YouTube description links
      // to the Play Store were blocked, 2026-12-27). Only the part after the host is searched.
      if (!blankish && own && carriesDest(o.href, dest)) return { block: false, reason: "link-redirector" };
      // ...or the other way round: the script sends the click through a tracker that carries the
      // link's own address (out.reddit.com/…?url=, go.redirectingat.com?url=, track…/r?u=)
      if (!blankish && own && carriesDest(o.url, own)) return { block: false, reason: "link-tracker" };
      // A link that opens a new tab by itself (target=_blank): the user asked for a new tab. Its first
      // tab may land elsewhere through a redirector we cannot read (t.co, bit.ly, tracking links);
      // a pop-up rule cannot tell that from an ad, and blocking a real link is worse. A dangerous
      // destination is still stopped by the blocklist (DNR) whatever this says.
      if (o.newTab && o.linkOpensToo) return { block: true, reason: "extra-tab" };   // the link's own tab is coming too
      if (o.newTab) return { block: false, reason: "link-new-tab" };
      return { block: true, reason: "hijacked-link" };      // a same-tab link, and a script opened another site
    }
    return { block: true, reason: blankish ? "blank-tab" : "click-anywhere" };
  }

  // ------------------------------------------------------------------ hacked-institution redirect (P3)
  // A government / university site that sends the visitor to an unrelated site BY ITSELF (no click)
  // is the classic sign of a hacked site: injected scripts (Balada, SocGholish style) redirect
  // visitors to gambling, scam or fake-update pages. BGD e-GOV CIRT's 2025 landscape found 1,381
  // gambling/SEO links planted on trusted domains. Ordinary sites redirect by script for many good
  // reasons, so only institution domains (registration-restricted: gov / edu / ac / mil) are held.
  // Not held: another institution site, a verified BD government portal (intel.govOfficial), a
  // licensed payment gateway, an official brand domain (Microsoft / Google sign-in for university
  // SSO). The user decides: it is a warning with "go anyway", never a block.
  const INSTITUTION_RE = /(^|\.)(gov|govt|edu|ac|mil|gob|gouv|go)\.[a-z]{2}$|(^|\.)(gov|edu|mil|int)$/i;
  const isInstitution = (h) => INSTITUTION_RE.test(String(h || "").replace(/\.$/, ""));
  function autoRedirectVerdict(o, intel, brands) {
    const none = (reason) => ({ level: "none", reason });
    const from = String(o.pageHost || "").toLowerCase();
    let to = "";
    try { const u = new URL(o.url); if (!/^https?:$/.test(u.protocol)) return none("not-web"); to = u.hostname.toLowerCase(); } catch (_) { return none("unparsed"); }
    if (!isInstitution(from)) return none("not-institution");
    if (registrableDomain(from) === registrableDomain(to)) return none("same-site");
    if (isInstitution(to)) return none("institution");
    intel = intel || {};
    const known = [...(intel.govOfficial || []), ...(intel.paymentGateways || [])];
    if (known.some((d) => hostMatches(to, d))) return none("known-portal");
    if ((brands || []).some((b) => isOfficial(b, to))) return none("official-brand");
    return { level: "warn", rule: "P3", kind: "redirect", reason: "institution-auto-redirect", token: to, from };
  }

  // ------------------------------------------------------------------ wallet drainer (R16)
  // A drainer page never needs your seed phrase: it asks your OWN wallet for one signature or
  // transaction that hands control of your tokens to the attacker. The wallet shows it, but as
  // hex or a long typed-data blob most people can't read. We decode the few shapes drainer kits
  // use and explain them in plain words BEFORE the wallet pops up:
  //   blind     eth_sign: signs a raw hash, can authorise anything. Always asked.
  //   listing   Seaport order that gives your NFTs/tokens away for ~nothing. Always asked.
  //   permit    EIP-2612 Permit / Permit2 signature: spend your tokens with no further prompt.
  //   approveAll setApprovalForAll(operator, true): every NFT in a collection.
  //   approveMax approve / increaseAllowance with an unlimited amount.
  // The last three are also how real DeFi works, so on well-known dApps (intel.dapps) and on
  // sites the user trusts they pass silently. Elsewhere the user is asked, and decides.
  const UNLIMITED = 2n ** 128n;
  const SEL = { approve: "0x095ea7b3", increaseAllowance: "0x39509351", setApprovalForAll: "0xa22cb465" };
  const PERMIT_TYPES = /^(permit|permitsingle|permitbatch|permittransferfrom|permitbatchtransferfrom|permitwitnesstransferfrom|permitbatchwitnesstransferfrom)$/i;

  function big(v) {
    try {
      if (typeof v === "number") return BigInt(Math.trunc(v));
      if (typeof v === "string" && /^(0x[0-9a-f]+|\d+)$/i.test(v.trim())) return BigInt(v.trim());
    } catch (_) { /* not a number */ }
    return null;
  }
  const word = (data, i) => data.slice(10 + i * 64, 10 + (i + 1) * 64);
  const wordAddr = (w) => (w && w.length === 64 ? "0x" + w.slice(24) : "");
  const wordBig = (w) => (w && /^[0-9a-f]{64}$/i.test(w) ? BigInt("0x" + w) : null);

  function decodeCall(tx) {
    const data = String((tx && (tx.data || tx.input)) || "").toLowerCase();
    if (!/^0x[0-9a-f]{8}/.test(data)) return null;
    const sel = data.slice(0, 10);
    if (sel === SEL.setApprovalForAll) {
      const on = wordBig(word(data, 1));
      return on && on !== 0n ? { reason: "approveAll", spender: wordAddr(word(data, 0)), token: tx.to || "" } : null;
    }
    if (sel === SEL.approve || sel === SEL.increaseAllowance) {
      const amt = wordBig(word(data, 1));
      return amt !== null && amt >= UNLIMITED ? { reason: "approveMax", spender: wordAddr(word(data, 0)), token: tx.to || "", amount: "unlimited" } : null;
    }
    return null;
  }

  function typedData(params) {
    for (const p of params || []) {
      let o = p;
      if (typeof p === "string" && p.trim().startsWith("{")) { try { o = JSON.parse(p); } catch (_) { o = null; } }
      if (o && typeof o === "object" && !Array.isArray(o) && (o.primaryType || o.message)) return o;
    }
    return null;
  }

  function decodeTyped(td) {
    const type = String(td.primaryType || "");
    const m = td.message || {};
    if (PERMIT_TYPES.test(type)) {
      const details = m.details || (Array.isArray(m.permitted) ? m.permitted[0] : m.permitted) || {};
      const amt = big(m.value !== undefined ? m.value : details.amount);
      return { reason: "permit", spender: String(m.spender || ""), token: String(details.token || (td.domain && td.domain.verifyingContract) || ""),
               amount: amt === null || amt >= UNLIMITED ? "unlimited" : "limited" };
    }
    // Seaport OrderComponents: the offerer gets (almost) nothing back for what they offer.
    if (/^ordercomponents$/i.test(type) && Array.isArray(m.offer) && m.offer.length) {
      const offerer = String(m.offerer || "").toLowerCase();
      let back = 0n;
      for (const c of Array.isArray(m.consideration) ? m.consideration : []) {
        if (String(c.recipient || "").toLowerCase() === offerer) back += big(c.startAmount) || 0n;
      }
      // 0.0001 ETH in wei: a real listing pays the seller far more than this
      if (back <= 100000000000000n) return { reason: "listing", spender: "", token: "" };
    }
    return null;
  }

  /**
   * @param {{method:string, params:any[], host?:string, dapps?:string[], trusted?:boolean}} o
   * @returns {null | {level:'block'|'warn', reason:string, spender?:string, token?:string, amount?:string}}
   */
  function walletVerdict(o) {
    const method = String((o && o.method) || "");
    const params = Array.isArray(o && o.params) ? o.params : [];
    let v = null;
    if (method === "eth_sign") v = { reason: "blind" };
    else if (/^eth_signTypedData(_v[34])?$/.test(method)) { const td = typedData(params); v = td && decodeTyped(td); }
    else if (method === "eth_sendTransaction") v = decodeCall(params[0]);
    else if (method === "wallet_sendCalls") {
      for (const c of (params[0] && Array.isArray(params[0].calls) ? params[0].calls : [])) { v = decodeCall(c); if (v) break; }
    }
    if (!v) return null;
    const always = v.reason === "blind" || v.reason === "listing";
    if (!always) {
      if (o.trusted) return null;
      const site = registrableDomain(String(o.host || "").toLowerCase());
      if ((o.dapps || []).includes(site)) return null;
    }
    return { level: always ? "block" : "warn", ...v };
  }

  /**
   * A name on the bundled CT list (src/shared/ct-recent.js): it carries a brand keyword and first
   * appeared in public certificate logs recently. Stand-in for "domain age" without a per-site
   * WHOIS lookup. Warning only, and only for maxDays after the first sighting.
   * @returns {null | {rule, kind, level:'warn', brand, reason:'new-lookalike-cert', token: days}}
   */
  function ctRecentVerdict(host, ct, brands, nowMs, maxDays = 30) {
    if (!ct || !ct.hosts || !host) return null;
    host = String(host).toLowerCase();
    const e = ct.hosts[host] || (host.startsWith("www.") ? ct.hosts[host.slice(4)] : null);
    if (!Array.isArray(e)) return null;
    const brand = (brands || []).find((b) => b.id === e[0]);
    const seen = Date.parse(e[1] + "T00:00:00Z");
    if (!brand || !Number.isFinite(seen) || isOfficial(brand, host)) return null;
    const days = Math.floor((nowMs - seen) / 86400000);
    if (days < 0 || days > maxDays) return null;
    return { rule: "R11", kind: "lookalike", level: "warn", brand, reason: "new-lookalike-cert", token: days };
  }

  const api = {
    walletVerdict,
    scoreCommand, scoreLure, clickfixVerdict, consentFixVerdict,
    registrableDomain, punyDecode, unicodeHost, skeleton, editDistance,
    brandLookalike, brandClaims, isSocialLoginText, SOCIAL_IDP, phishingVerdict, impersonationVerdict, investmentScamVerdict, fakeShopVerdict, gameGeneratorVerdict, fakeHelplineVerdict,
    secretPhraseVerdict, scarewareVerdict, bitbVerdict, popupVerdict, autoRedirectVerdict, isInstitution, fakeCaptchaVerdict, isFreeHost, isLocalHost, hostPrior, assessPage, credentialVerdict, isOfficial, ctRecentVerdict,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HamyraDetect = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
