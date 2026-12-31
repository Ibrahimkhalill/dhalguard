/* DhalGuard — "Is this message a scam?" check for a pasted or selected SMS / WhatsApp / Messenger /
 * e-mail text. Pure and fully on the device: no server, no AI, nothing is sent anywhere.
 * Used by the extension (popup, right-click "Check with DhalGuard") and by the website's /check page.
 *
 * It looks for the tricks Bangladeshi scam messages use, in Bangla, Banglish and English:
 * asking for a PIN / OTP / code, "your account will be blocked", "money sent by mistake",
 * prizes, fees, job / task offers, fake government benefits, family emergencies, investment
 * promises, remote-control apps, fake helpline numbers, and links that imitate a brand.
 * Each trick adds weight; the result is "likely scam", "suspicious" or "no common scam signs".
 * It never says a message is safe: a careful new scam can have none of these signs.
 *
 * Dependencies (globals in the browser, require() in Node): HamyraDetect (brand look-alike,
 * registrable domain), HamyraBrands, HamyraIntel. The dangerous-site list lookup is optional
 * and asynchronous (the extension passes `listed`, the hosts found in its bundled list).
 */
(function (root) {
  "use strict";
  const D = root.HamyraDetect || (typeof require === "function" ? require("./detect.js") : null);
  const BR = root.HamyraBrands || (typeof require === "function" ? require("./brands.js") : null);
  const IN = root.HamyraIntel || (typeof require === "function" ? require("./intel.js") : null);

  // ---------------------------------------------------------------- normalising
  const BN_DIGIT = /[০-৯]/g;
  function normalize(text) {
    return String(text || "")
      .normalize("NFC")
      .replace(/[\u200b-\u200d\u2060\ufeff\u00ad]/g, "")
      .replace(BN_DIGIT, (c) => String(c.charCodeAt(0) - 0x09e6))
      .replace(/[“”«»]/g, '"').replace(/[‘’]/g, "'")
      .slice(0, 5000);
  }

  // ---------------------------------------------------------------- extraction
  const URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'()]+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,12})(?:\/[^\s<>"'()]*)?/gi;
  const MOBILE_RE = /(?:\+?88)?01[3-9]\d{2}[\s-]?\d{6}/g;
  const NOT_TLD = new Set(["tk", "pm", "am", "ml", "mg", "kg", "km", "jpg", "png", "pdf", "docx", "txt", "exe", "apk", "zip"]);

  function hostOf(u) {
    try {
      const url = new URL(/^https?:\/\//i.test(u) ? u : "http://" + u);
      return url.hostname.toLowerCase().replace(/\.$/, "");
    } catch { return ""; }
  }

  function extractLinks(t) {
    const out = [];
    const seen = new Set();
    for (const m of t.matchAll(URL_RE)) {
      let raw = m[0].replace(/[.,;:!?)\]]+$/, "");
      const before = t.slice(Math.max(0, m.index - 1), m.index);
      if (before === "@") continue;                                   // e-mail address
      if (/^\d+(\.\d+)+$/.test(raw)) continue;                         // "500.00", versions
      const host = hostOf(raw);
      if (!host || !host.includes(".")) continue;
      const tld = host.split(".").pop();
      if (!/^https?:\/\/|^www\./i.test(raw) && (NOT_TLD.has(tld) || /^\d+$/.test(tld))) continue;
      if (seen.has(raw)) continue;
      seen.add(raw);
      out.push({ raw, host, apk: /\.apk(\b|$)/i.test(raw), ip: /^\d{1,3}(\.\d{1,3}){3}$/.test(host), http: /^http:\/\//i.test(raw) });
    }
    return out.slice(0, 20);
  }

  function extractPhones(t) {
    const out = new Set();
    for (const m of t.matchAll(MOBILE_RE)) out.add(m[0].replace(/[\s-]/g, "").replace(/^\+?88/, ""));
    return [...out].slice(0, 20);
  }

  // ---------------------------------------------------------------- phrase rules
  // Each rule: id, weight, re (tested on the normalised, lower-cased text). Bangla, Banglish, English.
  // Weights were set on test/fixtures/messages.js (scam, suspicious and real messages); never on new data.
  const SECRET = "(?:pin|পিন|otp|ও\\s?টি\\s?পি|ওটিপি|verification\\s+code|ভেরিফিকেশন\\s+কোড|code|কোড|পাসওয়ার্ড|password|গোপন\\s+(?:নম্বর|নাম্বার|কোড)|secret\\s+code|6[\\s-]?digit|৬\\s?ডিজিট|ছয়\\s+সংখ্যা)";
  const SUFFIX = "(?:\\s*(?:number|nambar|no\\.?|ta|ti|টা|টি|নম্বর|নাম্বার))*";
  const NB = "(?![a-z\\u0980-\\u09ff])";             // word end that also works after Bangla letters
  const VERB = "(?:din|den|dao|diyen|dien|bolun|bolen|bolo|pathan|pathao|pathiye\\s+din|share\\s+koren|share\\s+korun|janan|reply\\s+(?:din|korun|koren)|দিন|দেন|দাও|দিয়েন|বলুন|বলেন|বলো|পাঠান|পাঠাও|পাঠিয়ে\\s+দিন|শেয়ার\\s+করুন|শেয়ার\\s+করেন|জানান|রিপ্লাই\\s+(?:দিন|করুন))";
  const TELL = "(?:জানান|বলুন|বলেন|পাঠান|শেয়ার\\s+করুন|রিপ্লাই\\s+(?:দিন|করুন)|bolun|bolen|janan|pathan)";   // no "দিন": "অর্ডার দিন"
  const TO_ME = "(?:amake|amare|আমাকে|আমারে|[^\\s.।]*অফিসারকে|এই\\s+(?:নম্বরে|নাম্বারে)|ei\\s+(?:number|nambar)\\s*e|officer\\s*ke)";
  // A request to send / tell a secret, for one family of secret words (S).
  const secretRe = (S) => new RegExp([
        // English: "send / share / tell me the OTP", "send your NID and the OTP", "reply with the code"
        "\\b(?:(?:send|share|tell|give|provide|forward|reply\\s+with)\\s+(?:me\\s+|us\\s+|it\\s+|back\\s+)?|(?:text|whatsapp|sms)\\s+(?:me|us)\\s+)(?:[\\w']+\\s+){0,4}?(?:\\d[\\s-]?digit\\s+)?" + S + "(?![a-z])",
        // Banglish / Bangla: "pin ta din", "otp code ta bolen", "ওটিপি নম্বরটি বলুন", "কোডটি রিপ্লাই করুন"
        S + SUFFIX + "\\s*(?:amake|amare|আমাকে|আমারে)?\\s*" + VERB + NB,
        // "কোডটি সমাজসেবা অফিসারকে জানান", "code jabe, oita amake bolen"
        S + "[^.।!?\\n]{0,40}?" + TO_ME + "\\s*" + VERB + NB,
        S + "(?:টি|টা)?[^.।!?\\n]{0,25}?" + TELL + NB,
        // "ওটিপি না দিলে একাউন্ট বন্ধ", "PIN diye login korun", "enter your PIN on the link"
        S + SUFFIX + "\\s*(?:না|na)\\s*(?:দিলে|dile|দেন\\s+তাহলে)",
        "(?:pin|পিন|password|পাসওয়ার্ড)\\s*(?:diye|দিয়ে)\\s*(?:login|লগইন|log\\s+in)",
        "enter\\s+(?:your\\s+)?(?:bkash\\s+|nagad\\s+|card\\s+)?(?:pin|password|otp)\\s+(?:on|at|here|in)",
      ].join("|"), "i");
  // plain "code" is also a promo code, a Wi-Fi code, homework...: it counts only next to phone / account words
  const SECRET_STRONG = SECRET.replace("|code|কোড|", "|");
  const CODE = "(?:code|কোড)";
  const CODE_CTX = /phone|mobile|sms|message|number|nambar|নম্বর|নাম্বার|ফোন|মোবাইল|receiv|got\b|came|আসা|এসেছে|গেছে|gese|geche|jabe|যাবে|digit|ডিজিট|সংখ্যা|verif|ভেরিফ|account|একাউন্ট|অ্যাকাউন্ট|whats\s?app|facebook|ফেসবুক|bkash|nagad|বিকাশ|নগদ|login|লগইন|reset|refund|টাকা|taka/i;
  const RULES = [
    { id: "secret_request", weight: 6, negatable: true, re: secretRe(SECRET_STRONG) },
    { id: "secret_request", weight: 6, negatable: true, re: secretRe(CODE), ctx: CODE_CTX },
    { id: "share_notice", weight: -3,
      re: /do\s*n[o']?t\s+share|never\s+share|not\s+share|will\s+never\s+ask|never\s+asks?\s+(?:for|you)|keep\s+(it|this)\s+(secret|confidential)|কাউকে\s+(?:দিবেন|দেবেন|বলবেন|জানাবেন|শেয়ার\s+করবেন)\s+না|শেয়ার\s+করবেন\s+না|কখনো(?:ই)?\s+(?:কাউকে\s+)?(?:দিবেন|দেবেন|শেয়ার)|কখনো(?:ই)?\s+[^।.\n]{0,30}চায়\s+না|kauke\s+(?:diben|deben|share\s+korben)\s+na/i },
    { id: "account_threat", weight: 2,
      re: /(?:account|acount|একাউন্ট|অ্যাকাউন্ট|হিসাব|sim|সিম|wallet|ওয়ালেট|page|পেজ|আইডি)[^.\n]{0,40}(?:block|blocked|suspend|suspended|close|closed|band|bondho|বন্ধ|ব্লক|স্থগিত|deactivat|disable|নিষ্ক্রিয়|লক|lock)|(?:বন্ধ|ব্লক|block|bondho|disabled|suspended)\s*(?:hoye\s*jabe|হয়ে\s*যাবে|kora\s*hobe|করা\s*হবে|will\s+be)|will\s+be\s+(?:blocked|suspended|disabled|closed|deactivated)/i },
    { id: "verify_update", weight: 1,
      re: /\b(?:verify|re-?verify|update|reactivat|confirm)\s+(?:your\s+)?(?:account|kyc|nid|details|information|info)|\bverify\s+(?:here|now|within|today)|(?:kyc|nid|এনআইডি|তথ্য|কেওয়াইসি)\s*(?:হালনাগাদ|আপডেট|update|verify|ভেরিফাই)|due\s+to\s+kyc|kyc\s+(?:update|verification|pending|incomplete)|কেওয়াইসি|(?:account|acount|একাউন্ট|অ্যাকাউন্ট)\s*(?:update|verify|আপডেট|ভেরিফাই|হালনাগাদ)|ভেরিফাই\s+(?:করুন|না\s+করলে)|যাচাই\s+(?:করুন|না\s+করলে)|সিকিউরিটি\s+চেক|security\s+check|(?:পাসওয়ার্ড|password)\s*(?:রিসেট|reset|পরিবর্তন|change)\s*(?:করুন|korun|now|here|immediately)/i },
    { id: "mistaken_money", weight: 3,
      re: /(?:bhul|vul|ভুল)\s*(?:kore|কোরে|করে)[^.\n]{0,40}(?:taka|টাকা|tk|পাঠ|path|chole|চলে|send|gese|গেছে)|(?:bhule|ভুলে)[^.\n]{0,40}(?:taka|টাকা|tk|bkash|nagad|বিকাশ|নগদ)|(?:sent|send|transferred)\b[^.\n]{0,40}\bby\s+mistake|(?:ferot|ফেরত)\s*(?:din|দিন|den|দেন|pathan|পাঠান|dao)|please\s+return\s+(?:it|the\s+money)/i },
    { id: "prize", weight: 2,
      re: /\b(?:congratulations|you\s+(?:have\s+)?won|winner|lottery|lucky\s+draw|jackpot|prize|reward|gift\s+(?:card|box|parcel)|cash\s?back|bonus|claim\s+(?:now|your))\b|free\s+\d+\s*gb|অভিনন্দন|পুরস্কার|লটারি|জিতেছেন|জিতেছে|বিজয়ী|উপহার|গিফট|ক্যাশব্যাক|বোনাস|লাকি\s*ড্র|jitechen|jitesen|puroskar|lottery\s*te/i },
    { id: "fee_request", weight: 3,
      re: /(?:registration|processing|activation|file|unlock|insurance|customs|clearance|lmia|visa|withdraw(?:al)?|verification|release|transfer)\s+(?:fee|charge|cost)|(?:fee|ফি|চার্জ|charge)\s*(?:hisebe|হিসেবে|বাবদ|pathan|পাঠান|din|দিন|জমা)|(?:রেজিস্ট্রেশন|রেজিষ্ট্রেশন|প্রসেসিং|অ্যাক্টিভেশন|এক্টিভেশন|ফাইল|অগ্রিম|কাস্টমস|ইন্স্যুরেন্স)\s*(?:ফি|চার্জ|খরচ)|অগ্রিম\s*\d|\d[\d,]*\s*(?:taka|tk)\s+advance|advance\s+(?:\d|payment)|(?:send\s+money|সেন্ড\s+মানি|cash\s?in|ক্যাশ\s+ইন)\s*(?:koren|করুন|korun|din|দিন)?\s*(?:ei|এই|this)?\s*(?:number|নম্বর|নাম্বার)/i },
    { id: "job_task", weight: 2,
      re: /part[\s-]?time|পার্ট[\s-]?টাইম|ghore\s+bose|ঘরে\s+বসে|বাসায়\s+বসে|(?:work|earn|income|job)[^.\n]{0,30}from\s+home|daily\s+(?:income|earn|payment)|দৈনিক\s*(?:আয়|ইনকাম)|(?:like|subscribe|review|rating)\s*(?:kore|করে|and|&)\s*(?:subscribe\s+kore\s+)?(?:income|earn|আয়|ইনকাম|taka)|online\s+(?:job|income)|অনলাইনে?\s*(?:আয়|ইনকাম|জব|চাকরি)|task\s+(?:complete|job)|simple\s+task|commission\s+per\s+task|(?:income|ইনকাম|আয়)\s*(?:koren|করুন|korun)\s*(?:\d|daily|প্রতিদিন)/i },
    { id: "easy_income", weight: 1,
      re: /\b(?:earn|income)\s+(?:of\s+)?(?:\$|৳|tk\.?\s*|taka\s*)?\d|\d[\d,]*\+?\s*(?:taka|tk|টাকা)?\s*(?:income|ইনকাম|আয়)|(?:daily|protidin|প্রতিদিন|দৈনিক|per\s+day)\s*(?:\$|৳)?\s*\d[\d,]*\s*(?:-\s*\d[\d,]*\s*)?(?:taka|tk|টাকা|\$)?\s*(?:income|ইনকাম|আয়)|\bcommission\b|কমিশন|no\s+investment|বিনিয়োগ\s+ছাড়া/i },
    { id: "loan_offer", weight: 1,
      re: /(?:instant|easy|quick|without\s+documents?)\s+loan|loan\s+(?:approved|ready)|লোন\s*(?:নিন|পাবেন|অনুমোদিত)|ঋণ\s*(?:নিন|পাবেন)|kono\s+(?:document|kagoj)\s+chara|(?:loan|লোন|ঋণ|\brin\b)[^.\n]{0,60}(?:জামানত\s*ছাড়া|without\s+collateral|\d+\s*মিনিটে|in\s+\d+\s+minutes|processing|insurance)|(?:জামানত\s*ছাড়া|bangladesh\s+bank|world\s+bank|\bimf\b|বাংলাদেশ\s+ব্যাংক)[^.\n]{0,60}(?:loan|লোন|ঋণ|\brin\b)/i },
    { id: "loan_threat", weight: 6,
      re: /(?:contact\s*list|কন্টাক্ট\s*লিস্ট|কন্টাক্টে|contacts?\s+e|সবাইকে|sobaike|everyone\s+in\s+your\s+contacts)[^.\n]{0,60}(?:chobi|ছবি|photo|picture|video|ভিডিও|viral|ভাইরাল|publish|pathano\s+hobe|পাঠানো\s+হবে)|(?:chobi|ছবি|photos?)[^.\n]{0,40}(?:viral|ভাইরাল|publish|ফাঁস)/i },
    { id: "gov_benefit", weight: 2,
      re: /(?:ভাতা|উপবৃত্তি|শিক্ষাবৃত্তি|অনুদান|ত্রাণ|সরকারি\s+(?:সহায়তা|টাকা|অনুদান)|প্রধানমন্ত্রীর\s+উপহার|প্রণোদনা|allowance|stipend|scholarship|upobritti|vata\b|bhata\b|relief\s+fund|government\s+(?:grant|aid|support|subsidy))/i },
    { id: "official_fine", weight: 2,
      re: /^(?=[\s\S]*(?:\bbrta\b|বিআরটিএ|traffic|ট্রাফিক|speed\s+limit|গতিসীমা|police|পুলিশ|\btoll\b|টোল))(?=[\s\S]*(?:\bfine\b|জরিমানা|penalty|unpaid|বকেয়া))/i },
    { id: "nid_fix", weight: 2,
      re: /^(?=[\s\S]*(?:\bnid\b|এনআইডি|জাতীয়\s+পরিচয়পত্র|voter|ভোটার))(?=[\s\S]*(?:sonshodhon|সংশোধন|correction|\bbhul\b|ভুল|tottho\s+bhul))/i },
    { id: "delivery_problem", weight: 2,
      re: /^(?=[\s\S]*(?:parcel|package|shipment|courier|delivery|delivered|পার্সেল|ডেলিভারি|কুরিয়ার|প্যাকেজ))(?=[\s\S]*(?:could\s*n[o']?t\s+be\s+delivered|failed\s+delivery|incomplete\s+address|update\s+(?:your\s+)?address|address\s+update|on\s+hold|\bhold\b|customs|pending|re-?delivery|ঠিকানা\s*(?:আপডেট|ভুল|অসম্পূর্ণ)|আটকে|হোল্ড|return\s+hobe|ফেরত\s+যাবে))/i },
    { id: "delivery_fee", weight: 1,
      re: /(?:re-?delivery|redelivery|delivery|customs|shipping|ডেলিভারি|কাস্টমস|শিপিং)\s*(?:fee|charge|চার্জ|ফি)/i },
    { id: "urgency", weight: 1,
      re: /\b(?:urgent|immediately|right\s+now|within\s+\d+\s*(?:hours?|minutes?|hrs?)|today\s+only|last\s+chance|asap|legal\s+action)\b|এখনই|জরুরি|অবিলম্বে|দ্রুত|আইনি\s+ব্যবস্থা|\d+\s*(?:ঘণ্টার|ঘন্টার|মিনিটের)\s*মধ্যে|ajker\s+modhye|ekhoni|joruri|taratari/i },
    { id: "family_emergency", weight: 3,
      re: /ami\s+(?:khub\s+)?bipode|আমি\s+(?:খুব\s+)?বিপদে|jhamela(?:y|i|te)?\s+(?:porsi|porechi|achi)|ঝামেলায়\s+(?:পড়েছি|আছি)|accident\s+hoyeche|এক্সিডেন্ট|দুর্ঘটনা|hospital\s*e\s*(?:achi|aachi)|হাসপাতালে\s+আছি|(?:i'?m|i\s+am)\s+in\s+(?:the\s+)?hospital|(?:had|after)\s+an?\s+accident|(?:i'?m|i\s+am)\s+in\s+trouble|police\s+dhoreche|পুলিশ\s+ধরেছে|আটক\s+করা\s+হয়েছে|গ্রেপ্তার|মাদকসহ|(?:been|was)\s+arrested/i },
    { id: "new_number", weight: 1,
      re: /(?:this\s+is\s+my\s+new\s+number|my\s+new\s+number|এটা\s+আমার\s+নতুন\s+(?:নম্বর|নাম্বার)|eta\s+amar\s+notun\s+(?:number|nambar)|notun\s+number|phone\s+(?:ta\s+)?(?:noshto|harai|hariye)|ফোন\s+(?:হারিয়ে|নষ্ট))/i },
    { id: "secrecy", weight: 2,
      re: /কাউকে\s+(?:বলো|বলবে|বলিস|জানাবে|জানাস)\s+না|kauke\s+(?:bolo|bolba|bolis|janaba|janabe)\s+na|don'?t\s+tell\s+(?:anyone|anybody|mom|dad|ammu|abbu)|don'?t\s+call|call\s+(?:dio|diyo|dis)\s+na|ফোন\s+(?:দিও|দিয়ো|করো)\s+না|keep\s+(?:this|it)\s+between\s+us/i },
    { id: "invest_crypto", weight: 2,
      re: /\b(?:usdt|binance|crypto|bitcoin|forex|trading\s+signal|invest\s+(?:\d|now|only|just|with\s+us))\b|ক্রিপ্টো|বিনিয়োগ\s+করুন|ডিপোজিট\s+করুন|deposit\s+(?:korun|koren)/i },
    { id: "high_return", weight: 3,
      re: /\d+(?:\.\d+)?\s*%\s*(?:daily\s+)?(?:profit|return|লাভ|প্রফিট|munafa|লভ্যাংশ)|(?:daily|protidin|প্রতিদিন|দৈনিক)\s*\d+(?:\.\d+)?\s*%\s*(?:profit|return|লাভ|প্রফিট|income|আয়)|(?:টাকা|taka|money)\s*(?:ডাবল|double|দ্বিগুণ)|দ্বিগুণ|double\s+your|guaranteed\s+(?:profit|return|income)|profit\s+guaranteed|গ্যারান্টি(?:ড)?\s*(?:লাভ|প্রফিট)|\b0\s*risk|zero\s+risk|ঝুঁকি\s*(?:ছাড়া|নেই)|vip\s+(?:group|signal)/i },
    { id: "remote_app", weight: 3,
      re: /\b(?:any\s?desk|teamviewer|team\s+viewer|quick\s?support|rustdesk|airdroid|screen\s+share)\b|অ্যানিডেস্ক|এনি\s?ডেস্ক|টিম\s?ভিউয়ার/i },
    { id: "chat_move", weight: 1,
      re: /(?:telegram|টেলিগ্রাম|whats\s?app|হোয়াটসঅ্যাপ|\bimo\b|ইমো)\s*(?:e|এ|-এ|ে|তে|te)?\s*(?:join|message|knock|contact|যোগাযোগ|নক|জয়েন|যোগ\s+দিন|mesage|massage|jogajog|korun|koren|করুন)|t\.me\/|wa\.me\//i },
    { id: "visa_abroad", weight: 2,
      re: /\bvisa\b|ভিসা|work\s+permit|ওয়ার্ক\s+পারমিট|(?:job\s+)?offer\s+letter|\blmia\b|বিদেশে\s+চাকরি/i },
    { id: "tourist_visa_job", weight: 2,
      re: /tourist\s+visa[^.\n]{0,60}(?:kaj|job|work|কাজ|চাকরি)|ট্যুরিস্ট\s+ভিসা[^।\n]{0,60}(?:কাজ|চাকরি)/i },
    { id: "account_takeover", weight: 6,
      re: /(?:sent|send|texted)\s+(?:you\s+)?(?:a|the|my)?\s*(?:\d[\s-]?digit\s+)?(?:code|otp|verification\s+code)\s+(?:to\s+(?:you|your\s+(?:number|phone))\s+)?(?:by\s+mistake|accidentally|wrongly|by\s+accident)|(?:accidentally|by\s+mistake|mistakenly|wrongly)\s+sent\s+(?:you\s+)?(?:my\s+|a\s+|the\s+)?(?:[\w-]+\s+){0,2}(?:code|otp)|(?:code|otp)[^.?!\n]{0,60}(?:send|forward|share|give)\s+(?:it|that|this)\s+(?:back\s+)?to\s+me|(?:sent|send|gese|geche|chole\s+gese|চলে\s+গেছে|গেছে)\s*(?:a|the)?\s*(?:code|কোড|otp)\s*(?:to\s+your\s+(?:number|phone)|by\s+mistake|apnar\s+number\s*e|আপনার\s+নম্বরে|ভুলে)|(?:code|কোড)\s*(?:ta|টা)?\s*(?:apnar|আপনার|tomar|তোমার)\s*(?:number|নম্বর|নাম্বার|phone|ফোন)\s*(?:e|এ|ে)?\s*(?:gese|geche|গেছে|চলে\s+গেছে)|(?:কোড|code)\s*(?:গেছে|gese|geche|চলে\s+গেছে)\s*(?:ভুল\s*করে|bhul\s*kore|ভুলে|by\s+mistake)/i },
  ];

  // a brand's helpline given as an ordinary mobile number: strict words → certainly fake; "call us" → suspicious
  const HELPLINE_STRICT = /customer\s*(?:care|service|support)|help\s*line|hot\s*line|call\s+cent(?:er|re)|head\s*office|কাস্টমার\s*(?:কেয়ার|কেয়ার|সার্ভিস)|হেল্পলাইন|হটলাইন|হেড\s*অফিস|প্রধান\s+কার্যালয়/i;
  const HELPLINE_LOOSE = /অভিযোগ|call\s+(?:korun|koren|din|us)|কল\s+(?:করুন|দিন)|whats\s?app\s+(?:korun|koren)/i;
  const INSTALL_RE = /install|ইনস্টল|download|ডাউনলোড|নামান|namaan|namiye|open\s+koren/i;
  const AGENT_OTP_RE = /delivery\s*(?:agent|man|hero|person|rider)|\brider\b|ডেলিভারি\s*(?:ম্যান|এজেন্ট)|ডেলিভারিম্যান/i;
  const MONEY_SEND_RE = /(?:taka|tk|টাকা|money|৳)[^.\n]{0,40}(?:pathao|pathan|পাঠাও|পাঠান|পাঠিয়ে|\bsend\b|bkash\s+koro|বিকাশ\s+করো|\bdao\b|দাও)|(?:\bsend\b|পাঠাও|pathao|পাঠান)[^.\n]{0,30}(?:taka|tk|টাকা|money|bkash|nagad|বিকাশ|নগদ)/i;
  const FOREIGN_RE = /\+(?!88)\d[\d\s-]{7,14}\d/;
  const RECEIPT_RE = /trx\s*id|txn\s*id|transaction\s+id/i;

  // "Do not share this code", "bKash will never ask you to send your PIN": the request words are
  // there, but negated. "If you do not send the OTP..." is a threat, not a negation.
  const NEG_BEFORE = /(?<!\bif\s(?:you\s)?(?:do\s*)?)(?:do\s*n[o']?t|don't|never|(?<![a-z])not|no\s+one|kokhono|কখনো(?:ই)?|কাউকে)(?![a-z])[^.!?।\n]{0,25}$/i;
  function matchNotNegated(re, text) {
    const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    for (const m of text.matchAll(g)) {
      if (!NEG_BEFORE.test(text.slice(Math.max(0, m.index - 40), m.index))) return true;
    }
    return false;
  }

  // Brand names as people write them in Bangla script; "নগদ" (cash) only next to account words.
  const BN_BRANDS = [
    [/বিকাশ/, "bkash"], [/নগদ\s*(?:একাউন্ট|অ্যাকাউন্ট|অ্যাপ|অ্যাপস|নম্বর|নাম্বার|থেকে|এ\s+টাকা|ওয়ালেট)|নগদে/, "nagad"], [/রকেট/, "rocket"],
    [/উপায়/, "upay"], [/গ্রামীণফোন|জিপি\b/, "gp"], [/বাংলালিংক/, "banglalink"], [/রবি\s*(?:সিম|অফার|নম্বর)/, "robi"],
    [/ডাচ[\s-]*বাংলা/, "dbbl"], [/ফেসবুক/, "facebook"], [/হোয়াটসঅ্যাপ/, "whatsapp"], [/দারাজ/, "daraz"],
  ];
  function bnBrands(low, brands) {
    const out = [];
    for (const [re, id] of BN_BRANDS) if (re.test(low)) { const b = brands.find((x) => x.id === id || (x.keywords || []).includes(id)); if (b) out.push(b); }
    return out;
  }

  // ---------------------------------------------------------------- the check
  /**
   * @param {string} text  the message
   * @param {{brands?:Array, intel?:object, listed?:string[]}} [opt]
   * @returns {{level:'scam'|'suspicious'|'none', score:number, signals:Array<{id:string,weight:number,detail?:string}>,
   *            links:Array, phones:string[], brand:string|null, advice:string[]}}
   */
  function check(text, opt = {}) {
    const brands = opt.brands || (BR && BR.BRANDS) || [];
    const intel = opt.intel || IN || {};
    const listed = new Set((opt.listed || []).map((h) => String(h).toLowerCase()));
    const t = normalize(text);
    const low = t.toLowerCase();
    const signals = [];
    const add = (id, weight, detail) => { if (!signals.some((s) => s.id === id)) signals.push({ id, weight, ...(detail ? { detail } : {}) }); };
    const has = (id) => signals.some((s) => s.id === id);
    const drop = (id) => { const i = signals.findIndex((s) => s.id === id); if (i >= 0) signals.splice(i, 1); };

    if (!low.trim()) return { level: "none", score: 0, signals: [], links: [], phones: [], brand: null, advice: [], empty: true };

    for (const r of RULES) if ((!r.ctx || r.ctx.test(low)) && (r.negatable ? matchNotNegated(r.re, low) : r.re.test(low))) add(r.id, r.weight);

    // links and numbers first: the dampeners below need them
    const links = extractLinks(t);
    const phones = extractPhones(t);

    // a courier's delivery code is meant for the delivery agent at your door
    if (has("secret_request") && AGENT_OTP_RE.test(low) && !links.length && !phones.length) drop("secret_request");
    if (has("secret_request")) drop("share_notice");
    if (has("share_notice")) drop("secrecy");            // "কাউকে বলবেন না" under a real OTP

    // brands the message names (MFS / bank / telco / social / shops...)
    const named = [...(D ? D.brandClaims(low, brands) : []), ...bnBrands(low, brands)];
    const brand = named[0] || null;

    const shorteners = new Set([...(intel.redirectors || []), "bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "s.id", "goo.gl", "ow.ly", "rebrand.ly", "t.ly", "tiny.cc"]);
    let unofficial = 0;
    for (const l of links) {
      const reg = D ? D.registrableDomain(l.host) : l.host;
      if (listed.has(l.host) || listed.has(reg)) { add("link_listed", 7, l.host); unofficial++; continue; }
      const look = D ? D.brandLookalike(l.host, brands) : null;
      const official = (look && look.reason === "official") || (brand && D && D.isOfficial(brand, l.host)) ||
        (brand && (brand.related || []).some((d) => l.host === d || l.host.endsWith("." + d))) || /(?:^|\.)gov\.bd$/.test(l.host);
      if (official) continue;
      unofficial++;
      // looks governmental but is not under .gov.bd: "gov-bd-verify.net", "brta.gov.bd.pay-fine.top"
      if (/(?:^|[.-])gov[.-]?bd(?:[.-]|$)/.test(l.host)) add("link_fake_gov", 6, l.host);
      if (look && look.reason !== "token") add("link_lookalike", 6, `${l.host} ≠ ${look.brand.name}`);
      else if (brand && !shorteners.has(l.host)) add("link_brand_mismatch", 3, `${l.host} ≠ ${brand.name}`);
      if (l.apk) add("link_apk", 4, l.host);
      if (l.ip) add("link_ip", 2, l.host);
      if (shorteners.has(l.host)) add("link_shortener", 1, l.host);
      const tld = l.host.split(".").pop();
      if ((intel.tlds || {})[tld] === 2) add("link_risky_tld", 1, "." + tld);
      if (D && D.isFreeHost && D.isFreeHost(l.host)) add("link_free_host", 1, l.host);
    }

    // phone numbers: a brand's "customer care / helpline / head office" given as an ordinary mobile number
    if (phones.length && brand && ["mfs", "bank", "telco"].includes(brand.sector)) {
      if (HELPLINE_STRICT.test(low)) add("helpline_mobile", 6, phones[0]);
      else if (HELPLINE_LOOSE.test(low)) add("brand_call_mobile", 3, phones[0]);
    }
    const contact = unofficial > 0 || phones.length > 0;

    // combinations that are much stronger together
    const threat = has("account_threat"), verify = has("verify_update");
    if (contact && ((threat && (verify || (brand && ["mfs", "bank", "social"].includes(brand.sector)))) ||
                    (verify && brand && ["mfs", "bank"].includes(brand.sector)))) add("brand_threat_contact", 2);
    if (has("remote_app") && INSTALL_RE.test(low)) add("remote_install", 3);
    if (verify && unofficial) add("verify_with_link", 2);
    if (has("prize") && (has("fee_request") || contact)) add("prize_with_action", 2);
    if (has("job_task") && (has("chat_move") || has("fee_request") || unofficial)) add("job_with_action", 2);
    if ((has("gov_benefit") || has("official_fine") || has("nid_fix")) && (unofficial || has("fee_request") || has("secret_request") || has("chat_move") || phones.length))
      add("gov_with_action", unofficial ? 3 : 2);
    if ((has("delivery_problem") || has("delivery_fee")) && unofficial) add("delivery_with_link", 4);
    if (has("loan_offer") && (has("fee_request") || has("link_apk"))) add("loan_with_fee", 2);
    if (has("visa_abroad") && has("fee_request")) add("visa_with_fee", 2);
    if ((has("family_emergency") || has("new_number")) && MONEY_SEND_RE.test(low)) add("family_money", 2);
    if (has("mistaken_money") && phones.length) add("mistaken_with_number", 1);
    if (FOREIGN_RE.test(t) && (has("job_task") || has("visa_abroad") || has("prize") || has("invest_crypto"))) add("foreign_number", 1);

    const score = signals.reduce((a, s) => a + s.weight, 0);
    const level = score >= 6 ? "scam" : score >= 3 ? "suspicious" : "none";
    return { level, score, signals: signals.filter((s) => s.weight > 0), links, phones, brand: brand ? brand.name : null,
             sector: brand ? brand.sector : null, advice: advice(signals, brand, low, level) };
  }

  /** Which advice lines fit these signals (keys for the UI strings). */
  function advice(signals, brand, low, level) {
    const has = (id) => signals.some((s) => s.id === id);
    const out = [];
    if (has("secret_request") || has("account_takeover") || (brand && ["mfs", "bank"].includes(brand.sector))) out.push("never_share_secret");
    if (signals.some((s) => s.id.startsWith("link_") || s.id === "delivery_with_link")) out.push("dont_open_link");
    if (has("mistaken_money")) out.push("mistaken_money");
    else if (RECEIPT_RE.test(low)) out.push("check_sender");
    if (has("fee_request") || has("prize") || has("job_task") || has("invest_crypto") || has("high_return")) out.push("no_fee");
    if (has("family_emergency") || has("new_number")) out.push("call_known_number");
    if (has("remote_app")) out.push("no_remote_app");
    if (has("gov_benefit") || has("official_fine") || has("nid_fix")) out.push("gov_no_link");
    if (has("loan_threat")) out.push("loan_threat");
    if (brand && brand.sector === "mfs") out.push("mfs_helpline");
    if (level !== "none") out.push("report");
    return out;
  }

  const mod = { check, normalize, extractLinks, extractPhones, RULES };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraMsgCheck = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
