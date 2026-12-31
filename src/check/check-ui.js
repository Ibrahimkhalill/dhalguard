/* DhalGuard — message check UI (shared by the popup, the right-click check page and the website).
 * Renders a HamyraMsgCheck result into an element, in English or Bangla. Every piece of the
 * message is inserted as text (textContent), never as HTML.
 */
(function (root) {
  "use strict";
  const STR = {
    en: {
      "h": "Check a message",
      "intro": "Paste an SMS, WhatsApp, Messenger or e-mail text, or a link. It is checked on this device; nothing is sent anywhere.",
      "placeholder": "Paste the message here…",
      "run": "Check",
      "clear": "Clear",
      "level.scam": "Likely a scam",
      "level.suspicious": "Be careful: this looks suspicious",
      "level.none": "No common scam signs found",
      "level.none.note": "That does not prove it is safe. If it asks for money, a PIN, an OTP or a code, do not give it.",
      "why": "Why",
      "todo": "What to do",
      "links": "Links in the message",
      "empty": "Paste a message first.",
      "privacy": "Checked on your device. DhalGuard keeps no copy.",
      "sig.secret_request": "It asks you to send or tell a PIN, OTP, password or code. No bank, bKash, Nagad or real company ever asks for these.",
      "sig.account_threat": "It threatens that your account, wallet or SIM will be blocked.",
      "sig.verify_update": "It asks you to verify or update your account or NID details.",
      "sig.mistaken_money": "It says money was sent to you by mistake and asks you to send it back. Scammers send fake \"money received\" SMS for this.",
      "sig.prize": "It says you won a prize, lottery, bonus or gift.",
      "sig.fee_request": "It asks you to pay a fee or send money first.",
      "sig.job_task": "It offers easy income from home or from small tasks.",
      "sig.loan_offer": "It offers an instant loan.",
      "sig.gov_benefit": "It talks about a government allowance, stipend or grant.",
      "sig.urgency": "It pushes you to act right now.",
      "sig.family_emergency": "It claims to be someone you know, in trouble or with a new number.",
      "sig.invest_crypto": "It promises investment, crypto or \"double your money\" profit.",
      "sig.remote_app": "It asks you to install a screen-sharing app (AnyDesk, TeamViewer and similar).",
      "sig.chat_move": "It asks you to continue on Telegram, WhatsApp or imo.",
      "sig.account_takeover": "It says a code reached your number by mistake. That code is someone trying to take over an account.",
      "sig.link_listed": "The link is on DhalGuard's list of dangerous sites: {d}",
      "sig.link_lookalike": "The link imitates a brand: {d}",
      "sig.link_brand_mismatch": "The message names a brand, but the link goes somewhere else: {d}",
      "sig.link_apk": "The link downloads an Android app (.apk) from outside the Play Store.",
      "sig.link_ip": "The link is a bare number address (IP), not a company website.",
      "sig.link_shortener": "The link is shortened, so you cannot see where it really goes: {d}",
      "sig.link_risky_tld": "The link's address ending ({d}) is used a lot by scam sites.",
      "sig.link_free_host": "The link is on a free website service: {d}",
      "sig.link_fake_gov": "The link pretends to be a government site, but real ones end in .gov.bd: {d}",
      "sig.verify_with_link": "It asks you to verify, check security or reset a password through a link. Open the official app or site yourself instead.",
      "sig.helpline_mobile": "It gives an ordinary mobile number as a customer-care number: {d}. Real helplines are short numbers such as 16247.",
      "sig.brand_threat_contact": "It mixes a threat about your account with a link or number to contact.",
      "sig.easy_income": "It promises big daily income or commission for little work.",
      "sig.loan_threat": "It threatens to send your photos or details to your contacts. That is how illegal loan apps extort people.",
      "sig.official_fine": "It talks about a traffic fine, toll or police penalty.",
      "sig.nid_fix": "It offers to correct your NID details.",
      "sig.delivery_problem": "It says a parcel is held, could not be delivered, or needs an address update.",
      "sig.delivery_fee": "It asks for a delivery, re-delivery or customs fee.",
      "sig.delivery_with_link": "A parcel message that asks you to pay or update through a link. Real couriers ask you in their own app or at the door.",
      "sig.new_number": "It says this is someone's new number.",
      "sig.secrecy": "It tells you not to call back or not to tell anyone.",
      "sig.high_return": "It promises a fixed daily profit, \"no risk\" or doubling your money. Real investments cannot promise that.",
      "sig.visa_abroad": "It offers a visa, work permit or job abroad.",
      "sig.tourist_visa_job": "It says you can work on a tourist visa. A tourist visa does not allow work.",
      "sig.brand_call_mobile": "It names a company but asks you to call an ordinary mobile number: {d}",
      "sig.foreign_number": "It gives a foreign phone number to contact.",
      "adv.never_share_secret": "Never share your PIN, OTP or password with anyone, even if they say they are from bKash, Nagad, a bank or the police.",
      "adv.dont_open_link": "Do not open the link. To check your account, open the official app or type the website yourself.",
      "adv.mistaken_money": "Check your balance in the official app. If money really came by mistake, ask the company to reverse it; do not send it back yourself.",
      "adv.no_fee": "Never pay a fee to receive a prize, a job, a loan or a profit.",
      "adv.call_known_number": "Call the person on the number you already know before you send anything.",
      "adv.no_remote_app": "Do not install AnyDesk or similar apps for someone you do not know.",
      "adv.mfs_helpline": "Call only the helpline shown in the official app: bKash 16247, Nagad 16167, Rocket 16216. A \"head office\" call from an ordinary 01… number is fake.",
      "adv.check_sender": "A real bKash or Nagad SMS comes from the sender name \"bKash\" or \"NAGAD\", not from a mobile number. Check your balance in the app before you believe it.",
      "adv.gov_no_link": "Government offices (BRTA, police, Election Commission, education boards) never ask for a PIN or OTP and do not send payment links from mobile numbers. For NID, call 105.",
      "adv.loan_threat": "Do not pay under threat. Keep screenshots and the numbers, and report it to the police (999).",
      "adv.report": "If you lost money: call your bank or mobile-banking helpline at once and change your PIN. Then call 999 or file a GD at the police station. Women can call Police Cyber Support for Women at 01320000888. Unsolved bank or mobile-banking complaints: Bangladesh Bank 16236.",
    },
    bn: {
      "h": "মেসেজ যাচাই করুন",
      "intro": "এসএমএস, হোয়াটসঅ্যাপ, মেসেঞ্জার বা ই-মেইলের লেখা, অথবা কোনো লিংক পেস্ট করুন। যাচাই এই ডিভাইসেই হয়; কিছুই কোথাও পাঠানো হয় না।",
      "placeholder": "মেসেজটি এখানে পেস্ট করুন…",
      "run": "যাচাই করুন",
      "clear": "মুছুন",
      "level.scam": "সম্ভবত প্রতারণা",
      "level.suspicious": "সাবধান: সন্দেহজনক মনে হচ্ছে",
      "level.none": "প্রতারণার পরিচিত কোনো লক্ষণ পাওয়া যায়নি",
      "level.none.note": "এর মানে এটা নিরাপদ, তা নয়। টাকা, পিন, ওটিপি বা কোড চাইলে দেবেন না।",
      "why": "কেন",
      "todo": "কী করবেন",
      "links": "মেসেজের লিংক",
      "empty": "আগে একটি মেসেজ পেস্ট করুন।",
      "privacy": "আপনার ডিভাইসেই যাচাই হয়েছে। DhalGuard কোনো কপি রাখে না।",
      "sig.secret_request": "পিন, ওটিপি, পাসওয়ার্ড বা কোড পাঠাতে বা বলতে বলছে। কোনো ব্যাংক, বিকাশ, নগদ বা আসল প্রতিষ্ঠান কখনো এগুলো চায় না।",
      "sig.account_threat": "আপনার একাউন্ট, ওয়ালেট বা সিম বন্ধ হয়ে যাবে বলে ভয় দেখাচ্ছে।",
      "sig.verify_update": "একাউন্ট বা এনআইডির তথ্য ভেরিফাই বা আপডেট করতে বলছে।",
      "sig.mistaken_money": "ভুল করে টাকা চলে গেছে বলে ফেরত চাইছে। এজন্য প্রতারকরা ভুয়া \"টাকা পেয়েছেন\" এসএমএস পাঠায়।",
      "sig.prize": "আপনি পুরস্কার, লটারি, বোনাস বা উপহার জিতেছেন বলছে।",
      "sig.fee_request": "আগে ফি দিতে বা টাকা পাঠাতে বলছে।",
      "sig.job_task": "ঘরে বসে বা ছোট কাজ করে সহজে আয়ের প্রস্তাব দিচ্ছে।",
      "sig.loan_offer": "সঙ্গে সঙ্গে লোন দেওয়ার প্রস্তাব দিচ্ছে।",
      "sig.gov_benefit": "সরকারি ভাতা, উপবৃত্তি বা অনুদানের কথা বলছে।",
      "sig.urgency": "এখনই কিছু করার জন্য চাপ দিচ্ছে।",
      "sig.family_emergency": "পরিচিত কেউ বিপদে আছে বা নতুন নম্বর নিয়েছে বলে দাবি করছে।",
      "sig.invest_crypto": "বিনিয়োগ, ক্রিপ্টো বা \"টাকা দ্বিগুণ\" লাভের প্রতিশ্রুতি দিচ্ছে।",
      "sig.remote_app": "স্ক্রিন শেয়ার করার অ্যাপ (অ্যানিডেস্ক, টিমভিউয়ার ইত্যাদি) ইনস্টল করতে বলছে।",
      "sig.chat_move": "টেলিগ্রাম, হোয়াটসঅ্যাপ বা ইমোতে কথা চালিয়ে যেতে বলছে।",
      "sig.account_takeover": "আপনার নম্বরে ভুল করে একটি কোড গেছে বলছে। ওই কোড দিয়ে কেউ একটি একাউন্ট দখল করতে চাইছে।",
      "sig.link_listed": "লিংকটি DhalGuard-এর বিপজ্জনক সাইটের তালিকায় আছে: {d}",
      "sig.link_lookalike": "লিংকটি কোনো ব্র্যান্ডের নকল: {d}",
      "sig.link_brand_mismatch": "মেসেজে একটি ব্র্যান্ডের নাম আছে, কিন্তু লিংকটি অন্য জায়গায় যায়: {d}",
      "sig.link_apk": "লিংকটি প্লে স্টোরের বাইরে থেকে অ্যান্ড্রয়েড অ্যাপ (.apk) নামায়।",
      "sig.link_ip": "লিংকটি কোনো প্রতিষ্ঠানের ওয়েবসাইট নয়, শুধু একটি সংখ্যার ঠিকানা (আইপি)।",
      "sig.link_shortener": "লিংকটি ছোট করা, তাই আসলে কোথায় যায় দেখা যায় না: {d}",
      "sig.link_risky_tld": "লিংকের ঠিকানার শেষাংশ ({d}) প্রতারণার সাইটে খুব বেশি ব্যবহার হয়।",
      "sig.link_free_host": "লিংকটি একটি ফ্রি ওয়েবসাইট সেবায়: {d}",
      "sig.link_fake_gov": "লিংকটি সরকারি সাইট সাজার চেষ্টা করছে, কিন্তু আসল সরকারি সাইটের ঠিকানা .gov.bd দিয়ে শেষ হয়: {d}",
      "sig.verify_with_link": "লিংকের মাধ্যমে যাচাই, সিকিউরিটি চেক বা পাসওয়ার্ড রিসেট করতে বলছে। তার বদলে নিজে অফিসিয়াল অ্যাপ বা সাইট খুলুন।",
      "sig.helpline_mobile": "সাধারণ একটি মোবাইল নম্বরকে কাস্টমার কেয়ার বলছে: {d}। আসল হেল্পলাইন ১৬২৪৭-এর মতো ছোট নম্বর।",
      "sig.brand_threat_contact": "একাউন্ট নিয়ে ভয় দেখানোর সঙ্গে যোগাযোগের লিংক বা নম্বর দিয়েছে।",
      "sig.easy_income": "অল্প কাজে প্রতিদিন বড় আয় বা কমিশনের লোভ দেখাচ্ছে।",
      "sig.loan_threat": "আপনার ছবি বা তথ্য পরিচিতদের কাছে পাঠিয়ে দেওয়ার হুমকি দিচ্ছে। অবৈধ লোন অ্যাপ এভাবে চাঁদাবাজি করে।",
      "sig.official_fine": "ট্রাফিক জরিমানা, টোল বা পুলিশের জরিমানার কথা বলছে।",
      "sig.nid_fix": "এনআইডির তথ্য সংশোধন করে দেওয়ার প্রস্তাব দিচ্ছে।",
      "sig.delivery_problem": "পার্সেল আটকে আছে, ডেলিভারি হয়নি বা ঠিকানা আপডেট করতে হবে বলছে।",
      "sig.delivery_fee": "ডেলিভারি, পুনরায় ডেলিভারি বা কাস্টমস ফি চাইছে।",
      "sig.delivery_with_link": "পার্সেলের মেসেজে লিংকের মাধ্যমে টাকা দিতে বা তথ্য দিতে বলছে। আসল কুরিয়ার নিজেদের অ্যাপে বা দরজায় এসে চায়।",
      "sig.new_number": "এটা কারো নতুন নম্বর বলে দাবি করছে।",
      "sig.secrecy": "ফোন না করতে বা কাউকে না জানাতে বলছে।",
      "sig.high_return": "প্রতিদিন নির্দিষ্ট লাভ, \"ঝুঁকি নেই\" বা টাকা দ্বিগুণের প্রতিশ্রুতি দিচ্ছে। আসল বিনিয়োগে এমন প্রতিশ্রুতি দেওয়া যায় না।",
      "sig.visa_abroad": "ভিসা, ওয়ার্ক পারমিট বা বিদেশে চাকরির প্রস্তাব দিচ্ছে।",
      "sig.tourist_visa_job": "ট্যুরিস্ট ভিসায় গিয়ে কাজ পাওয়া যাবে বলছে। ট্যুরিস্ট ভিসায় কাজ করার অনুমতি নেই।",
      "sig.brand_call_mobile": "একটি প্রতিষ্ঠানের নাম নিয়ে সাধারণ একটি মোবাইল নম্বরে ফোন করতে বলছে: {d}",
      "sig.foreign_number": "যোগাযোগের জন্য বিদেশি ফোন নম্বর দিয়েছে।",
      "adv.never_share_secret": "পিন, ওটিপি বা পাসওয়ার্ড কাউকে দেবেন না, এমনকি বিকাশ, নগদ, ব্যাংক বা পুলিশের লোক বললেও না।",
      "adv.dont_open_link": "লিংকটি খুলবেন না। একাউন্ট দেখতে হলে নিজে অফিসিয়াল অ্যাপ খুলুন বা ওয়েবসাইটের ঠিকানা নিজে লিখুন।",
      "adv.mistaken_money": "অফিসিয়াল অ্যাপে আপনার ব্যালেন্স দেখুন। সত্যিই ভুল করে টাকা এলে প্রতিষ্ঠানকে ফেরত নিতে বলুন; নিজে টাকা পাঠাবেন না।",
      "adv.no_fee": "পুরস্কার, চাকরি, লোন বা লাভ পেতে কখনো আগে ফি দেবেন না।",
      "adv.call_known_number": "কিছু পাঠানোর আগে মানুষটির যে নম্বর আপনি আগে থেকে জানেন, সেখানে ফোন করুন।",
      "adv.no_remote_app": "অচেনা কারো কথায় অ্যানিডেস্ক বা এমন অ্যাপ ইনস্টল করবেন না।",
      "adv.mfs_helpline": "শুধু অফিসিয়াল অ্যাপে দেওয়া হেল্পলাইনে ফোন করুন: বিকাশ ১৬২৪৭, নগদ ১৬১৬৭, রকেট ১৬২১৬। সাধারণ ০১… নম্বর থেকে \"হেড অফিস\" বলে ফোন এলে সেটা ভুয়া।",
      "adv.check_sender": "আসল বিকাশ বা নগদের এসএমএস আসে \"bKash\" বা \"NAGAD\" নামে, কোনো মোবাইল নম্বর থেকে নয়। বিশ্বাস করার আগে অ্যাপে ব্যালেন্স দেখে নিন।",
      "adv.gov_no_link": "সরকারি অফিস (বিআরটিএ, পুলিশ, নির্বাচন কমিশন, শিক্ষা বোর্ড) কখনো পিন বা ওটিপি চায় না এবং মোবাইল নম্বর থেকে টাকা দেওয়ার লিংক পাঠায় না। এনআইডির জন্য ১০৫ নম্বরে ফোন করুন।",
      "adv.loan_threat": "হুমকিতে টাকা দেবেন না। স্ক্রিনশট আর নম্বরগুলো রেখে দিন এবং পুলিশকে (৯৯৯) জানান।",
      "adv.report": "টাকা খোয়া গেলে: সঙ্গে সঙ্গে ব্যাংক বা মোবাইল ব্যাংকিংয়ের হেল্পলাইনে ফোন করুন এবং পিন বদলান। তারপর ৯৯৯-এ ফোন করুন বা থানায় জিডি করুন। নারীরা পুলিশ সাইবার সাপোর্ট ফর উইমেনে ০১৩২০০০০৮৮৮ নম্বরে ফোন করতে পারেন। ব্যাংক বা মোবাইল ব্যাংকিংয়ের অভিযোগের সমাধান না হলে: বাংলাদেশ ব্যাংক ১৬২৩৬।",
    },
  };
  const HIDDEN = new Set(["prize_with_action", "job_with_action", "gov_with_action", "mistaken_with_number", "loan_with_fee", "visa_with_fee", "family_money", "remote_install"]);

  function t(lang, key, params) {
    const s = (STR[lang] && STR[lang][key]) || STR.en[key] || key;
    return params ? s.replace(/\{(\w+)\}/g, (m, k) => (params[k] != null ? String(params[k]) : m)) : s;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  /** Render a check result into `box` (cleared first). */
  function render(box, result, lang) {
    box.textContent = "";
    if (!result || result.empty) { box.appendChild(el("p", "mc-empty", t(lang, "empty"))); return; }
    const head = el("div", "mc-verdict mc-" + result.level);
    head.setAttribute("role", "status");
    head.appendChild(el("strong", "mc-title", t(lang, "level." + result.level)));
    if (result.level === "none") head.appendChild(el("p", "mc-note", t(lang, "level.none.note")));
    box.appendChild(head);

    const sigs = (result.signals || []).filter((s) => !HIDDEN.has(s.id));
    if (sigs.length) {
      box.appendChild(el("h3", "mc-h", t(lang, "why")));
      const ul = el("ul", "mc-list");
      for (const s of sigs) ul.appendChild(el("li", null, t(lang, "sig." + s.id, { d: s.detail || "" })));
      box.appendChild(ul);
    }
    if (result.advice && result.advice.length) {
      box.appendChild(el("h3", "mc-h", t(lang, "todo")));
      const ul = el("ul", "mc-list mc-advice");
      for (const a of result.advice) ul.appendChild(el("li", null, t(lang, "adv." + a)));
      box.appendChild(ul);
    }
    box.appendChild(el("p", "mc-privacy", t(lang, "privacy")));
  }

  /** Check `text`: look its link hosts up in the dangerous-site list with `lookup(hosts)` (optional,
   *  async, returns the listed ones), then run the rules. */
  async function analyze(text, lookup) {
    const M = root.HamyraMsgCheck, Det = root.HamyraDetect;
    let listed = [];
    if (lookup) {
      const hosts = new Set();
      for (const l of M.extractLinks(M.normalize(text))) { hosts.add(l.host); if (Det) hosts.add(Det.registrableDomain(l.host)); }
      if (hosts.size) listed = await lookup([...hosts]).catch(() => []);
    }
    return M.check(text, { listed });
  }

  const mod = { STR, t, render, analyze, HIDDEN };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraCheckUI = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
