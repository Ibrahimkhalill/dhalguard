# DhalGuard: real-world test results

Version **0.10.0** · measured December 2026 · [back to README](../README.md)

This page shows how DhalGuard does on **real websites nobody on our team wrote**: popular sites, real Bangladeshi bank and wallet login pages, and real phishing pages from an independent dataset. We publish the weak numbers with the strong ones, because a security tool that only shows its best scores is not telling you the truth.

> **Short version.** DhalGuard almost never warns on real sites (0 false alarms on 367 real pages). On real phishing it catches some pages that Chrome misses, and together the two catch more than either alone, but most real phishing still gets through both. Use it **with** Chrome's Safe Browsing and your own care, not instead of them.

---

## 1. False alarms on real websites

A warning on a real bank page teaches people to ignore warnings. So this is the number we watch most.

### Popular websites

| | |
|---|---|
| Pages | **185** loaded: 150 from the [Tranco](https://tranco-list.eu/) top list, 35 official Bangladesh bank, MFS, telco and government sites |
| False alarms | **0** |
| False-positive rate | **0%** (95% confidence interval 0–2%; rule-of-three upper bound **≈ 1.6%**) |
| Limit | Home pages, one visit each, logged out. Most home pages have no login form, where most of our rules act; the next test covers login pages. |

### Bangladeshi login, payment and checkout pages

| | |
|---|---|
| Sites | **78**: 40 banks, 10 mobile financial services, 5 telcos, 19 shops, 4 payment gateways |
| Pages opened | 182 (178 loaded) |
| Pages that ask for a password, PIN, OTP, phone, wallet, account or card number | **52** |
| Warnings on those pages | **0** (95% upper bound 6.9%) |
| Warnings on any page | **0** |
| Independence | The site list was written before the run. None of these pages was used to build or tune a rule. |

---

## 2. Detection on real phishing pages

### Independent sample: PhreshPhish

[PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (Dalton et al., 2025, CC BY 4.0) is a public dataset of real phishing and real benign web pages, captured with their HTML. We drew a seeded random sample, ran it **once**, and froze it: no rule was changed while looking at it.

| | Phishing caught (999 pages) | False alarms (994 benign pages) |
|---|---|---|
| Chrome Safe Browsing alone | 5.6% | – |
| **DhalGuard** (list + on-page rules) | **11.3%** | 0.7% (7 pages, all warnings, no blocks) |
| **Either one** | **16.2%** | – |

How to read it:

- **DhalGuard and Safe Browsing catch different pages.** That is why "either one" is higher than both. DhalGuard is built to sit next to Chrome's protection.
- **Part of DhalGuard's score is one campaign.** About 50 of the caught pages are one Trezor/Ledger wallet campaign that also appears in our development data. Without it, the on-page rules alone catch about 3.5%. We report that rather than hide it.
- **Most real phishing got past both.** Many kits show a blank or "404" page to scanners, headless browsers or visitors from the wrong country. A person who receives the link may see the real kit, so real-life coverage is likely higher than this, but we have not measured that, so we do not claim it.
- **The 7 false alarms** (a health article, a keyboard support page, two old HTTP login forms, a foreign consulate, a "Sign in with Google" app page, one company's separate login host) are listed as open issues. Fixes will be measured on a **new** sample, never on this one.

### Live threat domains next to Chrome Safe Browsing

Each URL was opened at the same moment in real Google Chrome (fresh profile, Standard protection, Safe Browsing confirmed working on Google's own test page) and in Chromium with DhalGuard.

| Set | Measured | Safe Browsing | Safe Browsing + DhalGuard | Only DhalGuard caught |
|---|---|---|---|---|
| Mixed threat domains from HaGeZi TIF, **not** in our list | 144 live | 4.9% | 6.9% | 3 |

This set is mostly malware, C2, spam and scam infrastructure, not login phishing, so neither layer catches much. It shows that DhalGuard adds coverage without being a second copy of Chrome's list. A larger, licensed, fresh phishing feed is the next study.

---

## 3. Speed

| | |
|---|---|
| Sites | 19 real sites, same Chromium build with and without DhalGuard, alternating order |
| Median page load | 927 ms without → 874 ms with |
| Median difference | **+23 ms** (95% bootstrap CI −251 to +223 ms) |
| Reading | Two loads of the same site without the extension differ by more than this. In practice: no measurable slowdown. |

---

## 4. Privacy

Checked on every release, in the synthetic suite and while browsing the real sites above:

| Question | Result |
|---|---|
| Network requests made by the extension itself while browsing real sites | **0** |
| Full URLs, query strings or `#fragment` tokens sent anywhere | **0** |
| Visited sites written to storage (other than sites where something was caught, kept 30 days on the device) | **0** |
| URLs in console or error logs | **0** |
| Permissions like `history`, `tabs`, `webRequest`, `cookies`, `clipboardRead` | **none requested** |
| With every guard switched off, pages are still processed | **no** |

---

## 5. Our own test suite (not a detection rate)

Before every release DhalGuard runs **402** offline test cases: 50 ClickFix kits copied three ways, 53 phishing and scam pages (fake bKash, Nagad, Rocket and bank logins, card and seed-phrase pages, Microsoft and Google clones on free hosts, Telegram exfiltration, browser-in-the-browser, scareware), 28 blocklist cases, 13 wallet-drainer cases, 9 pop-up cases and 113 safe pages. Version 0.10.0 passes all of them with 0 false alarms.

**That suite was written by the same people who wrote the rules**, so 100% there means "the rules do what we designed and nothing regressed". It is **not** real-world coverage, and we never quote it as one. No real malicious site is visited: every hostname is served from `127.0.0.1` in a throwaway profile, and ClickFix commands are inert strings.

---

## What we do not claim

- Not "100% protection". No tool blocks every scam, and new kits appear daily.
- Not an antivirus, and not a replacement for Microsoft Defender or Chrome Safe Browsing.
- Not "blocks all zero-day phishing". Section 2 shows how much gets through.
- Social engineering on the phone, in SMS or in chat apps happens outside the browser, where an extension cannot see it.

## How the tests were run

- Throwaway browser profiles; the tester's own browser was never used.
- Real threat URLs were opened only in isolated automated browsers, never in a personal browser.
- Safe Browsing was measured in real Google Chrome with near-default flags, because Playwright's own flags switch Safe Browsing off. A fresh profile needs a few minutes to download its lists; the runner waits until Google's test page is flagged, or marks the column invalid.
- Confidence intervals are Wilson 95% intervals; "rule of three" means that with 0 failures in *n* trials, the true rate is below 3/*n* at 95% confidence.
