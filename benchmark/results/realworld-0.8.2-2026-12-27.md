# Hamyra Shield — real-world validation (Phase 2)

Written for: the Hamyra team and anyone checking our protection claims.

**Extension 0.8.2** · 2026-12-27 · shipped list 510,607 domains (built 2026-12-27).

Unlike the synthetic benchmark (`results/<version>-<browser>.md`), these pages were **not** written by us:
real popular sites for false positives, and real threat domains from feeds for detection.

## False positives on real sites

- Pages used: **412** (382 from the Tranco top list, 30 official Bangladesh bank / MFS / telco / gov sites). 833 tried, 412 loaded.
- False positives: **0** → FPR 0% (95% CI 0–0.9%). With zero false positives on 412 pages, the true rate is below about **0.73%** at 95% confidence (rule of three).

- Limits: home pages only (most have no login form, where most of our rules act); one visit each, logged out.

## Performance

- 97 real sites, the same Chromium build with and without the extension, visited one at a time in alternating order.
- Median page load (loadEventEnd): **825 ms without → 813 ms with** the extension. Median difference **9 ms**, 90th percentile 184 ms.
- Network noise between two loads of the same site is often larger than this difference; treat small numbers as "no measurable overhead", not as an exact cost.

## Real threats: Chrome Safe Browsing alone vs Chrome + Hamyra Shield

Safe Browsing sanity check (Google's own test page flagged): **blocked**, after 285 s of warm-up in a fresh profile.

| Set | Live | Measured | Safe Browsing | SB + Hamyra | Caught only by Hamyra | Only by SB | Neither | Hamyra page rules alone (list off) |
|---|---|---|---|---|---|---|---|---|
| A. Mixed threat domains (HaGeZi TIF, not in our list) | 150 live / 394 probed | 144 | 4.9% (2.4–9.7) | 6.9% (3.8–12.3) | 3 (list 2, page 1) | 7 | 134 | 1 = 0.7% (0.1–3.8) |
| B. Fresh phishing (CERT Polska, last 3 days) | 6 live / 13 probed | 6 | 0% (0–39) | 0% (0–39) | 0 (list 0, page 0) | 0 | 6 | 0 = 0% (0–39) |

- Detection means one of: a Safe Browsing interstitial; Hamyra's block page (list); or an in-page
  warning or block. All browsers opened each URL at the same moment.
- **The last column is the independent measure of our detection engine.** It shows the in-page
  rules alone, in a second Hamyra browser with the dangerous-site list switched off. That separates
  "we had it on a list" from "the page itself gave it away".
- **Set B with the list on is not independent.** CERT Polska is bundled in our list, so those
  catches show the list's value and freshness. CERT Polska's phishing mostly targets Polish brands
  (InPost, OLX, Polish banks), which are not in our brand list, so the page-rules column there is a
  conservative number.
- **Set A is not a phishing set.** It is a sample of HaGeZi Threat Intelligence Feeds domains not
  in our list: malware, C2, scam and spam, plus gambling and adult sites in the sample. Our in-page
  rules act only on phishing, scam and ClickFix pages, and Safe Browsing does not flag most of these
  either. It shows how far each layer reaches, not phishing detection. A licensed, independent
  phishing URL feed is still needed (planned).
- Cloaking: many kits show a blank or 404 page to non-targeted visitors (headless browser, wrong country). Those count as "neither" here.
- Safe Browsing ran in a fresh profile with Standard protection. A long-used profile, or Enhanced protection, may catch more.

## Egress while browsing real sites

- Requests made by the extension itself (service worker or extension pages) during the whole run: **0**.
