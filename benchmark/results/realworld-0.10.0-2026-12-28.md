# Hamyra Shield — real-world validation (Phase 2)

Written for: the Hamyra team and anyone checking our protection claims.

**Extension 0.10.0** · 2026-12-28 · shipped list 722,565 domains (built 2026-12-27).

Unlike the synthetic benchmark (`results/<version>-<browser>.md`), these pages were **not** written by us:
real popular sites for false positives, and real threat domains from feeds for detection.

## False positives on real sites

- Pages used: **185** (150 from the Tranco top list, 35 official Bangladesh bank / MFS / telco / gov sites). 351 tried, 192 loaded.
- False positives: **0** → FPR 0% (95% CI 0–2%). With zero false positives on 185 pages, the true rate is below about **1.62%** at 95% confidence (rule of three).

- Limits: home pages only (most have no login form, where most of our rules act); one visit each, logged out.

## Performance

- 19 real sites, the same Chromium build with and without the extension, visited one at a time in alternating order.
- Median page load (loadEventEnd): **927 ms without → 874 ms with** the extension. Median difference **23 ms** (95% bootstrap CI -251 to 223 ms), 90th percentile 2548 ms (CI 224 to 6865 ms). 2 timed rounds per site and browser.
- Noise baseline (A/A: the same site twice in the browser WITHOUT the extension): median |difference| 419 ms, 90th percentile 60 ms. A tail difference no larger than this is network noise, not extension cost.
- Largest differences: meraki.com +6865 ms (A/A noise -650 ms); applovin.com +2548 ms (A/A noise -5515 ms); whatsapp.net +460 ms (A/A noise -866 ms); primebank.com.bd +251 ms (A/A noise -1 ms); t.co +224 ms (A/A noise -74 ms).
- Network noise between two loads of the same site is often larger than this difference; treat small numbers as "no measurable overhead", not as an exact cost.

## Real threats: Chrome Safe Browsing alone vs Chrome + Hamyra Shield

Skipped.

## Egress while browsing real sites

- Requests made by the extension itself (service worker or extension pages) during the whole run: **0**.
