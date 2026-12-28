# Historical threat dataset: Hamyra Shield 0.8.2 (2026-12-27)

Independent validation on data Hamyra was not built from. Hamyra's list: 510607 domains (3fb51b32c154ee7a).

## Part 1. Real phishing and benign pages (PhreshPhish, captured Sep–Dec 2025)

Data: PhreshPhish test split, files test-002.parquet, a seeded random sample of
999 phishing and 994 benign pages (distinct URLs). Each page's stored HTML was served from
memory at its original URL; every other request (scripts, images, iframes, form posts, redirects) was
aborted, and every hostname resolved to 127.0.0.1. No real site was contacted: 2686 documents
served, 102646 other requests aborted in B.

Harness check: 8/8 synthetic control pages (from our own corpus, served the same way)
were caught in B and 8/8 in C. They are not counted below.

| | Pages | **B Hamyra (all on)** | of which blocked | C Hamyra, list off (in-page rules only) | D Chrome Safe Browsing (today) | Hamyra or Chrome |
|---|---|---|---|---|---|---|
| Phishing, all | 999 | **113/999 (11.3%, CI 9.5–13.4%)** | 39 | 85/999 (8.5%, CI 6.9–10.4%) | 56/999 (5.6%, CI 4.3–7.2%) | 162/999 (16.2%, CI 14.1–18.6%) |
| Phishing, page rendered text | 833 | **105/833 (12.6%, CI 10.5–15.0%)** | 33 | 83/833 (10.0%, CI 8.1–12.2%) | 46/833 (5.5%, CI 4.2–7.3%) | 145/833 (17.4%, CI 15.0–20.1%) |
| Benign, all (false positives) | 994 | **7/994 (0.7%, CI 0.3–1.4%)** | 0 | 6/994 (0.6%, CI 0.3–1.3%) | 1/994 (0.1%, CI 0.0–0.6%) | – |
| Benign, page rendered text | 929 | **7/929 (0.8%, CI 0.4–1.5%)** | 0 | 6/929 (0.6%, CI 0.3–1.4%) | 1/929 (0.1%, CI 0.0–0.6%) | – |

### What caught the phishing pages (C, in-page rules only)

| Rule | Pages |
|---|---|
| R17 | 50 |
| R11 | 11 |
| R4 | 7 |
| http | 7 |
| R13 | 5 |
| R3 | 2 |
| R9 | 1 |
| R15 | 1 |
| clickfix | 1 |

### By impersonated brand (top 20 in the sample)

| Target | Pages | B Hamyra | C in-page only | D Chrome |
|---|---|---|---|---|
| google | 128 | 0.8% | 0.8% | 0.0% |
| betwinner | 87 | 0.0% | 0.0% | 0.0% |
| grandlisboamacau | 50 | 0.0% | 0.0% | 2.0% |
| ledger | 47 | 61.7% | 61.7% | 2.1% |
| trezor | 43 | 46.5% | 44.2% | 4.7% |
| robinhood | 38 | 2.6% | 0.0% | 5.3% |
| roblox | 37 | 2.7% | 0.0% | 2.7% |
| naver | 27 | 7.4% | 7.4% | 29.6% |
| meta | 23 | 26.1% | 4.3% | 4.3% |
| kleinanzeigen | 17 | 0.0% | 0.0% | 0.0% |
| facebook | 15 | 20.0% | 13.3% | 6.7% |
| microsoft | 13 | 0.0% | 0.0% | 7.7% |
| genericwebmailphishing | 12 | 8.3% | 8.3% | 8.3% |
| sbi_securities_japan | 12 | 0.0% | 0.0% | 83.3% |
| punktum_dk | 11 | 0.0% | 0.0% | 0.0% |
| amazon | 11 | 0.0% | 0.0% | 0.0% |
| mgm_macau | 11 | 0.0% | 0.0% | 0.0% |
| dhl | 9 | 11.1% | 0.0% | 33.3% |
| bet365 | 8 | 50.0% | 0.0% | 0.0% |
| uphold | 8 | 0.0% | 0.0% | 0.0% |

### By capture month

| Month | Pages | B Hamyra | C in-page only | D Chrome |
|---|---|---|---|---|
| 2025-09 | 54 | 7.4% | 1.9% | 1.9% |
| 2025-10 | 694 | 10.7% | 8.8% | 5.8% |
| 2025-11 | 251 | 13.9% | 9.2% | 6.0% |

### False positives on benign pages (host only)

- resources.healthgrades.com: B warn, C warn; rules R9 (scareware-text)
- corsair.com: B warn, C warn; rules clickfix
- las-solanas.com: B warn, C warn; rules http (password-over-http)
- ec-novayork.itamaraty.gov.br: B warn, C warn; rules R6 (gov-lookalike)
- app.smartdraw.com: B warn, C none; rules R11 (google brand-in-title)
- secure.getjobber.com: B warn, C warn; rules R13 (copied-site)
- myleague.com: B warn, C warn; rules http (password-over-http)

Notes:
- A page "rendered text" when it showed at least 40 characters of visible text with external resources
  blocked. Kits that build the page from an external script show nothing here, so the "rendered" rows are
  the fairer measure of in-page rules; the "all" rows are the conservative one.
- Rules that act only when the user does something (typing a password and submitting to a Telegram bot
  or another site, pasting a command, connecting a wallet) cannot fire on a page that nobody uses, so
  this measures what Hamyra shows when a page **opens**, which is the lower bound.
- The list column (B minus C) is Hamyra's list **today** against URLs from a year ago; dead phishing
  domains are routinely dropped from lists, which lowers B and D without making anyone less safe.
- D asks Google Safe Browsing **today** about these URLs; its list-based protection is meant for live
  sites, and its client-side phishing model needs the live page, so D is not a fair test of Chrome as it
  was when the page was live.
- Harness: browser restarts after a page crashed it: B 0, C 2 (each such page tried once more).
  Visits that ended in an error (page did not finish loading, timed out): B 18, C 21; they stay in the
  totals as "not detected". SW detection hook installed 1 time(s) in B, 3 in C (one per browser
  start is expected; more means the worker restarted and a hit could be missing from the rule table, never from the totals).

## Part 2. Domain coverage on independent lists (whole list, lookup)

| List | Domains | **In Hamyra's list** | also in CERT Polska | also in Phishing.Database | also in polkadot-js | also in HaGeZi TIF (not bundled) | Note |
|---|---|---|---|---|---|---|---|
| PhreshPhish phishing URLs in this sample (Sep–Dec 2025) | 971 | **30 (3.1%)** | 0 (0.0%) | 33 (3.4%) | 3 (0.3%) | 16 (1.6%) | historical, one year old |

- PhishDestroy (CC0, https://phishdestroy.io) and phishunt.io (CC0, https://phishunt.io) are not Hamyra
  sources. The "also in" columns show how much of each list Hamyra's bundled sources (CERT Polska,
  Phishing.Database, polkadot-js) already contain, and HaGeZi TIF for reference.
- Lists measure the domain layer only. Feeds of the day: .

## What this shows and what it does not

- Allowed claim: results on an independent, historical dataset (numbers above) and "independent validation ongoing".
- Not shown: protection on live pages in general, behaviour on user actions, or any claim of "100%"
  or "better than Chrome".

Data credit: PhreshPhish, T. Dalton et al., OpenText, 2025, CC BY 4.0 (https://huggingface.co/datasets/phreshphish/phreshphish), used only to test.
