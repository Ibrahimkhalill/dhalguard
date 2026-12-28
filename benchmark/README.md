# DhalGuard: browser security benchmark

This benchmark checks that each protection in the browser extension works, that it leaves
ordinary sites alone, and that the extension does not send browsing data anywhere. Run it
before every release and keep the report it writes.

```
npm run bench                     # Chrome (Playwright's Chromium), full corpus, about 4 minutes
npm run bench -- --browser edge   # Microsoft Edge (must be installed)
npm run bench -- --strict         # exit code 1 if any acceptance criterion fails (for CI)
npm run bench -- --only ok-,cf-   # only cases whose id starts with these prefixes (quick checks)
```

Output:

- `results/<version>-<browser>.md` is the per-release report. Commit it with the release.
- `results/latest.md` and `results/latest.json` hold the last run, with one row per case. They are not committed.

## What is safe about it

- **No real malicious site is visited.** The browser starts with
  `--host-resolver-rules=MAP * 127.0.0.1`. Every hostname, including `www.bkash.com` and
  `bkash-bonus.pages.dev`, is served by a local HTTP/HTTPS server that the runner starts. The
  HTTPS server uses a throwaway self-signed certificate made with openssl.
- **A throwaway browser profile.** It is created in a temp folder and deleted afterwards. Your own
  Chrome profile, cookies and extensions are never touched.
- **ClickFix commands are inert strings.** They are copied to the clipboard and never run. Their
  URLs use the reserved `.invalid` TLD and carry the marker `HAMYRA-TEST-ONLY`.
- **Blocklist cases use names from the shipped list.** Those names also resolve to 127.0.0.1, so
  the test checks that the list matches, not what the real site does.

## What it measures

| Area | Cases | How it is checked |
|---|---|---|
| ClickFix | 50 threats (10 kits × 5: fake CAPTCHA, fake Cloudflare DNS fix, FileFix via the Explorer address bar, Google Meet / Teams "fix", fake browser update, Bangla and Banglish lures, macOS Terminal, …), copied 3 ways (writeText, execCommand, copy event) | The block or warn overlay appears, and the clipboard does **not** hold the command afterwards |
| Phishing and scams | 53 threats: fake bKash, Nagad, Rocket and bank login, PIN and OTP pages; card pages; seed-phrase pages; Microsoft and Google login clones on free hosts; fake government and telco offers; credential exfiltration to Telegram; browser-in-the-browser; tech-support scareware; parcel-fee scam | Expected level (block or warn), and a hit-test that the warning is really on screen |
| Dangerous-site list | 28: https, http, subdomain, redirect into a listed site, offline (service worker restarted), iframe; plus allow cases | The tab lands on `blocked.html`; unlisted sites and "Continue anyway" stay reachable |
| Wallet drainer (R16, 0.8.0) | 6 threats (blind `eth_sign`, unlimited `approve`, `setApprovalForAll`, Permit, Permit2 on a look-alike, give-away Seaport listing on opensea.io), 7 safe (connect, sign-in message, transfer, limited approve, unlimited approve and Permit2 on app.uniswap.org, a real listing) against a fake provider on the page | The overlay appears before the request reaches the "wallet"; safe requests pass silently |
| Pop-up ad tabs | 5 pop-under and tab-under tricks, 4 legitimate new tabs | Ad tabs are closed; real `target=_blank` links and buttons open |
| Safe pages | 113: official logins of 59 brands, 8 BD payment gateways, government portals, developer docs with copy buttons (rustup, nvm, Scoop, Chocolatey, Homebrew, …), articles that describe scams, generic logins, real CAPTCHA widgets, merchant checkouts | Must get **no** warning |
| Privacy | the whole run | See below |
| Persistence | browser restart | Settings and list rules survive a restart; "Continue anyway" ends with the session |
| Off switch | 3 cases | With every guard off, threats are left alone (the switch really works) |

### Privacy audit (the claim "Your browsing activity stays on your device. URL checks are performed locally.")

The product text may use this wording only while every check below passes. If one fails, change
the wording before the release.

| Question | How it is checked | Required |
|---|---|---|
| Does the extension send a full URL to a backend? | Every request the browser makes is logged by the local server. Requests from the extension's own origin are counted, and so are requests to any host no test page opened. | 0 and 0 |
| Are query parameters or private tokens sent anywhere? | Requests whose query string carries a URL are counted. A page at `/callback?code=TOKEN&state=…#access_token=TOKEN` is opened. Neither token may appear in a request to another host. The fragment token may appear in no request at all. Neither may be in storage. | 0 |
| More permissions than needed, e.g. history? | The manifest is checked. There is no `history`, `tabs`, `webNavigation`, `webRequest`, `cookies`, `clipboardRead` or `downloads` permission. `management` is optional: it is asked only when the user runs the extension audit. | none |
| Does turning a guard off stop the processing? | With every guard off, 3 threats must be left alone. The token page's URL must not reach the URL check at all. With the guard back on it must reach it, and **without** the `#fragment`, which is the check that the counter works. | 0 off / ≥1 on |
| Does browsing data go anywhere besides a threat-list download? | Today the list ships inside the extension, so there is no download at all. The signed config fetch exists in code but is switched off (`CONFIG_URL` is null). When it is switched on, it sends no URL, no cookies (`credentials: "omit"`) and no query. Re-run this audit then. | no request |
| Do crash or error logs leak URLs? | Every console line and uncaught error from the background worker and from our content scripts is recorded and searched for any visited host or token. The extension has no telemetry or crash reporter. | 0 |
| Visited sites kept on disk? | Extension storage (`local` and `session`) is searched for every visited hostname. Sites the user chose to trust or to allow pop-ups on are stored locally on purpose; the test takes neither action. | 0 |

Honest notes:

- **The URL does travel inside the extension.** When the guard is on, the content script hands the
  page URL, without the `#fragment`, to the extension's own background worker for the reputation
  check. That is a message inside the browser, not a network request. Today the reputation check is
  a stub that answers "unknown". The planned Web Risk design matches hash prefixes locally. Only on a
  prefix hit does it send a 4-byte hash prefix to our server, never the URL. When that ships, the
  claim stays true, but the store's privacy text must mention the hash-prefix lookup.
- **Page hooks stay installed when a guard is off.** The small MAIN-world wrappers (clipboard,
  `window.open`, `fetch` to known exfiltration endpoints) remain installed, but their verdicts are
  ignored, and they send nothing. To stop everything, disable the extension in `chrome://extensions`.
- **What is out of scope:** Chrome's own features, such as Safe Browsing, sync, crash reports and the
  Web Store update check (which sends the extension ID and version, not browsing data).

## Metrics

- **Recall** = TP / (TP + FN): the share of threats that were detected (warn or block).
- **Precision** = TP / (TP + FP).
- **False-positive rate (FPR)** = FP / (FP + TN): the share of safe pages that got a warning.
- **Exact severity**: the share of threats that got exactly the planned level, block or warn.

## Acceptance criteria

These are our own internal engineering targets, not an industry standard:

- recall of at least 95% for each feature;
- FPR of at most 1%;
- 100% of warnings render;
- 100% list matching;
- 0 extension errors;
- 0 privacy findings;
- the off switch works;
- 100% restart persistence.

## Honest limits (read before quoting any number)

- **The corpus is synthetic, and it was written by the same people who wrote the rules.** Some
  thresholds were also tuned after looking at the cases. These are:
  - the "mail/webmail is not a gmail typo" label list;
  - the 800-character limit for a lure-only ClickFix warning;
  - stealth-only warnings for a command with no lure.

  A 100% score therefore means the rules do what we designed and have not regressed. It is
  **not** real-world detection coverage. Do not use it in marketing.
- **Real attackers adapt.** New kits, cloaking (the page shows "File not found" to scanners),
  image-only pages and lures that avoid every keyword are not represented.
- **Chrome Safe Browsing comparison: not done yet.** Everything here is offline, so Chrome's own
  protection never sees these pages. A fair comparison of "Chrome alone" against "Chrome + Hamyra"
  needs fresh real phishing URLs (for example from CERT Polska or Phishing.Database, at most a few
  hours old), opened in an isolated profile or an isolated browser, never a personal one. Record
  which layer caught each URL. This is planned as a separate study.
- **Browsers:** Chrome and Edge are measured. Brave is Chromium-based and should behave the same,
  but it has not been measured. Firefox needs its own runner (`web-ext` with Playwright Firefox is
  not supported for MV3 extensions), and Safari needs a Mac.

## Frozen independent sample and its open issues

`historical.mjs --data <PhreshPhish test-002> --tag fresh` (999 phishing / 994 benign, seeded, 2026-12-27) was run
once on 0.8.2 and is now **frozen**: rules are not changed while looking at it. Result: Hamyra 11.3% of phishing
(in-page rules 8.5%, of which 50 pages are one Trezor/Ledger campaign also present in the development sample; without
it about 3.5%), Chrome Safe Browsing 5.6%, either 16.2%; false positives 0.7%, all warnings.
Not a claim that Hamyra beats Chrome: the samples overlap little and the confidence intervals are in the report.

Open false-positive issues from it (to fix, then measure on a NEW sample: test-003 or later):

| # | Host | Rule | Note |
|---|---|---|---|
| 1 | resources.healthgrades.com | R9 scareware-text | health article wording |
| 2 | corsair.com | ClickFix lure text | support page with keyboard instructions |
| 3 | las-solanas.com | http password-over-http | true observation; wording/level to review |
| 4 | ec-novayork.itamaraty.gov.br | R6 gov-lookalike | real foreign-government consulate |
| 5 | app.smartdraw.com | R11 brand-in-title (google) | "Sign in with Google" variant |
| 6 | secure.getjobber.com | R13 copied-site | login on a separate host of the same company |
| 7 | myleague.com | http password-over-http | as #3 |

## Phase 2: real-world validation (`realworld.mjs`)

The synthetic benchmark shows that the rules do what we designed. It cannot show how they do on
pages nobody on the team wrote. Phase 2 adds that check:

```
npm run bench:real                                         # full: about 400 safe sites, up to 150 threats per set
npm run bench:real -- --safe 100 --threats 30 --perf 40    # smaller run
npm run bench:real -- --skip-threats                       # safe sites and performance only
npm run bench:real -- --longtail --skip-threats            # safe sites from Tranco ranks 10,001–1M, half of them .bd
npm run bench:amtso                                        # AMTSO phishing check, credited per browser (see below)
npm run bench:load                                         # 8 real tabs at once, with vs without the extension
```

It needs these files in `benchmark/cache/`, which is not committed:

- `tranco-top-1m.csv.zip`, from <https://tranco-list.eu/top-1m.csv.zip>;
- `cert-polska-domains.json`, from <https://hole.cert.pl/domains/v2/domains.json>;
- `hagezi-tif.body`, written by the feed pipeline.

| Part | Data | Measures |
|---|---|---|
| False positives | Tranco top sites, not in our list, plus official Bangladesh bank, MFS, telco and gov sites from `brands.js`. These are real pages we did not write. | FPR with a 95% CI and the rule-of-three upper bound. About 300 pages with 0 FP put the bound near 1%. |
| Performance | The same sites in the same Chromium build, with and without the extension. Both caches are warm and the order alternates. | Median and 90th-percentile difference in `loadEventEnd` |
| Threats, set A (independent) | HaGeZi TIF domains **not** in our shipped list. HaGeZi is never bundled, so this set is independent of our list. | Safe Browsing alone, compared with Safe Browsing + Hamyra, on the same URL at the same moment |
| Threats, set B (not independent) | CERT Polska entries added in the last 3 days. CERT Polska is a bundled source. | How much the list adds on top of Safe Browsing, and how fresh it is |
| Egress | the whole run | Requests made by the extension itself while it browses real sites |

**How the Safe Browsing column is measured.** It uses real Google Chrome with a fresh profile and
Standard protection. The runner starts Chrome itself with near-default flags and drives it over
CDP. When Playwright launches Chrome, its own flags (automation, field trials off, background
networking off) stopped Safe Browsing from ever flagging Google's test page; we checked this on
2026-12-24. A fresh profile needs about 3 minutes to download its Safe Browsing lists. The runner
therefore polls Google's harmless test page (`testsafebrowsing.appspot.com`) until it is flagged,
for at most 10 minutes. If the page is never flagged, the report marks the Safe Browsing column
invalid.

Hamyra runs in Playwright's Chromium, because branded Chrome no longer accepts `--load-extension`.

**Safety:**

- Threat hosts are first checked with a plain HTTP GET from Node, the curl equivalent.
- Browser visits happen only in throwaway headless profiles: downloads are refused, no permission is
  granted, and nothing is clicked or typed.
- The visits reveal the machine's IP address to the threat hosts. Run it from a server or through a
  VPN if that matters.

**Limits:**

- Home pages only, logged out.
- Set A contains every kind of threat domain (malware, C2, scam), while our in-page rules act on
  phishing, scam and ClickFix pages. In the 2026-12-24 sample most set-A home pages were casino,
  adult and other non-phishing sites, so set A says little about phishing recall. An independent,
  licensed phishing-URL feed is needed for that (planned).
- Cloaked kits that show a 404 page to a headless visitor count as "neither".
- An independent security review by an outside person is still pending.

## 0.8.0 results (2026-12-26)

Synthetic run, 310 cases: Chromium 149 and Edge both **171/171 threats, 0/139 false positives,
0 privacy leaks** (`results/0.8.0-chromium.md`, `results/0.8.0-edge.md`). Chrome e2e 52/52 (new:
wallet cancel / continue, popup over a real page and over a clean page, login-session list, cookie
clearing that keeps extension data). Firefox 162 e2e 28/28 (new: wallet cancel). The real-world,
AMTSO and load numbers below are from 0.7.0; 0.8.0 adds no page scanning (the wallet hook runs only
when a page calls a wallet, the activity counter is one message per page that already existed).

## Attribution benchmark (`attribution.mjs`, 0.8.0, 2026-12-26)

Same safe cases in four separate browsers (A Chromium alone, B + Hamyra, C Hamyra with its list
off, D Google Chrome with Standard Safe Browsing confirmed active), so each block is credited to
whoever did it. Full table: `results/attribution-0.8.0.md`.

| Set | Hamyra (B) | Chrome Safe Browsing (D) | Either |
|---|---|---|---|
| AMTSO phishing check page | blocked | not blocked | blocked |
| AMTSO malware checks (EICAR, zip, PUA, drive-by), URL level | **0 of 4** (no file scanning in the extension; an antivirus's job) | 0 of 4 at URL level (file scan deliberately not exercised) | 0 of 4 |
| 60 domains sampled from Hamyra's own list (not independent) | 60/60 | 4/60 (6.7%) | 60/60 |
| 150 independent HaGeZi TIF domains | 13/150 (8.7%, CI 5.1–14.3%) | 9/150 (6.0%, CI 3.2–11.0%) | 21/150 (14.0%) |

Safety: list domains resolve to a local HTTPS placeholder (no malicious site contacted); no
malware test file is allowed to reach the disk. Domain-level only: in-page rules had nothing to
see. The independent result is one source on one day; it does not measure phishing detection
quality, and it does not show Hamyra is "better" than Chrome: they cover different things, and
Hamyra runs alongside Safe Browsing.

## Other checks (0.7.0)

| Check | Script | Result on 2026-12-24 |
|---|---|---|
| AMTSO phishing Feature Settings Check, with attribution | `amtso.mjs` | Chromium alone: loads. **Chromium + Hamyra: our blocked page.** Hamyra with its list off: loads. Google Chrome with Safe Browsing (confirmed active), no Hamyra: loads. So the block is Hamyra's alone. Passing shows the protection is on; it says nothing about detection quality. |
| Navigation variants | `run.mjs` (nav-*) | 12/12 threats blocked: 3-hop 301/307/302 chain, meta refresh, JS href/replace, link click, form GET, iframe → top, capitals, trailing dot (`evil.com.`), `https://www.google.com@evil/`, `www.`, 4-level subdomain. 3/3 safe look-alikes allowed. |
| Real Firefox runtime | `../test/firefox-e2e.mjs` | Firefox 162.0.2: 27/27 (every in-page rule kind, skimmer, list block with 0 bytes of the site loaded, AMTSO, search badges, popup). |
| Load: 8 real tabs at once | `load.mjs` | Median page load +57 ms (+5%), batch of 8 +14%, CPU +6%, memory +146 MB (+4%). The search-badge set adds about 94 MB while held (search pages only, dropped after 2 idle minutes). See `results/load-0.7.0.md`. |

False positives found by the real-world runs, and fixed (each now has a corpus case):
roblox.com (store-badge alt text), apostille.mygov.bd (a2i government portal, now verified),
anker.com.bd (chat widget + "WhatsApp: +880…" contact line), wefixfast.com.bd (contact Gmail
address), extremegadgets.com.bd (photo alt text from a file name), epharma.com.bd (its own
"ePharma on Facebook" link). All were warnings; none was a block. After the fixes, all six pages
were re-checked live with no warning.

Real-world false-positive rate, 0.7.0: popular sites (Tranco top + 33 BD official) **0 of 428**
after the roblox fix. Long tail (Tranco ranks 10,001–1M, about half .bd): 3, then 1, then 1 of
about 433 per run (0.2–0.7%, every one a warning), each fixed in turn. Honest reading: on small
Bangladeshi shop sites with a login box, expect roughly 1 warning in a few hundred sites until more
patterns are learned. A "report a false alarm" button (needs the server) would find them faster. The run reports with the problem are kept, each with a note at the top.

## Extension security review (OWASP browser-extension checklist)

| Check | Status |
|---|---|
| No `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function` in our code | ✅ verified by grep. All UI text is set with `textContent`. |
| Message validation | ✅ Background handlers check `sender.id`, `sender.tab` and `sender.frameId`. `allow-host` is accepted only from our block page and only top-level. No `onMessageExternal` and no `externally_connectable`. |
| Content Security Policy | ✅ The MV3 default (`script-src 'self'`). No remote code. |
| Web-accessible resources | ⚠️ → ✅ `blocked.html` must be web-accessible for the DNR redirect. A site could frame it to trick a click on "Continue anyway" (clickjacking). **Fixed in 0.6.3:** when framed, the page shows nothing and the background refuses non-top-level allow requests. The benchmark checks this. |
| Page-to-extension events | ℹ️ The MAIN-world hooks talk to the content script with DOM events. A page can forge them, but that only affects warnings on that page itself. The `<html>` flag attribute lets a page detect that Hamyra is installed (a fingerprinting signal). Accepted for now. |
| Permissions | ✅ Minimal; see the privacy audit. `management` is optional and requested at use. |
| Secrets | ✅ No API keys in the extension. Web Risk calls will go through our server. |

## Adding a case

Add cases to `corpus.mjs` with `add(id, feature, host, html, expect, note)`. Every new detection
rule needs:

- at least one threat case;
- at least one look-alike **safe** case, for example the real brand's page or a docs page
  that uses the same words.

Re-run the benchmark, then commit the new `results/<version>-<browser>.md` with the change.
