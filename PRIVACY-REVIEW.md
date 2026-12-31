# Privacy review: DhalGuard browser extension 0.9.0

Date: 2026-12-27. Scope: the browser extension only, as built from this folder for Chrome/Edge and
Firefox. Method: code reading (every network call and every stored key), plus runtime measurement on
real browsing.

## Summary

- The extension sends **nothing** to Hamyra or anyone else. There is no account, no telemetry, no
  analytics, no remote lookup of the pages you visit.
- Everything it keeps is in the browser's own extension storage on this device, and is removed when
  the extension is removed.
- Measured: **0** network requests from the extension itself while visiting 868 real websites in
  Chromium (realworld benchmark, top 430 + long-tail 438 pages, 2026-12-26).

**0.9.0 additions (2026-12-28), no new network call:** the redirect checks (P2 click-hijack, P3 hacked
official site) run inside the page and decide locally. "Wrong warning? Copy a report" puts a short text
on the clipboard **only when the user clicks it**: the site name (not the full address), the rule that
fired, the version, the browser and the time. Nothing is sent; the user pastes it wherever they choose.

## 1. Network calls in the code

Every `fetch`, `XMLHttpRequest`, `sendBeacon`, `WebSocket` and `EventSource` in `src/`:

| Where | What it does | Leaves the device? |
|---|---|---|
| `src/blocklist/dnr.js` (3 calls) | Reads the bundled list `src/blocklist/domains.txt` and `meta.json` from inside the extension package (`runtime.getURL`) | No |
| `src/popup/popup.js` | Reads the bundled extension-audit data `src/audit/*.json` from the package | No |
| `src/content/clipboard-hook.js` | Wraps the **page's own** `fetch` / `XMLHttpRequest` / `sendBeacon` to see where a page tries to send a card number or password (skimmer and exfil guard). It never sends anything itself | No |
| `src/reputation/webrisk.js` | Stub: returns "unknown" and makes no call. The planned Web Risk design keeps the URL on the device (local hash prefixes) | No |

URLs that appear in the code (`api.telegram.org`, `clients2.google.com`, `edge.microsoft.com`,
`cloud.google.com`, `publicsuffix.org`) are patterns to match or documentation links, not endpoints
the extension calls.

## 2. What is stored, and for how long

All in `chrome.storage` (Firefox: `browser.storage`) on this device:

| Key | Content | Kept |
|---|---|---|
| `settings` | Which protections are on, language | Until changed |
| `stats` | Counters only (pages checked, warnings, blocks) | Until reset |
| `activity` | Per-day counters (pages, warnings, blocks); no URLs | 40 days |
| `siteMemory` | Hosts **where Hamyra caught a problem** (host, first/last time, kind of problem). Used for "Sites where Hamyra caught a problem" and to offer clearing their cookies. Clean sites are never stored (checked in the synthetic benchmark: 0 clean hosts in this memory) | 30 days, at most 200 hosts |
| `trustedHosts`, `popupAllowHosts`, `customBlock`, `trustedExtensions` | Lists the user made ("I trust this site", allowed pop-ups, "My blocked sites", trusted extensions) | Until the user removes them |
| `onboarded`, `sitesSeenAt`, `blocklistVersion` | Flags | Until removed |
| session storage `tab:<id>`, `dl:<id>` | Per-tab counts; a paused risky download waiting for the user's choice | Until the browser closes |

No browsing history, page contents, form contents, passwords, clipboard contents or cookies are
stored. Rules read the page in memory and forget it.

**Backup file** (Settings → Back up): contains settings and the user's own lists only, never
activity, site memory or browsing data. An imported file is treated as untrusted (size cap, format
check, each host re-validated) and is previewed before anything changes.

## 3. Permissions and why

| Permission | Why |
|---|---|
| `storage`, `alarms` | Settings, counters; daily housekeeping |
| `activeTab` | The popup reads the current tab's host only when it is opened (no `tabs` permission) |
| `declarativeNetRequest` | The dangerous-site list and "My blocked sites" are rules the browser applies itself; the extension does not see your requests |
| host access `http://*/*`, `https://*/*` (content scripts declared in the manifest) | The in-page rules (fake login, ClickFix, skimmer, wallet) must run on every site, because scam pages are on unknown hosts |
| `downloads` | Pause a risky download and let the user Delete / Keep it |
| optional `management` | Extension audit, asked only when the user opens it |
| optional `browsingData` | "Sign out of sites" / clear a caught site's cookies, asked only when the user uses it |

## 4. Runtime measurement

| Run | Pages | Requests made by the extension |
|---|---|---|
| Chromium, Tranco top 400 + 30 BD official (2026-12-26) | 430 | 0 |
| Chromium, long tail 400 + 38 BD official (2026-12-26) | 438 | 0 |

Counted from the browser's network log: any request whose initiator is the extension's own origin
or service worker. Site service workers are excluded (an earlier count wrongly included YouTube's
`sw.js`; fixed).

## 5. Open items

- Firefox: the real-site run checks false positives, not the extension's own requests. The code is
  the same, so the result above should carry over, but it is not measured in Firefox yet.
- ML1 on-device model (0.10.0): the content script turns the page into a list of numbers (hashed
  feature slots and values; no text, no URL) and sends it to the extension's own background, which
  holds the model. Nothing is sent to any server; the model file ships inside the extension.
- R18 / R19 / R20 read the page title, heading and text inside the page, like the other in-page rules.
- Signed config with a dangerous-site delta (0.9.0, off until `CONFIG_URL` is set): one GET per
  day of a static file that is the same for every user. It sends no URL, history or ID; the server
  sees only the IP and the browser's normal headers. A config that fails the Ed25519 check or is
  older than the stored one is dropped.
- Ad hiding (0.12.0): the content script sends the class and id names used on the page (never
  text, form values or addresses) to the extension's own background, which injects the matching
  EasyList hiding rules into that frame. Nothing leaves the device. The YouTube module runs in the
  page and only edits the ad entries of YouTube's player data; it sends nothing. Since 0.12.3 it also
  changes one field in YouTube's own player request (`clientScreen` "WATCH" -> "ADUNIT") so the
  answer has no ad breaks; nothing is added to the request and nothing goes anywhere else.
- Report a scam / wrong warning (0.12.0, off until `REPORT_URL` is set in `src/shared/config.js`;
  set from 2026-12-31 to the Worker at https://dhalguard-report.hamyra.xyz; with it null, the popup card
  and the send path stay hidden). One POST per report,
  only after the user presses the button and confirms. Body: kind (scam | wrong_warning), the page
  URL cut to scheme://host/path (no query or fragment, which can hold an e-mail or token), extension
  version, for a wrong warning the rule/reason/brand, and an optional note of at most 280 characters.
  `credentials: "omit"`, `referrerPolicy: "no-referrer"`. A content script can send only a
  wrong_warning for its own top-frame URL (the background replaces the URL with `sender.url`), and
  the overlay link ignores synthetic clicks (`isTrusted`). Firefox (0.12.1): declared as optional
  `browsingActivity` data collection; the popup asks with `permissions.request` on the Send click and
  the background refuses to send without it (`reportConsent`); the warning link then copies instead. Server (a Cloudflare Worker, not in this repository): stores
  the report, not the IP; rate limit is a keyed hash of IP + day, kept for the current day only.
- If server-side features are added (Web Risk full-hash confirmation, signed config, false-alarm report),
  each must be reviewed again: hash prefixes only, never URLs; reports only with the user's consent.
- An external privacy audit is still planned.
