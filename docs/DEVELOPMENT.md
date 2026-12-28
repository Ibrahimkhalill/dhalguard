# DhalGuard: browser extension (Manifest V3)

Written for: developers testing the extension. It catches what DNS-level filtering cannot see,
because these attacks happen inside the page:

| Detector | Trigger | Result |
|---|---|---|
| **ClickFix** | The page writes a shell command to the clipboard (`navigator.clipboard.writeText`, `execCommand('copy')`, or a modified `copy` event) **and** tells the user to press Win+R / Ctrl+V / Enter, or the command carries ClickFix's fake "I am not a robot / Ray ID" comment | **Block** overlay. The clipboard write is cancelled, so the command never reaches the clipboard |
| **Fake CAPTCHA** (ClickFix first screen, before any click) | A page-drawn "I'm not a robot / Verify you are human" with Cloudflare/reCAPTCHA branding but no real widget iframe and no Cloudflare challenge script, on a challenge-sized page; or "X needs to review the security of your connection" where X is not the site you are on (e.g. "cloudflare.com" on `*.bond`) | **Block** overlay. Real Cloudflare interstitials (they name the current site and load `/cdn-cgi/challenge-platform/`), real widgets and articles about CAPTCHAs are left alone |
| ClickFix instructions only | "Win+R … Ctrl+V … Enter" text, with no command seen | **Warn** banner (legitimate how-to pages exist, so no block) |
| **Look-alike login** | A password/PIN/OTP field (also Bangla "পিন/ওটিপি") on a host that imitates a protected brand by keyword (`bkash-bonus.top`), typo (`bkassh`, `nagod`, `goog1e`), or homoglyph (`gооgle` in Cyrillic) | **Block** overlay. "Trust this site" remembers the host locally |
| Brand only in the title | For example "bKash Login" on an unrelated host that has a credential field | **Warn** banner. Not when the page names its own site ("Consumer Reports" on consumerreports.org, "Bladder Cancer Advocacy Network" on bcan.org): another brand there is a payment badge, a social login or a help line. Never relaxed on free hosts or when the domain itself contains the brand |
| **R17 "official site" page on a free host** | A page on a free platform (`pages.dev`, `blogspot.*`, `gitbook.io`, `webflow.io`…) whose own title calls it a protected brand's official site, app, sign-in or start page ("Official Site® \| Trezor Suite", "Ledger Live Login", "ledger.com/start"), even with no form: these SEO pages lead to fake apps and recovery-phrase pages (SentinelOne "FreeDrain", 2025) | **Warn**. Pages with a form go through the stronger rules instead |
| **R18 look-alike name on a free host** | A free-platform or risky-TLD site whose own name copies a protected brand (keyword, one-letter typo or homoglyph: `metamask-wallet-help.webflow.io`, `coinbse-verify.pages.dev`), and whose title or heading names that brand with an account / wallet / support word ("Connect", "Verify", "Login"), before any form appears. Kits open with a button and ask for the secret on the next screen | **Warn**. Fan blogs ("Facebook marketing tips") and pages that do not name the brand stay quiet |
| **ML1 on-device model** | Last check, only when no rule fired on a page that asks for a password / PIN / card / recovery phrase: a logistic-regression model scores the page's hashed features (URL shape, form, field labels, words; [src/shared/features.js](src/shared/features.js)). The score is computed in the extension's background; nothing leaves the device | **Warn** only, once per page; never on a protected brand's own site, a trusted site or a gov/edu site; remote kill-switch `ML1`. Trained on the PhreshPhish train split (CC BY 4.0) |
| **R2 MFS / bank secret on the wrong site** | A PIN, OTP or card field (or a bank password) whose own label names bKash, Nagad, Rocket, a bank… on a site that is not that brand's. Also inside Google Forms / SharePoint pages | **Block**. A merchant page that only shows an MFS logo in its title is **not** blocked |
| **Webmail on a free host** | A self-hosted webmail sign-in (Zimbra, Roundcube, Horde, SquirrelMail, RainLoop, SOGo, cPanel webmail) with a password box, served from a free site builder / static host or an IPFS gateway (`ipfs.io/ipfs/<cid>`, `<cid>.ipfs.dweb.link`) | **Block**. Organisations run this software on their own mail server, never on Weebly/Netlify/IPFS. Matches the BGD e-GOV CIRT 2025 landscape (fake Zimbra logins on free hosts). The organisation's own `mail.example.gov.bd` is untouched |
| **R2 MFS identity** | The page presents **itself** as bKash / Nagad / another MFS (title, heading and site name are just the brand plus payment words, e.g. "bKash Payment Gateway") and asks for the wallet number, off the brand's own domain and off a licensed gateway (SSLCommerz, shurjoPay, aamarPay…) | **Warning** only. Never for a merchant or betting site that lists bKash/Nagad as a payment option, or a manual "send money, then enter your number and TrxID" form. Illegal gambling is a separate policy (PLAN.md D14) |
| Payment gateways / checkouts | SSLCommerz, shurjoPay, aamarPay, PortPos, EPS, PayStation, Moneybag, DGePay, iPay, ekPay (`paymentGateways` in intel.js), or any page naming 2+ MFS/banks ("Pay with bKash, Nagad or Rocket") | MFS/bank names there are **not** a claim, so no warning. A PIN/OTP field labelled with one brand still triggers R2 |
| Brand + risky host | A brand claim plus a password on a free-platform tenant (`*.pages.dev`, `*.trycloudflare.com`, …) or a high-risk TLD (`.xin`, `.top`, …) | **Block**. Host and TLD weights alone never block anything |
| **R3 seed phrase** | A box asking for a 12/24-word recovery phrase (English or Bangla), a 12+ word grid, or a wallet private key | **Block** on any site (no real wallet or exchange asks for it on a web page). Proton's own recovery page is exempt |
| **R4 exfil endpoint** | A secret form whose action/script sends to a Telegram bot, Discord webhook, Apps Script, EmailJS, Formspree… | **Warn**. With a brand claim: **block**. At runtime, a `fetch`/XHR/`sendBeacon`/`form.submit` to such an endpoint after a secret was typed is **cancelled** and blocked |
| **R5 IdP login clone** | The Microsoft / Google / Facebook sign-in form DOM (`i0116`, `identifierId`, `royal_login`…) served from another origin: the AiTM / Evilginx pattern | **Block** |
| R6 government look-alike | Police / BRTA / passport / NID / Bangladesh Bank text with a PIN/OTP/card/password field, outside `*.gov.bd` and the short verified list | **Warn** |
| R7 telco "free GB" | A phone + OTP form promising free data for GP / Robi / Banglalink / Teletalk, outside the operator's domain | **Warn** |
| ConsentFix / FileFix | Pasting a `http://localhost/?code=` OAuth link into a non-IdP page; a command disguised as a file path for the File Explorer address bar; Banglish "chapun / paste korun" lures | **Warn** / **Block** |
| **R8 browser-in-the-browser** | A page-drawn "popup" whose fake address bar (readonly input or bare URL text) shows another brand's sign-in URL (`accounts.google.com`, `login.microsoftonline.com`…) around a password box (or an iframe, for input-style bars) | **Block**. URLs inside links or code samples, and the brand's own pages, are ignored |
| **R9 scareware** (fake virus alert / tech-support scam) | "Your PC is infected / blocked" text (English, Banglish, Bangla) plus a phone number to call and urgency, or plus the page grabbing fullscreen / keyboard lock / pointer lock | **Block**, and the fullscreen/keyboard trap is undone so the user can leave. Text + urgency only: **warn**. A security article quoting the words, or a video going fullscreen, stays quiet |
| **Dangerous-site blocker** (before the page loads) | Top-level navigation to a domain on the shipped list of known phishing / scam / malware domains ([src/blocklist/](src/blocklist/)); the browser's declarativeNetRequest engine matches it, as uBlock Origin's "strict blocking" does | The browser shows our **blocked page** instead, before any byte of the site loads. The same domains inside an iframe are blocked silently. "Continue anyway" (behind Details) allows that host until the browser closes. It never blocks ads or scripts. It also blocks the exact [AMTSO phishing test page](https://www.amtso.org/feature-settings-check-phishing-page/) (an industry check that anti-phishing is switched on; passing it says nothing about detection quality) |
| **P1 pop-up / pop-under ad tabs** (malvertising) | During a real click, the page tries to open a new tab on another site and the click was on nothing interactive (text, a video, a blank area), or on a same-tab link while another site's tab opens, or it is an extra tab added to the same click (a real link's own tab is kept, the added one is closed). Also a transparent page-wide `<a target=_blank>` laid over a player | The tab is **not opened** (`window.open` returns `null`, as when the browser blocks a pop-up). A small corner notice offers "Allow on this site". Buttons, clickable cards, sign-in / payment pop-ups, same-site tabs and **real outbound links** are never blocked: a link that opens a new tab by itself, and a site's own link redirector (`youtube.com/redirect?q=`, `google.com/url?q=`, `l.facebook.com/l.php?u=`…). A blocked pop-up is not treated as a problem with the site (it never puts the site in "Sites to clean up"). No ad list is used: it judges the behaviour, so it also stops ad tabs to adult or fake-prize pages |
| **P2 click-hijack (same tab)** | No new tab at all: you click text, a video or a link, and a script sends **this** tab to another site instead (the link's own navigation is never touched). Uses the browser's Navigation API to stop it before the page leaves. A real link to that site, a link sent through a click tracker that carries its address, and buttons (checkout, sign-in) are never stopped | Stopped, small notice with "Allow on this site". Chrome / Edge / Firefox with the Navigation API |
| **P3 hacked official site redirect** | A government / university site (gov, edu, ac, mil) sends you to an unrelated site **by itself**, with no click: the sign of a hacked site (BGD e-GOV CIRT 2025: 1,381 gambling links planted on trusted domains). Not for another institution site, a verified BD government portal, a licensed payment gateway or an official sign-in (Microsoft / Google SSO); a form post (SSO) is never held | **Warning**, the user chooses "Stay" or "Go anyway". Ordinary sites redirecting by script are never held |
| **R13 copied site (no brand list needed)** | A login/card page that mirrors one other site: most of its links, images and favicon point to that one foreign site (not a CDN, social network or sister domain), and the host adds a tell: a free-platform tenant, a risky TLD, an IP address, the copied site's name inside the host, a form posting to a third site, an exfil endpoint, dead links | **Block** with a strong tell (free host, risky TLD, IP, cross-site form, exfil); otherwise **warn**. Catches kits of banks and shops that are not in our 61-brand list. Long article pages (deal blogs) and SSO / hosted checkouts are left alone |
| **R15 investment-scam lead page** | Profit promises ("AI trading bot", "guaranteed daily profit", "minimum deposit $250", Bangla "দৈনিক আয়") plus a name + phone/email lead form, with affiliate-kit hidden fields (`phone_country`, `subid`, `form_token`, `js_seed`…) | **Block** with the kit fields; claims + lead form only: **warn**. Seen on ~half of fresh CERT Polska entries in our 2026-12 probe. News about these scams and real brokers stay quiet |
| **R14 fake shop (f-commerce)** | Payment to a **personal** bKash / Nagad / Rocket number (a number shown on the page) plus at least 2 of: full price in advance, no cash on delivery, 70%+ discount, countdown / "only 3 left", cheap or free host | **Warn** only (a real small shop can look similar). A ৳100–150 delivery charge in advance with cash on delivery for the rest is **not** flagged |
| **R19 game-currency generator** | "Free Fire diamonds / Robux / UC / V-Bucks generator" text plus an offer-wall "human verification" or a login box. No such generator exists; the offers pay the scammer, the login steals the game account | **Warn**. Real top-up shops (a price in ৳ / Tk) and guides stay quiet; "free" in the name "Free Fire" is not counted |
| **R20 fake customer-care number** | A page about bKash / Nagad / a bank / a telco, off the brand's site, that gives an ordinary mobile number (01X…) as the brand's customer care / helpline. Callers are then asked for their PIN or OTP | **Warn**. Short codes (16247), agent and merchant numbers, and the brand's own site are excluded |
| **Card-skimmer guard** (Magecart / formjacking) | A Luhn-valid card number was typed on the page, and then a script tries to send it (plain, URL-encoded, de-spaced or base64) by `fetch`, XHR, `sendBeacon`, an image/script/iframe URL, WebSocket or `form.submit` to a site that is neither the shop itself nor a known payment processor (Stripe, PayPal, Adyen, SSLCommerz, shurjoPay, bKash…) | The request is **cancelled** and a **block** overlay explains it. Works on trusted sites too (a hacked real shop is exactly the case). Inside iframes as well |
| **R16 wallet-drainer guard** | A page asks the browser wallet (MetaMask and other EIP-1193 / EIP-6963 wallets) for: a blind `eth_sign`; a Seaport order that pays the seller (almost) nothing; an EIP-2612 **Permit** or **Permit2** signature; `setApprovalForAll(…, true)`; or an **unlimited** `approve` / `increaseAllowance` (also inside `wallet_sendCalls`) | The request **waits** and an overlay explains it in plain words (who gets access, unlimited or not). **Cancel** rejects it with the standard 4001 "user rejected" error, so the wallet never opens; **I trust this site** passes it on to the wallet's own confirmation. Blind signatures and give-away listings are asked about everywhere; approvals and permits pass silently on ~45 well-known dApps (`intel.dapps`: Uniswap, PancakeSwap, OpenSea…) and on sites the user trusts. Connect, sign-in messages, transfers and limited approvals are never asked about |
| **Search result badges** | Google / Bing / DuckDuckGo result pages | A red **"Dangerous site"** badge on results whose site is on our bundled list (looked up inside the extension, nothing sent), and **"✓ Official"** on a protected brand's own domain. There is deliberately **no "safe" badge**: not being listed does not make a site safe |
| Password over plain http | A password field on an `http:` page | **Warn** |
| **Risky download warning** ([src/shared/downloads.js](src/shared/downloads.js)) | A download whose name hides its type (right-to-left / invisible characters, `bill.pdf.exe`, `photo.jpg      .scr`), or a program from a listed site: **block**. A script / shortcut / disk-image type (`.hta .vbs .js .bat .ps1 .lnk .iso` …), cracked-software names (`crack`, `keygen`, `KMSpico`, `activator`), a password in the name (`Setup_Pass_2026.zip`), a program built inside the page (`blob:`/`data:`, HTML smuggling), from a bare IP, from a page Hamyra already flagged, or an `.apk` named after a bank / MFS: **warn** | The download is **paused** and an explanation tab opens with **Delete the file** / **Keep it**. Nothing is deleted without that click. An ordinary installer (`ChromeSetup.exe`, `vlc-…exe`) from an ordinary site is **not** stopped: the browser's own download protection judges reputation. At most 3 warning tabs a minute |
| **My blocked sites** (Settings) | Sites the user adds (a domain or a pasted URL; subdomains included) | Our blocked page says "You blocked this site", with "Remove from my block list and open" behind Details. Works even with the dangerous-site list off; stronger than "Continue anyway". Up to 1,000 sites |
| **Extension audit** (popup button) | The user clicks "Check my extensions". Each installed extension is scored on its install source (store, unpacked, sideloaded or self-hosted updates) and on dangerous permissions (clipboard read, cookies or traffic on every site, debugger, nativeMessaging, proxy, management) | **High** = off-store plus a dangerous permission, or on the known-bad list ([src/audit/known-bad.json](src/audit/known-bad.json), each entry with a public source: Urban VPN Proxy, which copies AI chats). **Review** = a store extension with a combination that can watch everything and hide it (proxy + traffic/cookies/management, management + traffic, clipboard + traffic/cookies, debugger from an unknown maker), or anything off-store. **Info** (folded) = one powerful permission that is normal for its kind, or a well-known store extension ([src/audit/known-good.json](src/audit/known-good.json), matched by store ID; an unpacked copy with the same ID is still High) |
| Full-URL reputation | Every top-level page goes to the reputation module | **Stub**, always returns `unknown`. Unknown is never blocked |

Protected brands (108), from [src/shared/brands.js](src/shared/brands.js), each with a sector:
MFS (bKash, Nagad, Rocket, Upay, tap, plus MYCash, mCash, FirstCash, OK Wallet, RupaliCash,
TeleCash, Islamic Wallet and Meghna Pay from Bangladesh Bank's official MFS list), 31 BD banks, the 4 telcos, Daraz, freelancer payments
(Payoneer, Upwork, Fiverr, PayPal, Wise, Skrill, Neteller), crypto (Binance, Bybit, Coinbase, KuCoin, OKX, Bitget,
MetaMask, Trust Wallet, Uniswap, OpenSea, Phantom, PancakeSwap, Exodus, Atomic Wallet, Robinhood), and global accounts (Google, Facebook/Instagram/WhatsApp, Microsoft, Apple,
Telegram, TikTok, LinkedIn, X, Discord, Steam, Netflix, Yahoo, Amazon), plus on 2026-12-28 the most-phished
global brands in the PhreshPhish train split (USPS, DHL, FedEx, Royal Mail, Evri, Booking.com, AT&T, Naver,
Rakuten, DocuSign, Adobe, WeTransfer, Chase, Wells Fargo, Bank of America, Lloyds, IRS, Docomo, Spotify),
games (Roblox, Garena/Free Fire, PUBG Mobile, Epic Games) and remittance (Western Union, MoneyGram).
Every official domain was checked on 2026-12-24 / 2026-12-28 against Wikidata and/or the live site; the file marks the source of each
one. The live bKash checkout is `payment.bkash.com` (owner-confirmed 2026-12-24, covered by
`bkash.com`). The live Nagad checkout is `payment.mynagad.com:30000` (owner-confirmed the same
day). `bka.sh` (bKash API hosts, from the TLS certificate) stays medium confidence. Domains where anyone can publish
(SharePoint, Google Sites/Forms, Blogger, S3…) are never treated as "official".

The rules and their reasons come from `reports/Phishing defense plan Bangladesh.md`. All of them
are gated on a secret field: a page that asks for nothing is left alone.

**Signed remote config** ([src/shared/config.js](src/shared/config.js)): once a day the background
fetches `config.json` + an Ed25519 `.sig`, verifies it with WebCrypto, refuses older versions,
and can update the host/TLD/exfil tables, add brands, or switch off a misbehaving rule
(`disabledRules`) without a store release. It can also carry a **dangerous-site list delta**
(`blocklist: {base, add, remove}`), applied only when `base` equals the bundled list version, so
new phishing domains reach users between store releases. `CONFIG_URL` and `PUBLIC_KEY` are `null` until the
update server is deployed; until then the bundled [src/shared/intel.js](src/shared/intel.js) is used.
Host parsing uses Mozilla's Public Suffix List (MPL-2.0, `npm run psl` to refresh), so every tenant
of a shared platform (`evil.pages.dev`) is scored as its own site.

**Dangerous-site list** ([tools/gen-blocklist.mjs](tools/gen-blocklist.mjs), `npm run blocklist`): built from
our merged feed export, using only the sources (licenses that allow shipping the data inside a product: CERT Polska,
Phishing.Database (MIT), PhishDestroy's primary list (CC-BY-4.0, attributed), Polkadot.js phishing list (Apache-2.0), and our own BD list). URLhaus,
HaGeZi and OpenPhish are **not** shipped (their terms do not allow bundling). The generator then drops anything
we know is legitimate: every protected brand's official and related domains, payment gateways,
government portals, user-content hosts, URL shorteners, shared-platform apexes (`pages.dev`
itself; its tenants stay), and public suffixes. `--top tranco.csv` can also drop popular domains
at build time. Third-party notices ship in `src/blocklist/NOTICE.txt`.

**Privacy:** no page content, URL or history leaves the device. The background script only keeps a
per-tab badge count (`storage.session`, memory only) and aggregate counters (`storage.local`).
Permissions: `storage`, `alarms` (daily config check), `activeTab` (the popup can read the current tab's host only while it is
open), `declarativeNetRequest` (the dangerous-site list is matched by the browser itself; the
extension never sees which sites you visit), host access to http/https (needed to redirect a
listed site to the blocked page), plus content scripts on http/https pages. None of these shows an install warning beyond
"read and change data on websites", which the content scripts need. `management` is **optional**:
the browser asks for it only when the user starts an extension check, and the popup has a
"Permission ferot nin" link to give it back. `browsingData` is optional too (asked on "Clear", given
back right after). `downloads` (install warning "Manage your downloads") lets the risky-download
check see a new download's file name and source and pause it; nothing about downloads is stored or sent.

## Language

Every warning and the popup come in **English** or **Bangla (বাংলা)**, one language at a time, as
real security products do. "Automatic" (the default) follows the browser language; the popup has a
Language / ভাষা switch. All text lives in [src/shared/i18n.js](src/shared/i18n.js); `npm test`
checks that both languages have the same keys and placeholders and that the Bangla is real Bangla
script. The store name/description are in `_locales/` (en, bn). Detection still understands
Banglish lures ("Win+R chapun").

## Popup

A fixed 360×580 window with four tabs at the bottom. Light or dark follows the system. Red is used
only for confirmed danger (design notes: [docs/research/popup-ux-research.md](../../docs/research/popup-ux-research.md)).

- **First open:** a two-step welcome (protection is already on; language; optional extension check).
- **Home:** this page's host and what was found on it (the count resets on a new page); **Activity**
  for Today (default) / Week / Month: pages checked, split into safe / warned / blocked, with a bar.
  Only per-day counts are kept (40 days), never a URL; nothing is sent anywhere. At most one action
  card (a dangerous extension, or new sites where something was caught).
- **Protection:** switches for the malicious command guard (ClickFix), the fake page and scam
  guard, the dangerous-site blocker, the pop-up ad tab blocker and the risky download warning. A
  change applies immediately. With all off, the toolbar icon turns grey.
- **Check:** the extension check (optional `management` permission, asked on click). High risk:
  Remove / Turn off. Review: Limit site access (Chrome/Edge) / Turn off / Remove, or "I trust this"
  (tied to the extension's permissions; it lapses if they change). Login access is shown as a neutral
  chip, not as danger. **Sites to clean up**: sites where Hamyra caught something in the last 30
  days, with a per-site cookie and site-storage clear (optional `browsingData`, given back after).
  An account-safety checklist explains why clearing cookies does not log out an attacker who already
  copied a session (Google / Facebook / Microsoft device pages, bKash / Nagad helplines).
- **Settings:** language; trusted sites; **My blocked sites** (add a domain, "Block <this site>",
  remove); **Back up settings** (opens [src/backup/backup.html](src/backup/backup.html), also the
  extension's Options page); "Your data" (forget activity and site memory); version.

**Backup file:** settings, trusted sites, sites allowed to open pop-ups, my blocked sites and trusted
extensions, as JSON in Downloads. Never activity, site memory or anything about browsing. Restoring
treats the file as untrusted: size and shape checks, every host re-validated, lists merged (nothing
of the user's is deleted), and a summary of what changes (protections turned off, sites trusted) is
shown with a warning before anything is applied.

Colours come from one file, [src/shared/theme.js](src/shared/theme.js). After changing them, run
`npm run icons` to regenerate the PNG icons from [icons/icon.svg](icons/icon.svg).

## Load it unpacked

**Chrome / Edge / Brave** (Chrome 121+):
1. Open `chrome://extensions` (Edge: `edge://extensions`) and turn on **Developer mode**.
2. Click **Load unpacked** and choose the `clients/extension/` folder (or `dist/chrome` after `npm run build`).
3. After editing code, click the reload icon on the extension card.

**Firefox** (140+, the current ESR line; Firefox for Android 142+):
1. Open `about:debugging#/runtime/this-firefox`.
2. Run `npm run build` first, then click **Load Temporary Add-on…** and choose
   `clients/extension/dist/firefox/manifest.json`. Firefox removes it again when it restarts.
   Signing through AMO is a later step.

The source `manifest.json` is the Chrome one (`background.service_worker` only), so Chrome shows no
warning. [tools/build.mjs](tools/build.mjs) writes `dist/firefox` with `background.scripts`
instead, because Firefox does not run MV3 service workers. `npm run lint:firefox` lints that build
(0 errors, 0 warnings). It declares `data_collection_permissions: none`, which Firefox shows at install.

## Try it (safe local pages only)

Serve the fixtures and open them in the browser that has the extension loaded:

```bash
cd clients/extension/test/fixtures && python -m http.server 8765 --bind 127.0.0.1
```

| URL | Expected |
|---|---|
| http://127.0.0.1:8765/clickfix-demo.html | Warn banner on load. Click "I'm not a robot" for the block overlay; the clipboard does not change |
| http://127.0.0.1:8765/docs-copy-button.html | Nothing. Copy works normally |
| http://bkash-bonus.localhost:8765/login-form.html | Block: "This is NOT the real bKash site" (`*.localhost` always resolves to your own machine) |
| http://127.0.0.1:8765/login-form.html | Nothing |
| http://wallet-sync.localhost:8765/seed-phrase.html | Block: seed phrase |
| http://doc-share.localhost:8765/ms-login-clone.html | Block: Microsoft sign-in clone |
| http://verify.localhost:8765/telegram-exfil.html | Warn on load. Type a password and click Continue: block, and the request is cancelled (the bot token is fake) |
| http://dmp-fine.localhost:8765/gov-fine.html | Warn: government look-alike |
| http://gift.localhost:8765/telco-offer.html | Warn: free-data OTP |
| http://forum.localhost:8765/social-login.html | Nothing ("Continue with Google" is not a Google claim) |

The ClickFix demo's "command" is only `Write-Host HAMYRA-TEST-ONLY` and contains no download. Never
test against live ClickFix sites in your real browser profile. Use an isolated browser.

## Tests

```bash
cd clients/extension
npm test          # unit tests: detection, rules R2–R20, ML1 features, wallet decoding, PSL, brands, signed config, settings, audit + session access, Firefox path
npm install       # once: playwright-core (dev only; uses an existing Chromium)
npm run e2e       # loads the unpacked extension into real Chromium; drives the fixtures, the wallet guard, the popup
                  # (also opened over a real page), the extension check, session list and cookie clearing
npm run e2e:firefox    # loads dist/firefox into the INSTALLED Firefox (throwaway profile, WebDriver BiDi):
                       # in-page rules, skimmer guard, wallet guard, dangerous-site list, AMTSO, search badges, popup
npm run bench          # synthetic benchmark (benchmark/README.md); bench:real, bench:amtso, bench:load too
npm run icons     # regenerate icons/*.png from icons/icon.svg + theme colours
npm run build     # dist/chrome + dist/firefox
npm run lint:firefox   # Mozilla web-ext lint on dist/firefox (0 errors, 0 warnings)
npm run psl       # regenerate src/shared/psl-data.js from tools/data/public_suffix_list.dat
```

`npm run e2e` looks for Playwright's cached Chromium. To use a different binary, set `HS_CHROMIUM`.

## What is stubbed or not built yet

- **Full-URL reputation**: [src/reputation/webrisk.js](src/reputation/webrisk.js) is a stub with a
  stable interface. The TODO there lays out the Google Web Risk **Update API** design: a server-side
  key, a signed local hash-prefix snapshot, local lookups, and full-hash confirmation through our
  proxy so the URL never leaves the device. Do **not** use the Safe Browsing API (non-commercial).
- **Known-bad extension list** ([src/audit/known-bad.json](src/audit/known-bad.json)) is **empty on
  purpose**. Until a signed, reviewed list is published, the audit relies on the
  heuristic alone. Do not paste IDs from old reports: many hijacked extensions were cleaned in a
  later version, and flagging them would be a false alarm.
- **Download hash reputation**: the risky-download check judges names, types and sources only; a
  file-hash lookup needs a licensed hash feed and a server. Planned later.
- **Signed config endpoint**: the client side is built and tested; the server, key and
  `CONFIG_URL` are server-side work, not enabled yet.
- **Planned (Phase C)**: logo similarity; Solana / other non-EVM wallet decoding. A consent-based
  "report a false alarm" button needs the server first.
- **Brand colour**: `#06b6d4` is a placeholder Hamyra cyan. Change it in
  [src/shared/theme.js](src/shared/theme.js), then run `npm run icons`.

## Honest limits

What each layer is for, so nobody reads more into the extension than it does:

| Capability | Browser extension (this project) | Endpoint security on the computer |
|---|---|---|
| Dangerous-site list (domain level) | Yes, bundled, applied by the browser (DNR) | – |
| Fake login / scam / ClickFix / skimmer / wallet rules on the page | Yes | – |
| Risky download by **name, type and source** | Yes (pauses it, user decides) | – |
| Scanning the **content** of a downloaded file (malware, EICAR, stealers) | **No.** AMTSO malware test files pass the extension by design | Planned: on-demand ClamAV / YARA-X, alongside Defender |
| Stopping `browser → powershell / mshta` after a ClickFix paste | Clipboard guard only (in-page) | Planned: process-chain rule |
| Malware already on the PC (stealer, RAT, bad extension installed outside the browser) | No | Planned |

- **Measured on real, independent pages, the in-page rules catch a minority of phishing.** On a
  held-out PhreshPhish sample never used to build or tune the rules (999 phishing / 994 benign
  pages captured Sep–Dec 2025, replayed offline; `benchmark/results/historical-0.8.2-fresh.md`):
  Hamyra flagged **11.3%** of phishing pages (in-page rules alone 8.5%), Chrome Safe Browsing alone
  5.6% (checked today, so it has had months to list them), either of the two 16.2%. False positives:
  **0.7%**, all warnings, no blocks. Half of the in-page catches are one campaign (Trezor / Ledger
  "Official Site®" pages, rule R17), which was also in the sample R17 was designed from. Without it
  the in-page rules caught about 3.5%. On the earlier development sample (before R17) Hamyra caught
  5.0% with 1.5% false positives. Most missed pages ask for no password at all (fake shops,
  support-number spam, "free game currency"), and 18% draw themselves with scripts the replay
  cannot run (`gap-analysis-0.8.2-fresh.md`). The 7 holdout false positives (password over http ×2,
  a scareware phrase, a ClickFix phrase, a .gov.br look-alike check, a "Google" brand mention, a
  copied-site check) are open items, deliberately not tuned on the holdout.
- On real popular and long-tail sites (Chrome 412 + 437 pages, Firefox 231 + 231) no warning was
  shown (rule of three: below ~0.7–1.3%). Login pages with Google / Facebook / Apple buttons in
  English, Chinese, Japanese, Korean and Bangla: `social-login-*.md`.
- These are heuristics. They catch the common ClickFix, look-alike, seed-phrase and exfil patterns.
  A new lure wording, a brand that is not in the list, a page that asks for nothing secret (a
  "call this number" scam), or a page that copies through an unusual API can get past them.
- The dangerous-site list is only as fresh as the extension release until the signed config
  endpoint is live; after that, a daily signed delta adds new domains (still not real time). Phishing domains often live for
  hours, so the in-page rules and DNS-level filtering still do most of the work on brand-new domains. The
  public lists can contain mistakes; "Continue anyway" exists for that.
- The pop-up blocker hooks `window.open` in the page's own JS world: an ad script that grabs a
  fresh `window.open` from a new iframe, or a "tab-under" (the page opens your link in a new tab
  and turns the current tab into the ad), gets past it. Ads shown inside the page are left alone.
- ClickFix kits change their look constantly (fake Cloudflare, fake Google reCAPTCHA, fake "fix
  your camera", fake browser update, FileFix). The fake-CAPTCHA rule only knows today's shapes.
  The rule that does not depend on the look is the clipboard guard: whatever the page looks like,
  writing a shell command to the clipboard plus "Win+R / paste" instructions is blocked. The last
  layer is endpoint security on the computer stopping `browser → powershell/mshta`.
- The extension is not an ad blocker. A malicious ad is caught by DNS-level filtering when its domain is on
  a feed, or by these rules once the landing page asks for a secret.
- The clipboard hook runs in the page's own JS world, so a determined attacker can get around it.
  That is why DNS-level filtering blocks the host first and, later, endpoint security on the computer blocks the
  `browser → powershell/mshta` execution chain.
- The card-skimmer guard sees only what runs in the page. A skimmer that copies the card
  digit-by-digit, encrypts it with its own key, or sends it from a service worker gets past it, and
  malware on the PC (a stealer or a malicious extension) is outside the page entirely: that is the
  job of endpoint security on the computer. A shop that sends card numbers to an unusual processor we do not know
  would be stopped (fail-safe); add the processor to the list in `clipboard-hook.js`.
- R13/R14/R15 judge what a page looks like. A kit that loads its real content only after a click,
  or shows a clean page to new visitors (cloaking), is not seen.
- The wallet guard wraps the wallet's `request()` in the page's own JS world: a kit that reaches an
  unwrapped provider, or forges our reply event, gets past it. It decodes only the EVM shapes
  listed above (no Solana, no unusual drainer contracts that look like a normal call), and an
  attacker who is on the dApp list's domain (a hacked front end) is not asked about approvals. The
  wallet's own screen and tools like revoke.cash remain the last check.
- "Sign out of all sites" clears this browser only. It cannot end a session that malware already
  copied to another machine, and it does not remove a stealer from the PC (an antivirus's job).
- The risky-download check reads only the file name, type and source. A malicious file with an
  ordinary name (`setup.exe`, `invoice.zip`) from an ordinary-looking site is not flagged; the
  browser's own download protection and Windows Defender judge the content. A very small file may
  finish before it can be paused (the page then offers to delete it; it has not been opened).
- Never market this as "blocks all phishing". See docs/01-threat-model.md for the honest claim.

## Store notes (later)

Content scripts on every site mean an in-depth Chrome Web Store review. Justify each permission and
describe the extension as **security / anti-phishing**, never as an ad blocker. Firefox AMO needs the
`gecko.id` in `manifest.json` to be replaced with a real one.
