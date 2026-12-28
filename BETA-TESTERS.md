# DhalGuard beta: guide for testers

Thank you for testing. This beta is a browser extension that warns you about fake login pages,
scam pages, "paste this command" tricks and risky downloads. Your job is simple: **use your browser
normally for two weeks and tell us whenever Hamyra gets something wrong.**

## What it does, and what it does not

| Does | Does not |
|---|---|
| Blocks sites on a list of known dangerous sites | Scan files on your computer (it is not an antivirus; keep Windows Defender on) |
| Warns on fake login pages (bKash, Nagad, banks, Facebook, Google and others) | Block ads or trackers (it is not an ad blocker) |
| Stops "press Win+R and paste" (ClickFix) tricks | Catch every scam: no product does. Stay careful |
| Pauses risky downloads (for example `bill.pdf.exe`) and asks you | Send your browsing anywhere: nothing leaves your computer |
| Warns before a crypto wallet gives away all your tokens | Replace your browser's own protection (keep it on) |

## Install

You get a zip file from the Hamyra team: `dhalguard-<version>-chrome.zip` (Chrome, Edge, Brave)
or `dhalguard-<version>-firefox.zip`. Use only the file the team sends you. The team also sends a
short SHA-256 code; on Windows you can check it with `certutil -hashfile <file>.zip SHA256` (the two
codes must match).

**Chrome, Edge or Brave**
1. Unzip the file into a folder you will keep (for example `Documents\HamyraShield`). Do not delete
   this folder later, or the extension stops working.
2. Open `chrome://extensions` (Edge: `edge://extensions`).
3. Turn on **Developer mode** (top right in Chrome, left side in Edge).
4. Click **Load unpacked** and choose the folder from step 1.
5. Pin it: click the puzzle icon in the toolbar, then the pin next to DhalGuard.
6. A welcome page opens. Choose English or বাংলা.

The browser may say "Disable developer mode extensions" from time to time. That is normal for a
beta that is not in the store yet; click **Cancel** (keep it on).

**Firefox** (beta only): open `about:debugging#/runtime/this-firefox`, click **Load Temporary
Add-on…** and choose `manifest.json` inside the Firefox folder from the zip. Firefox removes it when
it restarts, so load it again after a restart.

## What to test

- **Just browse as usual**: Facebook, YouTube, news, bank and bKash/Nagad sites, shopping, office
  work. Most days you should see nothing at all. That is the goal.
- **A warning on a site you know is real** (your bank, your office site, a shop you trust) is the
  most useful thing you can report. It is called a false alarm.
- **A slow page or a broken site** that works when you switch Hamyra off (click the icon, Settings
  or Protection tab) is also important.
- **Look at the popup** now and then: is the language clear? Do the numbers make sense?

**Never visit a scam site on purpose to test.** If you receive a suspicious link, send it to us
instead of opening it.

## How to report

**Easiest:** every Hamyra warning has a small link **"Wrong warning? Copy a report"**. Click it, then
paste the text into the chat the team gave you (WhatsApp / Messenger / email) and add one line on what
was wrong. It contains only the site name, which rule fired, the Hamyra version, your browser and the
time: never the full address, the page or anything you typed.

For anything else (a slow or broken site, a blocked pop-up you wanted), send:

1. What happened, in one line ("Warning on my bank's login page").
2. The site address (only the start is enough, for example `www.examplebank.com.bd`).
3. A screenshot of the warning or the problem.
4. Browser (Chrome / Edge / Firefox) and the date and time.

Do not send passwords, PINs, OTPs or screenshots that show them.

If you trust a site that Hamyra warned about, you can click **I trust this site** on the warning.
Please still report it, so we can fix the rule for everyone.

**"Failed to fetch" on the Extensions page.** With developer mode on, Chrome's Extensions page can list
errors such as `Uncaught (in promise) TypeError: Failed to fetch` at `src/content/clipboard-hook.js`.
That is a request made by the website itself that failed (the site's server, an ad blocker or the
network stopped it). Hamyra checks every request a page sends, to catch logins or card numbers sent to
phishing collectors, so Chrome names Hamyra's file as the place the request passed through. The site
behaves the same as without Hamyra. You don't need to report these. When Hamyra itself stops a request,
the message says "Blocked by DhalGuard" instead.

## What is new in 0.10.0

- Sites on free hosting whose name copies a brand (for example a "MetaMask support" or "Coinbase
  verify" page) get a warning even before they ask for anything.
- Pages offering free game diamonds, Robux or UC ("generators") get a warning. They do not work and
  try to steal your game account.
- A page that gives an ordinary mobile number as bKash / Nagad / bank "customer care" gets a warning.
- More brands are protected (108, including more Bangladeshi banks, parcel companies, games and wallets).
- A new on-device check looks at sign-in pages that no other rule caught. It can only warn, never
  block, and it runs on your computer. If it warns on a real site, please press "Copy a report".

## What was new in 0.9.0

- Pages that send **this tab** to an ad when you click a video or empty space are stopped (before,
  only new ad tabs were stopped). A small note in the corner says so, with "Allow on this site".
- A government or university site that sends you to another site **by itself** shows a warning
  first: hacked official sites do this to send people to gambling or scam pages. You can still go.
- Fake office / university webmail sign-in pages (Zimbra, Roundcube…) on free hosting are blocked.
- More known dangerous sites (about 722,000).
- Ordinary downloads from sites like Google Flow, Photos or Canva no longer get a warning.

## Your privacy

Hamyra works on your computer only. It does not send the sites you visit, your passwords or your
files to us or anyone else. It remembers only: your settings, simple counters, sites you chose to
trust or block, and sites where it caught a problem (for 30 days). Details: `PRIVACY-REVIEW.md` in
the zip.

## Remove it

`chrome://extensions` (or `edge://extensions`) → DhalGuard → **Remove**. Everything it stored
is deleted with it.
