<div align="center">

<img src="docs/images/logo.png" width="96" alt="DhalGuard logo">

# DhalGuard

### Made in Bangladesh, for the scams Bangladesh actually sees.
বাংলাদেশে তৈরি, বাংলাদেশের প্রতারণা চিনে।

**The browser shield built for bKash, Nagad and Bangladeshi bank scams.**<br>
Bangladesh's own anti-scam browser extension. Private by design.<br>
Free and open source, for Chrome, Edge and Firefox, in English and বাংলা.

[**Download for Chrome**](https://github.com/Ibrahimkhalill/dhalguard/releases/latest) ·
[Website](https://dhalguard.vercel.app) ·
[Real-world test results](docs/BENCHMARK.md) ·
[Privacy](https://dhalguard.vercel.app/privacy) ·
[বাংলায় পড়ুন](#বাংলা)

![Version](https://img.shields.io/github/v/release/Ibrahimkhalill/dhalguard?label=version&color=06b6d4)
![Manifest V3](https://img.shields.io/badge/manifest-V3-0e7490)
![No tracking](https://img.shields.io/badge/tracking-none-0e7490)
![No root certificate](https://img.shields.io/badge/HTTPS%20interception-never-0e7490)
![License](https://img.shields.io/badge/license-Apache--2.0-0e7490)

</div>

<p align="center"><img src="docs/images/block.png" width="820" alt="DhalGuard blocking a fake bKash page"></p>

## What it stops

| Threat | What you see |
|---|---|
| **Fake login pages** that copy bKash, Nagad, Rocket, banks, Facebook, Google, Microsoft and other brands | Full-page block before you type a PIN, password or OTP |
| **Known dangerous sites**, from a built-in list of about **722,000** phishing, scam and malware domains | The site never opens |
| **ClickFix**: "verify you are human" pages that put a command in your clipboard and ask you to paste it into Run, PowerShell or Terminal | Blocked, and the command is removed from your clipboard |
| **Data theft on the page**: passwords or card numbers sent to a Telegram bot or another site, card skimmers, crypto wallet drainers, seed-phrase pages | Request stopped, warning shown |
| **Pop-up ad tabs** that open a scam page when you click anywhere | The tab is closed quietly |
| **Ads**: about 54,000 ad-network domains behind pop-unders and scam redirects (EasyList), ad boxes on pages, YouTube video ads and Facebook "Sponsored" posts. One "Ad blocker" switch covers all of them, pop-up ad tabs included | The ad never loads or is hidden; if a link sends you to an ad network, you see our page instead |
| **Scam messages**: paste or right-click an SMS, WhatsApp or Messenger text | "Scam", "Suspicious" or "No common scam signs", checked on your device |
| **Brand-new look-alike sites**: names like a bank or wallet that first appeared in public certificate logs in the last 30 days | A warning (not a block) |
| **Risky downloads** started from a page we already warned about | Paused until you decide |
| **Harmful extensions** you already have installed (optional check) | Risky ones listed with the reason |

<p align="center">
<img src="docs/images/clickfix.png" width="49%" alt="ClickFix command blocked">
<img src="docs/images/popup.png" width="49%" alt="DhalGuard popup">
</p>

## How it compares to carrier and DNS filters

Many "safe internet" services filter at the network: they work only on one mobile operator, and some install a root certificate to read your HTTPS traffic. DhalGuard works the other way:

- **Any network.** Home WiFi, broadband, any SIM, roaming. Protection lives in the browser, not on one carrier's network.
- **No HTTPS interception, no root certificate, ever.** We cannot read your encrypted traffic and never try to.
- **On-device.** Pages are checked inside your browser. No URL, page content or browsing history is sent to us or anyone else. The [privacy audit](docs/BENCHMARK.md#privacy) checks this on every release.

## Real-world results

These are measured on real websites we did not write, in a throwaway browser profile. They were measured on version 0.10.0, before the ad-network blocker was added in 0.11.0. Full method, confidence intervals and limits: **[docs/BENCHMARK.md](docs/BENCHMARK.md)**.

| What we measured | Result |
|---|---|
| False alarms on 185 popular real websites (Tranco top list + official BD bank, MFS, telco, gov sites) | **0** (95% upper bound ≈ 1.6%) |
| False alarms on 182 real Bangladeshi login, payment and checkout pages (40 banks, 10 MFS, 5 telcos, 19 shops) | **0** |
| Independent phishing sample: 999 real phishing pages from the PhreshPhish dataset, never used for tuning | DhalGuard **11.3%**, Chrome Safe Browsing 5.6%, **both together 16.2%** |
| False alarms on the 994 real benign pages of that sample | 0.7% (all were warnings, none were blocks) |
| Page load time on 19 real sites | Median **+23 ms**, inside network noise |
| Network requests made by the extension while browsing | **0** |

**What these numbers mean, honestly:**

- DhalGuard **adds** to Chrome's own Safe Browsing. It does not replace it, and it does not catch most phishing on its own. On real phishing, both layers together caught about 1 in 6 pages; many phishing kits show a blank page to automated visitors, so real coverage for a person is likely higher, but we have not measured that.
- On our own 402-case test suite every threat is caught. That suite was written by us, so it proves the rules work as designed, **not** real-world coverage. We never quote it as a detection rate.
- No protection is 100%. DhalGuard is not an antivirus and does not replace Microsoft Defender.

## Install

### Chrome, Brave, Opera (from this page)

1. Download **`dhalguard-<version>-chrome.zip`** from the [latest release](https://github.com/Ibrahimkhalill/dhalguard/releases/latest).
2. Unzip it to a folder you will keep (for example `Documents\DhalGuard`). Do not delete the folder later.
3. Open `chrome://extensions`, turn on **Developer mode** (top right).
4. Click **Load unpacked** and pick the unzipped folder (the one that contains `manifest.json`).
5. Pin DhalGuard from the puzzle-piece menu. It is on straight away.

Chrome shows a "developer mode extensions" notice for extensions installed this way. That is normal. A Chrome Web Store version is planned.

### Microsoft Edge

The Edge Add-ons version is in review. Until it is live, use the same zip and steps as Chrome at `edge://extensions`.

### Firefox

Download **`dhalguard-<version>-firefox.zip`**, open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on** and pick the zip. Firefox removes temporary add-ons when it restarts; a signed Firefox version is planned.

**Check your download (optional):** each release lists SHA-256 checksums. In PowerShell: `Get-FileHash .\dhalguard-<version>-chrome.zip`.

## Privacy in one paragraph

DhalGuard keeps your settings, the sites you trust or block, simple counts, and for 30 days the sites where it caught something. All of it stays on your device. It makes no network requests while you browse, has no analytics, no account and no crash reporter. The only thing that ever leaves your device is a report you send yourself with **"Report this site as a scam"** or **"Wrong warning? Report it"**: the page address without anything after `?` or `#`, the version, the rule that fired and your note if you write one. In Firefox, the browser asks your permission first. Our report service does not store your IP address. Full policy: [dhalguard.vercel.app/privacy](https://dhalguard.vercel.app/privacy).

## Permissions and why

| Permission | Why |
|---|---|
| Read pages on all sites | Phishing can appear on any site; each page is checked on the device |
| `declarativeNetRequest` | Blocks known dangerous domains before they load |
| `storage` | Settings and lists, kept locally |
| `downloads` | Pauses a risky download so you can decide |
| `alarms` | A daily check for a signed, data-only list update (off in this version) |
| `activeTab` | The popup shows the status of the current tab |
| `management` (optional) | Only if you run the extension check |
| `browsingData` (optional) | Only if you choose to clear a scam site's cookies |

## Open source

The full extension source is in this repository, so anyone can check what it does with their pages. Start with:

| Folder | What is in it |
|---|---|
| [`src/shared/detect.js`](src/shared/detect.js) | The detection rules (pure functions, unit-tested) |
| [`src/content/`](src/content/) | What runs on each page: the checks, the warning UI, the clipboard and pop-up guards |
| [`src/background.js`](src/background.js) | The service worker: blocklist rules, download checks, pop-up safety net |
| [`src/blocklist/`](src/blocklist/) | The bundled list of known dangerous domains and its licences |
| [`test/`](test/) | 195 unit tests and 65 browser end-to-end tests |
| [`benchmark/`](benchmark/) | The test suite and real-world measurements behind [docs/BENCHMARK.md](docs/BENCHMARK.md) |

### Build from source

Requires Node.js 20 or newer.

```bash
npm ci
npm test               # unit tests
npm run package        # builds dist/chrome, dist/firefox and the release zips
npm run e2e            # Chrome end-to-end tests (needs a local Chromium or Chrome)
```

Load `dist/chrome` with **Load unpacked**. Developer notes: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Some benchmark and list-building scripts read feed files from our separate threat-intel pipeline, which is not part of this repository.

## Report a wrong warning or a missed scam

In the extension: **"Report this site as a scam"** in the popup, or **"Wrong warning? Report it"** on a warning. We check every report by hand; a report never blocks a site by itself. You can also open an [issue](https://github.com/Ibrahimkhalill/dhalguard/issues). Please do not post live scam links in public issues: write the domain with brackets, like `bkash-bonus[.]example`.

---

## বাংলা

**বাংলাদেশে তৈরি, বাংলাদেশের প্রতারণা চিনে।**

**DhalGuard** একটি ফ্রি ও ওপেন সোর্স ব্রাউজার এক্সটেনশন, যা ভুয়া লগইন পেজ, প্রতারণা ও ম্যালওয়্যার সাইট থেকে আপনাকে রক্ষা করে: পিন, পাসওয়ার্ড বা টাকা হারানোর আগেই। সব যাচাই আপনার ডিভাইসেই হয়; আপনি কী ব্রাউজ করেন, তা কোথাও পাঠানো হয় না।

<p align="center"><img src="docs/images/block-bn.png" width="720" alt="DhalGuard ভুয়া বিকাশ পেজ আটকাচ্ছে"></p>

**যা আটকায়:** নকল বিকাশ, নগদ, রকেট, ব্যাংক ও অন্যান্য ব্র্যান্ডের লগইন পেজ; প্রায় ৭ লাখ ২২ হাজার পরিচিত বিপজ্জনক সাইট; "আপনি মানুষ কি না" নামে কমান্ড পেস্ট করানোর ফাঁদ (ClickFix); পাসওয়ার্ড বা কার্ড নম্বর চুরি; পপ-আপ বিজ্ঞাপন ট্যাব ও বিজ্ঞাপন (YouTube ও Facebook-এর বিজ্ঞাপনসহ); ঝুঁকিপূর্ণ ডাউনলোড। SMS, WhatsApp বা Messenger-এর মেসেজ প্রতারণা কি না, তা-ও যাচাই করতে পারেন।

**যেকোনো নেটওয়ার্কে কাজ করে:** বাসার WiFi, ব্রডব্যান্ড, যেকোনো সিম। আমরা কখনো আপনার HTTPS ডেটা খুলে দেখি না, কোনো রুট সার্টিফিকেট ইনস্টল করি না।

**সৎ ফলাফল:** ১৮৫টি জনপ্রিয় সাইট ও ১৮২টি বাংলাদেশি লগইন পেজে একটিও ভুল সতর্কতা নেই। আসল ফিশিং পেজে DhalGuard গুগলের Safe Browsing-এর সাথে মিলে কাজ করে, বিকল্প হিসেবে নয়। কোনো সুরক্ষাই ১০০% নয়; এটি অ্যান্টিভাইরাসের বিকল্প নয়। বিস্তারিত: [docs/BENCHMARK.md](docs/BENCHMARK.md)।

### Chrome-এ ইনস্টল

1. [Latest release](https://github.com/Ibrahimkhalill/dhalguard/releases/latest) থেকে **`dhalguard-<version>-chrome.zip`** ডাউনলোড করুন।
2. ফাইলটি আনজিপ করে এমন একটি ফোল্ডারে রাখুন যা পরে মুছবেন না।
3. `chrome://extensions` খুলে ওপরে ডানে **Developer mode** চালু করুন।
4. **Load unpacked** চেপে আনজিপ করা ফোল্ডারটি (যেটিতে `manifest.json` আছে) বেছে নিন।
5. পাজল আইকন থেকে DhalGuard পিন করে রাখুন। এটি সঙ্গে সঙ্গেই চালু হয়ে যায়।

Edge-এ একই ধাপ, শুধু `edge://extensions`-এ। Edge Add-ons স্টোরের ভার্সন রিভিউতে আছে।

---

## License

Code: [Apache License 2.0](LICENSE). You may use, change and share it, including commercially.

The **DhalGuard name and logo are not covered** by the license (Apache 2.0, section 6): a fork must use its own name and icon. See [TRADEMARKS.md](TRADEMARKS.md) and [NOTICE](NOTICE).

<sub>DhalGuard is made by Hamyra in Bangladesh. Blocklist data: CERT Polska, Phishing.Database (MIT), Polkadot.js phishing list (Apache-2.0), PhishDestroy destroylist (CC BY 4.0); ad-network domains from EasyList (CC BY-SA 3.0, `src/blocklist/adnet-NOTICE.txt`); full notices ship in the extension (`src/blocklist/NOTICE.txt`). Phishing test sample: PhreshPhish (Dalton et al., 2025, CC BY 4.0). Tranco list for popular sites.</sub>
