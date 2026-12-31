/* DhalGuard — brands we protect. Remote config can add more (HamyraConfig.brandsAdd).
 *
 *   sector    mfs | bank | telco | ecommerce | freelance | crypto | social | email | global.
 *             R2 (PIN/OTP/card on the wrong origin) applies to mfs + bank; R7 to telco.
 *   bank      true for an MFS that is also a bank (internet-banking password counts for R2).
 *   keywords  matched (after homoglyph folding) inside the HOSTNAME of a page that asks for a
 *             secret. Keep them distinctive: short/generic words cause false alarms
 *             ("robi", "ebl", "wise", "tap" are deliberately NOT keywords).
 *   claims    words that count as the page "claiming" the brand in its title / field labels.
 *             Default: name + keywords. Set explicitly when the name is a common word.
 *   domains   official registrable domains (the brand's site and all subdomains).
 *   legit     regexes for official registrable domains with many TLDs (google.co.uk).
 *   related   legit hosts that contain the keyword but are NOT the brand's login (other
 *             companies one typo away, or user-content/cloud hosting of the same company):
 *             the brand is skipped for them and the page is judged by the other rules.
 *   ignore    real words one edit away from a keyword, never treated as a typo-squat.
 *
 * Domain verification (2026-12-24):
 *   W = Wikidata P856 official website, C = curl reached the brand's live site,
 *   R = restricted-registration ccTLD (.com.bd / .gov.bd: only the entity can register),
 *   M = medium confidence (cert SAN / developer docs) — to be confirmed in a real payment.
 * Old domains that no longer resolve (janatabank-bd.com, ificbankbd.com) are deliberately NOT
 * listed: an expired domain can be re-registered by an attacker.
 * Domains here must never include user-content hosts (sharepoint.com, googleusercontent.com,
 * blogger.com …): anyone can publish there. See HamyraIntel.userContentHosts.
 */
(function (root) {
  const BRANDS = [
    // ---- Mobile financial services ------------------------------------------------------
    { id: "bkash", name: "bKash", sector: "mfs", keywords: ["bkash"],
      domains: [/* payment.bkash.com = live checkout, owner-confirmed 2026-12-24 */ "bkash.com",
                /* M: tokenized/checkout API hosts (cert SAN) */ "bka.sh"], ignore: ["bash", "kash", "bkash"] }, // W C
    { id: "nagad", name: "Nagad", sector: "mfs", keywords: ["nagad"],
      domains: ["nagad.com.bd",
                /* payment.mynagad.com:30000 = live checkout, owner-confirmed 2026-12-24 */ "mynagad.com"], ignore: ["nagar", "nagda", "naga"] }, // W C R
    { id: "rocket", name: "Rocket / Dutch-Bangla Bank", sector: "mfs", bank: true, keywords: ["dutchbangla", "dbbl"],
      claims: ["rocket", "dutch-bangla", "dutch bangla", "dutchbangla", "dbbl"], domains: ["dutchbanglabank.com"] }, // W C
    { id: "upay", name: "Upay", sector: "mfs", keywords: ["upaybd"], claims: ["upay", "upaybd"], domains: ["upaybd.com"] }, // W
    { id: "tap", name: "Trust Axiata Pay (tap)", sector: "mfs", keywords: ["trustaxiata"],
      claims: ["trust axiata", "trustaxiata"], domains: ["tap.com.bd"] }, // R M

    // Other MFS on Bangladesh Bank's official list (bb.org.bd paysystems page, 2026-12-24).
    // Their app/brand names are often generic words, so they are claim-only (no hostname keyword
    // except the bank's own name). Not added: LENDEN (lenden.com.bd is an unrelated crowdfunding
    // site), mycash.com.bd (serves another company's page); MYCash uses Mercantile's own domain.
    { id: "mycash", name: "MYCash (Mercantile Bank)", sector: "mfs", bank: true, keywords: ["mercantilebank"],
      claims: ["mycash", "mercantile bank"], domains: ["mblbd.com"] }, // C
    { id: "firstcash", name: "FirstCash (First Security Islami Bank)", sector: "mfs", bank: true, keywords: ["fsibplc"],
      claims: ["first security islami bank", "fsib"], domains: ["fsibplc.com", "fsiblbd.com"],
      related: ["firstcash.com"] }, // C (fsiblbd.com -> fsibplc.com)
    { id: "okwallet", name: "OK Wallet (One Bank)", sector: "mfs", bank: true, keywords: ["okwallet"],
      claims: ["ok wallet", "okwallet", "one bank"], domains: ["okwallet.com.bd", "onebank.com.bd"] }, // C R; onebank.com.bd owner-confirmed
    { id: "aibl", name: "Islamic Wallet (Al-Arafah Islami Bank)", sector: "mfs", bank: true, keywords: ["alarafah"],
      claims: ["al-arafah", "al arafah", "alarafah", "aibl", "islamic wallet"], domains: ["aibl.com.bd"] }, // C R; owner: aibl.com.bd/islamic-wallet/
    { id: "meghna", name: "Meghna Pay (Meghna Bank)", sector: "mfs", bank: true, keywords: ["meghnabank"],
      claims: ["meghna bank", "meghnabank", "meghna pay", "meghnapay"], domains: ["meghnabank.com.bd"] }, // C R; owner: meghnabank.com.bd/meghna-pay

    // ---- Banks (BD) ----------------------------------------------------------------------
    { id: "sonali", name: "Sonali Bank", sector: "bank", keywords: ["sonalibank"], domains: ["sonalibank.com.bd"] }, // W R
    { id: "janata", name: "Janata Bank", sector: "bank", keywords: ["janatabank"], domains: ["jb.com.bd", "janatabank-bd.com"],   // janatabank-bd.com: JB One internet banking, mail, careers; linked from jb.com.bd (curl 2026-12-28; R11 FP in the BD login run)
      related: ["janatabank.com.np"] }, // C R
    { id: "agrani", name: "Agrani Bank", sector: "bank", keywords: ["agranibank"], domains: ["agranibank.org"] }, // W
    { id: "rupali", name: "Rupali Bank / RupaliCash", sector: "bank", keywords: ["rupalibank"], claims: ["rupali bank", "rupalibank", "rupalicash"], domains: ["rupalibank.org", "rupalibank.com.bd"] }, // W C R; owner: rupalibank.com.bd/mobile_banking.php
    { id: "brac", name: "BRAC Bank", sector: "bank", keywords: ["bracbank"], domains: ["bracbank.com"] }, // W C
    { id: "city", name: "City Bank", sector: "bank", keywords: ["citybank"], ignore: ["citibank"], domains: ["citybankplc.com", "thecitybank.com"],
      related: ["citibank.com", "citi.com", "citigroup.com", "citibank.co.uk", "citibankonline.com"] }, // C (thecitybank.com -> citybankplc.com)
    { id: "islami", name: "Islami Bank / mCash", sector: "bank", keywords: ["islamibank"], claims: ["islami bank", "islamibank", "mcash"], domains: ["islamibankbd.com"] }, // C
    { id: "ebl", name: "Eastern Bank", sector: "bank", keywords: ["easternbank"], claims: ["eastern bank", "easternbank"],
      domains: ["ebl.com.bd"], related: ["easternbank.com"] }, // C R
    { id: "prime", name: "Prime Bank / MyPrime", sector: "bank", keywords: ["primebank"], claims: ["prime bank", "primebank", "myprime"],
      domains: ["primebank.com.bd", /* MyPrime app; owner-provided, did not load for us (curl/Chrome) — R */ "myprime.com.bd"],
      related: ["primebank.co.ke"] }, // R; owner: primebank.com.bd/meet-prime-bank
    { id: "mtb", name: "Mutual Trust Bank", sector: "bank", keywords: ["mutualtrust"], domains: ["mutualtrustbank.com", "mtb.com.bd"] }, // W C R
    { id: "bankasia", name: "Bank Asia", sector: "bank", keywords: ["bankasia"], domains: ["bankasia-bd.com"] }, // C
    { id: "dhaka", name: "Dhaka Bank", sector: "bank", keywords: ["dhakabank"], domains: ["dhakabank.com.bd", "dhakabankltd.com"] }, // W C R
    { id: "ific", name: "IFIC Bank", sector: "bank", keywords: ["ificbank"], domains: ["ificbank.com.bd"] }, // C R
    { id: "southeast", name: "Southeast Bank / TeleCash", sector: "bank", keywords: ["southeastbank"],
      claims: ["southeast bank", "southeastbank", "telecash"], domains: ["southeastbank.com.bd", "telecash.com.bd"],
      related: ["southeastbank.com", "telecash.de"] }, // R; telecash.com.bd C R
    { id: "pubali", name: "Pubali Bank", sector: "bank", keywords: ["pubalibank", "pubalibangla"], domains: ["pubalibangla.com"] }, // W
    { id: "ucb", name: "United Commercial Bank (UCB)", sector: "bank", keywords: ["ucbbank"], claims: ["united commercial bank", "ucb bank"],
      domains: ["ucb.com.bd"] }, // C R
    // More BD banks, 2026-12-28: C = curl reached the site and its <title> named the bank.
    // Not added: guesses that did not load or loaded someone else (modhumotibank.com is a domain for
    // sale; onebank.com.bd, nccbank.com.bd, midlandbankbd.net, krishibank.org.bd did not answer).
    { id: "jamuna", name: "Jamuna Bank", sector: "bank", keywords: ["jamunabank"], claims: ["jamuna bank"], domains: ["jamunabankbd.com"] }, // C
    { id: "trust", name: "Trust Bank", sector: "bank", keywords: ["tblbd"], claims: ["trust bank plc", "trust bank limited"], domains: ["tblbd.com"] }, // C
    { id: "exim", name: "EXIM Bank Bangladesh", sector: "bank", keywords: ["eximbankbd"], claims: ["export import bank of bangladesh", "exim bank bangladesh"], domains: ["eximbankbd.com"] }, // C
    { id: "sjibl", name: "Shahjalal Islami Bank", sector: "bank", keywords: ["sjibl", "shahjalalbank"], claims: ["shahjalal islami"], domains: ["sjiblbd.com"] }, // C
    { id: "fsib", name: "First Security Islami Bank", sector: "bank", keywords: ["fsibl", "fsibplc"], claims: ["first security islami"], domains: ["fsiblbd.com", "fsibplc.com"] }, // C (fsiblbd.com -> fsibplc.com)
    { id: "sibl", name: "Social Islami Bank", sector: "bank", keywords: ["siblbd"], claims: ["social islami bank"], domains: ["siblbd.com"] }, // C
    { id: "sbac", name: "SBAC Bank", sector: "bank", keywords: ["sbacbank"], claims: ["sbac bank"], domains: ["sbacbank.com"] }, // C
    { id: "standardislami", name: "Standard Islami Bank", sector: "bank", keywords: ["standardbankbd"], claims: ["standard islami bank"], domains: ["standardbankbd.com"] }, // C
    { id: "shimanto", name: "Shimanto Bank", sector: "bank", keywords: ["shimantobank"], claims: ["shimanto bank"], domains: ["shimantobank.com"] }, // C
    { id: "communitybd", name: "Community Bank Bangladesh", sector: "bank", keywords: ["communitybankbd"], claims: ["community bank bangladesh"], domains: ["communitybankbd.com"] }, // C
    { id: "padma", name: "Padma Bank", sector: "bank", keywords: ["padmabank"], claims: ["padma bank"], domains: ["padmabankbd.com"] }, // C
    { id: "globalislami", name: "Global Islami Bank", sector: "bank", keywords: ["globalislamibank"], claims: ["global islami bank"], domains: ["globalislamibankbd.com"] }, // C
    { id: "nrbbank", name: "NRB Bank", sector: "bank", keywords: ["nrbbank"], claims: ["nrb bank"], domains: ["nrbbankbd.com"] }, // C
    { id: "scb", name: "Standard Chartered", sector: "bank", keywords: ["standardchartered"], claims: ["standard chartered"], domains: ["sc.com"] }, // W C
    { id: "hsbc", name: "HSBC", sector: "bank", keywords: ["hsbc"], domains: ["hsbc.com"],
      legit: [/^hsbc\.(com?\.)?[a-z]{2}$/] }, // W C

    // ---- Telecom operators (free-data / OTP scams, R7) ------------------------------------
    { id: "gp", name: "Grameenphone", sector: "telco", keywords: ["grameenphone"], claims: ["grameenphone", "mygp"],
      domains: ["grameenphone.com"] }, // W C
    { id: "robi", name: "Robi / Airtel", sector: "telco", keywords: ["robiaxiata"], claims: ["robi", "airtel"], domains: ["robi.com.bd"] }, // W R
    { id: "banglalink", name: "Banglalink", sector: "telco", keywords: ["banglalink"], domains: ["banglalink.net"] }, // W
    { id: "teletalk", name: "Teletalk", sector: "telco", keywords: ["teletalk"], domains: ["teletalk.com.bd"] }, // W R

    // ---- E-commerce / freelancer payments --------------------------------------------------
    { id: "daraz", name: "Daraz", sector: "ecommerce", keywords: ["daraz"], domains: ["daraz.com.bd"],
      legit: [/^daraz\.(pk|lk|com\.np|com\.bd)$/] }, // C R
    { id: "payoneer", name: "Payoneer", sector: "freelance", keywords: ["payoneer"], domains: ["payoneer.com"] }, // W
    { id: "upwork", name: "Upwork", sector: "freelance", keywords: ["upwork"], domains: ["upwork.com"] }, // W
    { id: "fiverr", name: "Fiverr", sector: "freelance", keywords: ["fiverr"], ignore: ["fiver"], domains: ["fiverr.com"] }, // W C
    { id: "paypal", name: "PayPal", sector: "freelance", keywords: ["paypal"], domains: ["paypal.com", "paypal.me", "paypalobjects.com"],
      legit: [/^paypal\.(com?\.)?[a-z]{2}$/] }, // W
    { id: "wise", name: "Wise", sector: "freelance", keywords: ["transferwise"], claims: ["transferwise", "wise.com"],
      domains: ["wise.com", "transferwise.com"] }, // W C

    // ---- Crypto exchanges & wallets (seed phrase rule R3 also applies) -------------------
    { id: "binance", name: "Binance", sector: "crypto", keywords: ["binance"], ignore: ["finance"], domains: ["binance.com"] }, // W
    { id: "bybit", name: "Bybit", sector: "crypto", keywords: ["bybit"], domains: ["bybit.com"] }, // W C
    { id: "coinbase", name: "Coinbase", sector: "crypto", keywords: ["coinbase"], domains: ["coinbase.com"] }, // W
    { id: "kucoin", name: "KuCoin", sector: "crypto", keywords: ["kucoin"], domains: ["kucoin.com"] }, // W C
    { id: "okx", name: "OKX", sector: "crypto", keywords: ["okxcom"], claims: ["okx"], domains: ["okx.com"] }, // W C
    { id: "bitget", name: "Bitget", sector: "crypto", keywords: ["bitget"], domains: ["bitget.com"] }, // W C
    { id: "metamask", name: "MetaMask", sector: "crypto", keywords: ["metamask"], domains: ["metamask.io", "metamask.com"] }, // W C
    // hardware wallets: the top two brand targets in the PhreshPhish benchmark (fake "Official Site® |
    // Trezor Suite" / "Ledger Live Login" pages on free hosts, SentinelOne FreeDrain 2025)
    { id: "trezor", name: "Trezor", sector: "crypto", keywords: ["trezor"], ignore: ["tresor", "tresorit"],
      claims: ["trezor", "trezor suite"], domains: ["trezor.io"] }, // W C (2026-12-27)
    // "ledger" alone is an ordinary word (accounting ledgers, theledger.com): only product names count
    { id: "ledger", name: "Ledger", sector: "crypto", keywords: ["ledgerlive", "ledgerwallet"],
      claims: ["ledger live", "ledger wallet", "ledger nano", "ledger.com", "ledger recover"], domains: ["ledger.com"] }, // W C (2026-12-27)
    { id: "trustwallet", name: "Trust Wallet", sector: "crypto", keywords: ["trustwallet"], claims: ["trust wallet", "trustwallet"],
      domains: ["trustwallet.com"] }, // W C

    // ---- Social, messaging, email & global accounts ----------------------------------------
    { id: "google", name: "Google", sector: "email", keywords: ["google", "gmail"], ignore: ["email", "gmal"],
      claims: ["gmail", "google account", "sign in - google accounts"],
      domains: ["google.com", "gmail.com", "youtube.com", "withgoogle.com", "googlemail.com"],
      legit: [/^google\.(com?\.)?[a-z]{2,3}$/],
      // user content / API hosts that contain "google": judged by the other rules, not as Google itself
      related: ["googleusercontent.com", "googleapis.com", "googlesyndication.com", "googletagmanager.com", "googlevideo.com"] },
    { id: "facebook", name: "Facebook / Meta", sector: "social", keywords: ["facebook", "instagram", "whatsapp"],
      domains: ["facebook.com", "fb.com", "messenger.com", "meta.com", "instagram.com", "whatsapp.com", "whatsapp.net", "fbcdn.net"] }, // W C
    { id: "microsoft", name: "Microsoft", sector: "email", keywords: ["microsoft", "office365"], // not "outlook": outlookindia.com etc.
      claims: ["microsoft", "office365", "office 365", "outlook", "microsoft 365"],
      domains: ["microsoft.com", "live.com", "microsoftonline.com", "office.com", "outlook.com",
                "office365.com", "microsoft365.com", "azure.com", "windows.com", "xbox.com",
                /* US government cloud sign-in */ "microsoftonline.us", "office365.us"],
      // tenant / customer hosting on Microsoft infrastructure (anyone can publish there)
      related: ["sharepoint.com", "onmicrosoft.com", "azurewebsites.net", "windows.net", "azureedge.net", "azurestaticapps.net"] },
    // pCloud, qcloud (Tencent), ucloud... are one letter from "icloud" but other companies with logins.
    // Not "lcloud": l-for-i is the classic Apple phishing spelling (lcloud-maps-login.com).
    { id: "apple", name: "Apple", sector: "global", keywords: ["icloud", "appleid"],
      ignore: ["cloud", "applied", ..."abcdefghjkmnopqrstuvwxyz".split("").map((c) => c + "cloud")], claims: ["apple id", "appleid", "icloud"],
      domains: ["apple.com", "icloud.com"] },
    // listed so their own "…icloud" domains (hicloud.com, huaweicloud.com, forticloud.com) are not Apple look-alikes
    { id: "huawei", name: "Huawei", sector: "global", keywords: ["huawei"], domains: ["huawei.com", "hicloud.com", "huaweicloud.com"] }, // not myhuaweicloud.com: OBS buckets, anyone can host
    { id: "fortinet", name: "Fortinet", sector: "global", keywords: ["fortinet"], domains: ["fortinet.com", "forticloud.com"] },
    { id: "telegram", name: "Telegram", sector: "social", keywords: ["telegram"], ignore: ["telegraf"], domains: ["telegram.org", "t.me", "telegram.me"] }, // W C
    { id: "tiktok", name: "TikTok", sector: "social", keywords: ["tiktok"], domains: ["tiktok.com", "tiktokv.com"] }, // W
    { id: "linkedin", name: "LinkedIn", sector: "social", keywords: ["linkedin"], domains: ["linkedin.com", "lnkd.in"] }, // W
    { id: "x", name: "X / Twitter", sector: "social", keywords: ["twitter"], ignore: ["twister"], claims: ["twitter"], domains: ["x.com", "twitter.com"] }, // C
    { id: "discord", name: "Discord", sector: "social", keywords: ["discord"], ignore: ["discard"], domains: ["discord.com", "discord.gg", "discordapp.com"] }, // C
    { id: "steam", name: "Steam", sector: "global", keywords: ["steamcommunity", "steampowered"], claims: ["steam community", "steamcommunity", "steampowered"],
      domains: ["steamcommunity.com", "steampowered.com"] }, // C
    { id: "netflix", name: "Netflix", sector: "global", keywords: ["netflix"], domains: ["netflix.com"] }, // W C
    { id: "yahoo", name: "Yahoo", sector: "email", keywords: ["yahoo"], domains: ["yahoo.com"],
      legit: [/^yahoo\.(com?\.)?[a-z]{2}$/] }, // C
    { id: "amazon", name: "Amazon", sector: "ecommerce", keywords: ["amazon"], domains: ["amazon.com"],
      legit: [/^amazon\.(com?\.)?[a-z]{2,3}$/],
      // AWS customer hosting (S3 buckets, Cognito, Amplify): anyone can publish there
      related: ["amazonaws.com", "amazoncognito.com", "awsapps.com", "amplifyapp.com", "cloudfront.net"] },
    // ---- Global brands most targeted in PhreshPhish train-051 (target counts, 2026-12-28) ------
    // C = curl reached the official site 2026-12-28 (403 = live site behind bot protection).
    // tokens  short names matched only as a WHOLE host label ("dhl-track.top", not "madhlab"), and
    //         only when the page also names the brand (ups.edu.ec, chase-fitness.com stay quiet).
    // noTypo  skip the one-letter typo check (naver ~ never/saver).
    // Not added: Mastercard / Visa / Amex (checkout card fields name them), UPS (ups.edu.ec),
    // Santander (a city), Allegro / Kraken / Norton (common words), Salesforce (force.com tenants),
    // Dropbox / GitHub / Canva (their own domains host anyone's files: HamyraIntel.userContentHosts).
    { id: "usps", name: "USPS", sector: "global", keywords: ["usps"], claims: ["usps", "united states postal service"], domains: ["usps.com"] }, // C
    { id: "dhl", name: "DHL", sector: "global", keywords: ["dhlexpress", "dhlparcel"], tokens: ["dhl"], claims: ["dhl"],
      domains: ["dhl.com", "dhl.de"], legit: [/^dhl\.(com?\.)?[a-z]{2,3}$/] }, // C
    { id: "fedex", name: "FedEx", sector: "global", keywords: ["fedex"], ignore: ["fedez", "medex" /* medex.com.bd, BD medicine index */], domains: ["fedex.com"] }, // C
    { id: "royalmail", name: "Royal Mail", sector: "global", keywords: ["royalmail"], claims: ["royal mail", "royalmail"], domains: ["royalmail.com", "royalmail.co.uk"] }, // C
    { id: "evri", name: "Evri", sector: "global", keywords: [], tokens: ["evri"], claims: ["evri"], domains: ["evri.com"] }, // C
    { id: "robinhood", name: "Robinhood", sector: "crypto", keywords: ["robinhood"], claims: ["robinhood"], domains: ["robinhood.com"],
      related: ["robinhood.org" /* the NYC charity */] }, // C
    { id: "booking", name: "Booking.com", sector: "ecommerce", keywords: ["bookingcom"], tokens: ["booking"], claims: ["booking.com"], domains: ["booking.com"] }, // C
    { id: "att", name: "AT&T", sector: "email", keywords: ["attmail"], tokens: ["att"], claims: ["at&t", "at&amp;t", "att.net"],
      domains: ["att.com", "att.net", "currently.com"] }, // C (att.net mail -> currently.att.yahoo.com)
    { id: "naver", name: "Naver", sector: "email", keywords: ["naver"], noTypo: true, claims: ["naver", "네이버"], domains: ["naver.com", "naver.me"] }, // C
    { id: "rakuten", name: "Rakuten", sector: "ecommerce", keywords: ["rakuten"], claims: ["rakuten", "楽天"],
      domains: ["rakuten.co.jp", "rakuten.com", "rakuten-card.co.jp", "rakuten-bank.co.jp", "rakuten-sec.co.jp"], legit: [/^rakuten\.(com?\.)?[a-z]{2,3}$/] }, // C
    { id: "docusign", name: "DocuSign", sector: "global", keywords: ["docusign"], domains: ["docusign.com", "docusign.net"] }, // C
    { id: "adobe", name: "Adobe", sector: "global", keywords: ["adobe"], ignore: ["adobo"], domains: ["adobe.com", "adobe.io", "adobesign.com", "echosign.com"],
      // Adobe Experience Manager customer hosting: thousands of other companies' sites
      related: ["adobeaemcloud.com", "adobeaemcloud.net", "adobecqms.net"] }, // C
    { id: "wetransfer", name: "WeTransfer", sector: "global", keywords: ["wetransfer"], domains: ["wetransfer.com", "we.tl"] }, // C
    { id: "chase", name: "Chase", sector: "bank", keywords: ["chasebank", "chaseonline"], tokens: ["chase"],
      claims: ["chase bank", "chase online", "jpmorgan chase", "chase.com"], domains: ["chase.com"] }, // C
    { id: "wellsfargo", name: "Wells Fargo", sector: "bank", keywords: ["wellsfargo"], claims: ["wells fargo", "wellsfargo"], domains: ["wellsfargo.com", "wf.com"] }, // C
    { id: "bofa", name: "Bank of America", sector: "bank", keywords: ["bankofamerica"], claims: ["bank of america", "bankofamerica"], domains: ["bankofamerica.com"] }, // C
    { id: "lloyds", name: "Lloyds Bank", sector: "bank", keywords: ["lloydsbank"], claims: ["lloyds bank"], domains: ["lloydsbank.com", "lloydsbank.co.uk"] }, // C
    { id: "irs", name: "IRS", sector: "global", keywords: [], tokens: ["irs"], claims: ["internal revenue service", "irs.gov"], domains: ["irs.gov"] }, // C
    { id: "docomo", name: "NTT Docomo", sector: "telco", keywords: ["docomo"], claims: ["docomo", "ドコモ"], domains: ["docomo.ne.jp", "nttdocomo.co.jp"] }, // C
    { id: "spotify", name: "Spotify", sector: "global", keywords: ["spotify"], domains: ["spotify.com"] }, // C
    // ---- Games (gift / diamond / skin scams aimed at young users, BD included) -----------------
    { id: "roblox", name: "Roblox", sector: "global", keywords: ["roblox"], domains: ["roblox.com"] }, // C
    { id: "garena", name: "Garena / Free Fire", sector: "global", keywords: ["garena"], claims: ["garena"], domains: ["garena.com"] }, // C
    { id: "pubg", name: "PUBG Mobile", sector: "global", keywords: ["pubgmobile"], claims: ["pubg mobile", "pubgmobile"], domains: ["pubgmobile.com"] }, // C
    { id: "epicgames", name: "Epic Games", sector: "global", keywords: ["epicgames"], claims: ["epic games", "epicgames"], domains: ["epicgames.com"] }, // C
    // ---- Money transfer / e-wallets used by BD freelancers and remittance receivers -------------
    { id: "skrill", name: "Skrill", sector: "freelance", keywords: ["skrill"], domains: ["skrill.com"] }, // C
    { id: "neteller", name: "Neteller", sector: "freelance", keywords: ["neteller"], domains: ["neteller.com"] }, // C
    { id: "westernunion", name: "Western Union", sector: "global", keywords: ["westernunion"], claims: ["western union", "westernunion"], domains: ["westernunion.com"] }, // C
    { id: "moneygram", name: "MoneyGram", sector: "global", keywords: ["moneygram"], domains: ["moneygram.com"] }, // C
    // ---- More crypto wallets / DeFi (drainer and seed-phrase kits) ------------------------------
    { id: "uniswap", name: "Uniswap", sector: "crypto", keywords: ["uniswap"], domains: ["uniswap.org"] }, // C
    { id: "opensea", name: "OpenSea", sector: "crypto", keywords: ["opensea"], domains: ["opensea.io"] }, // C
    { id: "phantom", name: "Phantom wallet", sector: "crypto", keywords: ["phantomwallet"], claims: ["phantom wallet"], domains: ["phantom.app", "phantom.com"] }, // C
    { id: "pancakeswap", name: "PancakeSwap", sector: "crypto", keywords: ["pancakeswap"], domains: ["pancakeswap.finance", "pancake.xyz"] }, // C
    { id: "exodus", name: "Exodus wallet", sector: "crypto", keywords: ["exoduswallet"], claims: ["exodus wallet"], domains: ["exodus.com"] }, // C
    { id: "atomicwallet", name: "Atomic Wallet", sector: "crypto", keywords: ["atomicwallet"], claims: ["atomic wallet", "atomicwallet"], domains: ["atomicwallet.io"] }, // C
  ];
  const api = { BRANDS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.HamyraBrands = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
