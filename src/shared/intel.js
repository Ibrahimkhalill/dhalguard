/* DhalGuard — bundled threat-intel DEFAULTS (data, not code).
 *
 * Source: reports/Phishing defense plan Bangladesh.md (Interisle Phishing Landscape 2025,
 * APWG Q4 2025, Forescout, Netcraft, Unit 42). These are PRIORS: they only add weight to a
 * page that already asks for a secret. Nothing here blocks a site on its own.
 *
 * A signed remote config (src/shared/config.js) can replace any of these tables without a
 * new extension release; this file is the fallback when no valid config is available.
 */
(function (root) {
  "use strict";

  const INTEL = {
    version: "bundled-2026-12-24",

    // Shared platforms where anyone gets a subdomain. Scored PER TENANT via the PSL private
    // section (evil.pages.dev, never pages.dev). weight: 0 none .. 3 strong prior.
    tenantHosts: {
      // ephemeral tunnels / buckets: rarely host a real consumer login
      "trycloudflare.com": 3, "r2.dev": 3, "ngrok-free.app": 3, "ngrok.app": 3, "ngrok.io": 3,
      "loca.lt": 3, "serveo.net": 3,
      // high-growth dev / site-builder platforms (Interisle 2025 top-10)
      "workers.dev": 2, "pages.dev": 2, "webflow.io": 2, "vercel.app": 2, "github.io": 2,
      "gitbook.io": 2, "weebly.com": 2, "weeblysite.com": 2, "web.app": 2, "firebaseapp.com": 2,
      "pantheonsite.io": 2, "netlify.app": 2, "onrender.com": 2, "replit.app": 2, "repl.co": 2,
      "herokuapp.com": 2, "framer.website": 2, "framer.app": 2, "wixsite.com": 2,
      "godaddysites.com": 2, "square.site": 2, "carrd.co": 2, "surge.sh": 2, "w3spaces.com": 2,
      "azurewebsites.net": 2, "appspot.com": 2, "glitch.me": 1,
      "000webhostapp.com": 2, "ipfs.io": 2, "dweb.link": 2, "fleek.co": 2,
      // IPFS subdomain gateways (<cid>.ipfs.<gateway>); path gateways (/ipfs/<cid>) are in ipfsGateways
      "w3s.link": 2, "nftstorage.link": 2, "4everland.io": 2, "mypinata.cloud": 2, "infura-ipfs.io": 2,
      // declining / mixed
      "blogspot.com": 1, "duckdns.org": 1, "wordpress.com": 1, "gitlab.io": 1, "my.canva.site": 1,
      // CentralNIC pseudo-TLDs
      "ru.com": 1, "sa.com": 1, "us.com": 1, "uk.com": 1, "eu.com": 1, "cn.com": 1,
    },

    // Brand-owned platforms that serve USER content. Being here never counts as "official"
    // for any brand: a Google Doc or SharePoint page asking for a bKash PIN (or a Microsoft
    // password) is judged on its content. Zero hostname weight either way.
    // IPFS gateways serving content by PATH (gateway/ipfs/<cid>, gateway/ipns/<name>): anyone can
    // publish there, so such a page is scored like a free-hosting tenant. BGD e-GOV CIRT's 2025
    // landscape lists ipfs.io/ipfs/<cid> phishing among its indicators.
    ipfsGateways: ["ipfs.io", "dweb.link", "w3s.link", "nftstorage.link", "gateway.pinata.cloud", "mypinata.cloud",
      "infura-ipfs.io", "4everland.io", "fleek.co", "cloudflare-ipfs.com", "cf-ipfs.com", "ipfs.runfission.com", "gateway.lighthouse.storage"],
    userContentHosts: [
      "sharepoint.com", "sharepoint-df.com", "onedrive.live.com", "1drv.ms", "forms.office.com",
      "forms.microsoft.com", "googleusercontent.com", "sites.google.com", "docs.google.com",
      "drive.google.com", "forms.gle", "script.google.com", "script.googleusercontent.com",
      "blogger.com", "dropbox.com", "dropboxusercontent.com", "notion.site", "box.com",
      "github.com", "githubusercontent.com", "s3.amazonaws.com", "storage.googleapis.com",
      "blob.core.windows.net", "web.core.windows.net", "canva.com", "typeform.com", "jotform.com",
    ],

    // TLD priors (per 10k registrations, Interisle 2025; rotates yearly — keep in remote config).
    // weight 2 = high-risk, 1 = medium. Everything else (.com, .net, .bd, ccTLDs) = 0.
    tlds: {
      xin: 2, bond: 2, help: 2, win: 2, cfd: 2, lol: 2, sbs: 2, cyou: 2, icu: 2, top: 2, buzz: 2,
      rest: 2, support: 2, live: 2, today: 2, click: 2, vip: 2, monster: 2, qpon: 2,
      shop: 1, xyz: 1, online: 1, info: 1, cc: 1, ru: 1, site: 1, store: 1, fun: 1, pro: 1,
    },

    // Where phishing kits send stolen secrets (Forescout 2025, Netcraft 2025). Matched as
    // substrings of form actions / script text / request URLs. Only used when the page has
    // a secret field (benign contact forms use some of these too).
    exfilEndpoints: [
      "api.telegram.org/bot", "discord.com/api/webhooks/", "discordapp.com/api/webhooks/",
      "script.google.com/macros/", "api.emailjs.com", "formspree.io/f/", "getform.io/f/",
      "formsubmit.co/", "submit-form.com/", "hooks.slack.com/services/", "webhook.site/",
      "pipedream.net", "requestcatcher.com", "ntfy.sh/",
    ],

    // URL shorteners / redirectors: NEVER penalised (judge the final page).
    redirectors: ["bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy", "is.gd", "l.facebook.com", "lm.facebook.com"],

    // Payment gateways / merchant checkouts that legitimately list every MFS and bank (and
    // ask for card numbers). MFS/bank name claims are not impersonation here; host look-alike
    // checks still apply. Checked 2026-12-24 against Bangladesh Bank's official "List of
    // Authorized PSO and PSP" (bb.org.bd/en/index.php/financialactivity/paysystems), with the
    // licensee name found on each brand's own site; every domain reached with curl.
    // Not listed: walletmix.com (PSO licence cancelled 2023; domain is now a dev agency).
    paymentGateways: [
      "sslcommerz.com",     // Sslcommerz Limited (PSO); pay.sslcommerz.com seen by the owner
      "shurjopay.com.bd",   // ShurjoMukhi Ltd (PSO)
      "aamarpay.com",       // Soft Tech Innovation Limited (PSO)
      "portpos.com", "portwallet.com",   // Portonics Limited (PSO); portwallet.com -> portpos.com
      "eps.com.bd",         // Optimum Solution & Services Limited (PSO), brand EPS
      "moneybag.com.bd",    // Fingerprint Information Technology Limited (PSO)
      "dgepay.net",         // DGepay Services Limited (PSO)
      "ipay.com.bd",        // iPay Systems Ltd (PSP), merchant checkout
      "ekpay.gov.bd",       // government bill / fee gateway (gov.bd)
      "paystation.com.bd",  // claims a PSO licence; licensee not matched to the BB list yet.
                            // Kept: .com.bd is restricted registration and this list only
                            // silences MFS-name warnings, it never trusts a PIN/OTP field.
    ],

    // R6: official portals for BD government services that are NOT under *.gov.bd (fees, exam /
    // job applications, central bank). Everything under gov.bd is trusted automatically (R =
    // restricted registration). Keep this list short and verified.
    govOfficial: [
      "bb.org.bd",          // Bangladesh Bank (curl 2026-12-24)
      "teletalk.com.bd",    // govt job / exam application payments (alljobs.teletalk.com.bd)
      "sonalibank.com.bd",  // Sonali e-Sheba / A-Challan payment gateway
      "ekpay.gov.bd",       // ekPay (also covered by gov.bd)
      "mygov.bd",           // a2i citizen-service platform (apostille.mygov.bd…); linked from bangladesh.gov.bd,
                            // a2i.gov.bd and mofa.gov.bd (curl 2026-12-24). FP found in the long-tail run.
    ],

    // R16: well-known dApps where token approvals / Permit2 signatures are part of normal use.
    // Matched by registrable domain. Only silences the approve/permit question: a blind eth_sign
    // or a give-away Seaport listing is still asked everywhere. Keep to large, long-running sites.
    dapps: [
      "uniswap.org", "pancakeswap.finance", "1inch.io", "1inch.com", "sushi.com", "curve.fi", "balancer.fi",
      "aave.com", "compound.finance", "lido.fi", "makerdao.com", "spark.fi", "eigenlayer.xyz",
      "cow.fi", "paraswap.io", "paraswap.xyz", "matcha.xyz", "kyberswap.com", "jup.ag", "raydium.io",
      "opensea.io", "blur.io", "magiceden.io", "rarible.com", "looksrare.org",
      "across.to", "stargate.finance", "hop.exchange", "orbiter.finance", "portalbridge.com",
      "gmx.io", "dydx.exchange", "hyperliquid.xyz", "pendle.finance", "yearn.fi", "convexfinance.com",
      "zapper.xyz", "zerion.io", "debank.com", "revoke.cash", "metamask.io", "rabby.io",
      "coinbase.com", "binance.com", "okx.com", "bybit.com", "kraken.com",
    ],
  };

  if (typeof module !== "undefined" && module.exports) module.exports = INTEL;
  else root.HamyraIntel = INTEL;
})(typeof globalThis !== "undefined" ? globalThis : this);
