# Bangladesh login, payment and checkout pages: false positives (2026-12-28)

Written for: the Hamyra team, checking that real BD bank / MFS / telco / shop sign-in pages get no warning.

Extension 0.10.0, headless Chromium, throw-away profile. Sample written before the run; none of these pages was used to build or tune a rule.

- Sites (seeds): **78** (40 banks, 10 MFS, 5 telcos, 19 shops, 4 payment gateways).
- Pages opened: 182; loaded: 178.
- Pages that ask for a password, PIN, OTP, phone / wallet / account or card number: **52** (banks 23, MFS 3, telcos 5, shops 21, gateways 0).
- Warnings or blocks on those pages: **0** → 0.0% (95% upper bound 6.9%; rule of three: below 5.8%).
- Warnings on any page of the run (home pages included): **0**.

No warning on any page.

## Pages with a sign-in, payment or checkout form

| Sector | Page | Password | Other secret fields |
|---|---|---|---|
| mfs | https://ib.dutchbanglabank.com/?page=home | 1 | 0 |
| mfs | https://www.meghnabank.com.bd/retail | 0 | 1 |
| bank | https://jbone.janatabank-bd.com/UI/Core/User/Login | 2 | 0 |
| mfs | https://mail.meghnabank.com.bd/owa/auth/logon.aspx?replaceCurrent=1&url=https%3a%2f%2fmail.meghnabank.com.bd%2fowa | 1 | 0 |
| bank | https://islamibankbd.com/ | 0 | 1 |
| bank | https://sivr.citybankplc.com/sivr/login | 0 | 1 |
| bank | https://islamibankbd.com/digital-banking/i-banking | 0 | 1 |
| bank | https://ibblportal.islamibankbd.com/indexLogin.do | 1 | 0 |
| bank | https://myprime.com.bd/ | 1 | 2 |
| bank | https://instapay.southeastbank.com.bd/instapay/#/login?returnUrl=%2F | 1 | 0 |
| bank | https://mail.ucb.com.bd/owa/auth/logon.aspx?replaceCurrent=1&url=https%3a%2f%2fmail.ucb.com.bd%2fowa | 1 | 0 |
| bank | https://ib.tblbd.com/ | 0 | 2 |
| bank | https://selfservice.jamunabank.com.bd/login | 0 | 1 |
| bank | https://shimantobank.com/ | 0 | 3 |
| bank | https://www.communitybankbd.com/ | 0 | 3 |
| bank | https://click.nrbbankbd.com/ | 1 | 1 |
| telco | https://www.robi.com.bd/en | 0 | 1 |
| telco | https://www.grameenphone.com/ | 0 | 1 |
| telco | https://banglalink.net/ | 0 | 1 |
| telco | https://www.grameenphone.com/profile/login | 0 | 1 |
| ecommerce | https://account.booking.com/sign-in?op_token=EgVvYXV0aCKqAwoUdk8xS2Jsazd4WDl0VW4yY3BaTFMSCWF1dGhvcml6ZRo1aHR0cHM6Ly9zZWN1cmUuYm9va2luZy5jb20vbG9naW4uaHRtbD9vcD1 | 1 | 0 |
| ecommerce | https://account.booking.com/sign-in?op_token=EgVvYXV0aCKaAwoUdk8xS2Jsazd4WDl0VW4yY3BaTFMSCWF1dGhvcml6ZRo1aHR0cHM6Ly9zZWN1cmUuYm9va2luZy5jb20vbG9naW4uaHRtbD9vcD1 | 1 | 0 |
| telco | https://teletalk.com.bd/bn/login | 1 | 1 |
| bank | https://www.chase.com/ | 1 | 0 |
| bank | https://www.wellsfargo.com/ | 1 | 0 |
| bank | https://connect.secure.wellsfargo.com/auth/login/present?origin=cob&LOB=CONS | 1 | 0 |
| bank | https://www.lloydsbank.com/ | 0 | 1 |
| bank | https://connect.secure.wellsfargo.com/auth/login/present?passkey=Y | 1 | 0 |
| bank | https://www.lloydsbank.com/help-guidance/everyday-banking/getting-online/log-in.html#flyout | 0 | 1 |
| bank | https://www.bankofamerica.com/ | 1 | 0 |
| bank | https://www.lloydsbank.com/help-guidance/everyday-banking/getting-online/register.html#flyout | 0 | 1 |
| ecommerce | https://www.pickaboo.com/login?callbackUrl=%2F | 0 | 1 |
| bank | https://www.lloydsbank.com/help-guidance/everyday-banking/getting-online/reset.html#flyout | 0 | 1 |
| ecommerce | https://www.pickaboo.com/login?callbackUrl=%2Fcart | 0 | 1 |
| bank | https://secure.bankofamerica.com/auth/retrieve/#/acctssn | 2 | 0 |
| ecommerce | https://othoba.com/login?returnUrl=%2F | 1 | 1 |
| ecommerce | https://othoba.com/login?ReturnUrl=%2Fcustomer%2Finfo | 1 | 1 |
| ecommerce | https://www.ryans.com/ | 0 | 1 |
| ecommerce | https://www.startech.com.bd/account/login | 1 | 1 |
| ecommerce | https://www.ryans.com/customers/login | 1 | 2 |
| ecommerce | https://merchant.pathao.com/ | 1 | 0 |
| ecommerce | https://www.startech.com.bd/account/register | 0 | 1 |
| ecommerce | https://www.ryans.com/cart | 0 | 1 |
| ecommerce | https://resto.pathao.com/login | 1 | 0 |
| ecommerce | https://www.shohoz.com/login | 1 | 1 |
| ecommerce | https://www.sheba.xyz/ | 0 | 1 |
| ecommerce | https://mybdjobs.bdjobs.com/jobseeker-panel/signin | 0 | 1 |
| ecommerce | https://apex4u.com/sign-in | 0 | 1 |
| ecommerce | https://mybdjobs.bdjobs.com/jobseeker-panel/signin?tp=vc | 0 | 1 |
| ecommerce | https://apex4u.com/sign-in | 0 | 1 |
| ecommerce | https://mybdjobs.bdjobs.com/jobseeker-panel/signin | 0 | 1 |
| ecommerce | https://apex4u.com/sign-in | 0 | 1 |

Limits: logged out, one visit each, pages a script can reach from the home page (some banks put internet
banking in an app only). Payment-gateway checkout pages need a live order, so gateways were tested on
their own sites and merchant sign-in pages only.
