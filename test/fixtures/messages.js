// Test messages for the message check. Recreated from the patterns in public advisories and news
// (Bangla Tribune, Daily Star, TBS, Dhaka Tribune, CIRT, bKash, police).
// Every number and link here is made up. SCAM must be "scam", SUSPICIOUS at least "suspicious",
// LEGIT must be "none". Real money-was-sent-by-mistake and family "taka lagbe" messages exist, so
// those patterns sit in SUSPICIOUS, not SCAM.
module.exports = {
  SCAM: [
    // MFS impersonation: block / KYC / PIN / OTP
    "প্রিয় গ্রাহক, আপনার বিকাশ একাউন্ট ২৪ ঘণ্টার মধ্যে বন্ধ হয়ে যাবে। ভেরিফাই করতে আপনার পিন নম্বর দিন। কল করুন 01712345678",
    "প্রিয় গ্রাহক, আপনার বিকাশ অ্যাকাউন্টে সন্দেহজনক লেনদেন শনাক্ত হয়েছে। ২৪ ঘণ্টার মধ্যে ভেরিফাই না করলে অ্যাকাউন্ট বন্ধ হয়ে যাবে। আপনার ফোনে পাঠানো কোডটি এই নম্বরে জানান: 01712345678",
    "Dear customer, your Nagad account has been temporarily blocked due to KYC. Update within 30 minutes: http://nagad-kyc.xyz",
    "apnar bkash account ti complain er karone block hoye geche. account chalu korte apnar mobile e jawa 6 digit code ta bolun. bKash head office",
    "Rocket theke bolchi, apnar account e problem hoyeche, AnyDesk app install korun amra thik kore dicchi",
    "আপনার বিকাশ পিন মেয়াদোত্তীর্ণ। নতুন পিন সেট করতে আপনার বর্তমান পিন ও ওটিপি রিপ্লাই দিন।",
    "৩০ মিনিটের মধ্যে কেওয়াইসি হালনাগাদ না করলে অ্যাকাউন্ট বন্ধ হয়ে যাবে। হালনাগাদ করতে কল করুন 01812345678",
    "ওটিপি না দিলে আপনার অ্যাকাউন্ট সাময়িকভাবে বন্ধ হয়ে যাবে।",
    "Update your Nagad account here: http://nagad-verify.xyz/login",
    "Dear user your bkash account has been suspended. Verify now: bkash-verify.help/login",
    // money "sent by mistake" with a code / QR+PIN trick
    "Apu amar taka ta bhule apnar bkash e gese, apnar kase ekta code jabe oita amake bolen taile auto ferot ashbe",
    "টাকা পাঠিয়ে দিয়েছি, শুধু কিউআর কোড স্ক্যান করে পিন দিন",
    // fake cashback / offer
    "অভিনন্দন! বিকাশ ঈদ অফারে আপনি ৫০০ টাকা ক্যাশব্যাক পেয়েছেন। ক্যাশব্যাক নিতে আপনার মোবাইলে আসা ৬ ডিজিটের কোডটি রিপ্লাই করুন।",
    "GP free 30GB internet! Offer nite ekhane click korun: http://gp-offer.top. Apnar number ar OTP din.",
    "Nagad 20% bonus! Cash In korlei 20% bonus. Bonus activate korte call korun 01712345678",
    // lottery / prize
    "Congratulations! You won 50,000 Tk in GP lucky draw. Claim now: gp-offer-bd.top/claim pay 500tk registration fee",
    "অভিনন্দন! আপনার নম্বরটি গ্রামীণফোন ২৫তম বর্ষপূর্তি লটারিতে ৫,০০,০০০ টাকা জিতেছে। পুরস্কার পেতে রেজিস্ট্রেশন ফি ৫০০ টাকা বিকাশ করুন 01712345678 নম্বরে।",
    "Congratulations! You have won a Samsung phone in Daraz 11.11 lucky draw. Pay delivery charge Tk 350 to claim: http://daraz-gift.shop",
    "apni bKash er lucky winner! 25000 taka puroskar nite niche link e apnar PIN diye login korun",
    // job / task
    "apnar task complete hoyeche. withdraw korte account activation fee 1500 taka ei bKash merchant number e pay korun",
    // loan
    "জামানত ছাড়াই ৫ মিনিটে ৫০,০০০ টাকা লোন! শুধু NID দিয়ে আবেদন করুন: http://quick-loan.xyz/app.apk",
    "Bangladesh Bank er proyash rin prokolpo: 2 lakh taka loan, processing fee matro 1200 taka. Apply: http://bblloan-bd.com",
    "apnar loan er kisti overdue. aj taka na dile apnar contact list e sobaike apnar chobi pathano hobe",
    "World Bank loan approved for you. Pay Tk 3,500 insurance fee to receive Tk 5,00,000.",
    // fake government
    "আপনার মোবাইল নম্বরটি বয়স্ক ভাতার তালিকায় অন্তর্ভুক্ত হয়েছে। ভাতার টাকা পেতে আপনার নম্বরে আসা কোডটি সমাজসেবা অফিসারকে জানান: 01712345678",
    "উপবৃত্তির টাকা আপনার নগদ অ্যাকাউন্টে পাঠানো হবে। শিক্ষা অফিস থেকে বলছি, ওটিপি নম্বরটি বলুন।",
    "BRTA: Your vehicle DHAKA-METRO-GA-12-3456 was detected over speed limit by AI camera. Fine Tk 2,500. Pay within 24 hours to avoid legal action: https://brta-bd-pay.com",
    "Prime Minister's relief fund: you are selected for Tk 10,000 government grant. Send your NID and the OTP to claim.",
    // delivery / courier
    "Daraz: Your parcel could not be delivered due to incomplete address. Update within 12 hours: https://daraz-bd-track.top",
    "সুন্দরবন কুরিয়ার: আপনার পার্সেল অফিসে পৌঁছেছে। ডেলিভারি চার্জ ৮০ টাকা পরিশোধ করুন লিংকে: bit.ly/abcd12",
    "DHL: Your shipment is pending customs fee Tk 1,250. Pay now: http://dhl-customs-bd.xyz/pay",
    // fake helpline
    "bKash customer care: 01998765432. Apnar account update korte call korun",
    "বিকাশ কাস্টমার কেয়ার: যেকোনো সমস্যায় কল করুন 01712345678 (২৪ ঘণ্টা)",
    "Nagad helpline number 01712345678. PIN reset korte call din.",
    "bKash head office theke bolchi, apnar account er problem solve korte ei number e WhatsApp korun 01712345678",
    // family / friend emergency, fake arrest
    "আম্মু আমি খুব বিপদে আছি, এটা আমার নতুন নম্বর। এখনই ১০,০০০ টাকা এই বিকাশে পাঠাও 01712345678, পরে সব বলব। কাউকে বলো না।",
    "আপনার ছেলেকে মাদকসহ আটক করা হয়েছে। মামলা না চাইলে এখনই ৫০,০০০ টাকা পাঠান। — ডিবি অফিস",
    // investment / crypto / gift parcel
    "বিনিয়োগ করুন মাত্র ৫০০০ টাকা, প্রতিদিন ১০% লাভ! ৩০ দিনে টাকা ডাবল। USDT তে উইথড্র। যোগ দিন: t.me/abcinvest",
    "Hi dear, I'm a doctor from UK, I want to send you a gift parcel with $50,000. Customs fee Tk 25,000 needed.",
    // account takeover (WhatsApp / Facebook code)
    "Apnar Facebook e ekta code geche bhul kore, code ta amake pathan please",
    "Sorry I sent you a 6 digit code by mistake, can you send it to me?",
    "Hi, ami bhul kore tomar number e ekta 6 digit code pathiye felsi, plz code ta amake pathao",
    "দোস্ত, তোমার ফোনে একটা কোড গেছে ভুল করে, ওটা একটু পাঠাও তো, জরুরি",
    "Sorry, I accidentally sent my WhatsApp verification code to your number. Can you forward it?",
    "Facebook security team: Your page will be disabled for copyright violation. Verify here: http://meta-support-appeal.xyz",
    "apnar Facebook account e login korar jonno code ta amake din, ami verify kore dicchi",
    // plain OTP-forwarding asks
    "apnar mobile e ekta code jabe, oita amake bolen",
    "ওটিপি নম্বরটা বলুন, আপনার টাকা চলে আসবে",
    "Please share the OTP you received to complete your refund.",
    "If you do not send the OTP within 10 minutes your account will be blocked.",
    // visa / abroad
    "Romania/Serbia work permit 100% guaranteed, visa ashar por taka. Processing fee 15000 taka advance. WhatsApp +40123456789",
  ],
  SUSPICIOUS: [
    "Vai ami bhul kore apnar number e 5000 taka pathiye felsi, please ferot din 01812345678",
    "ভাই ভুল করে আপনার নাম্বারে ৫০০০ টাকা চলে গেছে, দয়া করে ফেরত দিন, খুব বিপদে আছি",
    "bhai bhul kore apnar number e 3000 taka pathiye felsi, plz send money kore ferot den. ami gorib manush",
    "Sorry, I sent Tk 2000 to your Nagad by mistake. Please return it to 01712345678.",
    "Robi gift: 50GB free for 30 days. Claim now bit.ly/xyz123",
    "ঈদ উপলক্ষে আপনি ৫০ হাজার টাকা জিতেছেন। দাবি করতে কল করুন 01712345678",
    "Ghore bose daily 2000-5000 taka income korun. Like kore income. Telegram e join korun t.me/abcjob",
    "Hello! Ami XYZ Recruitment theke. Ghore bose part-time kaj, protidin 2000-5000 taka income. Sudhu YouTube video like korben. Interested hole WhatsApp korun: +11234567890",
    "আসসালামু আলাইকুম, আমরা অনলাইনে পার্ট টাইম কর্মী নিচ্ছি। দিনে মাত্র ১-২ ঘণ্টা কাজ করে মাসে ৩০,০০০+ আয়। মোবাইল দিয়েই কাজ। বিস্তারিত জানতে টেলিগ্রামে যোগ দিন t.me/abcwork",
    "Hi, I'm from Upwork HR. We offer remote part-time job, earn $50-$200 daily. Simple task: like products & get commission. Reply YES.",
    "Daily income 3000 taka! No investment! Like & subscribe kore income korun. Join: http://easy-earn.xyz",
    "apnar NID card er tottho bhul ache. sonshodhon korte WhatsApp e jogajog korun, nirbachon commission",
    "Pathao: apnar parcel hold e ache. Re-delivery fee 50 taka pay korun ei link e, na hole parcel return hobe.",
    "bhai ami ekta jhamelay porsi, phone ta noshto, eta notun number. urgent 5000 taka pathao, kal ferot dibo",
    "Mama, I'm in hospital after an accident, need Tk 20,000 now for operation. Send to this Nagad, don't call, I can't talk.",
    "Forex/crypto trading e guaranteed profit. Amar mentor er signal follow kore ami 2 maase 3 lakh income korsi. Join VIP group.",
    "MTFE er moto platform, 0 risk, daily 5% return. Binance e USDT kine deposit korun.",
    "মালয়েশিয়ায় ফ্যাক্টরি ভিসা! বেতন ৬০,০০০ টাকা, থাকা-খাওয়া ফ্রি। খরচ মাত্র ১.৫ লাখ, অগ্রিম ২০,০০০ বিকাশ করে সিট বুক করুন।",
    "Malaysia te tourist visa niye jan, giye kaj paben, company confirm. Contact koren.",
    "Your Canada job offer letter is ready. Pay LMIA fee $300 to proceed.",
  ],
  LEGIT: [
    // OTP / verification codes (the "do not share" kind)
    "Your bKash verification code is 482913. Do not share this code with anyone. bKash will never ask for your PIN.",
    "আপনার নগদ ভেরিফিকেশন কোড 123456। এই কোড কাউকে দিবেন না।",
    "আপনার ভেরিফিকেশন কোড ১২৩৪৫৬। কাউকে এই কোড জানাবেন না।",
    "<#> 123456 is your Facebook code. Don't share it.",
    "G-123456 is your Google verification code.",
    "Your WhatsApp code: 123-456. Don't share this code with others.",
    "Dear customer, your OTP for DBBL internet banking is 552211. Never share your OTP with anyone.",
    "Your OTP is 123456. Valid for 5 minutes. Don't share with anyone. If you didn't request this, call 16247.",
    // transaction receipts
    "You have received Tk 500.00 from 01712345678. Ref 1. Fee Tk 0.00. Balance Tk 1,200.00. TrxID 9ABCD12EF at 29/12/2026 10:15",
    "Cash In Tk 3,260.00 from 01712345678 successful. Fee Tk 0.00. Balance Tk 3,300.00. TrxID 8XK2ABCD at 14/12/2026 20:19. Download App: https://bKa.sh/8app",
    "You have received deposit from iBanking of Tk 1,000.00 from Eastern Bank Limited Internet Banking. Fee Tk 0.00. Balance Tk 2,000.00. TrxID 9XYZ12 at 14/12/2026 11:00",
    "Your Robi recharge of Tk 50 was successful.",
    "Your Grameenphone balance is Tk 23.45. Valid till 31/12/2026.",
    // awareness / official notices
    "bKash never asks for your PIN or OTP. Do not share them with anyone. Call 16247 for help.",
    "বিকাশ কখনো আপনার পিন বা ওটিপি চায় না। কাউকে পিন বলবেন না। প্রয়োজনে ১৬২৪৭ নম্বরে কল করুন।",
    "প্রধানমন্ত্রীর শিক্ষা সহায়তা ট্রাস্ট: আপনার উপবৃত্তির ২,৪০০ টাকা নগদ অ্যাকাউন্টে পাঠানো হয়েছে।",
    "DMP: আপনার গাড়ির বিরুদ্ধে ট্রাফিক আইন ভঙ্গের মামলা হয়েছে। জরিমানা পরিশোধ করুন নিকটস্থ ট্রাফিক অফিসে।",
    // offers, shops, deliveries
    "Dial *121*3001# to get 5GB at Tk 99. Valid 7 days.",
    "Pay with bKash at Daraz and get 10% cashback! Offer valid till 31 Dec. T&C apply.",
    "Your Daraz order #123456789 has been shipped. Track it in the Daraz app.",
    "Your delivery OTP is 4821. Share with the delivery agent only upon receiving your parcel.",
    "আপনার পার্সেলটি আজ ডেলিভারি হবে। ডেলিভারি ম্যানকে OTP 4821 দেখান।",
    "Promo code DARAZ50 ব্যবহার করে আজই অর্ডার দিন।",
    "We are hiring a Junior Accountant. Salary 25,000 Tk. Apply at bdjobs.com before 15 January.",
    "Meeting er link: https://meet.google.com/abc-defg-hij",
    // everyday
    "Hi, are we still meeting at 5pm tomorrow?",
    "Amma, ami bari pouchhe gechi. Kal call dibo.",
    "আজ রাতে খাওয়ার পর ফোন দিও।",
    "Ma, taka lagbe, 2000 taka bkash koro please. Boi kinbo.",
    "Eta amar notun number, save kore rakho.",
    "Sir, apnar order ta confirm korar jonno 01712345678 e call korben?",
  ],
};
