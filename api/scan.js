const TRUSTED_DOMAINS = new Set([
  // Géants internationaux
  'amazon.com', 'amazon.fr', 'amazon.co.uk', 'amazon.de',
  'google.com', 'youtube.com', 'facebook.com', 'instagram.com',
  'apple.com', 'microsoft.com', 'paypal.com', 'ebay.com',
  'aliexpress.com', 'cdiscount.com', 'fnac.com', 'leboncoin.fr',
  'booking.com', 'airbnb.com', 'netflix.com', 'spotify.com',
  'shopify.com', 'walmart.com',

  // E-commerce & Services Nigeria / Afrique
  'jumia.com.ng', 'konga.com', 'jiji.ng', 'slot.ng',

  // Banques & Fintechs Nigeria
  'opayweb.com', 'palmpay.com', 'moniepoint.com', 'kuda.com',
  'flutterwave.com', 'paystack.com', 'gtbank.com', 'gtcoplc.com',
  'accessbankplc.com', 'zenithbank.com', 'ubagroup.com',
  'firstbanknigeria.com', 'stanbicibtcbank.com', 'fcmb.com',
  'sterling.ng', 'wemabank.com', 'fidelitybank.ng', 'unionbankng.com',
  'polarisbanklimited.com', 'ecobank.com', 'alat.ng', 'interswitchgroup.com',

  // Télécoms & Institutions Nigeria
  'mtn.ng', 'airtel.com.ng', 'gloworld.com', '9mobile.com.ng',
  'cbn.gov.ng', 'nimc.gov.ng', 'nibss-plc.com.ng'
]);

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { url } = req.body || {};
  if (!url) {
    return res.status(400).json({ error: 'No URL provided' });
  }

  let targetUrl = url.trim().replace(/\.+$/, '');
  if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
    targetUrl = 'https://' + targetUrl;
  }

  let domain = '';
  try {
    const hostname = new URL(targetUrl).hostname.replace(/^www\./i, '').toLowerCase();
    const parts = hostname.split('.');
    if (parts.length > 2 && parts[parts.length - 2].length <= 3) {
      domain = parts.slice(-3).join('.');
    } else if (parts.length > 2) {
      domain = parts.slice(-2).join('.');
    } else {
      domain = hostname;
    }
  } catch (e) {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  // 1. VÉRIFICATION PAR LISTE BLANCHE
  if (TRUSTED_DOMAINS.has(domain)) {
    return res.status(200).json({
      risk_level: "SAFE",
      trust_score: 99,
      site_type: "Verified Official Platform / Financial Institution",
      creation_date: "Established & verified official domain",
      terms_and_delivery: "Official security, legal, and service policies verified on trusted domain.",
      detailed_analysis: [
        `${domain} is a verified official domain.`,
        "Always double-check the exact spelling in the address bar before entering passwords, PINs, or OTPs."
      ],
      final_advice: "This is an official website, you can browse safely."
    });
  }

  // 2. DÉTECTION D'IMITATION DE MARQUE OU DE BANQUE (PHISHING / TYPOSQUATTING)
  const brandKeywords = "(amaz[0o]n|paypa[1l]|g[0o]{2}gle|app[1l]e|micr[0o]s[0o]ft|netf[1l]ix|[0o]pay|pa[1l]mpay|m[0o]niep[0o]int|kuda|gtbank|gtco|accessbank|zenith|uba|firstbank|fcmb|sterling|wema|fidelity|ecobank|f[1l]utterwave|paystack|mtn|airte[1l]|g[1l]o|nibss|nimc)";
  const lureKeywords = "(security|update|login|verify|account|support|billing|bvn|nin|otp|kyc|promo|bonus|grant|loan|claim|reward|win|helpdesk|unlock|alert)";
  const suspiciousBrandPattern = new RegExp(`${brandKeywords}.*${lureKeywords}|${lureKeywords}.*${brandKeywords}`, 'i');

  if (suspiciousBrandPattern.test(domain) && !TRUSTED_DOMAINS.has(domain)) {
    return res.status(200).json({
      risk_level: "DANGER",
      trust_score: 5,
      site_type: "Phishing / Banking & Brand Impersonation",
      creation_date: "Suspicious lookalike domain",
      terms_and_delivery: "Blocked due to high phishing and credential theft risk.",
      detailed_analysis: [
        `The domain '${domain}' imitates a known brand or financial institution.`,
        "Legitimate banks and apps never ask for BVN, NIN, PIN, or OTP via hyphenated promo/security links.",
        "High probability of financial fraud or account takeover."
      ],
      final_advice: "Do NOT open this link or enter any PIN, BVN, OTP, or password."
    });
  }

  // 3. VÉRIFICATION DE L'ÂGE DU DOMAINE VIA RDAP DIRECT
  let domainAgeInfo = "Creation date hidden or local registry not public.";
  try {
    const rdapController = new AbortController();
    const rdapTimeout = setTimeout(() => rdapController.abort(), 6000);

    const encodedDomain = encodeURIComponent(domain);
    const rdapUrl = domain.endsWith('.com') || domain.endsWith('.net')
      ? ["https://", "rdap.", "verisign.com", "/com/v1/domain/", encodedDomain].join("")
      : ["https://", "rdap.", "org/domain/", encodedDomain].join("");

    const rdapRes = await fetch(rdapUrl, {
      signal: rdapController.signal,
      headers: { 'Accept': 'application/rdap+json' }
    });
    clearTimeout(rdapTimeout);

    if (rdapRes.ok) {
      const rdapData = await rdapRes.json();
      const regEvent = rdapData.events && rdapData.events.find(e => e.eventAction === 'registration');
      if (regEvent && regEvent.eventDate) {
        const createdDate = new Date(regEvent.eventDate);
        if (!isNaN(createdDate.getTime())) {
          const ageInDays = Math.floor((new Date() - createdDate) / (1000 * 60 * 60 * 24));
          domainAgeInfo = `Registered on ${createdDate.toLocaleDateString('en-US')} (${ageInDays} days ago).`;
        }
      }
    }
  } catch (e) {}

  // 4. RÉCUPÉRATION DU CONTENU DU SITE + DÉTECTION ANTI-BOT / HORS LIGNE
  let siteContent = "";
  let siteReachable = false;
  let blockedByBotProtection = false;
  let networkError = false;

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);

    const pageRes = await fetch(targetUrl, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9,fr;q=0.8'
      }
    });
    clearTimeout(timeoutId);

    siteReachable = pageRes.ok;
    const html = await pageRes.text();
    siteContent = html
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<[^>]+>/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 5000);

    if (
      /captcha|cf-browser-verification|continue shopping|access denied|just a moment|verify you are human/i.test(siteContent) &&
      siteContent.length < 1500
    ) {
      blockedByBotProtection = true;
    }
  } catch (e) {
    networkError = true;
  }

  if (networkError) {
    return res.status(200).json({
      risk_level: "DANGER",
      trust_score: 10,
      site_type: "Unreachable / Non-existent Domain",
      creation_date: domainAgeInfo,
      terms_and_delivery: "Website does not exist or server is offline.",
      detailed_analysis: [
        `Domain checked: ${domain}`,
        "The domain could not be reached (DNS error or server offline).",
        "Never trust links pointing to dead or unregistered domains."
      ],
      final_advice: "Do not proceed: this website is offline or does not exist."
    });
  }

  if (!siteReachable || blockedByBotProtection) {
    return res.status(200).json({
      risk_level: "CAUTION",
      trust_score: 50,
      site_type: "Protected Website (Anti-bot / CAPTCHA detected)",
      creation_date: domainAgeInfo,
      terms_and_delivery: "Could not be checked because the site blocks automated scanners.",
      detailed_analysis: [
        `Domain checked: ${domain}`,
        domainAgeInfo,
        "The website uses anti-bot protection (CAPTCHA or firewall), preventing full text extraction.",
        "Anti-bot protection is common on legitimate major stores and does not prove a scam."
      ],
      final_advice: "Check the domain registration age above and verify customer reviews before paying."
    });
  }

  // 5. ANALYSE PAR GEMINI 3
  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) {
    return res.status(500).json({ error: 'Missing GEMINI_API_KEY on Vercel.' });
  }

  const prompt = `You are a cybersecurity and online scam detection expert. Analyze this website objectively:
- URL: ${targetUrl}
- Domain: ${domain}
- Domain Age: ${domainAgeInfo}
- Extracted Page Content: "${siteContent}"

Rules:
- If the domain is several years old, do NOT mark it as a phishing site unless the page clearly impersonates another well-known brand or bank.
- Be extra vigilant against fake investment/Ponzi platforms, fake grant/loan portals, or pages asking for BVN, NIN, OTP, or bank PINs.
- Respond ONLY in valid JSON in English using these exact keys:
{
  "risk_level": "SAFE or CAUTION or DANGER",
  "trust_score": 0,
  "site_type": "Specify clearly if it is an Online Store, Corporate Site, Blog, Phishing Site, Ponzi/Investment Scam, etc.",
  "creation_date": "Summary of domain creation date and age",
  "terms_and_delivery": "Presence or absence of Terms & Conditions, legal info, refund policy, and shipping timeline",
  "detailed_analysis": ["Point 1", "Point 2", "Point 3"],
  "final_advice": "Clear one-sentence advice for the user"
}`;

  try {
    const geminiEndpoint = [
      "https://",
      "generativelanguage.",
      "googleapis.com",
      "/v1beta/models/",
      "gemini-3.5-flash-lite:generateContent?key=",
      encodeURIComponent(apiKey)
    ].join("");

    const geminiRes = await fetch(geminiEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: "application/json" }
      })
    });

    const geminiData = await geminiRes.json();

    if (!geminiRes.ok) {
      const apiError = geminiData.error ? geminiData.error.message : "Gemini API error";
