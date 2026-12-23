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
    // Extrait le domaine racine (ex: boutique.com) pour que RDAP fonctionne même sur un sous-domaine
    domain = parts.length > 2 ? parts.slice(-2).join('.') : hostname;
  } catch (e) {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  let domainAgeInfo = "Creation date hidden or local registry not public.";
  try {
    const rdapController = new AbortController();
    const rdapTimeout = setTimeout(() => rdapController.abort(), 6000);
    const rdapUrl = ["https://", "rdap.", "org/domain/", encodeURIComponent(domain)].join("");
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

  let siteContent = "";
  let siteReachable = false;
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);
    const pageRes = await fetch(targetUrl, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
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
  } catch (e) {
    siteContent = "Site blocked, protected by anti-bot, or offline.";
  }

  if (!siteReachable) {
    return res.status(200).json({
      risk_level: "CAUTION",
      trust_score: 40,
      site_type: "Unknown (page not readable)",
      creation_date: domainAgeInfo,
      terms_and_delivery: "Could not be checked: the site did not respond to the scan.",
      detailed_analysis: [
        `Domain checked: ${domain}`,
        "The page could not be read by the scanner.",
        "This does not prove the site is a scam, but the check is incomplete.",
        "Verify the seller independently before paying."
      ],
      final_advice: "Check the exact address and compare it with the official site before buying."
    });
  }

  const apiKey = (process.env.GEMINI_API_KEY || "").trim();
  if (!apiKey) {
    return res.status(500).json({ error: 'Missing GEMINI_API_KEY on Vercel.' });
  }

  const prompt = `You are a cybersecurity and online scam detection expert. Analyze this website:
- URL: ${targetUrl}
- Domain: ${domain}
- Domain Age: ${domainAgeInfo}
- Reachable: Yes
- Extracted Page Content: "${siteContent}"

Respond ONLY in valid JSON (no markdown, no extra text) in English using these exact keys:
{
  "risk_level": "DANGER",
  "trust_score": 15,
  "site_type": "Specify clearly if it is an Online Store, Online Casino / Gambling, Phishing Site, etc.",
  "creation_date": "Summary of domain creation date and age",
  "terms_and_delivery": "Presence or absence of Terms & Conditions, legal info, refund policy, and shipping/delivery timeline",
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
      apiKey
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
      return res.status(500).json({ error: "API Error: " + apiError });
    }

    const rawText = geminiData.candidates[0].content.parts[0].text;
    const cleanJson = rawText.replace(/```json/g, '').replace(/```/g, '').trim();
    const analysis = JSON.parse(cleanJson);

    return res.status(200).json(analysis);
  } catch (error) {
    return res.status(500).json({ error: "Server Error: " + error.message });
  }
}
