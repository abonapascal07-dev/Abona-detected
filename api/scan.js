JavaScript

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { url } = req.body || {};

  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'No URL provided' });
  }

  let targetUrl;
  let domain;

  try {
    const input = url.trim();
    targetUrl = new URL(
      /^https?:\/\//i.test(input) ? input : `https://${input}`
    );

    if (!['http:', 'https:'].includes(targetUrl.protocol)) {
      throw new Error('Invalid protocol');
    }

    if (targetUrl.username || targetUrl.password) {
      throw new Error('Credentials in URL are not allowed');
    }

    domain = targetUrl.hostname
      .toLowerCase()
      .replace(/^www\./, '');

    if (!domain || !domain.includes('.')) {
      throw new Error('Invalid domain');
    }
  } catch (e) {
    return res.status(400).json({ error: 'Invalid URL format' });
  }

  // 1. REAL DOMAIN CREATION DATE: RDAP
  let domainAgeInfo = 'RDAP could not confirm the domain creation date.';
  let registeredDate = null;
  let ageInDays = null;
  let rdapStatus = 'unavailable';

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);

    try {
      const rdapUrl =
        'https://rdap.org/domain/' + encodeURIComponent(domain);

      const rdapRes = await fetch(rdapUrl, {
        signal: controller.signal,
        headers: { Accept: 'application/rdap+json, application/json' },
        redirect: 'follow'
      });

      if (rdapRes.ok) {
        const rdapData = await rdapRes.json();

        const event = (rdapData.events || []).find(
          item => item.eventAction === 'registration'
        );

        if (event && event.eventDate) {
          const createdDate = new Date(event.eventDate);

          if (!Number.isNaN(createdDate.getTime())) {
            registeredDate = createdDate.toISOString().slice(0, 10);

            ageInDays = Math.max(
              0,
              Math.floor(
                (Date.now() - createdDate.getTime()) / 86400000
              )
            );

            const years = Math.floor(ageInDays / 365);
            const remainingDays = ageInDays % 365;

            domainAgeInfo =
              `Official RDAP registration date: ${registeredDate}. ` +
              `Domain age: ${years} years and ${remainingDays} days.`;

            rdapStatus = 'verified';
          }
        }
      } else {
        rdapStatus = `http_${rdapRes.status}`;
      }
    } finally {
      clearTimeout(timeout);
    }
  } catch (error) {
    rdapStatus = error.name === 'AbortError' ? 'timeout' : 'error';
  }

  // 2. READ THE WEBSITE
  let siteContent = '';
  let siteReachable = false;

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 7000);

    try {
      const pageRes = await fetch(targetUrl.toString(), {
        signal: controller.signal,
        redirect: 'follow',
        headers: {
          'User-Agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36'
        }
      });

      siteReachable = pageRes.ok;

      if (siteReachable) {
        const html = await pageRes.text();

        siteContent = html
          .replace(/<script[\s\S]*?<\/script>/gi, ' ')
          .replace(/<style[\s\S]*?<\/style>/gi, ' ')
          .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
          .replace(/<[^>]+>/g, ' ')
          .replace(/&nbsp;/gi, ' ')
          .replace(/&amp;/gi, '&')
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 8000);
      }
    } finally {
      clearTimeout(timeout);
    }
  } catch (error) {
    siteContent = 'Site blocked, protected by anti-bot, or offline.';
  }

  // 3. IF WEBSITE CANNOT BE READ
  if (!siteReachable) {
    return res.status(200).json({
      risk_level: 'CAUTION',
      trust_score: 40,
      site_type: 'Unknown (page not readable)',
      creation_date: domainAgeInfo,
      domain_registered_date: registeredDate,
      domain_age_days: ageInDays,
      rdap_status: rdapStatus,
      terms_and_delivery:
        'Could not be checked: the website did not respond.',
      detailed_analysis: [
        'The scanner could not read the website.',
        'This does not prove the website is fraudulent.',
        registeredDate
          ? `RDAP confirmed domain registration on ${registeredDate}.`
          : 'The official domain creation date could not be verified.',
        'Verify the seller independently before paying.'
      ],
      final_advice:
        'Check the exact address and verify the seller before making a payment.'
    });
  }

  // 4. GEMINI AI ANALYSIS
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();

  if (!apiKey) {
    return res.status(500).json({
      error: 'Missing GEMINI_API_KEY on Vercel.'
    });
  }

  const prompt = `
You are an expert website security and online scam detection analyst.

Analyze this website using only the evidence provided.

URL: ${targetUrl.toString()}
Domain: ${domain}
Website reachable: Yes

OFFICIAL RDAP INFORMATION:
Registration date: ${registeredDate || 'NOT VERIFIED'}
Domain age in days: ${ageInDays ?? 'NOT AVAILABLE'}
RDAP status: ${rdapStatus}

WEBSITE CONTENT:
${siteContent}

Important rules:
- Never invent a domain registration date.
- Copyright dates are NOT domain registration dates.
- If RDAP is unavailable, explicitly say the creation date is unverified.
- Do not assume that a website is safe just because it is famous.
- Do not assume that a website is fraudulent just because it is new.
- Base your risk score on actual evidence.
- Distinguish missing information from evidence of fraud.
- Do not claim that you checked reviews, ownership or external databases unless evidence is provided.

Return ONLY valid JSON in English with these exact keys:

{
  "risk_level": "DANGER, CAUTION, or SAFE",
  "trust_score": 50,
  "site_type": "Website category",
  "creation_date": "Domain registration date information",
  "terms_and_delivery": "Terms, privacy, refund and shipping policy findings",
  "detailed_analysis": [
    "Evidence 1",
    "Evidence 2",
    "Evidence 3"
  ],
  "final_advice": "Practical advice"
}

Trust score: 0 means extremely suspicious, 100 means strong positive evidence.
A score is an estimate, not a guarantee of safety.
`;

  try {
    const endpoint =
      'https://generativelanguage.googleapis.com/v1beta/models/' +
      'gemini-3-flash-preview:generateContent?key=' +
      encodeURIComponent(apiKey);

    const geminiRes = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: {
          responseMimeType: 'application/json'
        }
      })
    });

    const geminiData = await geminiRes.json();

    if (!geminiRes.ok) {
      return res.status(500).json({
        error: 'Gemini API Error: ' +
          (geminiData.error?.message || 'Unknown error')
      });
    }

    const rawText =
      geminiData.candidates?.[0]?.content?.parts?.[0]?.text;

    if (!rawText) {
      throw new Error('Gemini returned an empty response.');
    }

    const analysis = JSON.parse(
      rawText.replace(/```json/gi, '').replace(/```/g, '').trim()
    );

    // 5. RDAP IS THE AUTHORITY FOR THE REGISTRATION DATE.
    // Gemini must never overwrite this information.

    analysis.creation_date = domainAgeInfo;
    analysis.domain_registered_date = registeredDate;
    analysis.domain_age_days = ageInDays;
    analysis.rdap_status = rdapStatus;

    return res.status(200).json(analysis);

  } catch (error) {
    return res.status(500).json({
      error: 'Server Error: ' + error.message
    });
  }
}
