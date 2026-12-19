export default async function handler(req, res) {
    if (req.method !== 'POST') {
        return res.status(405).json({ error: 'Méthode non autorisée' });
    }

    const { url } = req.body;
    if (!url) {
        return res.status(400).json({ error: 'Aucun lien fourni' });
    }

    let targetUrl = url.trim();
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
        targetUrl = 'https://' + targetUrl;
    }

    let domain = '';
    try {
        domain = new URL(targetUrl).hostname.replace(/^www\./, '');
    } catch (e) {
        return res.status(400).json({ error: 'Lien invalide' });
    }

    let domainAgeInfo = "Date de création masquée ou registre local non public.";
    try {
        const rdapRes = await fetch("https://rdap.org" + encodeURIComponent(domain));
        if (rdapRes.ok) {
            const rdapData = await rdapRes.json();
            const regEvent = rdapData.events && rdapData.events.find(e => e.eventAction === 'registration');
            if (regEvent && regEvent.eventDate) {
                const createdDate = new Date(regEvent.eventDate);
                const ageInDays = Math.floor((new Date() - createdDate) / (1000 * 60 * 60 * 24));
                domainAgeInfo = `Créé le ${createdDate.toLocaleDateString('fr-FR')} (il y a ${ageInDays} jours).`;
            }
        }
    } catch (e) {}

    let siteContent = "";
    let siteReachable = false;
    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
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
        siteContent = "Site bloqué, protégé par anti-bot ou hors ligne.";
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
        return res.status(500).json({ error: 'Clé API Gemini manquante sur Vercel.' });
    }

    const prompt = `Tu es un expert en détection d'arnaques en ligne. Analyse ce site :
- URL : ${targetUrl}
- Domaine : ${domain}
- Ancienneté : ${domainAgeInfo}
- Accessible : ${siteReachable ? 'Oui' : 'Non'}
- Contenu : "${siteContent}"

Réponds UNIQUEMENT en JSON valide (sans markdown) avec ces clés exactes :
{
  "niveau_risque": "DANGER",
  "score_confiance": 15,
  "type_site": "Précise si c'est une Boutique, un Casino/Jeu, ou un site suspect",
  "date_creation": "Résumé de la date de création",
  "conditions_et_livraison": "Présence ou absence de conditions générales, mentions légales et délais de livraison",
  "analyse_detaillee": ["Point 1", "Point 2", "Point 3"],
  "conseil_final": "Conseil clair en une phrase"
}`;

    try {
        const geminiEndpoint = "https://googleapis.com" + apiKey;
        const geminiRes = await fetch(geminiEndpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                contents: [{ parts: [{ text: prompt }] }]
            })
        });

        const geminiData = await geminiRes.json();
        const rawText = geminiData.candidates[0].content.parts[0].text;
        const cleanJson = rawText.replace(/```json/g, '').replace(/```/g, '').trim();
        const analysis = JSON.parse(cleanJson);

        return res.status(200).json(analysis);
    } catch (error) {
        return res.status(500).json({ error: "Erreur lors de l'analyse IA. Réessayez." });
    }
}
