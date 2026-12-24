// Contrôle gratuit d'un numéro de TVA européen (service VIES)
export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });
  const vat = String(req.body?.vat || '').toUpperCase().replace(/[^A-Z0-9+*]/g, '');
  if (!/^[A-Z]{2}[A-Z0-9+*]{2,13}$/.test(vat)) {
    return res.status(400).json({ error: 'Start with the country code, e.g. FR12345678901' });
  }
  try {
    const r = await fetch('https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ countryCode: vat.slice(0, 2), vatNumber: vat.slice(2) }),
      signal: AbortSignal.timeout(8000)
    });
    const d = await r.json();
    if (!r.ok || typeof d.valid !== 'boolean' || (d.userError && !['VALID', 'INVALID'].includes(d.userError))) {
      throw new Error(d.userError || 'VIES error');
    }
    return res.status(200).json({ valid: d.valid, name: d.name || '' });
  } catch (e) {
    return res.status(503).json({ error: 'The EU service is unavailable. Try again later.' });
  }
}
