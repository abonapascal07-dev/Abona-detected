<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Abona-Detected | AI Scam & Fake Store Detector</title>
    <style>
        :root {
            --primary: #2563eb;
            --dark: #0f172a;
            --card: #1e293b;
            --text: #f8fafc;
            --muted: #94a3b8;
            --danger: #ef4444;
            --warning: #f59e0b;
            --success: #10b981;
            --whatsapp: #22c55e;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background-color: var(--dark); color: var(--text); padding: 20px; line-height: 1.5; }
        .container { max-width: 500px; margin: 0 auto; }
        header { text-align: center; margin-bottom: 25px; padding-top: 10px; }
        header h1 { font-size: 1.8rem; color: #38bdf8; }
        header p { color: var(--muted); font-size: 0.9rem; margin-top: 5px; }
        
        .scanner-box { background: var(--card); padding: 20px; border-radius: 16px; margin-bottom: 25px; }
        input[type="text"] { width: 100%; padding: 14px; border-radius: 10px; border: 1px solid #334155; background: #0f172a; color: white; font-size: 1rem; margin-bottom: 12px; outline: none; }
        .btn-main { width: 100%; padding: 14px; border: none; border-radius: 10px; background: var(--primary); color: white; font-size: 1rem; font-weight: bold; cursor: pointer; }
        .btn-main:disabled { opacity: 0.6; }

        .result-box { display: none; margin-top: 20px; padding: 16px; border-radius: 12px; background: #0f172a; border-left: 5px solid var(--muted); }
        .score-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
        .score-title { font-size: 1.15rem; font-weight: bold; }
        .score-badge { padding: 4px 10px; border-radius: 20px; font-size: 0.85rem; font-weight: bold; background: #1e293b; }
        
        .info-grid { background: #1e293b; padding: 12px; border-radius: 10px; margin-bottom: 12px; font-size: 0.88rem; }
        .info-row { margin-bottom: 8px; border-bottom: 1px solid #334155; padding-bottom: 6px; }
        .info-row:last-child { border-bottom: none; margin-bottom: 0; padding-bottom: 0; }
        .info-label { color: #38bdf8; font-weight: bold; display: block; font-size: 0.8rem; }

        .reasons { font-size: 0.9rem; color: #cbd5e1; padding-left: 18px; margin-bottom: 15px; }
        .reasons li { margin-bottom: 6px; }
        .advice { font-size: 0.9rem; font-weight: bold; padding: 10px; border-radius: 8px; background: rgba(255,255,255,0.05); margin-bottom: 15px; }
        .btn-share { width: 100%; padding: 12px; border: none; border-radius: 8px; background: var(--whatsapp); color: #0f172a; font-size: 0.95rem; font-weight: bold; cursor: pointer; }

        .affiliate-section { background: var(--card); padding: 20px; border-radius: 16px; }
        .affiliate-section h2 { font-size: 1.1rem; margin-bottom: 6px; color: #38bdf8; }
        .affiliate-section p { font-size: 0.85rem; color: var(--muted); margin-bottom: 15px; }
        .grid-shops { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
        .shop-card { display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 15px; border-radius: 12px; text-decoration: none; color: white; font-weight: bold; text-align: center; }
        .shop-card span { font-size: 0.72rem; font-weight: normal; opacity: 0.95; margin-top: 4px; line-height: 1.3; }
        
        .amazon { background: linear-gradient(135deg, #f59e0b, #d97706); }
        .temu { background: linear-gradient(135deg, #f97316, #ea580c); }
        .jumia { background: linear-gradient(135deg, #eab308, #ca8a04); color: #0f172a; }
        .aliexpress { background: linear-gradient(135deg, #ef4444, #dc2626); }

        footer { text-align: center; margin-top: 30px; font-size: 0.8rem; color: var(--muted); }
    </style>
</head>
<body>

<div class="container">
    <header>
        <h1>🛡️ Abona-Detected AI</h1>
        <p>Our AI visits the website, reads its terms, and detects online scams in real time.</p>
    </header>

    <div class="scanner-box">
        <input type="text" id="urlInput" placeholder="Paste suspicious link here (e.g. https://...)">
        <button id="scanBtn" class="btn-main" onclick="analyzeLink()">🤖 Analyze Website with AI</button>

        <div id="resultBox" class="result-box">
            <div class="score-header">
                <span id="scoreTitle" class="score-title"></span>
                <span id="scoreBadge" class="score-badge"></span>
            </div>

            <div class="info-grid">
                <div class="info-row">
                    <span class="info-label">📌 WEBSITE TYPE:</span>
                    <span id="siteType"></span>
                </div>
                <div class="info-row">
                    <span class="info-label">📅 DOMAIN AGE / CREATION DATE:</span>
                    <span id="siteDate"></span>
                </div>
                <div class="info-row">
                    <span class="info-label">📜 TERMS & DELIVERY POLICY:</span>
                    <span id="siteTerms"></span>
                </div>
            </div>

            <ul id="reasonsList" class="reasons"></ul>
            <div id="adviceBox" class="advice"></div>
            <button class="btn-share" onclick="shareWhatsApp()">📲 Warn Friends on WhatsApp</button>
        </div>
    </div>

    <div class="affiliate-section">
        <h2>✅ Verified Official Stores</h2>
        <p>Avoid fake cloned websites! Shop safely directly on official trusted platforms:</p>
        
        <div class="grid-shops">
            <a href="https://amazon.com" target="_blank" class="shop-card amazon">
                Amazon
                <span>Worldwide Delivery ↗</span>
            </a>
            <a href="https://temu.com" target="_blank" class="shop-card temu">
                Temu
                <span>Official Deals ↗</span>
            </a>
            <a href="https://jforce.jumia.com.ng/s/xgj9YC0" target="_blank" class="shop-card jumia">
                Jumia
                <span>Delivers in Africa Only (Not Europe) ↗</span>
            </a>
            <a href="https://aliexpress.com" target="_blank" class="shop-card aliexpress">
                AliExpress
                <span>Buyer Protection ↗</span>
            </a>
        </div>
    </div>

    <footer>
        © 2026 Abona-Detected AI — Anti-Scam Protection
    </footer>
</div>

<script>
let lastVerdict = "";
let lastTestedUrl = "";

async function analyzeLink() {
    const rawUrl = document.getElementById('urlInput').value.trim();
    const resultBox = document.getElementById('resultBox');
    const scanBtn = document.getElementById('scanBtn');

    if (!rawUrl) {
        alert("Please paste a link to analyze.");
        return;
    }

    lastTestedUrl = rawUrl;
    scanBtn.disabled = true;
    scanBtn.innerText = "🤖 AI is visiting site & reading terms...";
    resultBox.style.display = 'none';

    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: rawUrl })
        });

        const data = await response.json();

        if (!response.ok) {
            alert(data.error || "Error analyzing link.");
            scanBtn.disabled = false;
            scanBtn.innerText = "🤖 Analyze Website with AI";
            return;
        }

        const scoreTitle = document.getElementById('scoreTitle');
        const scoreBadge = document.getElementById('scoreBadge');

        if (data.risk_level === 'DANGER') {
            resultBox.style.borderLeftColor = 'var(--danger)';
            scoreTitle.style.color = 'var(--danger)';
            scoreTitle.innerText = "🛑 DANGER: Scam Detected";
        } else if (data.risk_level === 'CAUTION') {
            resultBox.style.borderLeftColor = 'var(--warning)';
            scoreTitle.style.color = 'var(--warning)';
            scoreTitle.innerText = "⚠️ CAUTION: Suspicious Site";
        } else {
            resultBox.style.borderLeftColor = 'var(--success)';
            scoreTitle.style.color = 'var(--success)';
            scoreTitle.innerText = "✅ Likely Safe Website";
        }

        scoreBadge.innerText = `Trust: ${data.trust_score}/100`;
        document.getElementById('siteType').innerText = data.site_type;
        document.getElementById('siteDate').innerText = data.creation_date;
        document.getElementById('siteTerms').innerText = data.terms_and_delivery;
        document.getElementById('adviceBox').innerText = "💡 Advice: " + data.final_advice;

        const reasonsList = document.getElementById('reasonsList');
        reasonsList.innerHTML = '';
        (data.detailed_analysis || []).forEach(point => {
            const li = document.createElement('li');
            li.innerText = point;
            reasonsList.appendChild(li);
        });

        lastVerdict = `${scoreTitle.innerText} (${data.site_type})`;
        resultBox.style.display = 'block';

    } catch (err) {
        alert("Connection error. Check your internet and try again.");
    } finally {
        scanBtn.disabled = false;
        scanBtn.innerText = "🤖 Analyze Website with AI";
    }
}

function shareWhatsApp() {
    const appUrl = window.location.href;
    const text = "🛡️ AI Scan of *" + lastTestedUrl + "* on Abona-Detected:\n" + lastVerdict + "\n\nCheck links before buying here 👉 " + appUrl;
    window.open("https://whatsapp.com" + encodeURIComponent(text), '_blank');
}
</script>

</body>
</html>
