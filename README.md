# CyberShield URL Guard

Chrome extension that detects malicious URLs on hover using real-time heuristic analysis, with a Flask backend for phishing detection and educational tooltips to prevent social engineering attacks.

## Features

- **Real-time heuristic analysis** – Analyzes URLs on hover without blocking navigation
- **Flask backend** – Phishing detection with awareness mapping
- **Visual risk indicators** – Color-coded tooltips (safe, caution, warning, danger)
- **Educational tooltips** – Explains risk factors and best practices
- **Non-disruptive** – Tooltips appear on hover; browsing is unaffected
- **Fallback mode** – Basic client-side check when backend is unavailable

## Project Structure

```
CyberShield cursor/
├── extension/           # Chrome extension
│   ├── manifest.json
│   ├── content.js       # Hover detection & tooltip display
│   ├── background.js
│   ├── tooltip.css
│   ├── popup.html/js
│   └── icons/           # Run scripts/generate_icons.py to create
├── backend/             # Flask API
│   ├── app.py
│   ├── url_analyzer.py  # Heuristic analysis
│   ├── awareness_mapper.py
│   └── requirements.txt
└── scripts/
    └── generate_icons.py
```

## Setup

### 1. Backend

```bash
cd backend
pip install -r requirements.txt
python app.py
```

Server runs at `http://localhost:5000`.

### 2. Extension Icons (optional)

```bash
pip install pillow
python scripts/generate_icons.py
```

Then add icons back to `extension/manifest.json` if desired.

### 3. Load Extension in Chrome

1. Open `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked**
4. Select the `extension` folder

### 4. Configure Backend URL

Click the extension icon and set the backend URL (default: `http://localhost:5000`).

## Heuristic Checks

- IP addresses instead of domains
- Excessive subdomains
- Suspicious TLDs (.tk, .xyz, .top, etc.)
- Brand impersonation (paypa1.com, amaz0n.net)
- Typosquatting
- Obfuscation (encoding, long URLs)
- Credentials in URL
- HTTP on HTTPS pages

## API

**POST /api/analyze**

```json
{ "url": "https://example.com", "page_url": "https://current-page.com" }
```

Response:

```json
{
  "url": "https://example.com",
  "score": 25,
  "level": "caution",
  "factors": ["Suspicious keywords in domain"],
  "education": "Words like 'login', 'secure'..."
}
```
