# Phishing Email Detector

A full-stack phishing analysis app with a Flask backend and React/Vite frontend. It accepts `.eml` uploads or pasted raw email text, extracts email security features, checks URLs, optionally checks credential-like hints against Have I Been Pwned k-anonymity, and returns a unified risk verdict.

## Setup

### PyCharm

1. Open this folder in PyCharm:

   ```text
   phishing-detector
   ```

2. Create the backend virtual environment:

   ```zsh
   cd backend
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env
   ```

3. In PyCharm, set the Python interpreter to:

   ```text
   backend/.venv/bin/python
   ```

4. Create a Python run configuration:

   ```text
   Script path: backend/app.py
   Working directory: backend
   ```

5. Start the frontend from PyCharm's terminal:

   ```zsh
   cd frontend
   npm install
   npm run dev
   ```

6. Open:

   ```text
   http://localhost:5173
   ```

### Backend

```zsh
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python app.py
```

Add your real API keys to `backend/.env`. Do not commit that file.

```env
GEMINI_API_KEY=your_gemini_key_from_aistudio
PHISHTANK_API_KEY=your_phishtank_key
URLSCAN_API_KEY=your_urlscan_key
IPQUALITYSCORE_API_KEY=your_ipqualityscore_key_optional
FLASK_PORT=5050
FRONTEND_URL=http://localhost:5173
```

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

## API Keys

- Gemini API key: https://aistudio.google.com/app/apikey
- URLScan.io API key: https://urlscan.io/user/profile
- PhishTank API key: https://phishtank.org/api_info.php
- IPQualityScore key, optional: https://www.ipqualityscore.com/documentation/malicious-url-scanner-api/overview
- HIBP Pwned Passwords: no key required for the k-anonymity range API

## Test `/analyze`

```zsh
curl -X POST http://localhost:5050/analyze \
  -H "Content-Type: application/json" \
  -d '{"raw_text":"From: Security <security@example.com>\nReply-To: help@other.example\nSubject: Urgent verify\n\nClick now: https://example.com/login"}'
```

## Run Tests

```zsh
cd backend
pytest ../tests
```

## Response Shape

The API always returns:

```json
{
  "verdict": "phishing",
  "confidence": 85,
  "risk_score": 90,
  "source": "gemini",
  "indicators": [],
  "explanation": "Plain English summary.",
  "recommended_action": "Recommended next step.",
  "urls_checked": [],
  "features_extracted": {}
}
```
---
Author: Hasaan Ahmad
