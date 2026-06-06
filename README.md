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

5. Load the Chrome Extension:
   - Open Chrome and navigate to `chrome://extensions/`.
   - Enable **Developer mode** in the top right.
   - Click **Load unpacked** in the top left.
   - Select the `extension` folder in this repository: `/Users/hasaanahmed/Desktop/phishing-detector/extension`.

6. Open Gmail:
   - Navigate to `https://mail.google.com`.
   - Click the "PhishGuard Threat Analyzer" floating tab in the bottom-right corner to open the threat panel!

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
```

### Chrome Extension

1. Open Chrome and go to `chrome://extensions/`.
2. Toggle on **Developer mode** (top-right).
3. Click **Load unpacked** and select the `extension/` directory.
4. Click the PhishGuard extension icon in the toolbar to open the Security Dashboard, or open Gmail to start scanning emails.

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

## Command Reference

### Backend Commands

- **Initialize virtual environment**:
  ```zsh
  python3 -m venv .venv
  source .venv/bin/activate
  ```
- **Install dependencies** (from root or backend directory):
  ```zsh
  pip install -r requirements.txt
  ```
- **Start local Flask server**:
  ```zsh
  cd backend
  python app.py
  ```
- **Run automated test suite**:
  ```zsh
  cd backend
  pytest ../tests
  ```
- **Trigger manual scan test via curl**:
  ```zsh
  curl -X POST http://localhost:5050/analyze \
    -H "Content-Type: application/json" \
    -d '{"raw_text":"From: Security <security@example.com>\nSubject: Urgent verify\n\nClick: https://example.com/login"}'
  ```

### Chrome Extension (Frontend) Commands

- **Developer Actions**: No build/compile commands are required; the extension uses native ES6 JavaScript and vanilla CSS.
- **Reload Extension**:
  1. Open Chrome and visit `chrome://extensions/`.
  2. Locate **PhishGuard Threat Analyzer** and click the circular **Reload** arrow icon.
- **Inspect Extension Popup/Console**:
  - Right-click the extension button in the browser toolbar and choose **Inspect popup**.
- **Inspect Content Script (Gmail view)**:
  - Open Developer Tools on the Gmail tab (`Cmd+Option+I` on macOS) to see logged messages.
- **Inspect Dashboard Console**:
  - Right-click anywhere on the PhishGuard dashboard tab and choose **Inspect**.

### Database (SQLite) Commands

The backend automatically initializes and manages the SQLite database `backend/analysis_history.db`. To manually query the database for debugging:

- **Connect to database**:
  ```zsh
  cd backend
  sqlite3 analysis_history.db
  ```
- **List tables**:
  ```sql
  .tables
  ```
- **Query scan history**:
  ```sql
  SELECT id, created_at, subject, sender, verdict, risk_score FROM analyses ORDER BY id DESC LIMIT 5;
  ```
- **Query Whitelist/Blacklist rules**:
  ```sql
  SELECT id, value, rule_type, note FROM sender_rules;
  ```
- **Exit SQLite shell**:
  ```sql
  .exit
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
