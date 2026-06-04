from __future__ import annotations

import json
import os

from google import genai
from google.genai import types

SYSTEM_INSTRUCTION = """You are a cybersecurity expert specializing in phishing and spam detection.
Analyze the provided email features and extracted text. Classify the message as phishing, spam, suspicious, or legitimate normal mail. Return ONLY valid JSON (no markdown, no preamble) matching this schema exactly:
{
  "verdict": "phishing" | "spam" | "suspicious" | "legitimate",
  "confidence": 0-100,
  "risk_score": 0-100,
  "phishing_score": 0-100,
  "spam_score": 0-100,
  "mail_type": "credential_phishing" | "business_email_compromise" | "delivery_or_parcel_scam" | "promotional_spam" | "newsletter_or_bulk_mail" | "complaint_or_support_email" | "normal_work_or_personal_email" | "normal_email" | "suspicious_email",
  "indicators": [{ "type": string, "detail": string, "severity": "high"|"medium"|"low" }],
  "explanation": string,
  "recommended_action": string
}
Use phishing for credential theft, impersonation, malware, or payment redirection. Use spam for unwanted bulk/promotional/scam marketing that is not clearly credential theft. Use legitimate for ordinary personal, work, school, support, or transactional mail with low risk.
"""


def analyze_with_gemini(features: dict, urls_checked: list[dict], credential_checks: list[dict]) -> dict:
    api_key = os.getenv("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError("Gemini API key is not configured")

    client = genai.Client(api_key=api_key)
    prompt = {
        "features": features,
        "urls_checked": urls_checked,
        "credential_checks": credential_checks,
    }
    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=json.dumps(prompt),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_INSTRUCTION,
            response_mime_type="application/json",
            temperature=0.1,
        ),
    )
    text = (response.text or "").strip()
    result = json.loads(text)
    return _validate_result(result)


def _validate_result(result: dict) -> dict:
    verdict = result.get("verdict")
    if verdict not in {"phishing", "spam", "suspicious", "legitimate"}:
        raise ValueError("Gemini returned an invalid verdict")
    indicators = result.get("indicators")
    if not isinstance(indicators, list):
        indicators = []
    phishing_score = _clamp_int(result.get("phishing_score", 0))
    spam_score = _clamp_int(result.get("spam_score", 0))
    risk_score = _clamp_int(result.get("risk_score", max(phishing_score, spam_score)))
    return {
        "verdict": verdict,
        "confidence": _clamp_int(result.get("confidence", 0)),
        "risk_score": risk_score,
        "phishing_score": phishing_score,
        "spam_score": spam_score,
        "mail_type": str(result.get("mail_type", _default_mail_type(verdict))),
        "source": "gemini",
        "indicators": indicators,
        "explanation": str(result.get("explanation", "")),
        "recommended_action": str(result.get("recommended_action", "")),
    }


def _clamp_int(value: object) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = 0
    return max(0, min(number, 100))


def _default_mail_type(verdict: str) -> str:
    if verdict == "phishing":
        return "credential_phishing"
    if verdict == "spam":
        return "promotional_spam"
    if verdict == "legitimate":
        return "normal_email"
    return "suspicious_email"
