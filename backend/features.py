from __future__ import annotations

import re
from email.utils import parseaddr
from html import unescape
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>'\")]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
MONEY_RE = re.compile(r"(?:[$£€]\s?\d+|\d+\s?(?:usd|gbp|eur|dollars|rupees|pkr))", re.IGNORECASE)
PHONE_RE = re.compile(r"(?:\+?\d[\d\s().-]{7,}\d)")
URGENCY_KEYWORDS = (
    "urgent",
    "verify",
    "suspend",
    "click now",
    "immediately",
    "final notice",
    "last warning",
    "account locked",
    "action required",
    "within 24 hours",
)
SPAM_KEYWORDS = (
    "limited time",
    "winner",
    "free gift",
    "prize",
    "unsubscribe",
    "act now",
    "special offer",
    "discount",
    "promotion",
    "guaranteed",
    "claim now",
    "cash bonus",
    "double your",
    "exclusive deal",
    "lowest price",
    "no cost",
    "risk free",
    "sale ends",
    "save big",
    "selected for",
    "special price",
    "trial offer",
    "work from home",
    "earn money",
    "congratulations",
)
SENSITIVE_REQUEST_KEYWORDS = (
    "password",
    "billing details",
    "card details",
    "credit card",
    "bank account",
    "login",
    "credentials",
    "one time password",
    "otp",
    "pin code",
    "security code",
    "social security",
    "seed phrase",
)
COMPLAINT_KEYWORDS = (
    "complaint",
    "not satisfied",
    "refund",
    "poor service",
    "issue with",
    "problem with",
    "support ticket",
    "case number",
)
DELIVERY_KEYWORDS = ("package", "parcel", "delivery", "customs fee", "tracking")
BEC_KEYWORDS = ("wire transfer", "invoice", "payment due", "bank details", "urgent payment")
NEWSLETTER_KEYWORDS = ("newsletter", "mailing list", "preferences", "view in browser", "manage subscription")
JOB_SCAM_KEYWORDS = ("work from home", "remote job", "easy income", "earn money", "no experience", "weekly payout")
LOTTERY_SCAM_KEYWORDS = ("lottery", "jackpot", "winner", "prize", "claim your reward", "you have won")
FINANCIAL_SCAM_KEYWORDS = ("investment", "crypto", "double your", "guaranteed return", "loan approved", "cash bonus")
ADULT_SPAM_KEYWORDS = ("adult", "dating", "singles", "meet tonight", "private photos")
NORMAL_CONTEXT_KEYWORDS = (
    "meeting",
    "schedule",
    "assignment",
    "feedback",
    "thanks",
    "regards",
    "project",
    "notes",
    "attached is",
    "following up",
)
RISKY_ATTACHMENT_EXTENSIONS = (".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".iso", ".img", ".zip", ".rar")


def extract_features(parsed_email: dict) -> dict:
    headers = parsed_email.get("headers", {})
    body = unescape(parsed_email.get("body", "") or "")
    from_header = parsed_email.get("from", "") or headers.get("from", "")
    reply_to_header = parsed_email.get("reply_to", "") or headers.get("reply-to", "")
    sender_name, sender_email = parseaddr(from_header)
    _, reply_to_email = parseaddr(reply_to_header)
    sender_domain = _domain(sender_email)
    reply_to_domain = _domain(reply_to_email)
    urls = _dedupe(URL_RE.findall(body))
    lowered_body = body.lower()
    lowered_subject = (parsed_email.get("subject", "") or "").lower()
    searchable_text = f"{lowered_subject}\n{lowered_body}"
    urgency_hits = [word for word in URGENCY_KEYWORDS if word in searchable_text]
    spam_hits = [word for word in SPAM_KEYWORDS if word in searchable_text]
    sensitive_hits = [word for word in SENSITIVE_REQUEST_KEYWORDS if word in searchable_text]
    complaint_hits = [word for word in COMPLAINT_KEYWORDS if word in searchable_text]
    delivery_hits = [word for word in DELIVERY_KEYWORDS if word in searchable_text]
    bec_hits = [word for word in BEC_KEYWORDS if word in searchable_text]
    newsletter_hits = [word for word in NEWSLETTER_KEYWORDS if word in searchable_text]
    job_scam_hits = [word for word in JOB_SCAM_KEYWORDS if word in searchable_text]
    lottery_scam_hits = [word for word in LOTTERY_SCAM_KEYWORDS if word in searchable_text]
    financial_scam_hits = [word for word in FINANCIAL_SCAM_KEYWORDS if word in searchable_text]
    adult_spam_hits = [word for word in ADULT_SPAM_KEYWORDS if word in searchable_text]
    normal_context_hits = [word for word in NORMAL_CONTEXT_KEYWORDS if word in searchable_text]
    auth_results = headers.get("authentication-results", "")
    received_spf = headers.get("received-spf", "")
    has_spf = "spf=pass" in auth_results.lower() or "pass" in received_spf.lower()
    has_dkim = "dkim=pass" in auth_results.lower() or "dkim-signature" in headers
    attachments = parsed_email.get("attachments", [])
    attachment_types = [item.get("content_type", "application/octet-stream") for item in attachments]
    attachment_names = [item.get("filename", "") for item in attachments]
    body_without_urls = URL_RE.sub("", body)

    return {
        "subject": parsed_email.get("subject", ""),
        "sender": from_header,
        "sender_name": sender_name,
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "reply_to": reply_to_header,
        "reply_to_domain": reply_to_domain,
        "reply_to_mismatch": bool(reply_to_domain and sender_domain and reply_to_domain != sender_domain),
        "urls": urls,
        "url_count": len(urls),
        "attachment_types": attachment_types,
        "attachment_names": attachment_names,
        "has_risky_attachment": any(_has_risky_extension(name) for name in attachment_names),
        "urgency_keywords": urgency_hits,
        "spam_keywords": spam_hits,
        "sensitive_request_keywords": sensitive_hits,
        "complaint_keywords": complaint_hits,
        "delivery_keywords": delivery_hits,
        "bec_keywords": bec_hits,
        "newsletter_keywords": newsletter_hits,
        "job_scam_keywords": job_scam_hits,
        "lottery_scam_keywords": lottery_scam_hits,
        "financial_scam_keywords": financial_scam_hits,
        "adult_spam_keywords": adult_spam_hits,
        "normal_context_keywords": normal_context_hits,
        "has_spf": has_spf,
        "has_dkim": has_dkim,
        "has_authentication_headers": bool(auth_results or received_spf or "dkim-signature" in headers),
        "has_email_headers": bool(headers),
        "display_name_mismatch": _display_name_mismatch(sender_name, sender_email),
        "money_mentions": MONEY_RE.findall(searchable_text),
        "email_mentions": _dedupe(EMAIL_RE.findall(body_without_urls)),
        "phone_mentions": _dedupe(PHONE_RE.findall(body_without_urls)),
        "exclamation_count": body.count("!"),
        "all_caps_word_count": len(re.findall(r"\b[A-Z]{4,}\b", body)),
        "body_length": len(body),
        "body_excerpt": body[:4000],
    }


def _domain(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].lower().strip()


def _display_name_mismatch(name: str, address: str) -> bool:
    if not name or not address:
        return False
    lowered_name = name.lower()
    domain = _domain(address).split(".")[0]
    brand_words = re.findall(r"[a-z0-9]{4,}", lowered_name)
    return bool(brand_words and domain and all(domain not in word and word not in domain for word in brand_words))


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        cleaned = value.rstrip(".,;]")
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _has_risky_extension(filename: str) -> bool:
    lowered = filename.lower().strip()
    return any(lowered.endswith(extension) for extension in RISKY_ATTACHMENT_EXTENSIONS)
