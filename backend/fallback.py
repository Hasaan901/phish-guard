from __future__ import annotations


def analyze_with_rules(features: dict, urls_checked: list[dict] | None = None) -> dict:
    urls_checked = urls_checked or []
    indicators: list[dict] = []
    phishing_score = 0
    spam_score = 0
    normal_score = _normal_context_score(features)

    if features.get("reply_to_mismatch"):
        phishing_score += 30
        indicators.append(
            {
                "type": "reply_to_mismatch",
                "detail": "Sender and reply-to domains do not match.",
                "severity": "high",
            }
        )

    if any(item.get("phishtank_hit") for item in urls_checked):
        phishing_score += 40
        indicators.append(
            {
                "type": "known_phishing_url",
                "detail": "At least one URL appears in a phishing intelligence source.",
                "severity": "high",
            }
        )

    for keyword in features.get("urgency_keywords", []):
        phishing_score += 10
        indicators.append(
            {
                "type": "urgency_language",
                "detail": f"Urgency keyword detected: {keyword}.",
                "severity": "medium",
            }
        )

    for keyword in features.get("sensitive_request_keywords", []):
        phishing_score += 15
        indicators.append(
            {
                "type": "sensitive_information_request",
                "detail": f"Sensitive information request detected: {keyword}.",
                "severity": "high",
            }
        )

    if features.get("display_name_mismatch"):
        phishing_score += 20
        indicators.append(
            {
                "type": "display_name_mismatch",
                "detail": "Display name appears unrelated to the sender domain.",
                "severity": "medium",
            }
        )

    if features.get("has_authentication_headers") and (not features.get("has_spf") or not features.get("has_dkim")):
        phishing_score += 15
        indicators.append(
            {
                "type": "missing_authentication",
                "detail": "Authentication headers were present, but SPF or DKIM did not show a pass result.",
                "severity": "medium",
            }
        )

    for keyword in features.get("spam_keywords", []):
        spam_score += 12
        indicators.append(
            {
                "type": "spam_language",
                "detail": f"Marketing or spam-like keyword detected: {keyword}.",
                "severity": "medium",
            }
        )

    for keyword in features.get("newsletter_keywords", []):
        spam_score += 8
        indicators.append(
            {
                "type": "bulk_mail_language",
                "detail": f"Newsletter or bulk-mail wording detected: {keyword}.",
                "severity": "low",
            }
        )

    spam_category_hits = {
        "job_scam_language": features.get("job_scam_keywords", []),
        "lottery_or_prize_scam_language": features.get("lottery_scam_keywords", []),
        "financial_scam_language": features.get("financial_scam_keywords", []),
        "adult_spam_language": features.get("adult_spam_keywords", []),
    }
    for indicator_type, keywords in spam_category_hits.items():
        for keyword in keywords:
            spam_score += 10
            indicators.append(
                {
                    "type": indicator_type,
                    "detail": f"Category-specific spam wording detected: {keyword}.",
                    "severity": "medium",
                }
            )

    if len(features.get("urls", [])) >= 3:
        spam_score += 15
        indicators.append(
            {
                "type": "many_links",
                "detail": "The email contains several links, which is common in spam campaigns.",
                "severity": "medium",
            }
        )

    if len(features.get("urls", [])) >= 6:
        spam_score += 15
        indicators.append(
            {
                "type": "link_heavy_email",
                "detail": "The email contains many links, which is common in bulk or spam messages.",
                "severity": "medium",
            }
        )

    if features.get("bec_keywords"):
        phishing_score += 20
        indicators.append(
            {
                "type": "payment_request_language",
                "detail": "The email contains payment or invoice language commonly used in business email compromise attempts.",
                "severity": "medium",
            }
        )

    if features.get("has_risky_attachment"):
        phishing_score += 25
        indicators.append(
            {
                "type": "risky_attachment",
                "detail": "The email includes an attachment type commonly used to deliver malware.",
                "severity": "high",
            }
        )

    if features.get("money_mentions") and features.get("spam_keywords"):
        spam_score += 10
        indicators.append(
            {
                "type": "money_offer_language",
                "detail": "The email combines money amounts with promotional or spam-like wording.",
                "severity": "medium",
            }
        )

    if features.get("exclamation_count", 0) >= 4:
        spam_score += 8
        indicators.append(
            {
                "type": "excessive_punctuation",
                "detail": "The email uses repeated exclamation marks, a common spam signal.",
                "severity": "low",
            }
        )

    if features.get("all_caps_word_count", 0) >= 4:
        spam_score += 8
        indicators.append(
            {
                "type": "shouting_style",
                "detail": "The email contains several all-caps words, which can indicate spam-like tone.",
                "severity": "low",
            }
        )

    if features.get("delivery_keywords") and features.get("urls"):
        spam_score += 10
        indicators.append(
            {
                "type": "delivery_link_request",
                "detail": "The email mentions delivery activity and includes a link.",
                "severity": "medium",
            }
        )

    if normal_score >= 10 and phishing_score < 40:
        phishing_score = max(0, phishing_score - min(15, normal_score))
        spam_score = max(0, spam_score - min(12, normal_score))

    phishing_score = min(phishing_score, 100)
    spam_score = min(spam_score, 100)
    score = max(phishing_score, spam_score)
    verdict = _verdict(phishing_score, spam_score)
    mail_type = _mail_type(features, verdict)
    confidence = _confidence(verdict, score)
    if not indicators:
        indicators.append(
            {
                "type": "no_major_indicators",
                "detail": "No major phishing indicators were detected by the rule engine.",
                "severity": "low",
            }
        )

    return {
        "verdict": verdict,
        "confidence": confidence,
        "risk_score": score,
        "phishing_score": phishing_score,
        "spam_score": spam_score,
        "mail_type": mail_type,
        "source": "fallback",
        "indicators": _dedupe_indicators(indicators),
        "explanation": _explanation(verdict, score, mail_type),
        "recommended_action": _recommended_action(verdict),
    }


def _verdict(phishing_score: int, spam_score: int) -> str:
    if phishing_score > 60:
        return "phishing"
    if spam_score >= 35 and phishing_score <= 60:
        return "spam"
    if phishing_score > 30 or spam_score >= 20:
        return "suspicious"
    return "legitimate"


def _confidence(verdict: str, score: int) -> int:
    if verdict == "legitimate":
        return 70 if score <= 15 else 60
    if verdict == "spam":
        return 78
    if verdict == "suspicious":
        return 75
    return 85


def _mail_type(features: dict, verdict: str) -> str:
    if verdict == "phishing" and features.get("sensitive_request_keywords"):
        return "credential_phishing"
    if verdict == "phishing" and features.get("bec_keywords"):
        return "business_email_compromise"
    if features.get("delivery_keywords") and features.get("urls"):
        return "delivery_or_parcel_scam"
    if verdict == "spam" and features.get("newsletter_keywords"):
        return "newsletter_or_bulk_mail"
    if verdict == "spam" and features.get("job_scam_keywords"):
        return "job_scam"
    if verdict == "spam" and features.get("lottery_scam_keywords"):
        return "lottery_or_prize_scam"
    if verdict == "spam" and features.get("financial_scam_keywords"):
        return "financial_spam_or_scam"
    if verdict == "spam" and features.get("adult_spam_keywords"):
        return "adult_spam"
    if verdict == "spam":
        return "promotional_spam"
    if features.get("normal_context_keywords") and verdict == "legitimate":
        return "normal_work_or_personal_email"
    if features.get("complaint_keywords") and verdict == "legitimate":
        return "complaint_or_support_email"
    if verdict == "legitimate":
        return "normal_email"
    return "suspicious_email"


def _explanation(verdict: str, score: int, mail_type: str) -> str:
    if verdict == "phishing":
        return f"This email appears to be {mail_type.replace('_', ' ')} and received a risk score of {score}. Treat it as unsafe unless independently verified."
    if verdict == "spam":
        return f"This email looks like unsolicited or promotional spam and received a spam risk score of {score}. It is not necessarily credential theft, but it should be treated as unwanted."
    if verdict == "suspicious":
        return f"This email contains warning signs and received a risk score of {score}. Verify the sender through a trusted channel before acting."
    if mail_type == "complaint_or_support_email":
        return f"This looks like a complaint or support email with a low rule-based risk score of {score}. Handle it through normal support workflow."
    return f"This email has a low rule-based risk score of {score}. Continue to use normal caution with links and attachments."


def _recommended_action(verdict: str) -> str:
    if verdict == "phishing":
        return "Do not click links or open attachments; report and delete the message."
    if verdict == "spam":
        return "Do not reply; mark it as spam or unsubscribe only if you trust the sender."
    if verdict == "suspicious":
        return "Verify the request through an official website or known contact method."
    return "No immediate action required beyond normal email hygiene."


def _dedupe_indicators(indicators: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    result: list[dict] = []
    for indicator in indicators:
        key = (indicator.get("type", ""), indicator.get("detail", ""))
        if key in seen:
            continue
        seen.add(key)
        result.append(indicator)
    return result


def _normal_context_score(features: dict) -> int:
    score = 0
    score += min(12, len(features.get("normal_context_keywords", [])) * 4)
    if features.get("sender_email") and not features.get("reply_to_mismatch"):
        score += 5
    if not features.get("urls"):
        score += 5
    if not features.get("sensitive_request_keywords"):
        score += 5
    if features.get("body_length", 0) >= 80:
        score += 3
    return score
