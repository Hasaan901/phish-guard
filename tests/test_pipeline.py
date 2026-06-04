import os
import sys

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
sys.path.insert(0, BACKEND_DIR)

from fallback import analyze_with_rules
from features import extract_features
from hibp_check import pwned_password_count
from parser import parse_raw_email
from url_checker import check_single_url
import database


def test_known_phishtank_url_is_flagged(monkeypatch):
    def fake_post(*args, **kwargs):
        class Response:
            def raise_for_status(self):
                return None

            def json(self):
                return {"results": {"in_database": True, "valid": True}}

        return Response()

    monkeypatch.setattr("url_checker.requests.post", fake_post)
    monkeypatch.setattr("url_checker.submit_urlscan", lambda url: "scan-123")
    monkeypatch.setattr("url_checker.check_ipqualityscore", lambda url: False)

    result = check_single_url("http://testsafebrowsing.appspot.com/s/phishing.html")

    assert result["phishtank_hit"] is True
    assert result["urlscan_id"] == "scan-123"


def test_fallback_engine_triggers_when_gemini_key_is_missing(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    features = {
        "reply_to_mismatch": True,
        "urgency_keywords": ["urgent", "verify"],
        "display_name_mismatch": False,
        "has_spf": False,
        "has_dkim": False,
        "has_authentication_headers": True,
    }

    result = analyze_with_rules(features, [{"url": "https://bad.example", "phishtank_hit": True}])

    assert result["source"] == "fallback"
    assert result["verdict"] == "phishing"
    assert result["risk_score"] == 100


def test_eml_parser_extracts_urls_correctly():
    raw = """From: Example Security <security@example.com>
Reply-To: help@other-domain.test
Subject: Verify now
Authentication-Results: mx.example; spf=pass dkim=pass

Please verify at https://example.com/login and visit http://example.net/path.
"""

    parsed = parse_raw_email(raw)
    features = extract_features(parsed)

    assert "https://example.com/login" in features["urls"]
    assert "http://example.net/path" in features["urls"]
    assert features["reply_to_mismatch"] is True


def test_hibp_k_anonymity_function(monkeypatch):
    def fake_get(url, **kwargs):
        assert url.endswith("/range/5BAA6")

        class Response:
            text = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3303003\n"

            def raise_for_status(self):
                return None

        return Response()

    monkeypatch.setattr("hibp_check.requests.get", fake_get)

    assert pwned_password_count("password") == 3303003


def test_rule_engine_labels_promotional_spam():
    raw = """From: Deals Team <offers@example-store.com>
Subject: Limited time winner discount
Authentication-Results: mx.example; spf=pass dkim=pass

Congratulations, you are a winner. Claim your free gift and special offer now.
Use this promotion link today and unsubscribe if you no longer want messages.
"""

    features = extract_features(parse_raw_email(raw))
    result = analyze_with_rules(features, [])

    assert result["verdict"] == "spam"
    assert result["spam_score"] >= 35


def test_rule_engine_labels_normal_email_legitimate():
    raw = """From: Professor Ahmed <professor.ahmed@university.edu>
Subject: Assignment feedback
Authentication-Results: mx.example; spf=pass dkim=pass

Hello,

I reviewed your assignment submission. Please check the comments in the course portal when you have time.
There is no urgent deadline for this feedback.

Regards,
Professor Ahmed
"""

    features = extract_features(parse_raw_email(raw))
    result = analyze_with_rules(features, [])

    assert result["verdict"] == "legitimate"
    assert result["risk_score"] <= 30


def test_plain_body_normal_email_stays_legitimate_without_headers():
    raw = """Hi Ahmed,

Thanks for the meeting notes. I reviewed the project schedule and will follow up with feedback tomorrow.

Regards,
Sara
"""

    features = extract_features(parse_raw_email(raw))
    result = analyze_with_rules(features, [])

    assert result["verdict"] == "legitimate"
    assert result["mail_type"] in {"normal_email", "normal_work_or_personal_email"}
    assert not any(item["type"] == "missing_authentication" for item in result["indicators"])


def test_rule_engine_labels_newsletter_or_bulk_spam():
    raw = """From: Daily Deals <news@shop.example>
Subject: Exclusive deal sale ends today
Authentication-Results: mx.example; spf=pass dkim=pass

View in browser. Congratulations, you were selected for an exclusive deal.
Save big with this limited time special price trial offer.
Manage subscription or unsubscribe anytime.
https://shop.example/a https://shop.example/b https://shop.example/c https://shop.example/d
"""

    features = extract_features(parse_raw_email(raw))
    result = analyze_with_rules(features, [])

    assert result["verdict"] == "spam"
    assert result["mail_type"] == "newsletter_or_bulk_mail"


def test_rule_engine_flags_risky_attachment():
    raw = """From: Billing <billing@example.com>
Subject: Invoice attached
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Please review the invoice attached for urgent payment.

--boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.scr"

fake
--boundary--
"""

    features = extract_features(parse_raw_email(raw))
    result = analyze_with_rules(features, [])

    assert result["verdict"] in {"suspicious", "phishing"}
    assert any(item["type"] == "risky_attachment" for item in result["indicators"])


def test_database_stores_full_email_data(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "analysis.db")
    parsed = parse_raw_email(
        """From: Customer <customer@example.com>
To: Support <support@example.com>
Subject: Problem with order

I have a problem with my order and need support.
"""
    )
    parsed["raw_email_text"] = "original raw email"
    parsed["source_filename"] = "message.txt"
    features = extract_features(parsed)
    result = analyze_with_rules(features, [])

    analysis_id = database.save_analysis(parsed, features, [], result)
    stored = database.get_analysis(analysis_id)

    assert stored["email"]["headers"]["from"] == "Customer <customer@example.com>"
    assert stored["email"]["body"] == "I have a problem with my order and need support."
    assert stored["email"]["source_filename"] == "message.txt"
    assert stored["raw_email_text"] == "original raw email"
