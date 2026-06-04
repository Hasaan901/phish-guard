from __future__ import annotations

import logging
import os
from io import StringIO
import csv

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, request
from flask_cors import CORS

from database import (
    csv_rows,
    dashboard_stats,
    delete_sender_rule,
    get_analysis,
    init_db,
    list_analyses,
    list_sender_rules,
    match_sender_rule,
    save_analysis,
    save_sender_rule,
    update_feedback,
)
from fallback import analyze_with_rules
from features import extract_features
from hibp_check import check_embedded_credentials
from llm_client import analyze_with_gemini
from parser import parse_eml_bytes, parse_raw_email
from url_checker import check_urls

load_dotenv()
logging.basicConfig(level=logging.INFO)
LOGGER = logging.getLogger(__name__)


def create_app() -> Flask:
    app = Flask(__name__)
    init_db()
    frontend_origins = {
        os.getenv("FRONTEND_URL", "http://localhost:5173"),
        "http://localhost:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
    }
    CORS(app, origins=list(frontend_origins))

    @app.post("/analyze")
    def analyze():
        try:
            parsed = _parse_request_email()
            return jsonify(_analyze_parsed_email(parsed))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception:
            LOGGER.exception("Unexpected analysis failure")
            return jsonify({"error": "Unexpected analysis failure"}), 500

    @app.post("/analyze/bulk")
    def analyze_bulk():
        try:
            files = request.files.getlist("files")
            if not files:
                raise ValueError("Expected uploaded files field named 'files'.")
            items = []
            for uploaded in files[:50]:
                parsed = _parse_uploaded_email(uploaded)
                items.append(_analyze_parsed_email(parsed))
            return jsonify({"items": items, "count": len(items)})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception:
            LOGGER.exception("Unexpected bulk analysis failure")
            return jsonify({"error": "Unexpected bulk analysis failure"}), 500

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/history")
    def history():
        limit = request.args.get("limit", "20")
        query = request.args.get("q", "")
        verdict = request.args.get("verdict", "")
        mail_type = request.args.get("mail_type", "")
        try:
            parsed_limit = int(limit)
        except ValueError:
            parsed_limit = 20
        return jsonify({"items": list_analyses(parsed_limit, query=query, verdict=verdict, mail_type=mail_type)})

    @app.get("/history/<int:analysis_id>")
    def history_detail(analysis_id: int):
        item = get_analysis(analysis_id)
        if item is None:
            return jsonify({"error": "Analysis not found"}), 404
        return jsonify(item)

    @app.get("/dashboard")
    def dashboard():
        return jsonify(dashboard_stats())

    @app.post("/history/<int:analysis_id>/feedback")
    def feedback(analysis_id: int):
        try:
            payload = request.get_json(silent=True) or {}
            item = update_feedback(
                analysis_id,
                str(payload.get("label", "")),
                str(payload.get("note", "")),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if item is None:
            return jsonify({"error": "Analysis not found"}), 404
        return jsonify(item)

    @app.get("/sender-rules")
    def sender_rules():
        return jsonify({"items": list_sender_rules()})

    @app.post("/sender-rules")
    def create_sender_rule():
        try:
            payload = request.get_json(silent=True) or {}
            rule = save_sender_rule(
                str(payload.get("value", "")),
                str(payload.get("rule_type", "")),
                str(payload.get("note", "")),
            )
            return jsonify(rule), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.delete("/sender-rules/<int:rule_id>")
    def remove_sender_rule(rule_id: int):
        if not delete_sender_rule(rule_id):
            return jsonify({"error": "Sender rule not found"}), 404
        return jsonify({"status": "deleted"})

    @app.get("/export.csv")
    def export_csv():
        output = StringIO()
        fieldnames = ["id", "created_at", "subject", "sender", "verdict", "mail_type", "confidence", "risk_score", "feedback_label"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for row in csv_rows():
            writer.writerow({key: row.get(key, "") for key in fieldnames})
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=email-analysis-history.csv"},
        )

    return app


def _parse_request_email() -> dict:
    if request.files:
        uploaded = request.files.get("file")
        if uploaded is None:
            raise ValueError("Expected uploaded file field named 'file'.")
        return _parse_uploaded_email(uploaded)

    if request.is_json:
        payload = request.get_json(silent=True) or {}
        raw_text = payload.get("raw_text", "")
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise ValueError("JSON body must include non-empty raw_text.")
        parsed = parse_raw_email(raw_text)
        parsed["raw_email_text"] = raw_text
        parsed["source_filename"] = ""
        return parsed

    raise ValueError("Submit an .eml, .txt email file, or JSON body with raw_text.")


def _parse_uploaded_email(uploaded) -> dict:
    filename = uploaded.filename.lower()
    if not filename.endswith((".eml", ".txt")):
        raise ValueError("Only .eml and .txt email files are supported.")
    data = uploaded.read()
    if not data:
        raise ValueError("Uploaded email file is empty.")
    raw_text = data.decode("utf-8", errors="replace")
    if filename.endswith(".txt"):
        parsed = parse_raw_email(raw_text)
    else:
        parsed = parse_eml_bytes(data)
    parsed["raw_email_text"] = raw_text
    parsed["source_filename"] = uploaded.filename
    return parsed


def _analyze_parsed_email(parsed: dict) -> dict:
    features = extract_features(parsed)
    urls_checked = check_urls(features.get("urls", []))
    credential_checks = check_embedded_credentials(parsed.get("body", ""))

    try:
        result = analyze_with_gemini(features, urls_checked, credential_checks)
    except Exception as exc:
        LOGGER.warning("Gemini unavailable; using fallback engine: %s", exc)
        result = analyze_with_rules(features, urls_checked)

    for check in credential_checks:
        if check.get("is_pwned"):
            result["indicators"].append(
                {
                    "type": "pwned_credential_hint",
                    "detail": "A credential-like string in the email appears in breach data.",
                    "severity": "high",
                }
            )
            result["risk_score"] = min(100, int(result["risk_score"]) + 15)
            break

    sender_rule = match_sender_rule(features.get("sender_email", ""), features.get("sender_domain", ""))
    if sender_rule:
        _apply_sender_rule(result, sender_rule)

    analysis_id = save_analysis(parsed, features, urls_checked, result)
    return {
        **result,
        "analysis_id": analysis_id,
        "urls_checked": urls_checked,
        "features_extracted": features,
    }


def _apply_sender_rule(result: dict, sender_rule: dict) -> None:
    if sender_rule["rule_type"] == "allow":
        result["indicators"].append(
            {
                "type": "trusted_sender_rule",
                "detail": f"Sender matched trusted rule: {sender_rule['value']}.",
                "severity": "low",
            }
        )
        if result.get("verdict") != "phishing":
            result["verdict"] = "legitimate"
            result["mail_type"] = "trusted_sender_email"
            result["risk_score"] = min(int(result.get("risk_score", 0)), 15)
            result["recommended_action"] = "Trusted sender matched. Continue normal caution with links and attachments."
    else:
        result["verdict"] = "spam"
        result["mail_type"] = "blocked_sender_email"
        result["risk_score"] = max(int(result.get("risk_score", 0)), 80)
        result["spam_score"] = max(int(result.get("spam_score", 0)), 80)
        result["indicators"].append(
            {
                "type": "blocked_sender_rule",
                "detail": f"Sender matched blocked rule: {sender_rule['value']}.",
                "severity": "high",
            }
        )
        result["recommended_action"] = "Sender is blocked. Do not reply; keep it out of the inbox."


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("FLASK_PORT", "5050")), debug=True)
