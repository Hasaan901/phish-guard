import React from "react";

export default function RiskDashboard({ result }) {
  const score = Number(result.risk_score || 0);
  const tone = score <= 30 ? "safe" : score <= 60 ? "warn" : "danger";
  const verdict = String(result.verdict || "unknown").toUpperCase();
  const title =
    result.verdict === "spam"
      ? "Spam detected"
      : score <= 30
        ? "Low risk"
        : score <= 60
          ? "Review carefully"
          : "High risk";

  return (
    <section className="risk-dashboard">
      <div className="gauge-wrap">
        <div className={`risk-gauge ${tone}`} style={{ "--score": `${score}%` }}>
          <div>
            <strong>{score}</strong>
            <span>/100</span>
          </div>
        </div>
      </div>
      <div className="risk-copy">
        <span className={`verdict-badge ${tone}`}>{verdict}</span>
        <h2>{title}</h2>
        <p>{Number(result.confidence || 0)}% confidence</p>
        <div className="risk-scale" aria-hidden="true">
          <span />
          <span />
          <span />
        </div>
      </div>
    </section>
  );
}
