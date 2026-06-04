import { AlertTriangle, CheckCircle2 } from "lucide-react";
import React from "react";

const GROUPS = ["high", "medium", "low"];

export default function IndicatorBadges({ indicators }) {
  const grouped = GROUPS.map((severity) => ({
    severity,
    items: indicators.filter((item) => item.severity === severity),
  })).filter((group) => group.items.length);

  return (
    <section className="indicators-panel">
      <div className="section-heading">
        <AlertTriangle size={20} aria-hidden="true" />
        <h2>Indicators</h2>
      </div>
      {grouped.length ? (
        grouped.map((group) => (
          <div className="indicator-group" key={group.severity}>
            <h3>{group.severity}</h3>
            <div className="badge-row">
              {group.items.map((indicator, index) => (
                <details className={`indicator-badge ${group.severity}`} key={`${indicator.type}-${index}`}>
                  <summary>{indicator.type.replaceAll("_", " ")}</summary>
                  <p>{indicator.detail}</p>
                </details>
              ))}
            </div>
          </div>
        ))
      ) : (
        <div className="clear-state">
          <CheckCircle2 size={20} aria-hidden="true" />
          <p>No suspicious indicators returned.</p>
        </div>
      )}
    </section>
  );
}
