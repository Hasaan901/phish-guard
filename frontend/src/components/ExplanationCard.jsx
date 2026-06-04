import { BrainCircuit, ListChecks } from "lucide-react";
import React from "react";

export default function ExplanationCard({ result }) {
  const source = result.source === "gemini" ? "AI Analysis" : "Rule Engine";

  return (
    <section className="explanation-panel">
      <div className="section-heading">
        <BrainCircuit size={20} aria-hidden="true" />
        <h2>Explanation</h2>
        <span>{source}</span>
      </div>
      <p>{result.explanation}</p>
      <div className="action-box">
        <ListChecks size={18} aria-hidden="true" />
        <strong>{result.recommended_action}</strong>
      </div>
    </section>
  );
}
