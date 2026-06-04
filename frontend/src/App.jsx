import {
  Activity,
  BarChart3,
  CheckCircle2,
  Clock,
  Database,
  Download,
  Eye,
  FileText,
  Inbox,
  Link2,
  ListChecks,
  MailCheck,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldX,
  Star,
  UploadCloud,
} from "lucide-react";
import React from "react";
import { useEffect, useMemo, useState } from "react";
import EmailUploader from "./components/EmailUploader.jsx";
import ExplanationCard from "./components/ExplanationCard.jsx";
import IndicatorBadges from "./components/IndicatorBadges.jsx";
import RiskDashboard from "./components/RiskDashboard.jsx";

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:5050";
const TABS = [
  { id: "scan", label: "Scan", icon: Radar },
  { id: "dashboard", label: "Dashboard", icon: BarChart3 },
  { id: "history", label: "History", icon: Database },
  { id: "rules", label: "Sender rules", icon: ShieldCheck },
  { id: "integrations", label: "Integrations", icon: Inbox },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("scan");
  const [result, setResult] = useState(null);
  const [bulkResults, setBulkResults] = useState([]);
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [lastAnalyzedAt, setLastAnalyzedAt] = useState("");
  const [history, setHistory] = useState([]);
  const [dashboard, setDashboard] = useState(null);
  const [senderRules, setSenderRules] = useState([]);
  const [historyQuery, setHistoryQuery] = useState("");

  useEffect(() => {
    refreshData();
  }, []);

  async function refreshData() {
    await Promise.all([loadHistory(), loadDashboard(), loadSenderRules()]);
  }

  async function analyzeEmail({ file, files, rawText }) {
    setLoading(true);
    setError("");
    setResult(null);
    setBulkResults([]);

    try {
      const isBulk = files?.length > 1;
      const response = await fetch(`${API_URL}${isBulk ? "/analyze/bulk" : "/analyze"}`, {
        method: "POST",
        body: file || isBulk ? buildFileBody(isBulk ? files : [file], isBulk) : JSON.stringify({ raw_text: rawText }),
        headers: file || isBulk ? undefined : { "Content-Type": "application/json" },
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || "Analysis failed");
      }
      if (isBulk) {
        setBulkResults(payload.items || []);
        setResult(payload.items?.[0] || null);
      } else {
        setResult(payload);
      }
      setLastAnalyzedAt(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
      setActiveTab("scan");
      await refreshData();
    } catch (err) {
      setError(err.message || "Analysis failed");
    } finally {
      setLoading(false);
    }
  }

  async function loadHistory(query = historyQuery) {
    try {
      const params = new URLSearchParams({ limit: "50" });
      if (query) params.set("q", query);
      const response = await fetch(`${API_URL}/history?${params}`);
      if (!response.ok) return;
      const payload = await response.json();
      setHistory(payload.items || []);
    } catch {
      setHistory([]);
    }
  }

  async function loadDashboard() {
    try {
      const response = await fetch(`${API_URL}/dashboard`);
      if (!response.ok) return;
      setDashboard(await response.json());
    } catch {
      setDashboard(null);
    }
  }

  async function loadSenderRules() {
    try {
      const response = await fetch(`${API_URL}/sender-rules`);
      if (!response.ok) return;
      const payload = await response.json();
      setSenderRules(payload.items || []);
    } catch {
      setSenderRules([]);
    }
  }

  async function openDetail(id) {
    const response = await fetch(`${API_URL}/history/${id}`);
    const payload = await response.json();
    if (response.ok) setSelectedDetail(payload);
  }

  async function sendFeedback(id, label) {
    const response = await fetch(`${API_URL}/history/${id}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label }),
    });
    if (response.ok) {
      await refreshData();
      if (selectedDetail?.id === id) setSelectedDetail(await response.json());
    }
  }

  async function saveSenderRule(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const response = await fetch(`${API_URL}/sender-rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        value: form.get("value"),
        rule_type: form.get("rule_type"),
        note: form.get("note"),
      }),
    });
    if (response.ok) {
      event.currentTarget.reset();
      await loadSenderRules();
    }
  }

  async function deleteRule(id) {
    const response = await fetch(`${API_URL}/sender-rules/${id}`, { method: "DELETE" });
    if (response.ok) await loadSenderRules();
  }

  return (
    <main className="app-shell">
      <section className="topbar">
        <div className="brand-lockup">
          <div className="brand-mark">
            <ShieldCheck size={26} aria-hidden="true" />
          </div>
          <div>
            <p className="eyebrow">Email threat analysis</p>
            <h1>Email Spam and Phishing Detector</h1>
            <p>Classify, store, review, export, and improve email security decisions.</p>
          </div>
        </div>
        <div className="system-status" aria-label="System status">
          <span>
            <Activity size={16} aria-hidden="true" />
            API ready
          </span>
          <span>
            <Database size={16} aria-hidden="true" />
            Stored history
          </span>
        </div>
      </section>

      <nav className="app-tabs" aria-label="Application sections">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          return (
            <button key={tab.id} className={activeTab === tab.id ? "active" : ""} type="button" onClick={() => setActiveTab(tab.id)}>
              <Icon size={16} aria-hidden="true" />
              {tab.label}
            </button>
          );
        })}
      </nav>

      {error ? <div className="error-banner global-error">{error}</div> : null}

      {activeTab === "scan" ? (
        <section className="workspace-grid">
          <EmailUploader onAnalyze={analyzeEmail} loading={loading} />
          <div className="results-panel">
            {result ? (
              <>
                <ResultSummary result={result} lastAnalyzedAt={lastAnalyzedAt} />
                <RiskDashboard result={result} />
                <ExplanationCard result={result} />
                <ActionBar result={result} onFeedback={sendFeedback} onOpenDetail={openDetail} />
                <IndicatorBadges indicators={result.indicators || []} />
                <BulkResults items={bulkResults} onOpenDetail={openDetail} />
              </>
            ) : (
              <div className="empty-state">
                <ShieldCheck size={40} aria-hidden="true" />
                <strong>No email analyzed yet</strong>
                <span>Spam, phishing, normal-mail labels, sender rules, and recommended action will appear here.</span>
              </div>
            )}
          </div>
        </section>
      ) : null}

      {activeTab === "dashboard" ? <DashboardPanel data={dashboard} onRefresh={refreshData} /> : null}
      {activeTab === "history" ? (
        <HistoryPanel
          items={history}
          query={historyQuery}
          setQuery={setHistoryQuery}
          onSearch={() => loadHistory(historyQuery)}
          onOpenDetail={openDetail}
          onFeedback={sendFeedback}
        />
      ) : null}
      {activeTab === "rules" ? <SenderRulesPanel items={senderRules} onSave={saveSenderRule} onDelete={deleteRule} /> : null}
      {activeTab === "integrations" ? <IntegrationsPanel /> : null}

      {selectedDetail ? <DetailModal item={selectedDetail} onClose={() => setSelectedDetail(null)} onFeedback={sendFeedback} /> : null}
    </main>
  );
}

function ResultSummary({ result, lastAnalyzedAt }) {
  const urlsChecked = result.urls_checked?.length || 0;
  const indicatorCount = result.indicators?.length || 0;
  const source = result.source === "gemini" ? "Gemini" : "Rules";
  const mailType = formatLabel(result.mail_type || result.verdict || "unknown");

  return (
    <section className="summary-strip" aria-label="Analysis summary">
      <Metric icon={Clock} label="Analyzed" value={lastAnalyzedAt || "Just now"} />
      <Metric icon={Link2} label="URLs checked" value={urlsChecked} />
      <Metric icon={Radar} label="Indicators" value={indicatorCount} />
      <Metric icon={ShieldCheck} label="Engine" value={source} />
      <Metric icon={MailCheck} label="Mail type" value={mailType} />
    </section>
  );
}

function DashboardPanel({ data, onRefresh }) {
  const verdicts = data?.verdict_counts || {};
  const types = Object.entries(data?.mail_type_counts || {}).slice(0, 8);
  return (
    <section className="wide-panel">
      <div className="section-heading panel-title">
        <BarChart3 size={20} aria-hidden="true" />
        <h2>Security dashboard</h2>
        <button className="icon-button" type="button" onClick={onRefresh} aria-label="Refresh dashboard">
          <RefreshCw size={16} aria-hidden="true" />
        </button>
      </div>
      <div className="stat-grid">
        <Metric icon={Database} label="Total scans" value={data?.total || 0} />
        <Metric icon={ShieldX} label="High risk" value={data?.high_risk || 0} />
        <Metric icon={ShieldCheck} label="Legitimate" value={verdicts.legitimate || 0} />
        <Metric icon={Radar} label="Spam/phishing" value={(verdicts.spam || 0) + (verdicts.phishing || 0)} />
      </div>
      <div className="split-grid">
        <MiniList title="Mail categories" items={types.map(([label, count]) => ({ label: formatLabel(label), value: count }))} />
        <MiniList title="Risky senders" items={(data?.risky_senders || []).map((item) => ({ label: item.sender, value: item.count }))} />
      </div>
    </section>
  );
}

function HistoryPanel({ items, query, setQuery, onSearch, onOpenDetail, onFeedback }) {
  return (
    <section className="wide-panel">
      <div className="section-heading panel-title">
        <Database size={20} aria-hidden="true" />
        <h2>Email history</h2>
        <a className="secondary-button" href={`${API_URL}/export.csv`}>
          <Download size={16} aria-hidden="true" />
          CSV
        </a>
      </div>
      <div className="search-row">
        <Search size={18} aria-hidden="true" />
        <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search subject, sender, or stored email text" />
        <button className="secondary-button" type="button" onClick={onSearch}>Search</button>
      </div>
      <HistoryTable items={items} onOpenDetail={onOpenDetail} onFeedback={onFeedback} />
    </section>
  );
}

function HistoryTable({ items, onOpenDetail, onFeedback }) {
  if (!items.length) return <p className="muted">No saved analyses yet.</p>;
  return (
    <div className="data-table">
      {items.map((item) => (
        <div className="data-row" key={item.id}>
          <span className={`history-verdict ${item.verdict}`}>{formatLabel(item.verdict)}</span>
          <div>
            <strong>{item.subject || "No subject"}</strong>
            <p>{item.sender || "Unknown sender"} · {formatLabel(item.mail_type || "unknown")} · Risk {item.risk_score}/100</p>
          </div>
          <button className="icon-button" type="button" onClick={() => onOpenDetail(item.id)} aria-label="View details">
            <Eye size={16} aria-hidden="true" />
          </button>
          <button className="icon-button" type="button" onClick={() => onFeedback(item.id, "correct")} aria-label="Mark correct">
            <CheckCircle2 size={16} aria-hidden="true" />
          </button>
        </div>
      ))}
    </div>
  );
}

function SenderRulesPanel({ items, onSave, onDelete }) {
  return (
    <section className="wide-panel">
      <div className="section-heading panel-title">
        <ShieldCheck size={20} aria-hidden="true" />
        <h2>Whitelist and blacklist</h2>
      </div>
      <form className="rule-form" onSubmit={onSave}>
        <input name="value" placeholder="sender@example.com or example.com" />
        <select name="rule_type" defaultValue="allow">
          <option value="allow">Whitelist</option>
          <option value="block">Blacklist</option>
        </select>
        <input name="note" placeholder="Optional note" />
        <button className="primary-button" type="submit">Save rule</button>
      </form>
      <div className="rule-list">
        {items.map((item) => (
          <div className="rule-row" key={item.id}>
            <span className={`rule-pill ${item.rule_type}`}>{item.rule_type === "allow" ? "Trusted" : "Blocked"}</span>
            <strong>{item.value}</strong>
            <p>{item.note || "No note"}</p>
            <button className="text-button" type="button" onClick={() => onDelete(item.id)}>Remove</button>
          </div>
        ))}
      </div>
    </section>
  );
}

function IntegrationsPanel() {
  const items = [
    ["Gmail / Outlook", "Ready for OAuth credentials and inbox permissions before live mailbox scanning."],
    ["Attachment antivirus", "Local risky-extension detection is active; API scanning can be connected later."],
    ["Real-time monitoring", "Use refresh and history today; a scheduled mailbox monitor can be enabled after account integration."],
    ["PDF report", "Printable report is available from every stored detail view."],
  ];
  return (
    <section className="wide-panel">
      <div className="section-heading panel-title">
        <Inbox size={20} aria-hidden="true" />
        <h2>Add-on status</h2>
      </div>
      <div className="integration-grid">
        {items.map(([title, body]) => (
          <div className="integration-item" key={title}>
            <strong>{title}</strong>
            <p>{body}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

function ActionBar({ result, onFeedback, onOpenDetail }) {
  if (!result?.analysis_id) return null;
  return (
    <section className="action-panel">
      <button className="secondary-button" type="button" onClick={() => onOpenDetail(result.analysis_id)}>
        <FileText size={16} aria-hidden="true" />
        Detail report
      </button>
      <button className="secondary-button" type="button" onClick={() => onFeedback(result.analysis_id, "correct")}>
        <CheckCircle2 size={16} aria-hidden="true" />
        Correct
      </button>
      <button className="secondary-button" type="button" onClick={() => onFeedback(result.analysis_id, "wrong")}>
        <ShieldX size={16} aria-hidden="true" />
        Wrong
      </button>
    </section>
  );
}

function BulkResults({ items, onOpenDetail }) {
  if (items.length <= 1) return null;
  return (
    <section className="history-panel">
      <div className="section-heading">
        <UploadCloud size={20} aria-hidden="true" />
        <h2>Bulk upload results</h2>
      </div>
      <HistoryTable items={items.map(toHistoryItem)} onOpenDetail={onOpenDetail} onFeedback={() => {}} />
    </section>
  );
}

function DetailModal({ item, onClose, onFeedback }) {
  const result = item.result || {};
  const features = item.features || {};
  const email = item.email || {};
  const reportText = useMemo(() => buildReport(item), [item]);
  return (
    <div className="modal-backdrop">
      <section className="detail-modal">
        <div className="modal-header">
          <div>
            <p className="eyebrow">Stored email report</p>
            <h2>{item.subject || "No subject"}</h2>
            <p>{item.sender || "Unknown sender"}</p>
          </div>
          <button className="icon-button" type="button" onClick={onClose}>Close</button>
        </div>
        <div className="stat-grid compact">
          <Metric icon={Radar} label="Verdict" value={formatLabel(item.verdict)} />
          <Metric icon={Star} label="Risk" value={`${item.risk_score}/100`} />
          <Metric icon={MailCheck} label="Type" value={formatLabel(item.mail_type || "unknown")} />
          <Metric icon={Link2} label="Links" value={features.urls?.length || 0} />
        </div>
        <pre className="report-box">{reportText}</pre>
        <div className="raw-email-box">
          <strong>Stored raw email</strong>
          <pre>{item.raw_email_text || email.body || "No raw email text stored."}</pre>
        </div>
        <div className="action-panel">
          <button className="secondary-button" type="button" onClick={() => window.print()}>
            <Download size={16} aria-hidden="true" />
            Print / PDF
          </button>
          <button className="secondary-button" type="button" onClick={() => onFeedback(item.id, "correct")}>
            <CheckCircle2 size={16} aria-hidden="true" />
            Correct
          </button>
          <button className="secondary-button" type="button" onClick={() => onFeedback(item.id, "wrong")}>
            <ShieldX size={16} aria-hidden="true" />
            Wrong
          </button>
        </div>
      </section>
    </div>
  );
}

function MiniList({ title, items }) {
  return (
    <section className="mini-list">
      <h3>{title}</h3>
      {items.length ? items.map((item) => (
        <div key={item.label}>
          <span>{item.label}</span>
          <strong>{item.value}</strong>
        </div>
      )) : <p className="muted">No data yet.</p>}
    </section>
  );
}

function Metric({ icon: Icon, label, value }) {
  return (
    <div>
      <Icon size={18} aria-hidden="true" />
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function buildFileBody(files, isBulk) {
  const formData = new FormData();
  files.filter(Boolean).forEach((file) => formData.append(isBulk ? "files" : "file", file));
  return formData;
}

function toHistoryItem(item) {
  return {
    id: item.analysis_id,
    subject: item.features_extracted?.subject || "No subject",
    sender: item.features_extracted?.sender || "Unknown sender",
    verdict: item.verdict,
    mail_type: item.mail_type,
    risk_score: item.risk_score,
  };
}

function buildReport(item) {
  const result = item.result || {};
  const features = item.features || {};
  const indicators = (result.indicators || []).map((indicator) => `- ${indicator.severity}: ${indicator.type} - ${indicator.detail}`).join("\n");
  return [
    `Verdict: ${formatLabel(item.verdict)}`,
    `Risk score: ${item.risk_score}/100`,
    `Mail type: ${formatLabel(item.mail_type || "unknown")}`,
    `Sender: ${item.sender || "Unknown"}`,
    `Subject: ${item.subject || "No subject"}`,
    `URLs: ${(features.urls || []).join(", ") || "None"}`,
    `Attachments: ${(features.attachment_names || []).join(", ") || "None"}`,
    "",
    "Explanation:",
    result.explanation || item.explanation || "No explanation stored.",
    "",
    "Recommended action:",
    result.recommended_action || item.recommended_action || "No action stored.",
    "",
    "Indicators:",
    indicators || "No indicators stored.",
  ].join("\n");
}

function formatLabel(value) {
  return String(value || "").replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}
