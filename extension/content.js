// PhishGuard Gmail Content Script

(function () {
  let backendUrl = "http://localhost:5050";
  let lastAnalysisId = null;

  // Retrieve backend configuration
  chrome.storage.local.get({ backendUrl: "http://localhost:5050" }, (data) => {
    backendUrl = data.backendUrl;
  });

  // Inject font
  if (!document.getElementById("pg-google-font")) {
    const link = document.createElement("link");
    link.id = "pg-google-font";
    link.rel = "stylesheet";
    link.href = "https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&family=Inter:wght@300;400;500;600;700&display=swap";
    document.head.appendChild(link);
  }

  // Create UI elements
  let widgetTab = document.createElement("div");
  widgetTab.className = "pg-floating-tab";
  widgetTab.innerHTML = `
    <div class="pg-tab-icon">
      <svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 15l-4-4 1.41-1.41L10 13.17l5.59-5.59L17 9l-7 7z"/></svg>
    </div>
    <span class="pg-tab-text">PhishGuard Threat Analyzer</span>
  `;

  let drawer = document.createElement("div");
  drawer.className = "pg-drawer";
  drawer.innerHTML = `
    <div class="pg-drawer-header">
      <div class="pg-brand">
        <div class="pg-brand-icon">
          <svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/></svg>
        </div>
        <span class="pg-brand-name">PhishGuard</span>
      </div>
      <div class="pg-header-actions">
        <span id="pg-conn-status" class="pg-conn-status"><span class="pg-status-dot"></span>Checking...</span>
        <button class="pg-close-btn" aria-label="Close drawer">&times;</button>
      </div>
    </div>
    <div class="pg-drawer-body">
      <div id="pg-view-default" class="pg-view">
        <div class="pg-intro-state">
          <div class="pg-shield-glow">
            <svg viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z"/></svg>
          </div>
          <h3>Ready for Scan</h3>
          <p>Open an email in Gmail, then click below to run a security audit.</p>
          <button id="pg-btn-analyze" class="pg-btn-primary pg-pulse">Analyze Current Email</button>
        </div>
      </div>
      
      <div id="pg-view-loading" class="pg-view pg-hidden">
        <div class="pg-loader-state">
          <div class="pg-scanner">
            <div class="pg-scan-line"></div>
            <svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/></svg>
          </div>
          <h3>Scanning Email</h3>
          <p>Running link checks, comparing sender reputation rules, and invoking AI engine...</p>
        </div>
      </div>
      
      <div id="pg-view-results" class="pg-view pg-hidden">
        <div class="pg-results-container">
          <!-- Risk Verdict Header -->
          <div id="pg-verdict-card" class="pg-verdict-card info">
            <span id="pg-verdict-badge" class="pg-verdict-badge">Legitimate</span>
            <div class="pg-verdict-meta">
              <span>Risk: <strong id="pg-verdict-risk">0/100</strong></span>
              <span>Confidence: <strong id="pg-verdict-conf">0%</strong></span>
            </div>
          </div>

          <!-- Risk Score gauge -->
          <div class="pg-gauge-section">
            <div class="pg-gauge-container">
              <svg class="pg-gauge" viewBox="0 0 36 36">
                <path class="pg-gauge-bg" d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" />
                <path id="pg-gauge-fill" class="pg-gauge-fill" stroke-dasharray="0, 100" d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" />
              </svg>
              <div id="pg-gauge-text" class="pg-gauge-text">0%</div>
            </div>
          </div>

          <!-- Recommended Action -->
          <div class="pg-card">
            <h4>Recommended Action</h4>
            <p id="pg-result-action" class="pg-action-text">No threat detected.</p>
          </div>

          <!-- Key Details -->
          <div class="pg-card">
            <h4>Security Metadata</h4>
            <div class="pg-details-grid">
              <div class="pg-detail-item">
                <span>Engine:</span>
                <strong id="pg-result-engine">Rules</strong>
              </div>
              <div class="pg-detail-item">
                <span>Category:</span>
                <strong id="pg-result-category">Normal</strong>
              </div>
            </div>
          </div>

          <!-- Threat Indicators -->
          <div class="pg-card">
            <h4>Threat Indicators</h4>
            <ul id="pg-indicators-list" class="pg-indicators-list">
              <li>No threat indicators found</li>
            </ul>
          </div>

          <!-- URL Checks -->
          <div class="pg-card">
            <h4>Scanned Links (<span id="pg-url-count">0</span>)</h4>
            <ul id="pg-urls-list" class="pg-urls-list">
              <li>No links found in email body.</li>
            </ul>
          </div>

          <!-- Feedback block -->
          <div class="pg-feedback-section">
            <span>Is this classification correct?</span>
            <div class="pg-feedback-buttons">
              <button id="pg-btn-feedback-correct" class="pg-btn-feedback correct">
                <svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Correct
              </button>
              <button id="pg-btn-feedback-wrong" class="pg-btn-feedback wrong">
                <svg viewBox="0 0 24 24"><path d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/></svg> Incorrect
              </button>
            </div>
          </div>
        </div>
      </div>
      
      <div id="pg-view-error" class="pg-view pg-hidden">
        <div class="pg-error-state">
          <div class="pg-error-icon">!</div>
          <h3>Analysis Failed</h3>
          <p id="pg-error-msg">Could not parse or analyze email contents. Make sure the local backend is running and you are viewing an email.</p>
          <button id="pg-btn-retry" class="pg-btn-secondary">Try Again</button>
        </div>
      </div>
    </div>
    <div class="pg-drawer-footer">
      <button id="pg-btn-dashboard" class="pg-btn-secondary-glow">
        <svg viewBox="0 0 24 24" class="pg-inline-icon"><path d="M19 3H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zm-5 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z"/></svg>
        Open PhishGuard Dashboard
      </button>
    </div>
  `;

  document.body.appendChild(widgetTab);
  document.body.appendChild(drawer);

  // Event Listeners
  widgetTab.addEventListener("click", toggleDrawer);
  drawer.querySelector(".pg-close-btn").addEventListener("click", closeDrawer);
  drawer.querySelector("#pg-btn-analyze").addEventListener("click", analyzeCurrentEmail);
  drawer.querySelector("#pg-btn-retry").addEventListener("click", showDefault);
  
  drawer.querySelector("#pg-btn-dashboard").addEventListener("click", () => {
    chrome.runtime.sendMessage({ action: "open_dashboard" });
  });

  drawer.querySelector("#pg-btn-feedback-correct").addEventListener("click", () => sendFeedback("correct"));
  drawer.querySelector("#pg-btn-feedback-wrong").addEventListener("click", () => sendFeedback("wrong"));

  // Check Connection status on load
  checkServerConnection();

  function toggleDrawer() {
    drawer.classList.toggle("open");
    if (drawer.classList.contains("open")) {
      checkServerConnection();
    }
  }

  function closeDrawer() {
    drawer.classList.remove("open");
  }

  function showView(viewId) {
    drawer.querySelectorAll(".pg-view").forEach(v => v.classList.add("pg-hidden"));
    drawer.querySelector(`#pg-view-${viewId}`).classList.remove("pg-hidden");
  }

  function showDefault() {
    showView("default");
  }

  function checkServerConnection() {
    const connStatus = drawer.querySelector("#pg-conn-status");
    const statusDot = connStatus.querySelector(".pg-status-dot");
    
    fetch(`${backendUrl}/health`)
      .then(res => res.json())
      .then(data => {
        if (data && data.status === "ok") {
          connStatus.className = "pg-conn-status connected";
          connStatus.childNodes[1].nodeValue = " Engine Active";
        } else {
          throw new Error();
        }
      })
      .catch(() => {
        connStatus.className = "pg-conn-status disconnected";
        connStatus.childNodes[1].nodeValue = " Engine Offline";
      });
  }

  // Scrape email from Gmail DOM
  function scrapeEmailFromDOM() {
    // Subject selector
    const subjectEl = document.querySelector("h2.hP");
    const subject = subjectEl ? subjectEl.innerText : "";

    // Sender details selector (span.gD contains email attribute)
    const senderEls = document.querySelectorAll("span.gD[email]");
    let senderEmail = "";
    let senderName = "";
    
    if (senderEls.length > 0) {
      let activeSenderEl = null;
      for (let el of senderEls) {
        if (el.offsetWidth > 0 || el.offsetHeight > 0) {
          activeSenderEl = el;
        }
      }
      if (!activeSenderEl) activeSenderEl = senderEls[senderEls.length - 1];
      senderEmail = activeSenderEl.getAttribute("email") || "";
      senderName = activeSenderEl.innerText || "";
    }

    // Body container selector (div.a3s contains active email text)
    const bodyEls = document.querySelectorAll("div.a3s");
    let body = "";
    if (bodyEls.length > 0) {
      let activeBodyEl = null;
      for (let el of bodyEls) {
        if (el.offsetWidth > 0 || el.offsetHeight > 0) {
          activeBodyEl = el;
        }
      }
      if (!activeBodyEl) activeBodyEl = bodyEls[bodyEls.length - 1];
      body = activeBodyEl.innerText || "";
    }

    return { subject, senderEmail, senderName, body };
  }

  function analyzeCurrentEmail() {
    const emailData = scrapeEmailFromDOM();

    if (!emailData.subject && !emailData.body) {
      // Prompt user to select/open an email
      drawer.querySelector("#pg-error-msg").innerText = "No open email detected. Please open an email thread in Gmail and try again.";
      showView("error");
      return;
    }

    showView("loading");

    // Construct raw email format to feed Flask parser
    const fromLine = emailData.senderName 
      ? `From: "${emailData.senderName}" <${emailData.senderEmail}>` 
      : `From: <${emailData.senderEmail}>`;
    const rawText = `${fromLine}\nSubject: ${emailData.subject}\n\n${emailData.body}`;

    // Make API Call
    fetch(`${backendUrl}/analyze`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ raw_text: rawText })
    })
      .then(res => {
        if (!res.ok) {
          return res.json().then(err => { throw new Error(err.error || "Analysis error"); });
        }
        return res.json();
      })
      .then(payload => {
        renderResults(payload);
      })
      .catch(err => {
        drawer.querySelector("#pg-error-msg").innerText = `Could not analyze email: ${err.message}. Please verify the Flask backend is running.`;
        showView("error");
      });
  }

  function renderResults(result) {
    lastAnalysisId = result.analysis_id;

    // Set Verdict Card Style based on verdict
    const verdictCard = drawer.querySelector("#pg-verdict-card");
    const verdictBadge = drawer.querySelector("#pg-verdict-badge");
    const verdictRisk = drawer.querySelector("#pg-verdict-risk");
    const verdictConf = drawer.querySelector("#pg-verdict-conf");

    const verdict = (result.verdict || "legitimate").toLowerCase();
    verdictCard.className = `pg-verdict-card ${verdict}`;
    
    // Format label
    let verdictLabel = result.verdict || "Legitimate";
    verdictLabel = verdictLabel.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
    verdictBadge.innerText = verdictLabel;

    const riskScore = parseInt(result.risk_score || 0);
    const confidence = parseInt(result.confidence || 0);

    verdictRisk.innerText = `${riskScore}/100`;
    verdictConf.innerText = `${confidence}%`;

    // Radial Gauge
    const gaugeFill = drawer.querySelector("#pg-gauge-fill");
    const gaugeText = drawer.querySelector("#pg-gauge-text");
    
    // Set colors for the circular gauge based on risk
    let strokeColor = "#10b981"; // green
    if (riskScore > 75) strokeColor = "#ef4444"; // red
    else if (riskScore > 35) strokeColor = "#f59e0b"; // yellow
    
    gaugeFill.style.stroke = strokeColor;
    gaugeFill.style.strokeDasharray = `${riskScore}, 100`;
    gaugeText.innerText = `${riskScore}%`;
    gaugeText.style.color = strokeColor;

    // Recommended Action
    const actionText = result.recommended_action || "No specific action recommended.";
    drawer.querySelector("#pg-result-action").innerText = actionText;

    // Metadata
    const engine = result.source === "gemini" ? "Gemini AI" : "Rule Engine";
    let cat = result.mail_type || "unknown";
    cat = cat.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
    
    drawer.querySelector("#pg-result-engine").innerText = engine;
    drawer.querySelector("#pg-result-category").innerText = cat;

    // Render Indicators
    const indicatorsList = drawer.querySelector("#pg-indicators-list");
    indicatorsList.innerHTML = "";
    const indicators = result.indicators || [];

    if (indicators.length === 0) {
      indicatorsList.innerHTML = `
        <li class="pg-indicator-safe">
          <svg viewBox="0 0 24 24" class="pg-list-icon"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>
          No security warnings triggered
        </li>`;
    } else {
      indicators.forEach(ind => {
        const severity = (ind.severity || "low").toLowerCase();
        const li = document.createElement("li");
        li.className = `pg-indicator-${severity}`;
        
        let iconPath = "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z"; // info
        if (severity === "high") {
          iconPath = "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"; // warning
        }

        li.innerHTML = `
          <svg viewBox="0 0 24 24" class="pg-list-icon"><path d="${iconPath}"/></svg>
          <div>
            <strong>${ind.type ? ind.type.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase()) : "Alert"}</strong>
            <span>${ind.detail}</span>
          </div>
        `;
        indicatorsList.appendChild(li);
      });
    }

    // Render URLs
    const urlCountText = drawer.querySelector("#pg-url-count");
    const urlsList = drawer.querySelector("#pg-urls-list");
    urlsList.innerHTML = "";
    
    // In our backend, urls_checked contains details about security statuses
    const urlsChecked = result.urls_checked || [];
    urlCountText.innerText = urlsChecked.length;

    if (urlsChecked.length === 0) {
      urlsList.innerHTML = `<li>No links detected in email body.</li>`;
    } else {
      urlsChecked.forEach(u => {
        const li = document.createElement("li");
        const isSafe = !u.is_phishing && !u.is_malicious && !u.is_suspicious;
        li.className = isSafe ? "pg-url-safe" : "pg-url-unsafe";
        
        const statusText = isSafe ? "Clean" : "Flagged";
        const domain = u.domain || new URL(u.url).hostname || u.url;
        
        li.innerHTML = `
          <span class="pg-url-status-badge">${statusText}</span>
          <div class="pg-url-details">
            <span class="pg-url-text" title="${u.url}">${u.url}</span>
            <span class="pg-url-info">Domain: ${domain}</span>
          </div>
        `;
        urlsList.appendChild(li);
      });
    }

    // Enable feedback buttons
    drawer.querySelector("#pg-btn-feedback-correct").disabled = false;
    drawer.querySelector("#pg-btn-feedback-correct").classList.remove("active");
    drawer.querySelector("#pg-btn-feedback-wrong").disabled = false;
    drawer.querySelector("#pg-btn-feedback-wrong").classList.remove("active");

    showView("results");
  }

  function sendFeedback(label) {
    if (!lastAnalysisId) return;

    const btnCorrect = drawer.querySelector("#pg-btn-feedback-correct");
    const btnWrong = drawer.querySelector("#pg-btn-feedback-wrong");

    fetch(`${backendUrl}/history/${lastAnalysisId}/feedback`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ label })
    })
      .then(res => {
        if (res.ok) {
          if (label === "correct") {
            btnCorrect.classList.add("active");
            btnWrong.classList.remove("active");
          } else {
            btnWrong.classList.add("active");
            btnCorrect.classList.remove("active");
          }
          btnCorrect.disabled = true;
          btnWrong.disabled = true;
        }
      })
      .catch(err => {
        console.error("Feedback submit failed:", err);
      });
  }
})();
