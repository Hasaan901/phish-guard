// PhishGuard Chrome Extension Dashboard JavaScript

document.addEventListener("DOMContentLoaded", () => {
  let backendUrl = "http://localhost:5050";
  let historyData = [];
  let senderRules = [];
  let currentFilter = "all";
  let searchQuery = "";
  let activeDetailItem = null;

  // Cache DOM elements
  const tabButtons = document.querySelectorAll(".db-nav-item");
  const tabPanels = document.querySelectorAll(".db-tab-panel");
  const pageTitle = document.getElementById("db-page-title");
  const pageSubtitle = document.getElementById("db-page-subtitle");
  
  const statusDot = document.getElementById("db-status-dot");
  const statusText = document.getElementById("db-status-text");
  const refreshBtn = document.getElementById("db-btn-refresh");
  const exportBtn = document.getElementById("db-btn-export");

  // Overview metrics
  const statTotal = document.getElementById("stat-total");
  const statLegitimate = document.getElementById("stat-legitimate");
  const statSpam = document.getElementById("stat-spam");
  const statPhishing = document.getElementById("stat-phishing");

  // Visual ratio elements
  const ratioPhishing = document.getElementById("ratio-phishing");
  const ratioSpam = document.getElementById("ratio-spam");
  const ratioLegitimate = document.getElementById("ratio-legitimate");
  const legendPctPhishing = document.getElementById("legend-pct-phishing");
  const legendPctSpam = document.getElementById("legend-pct-spam");
  const legendPctLegitimate = document.getElementById("legend-pct-legitimate");
  const riskySendersList = document.getElementById("db-risky-senders");

  // History elements
  const historySearch = document.getElementById("history-search");
  const filterBtns = document.querySelectorAll(".db-filter-btn");
  const historyTableBody = document.getElementById("db-history-table-body");

  // Rules elements
  const ruleForm = document.getElementById("db-rule-form");
  const rulesTableBody = document.getElementById("db-rules-table-body");

  // Settings elements
  const settingsForm = document.getElementById("db-settings-form");
  const settingsInput = document.getElementById("backend-url");
  const testConnBtn = document.getElementById("db-btn-test-connection");
  const settingsFeedback = document.getElementById("db-settings-feedback");

  // Modal elements
  const detailModal = document.getElementById("db-detail-modal");
  const modalCloseBtn = document.getElementById("modal-close-btn");
  const modalBtnClose = document.getElementById("modal-btn-close");
  const modalSubject = document.getElementById("modal-subject");
  const modalSender = document.getElementById("modal-sender");
  const modalVerdictPill = document.getElementById("modal-verdict-pill");
  const modalRiskScore = document.getElementById("modal-risk-score");
  const modalConfidence = document.getElementById("modal-confidence");
  const modalAction = document.getElementById("modal-action");
  const modalExplanation = document.getElementById("modal-explanation");
  const modalBody = document.getElementById("modal-body");
  const modalIndicators = document.getElementById("modal-indicators");
  const modalUrls = document.getElementById("modal-urls");
  const modalAttachments = document.getElementById("modal-attachments");
  const modalBtnCorrect = document.getElementById("modal-btn-correct");
  const modalBtnWrong = document.getElementById("modal-btn-wrong");

  // 1. Tab Switching Setup
  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetTab = btn.getAttribute("data-tab");
      
      // Toggle active states
      tabButtons.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");

      tabPanels.forEach(panel => {
        panel.classList.remove("active");
        if (panel.id === `db-tab-${targetTab}`) {
          panel.classList.add("active");
        }
      });

      // Update titles
      updateHeaderTitles(targetTab);
    });
  });

  function updateHeaderTitles(tab) {
    if (tab === "overview") {
      pageTitle.innerText = "Threat Overview";
      pageSubtitle.innerText = "System status and scan analytics";
      refreshBtn.style.display = "inline-flex";
    } else if (tab === "history") {
      pageTitle.innerText = "Analysis History";
      pageSubtitle.innerText = "Review previous email security audit results";
      refreshBtn.style.display = "inline-flex";
    } else if (tab === "rules") {
      pageTitle.innerText = "Sender Reputation Rules";
      pageSubtitle.innerText = "Manage custom whitelist and blacklist matching patterns";
      refreshBtn.style.display = "inline-flex";
    } else if (tab === "settings") {
      pageTitle.innerText = "System Settings";
      pageSubtitle.innerText = "Configure connection endpoints and storage presets";
      refreshBtn.style.display = "none";
    }
  }

  // 2. Load Configuration and Initialize
  chrome.storage.local.get({ backendUrl: "http://localhost:5050" }, (data) => {
    backendUrl = data.backendUrl;
    settingsInput.value = backendUrl;
    exportBtn.href = `${backendUrl}/export.csv`;
    syncAllData();
  });

  // Event hook for manual sync
  refreshBtn.addEventListener("click", syncAllData);

  function syncAllData() {
    checkConnection()
      .then(connected => {
        if (connected) {
          loadOverviewData();
          loadHistoryData();
          loadRulesData();
        }
      });
  }

  // 3. Status checks
  function checkConnection() {
    return fetch(`${backendUrl}/health`)
      .then(res => res.json())
      .then(data => {
        if (data && data.status === "ok") {
          statusDot.className = "db-status-dot connected";
          statusText.innerText = "Backend Connected";
          return true;
        }
        throw new Error();
      })
      .catch(() => {
        statusDot.className = "db-status-dot";
        statusText.innerText = "Backend Offline";
        showOfflineAlerts();
        return false;
      });
  }

  function showOfflineAlerts() {
    const errorBody = `<tr><td colspan="7" class="text-center muted">Flask backend server is offline. Please ensure it is running on ${backendUrl}</td></tr>`;
    historyTableBody.innerHTML = errorBody;
    rulesTableBody.innerHTML = `<tr><td colspan="4" class="text-center muted">Backend offline. Cannot load rules.</td></tr>`;
  }

  // 4. Fetch Overview Data
  function loadOverviewData() {
    fetch(`${backendUrl}/dashboard`)
      .then(res => res.json())
      .then(data => {
        // Count animations
        animateNumber(statTotal, data.total || 0);
        
        const counts = data.verdict_counts || {};
        animateNumber(statLegitimate, counts.legitimate || 0);
        animateNumber(statSpam, counts.spam || 0);
        animateNumber(statPhishing, counts.phishing || 0);

        // Visual ratio calculator
        const total = data.total || 0;
        if (total > 0) {
          const phishPct = Math.round(((counts.phishing || 0) / total) * 100);
          const spamPct = Math.round(((counts.spam || 0) / total) * 100);
          const legPct = 100 - phishPct - spamPct;

          ratioPhishing.style.width = `${phishPct}%`;
          ratioSpam.style.width = `${spamPct}%`;
          ratioLegitimate.style.width = `${legPct}%`;

          legendPctPhishing.innerText = `${phishPct}%`;
          legendPctSpam.innerText = `${spamPct}%`;
          legendPctLegitimate.innerText = `${legPct}%`;
        } else {
          ratioPhishing.style.width = "0%";
          ratioSpam.style.width = "0%";
          ratioLegitimate.style.width = "0%";
          legendPctPhishing.innerText = "0%";
          legendPctSpam.innerText = "0%";
          legendPctLegitimate.innerText = "0%";
        }

        // Risky senders list rendering
        riskySendersList.innerHTML = "";
        const senders = data.risky_senders || [];
        if (senders.length === 0) {
          riskySendersList.innerHTML = `<li class="muted">No threat-flagged senders registered.</li>`;
        } else {
          senders.forEach(item => {
            const li = document.createElement("li");
            li.innerHTML = `
              <span class="db-sender-address" title="${item.sender}">${item.sender}</span>
              <span class="db-sender-count">${item.count} flags</span>
            `;
            riskySendersList.appendChild(li);
          });
        }
      })
      .catch(err => console.error("Error loading dashboard:", err));
  }

  function animateNumber(element, target) {
    let current = 0;
    const increment = Math.ceil(target / 20) || 1;
    const duration = 200; // ms
    const stepTime = Math.abs(Math.floor(duration / (target / increment))) || 15;
    
    const timer = setInterval(() => {
      current += increment;
      if (current >= target) {
        element.innerText = target;
        clearInterval(timer);
      } else {
        element.innerText = current;
      }
    }, stepTime);
  }

  // 5. Fetch History Data
  function loadHistoryData() {
    fetch(`${backendUrl}/history?limit=100`)
      .then(res => res.json())
      .then(data => {
        historyData = data.items || [];
        renderHistoryTable();
      })
      .catch(err => console.error("Error loading history:", err));
  }

  function renderHistoryTable() {
    historyTableBody.innerHTML = "";

    // Apply Filter and Search
    const filtered = historyData.filter(item => {
      const matchesSearch = 
        (item.subject || "").toLowerCase().includes(searchQuery) ||
        (item.sender || "").toLowerCase().includes(searchQuery);
      
      const matchesFilter = currentFilter === "all" || (item.verdict || "").toLowerCase() === currentFilter;
      
      return matchesSearch && matchesFilter;
    });

    if (filtered.length === 0) {
      historyTableBody.innerHTML = `<tr><td colspan="7" class="text-center muted">No history records match this query.</td></tr>`;
      return;
    }

    filtered.forEach(item => {
      const tr = document.createElement("tr");
      tr.style.cursor = "pointer";
      
      // Format verdict label
      const verdict = (item.verdict || "legitimate").toLowerCase();
      const formattedVerdict = verdict.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
      
      // Determine risk score class
      let riskClass = "low";
      if (item.risk_score > 75) riskClass = "high";
      else if (item.risk_score > 35) riskClass = "medium";

      // Date formatter
      let dateString = "Just Now";
      if (item.created_at) {
        const d = new Date(item.created_at + "Z");
        dateString = isNaN(d.getTime()) ? item.created_at : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
      }

      const mailType = (item.mail_type || "unknown").replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());

      tr.innerHTML = `
        <td><span class="db-status-chip ${verdict}">${formattedVerdict}</span></td>
        <td><div class="db-row-subject" title="${item.subject || 'No Subject'}">${item.subject || 'No Subject'}</div></td>
        <td><div class="db-row-sender" title="${item.sender || 'Unknown Sender'}">${item.sender || 'Unknown Sender'}</div></td>
        <td><span class="db-risk-text ${riskClass}">${item.risk_score}/100</span></td>
        <td>${mailType}</td>
        <td><span class="muted">${dateString}</span></td>
        <td>
          <button class="db-btn-action view-btn" data-id="${item.id}" title="View Report">
            <svg viewBox="0 0 24 24"><path d="M12 4.5C7 4.5 2.73 7.61 1 12c1.73 4.39 6 7.5 11 7.5s9.27-3.11 11-7.5c-1.73-4.39-6-7.5-11-7.5zM12 17c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5zm0-8c-1.66 0-3 1.34-3 3s1.34 3 3 3 3-1.34 3-3-1.34-3-3-3z"/></svg>
          </button>
        </td>
      `;

      // Click row to open modal
      tr.addEventListener("click", (e) => {
        // Prevent opening modal if user clicked target buttons inside row
        if (e.target.closest(".db-btn-action")) return;
        openDetailModal(item.id);
      });

      // Bind actions
      tr.querySelector(".view-btn").addEventListener("click", () => openDetailModal(item.id));

      historyTableBody.appendChild(tr);
    });
  }

  // Real-time Search event
  historySearch.addEventListener("input", (e) => {
    searchQuery = e.target.value.toLowerCase().trim();
    renderHistoryTable();
  });

  // Category Filter buttons
  filterBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      filterBtns.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      currentFilter = btn.getAttribute("data-filter");
      renderHistoryTable();
    });
  });

  // 6. Fetch Sender Rules Data
  function loadRulesData() {
    fetch(`${backendUrl}/sender-rules`)
      .then(res => res.json())
      .then(data => {
        senderRules = data.items || [];
        renderRulesTable();
      })
      .catch(err => console.error("Error loading rules:", err));
  }

  function renderRulesTable() {
    rulesTableBody.innerHTML = "";
    if (senderRules.length === 0) {
      rulesTableBody.innerHTML = `<tr><td colspan="4" class="text-center muted">No whitelist or blacklist rules created.</td></tr>`;
      return;
    }

    senderRules.forEach(rule => {
      const tr = document.createElement("tr");
      const typeLabel = rule.rule_type === "allow" ? "Whitelist" : "Blacklist";
      
      tr.innerHTML = `
        <td><span class="db-rule-pill ${rule.rule_type}">${typeLabel}</span></td>
        <td><strong class="db-sender-address">${rule.value}</strong></td>
        <td><span class="muted">${rule.note || "No note added"}</span></td>
        <td>
          <button class="db-btn-action delete delete-btn" data-id="${rule.id}" title="Delete Rule">
            <svg viewBox="0 0 24 24"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>
          </button>
        </td>
      `;

      tr.querySelector(".delete-btn").addEventListener("click", () => deleteRule(rule.id));
      rulesTableBody.appendChild(tr);
    });
  }

  // Create Sender Rule
  ruleForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const value = document.getElementById("rule-value").value.trim();
    const rule_type = document.getElementById("rule-type").value;
    const note = document.getElementById("rule-note").value.trim();

    if (!value) return;

    fetch(`${backendUrl}/sender-rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ value, rule_type, note })
    })
      .then(res => {
        if (!res.ok) throw new Error("Could not add rule");
        return res.json();
      })
      .then(() => {
        ruleForm.reset();
        loadRulesData();
      })
      .catch(err => alert(err.message));
  });

  function deleteRule(id) {
    if (!confirm("Are you sure you want to remove this sender rule?")) return;

    fetch(`${backendUrl}/sender-rules/${id}`, {
      method: "DELETE"
    })
      .then(res => {
        if (!res.ok) throw new Error("Could not delete rule");
        loadRulesData();
      })
      .catch(err => alert(err.message));
  }

  // 7. Settings Form Handler
  settingsForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const val = settingsInput.value.trim();
    if (!val) return;

    // Save
    chrome.storage.local.set({ backendUrl: val }, () => {
      backendUrl = val;
      exportBtn.href = `${backendUrl}/export.csv`;
      
      settingsFeedback.className = "db-feedback-banner success";
      settingsFeedback.innerText = "Settings saved successfully! Syncing connection...";
      
      checkConnection()
        .then(() => syncAllData());
        
      setTimeout(() => {
        settingsFeedback.style.display = "none";
      }, 4000);
    });
  });

  // Test Connection Btn Handler
  testConnBtn.addEventListener("click", () => {
    const tempUrl = settingsInput.value.trim();
    if (!tempUrl) return;

    testConnBtn.disabled = true;
    testConnBtn.innerText = "Testing...";

    fetch(`${tempUrl}/health`)
      .then(res => res.json())
      .then(data => {
        if (data && data.status === "ok") {
          settingsFeedback.className = "db-feedback-banner success";
          settingsFeedback.innerText = `Connected successfully to local engine on ${tempUrl}!`;
        } else {
          throw new Error();
        }
      })
      .catch(() => {
        settingsFeedback.className = "db-feedback-banner error";
        settingsFeedback.innerText = `Could not connect to engine on ${tempUrl}. Verify the server is running on that port.`;
      })
      .finally(() => {
        testConnBtn.disabled = false;
        testConnBtn.innerText = "Test Connection";
      });
  });

  // 8. Detailed Report Modal Handlers
  function openDetailModal(id) {
    fetch(`${backendUrl}/history/${id}`)
      .then(res => {
        if (!res.ok) throw new Error("Unable to fetch report");
        return res.json();
      })
      .then(item => {
        activeDetailItem = item;
        
        // Populate static details
        modalSubject.innerText = item.subject || "No Subject";
        modalSender.innerText = `From: ${item.sender || "Unknown Sender"}`;
        
        const verdict = (item.verdict || "legitimate").toLowerCase();
        modalVerdictPill.className = `db-verdict-pill ${verdict}`;
        modalVerdictPill.innerText = verdict.replace(/_/g, " ").toUpperCase();
        
        modalRiskScore.innerText = `${item.risk_score || 0}/100`;
        modalConfidence.innerText = `${item.confidence || 0}%`;
        
        // Results objects
        const resObj = item.result || {};
        modalAction.innerText = resObj.recommended_action || item.recommended_action || "No specific action recommended.";
        modalExplanation.innerText = resObj.explanation || item.explanation || "No description stored.";
        
        const emailObj = item.email || {};
        modalBody.innerText = item.raw_email_text || emailObj.body || "No email body text stored.";

        // Populate Indicators list
        modalIndicators.innerHTML = "";
        const indicators = resObj.indicators || [];
        if (indicators.length === 0) {
          modalIndicators.innerHTML = `<li>No security alerts triggered</li>`;
        } else {
          indicators.forEach(ind => {
            const severity = (ind.severity || "low").toLowerCase();
            const li = document.createElement("li");
            li.className = `indicator-${severity}`;
            
            let iconPath = "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z"; // info
            if (severity === "high") {
              iconPath = "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"; // warning
            }

            li.innerHTML = `
              <svg viewBox="0 0 24 24"><path d="${iconPath}"/></svg>
              <div>
                <strong>${ind.type ? ind.type.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase()) : "Flag"}</strong><br>
                <span>${ind.detail}</span>
              </div>
            `;
            modalIndicators.appendChild(li);
          });
        }

        // Populate URLs
        modalUrls.innerHTML = "";
        const urls = item.urls_checked || [];
        if (urls.length === 0) {
          modalUrls.innerHTML = `<li>No links detected in email.</li>`;
        } else {
          urls.forEach(u => {
            const li = document.createElement("li");
            const isSafe = !u.is_phishing && !u.is_malicious && !u.is_suspicious;
            li.className = isSafe ? "url-safe" : "url-unsafe";
            
            const iconPath = isSafe 
              ? "M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z" 
              : "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z";

            li.innerHTML = `
              <svg viewBox="0 0 24 24"><path d="${iconPath}"/></svg>
              <div class="db-modal-list-val" title="${u.url}">
                <strong>${isSafe ? 'Clean' : 'Risky'}</strong> - ${u.url}
              </div>
            `;
            modalUrls.appendChild(li);
          });
        }

        // Attachments Checked
        modalAttachments.innerHTML = "";
        const featObj = item.features || {};
        const attachments = featObj.attachment_names || [];
        if (attachments.length === 0) {
          modalAttachments.innerHTML = `<li>No file attachments found.</li>`;
        } else {
          attachments.forEach(name => {
            const li = document.createElement("li");
            li.innerHTML = `
              <svg viewBox="0 0 24 24"><path d="M16.5 6v11.5c0 2.21-1.79 4-4 4s-4-1.79-4-4V5c0-1.38 1.12-2.5 2.5-2.5s2.5 1.12 2.5 2.5v10.5c0 .55-.45 1-1 1s-1-.45-1-1V6H10v9.5c0 1.38 1.12 2.5 2.5 2.5s2.5-1.12 2.5-2.5V5c0-2.21-1.79-4-4-4S7 2.79 7 5v12.5c0 3.04 2.46 5.5 5.5 5.5s5.5-2.46 5.5-5.5V6h-1.5z"/></svg>
              <span>${name}</span>
            `;
            modalAttachments.appendChild(li);
          });
        }

        // Setup Feedback state in Modal
        modalBtnCorrect.disabled = false;
        modalBtnCorrect.classList.remove("active");
        modalBtnWrong.disabled = false;
        modalBtnWrong.classList.remove("active");

        if (item.feedback_label === "correct") {
          modalBtnCorrect.classList.add("active");
          modalBtnCorrect.disabled = true;
          modalBtnWrong.disabled = true;
        } else if (item.feedback_label === "wrong") {
          modalBtnWrong.classList.add("active");
          modalBtnCorrect.disabled = true;
          modalBtnWrong.disabled = true;
        }

        detailModal.classList.add("open");
      })
      .catch(err => alert(err.message));
  }

  // Close modal hooks
  function closeModal() {
    detailModal.classList.remove("open");
    activeDetailItem = null;
  }
  
  modalCloseBtn.addEventListener("click", closeModal);
  modalBtnClose.addEventListener("click", closeModal);
  detailModal.addEventListener("click", (e) => {
    if (e.target === detailModal) closeModal();
  });

  // Modal feedback buttons
  modalBtnCorrect.addEventListener("click", () => submitModalFeedback("correct"));
  modalBtnWrong.addEventListener("click", () => submitModalFeedback("wrong"));

  function submitModalFeedback(label) {
    if (!activeDetailItem) return;
    
    fetch(`${backendUrl}/history/${activeDetailItem.id}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label })
    })
      .then(res => {
        if (res.ok) {
          if (label === "correct") {
            modalBtnCorrect.classList.add("active");
            modalBtnWrong.classList.remove("active");
          } else {
            modalBtnWrong.classList.add("active");
            modalBtnCorrect.classList.remove("active");
          }
          modalBtnCorrect.disabled = true;
          modalBtnWrong.disabled = true;
          
          // Reload datasets in background to sync UI tables
          syncAllData();
        }
      })
      .catch(err => console.error("Feedback error:", err));
  }
});
