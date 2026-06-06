document.addEventListener("DOMContentLoaded", () => {
  const connectionDot = document.getElementById("connection-dot");
  const connectionText = document.getElementById("connection-text");
  const openDashboardBtn = document.getElementById("open-dashboard-btn");

  // Get backend URL from storage, defaulting to local port 5050
  chrome.storage.local.get({ backendUrl: "http://localhost:5050" }, (data) => {
    const backendUrl = data.backendUrl;

    // Check health
    fetch(`${backendUrl}/health`)
      .then(res => {
        if (!res.ok) throw new Error();
        return res.json();
      })
      .then(payload => {
        if (payload && payload.status === "ok") {
          connectionDot.className = "status-dot connected";
          connectionText.innerText = "Connected to local engine";
        } else {
          throw new Error();
        }
      })
      .catch(() => {
        connectionDot.className = "status-dot";
        connectionText.innerText = "Engine offline. Start Flask server.";
      });
  });

  openDashboardBtn.addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
  });
});
