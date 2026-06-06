chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "open_dashboard") {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
  }
});
