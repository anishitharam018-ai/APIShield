const AGENT = "http://127.0.0.1:8765/api/extension";

async function report(url) {
  if (!url || !/^https?:/.test(url)) return;
  const host = new URL(url).hostname;
  if (host === "127.0.0.1" || host === "localhost") return; // skip the dashboard itself

  try {
    const res = await fetch(AGENT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "nav", url }),
    });
    console.log("APIShield:", res.status, url);
  } catch (e) {
    console.log("APIShield agent not reachable");
  }
}

// page finished loading in the tab you're on
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === "complete" && tab.active) report(tab.url);
});

// you switched to another tab
chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId);
  report(tab.url);
});
