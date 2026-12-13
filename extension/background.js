const AGENT = "http://127.0.0.1:8765/api/extension";

async function send(event) {
  try {
    const res = await fetch(AGENT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(event),
    });
    console.log("APIShield:", res.status, event.type);
  } catch (e) {
    console.log("APIShield agent not reachable");
  }
}

function report(url) {
  if (!url || !/^https?:/.test(url)) return;
  const host = new URL(url).hostname;
  if (host === "127.0.0.1" || host === "localhost") return; // skip the dashboard itself
  send({ type: "nav", url });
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

// a download got its file name
chrome.downloads.onChanged.addListener(async (delta) => {
  if (!delta.filename || !delta.filename.current) return;
  const [item] = await chrome.downloads.search({ id: delta.id });
  if (!item) return;
  const link = item.finalUrl || item.url;
  send({
    type: "download",
    url: /^https?:/.test(link) ? link : "",
    filename: delta.filename.current.split(/[\\/]/).pop(), // name only, no folder path
  });
});
