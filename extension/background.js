chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!sender.tab || sender.tab.id == null) return;
  if (msg && msg.type === "holograph-detected") {
    const tabId = sender.tab.id;
    if (msg.hasProof) {
      chrome.action.setBadgeText({ tabId, text: "H" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#111111" });
      if (chrome.action.setBadgeTextColor) {
        chrome.action.setBadgeTextColor({ tabId, color: "#eeeeee" });
      }
    } else {
      chrome.action.setBadgeText({ tabId, text: "" });
    }
  }
});
