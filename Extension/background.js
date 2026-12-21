const HOST_NAME = "com.securebox.cli";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      const response = await chrome.runtime.sendNativeMessage(HOST_NAME, message);
      sendResponse(response);
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || "Native host unavailable" });
    }
  })();
  return true;
});
