const unlockView = document.getElementById("unlock-view");
const vaultView = document.getElementById("vault-view");
const statusEl = document.getElementById("status");
const resultsEl = document.getElementById("results");
const searchInput = document.getElementById("search");

function setStatus(msg) {
  statusEl.textContent = msg || "";
}

async function sendHost(payload) {
  return await chrome.runtime.sendMessage(payload);
}

async function refreshStatus() {
  const res = await sendHost({ action: "ping" });
  if (res?.ok && res.unlocked) {
    unlockView.classList.add("hidden");
    vaultView.classList.remove("hidden");
    setStatus(`Unlocked as ${res.email}`);
    await runSearch();
  } else {
    unlockView.classList.remove("hidden");
    vaultView.classList.add("hidden");
    if (!res?.ok) setStatus(res?.error || "Cannot reach SecureBox native host.");
  }
}

async function runSearch() {
  let query = searchInput.value.trim();
  if (!query) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.url) {
      try {
        query = new URL(tab.url).hostname.replace(/^www\./, "").split(".")[0];
      } catch {
        query = "";
      }
    }
  }
  const res = await sendHost({ action: "search", query });
  resultsEl.innerHTML = "";
  if (!res?.ok) {
    setStatus(res?.error || "Search failed.");
    return;
  }
  for (const item of res.items || []) {
    const row = document.createElement("div");
    row.className = "row";

    const info = document.createElement("div");
    const title = document.createElement("div");
    title.textContent = item.title;
    const user = document.createElement("div");
    user.className = "meta";
    user.textContent = item.username;
    info.append(title, user);

    const fillBtn = document.createElement("button");
    fillBtn.textContent = "Fill";
    fillBtn.addEventListener("click", async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: (u, p) => {
          const pwdInput = document.querySelector('input[type="password"]');
          const userInput = document.querySelector(
            'input[type="email"], input[type="text"], input[name*="user" i]'
          );
          if (userInput) {
            userInput.value = u;
            userInput.dispatchEvent(new Event("input", { bubbles: true }));
          }
          if (pwdInput) {
            pwdInput.value = p;
            pwdInput.dispatchEvent(new Event("input", { bubbles: true }));
          }
        },
        args: [item.username, item.password],
      });
      window.close();
    });

    row.append(info, fillBtn);
    resultsEl.appendChild(row);
  }
}

document.getElementById("unlock-btn").addEventListener("click", async () => {
  setStatus("Unlocking...");
  const res = await sendHost({
    action: "unlock",
    email: document.getElementById("email").value,
    password: document.getElementById("password").value,
    totp_code: document.getElementById("totp").value,
  });
  if (res?.ok) {
    await refreshStatus();
  } else {
    setStatus(res?.error || "Unlock failed.");
  }
});

document.getElementById("lock-btn").addEventListener("click", async () => {
  await sendHost({ action: "lock" });
  await refreshStatus();
});

searchInput.addEventListener("input", runSearch);
refreshStatus();
