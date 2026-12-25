// papz Bridge popup controller (vanilla ES2023, zero inline scripts).

const statusBadge = document.getElementById("statusBadge");
const pairCard = document.getElementById("pairCard");
const activeCard = document.getElementById("activeCard");
const sharedCard = document.getElementById("sharedCard");
const relayUrlInput = document.getElementById("relayUrl");
const pairCodeInput = document.getElementById("pairCode");
const profileNameInput = document.getElementById("profileName");
const pairBtn = document.getElementById("pairBtn");
const activeTabTitle = document.getElementById("activeTabTitle");
const activeTabUrl = document.getElementById("activeTabUrl");
const activeTabButtons = document.getElementById("activeTabButtons");
const sharedCount = document.getElementById("sharedCount");
const sharedList = document.getElementById("sharedList");
const revokeAllBtn = document.getElementById("revokeAllBtn");
const reconnectBtn = document.getElementById("reconnectBtn");
const forgetBtn = document.getElementById("forgetBtn");
const errorBox = document.getElementById("errorBox");

function rpc(payload) {
  return chrome.runtime.sendMessage(payload);
}

function setError(msg) {
  errorBox.textContent = msg || "";
}

async function refresh() {
  const res = await rpc({ action: "getState" });
  if (!res?.ok) {
    setError(res?.error || "Failed to read bridge state");
    return;
  }

  relayUrlInput.value = res.relayUrl || "ws://127.0.0.1:19222/extension";
  profileNameInput.value = res.profileName || "Desktop Chrome";
  setError(res.connected ? "" : res.lastError || "");

  const isPaired = Boolean(res.profileId);
  statusBadge.textContent = res.connected ? "Connected" : isPaired ? "Disconnected" : "Not Paired";
  statusBadge.className = res.connected ? "badge ok" : "badge";

  pairCard.classList.toggle("hidden", isPaired);
  activeCard.classList.toggle("hidden", !isPaired);
  sharedCard.classList.toggle("hidden", !isPaired);

  const sharedTabs = res.sharedTabs || [];
  sharedCount.textContent = String(sharedTabs.length);

  // Active tab quick share controls
  activeTabButtons.replaceChildren();
  if (res.activeTab) {
    activeTabTitle.textContent = res.activeTab.title || "(Untitled tab)";
    activeTabUrl.textContent = res.activeTab.url || "";
    const existing = sharedTabs.find((t) => t.tabId === res.activeTab.id);

    if (!existing) {
      const roBtn = document.createElement("button");
      roBtn.textContent = "Share Read-Only";
      roBtn.addEventListener("click", async () => {
        const r = await rpc({ action: "shareTab", tabId: res.activeTab.id, readOnly: true });
        if (!r?.ok) setError(r?.error);
        await refresh();
      });

      const rwBtn = document.createElement("button");
      rwBtn.className = "secondary";
      rwBtn.textContent = "Share Interactive";
      rwBtn.addEventListener("click", async () => {
        const r = await rpc({ action: "shareTab", tabId: res.activeTab.id, readOnly: false });
        if (!r?.ok) setError(r?.error);
        await refresh();
      });

      activeTabButtons.append(roBtn, rwBtn);
    } else {
      const toggleBtn = document.createElement("button");
      toggleBtn.className = "secondary";
      toggleBtn.textContent = existing.readOnly ? "Unlock Interactive" : "Lock Read-Only";
      toggleBtn.addEventListener("click", async () => {
        await rpc({
          action: "toggleReadOnly",
          tabId: existing.tabId,
          readOnly: !existing.readOnly,
        });
        await refresh();
      });

      const unshareBtn = document.createElement("button");
      unshareBtn.className = "danger";
      unshareBtn.textContent = "Unshare Tab";
      unshareBtn.addEventListener("click", async () => {
        await rpc({ action: "unshareTab", tabId: existing.tabId });
        await refresh();
      });

      activeTabButtons.append(toggleBtn, unshareBtn);
    }
  }

  // Shared tabs inventory
  sharedList.replaceChildren();
  if (sharedTabs.length === 0) {
    const empty = document.createElement("div");
    empty.className = "tab-url";
    empty.textContent = "No tabs shared. Agents cannot see any of your browser tabs.";
    sharedList.append(empty);
  } else {
    for (const tab of sharedTabs) {
      const row = document.createElement("div");
      row.className = "tab-item";

      const meta = document.createElement("div");
      meta.className = "tab-meta";
      const title = document.createElement("div");
      title.className = "tab-title";
      title.textContent = `${tab.readOnly ? "[RO] " : "[RW] "}${tab.title || "(Untitled)"}`;
      const url = document.createElement("div");
      url.className = "tab-url";
      url.textContent = tab.url || "";
      meta.append(title, url);

      const actions = document.createElement("div");
      actions.className = "tab-actions";
      const lockBtn = document.createElement("button");
      lockBtn.className = "secondary";
      lockBtn.textContent = tab.readOnly ? "RO" : "RW";
      lockBtn.title = "Toggle Read-Only Lock";
      lockBtn.addEventListener("click", async () => {
        await rpc({ action: "toggleReadOnly", tabId: tab.tabId, readOnly: !tab.readOnly });
        await refresh();
      });

      const stopBtn = document.createElement("button");
      stopBtn.className = "danger";
      stopBtn.textContent = "X";
      stopBtn.title = "Unshare tab";
      stopBtn.addEventListener("click", async () => {
        await rpc({ action: "unshareTab", tabId: tab.tabId });
        await refresh();
      });

      actions.append(lockBtn, stopBtn);
      row.append(meta, actions);
      sharedList.append(row);
    }
  }
}

pairBtn.addEventListener("click", async () => {
  pairBtn.disabled = true;
  setError("");
  const res = await rpc({
    action: "pair",
    relayUrl: relayUrlInput.value.trim(),
    code: pairCodeInput.value.trim(),
    profileName: profileNameInput.value.trim(),
  });
  pairBtn.disabled = false;
  if (!res?.ok) {
    setError(res?.error || "Pairing failed");
    return;
  }
  pairCodeInput.value = "";
  await refresh();
});

revokeAllBtn.addEventListener("click", async () => {
  await rpc({ action: "revokeAll" });
  await refresh();
});

reconnectBtn.addEventListener("click", async () => {
  const res = await rpc({ action: "reconnect", relayUrl: relayUrlInput.value.trim() });
  if (!res?.ok) setError(res?.error);
  await refresh();
});

forgetBtn.addEventListener("click", async () => {
  await rpc({ action: "forgetPairing" });
  await refresh();
});

refresh();
