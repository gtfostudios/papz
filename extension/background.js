// papz Bridge — Clean-room MV3 service worker.
// Connects exclusively to a local `papz relay` (127.0.0.1) using paired per-profile
// bearer credentials, attaches `chrome.debugger` (1.3) ONLY to explicitly shared or
// agent-created tabs, and survives MV3 service worker sleep via alarms + chrome.storage.local.

const DEFAULT_RELAY_URL = "ws://127.0.0.1:19222/extension";
const KEEPALIVE_ALARM = "papz-keepalive";
const DEBUGGER_VERSION = "1.3";

const READ_ONLY_ALLOWED_CDP = new Set([
  "Page.enable",
  "Runtime.enable",
  "DOM.enable",
  "Accessibility.enable",
  "Network.enable",
  "Log.enable",
  "CSS.enable",
  "Page.navigate",
  "Page.reload",
  "Page.getNavigationHistory",
  "Page.navigateToHistoryEntry",
  "Page.captureScreenshot",
  "Page.getLayoutMetrics",
  "Page.printToPDF",
  "Accessibility.getFullAXTree",
  "DOM.getDocument",
  "DOM.getFlattenedDocument",
  "DOM.describeNode",
  "DOM.resolveNode",
  "DOM.getBoxModel",
  "DOM.querySelector",
  "DOM.querySelectorAll",
  "CSS.getComputedStyleForNode",
  "Network.getCookies",
  "Network.getResponseBody",
  "Emulation.setDeviceMetricsOverride",
  "Emulation.setEmulatedMedia",
  "Runtime.evaluate",
  "Runtime.callFunctionOn",
]);

let ws = null;
let connected = false;
let lastError = "";
let pendingPairResolve = null;

async function loadState() {
  const data = await chrome.storage.local.get({
    relayUrl: DEFAULT_RELAY_URL,
    profileId: "",
    profileName: "Chrome Profile",
    token: "",
    sharedTabs: {},
  });
  return data;
}

async function saveSharedTabs(sharedTabs) {
  await chrome.storage.local.set({ sharedTabs });
  syncTabsToRelay(sharedTabs);
  updateBadge(sharedTabs);
}

function updateBadge(sharedTabs) {
  const count = Object.keys(sharedTabs || {}).length;
  if (!connected) {
    chrome.action.setBadgeText({ text: "" });
    return;
  }
  chrome.action.setBadgeBackgroundColor({ color: count > 0 ? "#16a34a" : "#2563eb" });
  chrome.action.setBadgeText({ text: count > 0 ? String(count) : "ON" });
}

function sendWs(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
    return true;
  }
  return false;
}

function syncTabsToRelay(sharedTabs) {
  const list = Object.values(sharedTabs || {}).map((t) => ({
    tabId: t.tabId,
    url: t.url || "",
    title: t.title || "",
    readOnly: Boolean(t.readOnly),
    ownedByAgent: Boolean(t.ownedByAgent),
  }));
  sendWs({ type: "tabs", tabs: list });
}

function isAllowedOnReadOnlyTab(method, params) {
  if (READ_ONLY_ALLOWED_CDP.has(method)) return true;
  if (method === "Input.dispatchMouseEvent" && params?.type === "mouseWheel") {
    return true;
  }
  return false;
}

async function ensureKeepaliveAlarm() {
  const existing = await chrome.alarms.get(KEEPALIVE_ALARM);
  if (!existing) {
    chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
  }
}

async function connectSocket({ pairCode = null, relayUrlOverride = null, profileNameOverride = null } = {}) {
  const state = await loadState();
  const relayUrl = (relayUrlOverride || state.relayUrl || DEFAULT_RELAY_URL).trim();
  const profileName = (profileNameOverride || state.profileName || "Chrome Profile").trim();

  if (ws) {
    try {
      ws.close();
    } catch {
      // ignore close errors
    }
    ws = null;
    connected = false;
  }

  if (!pairCode && (!state.profileId || !state.token)) {
    lastError = "Not paired yet";
    updateBadge(state.sharedTabs);
    return { ok: false, error: lastError };
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (res) => {
      if (!settled) {
        settled = true;
        resolve(res);
      }
    };

    try {
      ws = new WebSocket(relayUrl);
    } catch (err) {
      lastError = String(err?.message || err);
      finish({ ok: false, error: lastError });
      return;
    }

    const handshakeTimeout = setTimeout(() => {
      lastError = "Timed out connecting to local papz relay";
      try {
        ws?.close();
      } catch {
        // ignore
      }
      finish({ ok: false, error: lastError });
    }, 8000);

    ws.onopen = () => {
      if (pairCode) {
        sendWs({ type: "pair", code: pairCode, profileName });
      } else {
        sendWs({ type: "auth", profileId: state.profileId, token: state.token });
      }
    };

    ws.onmessage = async (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }

      if (msg.type === "paired") {
        clearTimeout(handshakeTimeout);
        connected = true;
        lastError = "";
        await chrome.storage.local.set({
          relayUrl,
          profileName,
          profileId: msg.profileId,
          token: msg.token,
        });
        await ensureKeepaliveAlarm();
        const fresh = await loadState();
        await reconcileAttachedTabs(fresh.sharedTabs);
        finish({ ok: true, profileId: msg.profileId });
        return;
      }

      if (msg.type === "authed") {
        clearTimeout(handshakeTimeout);
        connected = true;
        lastError = "";
        await ensureKeepaliveAlarm();
        const fresh = await loadState();
        await reconcileAttachedTabs(fresh.sharedTabs);
        finish({ ok: true, profileId: msg.profileId });
        return;
      }

      if (msg.type === "error" && !connected) {
        clearTimeout(handshakeTimeout);
        lastError = msg.error || "Relay rejected handshake";
        finish({ ok: false, error: lastError });
        return;
      }

      if (msg.type === "pong") {
        return;
      }

      if (msg.type === "cdp") {
        await handleCdpCommand(msg);
      } else if (msg.type === "createTab") {
        await handleCreateTab(msg);
      } else if (msg.type === "activateTab") {
        await handleActivateTab(msg);
      } else if (msg.type === "closeTab") {
        await handleCloseTab(msg);
      }
    };

    ws.onerror = () => {
      lastError = "WebSocket error connecting to local relay";
    };

    ws.onclose = async () => {
      clearTimeout(handshakeTimeout);
      connected = false;
      ws = null;
      const fresh = await loadState();
      updateBadge(fresh.sharedTabs);
      finish({ ok: false, error: lastError || "Relay socket closed" });
    };
  });
}

async function reconcileAttachedTabs(sharedTabs) {
  const surviving = {};
  for (const [key, entry] of Object.entries(sharedTabs || {})) {
    const tabId = Number(entry.tabId);
    try {
      const tab = await chrome.tabs.get(tabId);
      try {
        await chrome.debugger.attach({ tabId }, DEBUGGER_VERSION);
      } catch (err) {
        const msg = String(err?.message || err);
        if (!msg.includes("Already attached")) {
          continue;
        }
      }
      surviving[key] = {
        ...entry,
        tabId,
        url: tab.url || entry.url || "",
        title: tab.title || entry.title || "",
      };
    } catch {
      // Tab no longer exists.
    }
  }
  await saveSharedTabs(surviving);
}

async function handleCdpCommand(msg) {
  const { reqId, tabId, method, params } = msg;
  const state = await loadState();
  const grant = state.sharedTabs?.[String(tabId)];
  if (!grant) {
    sendWs({
      type: "cdpError",
      reqId,
      error: `Tab #${tabId} is not shared in papz Bridge`,
    });
    return;
  }
  if (grant.readOnly && !isAllowedOnReadOnlyTab(method, params || {})) {
    sendWs({
      type: "cdpError",
      reqId,
      error: `Blocked ${method}: tab #${tabId} is locked Read-Only`,
    });
    return;
  }

  try {
    const result = await chrome.debugger.sendCommand({ tabId }, method, params || {});
    sendWs({ type: "cdpResult", reqId, result: result || {} });
  } catch (err) {
    sendWs({
      type: "cdpError",
      reqId,
      error: String(err?.message || err),
    });
  }
}

async function handleCreateTab(msg) {
  const { reqId, url } = msg;
  try {
    const tab = await chrome.tabs.create({ url: url || "about:blank", active: false });
    const tabId = tab.id;
    await chrome.debugger.attach({ tabId }, DEBUGGER_VERSION);
    const state = await loadState();
    const sharedTabs = { ...(state.sharedTabs || {}) };
    sharedTabs[String(tabId)] = {
      tabId,
      url: tab.url || url || "about:blank",
      title: tab.title || "",
      readOnly: false,
      ownedByAgent: true,
    };
    await saveSharedTabs(sharedTabs);
    sendWs({ type: "cdpResult", reqId, result: { tabId, readOnly: false } });
  } catch (err) {
    sendWs({ type: "cdpError", reqId, error: String(err?.message || err) });
  }
}

async function handleActivateTab(msg) {
  const { reqId, tabId } = msg;
  try {
    await chrome.tabs.update(tabId, { active: true });
    sendWs({ type: "cdpResult", reqId, result: {} });
  } catch (err) {
    sendWs({ type: "cdpError", reqId, error: String(err?.message || err) });
  }
}

async function handleCloseTab(msg) {
  const { reqId, tabId } = msg;
  const state = await loadState();
  const grant = state.sharedTabs?.[String(tabId)];
  // Never close a tab that the user owns!
  if (!grant || !grant.ownedByAgent) {
    sendWs({ type: "cdpResult", reqId, result: { success: false } });
    return;
  }
  try {
    try {
      await chrome.debugger.detach({ tabId });
    } catch {
      // ignore if already detached
    }
    await chrome.tabs.remove(tabId);
    const sharedTabs = { ...(state.sharedTabs || {}) };
    delete sharedTabs[String(tabId)];
    await saveSharedTabs(sharedTabs);
    sendWs({ type: "cdpResult", reqId, result: { success: true } });
  } catch (err) {
    sendWs({ type: "cdpError", reqId, error: String(err?.message || err) });
  }
}

async function shareTab(tabId, readOnly) {
  const tab = await chrome.tabs.get(tabId);
  try {
    await chrome.debugger.attach({ tabId }, DEBUGGER_VERSION);
  } catch (err) {
    const msg = String(err?.message || err);
    if (!msg.includes("Already attached")) {
      throw err;
    }
  }
  const state = await loadState();
  const sharedTabs = { ...(state.sharedTabs || {}) };
  sharedTabs[String(tabId)] = {
    tabId,
    url: tab.url || "",
    title: tab.title || "",
    readOnly: Boolean(readOnly),
    ownedByAgent: false,
  };
  await saveSharedTabs(sharedTabs);
}

async function unshareTab(tabId) {
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // ignore if already detached
  }
  const state = await loadState();
  const sharedTabs = { ...(state.sharedTabs || {}) };
  delete sharedTabs[String(tabId)];
  await saveSharedTabs(sharedTabs);
}

async function revokeAllTabs() {
  const state = await loadState();
  for (const entry of Object.values(state.sharedTabs || {})) {
    try {
      await chrome.debugger.detach({ tabId: entry.tabId });
    } catch {
      // ignore
    }
  }
  await saveSharedTabs({});
}

// Forward CDP events from attached tabs to the relay.
chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!source.tabId) return;
  sendWs({
    type: "cdpEvent",
    tabId: source.tabId,
    method,
    params: params || {},
  });
});

// Clean up grant when user clicks Chrome's native "Cancel" on the debugger banner.
chrome.debugger.onDetach.addListener(async (source) => {
  if (!source.tabId) return;
  const state = await loadState();
  if (state.sharedTabs?.[String(source.tabId)]) {
    const sharedTabs = { ...state.sharedTabs };
    delete sharedTabs[String(source.tabId)];
    await saveSharedTabs(sharedTabs);
  }
});

// Track tab title/URL changes and tab closure for shared tabs.
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (!changeInfo.url && !changeInfo.title) return;
  const state = await loadState();
  const existing = state.sharedTabs?.[String(tabId)];
  if (!existing) return;
  const sharedTabs = { ...state.sharedTabs };
  sharedTabs[String(tabId)] = {
    ...existing,
    url: tab.url || existing.url,
    title: tab.title || existing.title,
  };
  await saveSharedTabs(sharedTabs);
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const state = await loadState();
  if (state.sharedTabs?.[String(tabId)]) {
    const sharedTabs = { ...state.sharedTabs };
    delete sharedTabs[String(tabId)];
    await saveSharedTabs(sharedTabs);
  }
});

// MV3 keepalive & automatic reconnect after worker sleep.
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== KEEPALIVE_ALARM) return;
  if (connected && ws && ws.readyState === WebSocket.OPEN) {
    sendWs({ type: "ping" });
  } else {
    const state = await loadState();
    if (state.profileId && state.token) {
      await connectSocket();
    }
  }
});

chrome.runtime.onStartup.addListener(() => {
  connectSocket();
});

chrome.runtime.onInstalled.addListener(() => {
  ensureKeepaliveAlarm();
});

// Popup RPC handler.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      switch (msg.action) {
        case "getState": {
          const state = await loadState();
          const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
          sendResponse({
            ok: true,
            connected,
            lastError,
            relayUrl: state.relayUrl,
            profileId: state.profileId,
            profileName: state.profileName,
            sharedTabs: Object.values(state.sharedTabs || {}),
            activeTab: activeTab
              ? { id: activeTab.id, title: activeTab.title || "", url: activeTab.url || "" }
              : null,
          });
          break;
        }
        case "pair": {
          const res = await connectSocket({
            pairCode: msg.code,
            relayUrlOverride: msg.relayUrl,
            profileNameOverride: msg.profileName,
          });
          sendResponse(res);
          break;
        }
        case "reconnect": {
          const res = await connectSocket({ relayUrlOverride: msg.relayUrl });
          sendResponse(res);
          break;
        }
        case "disconnect": {
          if (ws) ws.close();
          ws = null;
          connected = false;
          const state = await loadState();
          updateBadge(state.sharedTabs);
          sendResponse({ ok: true });
          break;
        }
        case "shareTab": {
          await shareTab(msg.tabId, msg.readOnly);
          sendResponse({ ok: true });
          break;
        }
        case "toggleReadOnly": {
          const state = await loadState();
          const sharedTabs = { ...(state.sharedTabs || {}) };
          const entry = sharedTabs[String(msg.tabId)];
          if (entry) {
            entry.readOnly = Boolean(msg.readOnly);
            await saveSharedTabs(sharedTabs);
          }
          sendResponse({ ok: true });
          break;
        }
        case "unshareTab": {
          await unshareTab(msg.tabId);
          sendResponse({ ok: true });
          break;
        }
        case "revokeAll": {
          await revokeAllTabs();
          sendResponse({ ok: true });
          break;
        }
        case "forgetPairing": {
          await revokeAllTabs();
          if (ws) ws.close();
          ws = null;
          connected = false;
          await chrome.storage.local.set({ profileId: "", token: "" });
          updateBadge({});
          sendResponse({ ok: true });
          break;
        }
        default:
          sendResponse({ ok: false, error: `Unknown action: ${msg.action}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: String(err?.message || err) });
    }
  })();
  return true;
});
