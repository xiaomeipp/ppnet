const NATIVE_HOST_NAME = "com.ppnet.bridge";
const SUBRESOURCE_TYPES = [
  "stylesheet",
  "script",
  "image",
  "font",
  "xmlhttprequest",
  "media",
  "other",
  "sub_frame",
  "object",
  "ping",
  "websocket"
];

const DEDUP_WINDOW_MS = 90 * 1000;
const REJECT_COOLDOWN_MS = 10 * 1000;
const MAX_CACHED_PER_SITE = 120;
const DEFAULT_TTL_SECS = 600;

const tabHosts = new Map();        // tabId -> mainFrameHostname
const recentSent = new Map();      // `${initiator}->${target}` -> timestamp
const rejectedInitiators = new Map(); // initiator -> timestamp
const pendingRequests = new Map(); // id -> { resolve, timer }
let siteCache = {};                // { [initiator]: string[] }
let cacheSaveTimer = null;

let nativePort = null;
let nativeConnected = false;
let lastNativeError = "";
let nextReqId = 1;

function extractHost(urlStr) {
  if (!urlStr || typeof urlStr !== "string") return null;
  try {
    const u = new URL(urlStr);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const host = u.hostname.toLowerCase().replace(/\.+$/, "");
    if (!host || !host.includes(".")) return null;
    // Skip raw IPv4 / IPv6
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return null;
    return host;
  } catch {
    return null;
  }
}

function loadSiteCache() {
  chrome.storage.local.get(["ppnetSiteCache"], (res) => {
    if (res && res.ppnetSiteCache && typeof res.ppnetSiteCache === "object") {
      siteCache = res.ppnetSiteCache;
    }
  });
}

function scheduleSaveSiteCache() {
  if (cacheSaveTimer) return;
  cacheSaveTimer = setTimeout(() => {
    cacheSaveTimer = null;
    chrome.storage.local.set({ ppnetSiteCache: siteCache });
  }, 1500);
}

function recordCachedDomain(initiator, domain) {
  if (!siteCache[initiator]) {
    siteCache[initiator] = [];
  }
  const list = siteCache[initiator];
  if (!list.includes(domain)) {
    list.push(domain);
    if (list.length > MAX_CACHED_PER_SITE) {
      list.shift();
    }
    scheduleSaveSiteCache();
  }
}

function ensureNativePort() {
  if (nativePort && nativeConnected) return nativePort;
  try {
    nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    nativeConnected = true;
    lastNativeError = "";

    nativePort.onMessage.addListener((msg) => {
      if (msg && msg.id && pendingRequests.has(msg.id)) {
        const { resolve, timer } = pendingRequests.get(msg.id);
        clearTimeout(timer);
        pendingRequests.delete(msg.id);
        resolve(msg);
      }
    });

    nativePort.onDisconnect.addListener(() => {
      const err = chrome.runtime.lastError ? chrome.runtime.lastError.message : "native host disconnected";
      lastNativeError = err;
      nativeConnected = false;
      nativePort = null;
      for (const [id, item] of pendingRequests.entries()) {
        clearTimeout(item.timer);
        item.resolve({ ok: false, message: err });
        pendingRequests.delete(id);
      }
    });

    return nativePort;
  } catch (e) {
    lastNativeError = String(e);
    nativeConnected = false;
    nativePort = null;
    return null;
  }
}

function sendNative(payload, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const port = ensureNativePort();
    if (!port) {
      resolve({ ok: false, message: lastNativeError || "无法连接 ppnet native-host" });
      return;
    }
    const id = nextReqId++;
    const timer = setTimeout(() => {
      pendingRequests.delete(id);
      resolve({ ok: false, message: "native-host 响应超时" });
    }, timeoutMs);

    pendingRequests.set(id, { resolve, timer });
    try {
      port.postMessage({ ...payload, id });
    } catch (e) {
      clearTimeout(timer);
      pendingRequests.delete(id);
      nativeConnected = false;
      nativePort = null;
      resolve({ ok: false, message: String(e) });
    }
  });
}

async function requestTempAllow(initiator, domains) {
  if (!initiator || !domains || domains.length === 0) return;

  const now = Date.now();
  const rejTs = rejectedInitiators.get(initiator);
  if (rejTs && now - rejTs < REJECT_COOLDOWN_MS) {
    return;
  }

  const resp = await sendNative({
    cmd: "temp_allow",
    initiator,
    domains,
    ttl_secs: DEFAULT_TTL_SECS
  });

  if (!resp) return;
  if (resp.ok) {
    if (resp.accepted > 0) {
      for (const d of domains) {
        recordCachedDomain(initiator, d);
      }
    }
  } else if (resp.message && resp.message.includes("不在白名单中")) {
    rejectedInitiators.set(initiator, Date.now());
  }
}

function prewarmSite(mainHost) {
  if (!mainHost) return;
  const cached = siteCache[mainHost];
  if (!cached || cached.length === 0) return;

  const now = Date.now();
  const toSend = [];
  for (const d of cached) {
    const key = `${mainHost}->${d}`;
    const last = recentSent.get(key);
    if (!last || now - last >= DEDUP_WINDOW_MS) {
      recentSent.set(key, now);
      toSend.push(d);
    }
  }
  if (toSend.length > 0) {
    requestTempAllow(mainHost, toSend);
  }
}

// Seed existing tabs on service worker start
function seedTabs() {
  chrome.tabs.query({}, (tabs) => {
    if (!tabs) return;
    for (const t of tabs) {
      if (t.id !== undefined && t.url) {
        const host = extractHost(t.url);
        if (host) tabHosts.set(t.id, host);
      }
    }
  });
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  const host = extractHost(details.url);
  if (host) {
    tabHosts.set(details.tabId, host);
    prewarmSite(host);
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  const host = extractHost(details.url);
  if (host) {
    tabHosts.set(details.tabId, host);
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url) {
    const host = extractHost(changeInfo.url);
    if (host) {
      tabHosts.set(tabId, host);
    } else {
      tabHosts.delete(tabId);
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabHosts.delete(tabId);
});

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    const targetHost = extractHost(details.url);
    if (!targetHost) return;

    let initiatorHost = null;
    if (details.tabId >= 0) {
      initiatorHost = tabHosts.get(details.tabId) || null;
    }
    if (!initiatorHost) {
      initiatorHost = extractHost(details.initiator) || extractHost(details.documentUrl);
    }
    if (!initiatorHost || initiatorHost === targetHost) return;

    const now = Date.now();
    const key = `${initiatorHost}->${targetHost}`;
    const last = recentSent.get(key);
    if (last && now - last < DEDUP_WINDOW_MS) {
      return;
    }
    recentSent.set(key, now);

    // Keep recentSent bounded
    if (recentSent.size > 1000) {
      for (const [k, ts] of recentSent.entries()) {
        if (now - ts > DEDUP_WINDOW_MS) {
          recentSent.delete(k);
        }
      }
    }

    requestTempAllow(initiatorHost, [targetHost]);
  },
  {
    urls: ["http://*/*", "https://*/*"],
    types: SUBRESOURCE_TYPES
  }
);

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || !msg.action) return false;

  if (msg.action === "get_state") {
    (async () => {
      const statusResp = await sendNative({ cmd: "status" });
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeHost = tabs && tabs[0] ? extractHost(tabs[0].url) : null;
      const cachedCount = activeHost && siteCache[activeHost] ? siteCache[activeHost].length : 0;
      sendResponse({
        nativeConnected,
        lastNativeError,
        daemon: statusResp,
        activeHost,
        cachedCount
      });
    })();
    return true;
  }

  if (msg.action === "clear_cache") {
    if (msg.host && siteCache[msg.host]) {
      delete siteCache[msg.host];
    } else if (!msg.host) {
      siteCache = {};
    }
    recentSent.clear();
    rejectedInitiators.clear();
    chrome.storage.local.set({ ppnetSiteCache: siteCache }, () => {
      sendResponse({ ok: true });
    });
    return true;
  }

  return false;
});

loadSiteCache();
seedTabs();
