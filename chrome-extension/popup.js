let currentHost = null;

function render(state) {
  const badge = document.getElementById("statusBadge");
  const activeHostEl = document.getElementById("activeHost");
  const tempCountEl = document.getElementById("tempCount");
  const cachedCountEl = document.getElementById("cachedCount");
  const errBox = document.getElementById("errBox");

  currentHost = state.activeHost || null;
  activeHostEl.textContent = currentHost || "(非网页)";
  cachedCountEl.textContent = `${state.cachedCount || 0} 个`;

  if (!state.daemon || !state.daemon.ok) {
    badge.textContent = "未连接";
    badge.className = "badge badge-err";
    tempCountEl.textContent = "-";
    errBox.style.display = "block";
    errBox.textContent = `无法连接 ppnet：${(state.daemon && state.daemon.message) || state.lastNativeError || "请先运行 ppnet ext install"}`;
    return;
  }

  errBox.style.display = "none";
  if (state.daemon.active) {
    badge.textContent = "ON 拦截中";
    badge.className = "badge badge-on";
    tempCountEl.textContent = `${state.daemon.temp_allowed_count || 0} 个`;
  } else {
    badge.textContent = "OFF 已关闭";
    badge.className = "badge badge-off";
    tempCountEl.textContent = "0 个";
  }
}

function refresh() {
  chrome.runtime.sendMessage({ action: "get_state" }, (state) => {
    if (chrome.runtime.lastError || !state) {
      render({ daemon: { ok: false, message: "扩展后台未就绪" } });
      return;
    }
    render(state);
  });
}

document.getElementById("clearBtn").addEventListener("click", () => {
  chrome.runtime.sendMessage({ action: "clear_cache", host: currentHost }, () => {
    refresh();
  });
});

refresh();
