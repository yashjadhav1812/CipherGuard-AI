const API = {
  token: localStorage.getItem("cg_token") || "",
  user: JSON.parse(localStorage.getItem("cg_user") || "null"),
  ws: null,

  setAuth(token, user) {
    this.token = token;
    this.user = user;
    localStorage.setItem("cg_token", token);
    localStorage.setItem("cg_user", JSON.stringify(user));
  },

  clearAuth() {
    this.token = "";
    this.user = null;
    localStorage.removeItem("cg_token");
    localStorage.removeItem("cg_user");
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  },

  async request(path, options = {}) {
    const headers = options.headers || {};
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;
    if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(path, { ...options, headers });
    if (res.status === 401) {
      this.clearAuth();
      window.showLogin();
      throw new Error("Session expired. Please sign in again.");
    }
    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      try {
        const err = await res.json();
        msg = err.detail || msg;
      } catch (_) {}
      throw new Error(msg);
    }
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) return res.json();
    return res.text();
  },

  get(path) { return this.request(path, { method: "GET" }); },
  post(path, body) {
    return this.request(path, {
      method: "POST",
      body: body instanceof FormData ? body : JSON.stringify(body),
    });
  },
  patch(path, body) {
    return this.request(path, { method: "PATCH", body: JSON.stringify(body) });
  },

  connectWebSocket(onMessage) {
    if (this.ws) this.ws.close();
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/telemetry`);
    ws.onopen = () => {
      const el = document.getElementById("ws-text");
      if (el) el.textContent = "Real-Time Connected";
    };
    ws.onmessage = (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (onMessage) onMessage(data);
      } catch (_) {}
    };
    ws.onclose = () => {
      const el = document.getElementById("ws-text");
      if (el) el.textContent = "Reconnecting...";
      setTimeout(() => { if (this.token) this.connectWebSocket(onMessage); }, 4000);
    };
    this.ws = ws;
  },
};

function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg, isError = false) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${isError ? "error" : ""}`;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function openModal(title, bodyHtml, footerHtml = "") {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = bodyHtml;
  document.getElementById("modal-footer").innerHTML = footerHtml || `<button class="btn-secondary" onclick="closeModal()">Close</button>`;
  document.getElementById("action-modal").classList.remove("hidden");
  if (window.lucide) lucide.createIcons();
}

function closeModal() {
  document.getElementById("action-modal").classList.add("hidden");
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleString();
}
