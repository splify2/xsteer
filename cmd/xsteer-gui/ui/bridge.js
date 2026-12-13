// Мост между страницей и Go. В приложении Go отдаёт состояние через WebView2:
//   страница → Go: chrome.webview.postMessage({action, ...})
//   Go → страница: chrome.webview.postMessage(JSON состояния) → событие "message"
// Без WebView2 (просмотр в браузере) работает пример данных: ?demo=off|wait|on|relay|join|pin|error
"use strict";

const xs = (() => {
  const host = window.chrome && window.chrome.webview;
  const listeners = [];
  let last = null;
  const emit = (s) => { last = s; listeners.forEach((f) => f(s)); };
  const on = (f) => { listeners.push(f); if (last) f(last); };

  if (host) {
    host.addEventListener("message", (e) => emit(typeof e.data === "string" ? JSON.parse(e.data) : e.data));
    return {
      on,
      send: (action, args = {}) => host.postMessage({ action, ...args }),
      demo: false,
    };
  }

  const demo = new URLSearchParams(location.search).get("demo") || "on";
  const servers = [
    { id: "auto", name: "Автоматически" },
    { id: "aa", name: "Хельсинки", country: "FI", host: "aa.xsteer.xst", rtt: 38 },
    { id: "ac", name: "Амстердам", country: "NL", host: "ac.xsteer.xst", rtt: 52 },
    { id: "ad", name: "Франкфурт", country: "DE", host: "ad.xsteer.xst", rtt: 47 },
    { id: "ae", name: "Франкфурт 2", country: "DE", host: "ae.xsteer.xst", rtt: 164 },
    { id: "af", name: "Стамбул", country: "TR", host: "af.xsteer.xst", rtt: null },
  ];
  const state = {
    profile: demo === "join" || demo === "pin" ? null : { network: "Дом", device: "Ноутбук", until: "12.12.2027" },
    join: { pin: demo === "pin" },
    conn: { off: "off", wait: "wait", on: "on", relay: "on", error: "off" }[demo] || "off",
    server: "auto",
    node: demo === "off" ? null : "aa",
    relay: demo === "relay" ? "ad" : null,
    reroute: demo === "relay" ? "Прямой путь до Хельсинки замедлили до 4 Мбит/с, трафик идёт через Франкфурт" : "",
    rtt: demo === "wait" ? null : 38, rx: 48.6e6, tx: 3.2e6,
    servers,
    error: demo === "error" ? { text: "Нода не отвечает. Проверьте интернет или выберите другой сервер", more: "dial tcp4 153.52.103.139:8443: i/o timeout" } : null,
    mode: "only",
    apps: [
      { path: "C:\\Program Files\\Mozilla Firefox\\firefox.exe", name: "Firefox", on: true },
      { path: "C:\\Users\\me\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe", name: "Telegram", on: true },
      { path: "C:\\Program Files (x86)\\Steam\\steam.exe", name: "Steam", on: false },
      { path: "C:\\Users\\me\\AppData\\Local\\Discord\\app-1.0.9187\\Discord.exe", name: "Discord", on: true },
      { path: "C:\\Program Files\\qBittorrent\\qbittorrent.exe", name: "qBittorrent", on: false },
      { path: "C:\\Windows\\System32\\svchost.exe", name: "svchost.exe", on: false, system: true },
    ],
    version: "2026.12.13", update: null,
    downloads: [
      { name: "steer-2.5.1-x86_64.apk", done: 0.64, size: 18.4e6, speed: 41.2e6, streams: 6, state: "run" },
      { name: "xsteer-windows-amd64-setup.exe", done: 1, size: 13.8e6, state: "done", note: "проверено" },
    ],
    opts: { kill: true, v6: true, autostart: false, rate: "0", transport: "auto" },
    log: [
      "02:00:48  Включена защита при обрыве, IPv6 заблокирован",
      "02:00:49  QUIC, X25519 + ML-KEM-768, AES-128-GCM",
      "02:00:49  Нода aa.xsteer.xst, сертификат до 12.12.2028",
      "02:00:57  Маршрут по умолчанию в туннеле",
    ],
  };
  setTimeout(() => emit(state), 0);
  return {
    on,
    send: (action, args = {}) => {
      if (action === "connect") state.conn = state.conn === "off" ? "on" : "off";
      if (action === "server") state.server = args.id;
      if (action === "mode") state.mode = args.mode;
      if (action === "app") { const a = state.apps.find((x) => x.path === args.path); if (a) a.on = args.on; }
      if (action === "opt") state.opts[args.key] = args.value;
      if (action === "dismiss") state.error = null;
      if (action === "join") { state.profile = { network: "Дом", device: "Ноутбук", until: "12.12.2027" }; }
      emit(state);
    },
    demo: true,
  };
})();
