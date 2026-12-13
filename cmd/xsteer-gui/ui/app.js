"use strict";

const $ = (id) => document.getElementById(id);
const body = document.body;
const dark = matchMedia("(prefers-color-scheme: dark)");
const theme = () => { body.classList.toggle("dark", dark.matches); body.dataset.theme = dark.matches ? "dark" : "light"; };
theme();
dark.addEventListener("change", theme);

// Значки SteerUI (icons.tsx)
const P = {
  power: "M12 2v10M18.4 6.6a9 9 0 1 1-12.77.04",
  list: "M3 6h18M3 12h18M3 18h18",
  down: "M12 5v14m7-7-7 7-7-7",
  settings: "M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2ZM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z",
  check: "M20 6 9 17l-5-5",
  refresh: "M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5",
};
const icon = (n, s = 18) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${P[n]}"/></svg>`;
const tick = `<span class="sr-tick">${icon("check", 12)}</span>`;

const SECTIONS = [
  { id: "home", label: "Подключение", icon: "power" },
  { id: "apps", label: "Приложения", icon: "list" },
  { id: "down", label: "Загрузки", icon: "down" },
  { id: "more", label: "Настройки", icon: "settings" },
];
$("nav").innerHTML = SECTIONS.map((s) => `<button type="button" class="sr-nav-item" data-view="${s.id}">${icon(s.icon)}${s.label}</button>`).join("");
$("tabbar").innerHTML = SECTIONS.map((s) => `<button type="button" data-view="${s.id}" aria-label="${s.label}">${icon(s.icon, 20)}<span>${s.label}</span></button>`).join("");

const flag = (cc) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");
const countries = { FI: "Финляндия", NL: "Нидерланды", DE: "Германия", TR: "Турция", SE: "Швеция", PL: "Польша", FR: "Франция", GB: "Великобритания", US: "США", KZ: "Казахстан", LV: "Латвия", EE: "Эстония", RU: "Россия" };
const nf = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 });
const rate = (bps) => (bps == null ? "—" : bps >= 1e9 ? `${nf.format(bps / 1e9)}<small>Гбит/с</small>` : `${nf.format(bps / 1e6)}<small>Мбит/с</small>`);
const rateText = (bps) => rate(bps).replace(/<small>/, " ").replace(/<\/small>/, "");
function size(b) { const u = ["Б", "КБ", "МБ", "ГБ"]; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return `${nf.format(b)} ${u[i]}`; }
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
function plural(n, a, b, c) { const m = n % 10, h = n % 100; return m === 1 && h !== 11 ? a : m >= 2 && m <= 4 && (h < 12 || h > 14) ? b : c; }

let S = null;
let view = "home";
let showSystem = false;

for (const id of ["nav", "tabbar"]) $(id).addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) { view = b.dataset.view; render(); } });

function show() {
  const joined = !!(S && S.profile);
  $("rail").hidden = !joined;
  $("tabbar").hidden = !joined;
  for (const v of ["join", "home", "apps", "down", "more"]) $("view-" + v).hidden = joined ? v !== view : v !== "join";
  for (const b of document.querySelectorAll("#nav button, #tabbar button")) {
    if (b.dataset.view === view) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
}

function renderHome() {
  const on = S.conn === "on";
  const failed = S.error && !S.error.local;
  const node = S.servers.find((x) => x.id === (S.node || S.server)) || S.servers[0];
  const relay = S.relay && S.servers.find((x) => x.id === S.relay);
  $("route").dataset.state = failed ? "off" : S.conn;
  const st = $("state-text");
  st.textContent = failed ? "Нет связи" : { on: "Подключено", wait: "Подключение", off: "Отключено" }[S.conn];
  st.className = "sr-page-title" + (failed ? " bad" : on ? " ok" : "");
  $("state-sub").textContent = `Сеть «${S.profile.network}»` + (on && node.host ? ` · ${node.host}` : "");
  $("node-flag").textContent = flag(node.country);
  $("node-name").textContent = node.name;
  $("relay").hidden = $("relay-line").hidden = !relay;
  if (relay) $("relay-name").textContent = `${flag(relay.country)} ${relay.name}`;
  $("reroute").hidden = !S.reroute;
  $("reroute").textContent = S.reroute;
  $("rtt").innerHTML = on && S.rtt != null ? `${S.rtt}<small>мс</small>` : "—";
  $("rx").innerHTML = on ? rate(S.rx) : "—";
  $("tx").innerHTML = on ? rate(S.tx) : "—";
  const c = $("connect");
  c.textContent = S.conn === "off" ? "Подключить" : S.conn === "wait" ? "Отменить" : "Отключить";
  if (S.profile.pending) {
    st.textContent = S.conn === "wait" ? "Ждём одобрения" : "Нужно одобрение";
    if (S.conn === "off") c.textContent = "Проверить одобрение";
  } else if (S.profile.guest) {
    st.textContent = "Гостевой доступ";
    c.textContent = "Открыть загрузки";
  }
  c.disabled = !!S.stopping;
  c.classList.toggle("on", S.conn !== "off");

  $("core-dot").className = "sr-dot" + (failed ? " bad" : on ? " ok" : "");
  $("core-text").textContent = failed ? "нет связи" : on ? `${node.name}` : S.conn === "wait" ? "подключаюсь" : "отключено";
  $("ver").textContent = S.version;

  const real = S.servers.filter((x) => x.id !== "auto");
  const by = new Map();
  for (const s of real) { const k = s.country || ""; if (!by.has(k)) by.set(k, []); by.get(k).push(s); }
  const row = (s) => {
    const auto = s.id === "auto";
    const rtt = auto ? "" : s.rtt == null ? '<span class="sr-pick-meta xs-rtt off">нет связи</span>' : `<span class="sr-pick-meta xs-rtt${s.rtt > 150 ? " slow" : ""}">${s.rtt} мс</span>`;
    const lead = auto ? `<span class="xs-flag">${icon("refresh", 16)}</span>` : `<span class="xs-flag">${flag(s.country)}</span>`;
    const sub = auto ? "<small>ближайший и быстрый</small>" : `<small>${esc(s.host)}</small>`;
    return `<button type="button" role="option" data-id="${esc(s.id)}" aria-pressed="${S.server === s.id}" aria-selected="${S.server === s.id}">${lead}<span class="xs-name">${esc(s.name)}${sub}</span>${rtt || '<span class="sr-pick-meta"></span>'}${tick}</button>`;
  };
  let html = row(S.servers.find((x) => x.id === "auto") || { id: "auto", name: "Автоматически" });
  for (const [cc, group] of [...by].sort((a, b) => (countries[a[0]] || a[0]).localeCompare(countries[b[0]] || b[0], "ru"))) {
    if (group.length > 1) html += `<div class="xs-group">${esc(countries[cc] || cc || "Без страны")}</div>`;
    html += group.map(row).join("");
  }
  $("servers").innerHTML = html;
  $("servers-count").textContent = real.length;
}
$("servers").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) xs.send("server", { id: b.dataset.id }); });
$("connect").addEventListener("click", () => S.profile.guest ? (view = "down", render()) : xs.send("connect"));

const hints = {
  all: "Весь трафик компьютера идёт через VPN",
  only: "Через VPN идут только отмеченные программы, остальные напрямую",
  except: "Через VPN идёт всё, кроме отмеченных программ",
};
function renderApps() {
  for (const b of document.querySelectorAll("#mode button")) b.setAttribute("aria-pressed", String(b.dataset.mode === S.mode));
  $("mode-hint").textContent = S.modeHint || hints[S.mode];
  $("apps-block").hidden = S.mode === "all";
  $("apps-system").setAttribute("aria-checked", String(showSystem));
  const q = $("apps-search").value.trim().toLowerCase();
  const items = S.apps.filter((a) => (showSystem || !a.system) && (!q || a.name.toLowerCase().includes(q) || a.path.toLowerCase().includes(q)));
  $("apps-count").textContent = S.apps.filter((a) => a.on).length;
  $("apps").innerHTML = items.length
    ? items.map((a) => `<button type="button" data-path="${esc(a.path)}" aria-pressed="${!!a.on}">${tick}${a.icon ? `<img class="xs-app-ico" src="${esc(a.icon)}" alt="">` : '<span class="xs-app-ico"></span>'}<span class="xs-app"><span>${esc(a.name)}</span><small>${esc(a.path)}</small></span></button>`).join("")
    : '<div class="sr-empty">Ничего не найдено</div>';
  for (const b of document.querySelectorAll("#mode button, #apps button, #apps-add")) b.disabled = !!S.locked;
}
$("mode").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) xs.send("mode", { mode: b.dataset.mode }); });
$("apps").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) xs.send("app", { path: b.dataset.path, on: b.getAttribute("aria-pressed") !== "true" }); });
$("apps-search").addEventListener("input", renderApps);
$("apps-system").addEventListener("click", () => { showSystem = !showSystem; renderApps(); });
$("apps-add").addEventListener("click", () => xs.send("addApp"));

function renderDown() {
  $("update-text").textContent = S.update ? `Доступна версия ${S.update}` : `Установлена версия ${S.version}`;
  $("update-check").textContent = S.update ? "Обновить" : "Проверить";
  if (S.updating || S.updateNote) $("update-text").textContent = S.updating || S.updateNote;
  $("update-check").disabled = !!S.updating || !!(S.locked && S.update);
  $("downloads").innerHTML = S.downloads.map((d) => {
    const meta = d.state === "run"
      ? `${Math.round(d.done * 100)}% из ${size(d.size)} · ${rateText(d.speed)} · ${d.streams} ${plural(d.streams, "поток", "потока", "потоков")}`
      : d.state === "done" ? `${size(d.size)} · ${esc(d.note || "готово")}` : esc(d.note || "ошибка");
    return `<div class="xs-dl ${d.state}"><span class="xs-dl-name">${esc(d.name)}</span><span class="sr-small sr-muted">${meta}</span><div class="xs-track"><div class="xs-fill" data-done="${d.done}"></div></div></div>`;
  }).join("");
  for (const f of $("downloads").querySelectorAll(".xs-fill")) f.style.transform = `scaleX(${f.dataset.done})`;
}
$("down-go").addEventListener("click", () => { const v = $("down-src").value.trim(); if (v) xs.send("download", { src: v }); });
$("update-check").addEventListener("click", () => xs.send(S.update ? "install" : "checkUpdate"));

function renderMore() {
  for (const b of document.querySelectorAll("[data-opt]")) b.setAttribute("aria-checked", String(!!S.opts[b.dataset.opt]));
  document.querySelector('[data-opt="kill"]').disabled = !!(S.locked || S.opts.lockKill);
  document.querySelector('[data-opt="v6"]').disabled = !!(S.locked || S.opts.lockV6);
  $("opt-rate").disabled = $("opt-transport").disabled = $("prof-new").disabled = !!S.locked;
  $("opt-rate").value = S.opts.rate;
  $("opt-transport").value = S.opts.transport;
  $("prof-name").textContent = S.profile.network;
  $("prof-device").textContent = S.profile.device;
  $("prof-until").textContent = S.profile.until;
  $("log").textContent = S.log.join("\n");
}
for (const b of document.querySelectorAll("[data-opt]")) b.addEventListener("click", () => xs.send("opt", { key: b.dataset.opt, value: b.getAttribute("aria-checked") !== "true" }));
for (const k of ["rate", "transport"]) $("opt-" + k).addEventListener("change", (e) => xs.send("opt", { key: k, value: e.target.value }));
$("log-copy").addEventListener("click", () => xs.send("copyLog"));
$("prof-new").addEventListener("click", () => xs.send("newProfile"));

$("join-go").addEventListener("click", () => xs.send("join", { link: $("join-link").value.trim(), pin: $("join-pin").value.trim() }));
$("join-qr").addEventListener("click", () => xs.send("openQR"));
$("notice-close").addEventListener("click", () => xs.send("dismiss"));
$("notice-more").addEventListener("click", () => { $("notice-text").textContent = S.error.more; });

function render() {
  if (!S) return;
  show();
  $("notice").hidden = !S.error;
  if (S.error) $("notice-text").textContent = S.error.text;
  if (!S.profile) {
    $("join-pin-row").hidden = !S.join.pin;
    $("join-go").disabled = $("join-qr").disabled = !!S.join.busy;
    if (S.join.qr) $("join-link").value = "";
    if (S.join.busy) $("join-pin").value = "";
    return;
  }
  renderHome(); renderApps(); renderDown(); renderMore();
  for (const b of document.querySelectorAll("#servers button")) b.disabled = !!S.locked;
}
xs.on((s) => {
  if (s.profile && !S?.profile) {
    $("join-link").value = $("join-pin").value = "";
    view = s.profile.guest ? "down" : "home";
  }
  S = s;
  render();
});
