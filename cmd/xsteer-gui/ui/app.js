"use strict";

const $ = (id) => document.getElementById(id);
const root = document.documentElement;
root.dataset.accent = "violet";
const dark = matchMedia("(prefers-color-scheme: dark)");
const theme = () => root.classList.toggle("dark", dark.matches);
theme();
dark.addEventListener("change", theme);

const flag = (cc) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");
const countries = { FI: "Финляндия", NL: "Нидерланды", DE: "Германия", TR: "Турция", SE: "Швеция", PL: "Польша", FR: "Франция", GB: "Великобритания", US: "США", KZ: "Казахстан", LV: "Латвия", EE: "Эстония", RU: "Россия" };
const nf = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 });
function rate(bps) {
  if (bps == null) return "—";
  const m = bps / 1e6;
  return m >= 1000 ? `${nf.format(m / 1000)}<small>Гбит/с</small>` : `${nf.format(m)}<small>Мбит/с</small>`;
}
function size(b) {
  const u = ["Б", "КБ", "МБ", "ГБ"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${nf.format(b)} ${u[i]}`;
}
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const svg = {
  tick: '<svg class="tick" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7"/></svg>',
  auto: '<svg class="glyph" viewBox="0 0 20 20" aria-hidden="true"><circle cx="4" cy="10" r="2"/><path d="M6 10h8"/><circle cx="16" cy="10" r="2"/></svg>',
};

let S = null;
let view = "home";

// Навигация
document.querySelectorAll(".tabs button").forEach((b) =>
  b.addEventListener("click", () => { view = b.dataset.view; render(); }));

function show() {
  const joined = !!(S && S.profile);
  document.querySelector(".tabs").hidden = !joined;
  for (const v of ["join", "home", "apps", "down", "more"]) {
    $("view-" + v).hidden = joined ? v !== view : v !== "join";
  }
  document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === view)));
}

function renderHome() {
  const r = $("route");
  const on = S.conn === "on";
  const node = S.servers.find((x) => x.id === (S.node || S.server)) || S.servers[0];
  const relay = S.relay && S.servers.find((x) => x.id === S.relay);
  r.dataset.state = S.error ? "bad" : S.conn;
  $("state-text").textContent = S.error ? "Нет связи" : { on: "Подключено", wait: "Подключение", off: "Отключено" }[S.conn];
  $("state-meta").textContent = `сеть «${S.profile.network}»`;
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
  c.classList.toggle("on", S.conn !== "off");

  // Серверы: «Автоматически», затем по странам; в стране с одной нодой — без заголовка группы
  const list = $("servers");
  const real = S.servers.filter((x) => x.id !== "auto");
  const by = new Map();
  for (const s of real) { const k = s.country || ""; if (!by.has(k)) by.set(k, []); by.get(k).push(s); }
  const row = (s) => {
    const rtt = s.rtt == null ? '<span class="rtt off">нет связи</span>' : `<span class="rtt${s.rtt > 150 ? " slow" : ""}">${s.rtt} мс</span>`;
    const lead = s.id === "auto" ? svg.auto : `<span class="flag">${flag(s.country)}</span>`;
    const sub = s.id === "auto" ? "<small>ближайший и быстрый</small>" : `<small>${esc(s.host)}</small>`;
    return `<li class="server" role="option" tabindex="0" data-id="${esc(s.id)}" aria-selected="${S.server === s.id}">${lead}<span class="name">${esc(s.name)}${sub}</span>${s.id === "auto" ? "" : rtt}${svg.tick}</li>`;
  };
  let html = row(S.servers.find((x) => x.id === "auto") || { id: "auto", name: "Автоматически" });
  for (const [cc, group] of [...by].sort((a, b) => (countries[a[0]] || a[0]).localeCompare(countries[b[0]] || b[0], "ru"))) {
    if (group.length > 1) html += `<li class="group-label">${flag(cc)} ${esc(countries[cc] || cc || "Без страны")}</li>`;
    html += group.map(row).join("");
  }
  list.innerHTML = html;
  $("servers-meta").textContent = `${real.length} ${plural(real.length, "сервер", "сервера", "серверов")}`;
}
function plural(n, a, b, c) { const m = n % 10, h = n % 100; return m === 1 && h !== 11 ? a : m >= 2 && m <= 4 && (h < 12 || h > 14) ? b : c; }

$("servers").addEventListener("click", (e) => { const li = e.target.closest(".server"); if (li) xs.send("server", { id: li.dataset.id }); });
$("servers").addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && e.target.matches(".server")) { e.preventDefault(); xs.send("server", { id: e.target.dataset.id }); } });
$("connect").addEventListener("click", () => xs.send("connect"));

// Приложения
const hints = {
  all: "Весь трафик компьютера идёт через VPN",
  only: "Через VPN идут только отмеченные программы, остальные напрямую",
  except: "Через VPN идёт всё, кроме отмеченных программ",
};
function renderApps() {
  document.querySelectorAll("#mode button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.mode === S.mode)));
  $("mode-hint").textContent = hints[S.mode];
  const pick = S.mode !== "all";
  $("apps-tools").hidden = $("apps").hidden = !pick;
  if (!pick) return;
  const q = $("apps-search").value.trim().toLowerCase();
  const sys = $("apps-system").checked;
  const items = S.apps.filter((a) => (sys || !a.system) && (!q || a.name.toLowerCase().includes(q) || a.path.toLowerCase().includes(q)));
  $("apps").innerHTML = items.length
    ? items.map((a) => `<li><label class="check"><input type="checkbox" data-path="${esc(a.path)}"${a.on ? " checked" : ""}></label>${a.icon ? `<img src="${esc(a.icon)}" alt="">` : '<span class="noicon"></span>'}<span class="name"><b>${esc(a.name)}</b><small>${esc(a.path)}</small></span></li>`).join("")
    : '<li class="empty">Ничего не найдено</li>';
}
$("mode").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) xs.send("mode", { mode: b.dataset.mode }); });
$("apps").addEventListener("change", (e) => { if (e.target.dataset.path) xs.send("app", { path: e.target.dataset.path, on: e.target.checked }); });
$("apps").addEventListener("click", (e) => { const li = e.target.closest("li"); if (li && !e.target.closest("input")) { const i = li.querySelector("input"); if (i) { i.checked = !i.checked; i.dispatchEvent(new Event("change", { bubbles: true })); } } });
$("apps-search").addEventListener("input", renderApps);
$("apps-system").addEventListener("change", renderApps);
$("apps-add").addEventListener("click", () => xs.send("addApp"));

// Загрузки
function renderDown() {
  $("update-text").textContent = S.update ? `Доступна версия ${S.update}` : `Установлена версия ${S.version}`;
  $("update-check").textContent = S.update ? "Обновить" : "Проверить";
  $("downloads").innerHTML = S.downloads.map((d) => {
    const meta = d.state === "run" ? `${Math.round(d.done * 100)}% из ${size(d.size)} · ${rate(d.speed).replace(/<\/?small>/g, " ").trim()} · ${d.streams} ${plural(d.streams, "поток", "потока", "потоков")}` : d.state === "done" ? `${size(d.size)} · ${esc(d.note || "готово")}` : esc(d.note || "ошибка");
    return `<li class="${d.state === "done" ? "done" : d.state === "fail" ? "failed" : ""}"><span class="name">${esc(d.name)}</span><span class="meta">${meta}</span><div class="bar-track"><div class="bar-fill" data-done="${d.done}"></div></div></li>`;
  }).join("");
  $("downloads").querySelectorAll(".bar-fill").forEach((f) => { f.style.transform = `scaleX(${f.dataset.done})`; });
  $("downloads").hidden = !S.downloads.length;
}
$("down-go").addEventListener("click", () => { const v = $("down-src").value.trim(); if (v) xs.send("download", { src: v }); });
$("update-check").addEventListener("click", () => xs.send(S.update ? "install" : "checkUpdate"));

// Дополнительно
function renderMore() {
  for (const k of ["kill", "v6", "autostart"]) $("opt-" + k).checked = !!S.opts[k];
  $("opt-rate").value = S.opts.rate;
  $("opt-transport").value = S.opts.transport;
  $("prof-name").textContent = `Сеть «${S.profile.network}»`;
  $("prof-meta").textContent = `${S.profile.device} · доступ до ${S.profile.until}`;
  $("log").textContent = S.log.join("\n");
}
for (const k of ["kill", "v6", "autostart"]) $("opt-" + k).addEventListener("change", (e) => xs.send("opt", { key: k, value: e.target.checked }));
for (const k of ["rate", "transport"]) $("opt-" + k).addEventListener("change", (e) => xs.send("opt", { key: k, value: e.target.value }));
$("log-copy").addEventListener("click", () => xs.send("copyLog"));
$("prof-new").addEventListener("click", () => xs.send("newProfile"));

// Первый запуск
$("join-go").addEventListener("click", () => xs.send("join", { link: $("join-link").value.trim(), pin: $("join-pin").value.trim() }));
$("join-qr").addEventListener("click", () => xs.send("openQR"));

// Ошибка
$("notice-close").addEventListener("click", () => xs.send("dismiss"));
$("notice-more").addEventListener("click", () => { $("notice-text").textContent = S.error.more; });

function render() {
  if (!S) return;
  show();
  $("notice").hidden = !S.error;
  if (S.error) $("notice-text").textContent = S.error.text;
  if (!S.profile) { $("join-pin-row").hidden = !S.join.pin; return; }
  renderHome(); renderApps(); renderDown(); renderMore();
}
xs.on((s) => { S = s; render(); });
