// @component apchat
// @purpose   Okno apchat v prohlizeci: snimek stavu z proudu /api/events, akce POST /api/<akce> s tokenem sezeni.
// @depends   -
// ---------------------------------------------------------------------------------------------
// Okno apchat. Snimek stavu z proudu /api/events, akce POST /api/<akce> s tokenem sezeni.
// Seznam vlevo jsou LIDE: zatim "ja (Poznamky)" (konverzace self pres moje zarizeni); konverzace
// contact (az budou kontakty) se pridaji jako dalsi lide. Zarizeni jsou v detailu cloveka.
// Vse, co prislo od jinych zarizeni nebo od relay (texty zprav, jmena, adresy), jde do stranky jen
// jako text (textContent, <bdi>); zadne vkladani HTML ani vyhodnocovani kodu.
// ---------------------------------------------------------------------------------------------
"use strict";

const TOKEN_KEY = "apchat_token";
const LANGUAGE_KEY = "apchat_language";
const TABS_KEY = "apchat_tabs";

const TEXTS = {
  en: {
    "gate.missing_token": "The session token is missing. Open the link apchat printed at start (it ends with #token=…).",
    "gate.token_mismatch": "The session token does not match (did apchat restart?). Open the new link apchat printed.",
    "gate.no_response": "apchat is not responding.",
    "common.cancel": "Cancel", "common.close": "Close",
    "setup.title": "Add this device", "setup.relay": "Relay", "setup.email": "Account e-mail", "setup.name": "Device name",
    "setup.continue": "Continue", "setup.no_account": "No account yet?", "setup.create": "Create a new one",
    "setup.email_title": "Confirm the e-mail", "setup.email_hint": "Open the link in the e-mail. The page must show the same code.",
    "setup.code_title": "Code from the authenticator app",
    "setup.code_hint_register": "Six digits from the authenticator app in your phone (add the account there from the QR code on the page).",
    "setup.code_hint_add": "Six digits from your phone. Then approve the request on one of your computers.",
    "setup.verify": "Verify", "setup.pairing_title": "Compare the pairing code",
    "setup.pairing_hint": "The same code must show on the device that approves the request.",
    "setup.codes_match": "The codes match", "setup.codes_differ": "They differ – cancel",
    "setup.wait_title": "Waiting for approval",
    "setup.wait_hint": "Approve the request in apchat on a computer of your account (or run apchat approve there).",
    "setup.connecting": "Connecting to the relay…", "setup.email_needed": "Enter the e-mail of the account.",
    "presence.available": "Available", "presence.away": "Away", "presence.busy": "Busy", "presence.unknown": "unknown",
    "me.note": "Status note…", "list.search": "Search…", "list.people": "People",
    "list.contacts_later": "Contacts with other accounts come later (invitation).",
    "me.notes": "Me (notes)", "me.devices_online": "{n} of {m} other devices online", "me.no_devices": "no other chat device yet",
    "foot.add": "+ Add device", "foot.settings": "Settings",
    "link.open": "connected to the relay", "link.connecting": "connecting…", "link.waiting": "waiting for the next attempt",
    "link.stopped": "offline",
    "conv.empty": "Choose a person on the left.", "conv.devices": "Devices", "conv.e2e": "encrypted end to end",
    "conv.compose": "Write a message…", "conv.send": "Send",
    "conv.notes_sub": "all my devices · {n} online", "conv.typing": "{name} is typing…",
    "msg.me": "me", "msg.saved": "saved", "msg.delivered": "delivered", "msg.delivered_part": "delivered to {n} of {m}",
    "msg.waiting": "waiting for delivery", "msg.today": "Today", "msg.chat_off": "Chat is off – turn it on in Settings.",
    "request.title": "Device “{name}” ({class}) asks to join your account", "request.code": "Pairing code – must match on the new device:",
    "request.approve": "Approve", "request.reject": "Reject", "request.replaces": "It replaces the device of the same name.",
    "add.title": "Add a device",
    "add.text": "On the new device start apchat and choose “Add this device” (or run apchat device-add <e-mail>). The request then appears here in the list; compare the pairing code and approve it.",
    "settings.title": "Settings", "settings.chat": "Chat on", "settings.hidden": "Hide my presence from my other devices",
    "settings.language": "Language", "settings.account": "Account", "settings.fingerprint": "Account fingerprint",
    "settings.device": "This device", "settings.profile_note": "apchat uses its own profile, separate from apssh.",
    "details.title": "Devices of {name}", "details.mine": "My devices", "class.computer": "computer", "class.phone": "phone", "details.this": "this device", "details.online": "online", "details.offline": "offline",
    "details.app_chat": "apchat", "details.app_other": "other application (no chat)", "details.pending": "{n} waiting for delivery",
    "error.generic": "The action failed: {text}",
  },
  cs: {
    "gate.missing_token": "Chybí token sezení. Otevři odkaz, který apchat vypsal při startu (končí #token=…).",
    "gate.token_mismatch": "Token sezení nesouhlasí (nerestartoval apchat?). Otevři nový odkaz, který apchat vypsal.",
    "gate.no_response": "apchat neodpovídá.",
    "common.cancel": "Zrušit", "common.close": "Zavřít",
    "setup.title": "Přidat toto zařízení", "setup.relay": "Relay", "setup.email": "E-mail účtu", "setup.name": "Jméno zařízení",
    "setup.continue": "Pokračovat", "setup.no_account": "Nemáte účet?", "setup.create": "Vytvořit nový",
    "setup.email_title": "Potvrďte e-mail", "setup.email_hint": "Otevřete odkaz v e-mailu. Stránka musí ukázat stejný kód.",
    "setup.code_title": "Kód z autentizační aplikace",
    "setup.code_hint_register": "Šest číslic z autentizační aplikace v telefonu (účet do ní přidejte QR kódem ze stránky).",
    "setup.code_hint_add": "Šest číslic z telefonu. Potom žádost schvalte na některém svém počítači.",
    "setup.verify": "Ověřit", "setup.pairing_title": "Porovnejte párovací kód",
    "setup.pairing_hint": "Stejný kód musí svítit na zařízení, které žádost schvaluje.",
    "setup.codes_match": "Kódy souhlasí", "setup.codes_differ": "Nesouhlasí – zrušit",
    "setup.wait_title": "Čeká se na schválení",
    "setup.wait_hint": "Schvalte žádost v apchat na počítači svého účtu (nebo tam spusťte apchat approve).",
    "setup.connecting": "Připojuji se k relay…", "setup.email_needed": "Zadejte e-mail účtu.",
    "presence.available": "Dostupný", "presence.away": "Pryč", "presence.busy": "Nerušit", "presence.unknown": "neznámý",
    "me.note": "Poznámka ke stavu…", "list.search": "Hledat…", "list.people": "Lidé",
    "list.contacts_later": "Kontakty s jinými účty přibudou později (pozvánka).",
    "me.notes": "Já (Poznámky)", "me.devices_online": "online {n} z {m} dalších zařízení", "me.no_devices": "zatím žádné další zařízení s chatem",
    "foot.add": "+ Přidat zařízení", "foot.settings": "Nastavení",
    "link.open": "připojeno k relay", "link.connecting": "připojuji…", "link.waiting": "čekám na další pokus", "link.stopped": "offline",
    "conv.empty": "Vyberte vlevo člověka.", "conv.devices": "Zařízení", "conv.e2e": "šifrováno mezi zařízeními",
    "conv.compose": "Napište zprávu…", "conv.send": "Odeslat",
    "conv.notes_sub": "všechna má zařízení · online {n}", "conv.typing": "{name} píše…",
    "msg.me": "já", "msg.saved": "uloženo", "msg.delivered": "doručeno", "msg.delivered_part": "doručeno {n} z {m}",
    "msg.waiting": "čeká na doručení", "msg.today": "Dnes", "msg.chat_off": "Chat je vypnutý – zapněte ho v Nastavení.",
    "request.title": "Zařízení „{name}“ ({class}) žádá o přidání do účtu", "request.code": "Párovací kód – musí souhlasit na novém zařízení:",
    "request.approve": "Schválit", "request.reject": "Zamítnout", "request.replaces": "Nahrazuje zařízení stejného jména.",
    "add.title": "Přidat zařízení",
    "add.text": "Na novém zařízení spusťte apchat a zvolte „Přidat toto zařízení“ (nebo apchat device-add <e-mail>). Žádost se pak objeví tady v seznamu; porovnejte párovací kód a schvalte ji.",
    "settings.title": "Nastavení", "settings.chat": "Chat zapnutý", "settings.hidden": "Skrýt můj stav před ostatními zařízeními",
    "settings.language": "Jazyk", "settings.account": "Účet", "settings.fingerprint": "Otisk účtu",
    "settings.device": "Toto zařízení", "settings.profile_note": "apchat má vlastní profil, oddělený od apssh.",
    "details.title": "Zařízení: {name}", "details.mine": "Moje zařízení", "class.computer": "počítač", "class.phone": "telefon", "details.this": "toto zařízení", "details.online": "online", "details.offline": "offline",
    "details.app_chat": "apchat", "details.app_other": "jiná aplikace (bez chatu)", "details.pending": "čeká na doručení: {n}",
    "error.generic": "Akce selhala: {text}",
  },
};

let language = "en";
function t(key, params) {
  let text = (TEXTS[language] && TEXTS[language][key]) || TEXTS.en[key] || key;
  for (const [name, value] of Object.entries(params || {})) text = text.split("{" + name + "}").join(String(value));
  return text;
}
const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}
// Cizi text (jmeno, zprava) jako izolovany text: smer textu z obsahu, nic se neinterpretuje.
function bdi(text) {
  const node = document.createElement("bdi");
  node.dir = "auto";
  node.textContent = text;
  return node;
}
function translatePage() {
  document.documentElement.lang = language;
  for (const node of document.querySelectorAll("[data-t]")) node.textContent = t(node.dataset.t);
  for (const node of document.querySelectorAll("[data-tp]")) node.placeholder = t(node.dataset.tp);
}
function initials(name) {
  const words = String(name || "?").trim().split(/[\s\-_.]+/).filter(Boolean);
  return ((words[0] || "?")[0] + (words[1] ? words[1][0] : (words[0] || "")[1] || "")).toUpperCase();
}
function clock(ms) {
  return new Date(ms).toLocaleTimeString(language === "cs" ? "cs-CZ" : "en-GB", { hour: "2-digit", minute: "2-digit" });
}
function dayOf(ms) {
  const date = new Date(ms);
  const today = new Date();
  if (date.toDateString() === today.toDateString()) return t("msg.today");
  return date.toLocaleDateString(language === "cs" ? "cs-CZ" : "en-GB");
}

// --- spojeni se sluzbou ---

const api = {
  token: "",
  state: null,
  headers(json) {
    const headers = { Authorization: "Bearer " + this.token };
    if (json) headers["Content-Type"] = "application/json";
    return headers;
  },
  async call(name, body) {
    const response = await fetch("/api/" + name, {
      method: "POST", headers: this.headers(true), body: JSON.stringify(body || {}), cache: "no-store", credentials: "omit",
    });
    let data = {};
    try { data = await response.json(); } catch (error) { data = {}; }
    if (!response.ok) throw new Error(data.text || data.error || String(response.status));
    return data;
  },
  async stream() {
    for (;;) {
      try {
        const response = await fetch("/api/events", { headers: this.headers(false), cache: "no-store", credentials: "omit" });
        if (response.status === 401) { gate("gate.token_mismatch"); return; }
        if (!response.ok || !response.body) throw new Error("stream");
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let end;
          while ((end = buffer.indexOf("\n\n")) >= 0) {
            const chunk = buffer.slice(0, end);
            buffer = buffer.slice(end + 2);
            const data = chunk.split("\n").filter((line) => line.startsWith("data: ")).map((line) => line.slice(6)).join("\n");
            if (data) { this.state = JSON.parse(data); render(); }
          }
        }
      } catch (error) {
        if (!this.state) gate("gate.no_response");
      }
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
  },
};

function gate(key) {
  $("gate_text").textContent = t(key);
  $("gate").hidden = false;
  $("app").hidden = true;
  $("setup").hidden = true;
}

let problem = "";
async function act(name, body) {
  problem = "";
  try {
    return await api.call(name, body);
  } catch (error) {
    problem = t("error.generic", { text: error.message });
    render();
    return null;
  }
}

// --- prvni spusteni ---

let setupMode = "add";   // "add" | "register"
function renderSetup(state) {
  const device = state.device;
  $("setup").hidden = false;
  $("app").hidden = true;
  const pending = device.pending;
  const forms = { start: "setup_start", email: "setup_email", code: "setup_code", pairing: "setup_pairing", wait: "setup_wait" };
  let step = "start";
  if (pending === "registration_waiting_email") step = "email";
  else if (pending === "registration_waiting_code" || pending === "device_add_waiting_code") step = "code";
  else if (pending === "device_add_waiting_pairing") step = "pairing";
  else if (pending === "device_add_waiting_approval") step = "wait";
  for (const [name, id] of Object.entries(forms)) $(id).hidden = name !== step;
  const done = { start: 1, email: 2, code: 2, pairing: 3, wait: 3 }[step];
  [...$("steps").children].forEach((bar, index) => { bar.className = index < done ? "d" : ""; });
  if (step === "start") {
    if (document.activeElement !== $("in_relay") && !$("in_relay").value) $("in_relay").value = device.relay || "";
    if (document.activeElement !== $("in_name") && !$("in_name").value) $("in_name").value = device.name || "";
    $("setup_start").querySelector("h2").textContent = setupMode === "register" ? t("setup.create") : t("setup.title");
  }
  $("registration_code").textContent = state.registration_code || "";
  $("code_hint").textContent = t(pending === "registration_waiting_code" ? "setup.code_hint_register" : "setup.code_hint_add");
  $("pairing_code").textContent = device.pairing_code || "";
  $("setup_problem").textContent = problem || state.problem || "";
  $("setup_link").textContent = device.started ? t("link." + device.link) : "";
}

$("setup_start").addEventListener("submit", async (event) => {
  event.preventDefault();
  const email = $("in_email").value.trim();
  if (!email) { problem = t("setup.email_needed"); render(); return; }
  if (!api.state.device.started) {
    if (await act("settings", { relay: $("in_relay").value.trim(), name: $("in_name").value.trim() }) === null) return;
    $("setup_link").textContent = t("setup.connecting");
    if (await act("connect") === null) return;
  }
  await act(setupMode === "register" ? "register" : "device-add", { email });
});
$("btn_register").addEventListener("click", () => { setupMode = setupMode === "register" ? "add" : "register"; render(); });
$("btn_register_cancel").addEventListener("click", () => act("register/cancel"));
$("setup_code").addEventListener("submit", async (event) => {
  event.preventDefault();
  const code = $("in_code").value.replace(/\s+/g, "");
  const action = api.state.device.pending === "registration_waiting_code" ? "register/code" : "device-add/code";
  if (await act(action, { code }) !== null) $("in_code").value = "";
});
$("btn_code_cancel").addEventListener("click", () =>
  act(api.state.device.pending === "registration_waiting_code" ? "register/cancel" : "device-add/cancel"));
$("btn_pairing_ok").addEventListener("click", () => act("device-add/confirm"));
$("btn_pairing_no").addEventListener("click", () => act("device-add/cancel"));

// --- lide a konverzace ---

let tabs = [];
let current = null;          // conversation_id otevrene konverzace
let loadedRevision = -1;
let loadedConversation = null;
let messages = [];

try { tabs = JSON.parse(sessionStorage.getItem(TABS_KEY) || "[]"); } catch (error) { tabs = []; }
function saveTabs() { sessionStorage.setItem(TABS_KEY, JSON.stringify(tabs)); }

// Lide ze snimku: ja (Poznamky) a lide z konverzaci contact (az budou kontakty).
function peopleOf(state) {
  const others = state.devices.filter((device) => !device.this_device && device.chat);
  const online = others.filter((device) => device.online).length;
  const notes = state.conversations.find((item) => item.conversation_id === state.notes_id) || {};
  const people = [{
    id: state.notes_id, me: true, name: t("me.notes"), initials: initials(state.device.name),
    state: online > 0 || state.device.connected ? state.chat.state : "off",
    sub: others.length ? t("me.devices_online", { n: online, m: others.length }) : t("me.no_devices"),
    headSub: t("conv.notes_sub", { n: online }), unread: notes.unread || 0, devices: state.devices,
  }];
  for (const item of state.conversations) {
    if (item.kind !== "contact") continue;
    const name = item.title || item.peer_user_id;
    people.push({ id: item.conversation_id, me: false, name, initials: initials(name), state: "off", sub: "", headSub: "",
      unread: item.unread || 0, archived: item.archived, devices: [] });
  }
  return people;
}

function openConversation(id) {
  if (!id) return;
  if (!tabs.includes(id)) tabs.push(id);
  current = id;
  saveTabs();
  document.body.classList.add("open");
  render();
  $("text").focus();
}
function closeTab(id) {
  tabs = tabs.filter((item) => item !== id);
  if (current === id) current = tabs[tabs.length - 1] || null;
  saveTabs();
  render();
}

function renderPeople(state, people) {
  const filter = $("search").value.trim().toLowerCase();
  const list = $("people");
  list.replaceChildren();
  for (const person of people) {
    if (filter && !person.name.toLowerCase().includes(filter)) continue;
    const row = el("button", "person" + (person.id === current ? " sel" : ""));
    row.type = "button";
    row.setAttribute("role", "listitem");
    const avatar = el("div", "av", person.me ? "✎" : person.initials);
    avatar.append(el("i", person.state));
    const text = el("div");
    const name = el("b");
    name.append(bdi(person.name));
    text.append(name, el("small", "", person.sub));
    row.append(avatar, text);
    if (person.unread) row.append(el("span", "r badge", String(person.unread)));
    row.addEventListener("click", () => openConversation(person.id));
    list.append(row);
  }
}

function renderRequests(state) {
  const box = $("requests");
  box.replaceChildren();
  for (const request of state.requests) {
    const card = el("div", "request");
    const title = el("b");
    // Jmeno noveho zarizeni je cizi text: vlastni prvek <bdi>, ne kus vety (smer textu ho neprevrati).
    const parts = t("request.title", { class: t("class." + request.class) }).split("{name}");
    parts.forEach((part, index) => {
      if (index > 0) title.append(bdi(request.device_name));
      title.append(document.createTextNode(part));
    });
    card.append(title, el("small", "hint", request.client_address));
    if (request.replaces) card.append(el("small", "problem", t("request.replaces")));
    card.append(el("small", "hint", t("request.code")), el("div", "code", request.pairing_code));
    const buttons = el("div", "btns");
    const yes = el("button", "btn primary", t("request.approve"));
    const no = el("button", "btn ghost", t("request.reject"));
    yes.type = no.type = "button";
    yes.addEventListener("click", () => act("approve", { pairing_id: request.pairing_id }));
    no.addEventListener("click", () => act("reject", { pairing_id: request.pairing_id }));
    buttons.append(yes, no);
    card.append(buttons);
    box.append(card);
  }
}

function renderTabs(people) {
  const box = $("tabs");
  box.replaceChildren();
  tabs = tabs.filter((id) => people.some((person) => person.id === id));
  if (current && !tabs.includes(current)) current = tabs[0] || null;
  for (const id of tabs) {
    const person = people.find((item) => item.id === id);
    const tab = el("button", "tab" + (id === current ? " sel" : ""));
    tab.type = "button";
    tab.setAttribute("role", "tab");
    tab.append(el("i", "dot " + person.state), bdi(person.name));
    if (person.unread && id !== current) tab.append(el("span", "badge", String(person.unread)));
    const close = el("span", "x", "×");
    close.addEventListener("click", (event) => { event.stopPropagation(); closeTab(id); });
    tab.append(close);
    tab.addEventListener("click", () => openConversation(id));
    box.append(tab);
  }
}

function deviceName(state, id) {
  const device = state.devices.find((item) => item.device_id === id);
  return device ? device.name : id.slice(0, 12);
}

function renderMessages(state) {
  const box = $("msgs");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  box.replaceChildren();
  let lastDay = "";
  for (const message of messages) {
    const day = dayOf(message.sent_at_ms);
    if (day !== lastDay) { box.append(el("span", "day", day)); lastDay = day; }
    const bubble = el("div", "m" + (message.own ? " out" : ""));
    if (!message.own) {
      const who = el("span", "who");
      who.append(bdi(deviceName(state, message.origin_device_id)));
      bubble.append(who);
    }
    bubble.append(bdi(message.text));
    let meta = clock(message.sent_at_ms);
    if (message.own) {
      const delivered = (message.delivered_to || []).length;
      const recipients = message.recipients || 0;
      if (recipients === 0) meta += " · " + t("msg.saved");
      else if (delivered >= recipients) meta += " ✓✓";
      else if (delivered > 0) meta += " ✓ " + t("msg.delivered_part", { n: delivered, m: recipients });
      else { meta += " · " + t("msg.waiting"); bubble.classList.add("pend"); }
    }
    bubble.append(el("span", "meta", meta));
    box.append(bubble);
  }
  if (atBottom || loadedConversation !== current) box.scrollTop = box.scrollHeight;
}

let loading = false;
async function loadHistory(state) {
  const id = current;
  const revision = state.revision;
  loading = true;
  let data = null;
  try { data = await act("chat/history", { conversation_id: id, limit: 300 }); } finally { loading = false; }
  if (!data) { loadedConversation = id; loadedRevision = revision; return; }
  if (id !== current) { render(); return; }
  messages = data.messages || [];
  renderMessages(api.state);
  loadedConversation = id;
  loadedRevision = revision;
  const info = api.state.conversations.find((item) => item.conversation_id === id);
  if (info && info.unread && document.visibilityState === "visible") act("chat/read", { conversation_id: id });
  if (api.state.revision !== revision) render();
}

function renderConversation(state, people) {
  const person = people.find((item) => item.id === current);
  $("empty").hidden = !!person;
  $("head").hidden = $("msgs").hidden = $("compose").hidden = !person;
  if (!person) { $("typing").textContent = ""; document.body.classList.remove("open"); return; }
  $("head_dot").className = "dot " + person.state;
  $("head_name").replaceChildren(bdi(person.name));
  $("head_sub").textContent = person.headSub;
  const typing = state.typing.filter((item) => item.conversation_id === current);
  $("typing").textContent = typing.length ? t("conv.typing", { name: deviceName(state, typing[0].device_id) }) : "";
  $("text").disabled = !state.chat.enabled;
  $("text").placeholder = state.chat.enabled ? t("conv.compose") : t("msg.chat_off");
  if (!loading && (loadedConversation !== current || loadedRevision !== state.revision)) loadHistory(state);
}

function render() {
  const state = api.state;
  if (!state) return;
  $("gate").hidden = true;
  const saved = localStorage.getItem(LANGUAGE_KEY);
  const wanted = saved || state.device.language || (navigator.language || "").slice(0, 2);
  if ((wanted === "cs" || wanted === "en") && wanted !== language) { language = wanted; translatePage(); }
  if (state.device.registration !== "registered") { renderSetup(state); return; }
  $("setup").hidden = true;
  $("app").hidden = false;
  const device = state.device;
  $("me_av").firstChild.textContent = initials(device.name);
  $("me_dot").className = device.connected ? state.chat.state : "";
  $("me_name").replaceChildren(bdi(device.name));
  $("me_link").textContent = problem || state.problem || t("link." + device.link);
  if (document.activeElement !== $("presence")) $("presence").value = state.chat.state;
  if (document.activeElement !== $("note")) $("note").value = state.chat.note || "";
  const people = peopleOf(state);
  if (!current && tabs.length) current = tabs[0];
  renderRequests(state);
  renderPeople(state, people);
  renderTabs(people);
  renderConversation(state, people);
  if (!$("overlay").hidden && panelRender) panelRender();
}

// --- psani ---

let typingSent = 0;
$("text").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    $("compose").requestSubmit();
  }
});
$("text").addEventListener("input", () => {
  if (!current || Date.now() - typingSent < 3000 || !$("text").value) return;
  typingSent = Date.now();
  act("chat/typing", { conversation_id: current, active: true });
});
$("compose").addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = $("text").value;
  if (!current || !text.trim()) return;
  if (await act("chat/send", { conversation_id: current, text }) !== null) {
    $("text").value = "";
    typingSent = 0;
  }
});
$("presence").addEventListener("change", () => act("chat/presence", { state: $("presence").value, note: $("note").value }));
$("note").addEventListener("change", () => act("chat/presence", { state: $("presence").value, note: $("note").value }));
$("search").addEventListener("input", render);
$("btn_back").addEventListener("click", () => { document.body.classList.remove("open"); });

// --- panely ---

let panelRender = null;
function openPanel(renderBody) {
  panelRender = renderBody;
  $("overlay").hidden = false;
  renderBody();
}
$("btn_panel_close").addEventListener("click", () => { $("overlay").hidden = true; panelRender = null; });

$("btn_add").addEventListener("click", () => openPanel(() => {
  $("panel_title").textContent = t("add.title");
  $("panel_body").replaceChildren(el("p", "", t("add.text")));
}));

$("btn_details").addEventListener("click", () => openPanel(() => {
  const state = api.state;
  const person = peopleOf(state).find((item) => item.id === current);
  if (!person) return;
  if (person.me) $("panel_title").textContent = t("details.mine");
  else $("panel_title").replaceChildren(document.createTextNode(t("details.title", { name: "" })), bdi(person.name));
  const rows = el("div", "rows");
  for (const device of person.devices) {
    const row = el("div", "row");
    row.append(el("i", "dot " + (device.online ? (device.state && device.state !== "unknown" ? device.state : "available") : "")));
    const text = el("div", "grow");
    const name = el("b");
    name.append(bdi(device.name));
    text.append(name);
    const parts = [t("class." + device.class), device.this_device ? t("details.this") : t(device.online ? "details.online" : "details.offline"),
      device.chat ? t("details.app_chat") : t("details.app_other")];
    if (device.pending) parts.push(t("details.pending", { n: device.pending }));
    text.append(el("small", "", parts.join(" · ")));
    if (device.note) { const note = el("small"); note.append(bdi(device.note)); text.append(note); }
    text.append(el("small", "mono", device.device_id.slice(0, 16)));
    row.append(text);
    rows.append(row);
  }
  $("panel_body").replaceChildren(rows);
}));

$("btn_settings").addEventListener("click", () => openPanel(() => {
  const state = api.state;
  $("panel_title").textContent = t("settings.title");
  const body = [];
  const chat = el("label");
  const chatBox = el("input");
  chatBox.type = "checkbox";
  chatBox.checked = state.chat.enabled;
  chatBox.addEventListener("change", () => act("chat/enable", { on: chatBox.checked }));
  chat.append(chatBox, document.createTextNode(t("settings.chat")));
  const hidden = el("label");
  const hiddenBox = el("input");
  hiddenBox.type = "checkbox";
  hiddenBox.checked = state.chat.visibility === "hidden";
  hiddenBox.disabled = !state.chat.store_open;
  hiddenBox.addEventListener("change", () => act("chat/visibility", { visibility: hiddenBox.checked ? "hidden" : "devices" }));
  hidden.append(hiddenBox, document.createTextNode(t("settings.hidden")));
  const lang = el("label");
  const select = el("select");
  for (const [value, label] of [["en", "English"], ["cs", "Čeština"]]) {
    const option = el("option", "", label);
    option.value = value;
    select.append(option);
  }
  select.value = language;
  select.addEventListener("change", () => {
    localStorage.setItem(LANGUAGE_KEY, select.value);
    language = select.value;
    act("settings", { language: select.value });   // i do profilu (prikazova radka a dalsi okno)
    translatePage();
    render();
  });
  lang.append(document.createTextNode(t("settings.language")), select);
  body.push(chat, hidden, lang);
  body.push(el("h3", "", t("settings.device")), el("p", "mono", state.device.name + "\n" + state.device.device_id));
  body.push(el("h3", "", t("settings.account")), el("p", "mono", state.device.user_id + " · " + state.device.relay));
  if (state.device.safety_code) body.push(el("p", "hint", t("settings.fingerprint")), el("p", "mono", state.device.safety_code));
  body.push(el("p", "hint", t("settings.profile_note")));
  $("panel_body").replaceChildren(...body);
}));

// --- start ---

(function start() {
  const match = /(?:^|[#&])token=([A-Za-z0-9_-]{16,256})/.exec(location.hash);
  if (match) {
    sessionStorage.setItem(TOKEN_KEY, match[1]);
    history.replaceState(null, "", location.pathname);
  }
  api.token = sessionStorage.getItem(TOKEN_KEY) || "";
  const saved = localStorage.getItem(LANGUAGE_KEY);
  language = saved === "cs" || saved === "en" ? saved : ((navigator.language || "").startsWith("cs") ? "cs" : "en");
  translatePage();
  if (!api.token) { gate("gate.missing_token"); return; }
  document.addEventListener("visibilitychange", () => { if (api.state) { loadedRevision = -1; render(); } });
  api.stream();
})();
