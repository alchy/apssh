"use strict";
// ---------------------------------------------------------------------------------------------
// Webove rozhrani sluzby apssh. Rozlozeni a texty podle docs/gui/apssh-gui.html.
// backend - jedine misto, odkud stranka bere data a kam posila akce (jako v navrhu). Zde HTTP API
// mistni sluzby: snimek stavu z proudu /api/events, akce POST /api/<akce>. Nativni okno muze
// dodat jiny objekt se stejnym tvarem (state, subscribe, call).
// Vse, co prijde ze site (jmena zarizeni, adresy, texty chyb), jde do stranky jen jako text.
// ---------------------------------------------------------------------------------------------

const TOKEN_KEY = "apssh_token";

const backend = {
  state: null,
  online: false,
  listeners: [],
  token: "",

  subscribe(listener) { this.listeners.push(listener); },
  emit() { for (const listener of this.listeners) listener(this.state); },

  headers(json) {
    const headers = { "Authorization": "Bearer " + this.token };
    if (json) headers["Content-Type"] = "application/json";
    return headers;
  },

  // Akce: vrati novy snimek stavu, chyba = vyjimka s ceskym textem od sluzby.
  async call(name, body = {}) {
    let response;
    try {
      response = await fetch("/api/" + name, { method: "POST", headers: this.headers(true), body: JSON.stringify(body),
                                               cache: "no-store", credentials: "omit" });
    } catch (error) {
      throw new Error("Služba neodpovídá.");
    }
    const data = await response.json().catch(() => ({}));
    if (response.status === 401) gate("Token sezení nesouhlasí (služba se mezitím restartovala?). Otevři nový odkaz z výpisu služby.");
    if (!response.ok) throw new Error(data.error || ("Chyba " + response.status));
    this.state = data;
    this.emit();
    return data;
  },

  // Prikaz na jinem zarizeni: vraci vysledek prikazu (ne snimek stavu). Heslo (smi chybet) jde jen
  // v tele tohoto jednoho pozadavku; nikam se neuklada a v chybe se nevraci.
  async exec(device_id, command, password) {
    const body = { device_id, command };
    if (password) body.password = password;
    let response;
    try {
      response = await fetch("/api/exec", { method: "POST", headers: this.headers(true), body: JSON.stringify(body),
                                            cache: "no-store", credentials: "omit" });
    } catch (error) {
      throw new Error("Služba neodpovídá.");
    } finally {
      body.password = undefined;
    }
    const data = await response.json().catch(() => ({}));
    if (response.status === 401) gate("Token sezení nesouhlasí (služba se mezitím restartovala?). Otevři nový odkaz z výpisu služby.");
    if (!response.ok) throw new Error(data.error || ("Chyba " + response.status));
    return data;
  },

  // Proud udalosti (text/event-stream pres fetch, aby token sel hlavickou, ne v adrese).
  async stream() {
    for (;;) {
      try {
        const response = await fetch("/api/events", { headers: this.headers(false), cache: "no-store", credentials: "omit" });
        if (response.status === 401) {
          gate("Token sezení nesouhlasí (služba se mezitím restartovala?). Otevři nový odkaz z výpisu služby.");
          return;
        }
        if (!response.ok || !response.body) throw new Error("stream");
        this.online = true;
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
            if (data) { this.state = JSON.parse(data); this.emit(); }
          }
        }
      } catch (error) {
        // spojeni se sluzbou spadlo - zkusi se znovu
      }
      this.online = false;
      this.emit();
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  },

  start() {
    const match = location.hash.match(/token=([A-Za-z0-9_-]+)/);
    const view = location.hash.match(/view=([a-z]+)/);           // odkaz rovnou na cast (#view=service)
    if (view && views.some((entry) => entry.id === view[1])) current_view = view[1];
    if (match) {
      sessionStorage.setItem(TOKEN_KEY, match[1]);
      history.replaceState(null, "", location.pathname);       // token zmizi z adresy
    }
    this.token = sessionStorage.getItem(TOKEN_KEY) || "";
    if (!this.token) {
      gate("Chybí token sezení. Otevři odkaz, který služba apssh vypsala při startu (končí #token=…).");
      return false;
    }
    this.stream();
    return true;
  }
};

// --- pomocne ---

const views = [
  { id: "devices",  title: "Zařízení",  roles: ["client", "both", "server"] },
  { id: "sessions", title: "Spojení",   roles: ["client", "both"], count: () => outgoing_sessions().length },
  { id: "files",    title: "Soubory",   roles: ["client", "both"] },
  { id: "tunnels",  title: "Tunely",    roles: ["client", "both"] },
  { id: "incoming", title: "Příchozí",  roles: ["server", "both"], count: () => S().pending_incoming.length + incoming_sessions().length },
  { separator: true },
  { id: "service",  title: "Služba",    roles: ["client", "both", "server"] },
  { id: "settings", title: "Nastavení", roles: ["client", "both", "server"] }
];

const $ = (id) => document.getElementById(id);
const element = (tag, properties = {}, children = []) => {
  const node = Object.assign(document.createElement(tag), properties);
  for (const child of [].concat(children)) node.append(child);
  return node;
};
const S = () => backend.state;
const SOON = "zatím není";
let current_view = "devices";
let local_error = "";
let account_mode = "register";
let account_phase_shown = "";
let service_form_dirty = false;
let rename_target = null;
let confirm_action = null;
const dismissed_requests = new Set();
const incoming_deadlines = new Map();

function gate(text) {
  sessionStorage.removeItem(TOKEN_KEY);
  $("gate_text").textContent = text;
  $("gate").hidden = false;
  $("app").hidden = true;
}

function groups(hex, per_line = 4) {
  const parts = (hex || "").toUpperCase().match(/.{1,4}/g) || [];
  const lines = [];
  for (let index = 0; index < parts.length; index += per_line) lines.push(parts.slice(index, index + per_line).join(" "));
  return lines.join("\n");
}
const short_id = (hex) => (hex || "").slice(0, 8).toUpperCase();
const app_label = (application) => application === S().test_application ? "zkouška spojení (ozvěna)"
  : (application === S().access_application ? "příkazy (SSH)" : application);
const EXEC_SHOWN_MAX = 256 * 1024;     // znaku z kazdeho proudu ve vystupu (sluzba uz posila nejvys 256 KiB)
let exec_target = null;
const outgoing_sessions = () => S().sessions.filter((session) => !session.incoming);
const incoming_sessions = () => S().sessions.filter((session) => session.incoming);
const role = () => S().status.settings.role;

function time_text(ms) {
  if (!ms) return "";
  const date = new Date(ms > 1e12 ? ms : Date.now());
  return date.toLocaleTimeString("cs-CZ", { hour: "2-digit", minute: "2-digit" });
}
function bytes_text(count) {
  if (count >= 1 << 20) return (count / (1 << 20)).toFixed(1).replace(".", ",") + " MiB";
  if (count >= 1024) return (count / 1024).toFixed(1).replace(".", ",") + " KiB";
  return count + " B";
}
const number = (value, digits) => Number(value).toFixed(digits).replace(".", ",");

async function act(name, body) {
  try {
    local_error = "";
    return await backend.call(name, body);
  } catch (error) {
    local_error = error.message;
    render();
    return null;
  }
}

// --- vykresleni ---

function show(view_id) {
  current_view = view_id;
  render_nav();
  for (const view of views) if (view.id) $("view_" + view.id).hidden = view.id !== current_view;
}

function render_nav() {
  const visible = views.filter((view) => view.separator || view.roles.includes(role()));
  if (!visible.some((view) => view.id === current_view)) current_view = "devices";
  const nav = $("nav");
  nav.replaceChildren();
  for (const view of visible) {
    if (view.separator) { nav.append(element("div", { className: "sep" })); continue; }
    const button = element("button", { type: "button" }, element("span", { textContent: view.title }));
    const count = view.count ? view.count() : 0;
    if (count) button.append(element("span", { className: "count", textContent: String(count) }));
    if (view.id === current_view) button.setAttribute("aria-current", "page");
    button.addEventListener("click", () => show(view.id));
    nav.append(button);
  }
}

function render_header() {
  const status = S().status;
  const settings = status.settings;
  let dot = "bad", text;
  if (!backend.online) text = "služba apssh neodpovídá";
  else if (status.connected) { dot = "ok"; text = "připojeno k " + settings.relay; }
  else if (status.started) { dot = "warn"; text = "připojuji se k " + settings.relay + (status.attempt > 1 ? " (pokus " + status.attempt + ")" : ""); }
  else text = settings.relay ? "odpojeno od " + settings.relay : "relay není nastaven";
  $("relay_dot").className = "dot " + dot;
  $("relay_text").textContent = text + (settings.realm ? " · " + settings.realm : "");
  const account = { registered: "účet " + short_id(status.user_id.replace(/^u_/, "")), unregistered: "bez účtu", lost: "účet ztracen" };
  $("account_text").textContent = (account[status.registration] || status.registration) + " · " + settings.name;
}

function render_banner() {
  const failure = S().failure;
  const text = local_error || (failure && !$("account_dialog").open ? failure.operation + ": " + failure.text : "");
  $("banner").hidden = !text;
  $("banner_text").textContent = text;
}

function render_requests() {
  const requests = S().pending_requests;
  $("requests").replaceChildren(...requests.map((request) => {
    const open = element("button", { className: "btn primary", type: "button", textContent: "Porovnat kód…" });
    open.addEventListener("click", () => { dismissed_requests.delete(request.pairing_id); open_pairing(request); });
    return element("div", { className: "banner info" }, [
      element("span", { textContent: "Zařízení „" + request.device_name + "“ žádá o přidání do účtu." }),
      element("span", { className: "spacer" }), open]);
  }));
  const next = requests.find((request) => !dismissed_requests.has(request.pairing_id));
  const dialog = $("pairing_dialog");
  if (dialog.open && !requests.some((request) => request.pairing_id === dialog.dataset.pairing)) dialog.close();
  if (next && !dialog.open && !$("account_dialog").open) open_pairing(next);
}

function open_pairing(request) {
  const dialog = $("pairing_dialog");
  dialog.dataset.pairing = request.pairing_id;
  $("pairing_name").textContent = request.device_name;
  const code = request.pairing_code_display || groups(request.pairing_code);
  $("pairing_code").replaceChildren(...code.split(/\s+/).filter(Boolean).map((group) => element("span", { textContent: group })));
  $("pairing_meta").textContent = "Druh: " + (request.device_class === "phone" ? "telefon" : "počítač") +
    (request.client_address ? " · adresa podle relay (neověřeno): " + request.client_address : "") +
    (request.replaces_device_id ? " · nahradí zařízení " + short_id(request.replaces_device_id) : "");
  if (!dialog.open) dialog.showModal();
}

function render_onboarding() {
  const status = S().status;
  const box = $("onboarding");
  const pending = status.pending !== "none";
  box.hidden = status.registration === "registered" && !pending;
  if (box.hidden) return;
  const relay = !!status.settings.relay;
  if (pending) {
    $("onboarding_title").textContent = status.pending.startsWith("registration") ? "Registrace probíhá" : "Přidání k účtu probíhá";
    $("onboarding_text").textContent = "Pokračuj v okně registrace / přidání.";
  } else if (status.registration === "lost") {
    $("onboarding_title").textContent = "Účet ztracen";
    $("onboarding_text").textContent = "Relay toto zařízení v účtu nezná (bylo odvoláno, nebo byl účet založen znovu). " +
      "V části Služba smaž účet z profilu a zařízení přidej znovu.";
  } else {
    $("onboarding_title").textContent = "Toto zařízení zatím není v žádném účtu";
    $("onboarding_text").textContent = relay
      ? "První zařízení účet založí (e-mail + kód z autentikátoru). Další zařízení se k účtu přidá a počítač z účtu ho schválí."
      : "Nejdřív v části Služba nastav relay.";
  }
  $("onboarding_register").hidden = !relay || pending || status.registration !== "unregistered";
  $("onboarding_add").hidden = !relay || pending || status.registration !== "unregistered";
  $("onboarding_service").hidden = relay && !pending && status.registration !== "lost";
  $("onboarding_service").textContent = pending ? "Pokračovat…" : (relay ? "Otevřít Službu" : "Nastavit relay…");
}

function test_line(test) {
  if (!test) return null;
  const texts = {
    connecting: ["", "Spojuji…"],
    waiting_peer: ["", "Čekám, až druhá strana relaci přijme (do 30 s)…"],
    measuring: ["", "Měřím ozvěnu a rychlost…"],
    failed: ["bad", "Nepovedlo se: " + (test.error || "")]
  };
  if (test.phase === "done") {
    let text = "Spojení ověřeno: sestavení " + number(test.setup_s, 2) + " s · ozvěna " + number(test.rtt_ms, 1) + " ms";
    if (test.bytes) text += " · " + bytes_text(test.bytes) + " tam i zpět za " + number(test.seconds, 2) + " s" +
      (test.mib_s ? " (" + number(test.mib_s, 2) + " MiB/s každým směrem)" : "");
    return element("div", { className: "test ok", textContent: text });
  }
  const [kind, text] = texts[test.phase] || ["", test.phase];
  return element("div", { className: "test " + kind, textContent: text, role: "status" });
}

function render_devices() {
  const status = S().status;
  const can_connect = role() !== "server" && status.connected;
  const registered = status.registration === "registered";
  $("add_device_button").disabled = !registered;
  const devices = [...S().devices].sort((a, b) => (b.this_device - a.this_device) || a.name.localeCompare(b.name, "cs"));
  $("device_cards").replaceChildren(...devices.map((device) => {
    const info = device.device_info || {};
    const me = device.this_device;
    const online = me ? status.connected : (device.status_known && device.online);
    const reachable = online && !me && info.role !== "client" && device.device_class === "computer";
    const top = element("div", { className: "top" }, [
      element("span", { className: "dot " + (online ? "ok" : ""), title: online ? "online" : "offline" }),
      element("h3", { textContent: device.name }),
      me ? element("span", { className: "tag me", textContent: "toto zařízení" })
         : element("span", { className: "tag", textContent: device.status_known ? (online ? "online" : "offline") : "stav neznámý" })
    ]);
    const list = element("dl");
    const row = (term, value, unverified) => {
      if (!value) return;
      const dd = element("dd", { textContent: value });
      if (unverified) dd.append(" ", element("span", { className: "unverified", textContent: "neověřeno" }));
      list.append(element("dt", { textContent: term }), dd);
    };
    row("Účet", info.os_account, !me);
    row("Systém", info.os_version, !me);
    row("apssh", info.apssh_version, !me);
    row("Role", { client: "jen se připojuje", server: "jen přijímá", both: "obojí" }[info.role], !me);
    row("Poslední adresy", (device.recent_addresses || []).map((entry) => entry.address).join(", "), true);
    row("Druh", device.device_class === "phone" ? "telefon" : "počítač");
    row("V účtu od", device.added_at ? new Date(device.added_at * 1000).toLocaleDateString("cs-CZ") : "");
    row("Otisk", short_id(device.device_id));
    const remote = S().remote[device.device_id] || {};
    if (!me && S().access.available && reachable)
      row("Povolení", remote.granted ? "heslo už zadáno" : (remote.granted === false ? "příkaz se zeptá na heslo" : ""));
    const actions = element("div", { className: "actions" });
    if (!me && device.device_class === "computer") {
      const available = S().access.available;
      const exec = element("button", { className: "btn", type: "button", textContent: remote.running ? "Příkaz běží…" : "Spustit příkaz…",
                                       disabled: !available || !(reachable && can_connect),
                                       title: available ? "Jeden příkaz v shellu účtu na tomto zařízení (SSH uvnitř relace)."
                                                        : "Knihovna apssh je sestavená bez SSH – příkazy na jiném zařízení nejdou." });
      exec.addEventListener("click", () => open_exec(device));
      const test = S().tests[device.device_id];
      const running = test && ["connecting", "waiting_peer", "measuring"].includes(test.phase);
      const check = element("button", { className: "btn primary", type: "button", textContent: running ? "Ověřuji…" : "Ověřit spojení",
                                        disabled: !(reachable && can_connect) || running,
                                        title: "Šifrovaná relace s ozvěnou: doba odezvy a rychlost. Druhá strana ji musí přijmout." });
      check.addEventListener("click", () => act("devices/test", { device_id: device.device_id, size: 1 << 20 }));
      actions.append(check, exec);
      for (const label of ["Terminál", "Soubory", "Obrazovka"])
        actions.append(element("button", { className: "btn", type: "button", textContent: label, disabled: true, title: label + " – " + SOON }));
    }
    if (registered) {
      const rename = element("button", { className: "btn", type: "button", textContent: "Přejmenovat…", disabled: !status.connected });
      rename.addEventListener("click", () => open_rename(device));
      actions.append(rename);
      if (!me) {
        const revoke = element("button", { className: "btn danger", type: "button", textContent: "Odvolat…", disabled: !status.connected });
        revoke.addEventListener("click", () => ask("Odvolat zařízení " + device.name + "?",
          "Zařízení vypadne z účtu a jeho spojení skončí. Vrátit to nejde – zařízení by se muselo přidat znovu. " +
          "Odvolaný počítač dál zná klíč účtu; po odvolání ukradeného počítače je na místě nový účet.",
          "Odvolat", () => act("devices/revoke", { device_id: device.device_id })));
        actions.append(revoke);
      }
    }
    const result = test_line(S().tests[device.device_id]);
    const notes = result ? [result] : [];
    if (!me && device.device_class === "computer" && !S().access.available)
      notes.push(element("div", { className: "test", textContent: "Příkazy na jiném zařízení nejdou: knihovna apssh je sestavená bez SSH." }));
    return element("article", { className: "card" }, [top, list, actions].concat(notes));
  }));
  if ($("exec_dialog").open && exec_target) {
    const fresh = S().devices.find((device) => device.device_id === exec_target.device_id);
    if (fresh) exec_target = fresh;
    render_exec_buttons();
  }
}

function render_sessions() {
  const sessions = outgoing_sessions();
  $("sessions_empty").hidden = sessions.length > 0;
  $("sessions_table").hidden = sessions.length === 0;
  $("session_rows").replaceChildren(...sessions.map((session) => session_row(session, [
    element("td", { textContent: session.peer_name }), element("td", { textContent: app_label(session.application) }),
    element("td", { textContent: "odchozí" }),
    element("td", { className: "num", textContent: bytes_text(session.bytes_sent) + " / " + bytes_text(session.bytes_received) }),
    element("td", { className: "num", textContent: time_text(session.opened_at_ms) })])));
}

function session_row(session, cells) {
  // Relace prikazu (SSH) drzi knihovna; ukonci je odebrani povoleni nebo konec prikazu.
  if (!session.closable) return element("tr", {}, cells.concat([element("td", {})]));
  const close = element("button", { className: "btn danger", type: "button", textContent: "Odpojit" });
  close.addEventListener("click", () => act("sessions/close", { session_id: session.session_id }));
  return element("tr", {}, cells.concat([element("td", {}, close)]));
}

function render_grants() {
  const access = S().access;
  const grants = access.grants || [];
  let text = "";
  if (!access.available) text = "Knihovna apssh je sestavená bez SSH – příkazy z jiných zařízení tato služba nepřijímá.";
  else if (access.error) text = "Služba příkazů se neotevřela: " + access.error;
  else text = (access.allow_exec ? "Spouštění příkazů z mých zařízení je zapnuté (vypneš ho v části Služba)."
                                 : "Spouštění příkazů z mých zařízení je vypnuté – zapíná se v části Služba.") +
              (access.connections ? " Právě běží příkazů: " + access.connections + "." : "");
  $("grants_state").textContent = text;
  $("grant_rows").replaceChildren(...(grants.length ? grants.map((grant) => {
    const remove = element("button", { className: "btn danger", type: "button", textContent: "Odebrat povolení" });
    const name = grant.name || short_id(grant.device_id);
    remove.addEventListener("click", () => ask("Odebrat povolení zařízení " + name + "?",
      "Běžící příkazy zařízení skončí a příští příkaz bude chtít heslo tohoto účtu znovu.",
      "Odebrat", () => act("access/revoke", { device_id: grant.device_id })));
    return element("tr", {}, [element("td", { textContent: name }),
      element("td", { className: "num", textContent: time_text(grant.granted_at_ms) }), element("td", {}, remove)]);
  }) : [element("tr", {}, element("td", { colSpan: 3, textContent: "Žádné zařízení nemá povolení." }))]));
}

function render_incoming() {
  const now = Date.now();
  const pending = S().pending_incoming;
  for (const entry of pending) if (!incoming_deadlines.has(entry.session_id)) incoming_deadlines.set(entry.session_id, now + entry.remaining_s * 1000);
  for (const key of [...incoming_deadlines.keys()]) if (!pending.some((entry) => entry.session_id === key)) incoming_deadlines.delete(key);
  const rows = pending.map((entry) => {
    const accept = element("button", { className: "btn primary", type: "button", textContent: "Přijmout", disabled: !entry.supported,
                                       title: entry.supported ? "" : "Aplikace " + entry.application + " – " + SOON });
    accept.addEventListener("click", () => act("incoming/accept", { session_id: entry.session_id }));
    const reject = element("button", { className: "btn danger", type: "button", textContent: "Odmítnout" });
    reject.addEventListener("click", () => act("incoming/reject", { session_id: entry.session_id }));
    const left = Math.max(0, Math.round((incoming_deadlines.get(entry.session_id) - now) / 1000));
    return element("tr", {}, [
      element("td", { textContent: entry.from_device_name }), element("td", { textContent: app_label(entry.application) }),
      element("td", { className: "num", textContent: left + " s" }),
      element("td", {}, element("div", { className: "actions" }, [accept, reject]))]);
  });
  $("incoming_rows").replaceChildren(...(rows.length ? rows
    : [element("tr", {}, element("td", { colSpan: 4, textContent: "Žádná žádost nečeká." }))]));
  const connected = incoming_sessions().map((session) => session_row(session, [
    element("td", { textContent: session.peer_name }), element("td", { textContent: app_label(session.application) }),
    element("td", { className: "num", textContent: time_text(session.opened_at_ms) }),
    element("td", { className: "path-relay", textContent: "relay" })]));
  $("connected_rows").replaceChildren(...(connected.length ? connected
    : [element("tr", {}, element("td", { colSpan: 5, textContent: "Nikdo není připojen." }))]));
  render_grants();
}

function render_access() {
  const access = S().access;
  const box = $("access_allow");
  box.disabled = !access.available || !!access.error || role() === "client";
  box.checked = !!access.allow_exec;
  let hint, warn = false;
  if (!access.available) { hint = "Knihovna apssh je sestavená bez SSH – příkazy z jiných zařízení nejdou."; warn = true; }
  else if (access.error) { hint = "Služba příkazů se neotevřela: " + access.error; warn = true; }
  else if (role() === "client") hint = "Role „jen se připojuji“ spojení nepřijímá – změň roli výše.";
  else if (access.verifier_test_only) { hint = "POZOR: hesla ověřuje TESTOVACÍ ověřovač (služba běží v testovacím režimu)."; warn = true; }
  else hint = "Výchozí vypnuto; po restartu služby je zase vypnuto. Volající zařízení zadá heslo tohoto účtu jen při prvním příkazu.";
  $("access_hint").textContent = hint;
  $("access_hint").className = "hint" + (warn ? " warn" : "");
  $("access_account").textContent = access.account || "–";
  // knihovna hlasi windows_logon (hlavicka C API pise windows-logon) - bere se obojí
  const verifiers = { windows_logon: "Windows (heslo účtu)", "windows-logon": "Windows (heslo účtu)", pam: "PAM (heslo účtu)", none: "žádné – heslo nejde ověřit", test: "testovací ověřovač" };
  $("access_verifier").textContent = access.verifier
    ? (verifiers[access.verifier] || access.verifier) + (access.verifier_available === false ? " · nedostupné" : "") : "–";
  $("access_host_key").textContent = access.host_key_fingerprint || "–";
}

function render_service() {
  const status = S().status;
  const settings = status.settings;
  if (!service_form_dirty) {
    $("service_relay").value = settings.relay;
    $("service_realm").value = settings.realm;
    $("service_name").value = settings.name;
    for (const radio of document.querySelectorAll('input[name="role"]')) radio.checked = radio.value === settings.role;
  }
  const link = { open: "otevřené", connecting: "navazuje se", waiting: "čeká na další pokus", stopped: "zastavené" };
  $("service_link").textContent = (status.connected ? "připojeno" : (link[status.link] || status.link)) +
    (status.close_reason && status.close_reason !== "none" ? " · poslední konec: " + status.close_reason : "");
  $("connect_button").hidden = status.started;
  $("connect_button").disabled = !settings.relay;
  $("disconnect_relay_button").hidden = !status.started;
  $("service_pin").textContent = status.service_pin ? status.service_pin.fingerprint_display : "zatím nepřipnut (připne se při prvním spojení)";
  const registration = { registered: "registrováno", unregistered: "bez účtu", lost: "ztracen (odvoláno nebo účet založen znovu)" };
  $("service_account").textContent = (registration[status.registration] || status.registration) +
    (status.user_id ? " · " + status.user_id : "");
  $("service_safety").textContent = status.safety_code_display || "–";
  $("service_device").textContent = settings.name + " · " + (settings.device_class === "phone" ? "telefon" : "počítač");
  $("service_fingerprint").textContent = groups(status.device_id);
  $("service_key_store").textContent = status.key_store === "software" ? "soubor v profilu (bez čipu)" : status.key_store;
  $("service_list").textContent = status.registration === "unregistered" ? "–"
    : "verze " + status.device_list_version + " · " + status.device_count + " zařízení";
  const unregistered = status.registration === "unregistered";
  $("register_button").hidden = !unregistered;
  $("join_button").hidden = !unregistered;
  $("register_button").disabled = $("join_button").disabled = !status.connected || status.pending !== "none";
  $("reset_button").hidden = unregistered;
  $("forget_key_button").hidden = !(unregistered && status.service_pin);
  const log = $("service_log");
  const at_bottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 4;
  log.textContent = S().log.join("\n");
  if (at_bottom) log.scrollTop = log.scrollHeight;
  if (document.activeElement !== $("settings_log")) $("settings_log").value = settings["log.level"];
  $("settings_dir").textContent = status.directory;
  $("settings_version").textContent = "knihovna apssh " + status.version + " · služba " + S().app_version;
}

// --- registrace a pridani tohoto zarizeni (jedno okno, krok podle stavu fasady) ---

function account_phase() {
  const status = S().status;
  if (status.pending !== "none") return status.pending;
  const outcome = S().outcome;
  if (outcome && (outcome.kind === "registration" || outcome.kind === "device_add")) return "outcome";
  return account_mode === "register" ? "register_email" : "add_email";
}

function open_account(mode) {
  account_mode = mode;
  account_phase_shown = "";
  local_error = "";
  render_account();
  if (!$("account_dialog").open) $("account_dialog").showModal();
}

function account_button(text, kind, handler, submit) {
  const button = element("button", { className: "btn " + kind, type: submit ? "submit" : "button", textContent: text });
  if (handler) button.addEventListener("click", handler);
  return button;
}

function code_field(label) {
  return [element("label", { htmlFor: "account_code", textContent: label }),
          element("input", { type: "text", id: "account_code", className: "field", inputMode: "numeric", autocomplete: "one-time-code",
                             maxLength: 10, required: true, spellcheck: false })];
}

function render_account() {
  const dialog = $("account_dialog");
  const failure = S().failure;
  $("account_error").textContent = local_error || (failure ? failure.text : "");
  const phase = account_phase();
  if (phase === account_phase_shown) return;              // pole s rozepsanym textem se neprepisuji
  account_phase_shown = phase;
  const status = S().status;
  const body = $("account_body");
  const buttons = $("account_buttons");
  const hide = () => dialog.close();
  const cancel_registration = () => act("register/cancel");
  const discard = () => act("device-add/discard");
  let title = "", content = [], actions = [];
  switch (phase) {
    case "register_email":
      title = "Založit účet";
      content = [element("p", { textContent: "Toto zařízení bude první v novém účtu. Na e-mail přijde odkaz; pak zadáš kód z autentikátoru v telefonu." }),
                 element("label", { htmlFor: "account_email", textContent: "E-mail" }),
                 element("input", { type: "email", id: "account_email", className: "field", autocomplete: "email", required: true, maxLength: 254 })];
      actions = [account_button("Zrušit", "", hide), account_button("Odeslat e-mail", "primary", null, true)];
      break;
    case "add_email":
      title = "Přidat k existujícímu účtu";
      content = [element("p", { textContent: "Zadej e-mail účtu. Pak kód z autentikátoru a nakonec porovnáš párovací kód s počítačem, který je už v účtu a přidání schválí." }),
                 element("label", { htmlFor: "account_email", textContent: "E-mail účtu" }),
                 element("input", { type: "email", id: "account_email", className: "field", autocomplete: "email", required: true, maxLength: 254 })];
      actions = [account_button("Zrušit", "", hide), account_button("Odeslat žádost", "primary", null, true)];
      break;
    case "registration_waiting_email":
      title = "Založit účet – potvrď e-mail";
      content = [element("p", { textContent: "E-mail je odeslaný. Otevři odkaz v něm. Stránka relay ukáže kód – musí být stejný jako tento:" }),
                 element("div", { className: "big", textContent: S().registration_code || "…" }),
                 element("p", { className: "small", textContent: "Když se kód liší, odkaz neotvírej a registraci zruš." })];
      actions = [account_button("Zrušit registraci", "danger", cancel_registration), account_button("Skrýt", "", hide)];
      break;
    case "registration_waiting_code":
      title = "Založit účet – kód z autentikátoru";
      content = [element("p", { textContent: "E-mail je potvrzený. Zadej kód z autentikátoru v telefonu (při první registraci ho nastavíš podle stránky relay)." })]
        .concat(code_field("Kód z autentikátoru"));
      actions = [account_button("Zrušit registraci", "danger", cancel_registration), account_button("Potvrdit", "primary", null, true)];
      break;
    case "device_add_waiting_code":
      title = "Přidat k účtu – kód z autentikátoru";
      content = [element("p", { textContent: "Zadej kód z autentikátoru účtu." })].concat(code_field("Kód z autentikátoru"));
      actions = [account_button("Zrušit přidání", "danger", discard), account_button("Potvrdit", "primary", null, true)];
      break;
    case "device_add_waiting_pairing":
      title = "Přidat k účtu – párovací kód";
      content = [element("p", { textContent: "Počítač v účtu teď ukazuje párovací kód. Porovnej ho s tímto. Musí být úplně stejný." }),
                 element("div", { className: "code", ariaLabel: "Párovací kód" },
                   (status.pairing_code_display || groups(status.pairing_code)).split(/\s+/).filter(Boolean)
                     .map((group) => element("span", { textContent: group })))];
      actions = [account_button("Zrušit přidání", "danger", discard),
                 account_button("Kód souhlasí", "primary", () => act("device-add/confirm-pairing"))];
      break;
    case "device_add_waiting_approval":
    case "registration_waiting_account":
      title = "Přidat k účtu – čeká na schválení";
      content = [element("p", { textContent: "Na počítači v účtu zvol „Kód souhlasí – přidat“. Tady se pak účet sám dokončí." })];
      actions = [account_button("Zrušit přidání", "danger", discard), account_button("Skrýt", "", hide)];
      break;
    case "outcome": {
      const outcome = S().outcome;
      title = outcome.ok ? "Hotovo" : "Nedokončeno";
      content = [element("p", { textContent: outcome.text })];
      if (outcome.ok && status.safety_code_display)
        content.push(element("p", { textContent: "Otisk účtu (stejný na všech zařízeních účtu):" }),
                     element("div", { className: "mono fingerprint", textContent: status.safety_code_display }));
      actions = [account_button("Zavřít", "primary", () => { act("outcome/dismiss"); hide(); })];
      break;
    }
    default:
      title = "Probíhá";
      content = [element("p", { textContent: phase })];
      actions = [account_button("Skrýt", "", hide)];
  }
  $("account_title").textContent = title;
  body.replaceChildren(...content);
  buttons.replaceChildren(...actions);
  const first = body.querySelector("input");
  if (first && dialog.open) first.focus();
}

async function submit_account(event) {
  event.preventDefault();
  const phase = account_phase();
  const email = $("account_email");
  const code = $("account_code");
  if (phase === "register_email" && email) await act("register", { email: email.value });
  else if (phase === "add_email" && email) await act("device-add", { email: email.value });
  else if (phase === "registration_waiting_code" && code) { const value = code.value; code.value = ""; await act("register/code", { code: value }); }
  else if (phase === "device_add_waiting_code" && code) { const value = code.value; code.value = ""; await act("device-add/code", { code: value }); }
  render_account();
}

// --- dialogy ---

function open_rename(device) {
  rename_target = device;
  $("rename_title").textContent = "Přejmenovat " + device.name;
  $("rename_input").value = device.name;
  $("rename_dialog").showModal();
}

// --- prikaz na jinem zarizeni ---

let exec_busy = false;

function open_exec(device) {
  exec_target = device;
  $("exec_title").textContent = "Příkaz na zařízení " + device.name;
  $("exec_password").value = "";
  $("exec_password_box").hidden = true;
  $("exec_password_label").textContent = "Heslo účtu " + ((device.device_info || {}).os_account || "") + " na zařízení " + device.name;
  $("exec_status").textContent = "";
  $("exec_status").className = "small";
  $("exec_output").replaceChildren();
  $("exec_output").hidden = true;
  render_exec_buttons();
  $("exec_dialog").showModal();
  $("exec_command").focus();
}

function render_exec_buttons() {
  $("exec_run").disabled = exec_busy;
  $("exec_end_access").disabled = exec_busy;
  $("exec_run").textContent = exec_busy ? "Běží…" : "Spustit";
}

function exec_status(text, kind) {
  $("exec_status").textContent = text;
  $("exec_status").className = "small" + (kind ? " " + kind : "");
}

function clipped(text) {
  return text.length > EXEC_SHOWN_MAX ? text.slice(0, EXEC_SHOWN_MAX) : text;
}

function show_exec_result(command, result) {
  const output = $("exec_output");
  const parts = [element("span", { className: "meta", textContent: "$ " + clipped(command) + "\n" })];
  if (result.stdout) parts.push(element("span", { textContent: clipped(result.stdout) }));
  if (result.stdout_truncated) parts.push(element("span", { className: "meta", textContent: "\n… stdout zkrácen (víc než 256 KiB)\n" }));
  if (result.stderr) parts.push(element("span", { className: "stderr", textContent: clipped(result.stderr) }));
  if (result.stderr_truncated) parts.push(element("span", { className: "meta", textContent: "\n… stderr zkrácen (víc než 256 KiB)\n" }));
  const code = result.exit_status === null || result.exit_status === undefined ? "neznámý" : String(result.exit_status);
  const tail = (result.stdout || result.stderr) && !/\n$/.test(result.stderr || result.stdout) ? "\n" : "";
  parts.push(element("span", { className: "meta" + (result.exit_status === 0 ? " ok" : ""),
                               textContent: tail + "[návratový kód " + code + (result.exit_signal ? ", signál " + result.exit_signal : "") +
                                            (result.used_password ? " · heslo přijato, zařízení má povolení" : "") + "]" }));
  output.replaceChildren(...parts);
  output.hidden = false;
  output.scrollTop = output.scrollHeight;
}

async function submit_exec(event) {
  event.preventDefault();
  if (exec_busy || !exec_target) return;
  const command = $("exec_command").value;
  if (!command.trim()) return;
  // Heslo jen pro tento jeden pozadavek: pole se hned vyprazdni, hodnota se nikam neuklada.
  const password_field = $("exec_password");
  const with_password = !$("exec_password_box").hidden && password_field.value !== "";
  exec_busy = true;
  render_exec_buttons();
  exec_status(with_password ? "Spouštím s heslem…" : "Spouštím…", "");
  let result;
  try {
    result = await backend.exec(exec_target.device_id, command, with_password ? password_field.value : null);
  } catch (error) {
    result = { ok: false, reason: "error", text: error.message };
  } finally {
    password_field.value = "";
    exec_busy = false;
    render_exec_buttons();
  }
  if (result.ok) {
    $("exec_password_box").hidden = true;
    exec_status("Hotovo.", "");
    show_exec_result(command, result);
    return;
  }
  if (result.reason === "password_required" || result.reason === "bad_password") {
    $("exec_password_box").hidden = false;
    password_field.focus();
  }
  exec_status(result.text || "Nepovedlo se.", "error");
}

async function end_exec_access() {
  if (exec_busy || !exec_target) return;
  exec_busy = true;
  render_exec_buttons();
  exec_status("Ukončuji povolení…", "");
  const done = await act("devices/end-access", { device_id: exec_target.device_id });
  exec_busy = false;
  render_exec_buttons();
  if (done) exec_status("Povolení ukončeno – příští příkaz bude chtít heslo.", "");
  else { exec_status(local_error, "error"); local_error = ""; render_banner(); }
}

function ask(title, text, ok_label, action) {
  confirm_action = action;
  $("confirm_title").textContent = title;
  $("confirm_text").textContent = text;
  $("confirm_ok").textContent = ok_label;
  $("confirm_dialog").showModal();
}

function render() {
  if (!S()) return;
  $("gate").hidden = true;
  $("app").hidden = false;
  render_header(); render_banner(); render_onboarding(); render_devices(); render_sessions(); render_incoming(); render_service();
  render_access();
  render_nav(); show(current_view);
  if ($("account_dialog").open) render_account();
  else if (S().status.pending !== "none" && account_phase_shown === "") open_account(account_mode);
  render_requests();
}

// --- udalosti ---

function wire() {
  $("banner_close").addEventListener("click", () => { if (local_error) { local_error = ""; render(); } else act("outcome/dismiss"); });
  $("add_device_button").addEventListener("click", () => $("add_info_dialog").showModal());
  $("add_info_close").addEventListener("click", () => $("add_info_dialog").close());
  $("onboarding_register").addEventListener("click", () => open_account("register"));
  $("onboarding_add").addEventListener("click", () => open_account("add"));
  $("onboarding_service").addEventListener("click", () => S().status.pending !== "none" ? open_account(account_mode) : show("service"));
  $("register_button").addEventListener("click", () => open_account("register"));
  $("join_button").addEventListener("click", () => open_account("add"));
  $("account_form").addEventListener("submit", submit_account);
  $("account_dialog").addEventListener("close", () => { if (S().status.pending === "none") account_phase_shown = ""; local_error = ""; });
  $("pairing_later").addEventListener("click", () => { dismissed_requests.add($("pairing_dialog").dataset.pairing); $("pairing_dialog").close(); });
  $("pairing_reject").addEventListener("click", () => { $("pairing_dialog").close(); act("requests/reject", { pairing_id: $("pairing_dialog").dataset.pairing }); });
  $("pairing_approve").addEventListener("click", () => { $("pairing_dialog").close(); act("requests/approve", { pairing_id: $("pairing_dialog").dataset.pairing }); });
  for (const id of ["pairing_form", "add_info_form", "confirm_form"]) $(id).addEventListener("submit", (event) => event.preventDefault());
  $("pairing_dialog").addEventListener("cancel", () => dismissed_requests.add($("pairing_dialog").dataset.pairing));
  $("rename_cancel").addEventListener("click", () => $("rename_dialog").close());
  $("rename_form").addEventListener("submit", (event) => {
    event.preventDefault();
    $("rename_dialog").close();
    if (rename_target) act("devices/rename", { device_id: rename_target.device_id, name: $("rename_input").value });
  });
  $("confirm_cancel").addEventListener("click", () => $("confirm_dialog").close());
  $("confirm_ok").addEventListener("click", () => { $("confirm_dialog").close(); if (confirm_action) confirm_action(); confirm_action = null; });
  $("service_form").addEventListener("input", () => { service_form_dirty = true; });
  $("service_form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const checked = document.querySelector('input[name="role"]:checked');
    const values = { relay: $("service_relay").value, realm: $("service_realm").value, name: $("service_name").value };
    if (checked) values.role = checked.value;
    if (await act("settings", { values })) { service_form_dirty = false; render(); }
  });
  $("connect_button").addEventListener("click", () => act("connect"));
  $("disconnect_relay_button").addEventListener("click", () => act("disconnect"));
  $("reset_button").addEventListener("click", () => ask("Smazat účet z profilu?",
    "Profil přijde o účet (klíč účtu a seznam zařízení); identita zařízení zůstane. Ostatní zařízení účtu ho budou dál vést v seznamu, " +
    "dokud ho neodvolají. Spojení s relay se odpojí.", "Smazat účet", () => act("account/reset")));
  $("forget_key_button").addEventListener("click", () => ask("Zapomenout klíč služby?",
    "Při dalším spojení se připne klíč, kterým se relay prokáže. Dělej to jen, když víš, že relay klíč opravdu změnil.",
    "Zapomenout", () => act("service-key/forget")));
  $("exec_form").addEventListener("submit", submit_exec);
  $("exec_close").addEventListener("click", () => $("exec_dialog").close());
  $("exec_end_access").addEventListener("click", end_exec_access);
  $("exec_dialog").addEventListener("close", () => { $("exec_password").value = ""; $("exec_password_box").hidden = true; });
  $("access_allow").addEventListener("change", async () => {
    await act("access/allow", { allow: $("access_allow").checked });
    $("access_allow").checked = !!S().access.allow_exec;        // vzdy stav sluzby, i po chybe
  });
  $("settings_log").addEventListener("change",() => act("settings", { values: { "log.level": $("settings_log").value } }));
  backend.subscribe(render);
  setInterval(() => { if (S() && S().pending_incoming.length) render_incoming(); }, 1000);
}

wire();
backend.start();
