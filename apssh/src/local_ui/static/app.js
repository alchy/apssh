// @component apssh_local_ui
// @purpose   Webove rozhrani programu apssh gui: snimek stavu z proudu udalosti, akce sluzby, preklad textu (en, cs).
// @depends   -
// ---------------------------------------------------------------------------------------------
// Stranka je vlozena do programu apssh (apssh gui); rozlozeni podle docs/gui/apssh-gui.html.
// backend - jedine misto, odkud stranka bere data a kam posila akce. Zde HTTP API mistni sluzby:
// snimek stavu z proudu /api/events, akce POST /api/<akce>. Nativni okno muze dodat jiny objekt
// se stejnym tvarem (state, subscribe, call, exec, stream, start).
// Sluzba neposila texty, ale kody (+ parametry + anglicky zalozni text); text sklada stranka ze
// slovniku TEXTS v aktualnim jazyce (en vychozi, cs volbou). Neznamy kod = anglicky text sluzby.
// Vse, co prijde ze site (jmena zarizeni, adresy, texty chyb), jde do stranky jen jako text.
// ---------------------------------------------------------------------------------------------
"use strict";

const TOKEN_KEY = "apssh_token";
const SESSION_KEY = "ap_session";
const LANGUAGE_KEY = "apssh_language";
const LANGUAGES = ["en", "cs"];
const LOCALES = { en: "en-GB", cs: "cs-CZ" };

// --- texty (klic -> text; {jmeno} = parametr) ---

const TEXTS = {
  en: {
    "gate.missing_token": "The session token is missing. Open the link that apssh printed at start (it ends with #token=…).",
    "gate.token_mismatch": "The session token does not match (did the service restart in the meantime?). Open the new link printed by the service.",
    "gate.no_response": "The service is not responding.",
    "gate.login": "Enter the access password you typed in the terminal when apssh started.",
    "gate.login_button": "Sign in",
    "gate.login_failed": "The password does not match.",
    "gate.login_blocked": "Too many wrong passwords – wait a minute.",

    "common.close": "Close",
    "common.cancel": "Cancel",
    "soon": "not available yet",

    "nav.label": "Application sections",
    "nav.devices": "Devices",
    "nav.sessions": "Connections",
    "nav.map": "Map",
    "map.intro": "Routers between your computers and the relay, plus direct (P2P) paths when devices talk without the relay. Each computer measures every 5 minutes and shares the result with your other computers. Balls show the data moving now (directly or via the relay). Drag a router to pin it, double-click to release.",
    "map.label": "Map of the routes (relay and direct)",
    "map.silent": "no answer",
    "map.offline": "offline",
    "map.measuring": "Measuring the route to the relay, this can take a minute …",
    "nav.files": "Files",
    "nav.tunnels": "Tunnels",
    "nav.incoming": "Incoming",
    "nav.setup": "Setup",
    "nav.settings": "Settings",

    "app.test": "connection test (echo)",
    "app.access": "commands (SSH)",
    "class.phone": "phone",
    "class.computer": "computer",

    "header.no_service": "apssh service is not responding",
    "header.connected": "connected to {relay}",
    "header.proxy": "via proxy {proxy}",
    "settings.proxy": "HTTP proxy",
    "settings.proxy_hint": "auto (the system setting), none, or user@host:port. A change applies from the next connection; a proxy password is asked for in the terminal at start.",
    "header.connecting": "connecting to {relay}",
    "header.attempt": " (attempt {n})",
    "header.disconnected": "disconnected from {relay}",
    "header.no_relay": "relay is not set",
    "header.account": "account {id}",
    "header.unregistered": "no account",
    "header.lost": "account lost",

    "requests.compare": "Compare code…",
    "requests.text": "Device “{name}” asks to join the account.",

    "pairing.title": "Add device",
    "pairing.new": "New device",
    "pairing.asks": "asks to join the account. Compare the code with what the new device shows. It must be",
    "pairing.exactly": "exactly the same",
    "pairing.code_label": "Pairing code",
    "pairing.differs": "If the code differs, someone is trying to slip in another device – choose Reject.",
    "pairing.later": "Later",
    "pairing.reject": "Reject",
    "pairing.approve": "Code matches – add",
    "pairing.meta_class": "Type: {kind}",
    "pairing.meta_address": " · address according to the relay (unverified): {address}",
    "pairing.meta_replaces": " · replaces device {id}",

    "add_info.a": "On the new device start apssh, open Setup and choose",
    "add_info.b": "Add to an existing account",
    "add_info.c": ". Enter the account e-mail and the authenticator code.",
    "add_info.d": "The request then appears here with a pairing code to compare. It must be approved by a computer that is already in the account and online.",
    "add_info.ok": "Got it",

    "devices.add": "Add device…",
    "reason.no_relay": "First enter the relay (step 1).",
    "reason.not_connected": "First connect to the relay (step 2).",
    "reason.connecting": "Waiting for the connection to the relay (step 2).",
    "reason.pending": "Another operation (registration or adding) is in progress – finish or cancel it in the registration window.",
    "reason.add_device": "A device can be added once this device is in an account (step 3 in Setup).",
    "reason.card_connect": "First connect to the relay.",
    "reason.card_offline": "The device is offline.",
    "reason.card_no_accept": "The device only connects, it does not accept connections.",
    "reason.card_server": "This device only accepts connections; set the role to connect in Setup.",
    "devices.intro": "Your devices in the account. You can connect only to those that accept connections and are online.",

    "setup_done.go": "Go to Devices",
    "setup_done.on": "Setup is done – connected to {relay}.",
    "setup_done.off": "Setup is done – not connected to {relay}.",
    "wizard.title": "First connection",
    "wizard.intro": "Five steps from a new installation to a working device. The highlighted step is the one to do now.",
    "wizard.more": "Realm, device role, access passwords and the log are below.",
    "wizard.now": "now",
    "wizard.done": "done",
    "wizard.s1_title": "Relay and device name",
    "wizard.s2_title": "Connect to the relay",
    "wizard.s3_title": "Account",
    "wizard.s4_title": "Approval and pairing code",
    "wizard.s5_title": "Done",
    "wizard.save": "Save and continue",
    "wizard.s1_none": "The relay is not set.",
    "wizard.s1_set": "Relay {relay} · device {name}",
    "wizard.s2_off": "Not connected.",
    "wizard.s2_connecting": "Connecting to {relay}…",
    "wizard.s2_on": "Connected to {relay}.",
    "wizard.s3_wait": "Waits for the connection.",
    "wizard.s3_none": "This device is not in any account yet. Create a new account, or add it to the one you already have.",
    "wizard.s3_pending": "In progress – continue in the registration window.",
    "wizard.s3_lost": "Account lost: the relay does not know this device in the account (it was revoked, or the account was created again).",
    "wizard.s3_done": "This device is in the account.",
    "wizard.s4_na": "Only when adding to an existing account.",
    "wizard.s4_pairing": "Compare the code with the one on the approving device. It must be exactly the same.",
    "wizard.s4_approval": "Waiting for approval on another device of the account (it must be online).",
    "wizard.s4_done": "Approved.",
    "wizard.s5_wait": "After the steps above.",
    "wizard.s5_done": "The device is set up. Open Devices.",
    "wizard.create": "Create a new account…",
    "wizard.join": "Add to an existing account…",
    "wizard.continue": "Continue…",
    "wizard.lost_fix": "Delete account from profile and add again…",
    "wizard.lost_ok": "Delete and continue",

    "onboarding.pending_registration": "Registration in progress",
    "onboarding.pending_add": "Adding to the account in progress",
    "onboarding.pending_text": "Continue in the registration / adding window.",
    "onboarding.lost_title": "Account lost",
    "onboarding.lost_text": "The relay does not know this device in the account (it was revoked, or the account was created again). " +
      "Use the button to delete the account from the profile and add the device again.",
    "onboarding.new_title": "This device is not in any account yet",
    "onboarding.new_text": "Continue in Setup: connect to the relay, then create the account or add this device to an existing one.",
    "onboarding.no_relay": "First set the relay in Setup.",
    "onboarding.continue": "Continue…",
    "onboarding.open_service": "Open Setup",

    "test.connecting": "Connecting…",
    "test.waiting_peer": "Waiting for the other side to accept the session (up to 30 s)…",
    "test.measuring": "Measuring echo and speed…",
    "test.failed": "Failed: {reason}",
    "test.done": "Connection verified: setup {setup} s · echo {rtt} ms",
    "test.transfer": " · {bytes} there and back in {seconds} s",
    "test.speed": " ({speed} MiB/s each way)",
    "test.err.not_accepted": "The other side did not accept the session (it refused it, or did not answer within 30 s).",
    "test.err.no_answer_suffix": " – the other side probably did not accept the session or did not answer within 30 s",
    "test.err.echo_mismatch": "The echo did not return the same data.",
    "test.err.returned_short": "{returned} of {size} B came back{differs}.",
    "test.err.differs": ", the data differs",

    "card.online": "online",
    "card.offline": "offline",
    "card.unknown": "status unknown",
    "card.this_device": "this device",
    "traffic.label": "Data transferred in the last 60 seconds",
    "traffic.title": "Data in sessions (tests and commands) over the last 60 s; totals since apssh started.",
    "traffic.in": "to me {total}",
    "traffic.out": "from me {total}",
    "traffic.sample": "{seconds} s ago: to me {in}, from me {out}",
    "devices.legend": "Name, type, date added and fingerprint come from the signed device list of your account. Account, system, apssh version, role and addresses are reported by the device or the relay.",
    "card.account": "Account",
    "card.system": "System",
    "card.role": "Role",
    "card.addresses": "Recent addresses",
    "card.class": "Type",
    "card.added": "In the account since",
    "card.fingerprint": "Fingerprint",
    "card.grant": "Permission",
    "card.role.client": "connects only",
    "card.role.server": "accepts only",
    "card.role.both": "both",
    "card.granted": "password already entered",
    "card.ask_password": "the command will ask for the password",
    "card.exec": "Run command…",
    "card.exec_running": "Command running…",
    "card.exec_title": "One command in the account shell on this device (SSH inside the session).",
    "card.exec_no_ssh": "The apssh library is built without SSH – commands on another device are not possible.",
    "card.check": "Verify connection",
    "card.checking": "Verifying…",
    "card.check_title": "Encrypted session with echo: round-trip time and speed. The other side must accept it.",
    "card.terminal": "Terminal",
    "card.files": "Files",
    "card.screen": "Screen",
    "card.rename": "Rename…",
    "card.revoke": "Revoke…",
    "card.revoke_title": "Revoke device {name}?",
    "card.revoke_text": "The device drops out of the account and its connections end. This cannot be undone – the device would have to be added again. " +
      "A revoked computer still knows the account key; after revoking a stolen computer, a new account is advisable.",
    "card.revoke_ok": "Revoke",
    "card.no_ssh_note": "Commands on another device are not possible: the apssh library is built without SSH.",

    "sessions.intro": "Open sessions with other devices of the account. Encrypted end to end – the relay sees only ciphertext.",
    "sessions.soon_title": "The terminal in this window is not available yet.",
    "sessions.soon_text": "The interactive terminal works on the command line:",
    "sessions.soon_more": "Single commands: Devices – Run command…; connection test: Devices – Verify connection.",
    "sessions.empty": "No open connection.",
    "sessions.outgoing": "outgoing",
    "sessions.close": "Disconnect",

    "col.device": "Device",
    "col.application": "Application",
    "col.direction": "Direction",
    "col.traffic": "Sent / received",
    "col.since": "Since",
    "col.left": "Remaining",
    "col.open": "What is open",
    "col.path": "Path",
    "col.password_at": "Password entered",

    "files.intro": "Transfer over sftp. An interrupted transfer resumes where it stopped.",
    "files.soon_title": "Files are not available yet.",
    "files.soon_text": "Transfer over sftp needs SSH over the session, which the library does not have yet.",
    "tunnels.intro": "A local port leads to a service on the remote device (or the other way round). The tunnel restores itself after an outage.",
    "tunnels.soon_title": "Tunnels are not available yet.",
    "tunnels.soon_a": "Tunnels",
    "tunnels.soon_b": "need SSH over the session, which the library does not have yet.",

    "incoming.intro": "Who wants to connect to this device and who is connected. A request without an answer within 30 s is rejected.",
    "incoming.requests": "Connection requests",
    "incoming.connected": "Connected devices",
    "incoming.grants": "Command permissions",
    "incoming.note": "A device with permission runs commands without a password until you remove the permission, the caller ends it or apssh is restarted. The caller enters your access password only on the first command. You accept the connection test (echo) manually above; commands are served by the service itself according to the setting in Setup.",
    "incoming.accept": "Accept",
    "incoming.reject": "Reject",
    "incoming.unsupported": "Application {application} – not available yet",
    "incoming.seconds": "{n} s",
    "incoming.none": "No request is waiting.",
    "incoming.nobody": "Nobody is connected.",

    "grants.no_ssh": "The apssh library is built without SSH – this service does not accept commands from other devices.",
    "grants.access_failed": "The command service did not open: {detail}",
    "grants.on": "Running commands from my devices is on (you turn it off in Setup).",
    "grants.off": "Running commands from my devices is off – it is turned on in Setup.",
    "grants.running": " Commands running now: {n}.",
    "grants.remove": "Remove permission",
    "grants.remove_title": "Remove the permission of device {name}?",
    "grants.remove_text": "Running commands of the device end and its next command will ask for your access password again.",
    "grants.remove_ok": "Remove",
    "grants.none": "No device has permission.",

    "service.intro": "Connection to the intermediary (relay) and registration of this device. The relay only connects – it does not see the content.",
    "service.relay": "Relay",
    "service.realm": "Realm",
    "service.role": "Device role",
    "role.client": "I only connect",
    "role.server": "I only accept",
    "role.both": "both",
    "service.name": "Device name",
    "service.hint": "Changing the relay, realm or role while connected disconnects and connects again.",
    "service.save": "Save",
    "service.link": "Connection",
    "service.connect": "Connect",
    "service.disconnect": "Disconnect",
    "service.pin": "Service key",
    "service.account": "Account",
    "service.safety": "Account fingerprint",
    "service.device": "This device",
    "service.fingerprint": "Device fingerprint",
    "service.key_store": "Device key",
    "service.list_label": "Device list",
    "service.register": "Register…",
    "service.join": "Add to account…",
    "service.reset": "Delete account from profile…",
    "service.forget": "Forget service key…",
    "service.log": "Recent events",
    "service.connected": "connected",
    "service.link.open": "open",
    "service.link.connecting": "connecting",
    "service.link.waiting": "waiting for the next attempt",
    "service.link.stopped": "stopped",
    "service.last_close": " · last end: {reason}",
    "service.pin_none": "not pinned yet (it is pinned at the first connection)",
    "service.reg.registered": "registered",
    "service.reg.unregistered": "no account",
    "service.reg.lost": "lost (revoked or the account was created again)",
    "service.key_store_software": "file in the profile (no chip)",
    "service.list": "version {version} · {count} devices",
    "service.reset_title": "Delete the account from the profile?",
    "service.reset_text": "The profile loses the account (the account key and the device list); the device identity stays. Other devices " +
      "of the account keep it in their list until they revoke it. The connection to the relay is closed.",
    "service.reset_ok": "Delete account",
    "service.forget_title": "Forget the service key?",
    "service.forget_text": "At the next connection the key the relay proves itself with gets pinned. Do this only when you know the relay really changed its key.",
    "service.forget_ok": "Forget",

    "access.title": "Commands from my devices",
    "access.label": "Running commands",
    "access.allow": "allow running commands from my devices",
    "access.account": "Account on this device",
    "access.verifier": "Password check",
    "access.password_label": "Access password",
    "access.password_button": "Set or change…",
    "access.password_on": "set (kept in memory until apssh ends)",
    "access.password_off": "not set",
    "access.dialog_title": "Access password for this computer",
    "access.dialog_text": "This password protects this page and running commands from your other devices. It is not your system password or PIN. It is kept only in memory; at the next start apssh asks for it in the terminal again.",
    "access.dialog_new": "New password (at least 6 characters)",
    "access.dialog_repeat": "Repeat the password",
    "access.dialog_later": "Cancel",
    "access.dialog_set": "Change password",
    "access.dialog_differ": "The two passwords differ.",
    "access.host_key": "SSH host key",
    "access.no_ssh": "The apssh library is built without SSH – commands from other devices are not possible.",
    "access.client_role": "The role “I only connect” does not accept connections – change the role above.",
    "access.test_verifier": "WARNING: passwords are checked by a TEST verifier (the service runs in test mode).",
    "access.default": "On after start; you can turn it off here. The access password is asked for in the terminal at every start.",
    "verifier.windows": "Windows (account password)",
    "verifier.pam": "PAM (account password)",
    "verifier.apssh": "access password set in apssh",
    "verifier.none": "none – the password cannot be checked",
    "verifier.test": "test verifier",
    "verifier.unavailable": " · unavailable",

    "settings.language": "Language",
    "settings.language_hint": "Language of this page. The choice is remembered in this browser and in the profile.",
    "settings.log": "Log level",
    "settings.log_off": "off",
    "settings.log_hint": "The log is in the file apssh.log in the profile folder. Codes, keys and e-mail do not go into it.",
    "settings.path": "Direct path",
    "settings.path_relay": "relay only",
    "settings.path_auto": "automatic",
    "settings.path_hint": "Automatic: data goes directly between the devices when their networks allow it (UDP), otherwise through the relay. Encrypted end to end both ways.",
    "path.direct": "direct",
    "path.relay": "relay",
    "path.why": "Not direct: {why}",
    "path.why.off": "the direct path is switched off in the settings",
    "path.why.recent_failure": "an earlier direct attempt to this computer failed a short time ago and is not repeated yet",
    "path.why.busy": "another direct attempt to this computer is running",
    "path.why.helper_refused": "the other computer refused or did not answer the helper request for the direct path",
    "path.why.helper_not_opened": "the helper session for the direct path did not open in time",
    "path.why.no_answer": "the other computer did not answer the offer of the direct path in time (older version?)",
    "path.why.no_address": "the other computer offered no network address for the direct path",
    "path.why.no_path": "no packet got through on the direct path (firewall, NAT or isolated Wi-Fi?)",
    "path.why.internal": "the direct path could not be started on this computer",
    "path.why.cancelled": "the direct attempt was cancelled",
    "path.why.not_offered": "the other computer did not offer a direct path, or it was not found in time",
    "path.why.relay_first": "the first data arrived over the relay",
    "settings.dir": "Settings folder",
    "settings.version_label": "Version",
    "settings.version": "apssh library {library} · service {service}",

    "account.recreate_warning": "If you already have an account, choose Add to an existing account. Creating it again replaces the old account and the other devices lose access.",
    "account.use_existing": "Add to an existing account instead",
    "account.register_title": "Create account",
    "account.register_text": "This device will be the first in a new account. A link arrives by e-mail; then you enter the code from the authenticator on your phone.",
    "account.email": "E-mail",
    "account.send_email": "Send e-mail",
    "account.add_title": "Add to an existing account",
    "account.add_text": "Enter the account e-mail. Then the authenticator code, and finally you compare the pairing code with a computer " +
      "that is already in the account and approves the addition.",
    "account.account_email": "Account e-mail",
    "account.send_request": "Send request",
    "account.confirm_email_title": "Create account – confirm the e-mail",
    "account.confirm_email_text": "The e-mail has been sent. Open the link in it. The relay page shows a code – it must be the same as this one:",
    "account.code_differs": "If the code differs, do not open the link and cancel the registration.",
    "account.cancel_registration": "Cancel registration",
    "account.hide": "Hide",
    "account.reg_code_title": "Create account – authenticator code",
    "account.reg_code_text": "The e-mail is confirmed. Enter the code from the authenticator on your phone (on the first registration you set it up following the relay page).",
    "account.code_label": "Authenticator code",
    "account.confirm": "Confirm",
    "account.add_code_title": "Add to account – authenticator code",
    "account.add_code_text": "Enter the code from the account's authenticator.",
    "account.cancel_add": "Cancel adding",
    "account.pairing_title": "Add to account – pairing code",
    "account.pairing_text": "The computer in the account now shows a pairing code. Compare it with this one. It must be exactly the same.",
    "account.code_matches": "Code matches",
    "account.approval_title": "Add to account – waiting for approval",
    "account.approval_text": "On the computer in the account choose “Code matches – add”. The account then completes here by itself.",
    "account.done": "Done",
    "account.not_done": "Not completed",
    "account.safety": "Account fingerprint (the same on all devices of the account):",
    "account.in_progress": "In progress",

    "rename.title": "Rename {name}",
    "rename.new_name": "New name",
    "rename.note": "The name is in the signed device list of the account; renaming works only from a computer that is online.",
    "rename.ok": "Rename",

    "exec.intro": "The command runs the account shell on the target device (Windows PowerShell, Mac zsh), without a terminal. " +
      "The output arrives when the command ends (at most 2 min).",
    "exec.command": "Command",
    "exec.password_note": "The password set in apssh on the target (not its system password or PIN). It goes encrypted all the way to the target – the relay does not see it. The target asks only the first time; then this device has permission until you end it.",
    "exec.output": "Command output",
    "exec.end_access": "End permission",
    "exec.end_access_title": "The target forgets this device's permission; the next command will ask for the password",
    "exec.title": "Command on device {name}",
    "exec.password_label": "Access password of device {name}",
    "exec.run": "Run",
    "exec.running": "Running…",
    "exec.starting": "Starting…",
    "exec.starting_password": "Starting with the password…",
    "exec.done": "Done.",
    "exec.failed": "Failed.",
    "exec.ending": "Ending the permission…",
    "exec.ended": "Permission ended – the next command will ask for the password.",
    "exec.stdout_truncated": "\n… stdout truncated (more than 256 KiB)\n",
    "exec.stderr_truncated": "\n… stderr truncated (more than 256 KiB)\n",
    "exec.exit": "[exit code {code}{signal}{password}]",
    "exec.exit_unknown": "unknown",
    "exec.signal": ", signal {signal}",
    "exec.password_accepted": " · password accepted, the device has permission",
    "exec.reason.password_required": "The target wants its access password (the one set in apssh there). Enter it and run again.",
    "exec.reason.bad_password": "The password does not match. After the third wrong password the target blocks this device for 15 minutes.",
    "exec.reason.policy_denied": "Running commands is off on the target. Set the access password in apssh there, or turn commands on in Setup.",
    "exec.reason.verifier_unavailable": "The target cannot check the password (no access password is set there).",
    "exec.reason.host_key_mismatch": "The SSH host key at the target does not match the key from the verified session – connection closed.",
    "exec.reason.account_locked": "The operating system of the target says its account is locked – the password was not accepted.",
    "exec.reason.password_expired": "The password or the account on the target has expired – change it at the target first.",
    "exec.reason.account_restricted": "The account on the target may not sign in this way (system policy of the target).",
    "exec.reason.blocked": "Too many wrong passwords – the target blocks this device for about {minutes} more min. While blocked it does not check the password at all.",
    "exec.reason.offline": "The target device is offline or not in the account's device list.",
    "exec.reason.timeout": "Timed out (the connection to the target, or the command took too long).",

    "lib.Io": "The connection to the relay is not open",
    "lib.InvalidArgument": "Not possible now",
    "lib.NotFound": "Not found (the device may be offline)",
    "lib.Busy": "Busy",
    "lib.Timeout": "Timed out",
    "lib.VerificationFailed": "Verification failed",
    "lib.Unsupported": "Not supported",
    "lib.unknown": "Library error",

    "relay.bad_code": "The authenticator code does not match – enter it again.",
    "relay.expired": "The request has expired – start again.",
    "relay.peer_offline": "No computer of the account is online. A new device must be approved by a computer that is already in the account.",
    "relay.rate_limited": "Too many attempts – wait a moment.",
    "relay.already_resolved": "Another device has already handled the request.",
    "relay.stale_list": "The device list changed in the meantime – try again.",
    "relay.not_allowed": "The relay did not allow the operation.",
    "relay.other": "The relay refused the operation ({error}).",
    "relay.retry_after": " Try again in {seconds} s.",

    "op.connect": "connection",
    "op.disconnect": "disconnection",
    "op.settings": "settings",
    "op.rename": "rename",
    "op.registration": "registration",
    "op.registration_cancel": "registration cancel",
    "op.device_add": "adding device",
    "op.pairing_code": "pairing code",
    "op.device_add_discard": "adding cancel",
    "op.approve": "approval",
    "op.reject": "rejection",
    "op.revoke": "revocation",
    "op.account_reset": "account deletion",
    "op.service_key_forget": "forgetting the service key",
    "op.incoming_accept": "accepting a session",
    "op.incoming_reject": "rejecting a session",
    "op.allow_exec": "command permission",
    "op.register": "registration",
    "op.register_confirm": "registration confirmation",
    "op.device_add_confirm": "adding confirmation",

    "outcome.registration_completed": "The account is created.",
    "outcome.registration_ended": "Registration ended without an account ({reason}).",
    "outcome.device_add_completed": "The device is in the account.",
    "outcome.device_add_ended": "Adding ended without a result ({reason}).",
    "outcome.account_lost": "The relay does not know this device in the account (revoked or the account was created again).",

    "err.http_status": "Error {status}",
    "err.unknown": "Unknown error.",
    "err.host_not_allowed": "Host not allowed.",
    "err.origin_not_allowed": "Foreign Origin.",
    "err.cross_site": "Request from another site.",
    "err.token_mismatch": "The session token is missing or does not match.",
    "err.json_required": "The action wants application/json.",
    "err.not_json": "The body is not JSON.",
    "err.not_object": "The body must be a JSON object.",
    "err.unknown_action": "Unknown action.",
    "err.not_found": "Not found.",
    "err.method_not_allowed": "Method not allowed.",
    "err.body_too_large": "The request body is too large.",
    "err.headers_too_large": "The request headers are too large.",
    "err.bad_request": "Invalid request.",
    "err.target_too_long": "The request address is too long.",
    "err.not_implemented": "Not implemented.",
    "err.version_unsupported": "HTTP version not supported.",
    "err.request_timeout": "The request did not arrive in time.",
    "err.busy": "The service is busy – try again in a moment.",
    "err.too_many_streams": "Too many open windows.",
    "err.invalid_field": "The field {field} is missing or invalid.",
    "err.invalid_code": "The authenticator code is digits (usually 6).",
    "err.invalid_hex": "Invalid {field}.",
    "err.invalid_command": "The command is required text of up to {max} characters.",
    "err.invalid_password": "The password must be text of up to {max} characters.",
    "err.invalid_access_password": "The access password must have at least {min} characters.",
    "err.no_access_password": "Set the access password of this computer first.",
    "err.test_verifier": "The service runs with the test verifier.",
    "err.unknown_setting": "Unknown setting: {keys}.",
    "err.setting_not_text": "Setting values must be text.",
    "err.invalid_role": "The role must be client, server or both.",
    "err.invalid_log_level": "Unknown log level.",
    "err.invalid_language": "The language must be en or cs.",
    "err.empty_name": "The device name must not be empty.",
    "err.invalid_test_size": "The test size must be 0 to {max} B.",
    "err.invalid_allow": "The field allow must be true or false.",
    "err.service_key_mismatch": "The relay proved itself with a different service key than the one pinned in the profile. The connection did not open.",
    "err.server_role": "A device with the role “I only accept” does not connect.",
    "err.test_running": "A test with this device is already running.",
    "err.exec_running": "A command is already running on this device.",
    "err.incoming_gone": "The request is gone (it expired or the other side cancelled it).",
    "err.application_unsupported": "Application {application} is not available yet.",
    "err.session_not_open": "The session is not open.",
    "err.no_ssh": "This library cannot run commands on another device (it is built without SSH).",
    "err.access_failed": "The command service did not open: {detail}",
    "err.no_grant": "The device has no permission.",
    "err.end_access_failed": "The permission could not be ended: {reason}"
  },

  cs: {
    "gate.missing_token": "Chybí token sezení. Otevři odkaz, který apssh vypsal při startu (končí #token=…).",
    "gate.token_mismatch": "Token sezení nesouhlasí (služba se mezitím restartovala?). Otevři nový odkaz z výpisu služby.",
    "gate.no_response": "Služba neodpovídá.",
    "gate.login": "Zadej přístupové heslo, které jsi napsal v terminálu při startu apssh.",
    "gate.login_button": "Přihlásit",
    "gate.login_failed": "Heslo nesouhlasí.",
    "gate.login_blocked": "Příliš mnoho špatných hesel – minutu počkej.",

    "common.close": "Zavřít",
    "common.cancel": "Zrušit",
    "soon": "zatím není",

    "nav.label": "Části aplikace",
    "nav.devices": "Zařízení",
    "nav.sessions": "Spojení",
    "nav.map": "Mapa",
    "map.intro": "Routery mezi tvými počítači a relay i přímé (P2P) cesty, když zařízení komunikují napřímo. Každý počítač měří jednou za 5 minut a výsledek pošle ostatním tvým počítačům. Kuličky ukazují data, která právě tečou (napřímo nebo přes relay). Router přetažením přichytíš, dvojklikem uvolníš.",
    "map.label": "Mapa cest (relay i napřímo)",
    "map.silent": "neodpovídá",
    "map.offline": "nepřipojen",
    "map.measuring": "Měřím cestu k relay, může to trvat i minutu …",
    "nav.files": "Soubory",
    "nav.tunnels": "Tunely",
    "nav.incoming": "Příchozí",
    "nav.setup": "Připojení",
    "nav.settings": "Nastavení",

    "app.test": "zkouška spojení (ozvěna)",
    "app.access": "příkazy (SSH)",
    "class.phone": "telefon",
    "class.computer": "počítač",

    "header.no_service": "služba apssh neodpovídá",
    "header.connected": "připojeno k {relay}",
    "header.proxy": "přes proxy {proxy}",
    "settings.proxy": "HTTP proxy",
    "settings.proxy_hint": "auto (nastavení systému), none, nebo uživatel@host:port. Změna platí od příštího připojení; na heslo k proxy se program zeptá v terminálu při startu.",
    "header.connecting": "připojuji se k {relay}",
    "header.attempt": " (pokus {n})",
    "header.disconnected": "odpojeno od {relay}",
    "header.no_relay": "relay není nastaven",
    "header.account": "účet {id}",
    "header.unregistered": "bez účtu",
    "header.lost": "účet ztracen",

    "requests.compare": "Porovnat kód…",
    "requests.text": "Zařízení „{name}“ žádá o přidání do účtu.",

    "pairing.title": "Přidat zařízení",
    "pairing.new": "Nové zařízení",
    "pairing.asks": "žádá o přidání do účtu. Porovnej kód s tím, co ukazuje nové zařízení. Musí být",
    "pairing.exactly": "úplně stejný",
    "pairing.code_label": "Párovací kód",
    "pairing.differs": "Když se kód liší, někdo se snaží podstrčit jiné zařízení – zvol Zamítnout.",
    "pairing.later": "Později",
    "pairing.reject": "Zamítnout",
    "pairing.approve": "Kód souhlasí – přidat",
    "pairing.meta_class": "Druh: {kind}",
    "pairing.meta_address": " · adresa podle relay (neověřeno): {address}",
    "pairing.meta_replaces": " · nahradí zařízení {id}",

    "add_info.a": "Na novém zařízení spusť apssh, otevři Připojení a zvol",
    "add_info.b": "Přidat k existujícímu účtu",
    "add_info.c": ". Zadej e-mail účtu a kód z autentikátoru.",
    "add_info.d": "Žádost se pak objeví tady s párovacím kódem k porovnání. Schválit ji musí počítač, který už v účtu je a je online.",
    "add_info.ok": "Rozumím",

    "devices.add": "Přidat zařízení…",
    "reason.no_relay": "Nejdřív zadej relay (krok 1).",
    "reason.not_connected": "Nejdřív se připoj k relay (krok 2).",
    "reason.connecting": "Čekám na spojení s relay (krok 2).",
    "reason.pending": "Právě probíhá jiná operace (registrace nebo přidání) – dokonči ji nebo zruš v okně registrace.",
    "reason.add_device": "Zařízení lze přidat, až bude toto zařízení v účtu (krok 3 v části Připojení).",
    "reason.card_connect": "Nejdřív se připoj k relay.",
    "reason.card_offline": "Zařízení je offline.",
    "reason.card_no_accept": "Zařízení se jen připojuje, spojení nepřijímá.",
    "reason.card_server": "Toto zařízení jen přijímá spojení; v části Připojení změň roli na připojování.",
    "devices.intro": "Tvoje zařízení v účtu. Připojit se dá jen k těm, která přijímají spojení a jsou online.",

    "setup_done.go": "Přejít na Zařízení",
    "setup_done.on": "Nastavení je hotové – připojeno k relay {relay}.",
    "setup_done.off": "Nastavení je hotové – nepřipojeno k relay {relay}.",
    "wizard.title": "První připojení",
    "wizard.intro": "Pět kroků od čerstvé instalace k fungujícímu zařízení. Zvýrazněný krok je ten, který je na řadě.",
    "wizard.more": "Realm, role zařízení, přístupová hesla a log jsou níže.",
    "wizard.now": "teď",
    "wizard.done": "hotovo",
    "wizard.s1_title": "Relay a jméno zařízení",
    "wizard.s2_title": "Připojení k relay",
    "wizard.s3_title": "Účet",
    "wizard.s4_title": "Schválení a párovací kód",
    "wizard.s5_title": "Hotovo",
    "wizard.save": "Uložit a pokračovat",
    "wizard.s1_none": "Relay není zadán.",
    "wizard.s1_set": "Relay {relay} · zařízení {name}",
    "wizard.s2_off": "Nepřipojeno.",
    "wizard.s2_connecting": "Připojuji k {relay}…",
    "wizard.s2_on": "Připojeno k {relay}.",
    "wizard.s3_wait": "Čeká na připojení.",
    "wizard.s3_none": "Toto zařízení zatím není v žádném účtu. Založ nový účet, nebo ho přidej k tomu, který už máš.",
    "wizard.s3_pending": "Probíhá – pokračuj v okně registrace.",
    "wizard.s3_lost": "Účet ztracen: relay toto zařízení v účtu nezná (bylo odvoláno, nebo byl účet založen znovu).",
    "wizard.s3_done": "Toto zařízení je v účtu.",
    "wizard.s4_na": "Jen při přidání k existujícímu účtu.",
    "wizard.s4_pairing": "Porovnej kód s kódem na schvalujícím zařízení. Musí být úplně stejný.",
    "wizard.s4_approval": "Čekám na schválení na jiném zařízení účtu (musí být online).",
    "wizard.s4_done": "Schváleno.",
    "wizard.s5_wait": "Až po krocích výše.",
    "wizard.s5_done": "Zařízení je nastavené. Otevři Zařízení.",
    "wizard.create": "Založit nový účet…",
    "wizard.join": "Přidat k existujícímu účtu…",
    "wizard.continue": "Pokračovat…",
    "wizard.lost_fix": "Smazat účet z profilu a přidat znovu…",
    "wizard.lost_ok": "Smazat a pokračovat",
    "onboarding.pending_registration": "Registrace probíhá",
    "onboarding.pending_add": "Přidání k účtu probíhá",
    "onboarding.pending_text": "Pokračuj v okně registrace / přidání.",
    "onboarding.lost_title": "Účet ztracen",
    "onboarding.lost_text": "Relay toto zařízení v účtu nezná (bylo odvoláno, nebo byl účet založen znovu). " +
      "Tlačítkem smaž účet z profilu a zařízení přidej znovu.",
    "onboarding.new_title": "Toto zařízení zatím není v žádném účtu",
    "onboarding.new_text": "Pokračuj v části Připojení: připoj se k relay a pak založ účet, nebo toto zařízení přidej k existujícímu.",
    "onboarding.no_relay": "Nejdřív v části Připojení nastav relay.",
    "onboarding.continue": "Pokračovat…",
    "onboarding.open_service": "Otevřít Připojení",

    "test.connecting": "Spojuji…",
    "test.waiting_peer": "Čekám, až druhá strana relaci přijme (do 30 s)…",
    "test.measuring": "Měřím ozvěnu a rychlost…",
    "test.failed": "Nepovedlo se: {reason}",
    "test.done": "Spojení ověřeno: sestavení {setup} s · ozvěna {rtt} ms",
    "test.transfer": " · {bytes} tam i zpět za {seconds} s",
    "test.speed": " ({speed} MiB/s každým směrem)",
    "test.err.not_accepted": "Druhá strana relaci nepřijala (odmítla ji, nebo neodpověděla do 30 s).",
    "test.err.no_answer_suffix": " – druhá strana relaci nejspíš nepřijala nebo neodpověděla do 30 s",
    "test.err.echo_mismatch": "Ozvěna nevrátila stejná data.",
    "test.err.returned_short": "Vrátilo se {returned} z {size} B{differs}.",
    "test.err.differs": ", data se liší",

    "card.online": "online",
    "card.offline": "offline",
    "card.unknown": "stav neznámý",
    "card.this_device": "toto zařízení",
    "traffic.label": "Přenesená data za posledních 60 sekund",
    "traffic.title": "Data v relacích (zkoušky a příkazy) za posledních 60 s; součty od spuštění apssh.",
    "traffic.in": "ke mně {total}",
    "traffic.out": "ode mne {total}",
    "traffic.sample": "před {seconds} s: ke mně {in}, ode mne {out}",
    "devices.legend": "Název, druh, datum přidání a otisk pocházejí z podepsaného seznamu zařízení tvého účtu. Účet, systém, verzi apssh, roli a adresy hlásí zařízení nebo relay.",
    "card.account": "Účet",
    "card.system": "Systém",
    "card.role": "Role",
    "card.addresses": "Poslední adresy",
    "card.class": "Druh",
    "card.added": "V účtu od",
    "card.fingerprint": "Otisk",
    "card.grant": "Povolení",
    "card.role.client": "jen se připojuje",
    "card.role.server": "jen přijímá",
    "card.role.both": "obojí",
    "card.granted": "heslo už zadáno",
    "card.ask_password": "příkaz se zeptá na heslo",
    "card.exec": "Spustit příkaz…",
    "card.exec_running": "Příkaz běží…",
    "card.exec_title": "Jeden příkaz v shellu účtu na tomto zařízení (SSH uvnitř relace).",
    "card.exec_no_ssh": "Knihovna apssh je sestavená bez SSH – příkazy na jiném zařízení nejdou.",
    "card.check": "Ověřit spojení",
    "card.checking": "Ověřuji…",
    "card.check_title": "Šifrovaná relace s ozvěnou: doba odezvy a rychlost. Druhá strana ji musí přijmout.",
    "card.terminal": "Terminál",
    "card.files": "Soubory",
    "card.screen": "Obrazovka",
    "card.rename": "Přejmenovat…",
    "card.revoke": "Odvolat…",
    "card.revoke_title": "Odvolat zařízení {name}?",
    "card.revoke_text": "Zařízení vypadne z účtu a jeho spojení skončí. Vrátit to nejde – zařízení by se muselo přidat znovu. " +
      "Odvolaný počítač dál zná klíč účtu; po odvolání ukradeného počítače je na místě nový účet.",
    "card.revoke_ok": "Odvolat",
    "card.no_ssh_note": "Příkazy na jiném zařízení nejdou: knihovna apssh je sestavená bez SSH.",

    "sessions.intro": "Otevřené relace s ostatními zařízeními účtu. Šifrované od konce ke konci – relay vidí jen šifru.",
    "sessions.soon_title": "Terminál v tomto okně zatím není.",
    "sessions.soon_text": "Interaktivní terminál funguje v příkazové řádce:",
    "sessions.soon_more": "Jednotlivé příkazy: Zařízení – Spustit příkaz…; zkouška spojení: Zařízení – Ověřit spojení.",
    "sessions.empty": "Žádné otevřené spojení.",
    "sessions.outgoing": "odchozí",
    "sessions.close": "Odpojit",

    "col.device": "Zařízení",
    "col.application": "Aplikace",
    "col.direction": "Směr",
    "col.traffic": "Odesláno / přijato",
    "col.since": "Od",
    "col.left": "Zbývá",
    "col.open": "Co má otevřeno",
    "col.path": "Cesta",
    "col.password_at": "Heslo zadáno",

    "files.intro": "Přenos přes sftp. Přerušený přenos naváže tam, kde skončil.",
    "files.soon_title": "Soubory zatím nejsou.",
    "files.soon_text": "Přenos přes sftp potřebuje SSH nad relací, které knihovna zatím nemá.",
    "tunnels.intro": "Místní port vede na službu u vzdáleného zařízení (nebo opačně). Tunel se po výpadku sám obnoví.",
    "tunnels.soon_title": "Tunely zatím nejsou.",
    "tunnels.soon_a": "Tunely",
    "tunnels.soon_b": "potřebují SSH nad relací, které knihovna zatím nemá.",

    "incoming.intro": "Kdo se k tomuto zařízení chce připojit a kdo je připojen. Žádost bez odpovědi do 30 s se zamítne.",
    "incoming.requests": "Žádosti o spojení",
    "incoming.connected": "Připojená zařízení",
    "incoming.grants": "Povolení příkazů",
    "incoming.note": "Zařízení s povolením spouští příkazy bez hesla, dokud povolení neodebereš, volající ho neukončí nebo se apssh nerestartuje. Přístupové heslo zadává volající jen u prvního příkazu. Zkoušku spojení (ozvěnu) přijímáš ručně výše; příkazy obsluhuje služba sama podle nastavení v části Připojení.",
    "incoming.accept": "Přijmout",
    "incoming.reject": "Odmítnout",
    "incoming.unsupported": "Aplikace {application} – zatím není",
    "incoming.seconds": "{n} s",
    "incoming.none": "Žádná žádost nečeká.",
    "incoming.nobody": "Nikdo není připojen.",

    "grants.no_ssh": "Knihovna apssh je sestavená bez SSH – příkazy z jiných zařízení tato služba nepřijímá.",
    "grants.access_failed": "Služba příkazů se neotevřela: {detail}",
    "grants.on": "Spouštění příkazů z mých zařízení je zapnuté (vypneš ho v části Připojení).",
    "grants.off": "Spouštění příkazů z mých zařízení je vypnuté – zapíná se v části Připojení.",
    "grants.running": " Právě běží příkazů: {n}.",
    "grants.remove": "Odebrat povolení",
    "grants.remove_title": "Odebrat povolení zařízení {name}?",
    "grants.remove_text": "Běžící příkazy zařízení skončí a jeho další příkaz bude znovu chtít přístupové heslo.",
    "grants.remove_ok": "Odebrat",
    "grants.none": "Žádné zařízení nemá povolení.",

    "service.intro": "Spojení s prostředníkem (relay) a registrace tohoto zařízení. Relay jen spojuje – obsah nevidí.",
    "service.relay": "Relay",
    "service.realm": "Realm",
    "service.role": "Role zařízení",
    "role.client": "jen se připojuji",
    "role.server": "jen přijímám",
    "role.both": "obojí",
    "service.name": "Jméno zařízení",
    "service.hint": "Změna relay, realmu nebo role za běhu spojení odpojí a znovu připojí.",
    "service.save": "Uložit",
    "service.link": "Spojení",
    "service.connect": "Připojit",
    "service.disconnect": "Odpojit",
    "service.pin": "Klíč služby",
    "service.account": "Účet",
    "service.safety": "Otisk účtu",
    "service.device": "Toto zařízení",
    "service.fingerprint": "Otisk zařízení",
    "service.key_store": "Klíč zařízení",
    "service.list_label": "Seznam zařízení",
    "service.register": "Registrovat…",
    "service.join": "Přidat k účtu…",
    "service.reset": "Smazat účet z profilu…",
    "service.forget": "Zapomenout klíč služby…",
    "service.log": "Poslední události",
    "service.connected": "připojeno",
    "service.link.open": "otevřené",
    "service.link.connecting": "navazuje se",
    "service.link.waiting": "čeká na další pokus",
    "service.link.stopped": "zastavené",
    "service.last_close": " · poslední konec: {reason}",
    "service.pin_none": "zatím nepřipnut (připne se při prvním spojení)",
    "service.reg.registered": "registrováno",
    "service.reg.unregistered": "bez účtu",
    "service.reg.lost": "ztracen (odvoláno nebo účet založen znovu)",
    "service.key_store_software": "soubor v profilu (bez čipu)",
    "service.list": "verze {version} · {count} zařízení",
    "service.reset_title": "Smazat účet z profilu?",
    "service.reset_text": "Profil přijde o účet (klíč účtu a seznam zařízení); identita zařízení zůstane. Ostatní zařízení účtu ho budou " +
      "dál vést v seznamu, dokud ho neodvolají. Spojení s relay se odpojí.",
    "service.reset_ok": "Smazat účet",
    "service.forget_title": "Zapomenout klíč služby?",
    "service.forget_text": "Při dalším spojení se připne klíč, kterým se relay prokáže. Dělej to jen, když víš, že relay klíč opravdu změnil.",
    "service.forget_ok": "Zapomenout",

    "access.title": "Příkazy z mých zařízení",
    "access.label": "Spouštění příkazů",
    "access.allow": "dovolit spouštění příkazů z mých zařízení",
    "access.account": "Účet na tomto zařízení",
    "access.verifier": "Ověření hesla",
    "access.password_label": "Přístupové heslo",
    "access.password_button": "Nastavit nebo změnit…",
    "access.password_on": "nastavené (drží se v paměti do ukončení apssh)",
    "access.password_off": "nenastavené",
    "access.dialog_title": "Přístupové heslo k tomuto počítači",
    "access.dialog_text": "Tohle heslo chrání tuto stránku i spouštění příkazů z tvých dalších zařízení. Není to heslo ani PIN do systému. Drží se jen v paměti; při dalším spuštění se na něj apssh znovu zeptá v terminálu.",
    "access.dialog_new": "Nové heslo (aspoň 6 znaků)",
    "access.dialog_repeat": "Heslo znovu",
    "access.dialog_later": "Zrušit",
    "access.dialog_set": "Změnit heslo",
    "access.dialog_differ": "Hesla se neshodují.",
    "access.host_key": "Klíč hostitele SSH",
    "access.no_ssh": "Knihovna apssh je sestavená bez SSH – příkazy z jiných zařízení nejdou.",
    "access.client_role": "Role „jen se připojuji“ spojení nepřijímá – změň roli výše.",
    "access.test_verifier": "POZOR: hesla ověřuje TESTOVACÍ ověřovač (služba běží v testovacím režimu).",
    "access.default": "Po startu zapnuté, tady to můžeš vypnout. Přístupové heslo se zadává v terminálu při každém spuštění.",
    "verifier.windows": "Windows (heslo účtu)",
    "verifier.pam": "PAM (heslo účtu)",
    "verifier.apssh": "přístupové heslo nastavené v apssh",
    "verifier.none": "žádné – heslo nejde ověřit",
    "verifier.test": "testovací ověřovač",
    "verifier.unavailable": " · nedostupné",

    "settings.language": "Jazyk",
    "settings.language_hint": "Jazyk této stránky. Volba se pamatuje v tomto prohlížeči i v profilu.",
    "settings.log": "Úroveň logu",
    "settings.log_off": "vypnuto",
    "settings.log_hint": "Log je v souboru apssh.log ve složce profilu. Kódy, klíče ani e-mail do něj nejdou.",
    "settings.path": "Přímá cesta",
    "settings.path_relay": "jen přes relay",
    "settings.path_auto": "automaticky",
    "settings.path_hint": "Automaticky: data jdou mezi zařízeními napřímo, když to jejich sítě dovolí (UDP), jinak přes relay. V obou případech šifrovaná od konce ke konci.",
    "path.direct": "napřímo",
    "path.relay": "relay",
    "path.why": "Ne přímo: {why}",
    "path.why.off": "přímá cesta je v nastavení vypnutá",
    "path.why.recent_failure": "předchozí pokus o přímou cestu k tomuto počítači před chvílí selhal a zatím se neopakuje",
    "path.why.busy": "k tomuto počítači právě běží jiný pokus o přímou cestu",
    "path.why.helper_refused": "druhý počítač odmítl pomocný požadavek na přímou cestu, nebo na něj neodpověděl",
    "path.why.helper_not_opened": "pomocná relace pro přímou cestu se včas neotevřela",
    "path.why.no_answer": "druhý počítač včas neodpověděl na nabídku přímé cesty (starší verze?)",
    "path.why.no_address": "druhý počítač nenabídl pro přímou cestu žádnou adresu",
    "path.why.no_path": "po přímé cestě neprošel žádný paket (firewall, NAT nebo izolovaná Wi-Fi?)",
    "path.why.internal": "přímou cestu se na tomto počítači nepodařilo rozjet",
    "path.why.cancelled": "pokus o přímou cestu byl zrušen",
    "path.why.not_offered": "druhý počítač přímou cestu nenabídl, nebo se nenašla včas",
    "path.why.relay_first": "první data přišla přes relay",
    "settings.dir": "Složka nastavení",
    "settings.version_label": "Verze",
    "settings.version": "knihovna apssh {library} · služba {service}",

    "account.recreate_warning": "Pokud už účet máš, zvol „Přidat k existujícímu účtu“. Nové založení starý účet nahradí a ostatní zařízení ztratí přístup.",
    "account.use_existing": "Místo toho přidat k existujícímu účtu",
    "account.register_title": "Založit účet",
    "account.register_text": "Toto zařízení bude první v novém účtu. Na e-mail přijde odkaz; pak zadáš kód z autentikátoru v telefonu.",
    "account.email": "E-mail",
    "account.send_email": "Odeslat e-mail",
    "account.add_title": "Přidat k existujícímu účtu",
    "account.add_text": "Zadej e-mail účtu. Pak kód z autentikátoru a nakonec porovnáš párovací kód s počítačem, který je už v účtu a přidání schválí.",
    "account.account_email": "E-mail účtu",
    "account.send_request": "Odeslat žádost",
    "account.confirm_email_title": "Založit účet – potvrď e-mail",
    "account.confirm_email_text": "E-mail je odeslaný. Otevři odkaz v něm. Stránka relay ukáže kód – musí být stejný jako tento:",
    "account.code_differs": "Když se kód liší, odkaz neotvírej a registraci zruš.",
    "account.cancel_registration": "Zrušit registraci",
    "account.hide": "Skrýt",
    "account.reg_code_title": "Založit účet – kód z autentikátoru",
    "account.reg_code_text": "E-mail je potvrzený. Zadej kód z autentikátoru v telefonu (při první registraci ho nastavíš podle stránky relay).",
    "account.code_label": "Kód z autentikátoru",
    "account.confirm": "Potvrdit",
    "account.add_code_title": "Přidat k účtu – kód z autentikátoru",
    "account.add_code_text": "Zadej kód z autentikátoru účtu.",
    "account.cancel_add": "Zrušit přidání",
    "account.pairing_title": "Přidat k účtu – párovací kód",
    "account.pairing_text": "Počítač v účtu teď ukazuje párovací kód. Porovnej ho s tímto. Musí být úplně stejný.",
    "account.code_matches": "Kód souhlasí",
    "account.approval_title": "Přidat k účtu – čeká na schválení",
    "account.approval_text": "Na počítači v účtu zvol „Kód souhlasí – přidat“. Tady se pak účet sám dokončí.",
    "account.done": "Hotovo",
    "account.not_done": "Nedokončeno",
    "account.safety": "Otisk účtu (stejný na všech zařízeních účtu):",
    "account.in_progress": "Probíhá",

    "rename.title": "Přejmenovat {name}",
    "rename.new_name": "Nové jméno",
    "rename.note": "Jméno je v podepsaném seznamu zařízení účtu; přejmenovat jde jen z počítače, který je online.",
    "rename.ok": "Přejmenovat",

    "exec.intro": "Příkaz spustí shell účtu na cílovém zařízení (Windows PowerShell, Mac zsh), bez terminálu. " +
      "Výstup přijde, až příkaz skončí (nejdéle 2 min).",
    "exec.command": "Příkaz",
    "exec.password_note": "Heslo nastavené v apssh na cíli (ne jeho heslo ani PIN do systému). Jde šifrovaně až na cíl – relay ho nevidí. Cíl ho chce jen poprvé; pak má toto zařízení povolení, dokud ho neukončíš.",
    "exec.output": "Výstup příkazu",
    "exec.end_access": "Ukončit povolení",
    "exec.end_access_title": "Cíl zapomene povolení tohoto zařízení; příští příkaz bude chtít heslo",
    "exec.title": "Příkaz na zařízení {name}",
    "exec.password_label": "Přístupové heslo zařízení {name}",
    "exec.run": "Spustit",
    "exec.running": "Běží…",
    "exec.starting": "Spouštím…",
    "exec.starting_password": "Spouštím s heslem…",
    "exec.done": "Hotovo.",
    "exec.failed": "Nepovedlo se.",
    "exec.ending": "Ukončuji povolení…",
    "exec.ended": "Povolení ukončeno – příští příkaz bude chtít heslo.",
    "exec.stdout_truncated": "\n… stdout zkrácen (víc než 256 KiB)\n",
    "exec.stderr_truncated": "\n… stderr zkrácen (víc než 256 KiB)\n",
    "exec.exit": "[návratový kód {code}{signal}{password}]",
    "exec.exit_unknown": "neznámý",
    "exec.signal": ", signál {signal}",
    "exec.password_accepted": " · heslo přijato, zařízení má povolení",
    "exec.reason.password_required": "Cíl chce své přístupové heslo (to, které je na něm nastavené v apssh). Zadej ho a spusť znovu.",
    "exec.reason.bad_password": "Heslo nesouhlasí. Po třetím špatném hesle cíl toto zařízení na 15 minut zablokuje.",
    "exec.reason.policy_denied": "Cíl má spouštění příkazů vypnuté. Nastav na něm v apssh přístupové heslo, nebo příkazy zapni v části Připojení.",
    "exec.reason.verifier_unavailable": "Cíl neumí heslo ověřit (nemá nastavené přístupové heslo).",
    "exec.reason.host_key_mismatch": "Klíč hostitele SSH na cíli nesouhlasí s klíčem z ověřené relace – spojení ukončeno.",
    "exec.reason.account_locked": "Systém cíle hlásí, že jeho účet je zamčený – heslo nebylo přijato.",
    "exec.reason.password_expired": "Heslo nebo účet na cíli vypršel – nejdřív ho na cíli změň.",
    "exec.reason.account_restricted": "Účet na cíli se takto přihlásit nesmí (pravidla systému cíle).",
    "exec.reason.blocked": "Příliš mnoho špatných hesel – cíl toto zařízení blokuje ještě asi {minutes} min. Během blokace heslo vůbec neověřuje.",
    "exec.reason.offline": "Cílové zařízení je offline nebo není v seznamu zařízení účtu.",
    "exec.reason.timeout": "Vypršel čas (spojení s cílem nebo příkaz trval moc dlouho).",

    "lib.Io": "Spojení s relay není otevřené",
    "lib.InvalidArgument": "Teď to nejde",
    "lib.NotFound": "Nenalezeno (zařízení je možná offline)",
    "lib.Busy": "Zaneprázdněno",
    "lib.Timeout": "Vypršel čas",
    "lib.VerificationFailed": "Ověření selhalo",
    "lib.Unsupported": "Nepodporováno",
    "lib.unknown": "Chyba knihovny",

    "relay.bad_code": "Kód z autentikátoru nesouhlasí – zadej ho znovu.",
    "relay.expired": "Platnost žádosti vypršela – začni znovu.",
    "relay.peer_offline": "Žádný počítač účtu není online. Schválit nové zařízení musí počítač, který už v účtu je.",
    "relay.rate_limited": "Příliš mnoho pokusů – chvíli počkej.",
    "relay.already_resolved": "Žádost už vyřídilo jiné zařízení.",
    "relay.stale_list": "Seznam zařízení se mezitím změnil – zkus to znovu.",
    "relay.not_allowed": "Relay operaci nepovolil.",
    "relay.other": "Relay operaci odmítl ({error}).",
    "relay.retry_after": " Zkus to znovu za {seconds} s.",

    "op.connect": "připojení",
    "op.disconnect": "odpojení",
    "op.settings": "nastavení",
    "op.rename": "přejmenování",
    "op.registration": "registrace",
    "op.registration_cancel": "zrušení registrace",
    "op.device_add": "přidání zařízení",
    "op.pairing_code": "párovací kód",
    "op.device_add_discard": "zrušení přidání",
    "op.approve": "schválení",
    "op.reject": "zamítnutí",
    "op.revoke": "odvolání",
    "op.account_reset": "smazání účtu",
    "op.service_key_forget": "zapomenutí klíče služby",
    "op.incoming_accept": "přijetí relace",
    "op.incoming_reject": "odmítnutí relace",
    "op.allow_exec": "povolení příkazů",
    "op.register": "registrace",
    "op.register_confirm": "potvrzení registrace",
    "op.device_add_confirm": "potvrzení přidání",

    "outcome.registration_completed": "Účet je založen.",
    "outcome.registration_ended": "Registrace skončila bez účtu ({reason}).",
    "outcome.device_add_completed": "Zařízení je v účtu.",
    "outcome.device_add_ended": "Přidání skončilo bez výsledku ({reason}).",
    "outcome.account_lost": "Relay toto zařízení v účtu nezná (odvoláno nebo účet založen znovu).",

    "err.http_status": "Chyba {status}",
    "err.unknown": "Neznámá chyba.",
    "err.host_not_allowed": "Nepovolený Host.",
    "err.origin_not_allowed": "Cizí Origin.",
    "err.cross_site": "Požadavek z cizího webu.",
    "err.token_mismatch": "Chybí nebo nesouhlasí token sezení.",
    "err.json_required": "Akce chce application/json.",
    "err.not_json": "Tělo není JSON.",
    "err.not_object": "Tělo musí být objekt JSON.",
    "err.unknown_action": "Neznámá akce.",
    "err.not_found": "Nenalezeno.",
    "err.method_not_allowed": "Metoda není povolená.",
    "err.body_too_large": "Tělo požadavku je příliš velké.",
    "err.headers_too_large": "Hlavičky požadavku jsou příliš velké.",
    "err.bad_request": "Neplatný požadavek.",
    "err.target_too_long": "Adresa požadavku je příliš dlouhá.",
    "err.not_implemented": "Není implementováno.",
    "err.version_unsupported": "Verze HTTP není podporovaná.",
    "err.request_timeout": "Požadavek nedorazil včas.",
    "err.busy": "Služba je zaneprázdněná – zkus to za chvíli.",
    "err.too_many_streams": "Příliš mnoho otevřených oken.",
    "err.invalid_field": "Chybí nebo je neplatné pole {field}.",
    "err.invalid_code": "Kód z autentikátoru jsou číslice (obvykle 6).",
    "err.invalid_hex": "Neplatné {field}.",
    "err.invalid_command": "Příkaz je povinný text do {max} znaků.",
    "err.invalid_password": "Heslo musí být text do {max} znaků.",
    "err.invalid_access_password": "Přístupové heslo musí mít aspoň {min} znaků.",
    "err.no_access_password": "Nejdřív nastav přístupové heslo tohoto počítače.",
    "err.test_verifier": "Služba běží s testovacím ověřovačem.",
    "err.unknown_setting": "Neznámé nastavení: {keys}.",
    "err.setting_not_text": "Hodnoty nastavení musí být text.",
    "err.invalid_role": "Role musí být client, server nebo both.",
    "err.invalid_log_level": "Neznámá úroveň logu.",
    "err.invalid_language": "Jazyk musí být en nebo cs.",
    "err.empty_name": "Jméno zařízení nesmí být prázdné.",
    "err.invalid_test_size": "Velikost zkoušky musí být 0 až {max} B.",
    "err.invalid_allow": "Pole allow musí být true nebo false.",
    "err.service_key_mismatch": "Relay se prokázal jiným klíčem služby, než jaký má profil připnutý. Spojení se neotevřelo.",
    "err.server_role": "Zařízení s rolí „jen přijímám“ se nepřipojuje.",
    "err.test_running": "Zkouška s tímto zařízením už běží.",
    "err.exec_running": "Na tomto zařízení už jeden příkaz běží.",
    "err.incoming_gone": "Žádost už není (vypršela nebo ji druhá strana zrušila).",
    "err.application_unsupported": "Aplikace {application} zatím není.",
    "err.session_not_open": "Relace není otevřená.",
    "err.no_ssh": "Příkazy na jiném zařízení tato knihovna neumí (je sestavená bez SSH).",
    "err.access_failed": "Služba příkazů se neotevřela: {detail}",
    "err.no_grant": "Zařízení povolení nemá.",
    "err.end_access_failed": "Povolení se nepodařilo ukončit: {reason}"
  }
};

let language = "en";
let language_chosen = false;          // true = jazyk zvolen v tomto prohlizeci (localStorage)

const has_text = (key) => Object.prototype.hasOwnProperty.call(TEXTS.en, key);

// Text v aktualnim jazyce; chybi v cs -> en -> klic. {jmeno} nahradi parametr (pole -> "a, b").
function t(key, params) {
  const table = TEXTS[language] || TEXTS.en;
  let text = Object.prototype.hasOwnProperty.call(table, key) ? table[key] : (has_text(key) ? TEXTS.en[key] : key);
  if (params) {
    text = text.replace(/\{([a-z_]+)\}/g, (whole, name) => {
      if (!Object.prototype.hasOwnProperty.call(params, name)) return whole;
      const value = params[name];
      if (value === null || value === undefined) return "";
      return Array.isArray(value) ? value.join(", ") : String(value);
    });
  }
  return text;
}

const locale = () => LOCALES[language] || LOCALES.en;

// Staticke texty stranky (data-i18n*), jazyk dokumentu a text brany.
function apply_language() {
  document.documentElement.lang = language;
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
  for (const node of document.querySelectorAll("[data-i18n-title]")) node.title = t(node.dataset.i18nTitle);
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) node.placeholder = t(node.dataset.i18nPlaceholder);
  for (const node of document.querySelectorAll("[data-i18n-aria-label]")) node.setAttribute("aria-label", t(node.dataset.i18nAriaLabel));
  if (gate_key) $("gate_text").textContent = t(gate_key);
  const select = $("settings_language");
  if (select && document.activeElement !== select) select.value = language;
}

function stored_language() {
  try {
    const value = localStorage.getItem(LANGUAGE_KEY);
    return LANGUAGES.includes(value) ? value : "";
  } catch (error) {
    return "";                         // uloziste nedostupne (soukrome okno, zasady prohlizece)
  }
}

function init_language() {
  const stored = stored_language();
  if (stored) { language = stored; language_chosen = true; }
  apply_language();
}

// Jazyk profilu (snimek) plati, dokud uzivatel v tomto prohlizeci nic nezvolil. Vola se z render().
function follow_profile_language() {
  if (language_chosen || !S()) return;
  const wanted = ((S().status || {}).settings || {}).language;
  if (!LANGUAGES.includes(wanted) || wanted === language) return;
  language = wanted;
  apply_language();
  refresh_dialogs();
}

function choose_language(value) {
  if (!LANGUAGES.includes(value)) return;
  language = value;
  language_chosen = true;
  try {
    localStorage.setItem(LANGUAGE_KEY, value);
  } catch (error) {
    // uloziste nedostupne - volba plati do zavreni stranky (a v profilu)
  }
  apply_language();
  refresh_dialogs();
  render();
  if (S()) act("settings", { values: { language: value } });
}

// --- texty chyb podle kodu ---

const params_of = (value) => (value && typeof value === "object" && !Array.isArray(value)) ? value : {};

// Chyba knihovny: uvod podle jmena chyby C API + ": " + anglicky text knihovny.
function library_text(params) {
  const name = typeof params.name === "string" ? params.name : "";
  const lead = name ? (has_text("lib." + name) ? t("lib." + name) : name) : "";
  const detail = typeof params.detail === "string" ? params.detail : "";
  if (lead && detail) return lead + ": " + detail;
  return lead || detail || t("lib.unknown");
}

// Duvod odmitnuti prikazu na jinem zarizeni (vysledek exec, end_access_failed).
function exec_reason_text(reason, params, fallback) {
  if (reason === "library_error") return library_text(params);
  if (reason === "blocked") return t("exec.reason.blocked", { minutes: params.minutes || 15 });
  if (typeof reason === "string" && has_text("exec.reason." + reason)) return t("exec.reason." + reason, params);
  return fallback || t("exec.failed");
}

function relay_text(code, params) {
  const base = has_text("relay." + code) ? t("relay." + code) : t("relay.other", { error: code });
  return base + (params.retry_after ? t("relay.retry_after", { seconds: params.retry_after }) : "");
}

// Chyba ze sluzby (odpoved akce) podle kodu; neznamy kod -> anglicky text sluzby.
function error_text(code, params, fallback) {
  if (code === "library_error") return library_text(params);
  if (code === "service_key_mismatch")
    return t("err.service_key_mismatch") + (params.detail ? " (" + params.detail + ")" : "");
  if (code === "end_access_failed") {
    const inner = Object.assign({}, params);
    delete inner.reason;
    return t("err.end_access_failed", { reason: exec_reason_text(params.reason, inner, inner.detail || "") });
  }
  if (typeof code === "string" && has_text("err." + code)) return t("err." + code, params);
  if (typeof code === "string" && has_text("relay." + code)) return relay_text(code, params);
  return fallback || code || t("err.unknown");
}

// Jedna zprava: {key, params} = mistni text; {reason, ...} = vysledek exec; {error, ...} = chyba sluzby.
function message(info) {
  if (!info) return "";
  if (info.key) return t(info.key, info.params);
  if (info.reason !== undefined) return exec_reason_text(info.reason, params_of(info.params), info.text);
  return error_text(info.error, params_of(info.params), info.text);
}

// failure ze snimku: kod od relay (operation_failed) nebo mistni (library_error, service_key_mismatch).
function failure_reason(failure) {
  const code = failure.error;
  const params = params_of(failure.params);
  if (typeof code !== "string" || !code) return failure.text || "";
  if (has_text("relay." + code)) return relay_text(code, params);
  if (code === "library_error" || code === "service_key_mismatch" || has_text("err." + code)) return error_text(code, params, failure.text);
  return relay_text(code, params);
}

function operation_text(operation) {
  if (!operation) return "";
  return has_text("op." + operation) ? t("op." + operation) : String(operation);
}

function failure_text(failure) {
  const operation = operation_text(failure.operation);
  return (operation ? operation + ": " : "") + failure_reason(failure);
}

function outcome_text(outcome) {
  const code = outcome.code;
  if (typeof code === "string" && has_text("outcome." + code)) return t("outcome." + code, params_of(outcome.params));
  return outcome.text || "";
}

function test_error_text(test) {
  const code = test.error;
  const params = params_of(test.params);
  if (code === "library_error") return library_text(params);
  if (code === "no_answer") return library_text(params) + t("test.err.no_answer_suffix");
  if (code === "returned_short")
    return t("test.err.returned_short", { returned: params.returned, size: params.size, differs: params.differs ? t("test.err.differs") : "" });
  if (typeof code === "string" && has_text("test.err." + code)) return t("test.err." + code, params);
  return test.text || code || "";
}

// --- spojeni se sluzbou ---

class ServiceFailure extends Error {
  constructor(info) {
    super(info.text || info.key || info.error || "error");
    this.info = info;
  }
}

function failure_info(data, status) {
  if (data && typeof data.error === "string")
    return { error: data.error, text: typeof data.text === "string" ? data.text : "", params: params_of(data.params) };
  return { key: "err.http_status", params: { status } };
}

const backend = {
  state: null,
  online: false,
  listeners: [],
  token: "",
  session: "",      // klic prihlaseni heslem (sessionStorage)

  subscribe(listener) { this.listeners.push(listener); },
  emit() { for (const listener of this.listeners) listener(this.state); },

  headers(json) {
    const headers = { "Authorization": "Bearer " + this.token };
    if (this.session) headers["X-Ap-Session"] = this.session;
    if (json) headers["Content-Type"] = "application/json";
    return headers;
  },

  // Akce: vrati novy snimek stavu, chyba = ServiceFailure s kodem od sluzby (info).
  async call(name, body = {}) {
    let response;
    try {
      response = await fetch("/api/" + name, { method: "POST", headers: this.headers(true), body: JSON.stringify(body),
                                               cache: "no-store", credentials: "omit" });
    } catch (error) {
      throw new ServiceFailure({ key: "gate.no_response" });
    }
    const data = await response.json().catch(() => ({}));
    if (response.status === 401) gate("gate.token_mismatch");
    if (data.error === "login_required") login_gate();
    if (!response.ok) throw new ServiceFailure(failure_info(data, response.status));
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
      throw new ServiceFailure({ key: "gate.no_response" });
    } finally {
      body.password = undefined;
    }
    const data = await response.json().catch(() => ({}));
    if (response.status === 401) gate("gate.token_mismatch");
    if (!response.ok) throw new ServiceFailure(failure_info(data, response.status));
    return data;
  },

  // Proud udalosti (text/event-stream pres fetch, aby token sel hlavickou, ne v adrese).
  async stream() {
    for (;;) {
      try {
        const response = await fetch("/api/events", { headers: this.headers(false), cache: "no-store", credentials: "omit" });
        if (response.status === 401) {
          gate("gate.token_mismatch");
          return;
        }
        if (response.status === 403) {
          login_gate();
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
    if (view && views.some((entry) => entry.id === view[1])) { current_view = view[1]; view_chosen = true; }
    if (match) {
      sessionStorage.setItem(TOKEN_KEY, match[1]);
      history.replaceState(null, "", location.pathname);       // token zmizi z adresy
    }
    this.token = sessionStorage.getItem(TOKEN_KEY) || "";
    this.session = sessionStorage.getItem(SESSION_KEY) || "";
    if (!this.token) {
      gate("gate.missing_token");
      return false;
    }
    this.stream();
    return true;
  },

  async login(password) {
    const response = await fetch("/api/login", { method: "POST", headers: this.headers(true), body: JSON.stringify({ password }),
                                                 cache: "no-store", credentials: "omit" }).catch(() => null);
    if (!response) return "gate.no_response";
    const data = await response.json().catch(() => ({}));
    if (response.status === 401) return "gate.token_mismatch";
    if (!response.ok) return response.status === 429 ? "gate.login_blocked" : "gate.login_failed";
    this.session = data.session;
    sessionStorage.setItem(SESSION_KEY, data.session);
    this.stream();
    return "";
  }
};

// --- pomocne ---

// Poradi podle pouziti: pripojeni a ucet, zarizeni, akce, nastaveni (viz docs/gui-flow.md).
const views = [
  { id: "service",  title: "nav.setup",    roles: ["client", "both", "server"] },
  { separator: true },
  { id: "devices",  title: "nav.devices",  roles: ["client", "both", "server"] },
  { separator: true },
  { id: "files",    title: "nav.files",    roles: ["client", "both"] },
  { id: "tunnels",  title: "nav.tunnels",  roles: ["client", "both"] },
  { id: "sessions", title: "nav.sessions", roles: ["client", "both"], count: () => outgoing_sessions().length },
  { id: "incoming", title: "nav.incoming", roles: ["server", "both"], count: () => S().pending_incoming.length + incoming_sessions().length },
  { id: "map",      title: "nav.map",      roles: ["client", "both", "server"] },
  { separator: true },
  { id: "settings", title: "nav.settings", roles: ["client", "both", "server"] }
];

const $ = (id) => document.getElementById(id);
const element = (tag, properties = {}, children = []) => {
  const node = Object.assign(document.createElement(tag), properties);
  for (const child of [].concat(children)) node.append(child);
  return node;
};
const S = () => backend.state;
let current_view = "devices";
let view_chosen = false;             // odkaz #view=... nebo prvni vykresleni uz zvolilo cast
let local_error = null;              // zprava (viz message) z posledni nepovedene akce
let gate_key = "";
let account_mode = "register";
let account_phase_shown = "";
let service_form_dirty = false;
let rename_target = null;
let confirm_action = null;
let confirm_texts = null;            // {title: [klic, parametry], text: klic, ok: klic}
const dismissed_requests = new Set();
const incoming_deadlines = new Map();

// Stranka chce pristupove heslo (zadane v terminalu pri startu).
function login_gate() {
  gate_key = "gate.login";
  $("gate_text").textContent = t(gate_key);
  $("gate_error").textContent = "";
  $("gate_login").hidden = false;
  $("gate").hidden = false;
  $("app").hidden = true;
  $("gate_password").focus();
}

async function submit_login(event) {
  event.preventDefault();
  const field = $("gate_password");
  const problem = await backend.login(field.value);
  field.value = "";
  $("gate_error").textContent = problem ? t(problem) : "";
  if (!problem) $("gate_login").hidden = true;
}

function gate(key) {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(SESSION_KEY);
  $("gate_login").hidden = true;
  gate_key = key;
  $("gate_text").textContent = t(key);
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
const app_label = (application) => application === S().test_application ? t("app.test")
  : (application === S().access_application ? t("app.access") : application);
const class_label = (device_class) => t(device_class === "phone" ? "class.phone" : "class.computer");
const EXEC_SHOWN_MAX = 256 * 1024;     // znaku z kazdeho proudu ve vystupu (sluzba uz posila nejvys 256 KiB)
let exec_target = null;
const outgoing_sessions = () => S().sessions.filter((session) => !session.incoming);
const incoming_sessions = () => S().sessions.filter((session) => session.incoming);
const role = () => S().status.settings.role;
// "relay" nebo "direct <adresa>:<port>"
const path_class = (path) => (path || "").startsWith("direct") ? "path-direct" : "path-relay";
const path_text = (path) => (path || "").startsWith("direct") ? (t("path.direct") + path.slice(6)) : t("path.relay");
// Proc data nejdou primo (jen u relay a znameho duvodu); "" = nic k ukazani. Podrobnost z knihovny je anglicky.
function path_why(item) {
  const reason = item && item.path_reason;
  if ((item && item.path || "").startsWith("direct") || !reason || reason === "not_eligible") return "";
  const known = has_text("path.why." + reason);
  const why = known ? t("path.why." + reason) : (item.path_detail || reason);
  return t("path.why", { why }) + (known && item.path_detail ? " (" + item.path_detail + ")" : "");
}
// Bunka s cestou: text cesty a pod nim male vysvetleni, proc to neni primo.
function path_cell(item, prefix = "", properties = {}) {
  const why = path_why(item);
  const cell = element("td", { ...properties, textContent: prefix + path_text(item.path) });
  if (why) {
    cell.append(element("div", { className: "muted why", textContent: why }));
    cell.title = why;
  }
  return cell;
}

function time_text(ms) {
  if (!ms) return "";
  const date = new Date(ms > 1e12 ? ms : Date.now());
  return date.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });
}
const number = (value, digits) => Number(value).toLocaleString(locale(),
  { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false });
function bytes_text(count) {
  if (count >= 1 << 20) return number(count / (1 << 20), 1) + " MiB";
  if (count >= 1024) return number(count / 1024, 1) + " KiB";
  return count + " B";
}

async function act(name, body) {
  try {
    local_error = null;
    return await backend.call(name, body);
  } catch (error) {
    local_error = error.info || { key: "err.unknown" };
    render();
    return null;
  }
}

// --- vykresleni ---

function show(view_id) {
  current_view = view_id;
  render_nav();
  for (const view of views) if (view.id) $("view_" + view.id).hidden = view.id !== current_view;
  render_map();
}

function render_nav() {
  const visible = views.filter((view) => view.separator || view.roles.includes(role()));
  if (!visible.some((view) => view.id === current_view)) current_view = "devices";
  const nav = $("nav");
  nav.replaceChildren();
  for (const view of visible) {
    if (view.separator) { nav.append(element("div", { className: "sep" })); continue; }
    const button = element("button", { type: "button" }, element("span", { textContent: t(view.title) }));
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
  if (!backend.online) text = t("header.no_service");
  else if (status.connected) { dot = "ok"; text = t("header.connected", { relay: settings.relay }) + (status.proxy ? " · " + t("header.proxy", { proxy: status.proxy }) : ""); }
  else if (status.started) {
    dot = "warn";
    text = t("header.connecting", { relay: settings.relay }) + (status.attempt > 1 ? t("header.attempt", { n: status.attempt }) : "");
  }
  else text = settings.relay ? t("header.disconnected", { relay: settings.relay }) : t("header.no_relay");
  $("relay_dot").className = "dot " + dot;
  $("relay_text").textContent = text + (settings.realm ? " · " + settings.realm : "");
  const account = { registered: t("header.account", { id: short_id(status.user_id.replace(/^u_/, "")) }),
                    unregistered: t("header.unregistered"), lost: t("header.lost") };
  $("account_text").textContent = (account[status.registration] || status.registration) + " · " + settings.name;
}

function render_banner() {
  const failure = S().failure;
  const text = local_error ? message(local_error) : (failure && !$("account_dialog").open ? failure_text(failure) : "");
  $("banner").hidden = !text;
  $("banner_text").textContent = text;
}

function render_requests() {
  const requests = S().pending_requests;
  $("requests").replaceChildren(...requests.map((request) => {
    const open = element("button", { className: "btn primary", type: "button", textContent: t("requests.compare") });
    open.addEventListener("click", () => { dismissed_requests.delete(request.pairing_id); open_pairing(request); });
    return element("div", { className: "banner info" }, [
      element("span", { textContent: t("requests.text", { name: request.device_name }) }),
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
  $("pairing_meta").textContent = t("pairing.meta_class", { kind: class_label(request.device_class) }) +
    (request.client_address ? t("pairing.meta_address", { address: request.client_address }) : "") +
    (request.replaces_device_id ? t("pairing.meta_replaces", { id: short_id(request.replaces_device_id) }) : "");
  if (!dialog.open) dialog.showModal();
}

// Duvod, proc nejde zakladat ucet ani se pridat k uctu ("" = jde). Poradi viz docs/gui-flow.md.
function account_blocker() {
  const status = S().status;
  if (!status.settings.relay) return "reason.no_relay";
  if (!status.connected) return status.started ? "reason.connecting" : "reason.not_connected";
  if (status.pending !== "none") return "reason.pending";
  return "";
}

// Pruvodce hotov = zarizeni je v uctu a nic se nerozdelalo.
const setup_complete = () => S().status.registration === "registered" && S().status.pending === "none";
const STEP4_PENDING = ["device_add_waiting_pairing", "device_add_waiting_approval", "registration_waiting_account"];

// Reset ztraceneho uctu a zpet na pridani (pripojeni se resetem zavre, pruvodce zacne u pripojeni / uctu).
function fix_lost_account() {
  ask(["service.reset_title"], "service.reset_text", "wizard.lost_ok", async () => {
    account_mode = "add";
    if (await act("account/reset")) show("service");
  });
}

// Karta na strance Zarizeni: jen rozcestnik; kroky jsou v casti Pripojeni.
function render_onboarding() {
  const status = S().status;
  const box = $("onboarding");
  const pending = status.pending !== "none";
  box.hidden = status.registration === "registered" && !pending;
  if (box.hidden) return;
  const relay = !!status.settings.relay;
  if (pending) {
    $("onboarding_title").textContent = t(status.pending.startsWith("registration") ? "onboarding.pending_registration" : "onboarding.pending_add");
    $("onboarding_text").textContent = t("onboarding.pending_text");
  } else if (status.registration === "lost") {
    $("onboarding_title").textContent = t("onboarding.lost_title");
    $("onboarding_text").textContent = t("onboarding.lost_text");
  } else {
    $("onboarding_title").textContent = t("onboarding.new_title");
    $("onboarding_text").textContent = relay ? t("onboarding.new_text") : t("onboarding.no_relay");
  }
  $("onboarding_reset").hidden = pending || status.registration !== "lost";
  $("onboarding_service").textContent = pending ? t("onboarding.continue") : t("onboarding.open_service");
}

// Pruvodce prvnim pripojenim (nahore v casti Pripojeni): cte jen stav sluzby.
function render_wizard() {
  const status = S().status;
  const settings = status.settings;
  const registered = status.registration === "registered";
  const lost = status.registration === "lost";
  const pending = status.pending;
  const complete = setup_complete();
  $("wizard").hidden = complete;
  $("setup_done").hidden = !complete;
  if (complete) {
    $("setup_done_text").textContent = t(status.connected ? "setup_done.on" : "setup_done.off", { relay: settings.relay });
    return;
  }
  const relay = !!settings.relay;
  const in_step4 = STEP4_PENDING.includes(pending);
  const done = [relay, status.connected, registered, registered && !in_step4 && pending === "none", false];
  let current = 5;
  if (!relay) current = 1;
  else if (!status.connected) current = 2;
  else if (in_step4) current = 4;
  else current = 3;
  const reason = account_blocker();
  const texts = [
    relay ? t("wizard.s1_set", { relay: settings.relay, name: settings.name }) : t("wizard.s1_none"),
    status.connected ? t("wizard.s2_on", { relay: settings.relay })
      : (status.started ? t("wizard.s2_connecting", { relay: settings.relay }) + (status.attempt > 1 ? t("header.attempt", { n: status.attempt }) : "") : t("wizard.s2_off")) +
        (status.close_reason && status.close_reason !== "none" ? t("service.last_close", { reason: status.close_reason }) : ""),
    !status.connected && !registered ? t("wizard.s3_wait")
      : lost ? t("wizard.s3_lost") : (registered ? t("wizard.s3_done") : (pending !== "none" && !in_step4 ? t("wizard.s3_pending") : t("wizard.s3_none"))),
    pending === "device_add_waiting_pairing" ? t("wizard.s4_pairing") : (in_step4 ? t("wizard.s4_approval") : t("wizard.s4_na")),
    t("wizard.s5_wait")
  ];
  for (let n = 1; n <= 5; n++) {
    const item = $("step_" + n);
    const state = n === current ? "current" : (done[n - 1] ? "done" : "todo");
    item.className = "step " + state;
    if (state === "current") item.setAttribute("aria-current", "step"); else item.removeAttribute("aria-current");
    $("step_" + n + "_tag").textContent = state === "current" ? t("wizard.now") : (state === "done" ? t("wizard.done") : "");
    $("step_" + n + "_tag").hidden = state === "todo";
    $("step_" + n + "_text").textContent = texts[n - 1];
    if ($("step_" + n + "_body")) $("step_" + n + "_body").hidden = state !== "current";
  }
  // krok 1: pole se neprepisuji, kdyz uzivatel pise
  for (const [id, value] of [["wiz_relay", settings.relay], ["wiz_name", settings.name]])
    if (document.activeElement !== $(id) && !$(id).dataset.dirty) $(id).value = value;
  // krok 2
  $("wiz_connect").disabled = !relay || status.started;
  $("wiz_connect_reason").textContent = !relay ? t("reason.no_relay") : "";
  // krok 3
  const pending3 = pending !== "none";
  $("wiz_choose").hidden = pending3 || lost;
  $("wiz_warning").hidden = pending3 || lost;
  $("wiz_continue").hidden = !pending3 || in_step4;
  $("wiz_reset").hidden = !lost || pending3;
  $("wiz_create").disabled = $("wiz_join").disabled = !!reason;
  $("wiz_reason").textContent = reason && !pending3 && !lost ? t(reason) : "";
  $("wiz_create").title = $("wiz_join").title = reason ? t(reason) : "";
  // krok 4
  const pairing = pending === "device_add_waiting_pairing";
  $("wiz_code").hidden = !pairing;
  $("wiz_code_matches").hidden = !pairing;
  if (pairing)
    $("wiz_code").replaceChildren(...(status.pairing_code_display || groups(status.pairing_code)).split(/\s+/).filter(Boolean)
      .map((group) => element("span", { textContent: group })));
}

function test_line(test) {
  if (!test) return null;
  const texts = {
    connecting: ["", "test.connecting"],
    waiting_peer: ["", "test.waiting_peer"],
    measuring: ["", "test.measuring"]
  };
  if (test.phase === "done") {
    let text = t("test.done", { setup: number(test.setup_s, 2), rtt: number(test.rtt_ms, 1) });
    if (test.bytes) text += t("test.transfer", { bytes: bytes_text(test.bytes), seconds: number(test.seconds, 2) }) +
      (test.mib_s ? t("test.speed", { speed: number(test.mib_s, 2) }) : "");
    if (test.path) text += " · " + path_text(test.path);
    const why = path_why(test);
    return element("div", { className: "test ok", textContent: text + (why ? " · " + why : "") });
  }
  if (test.phase === "failed")
    return element("div", { className: "test bad", textContent: t("test.failed", { reason: test_error_text(test) }), role: "status" });
  const [kind, key] = texts[test.phase] || ["", ""];
  return element("div", { className: "test " + kind, textContent: key ? t(key) : test.phase, role: "status" });
}

// --- graf prenosu dat (poslednich 60 s): nahoru = ke me, dolu = ode me ---

const TRAFFIC_SECONDS = 60;

function bytes_text(value) {
  const units = ["B", "kB", "MB", "GB"];
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) { value /= 1000; unit++; }
  return value.toLocaleString(locale(), { maximumFractionDigits: unit && value < 10 ? 1 : 0 }) + " " + units[unit];
}

const svg = (tag, attributes = {}, children = []) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  for (const child of [].concat(children)) node.append(child);
  return node;
};

// Soucet zaznamu (vlastni karta = vsechna zarizeni); vzorky se zarovnavaji od nejnovejsiho.
function traffic_of(device) {
  const all = S().traffic || {};
  const entries = device.this_device ? Object.values(all) : (all[device.device_id] ? [all[device.device_id]] : []);
  const sum = { received: 0, sent: 0, recent: Array.from({ length: TRAFFIC_SECONDS }, () => [0, 0]) };
  for (const entry of entries) {
    sum.received += entry.received;
    sum.sent += entry.sent;
    const offset = TRAFFIC_SECONDS - entry.recent.length;
    entry.recent.forEach((sample, index) => { sum.recent[offset + index][0] += sample[0]; sum.recent[offset + index][1] += sample[1]; });
  }
  return sum;
}

function traffic_chart(device) {
  const data = traffic_of(device);
  const peak = Math.max(1, ...data.recent.flat());
  const chart = svg("svg", { viewBox: "0 0 240 48", preserveAspectRatio: "none", class: "traffic-chart", role: "img",
                             "aria-label": t("traffic.label") });
  chart.append(svg("line", { x1: 0, x2: 240, y1: 24, y2: 24, class: "traffic-axis" }));
  data.recent.forEach(([received, sent], index) => {
    if (!received && !sent) return;
    const bar = (value, up) => {
      const height = value ? Math.max(1.5, 22 * value / peak) : 0;
      return svg("rect", { x: index * 4, width: 3, y: up ? 23 - height : 25, height, class: up ? "traffic-in" : "traffic-out" });
    };
    const when = svg("title", {}, t("traffic.sample", { seconds: TRAFFIC_SECONDS - 1 - index, in: bytes_text(received), out: bytes_text(sent) }));
    chart.append(svg("g", {}, [when, svg("rect", { x: index * 4, width: 4, y: 0, height: 48, fill: "transparent" }),
                               bar(received, true), bar(sent, false)]));
  });
  const legend = element("div", { className: "traffic-legend" }, [
    element("span", {}, [element("i", { className: "key traffic-in" }), t("traffic.in", { total: bytes_text(data.received) })]),
    element("span", {}, [element("i", { className: "key traffic-out" }), t("traffic.out", { total: bytes_text(data.sent) })])]);
  return element("div", { className: "traffic", title: t("traffic.title") }, [chart, legend]);
}

function render_devices() {
  const status = S().status;
  const can_connect = role() !== "server" && status.connected;
  const registered = status.registration === "registered";
  $("add_device_button").disabled = !registered;
  $("add_device_reason").textContent = registered ? "" : t("reason.add_device");
  $("add_device_button").title = registered ? "" : t("reason.add_device");
  const devices = [...S().devices].sort((a, b) => (b.this_device - a.this_device) || a.name.localeCompare(b.name, language));
  $("device_cards").replaceChildren(...devices.map((device) => {
    const info = device.device_info || {};
    const me = device.this_device;
    const online = me ? status.connected : (device.status_known && device.online);
    const reachable = online && !me && info.role !== "client" && device.device_class === "computer";
    const top = element("div", { className: "top" }, [
      element("span", { className: "dot " + (online ? "ok" : ""), title: t(online ? "card.online" : "card.offline") }),
      element("h3", { textContent: device.name }),
      me ? element("span", { className: "tag me", textContent: t("card.this_device") })
         : element("span", { className: "tag", textContent: device.status_known ? t(online ? "card.online" : "card.offline") : t("card.unknown") })
    ]);
    const list = element("dl");
    // Kazda karta ma stejne radky ve stejnem poradi; chybejici hodnota = "–".
    const row = (term, value) => {
      const dd = element("dd", {}, element("span", { className: "value", textContent: value || "–", title: value || "" }));
      list.append(element("dt", { textContent: term }), dd);
    };
    const roles = { client: "card.role.client", server: "card.role.server", both: "card.role.both" };
    row(t("card.account"), info.os_account);
    row(t("card.system"), info.os_version);
    row("ap", info.ap_version);
    row(t("card.role"), roles[info.role] ? t(roles[info.role]) : "");
    row(t("card.addresses"), (device.recent_addresses || []).map((entry) => entry.address).join(", "));
    row(t("card.class"), class_label(device.device_class));
    row(t("card.added"), device.added_at ? new Date(device.added_at * 1000).toLocaleDateString(locale()) : "");
    row(t("card.fingerprint"), short_id(device.device_id));
    const remote = S().remote[device.device_id] || {};
    row(t("card.grant"), !me && S().access.available && reachable
      ? (remote.granted ? t("card.granted") : (remote.granted === false ? t("card.ask_password") : "")) : "");
    // Tlacitka maji pevna mista (dva sloupce); co karta nema, zustane jako prazdne misto.
    const slot = () => element("button", { className: "btn slot", type: "button", textContent: "–", disabled: true, ariaHidden: "true" });
    let check = slot(), exec = slot(), rename = slot(), revoke = slot();
    let later = [slot(), slot(), slot()];
    if (!me && device.device_class === "computer") {
      const available = S().access.available;
      exec = element("button", { className: "btn", type: "button", textContent: t(remote.running ? "card.exec_running" : "card.exec"),
                                 disabled: !available || !(reachable && can_connect),
                                 title: t(available ? "card.exec_title" : "card.exec_no_ssh") });
      exec.addEventListener("click", () => open_exec(device));
      const test = S().tests[device.device_id];
      const running = test && ["connecting", "waiting_peer", "measuring"].includes(test.phase);
      check = element("button", { className: "btn primary", type: "button", textContent: t(running ? "card.checking" : "card.check"),
                                  disabled: !(reachable && can_connect) || running,
                                  title: t("card.check_title") });
      check.addEventListener("click", () => act("devices/test", { device_id: device.device_id, size: 1 << 20 }));
      later = ["card.terminal", "card.files", "card.screen"].map((key) => {
        const label = t(key);
        return element("button", { className: "btn", type: "button", textContent: label, disabled: true, title: label + " – " + t("soon") });
      });
    }
    if (registered) {
      rename = element("button", { className: "btn", type: "button", textContent: t("card.rename"), disabled: !status.connected,
                                   title: status.connected ? "" : t("reason.card_connect") });
      rename.addEventListener("click", () => open_rename(device));
      if (!me) {
        revoke = element("button", { className: "btn danger", type: "button", textContent: t("card.revoke"), disabled: !status.connected,
                                     title: status.connected ? "" : t("reason.card_connect") });
        revoke.addEventListener("click", () => ask(["card.revoke_title", { name: device.name }], "card.revoke_text", "card.revoke_ok",
          () => act("devices/revoke", { device_id: device.device_id })));
      }
    }
    const actions = element("div", { className: "actions" }, [check, exec, ...later, slot(), rename, revoke]);
    const result = test_line(S().tests[device.device_id]);
    const notes = result ? [result] : [];
    const blocked = !me && device.device_class === "computer" && !(reachable && can_connect)
      ? (!status.connected ? "reason.card_connect" : (role() === "server" ? "reason.card_server"
         : (!online ? "reason.card_offline" : (info.role === "client" ? "reason.card_no_accept" : "")))) : "";
    if (blocked) {
      notes.push(element("div", { className: "test", textContent: t(blocked) }));
      for (const button of [check, exec]) if (button.disabled) button.title = t(blocked);
    }
    if (!me && device.device_class === "computer" && !S().access.available)
      notes.push(element("div", { className: "test", textContent: t("card.no_ssh_note") }));
    return element("article", { className: "card" }, [top, list, traffic_chart(device), actions, element("div", {}, notes)]);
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
    path_cell(session, t("sessions.outgoing") + " · "),
    element("td", { className: "num", textContent: bytes_text(session.bytes_sent) + " / " + bytes_text(session.bytes_received) }),
    element("td", { className: "num", textContent: time_text(session.opened_at_ms) })])));
}

function session_row(session, cells) {
  // Relace prikazu (SSH) drzi knihovna; ukonci je odebrani povoleni nebo konec prikazu.
  if (!session.closable) return element("tr", {}, cells.concat([element("td", {})]));
  const close = element("button", { className: "btn danger", type: "button", textContent: t("sessions.close") });
  close.addEventListener("click", () => act("sessions/close", { session_id: session.session_id }));
  return element("tr", {}, cells.concat([element("td", {}, close)]));
}

function render_grants() {
  const access = S().access;
  const grants = access.grants || [];
  let text = "";
  if (!access.available) text = t("grants.no_ssh");
  else if (access.error) text = t("grants.access_failed", { detail: access.error });
  else text = t(access.allow_exec ? "grants.on" : "grants.off") +
              (access.connections ? t("grants.running", { n: access.connections }) : "");
  $("grants_state").textContent = text;
  $("grant_rows").replaceChildren(...(grants.length ? grants.map((grant) => {
    const remove = element("button", { className: "btn danger", type: "button", textContent: t("grants.remove") });
    const name = grant.name || short_id(grant.device_id);
    remove.addEventListener("click", () => ask(["grants.remove_title", { name }], "grants.remove_text", "grants.remove_ok",
      () => act("access/revoke", { device_id: grant.device_id })));
    return element("tr", {}, [element("td", { textContent: name }),
      element("td", { className: "num", textContent: time_text(grant.granted_at_ms) }), element("td", {}, remove)]);
  }) : [element("tr", {}, element("td", { colSpan: 3, textContent: t("grants.none") }))]));
}

function render_incoming() {
  const now = Date.now();
  const pending = S().pending_incoming;
  for (const entry of pending) if (!incoming_deadlines.has(entry.session_id)) incoming_deadlines.set(entry.session_id, now + entry.remaining_s * 1000);
  for (const key of [...incoming_deadlines.keys()]) if (!pending.some((entry) => entry.session_id === key)) incoming_deadlines.delete(key);
  const rows = pending.map((entry) => {
    const accept = element("button", { className: "btn primary", type: "button", textContent: t("incoming.accept"), disabled: !entry.supported,
                                       title: entry.supported ? "" : t("incoming.unsupported", { application: entry.application }) });
    accept.addEventListener("click", () => act("incoming/accept", { session_id: entry.session_id }));
    const reject = element("button", { className: "btn danger", type: "button", textContent: t("incoming.reject") });
    reject.addEventListener("click", () => act("incoming/reject", { session_id: entry.session_id }));
    const left = Math.max(0, Math.round((incoming_deadlines.get(entry.session_id) - now) / 1000));
    return element("tr", {}, [
      element("td", { textContent: entry.from_device_name }), element("td", { textContent: app_label(entry.application) }),
      element("td", { className: "num", textContent: t("incoming.seconds", { n: left }) }),
      element("td", {}, element("div", { className: "actions" }, [accept, reject]))]);
  });
  $("incoming_rows").replaceChildren(...(rows.length ? rows
    : [element("tr", {}, element("td", { colSpan: 4, textContent: t("incoming.none") }))]));
  const connected = incoming_sessions().map((session) => session_row(session, [
    element("td", { textContent: session.peer_name }), element("td", { textContent: app_label(session.application) }),
    element("td", { className: "num", textContent: time_text(session.opened_at_ms) }),
    path_cell(session, "", { className: path_class(session.path) })]));
  $("connected_rows").replaceChildren(...(connected.length ? connected
    : [element("tr", {}, element("td", { colSpan: 5, textContent: t("incoming.nobody") }))]));
  render_grants();
}

function render_access() {
  const access = S().access;
  const box = $("access_allow");
  box.disabled = !access.available || !!access.error || role() === "client";
  box.checked = !!access.allow_exec;
  let hint, warn = false;
  if (!access.available) { hint = t("access.no_ssh"); warn = true; }
  else if (access.error) { hint = t("grants.access_failed", { detail: access.error }); warn = true; }
  else if (role() === "client") hint = t("access.client_role");
  else if (access.verifier_test_only) { hint = t("access.test_verifier"); warn = true; }
  else hint = t("access.default");
  $("access_hint").textContent = hint;
  $("access_hint").className = "hint" + (warn ? " warn" : "");
  $("access_account").textContent = access.account || "–";
  // knihovna hlasi windows_logon (hlavicka C API pise windows-logon) - bere se oboji
  const verifiers = { apssh_password: "verifier.apssh", windows_logon: "verifier.windows", "windows-logon": "verifier.windows", pam: "verifier.pam",
                      none: "verifier.none", test: "verifier.test" };
  const verifier = Object.prototype.hasOwnProperty.call(verifiers, access.verifier) ? t(verifiers[access.verifier]) : access.verifier;
  $("access_verifier").textContent = access.verifier
    ? verifier + (access.verifier_available === false ? t("verifier.unavailable") : "") : "–";
  $("access_host_key").textContent = access.host_key_fingerprint || "–";
  $("access_password_state").textContent = t(access.password_set ? "access.password_on" : "access.password_off");
  $("access_password_button").disabled = !access.available || !!access.error || role() === "client";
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
  const link = { open: "service.link.open", connecting: "service.link.connecting", waiting: "service.link.waiting", stopped: "service.link.stopped" };
  $("service_link").textContent = (status.connected ? t("service.connected") : (link[status.link] ? t(link[status.link]) : status.link)) +
    (status.close_reason && status.close_reason !== "none" ? t("service.last_close", { reason: status.close_reason }) : "");
  $("connect_button").hidden = status.started;
  $("connect_button").disabled = !settings.relay;
  $("disconnect_relay_button").hidden = !status.started;
  $("service_pin").textContent = status.service_pin ? status.service_pin.fingerprint_display : t("service.pin_none");
  const registration = { registered: "service.reg.registered", unregistered: "service.reg.unregistered", lost: "service.reg.lost" };
  $("service_account").textContent = (registration[status.registration] ? t(registration[status.registration]) : status.registration) +
    (status.user_id ? " · " + status.user_id : "");
  $("service_safety").textContent = status.safety_code_display || "–";
  $("service_device").textContent = settings.name + " · " + class_label(settings.device_class);
  $("service_fingerprint").textContent = groups(status.device_id);
  $("service_key_store").textContent = status.key_store === "software" ? t("service.key_store_software") : status.key_store;
  $("service_list").textContent = status.registration === "unregistered" ? "–"
    : t("service.list", { version: status.device_list_version, count: status.device_count });
  const unregistered = status.registration === "unregistered";
  $("register_button").hidden = !unregistered;
  $("join_button").hidden = !unregistered;
  const blocker = account_blocker();
  $("register_button").disabled = $("join_button").disabled = !!blocker;
  $("register_button").title = $("join_button").title = blocker ? t(blocker) : "";
  $("account_reason").textContent = unregistered && blocker ? t(blocker) : "";
  $("account_reason").hidden = !$("account_reason").textContent;
  $("reset_button").hidden = unregistered;
  $("forget_key_button").hidden = !(unregistered && status.service_pin);
  const log = $("service_log");
  const at_bottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 4;
  log.textContent = S().log.join("\n");
  if (at_bottom) log.scrollTop = log.scrollHeight;
  if (document.activeElement !== $("settings_log")) $("settings_log").value = settings["log.level"];
  if (document.activeElement !== $("settings_proxy")) $("settings_proxy").value = settings.proxy;
  if (document.activeElement !== $("settings_path")) $("settings_path").value = settings.direct;
  if (document.activeElement !== $("settings_language")) $("settings_language").value = language;
  $("settings_dir").textContent = status.directory;
  $("settings_version").textContent = t("settings.version", { library: status.version, service: S().app_version });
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
  local_error = null;
  render_account();
  if (!$("account_dialog").open) $("account_dialog").showModal();
}

function account_button(key, kind, handler, submit) {
  const button = element("button", { className: "btn " + kind, type: submit ? "submit" : "button", textContent: t(key) });
  if (handler) button.addEventListener("click", handler);
  return button;
}

function code_field() {
  return [element("label", { htmlFor: "account_code", textContent: t("account.code_label") }),
          element("input", { type: "text", id: "account_code", className: "field", inputMode: "numeric", autocomplete: "one-time-code",
                             maxLength: 10, required: true, spellcheck: false })];
}

function render_account() {
  const dialog = $("account_dialog");
  const failure = S().failure;
  $("account_error").textContent = local_error ? message(local_error) : (failure ? failure_reason(failure) : "");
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
      title = t("account.register_title");
      content = [element("p", { textContent: t("account.register_text") }),
                 element("p", { className: "warning", id: "account_warning", textContent: t("account.recreate_warning") }),
                 element("label", { htmlFor: "account_email", textContent: t("account.email") }),
                 element("input", { type: "email", id: "account_email", className: "field", autocomplete: "email", required: true, maxLength: 254 })];
      actions = [account_button("common.cancel", "", hide), account_button("account.use_existing", "", () => open_account("add")),
                 account_button("account.send_email", "primary", null, true)];
      break;
    case "add_email":
      title = t("account.add_title");
      content = [element("p", { textContent: t("account.add_text") }),
                 element("label", { htmlFor: "account_email", textContent: t("account.account_email") }),
                 element("input", { type: "email", id: "account_email", className: "field", autocomplete: "email", required: true, maxLength: 254 })];
      actions = [account_button("common.cancel", "", hide), account_button("account.send_request", "primary", null, true)];
      break;
    case "registration_waiting_email":
      title = t("account.confirm_email_title");
      content = [element("p", { textContent: t("account.confirm_email_text") }),
                 element("div", { className: "big", textContent: S().registration_code || "…" }),
                 element("p", { className: "small", textContent: t("account.code_differs") })];
      actions = [account_button("account.cancel_registration", "danger", cancel_registration), account_button("account.hide", "", hide)];
      break;
    case "registration_waiting_code":
      title = t("account.reg_code_title");
      content = [element("p", { textContent: t("account.reg_code_text") })].concat(code_field());
      actions = [account_button("account.cancel_registration", "danger", cancel_registration), account_button("account.confirm", "primary", null, true)];
      break;
    case "device_add_waiting_code":
      title = t("account.add_code_title");
      content = [element("p", { textContent: t("account.add_code_text") })].concat(code_field());
      actions = [account_button("account.cancel_add", "danger", discard), account_button("account.confirm", "primary", null, true)];
      break;
    case "device_add_waiting_pairing":
      title = t("account.pairing_title");
      content = [element("p", { textContent: t("account.pairing_text") }),
                 element("div", { className: "code", ariaLabel: t("pairing.code_label") },
                   (status.pairing_code_display || groups(status.pairing_code)).split(/\s+/).filter(Boolean)
                     .map((group) => element("span", { textContent: group })))];
      actions = [account_button("account.cancel_add", "danger", discard),
                 account_button("account.code_matches", "primary", () => act("device-add/confirm-pairing"))];
      break;
    case "device_add_waiting_approval":
    case "registration_waiting_account":
      title = t("account.approval_title");
      content = [element("p", { textContent: t("account.approval_text") })];
      actions = [account_button("account.cancel_add", "danger", discard), account_button("account.hide", "", hide)];
      break;
    case "outcome": {
      const outcome = S().outcome;
      title = t(outcome.ok ? "account.done" : "account.not_done");
      content = [element("p", { textContent: outcome_text(outcome) })];
      if (outcome.ok && status.safety_code_display)
        content.push(element("p", { textContent: t("account.safety") }),
                     element("div", { className: "mono fingerprint", textContent: status.safety_code_display }));
      actions = [account_button("common.close", "primary", () => { act("outcome/dismiss"); hide(); })];
      break;
    }
    default:
      title = t("account.in_progress");
      content = [element("p", { textContent: phase })];
      actions = [account_button("account.hide", "", hide)];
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
  $("rename_title").textContent = t("rename.title", { name: device.name });
  $("rename_input").value = device.name;
  $("rename_dialog").showModal();
}

// --- pristupove heslo tohoto pocitace ---

function open_access_password() {
  $("access_new").value = "";
  $("access_repeat").value = "";
  $("access_dialog_error").textContent = "";
  if (!$("access_dialog").open) $("access_dialog").showModal();
  $("access_new").focus();
}

function close_access_password() {
  $("access_new").value = "";
  $("access_repeat").value = "";
  $("access_dialog").close();
}

async function submit_access_password(event) {
  event.preventDefault();
  const password = $("access_new").value;
  const min = S().access.password_min || 6;
  if ([...password].length < min) { $("access_dialog_error").textContent = t("err.invalid_access_password", { min }); return; }
  if (password !== $("access_repeat").value) { $("access_dialog_error").textContent = t("access.dialog_differ"); return; }
  if (await act("access/password", { password })) close_access_password();
  else $("access_dialog_error").textContent = message(local_error);
}

// --- prikaz na jinem zarizeni ---

let exec_busy = false;
let exec_state = { info: null, kind: "" };     // stavovy radek okna prikazu (zprava, druh)
let exec_last = null;                          // posledni vysledek {command, result} pro novy preklad

function exec_labels() {
  if (!exec_target) return;
  $("exec_title").textContent = t("exec.title", { name: exec_target.name });
  $("exec_password_label").textContent = t("exec.password_label",
    { account: (exec_target.device_info || {}).os_account || "", name: exec_target.name });
}

function open_exec(device) {
  exec_target = device;
  exec_last = null;
  exec_labels();
  $("exec_password").value = "";
  $("exec_password_box").hidden = true;
  exec_status(null, "");
  $("exec_output").replaceChildren();
  $("exec_output").hidden = true;
  render_exec_buttons();
  $("exec_dialog").showModal();
  $("exec_command").focus();
}

function render_exec_buttons() {
  $("exec_run").disabled = exec_busy;
  $("exec_end_access").disabled = exec_busy;
  $("exec_run").textContent = t(exec_busy ? "exec.running" : "exec.run");
}

function exec_status(info, kind) {
  exec_state = { info, kind };
  render_exec_status();
}

function render_exec_status() {
  $("exec_status").textContent = message(exec_state.info);
  $("exec_status").className = "small" + (exec_state.kind ? " " + exec_state.kind : "");
}

function clipped(text) {
  return text.length > EXEC_SHOWN_MAX ? text.slice(0, EXEC_SHOWN_MAX) : text;
}

function show_exec_result(command, result) {
  exec_last = { command, result };
  const output = $("exec_output");
  const parts = [element("span", { className: "meta", textContent: "$ " + clipped(command) + "\n" })];
  if (result.stdout) parts.push(element("span", { textContent: clipped(result.stdout) }));
  if (result.stdout_truncated) parts.push(element("span", { className: "meta", textContent: t("exec.stdout_truncated") }));
  if (result.stderr) parts.push(element("span", { className: "stderr", textContent: clipped(result.stderr) }));
  if (result.stderr_truncated) parts.push(element("span", { className: "meta", textContent: t("exec.stderr_truncated") }));
  const code = result.exit_status === null || result.exit_status === undefined ? t("exec.exit_unknown") : String(result.exit_status);
  const tail = (result.stdout || result.stderr) && !/\n$/.test(result.stderr || result.stdout) ? "\n" : "";
  parts.push(element("span", { className: "meta" + (result.exit_status === 0 ? " ok" : ""),
                               textContent: tail + t("exec.exit", { code,
                                 signal: result.exit_signal ? t("exec.signal", { signal: result.exit_signal }) : "",
                                 password: result.used_password ? t("exec.password_accepted") : "" }) }));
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
  exec_status({ key: with_password ? "exec.starting_password" : "exec.starting" }, "");
  let result;
  try {
    result = await backend.exec(exec_target.device_id, command, with_password ? password_field.value : null);
  } catch (error) {
    result = { ok: false, failure: error.info || { key: "err.unknown" } };
  } finally {
    password_field.value = "";
    exec_busy = false;
    render_exec_buttons();
  }
  if (result.ok) {
    $("exec_password_box").hidden = true;
    exec_status({ key: "exec.done" }, "");
    show_exec_result(command, result);
    return;
  }
  if (result.reason === "password_required" || result.reason === "bad_password") {
    $("exec_password_box").hidden = false;
    password_field.focus();
  }
  // Chyba pozadavku (ServiceFailure) nebo vysledek ok=false s duvodem (reason, params, text).
  exec_status(result.failure || { reason: result.reason || "", params: result.params, text: result.text }, "error");
}

async function end_exec_access() {
  if (exec_busy || !exec_target) return;
  exec_busy = true;
  render_exec_buttons();
  exec_status({ key: "exec.ending" }, "");
  const done = await act("devices/end-access", { device_id: exec_target.device_id });
  exec_busy = false;
  render_exec_buttons();
  if (done) exec_status({ key: "exec.ended" }, "");
  else { exec_status(local_error, "error"); local_error = null; render_banner(); }
}

// Potvrzeni: title = [klic, parametry], text a ok_label = klice (texty se skladaji az pri zobrazeni).
function ask(title, text, ok_label, action) {
  confirm_action = action;
  confirm_texts = { title, text, ok: ok_label };
  render_confirm();
  $("confirm_dialog").showModal();
}

function render_confirm() {
  if (!confirm_texts) return;
  $("confirm_title").textContent = t(confirm_texts.title[0], confirm_texts.title[1]);
  $("confirm_text").textContent = t(confirm_texts.text);
  $("confirm_ok").textContent = t(confirm_texts.ok);
}

// Otevrena okna po zmene jazyka (hlavni cast prekresli render).
function refresh_dialogs() {
  if ($("rename_dialog").open && rename_target) $("rename_title").textContent = t("rename.title", { name: rename_target.name });
  if ($("confirm_dialog").open) render_confirm();
  if ($("exec_dialog").open) {
    exec_labels();
    render_exec_status();
    render_exec_buttons();
    if (exec_last) show_exec_result(exec_last.command, exec_last.result);
  }
  if (!S()) return;
  const pairing = $("pairing_dialog");
  if (pairing.open) {
    const request = S().pending_requests.find((entry) => entry.pairing_id === pairing.dataset.pairing);
    if (request) open_pairing(request);
  }
  if ($("account_dialog").open) account_phase_shown = "";    // render() okno sestavi znovu
}

function render() {
  if (!S()) return;
  follow_profile_language();
  gate_key = "";
  $("gate").hidden = true;
  $("app").hidden = false;
  render_header(); render_banner(); render_onboarding(); render_wizard(); render_devices(); render_sessions(); render_incoming(); render_service();
  render_access();
  if (!view_chosen) { view_chosen = true; current_view = setup_complete() ? "devices" : "service"; }
  render_nav(); show(current_view);
  if ($("account_dialog").open) render_account();
  else if (S().status.pending !== "none" && account_phase_shown === "") open_account(account_mode);
  render_requests();
}

// --- mapa: cesty pocitacu k relay jako graf rozlozeny silami ---
// Pocitace drzi kotvy uprostred stejnych dilu elipsy po obvodu (tento vlevo), relay a routery volne
// pluji. Spolecny router je jednou (slucuji se jen verejne adresy - soukrome nejsou jedinecne).
// Skoky pred prvni verejnou adresou (vnitrni sit) drzi neviditelne vnitrni elipsy: k-ty skok od
// pocitace na k-te elipse.
// Kulicky podle prenosu za posledni sekundu. Vsechny texty jdou na platno nebo pres textContent.

const map_view = { graph: null, signature: "", nodes: new Map(), balls: [], acc: new Map(), spots: new Map(), running: false, last: 0, colors: null, scheme: "", drag: null };

const map_public = (ip) => ip.includes(":") ? !/^(fe80|f[cd]|::1$)/i.test(ip)
  : !/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip);

function map_model() {
  const state = S();
  const devices = state.devices.filter((device) => device.device_class === "computer")
    .sort((a, b) => (b.this_device - a.this_device) || a.name.localeCompare(b.name, language));
  return { devices, routes: state.routes || {}, sessions: state.sessions || [] };
}

function map_radii(canvas) {
  return [Math.max(120, canvas.clientWidth / 2 - 130), Math.max(90, canvas.clientHeight / 2 - 80)];
}

function map_build(canvas) {
  const { devices, routes, sessions } = map_model();
  const relay_name = (S().status.settings.relay || "relay").replace(/:\d+$/, "");
  const session_paths = sessions.map((s) => [s.peer_device_id, s.path || "relay"]);
  const signature = JSON.stringify([relay_name, devices.map((d) => [d.device_id, d.name, d.this_device || d.online]),
    Object.entries(routes).map(([id, route]) => [id, route.reached, route.path || "none", route.direct_endpoint || "", Boolean(route.direct_active),
      route.hops.map((h) => [h.ip, h.name, h.ms]), (route.direct_hops || []).map((h) => [h.ip, h.name, h.ms])]),
    session_paths]);
  if (signature === map_view.signature && map_view.graph) return;
  map_view.signature = signature;
  const [rx, ry] = map_radii(canvas);
  const orbit = (angle) => ({ x: Math.cos(angle) * rx, y: Math.sin(angle) * ry });
  const nodes = new Map(), edges = new Map(), paths = new Map(), direct_links = new Map();
  const node = (key, init) => {
    if (!nodes.has(key)) {
      const old = map_view.nodes.get(key);
      nodes.set(key, Object.assign({ key, vx: 0, vy: 0, flash: 0, times: new Map() }, init, old ? { x: old.x, y: old.y, pin: old.pin } : {}));
    }
    return nodes.get(key);
  };
  const computers = devices.map((device, index) => {
    const angle = Math.PI + index * 2 * Math.PI / Math.max(1, devices.length);
    const pc = node("pc:" + device.device_id, { kind: "pc", ...orbit(angle) });
    Object.assign(pc, { angle, name: device.name, device_id: device.device_id, me: device.this_device, online: device.this_device || device.online,
      direct_path: "none", direct_endpoint: "", direct_active: false });
    return pc;
  });
  const mine = computers.find((pc) => pc.me);
  const relay = node("relay", { kind: "relay", x: 0, y: 0 });
  Object.assign(relay, { name: relay_name, ip: "", ms: null, times: new Map() });
  const link = (chain, known) => chain.slice(1).forEach((next, i) => {
    const key = [chain[i].key, next.key].sort().join("|");
    if (!edges.has(key)) edges.set(key, { a: chain[i], b: next, known });
  });
  for (const pc of computers) {
    const route = routes[pc.device_id];
    if (!route) {
      // Online pocitac, ktery cestu (jeste) neposlal: prima carkovana cara; offline bez cary.
      if (pc.online) { paths.set(pc.device_id, [pc, relay]); link([pc, relay], false); }
    } else {
      const hops = route.hops.slice();
      if (route.reached && hops.length) {
        const last = hops.pop();
        relay.ip = last.ip;
        relay.host = last.name;
        relay.times.set(pc.device_id, last.ms);
      }
      const internet = hops.findIndex((hop) => hop.ip && map_public(hop.ip));
      const inner = internet < 0 ? hops.length : internet;
      const chain = [pc, ...hops.map((hop, i) => {
        const u = (i + 1) / (hops.length + 1);
        const key = hop.ip && map_public(hop.ip) ? "ip:" + hop.ip : pc.device_id + ":" + hop.ttl;
        const point = node(key, { kind: "hop", x: pc.x * (1 - u) + (i % 3 - 1) * 8, y: pc.y * (1 - u) + (i % 2 ? 9 : -9) });
        point.ring = i < inner ? i + 1 : 0;
        if (i === 0) point.from = pc;
        point.ip = hop.ip;
        point.host = hop.name;
        if (hop.ip) point.times.set(pc.device_id, hop.ms);
        return point;
      }), relay].filter((n, i, all) => !i || n !== all[i - 1]);
      paths.set(pc.device_id, chain);
      link(chain, true);
    }
    if (!pc.me && mine) {
      const live_direct = sessions.find((s) => s.peer_device_id === pc.device_id && (s.path || "").startsWith("direct"));
      const live_relay = sessions.find((s) => s.peer_device_id === pc.device_id && !(s.path || "").startsWith("direct"));
      const is_direct = Boolean(live_direct) || Boolean(route && route.path === "direct");
      if (is_direct) {
        pc.direct_path = "direct";
        pc.direct_active = Boolean(live_direct) || Boolean(route && route.direct_active);
        pc.direct_endpoint = (route && route.direct_endpoint) || (live_direct && live_direct.path.length > 7 ? live_direct.path.slice(7) : "");
        const dhops = (route && route.direct_hops ? route.direct_hops : []).slice();
        if (route && route.direct_reached && dhops.length) dhops.pop();
        const dchain = [mine, ...dhops.map((hop, i) => {
          const u = (i + 1) / (dhops.length + 1);
          const key = hop.ip && map_public(hop.ip) ? "ip:" + hop.ip : "direct:" + pc.device_id + ":" + hop.ttl;
          const point = node(key, { kind: "hop", x: mine.x * (1 - u) + pc.x * u, y: mine.y * (1 - u) + pc.y * u });
          point.ip = hop.ip;
          point.host = hop.name;
          if (hop.ip) point.times.set("direct:" + pc.device_id, hop.ms);
          return point;
        }), pc].filter((n, i, all) => !i || n !== all[i - 1]);
        direct_links.set(pc.device_id, { chain: dchain, active: pc.direct_active, endpoint: pc.direct_endpoint });
      } else if (live_relay || (route && route.path === "relay")) {
        pc.direct_path = "relay";
        pc.direct_active = Boolean(live_relay) || Boolean(route && route.direct_active);
      }
    }
  }
  const list = [...nodes.values()];
  const rings = Math.max(0, ...list.map((n) => n.ring || 0));
  const adjacent = new Map(list.map((n) => [n, []]));
  for (const edge of edges.values()) { adjacent.get(edge.a).push(edge.b); adjacent.get(edge.b).push(edge.a); }
  const fresh = !map_view.graph;
  map_view.graph = { rings, nodes: list, edges: [...edges.values()], paths, direct_links, adjacent, computers };
  map_view.nodes = nodes;
  map_view.balls = [];
  if (fresh) for (let i = 0; i < 400; i++) map_physics(canvas, 0.02);
}

function map_physics(canvas, dt) {
  const { nodes, edges, paths, rings } = map_view.graph;
  const step = Math.min(0.11, 0.55 / Math.max(1, rings));   // odstup vnitrnich elips
  const [rx, ry] = map_radii(canvas);
  const longest = Math.max(2, ...[...paths.values()].map((chain) => chain.length));
  const spread = Math.max(20, Math.min(46, (rx + ry) * 0.95 / longest));
  for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
    const a = nodes[i], b = nodes[j];
    const dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy || 0.01;
    if (d2 > 90000) continue;
    const f = 2600 / Math.max(d2, 100) / Math.sqrt(d2);
    a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
  }
  for (const { a, b } of edges) {
    const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 0.01;
    const rest = a.kind === "hop" && b.kind === "hop" ? spread : spread * 1.3;
    const f = (d - rest) * 0.2 / d;
    a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
  }
  for (const n of nodes) {
    if (n.kind === "pc") {
      n.x = Math.cos(n.angle) * rx; n.y = Math.sin(n.angle) * ry; n.vx = n.vy = 0;
      continue;
    }
    const out = Math.hypot(n.x / rx, n.y / ry);
    if (n.ring) {
      // k sve vnitrni elipse, ve smeru od stredu; po ni se bod pohybuje volne
      const k = (0.86 - (n.ring - 1) * step) / (out || 1) - 1;
      n.vx += n.x * k * 0.12; n.vy += n.y * k * 0.12;
    } else {
      const pull = n.kind === "relay" ? 0.045 : 0.004;
      n.vx -= n.x * pull; n.vy -= n.y * pull * 1.4;
      if (out > 0.88) { n.vx -= n.x * (out - 0.88) * 0.25; n.vy -= n.y * (out - 0.88) * 0.25; }
    }
    if (n.from) {
      // prvni router za pocitacem: prednostne smerem do stredu, ale volne
      const ax = n.from.x, ay = n.from.y, k = (n.x * ax + n.y * ay) / (ax * ax + ay * ay || 1);
      n.vx -= (n.x - ax * k) * 0.05; n.vy -= (n.y - ay * k) * 0.05;
    }
    n.vx *= 0.78; n.vy *= 0.78;
    if (n.pin || (map_view.drag && map_view.drag.node === n)) { n.vx = n.vy = 0; continue; }
    n.x += Math.max(-9, Math.min(9, n.vx)) * dt * 60;
    n.y += Math.max(-9, Math.min(9, n.vy)) * dt * 60;
  }
}

const map_point = (canvas, n) => [n.x + canvas.clientWidth / 2, n.y + canvas.clientHeight / 2];

// Jedna hrana jako oblouk: u bodu se dvema sousedy navazuje plynule. Tvar zalezi jen na hrane a
// sousedech, takze spolecne useky cest i kulicky lezi na stejne care.
function map_bend(canvas, a, b) {
  const pa = map_point(canvas, a), pb = map_point(canvas, b);
  const beyond = (n, from) => {
    const around = map_view.graph.adjacent.get(n);
    return around.length === 2 ? map_point(canvas, around[0] === from ? around[1] : around[0]) : null;
  };
  const before = beyond(a, b), after = beyond(b, a);
  const c1 = before ? [pa[0] + (pb[0] - before[0]) / 6, pa[1] + (pb[1] - before[1]) / 6]
    : [pa[0] + (pb[0] - pa[0]) / 3, pa[1] + (pb[1] - pa[1]) / 3];
  const c2 = after ? [pb[0] - (after[0] - pa[0]) / 6, pb[1] - (after[1] - pa[1]) / 6]
    : [pb[0] + (pa[0] - pb[0]) / 3, pb[1] + (pa[1] - pb[1]) / 3];
  return Array.from({ length: 13 }, (_, i) => {
    const u = i / 12, v = 1 - u;
    return [0, 1].map((k) => v * v * v * pa[k] + 3 * v * v * u * c1[k] + 3 * v * u * u * c2[k] + u * u * u * pb[k]);
  });
}

function map_path(canvas, chain) {
  const points = chain.slice(1).flatMap((n, i) => map_bend(canvas, chain[i], n).slice(i ? 1 : 0));
  let total = 0;
  const lengths = points.map((p, i) => i ? (total += Math.hypot(p[0] - points[i - 1][0], p[1] - points[i - 1][1])) : 0);
  return { points, lengths, total };
}

function map_at(path, distance) {
  let i = 1;
  while (i < path.lengths.length - 1 && path.lengths[i] < distance) i++;
  const a = path.points[i - 1], b = path.points[i];
  const k = (distance - path.lengths[i - 1]) / ((path.lengths[i] - path.lengths[i - 1]) || 1);
  return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k];
}

function map_colors() {
  const scheme = getComputedStyle(document.body).backgroundColor;
  if (map_view.colors && map_view.scheme === scheme) return map_view.colors;
  const probe = element("span");
  document.body.append(probe);
  const colors = {};
  for (const name of ["ink", "mute", "surface", "accent", "rule", "map-in", "map-out"]) {
    probe.style.color = "var(--" + name + ")";
    colors[name.replace("map-", "")] = getComputedStyle(probe).color;
  }
  probe.remove();
  map_view.scheme = scheme;
  map_view.colors = colors;
  return colors;
}

function map_rates(device_id) {
  const entry = (S().traffic || {})[device_id];
  const sample = entry && entry.recent.length ? entry.recent[entry.recent.length - 1] : [0, 0];
  return { in: sample[0], out: sample[1] };
}

const map_latency = (n) => [...n.times.values()].map((ms) => ms < 1 ? "<1" : String(ms)).join(" / ") + " ms";

function map_rows(n) {
  if (!n.ip) return [t("map.silent")];
  const rows = ["IP: " + n.ip + " · " + map_latency(n)];
  if (n.host) rows.push("[" + n.host + "]");
  return rows;
}

// Popisky routeru: sikma carka z bodu, zalomeni a nad vodorovnou carou text. Misto se hleda tak, aby
// popisek nezakryl bod, caru ani jiny popisek; kam se nevejde, tam zustane najeti mysi.
function map_callouts(canvas, ctx, colors, now, still) {
  const { nodes, edges } = map_view.graph;
  const width = canvas.clientWidth, height = canvas.clientHeight;
  const taken = [], wires = [];
  for (const { a, b } of edges) {
    const curve = map_bend(canvas, a, b);
    for (let i = 1; i < curve.length; i++)
      for (let k = 0; k < 4; k++) wires.push([0, 1].map((c) => curve[i - 1][c] + (curve[i][c] - curve[i - 1][c]) * k / 4));
  }
  for (const n of nodes) {
    const [x, y] = map_point(canvas, n);
    const above = n.kind === "pc" && Math.sin(n.angle) < -0.5;
    taken.push(n.kind === "hop" ? [x - 6, y - 6, x + 6, y + 6] : [x - 70, y - (above ? 46 : 14), x + 70, y + (above ? 14 : 52)]);
  }
  const inside = ([x, y], box) => x > box[0] && x < box[2] && y > box[1] && y < box[3];
  const free = (box) => box[0] > 4 && box[1] > 4 && box[2] < width - 4 && box[3] < height - 4 &&
    !taken.some((o) => box[0] < o[2] && box[2] > o[0] && box[1] < o[3] && box[3] > o[1]) && !wires.some((p) => inside(p, box));
  const rank = (n) => n.times.size > 1 ? 0 : n.host ? 1 : n.ip ? 2 : 3;
  const tries = [];
  for (const length of [24, 40, 60, 86, 118, 150, 190])
    for (const way of [[1, -1], [-1, -1], [1, 1], [-1, 1]]) tries.push([length, ...way]);
  ctx.font = '11px "Cascadia Mono",Consolas,monospace';
  const wanted = nodes.filter((n) => n.kind === "hop" || (n.kind === "relay" && n.ip))
    .sort((a, b) => rank(a) - rank(b) || a.key.localeCompare(b.key));
  for (const n of wanted) {
    const rows = map_rows(n);
    const w = Math.max(...rows.map((row) => ctx.measureText(row).width)) + 8, h = rows.length * 13 + 3;
    const [x, y] = map_point(canvas, n);
    const place = ([length, sx, sy]) => {
      const ex = x + sx * length * 0.7, ey = y + sy * length * 0.7, end = ex + sx * w;
      const box = [Math.min(ex, end), ey - h, Math.max(ex, end), ey + 2];
      const leader = Array.from({ length: 8 }, (_, i) => [x + (ex - x) * (i + 2) / 10, y + (ey - y) * (i + 2) / 10]);
      return free(box) && !leader.some((p) => taken.some((o) => inside(p, o))) ? { ex, ey, end, box } : null;
    };
    const old = map_view.spots.get(n.key);
    let index = old ? old.index : 0;
    let found = old && place(tries[old.index]);
    for (let k = 0; !found && k < tries.length; k++) { found = place(tries[k]); index = k; }
    if (!found) continue;   // zaznam zustava: popisek se po navratu nevypisuje znovu
    if (!old || old.index !== index) map_view.spots.set(n.key, { index, born: old ? old.born : now });   // presun popisek nevypisuje znovu
    taken.push(found.box);
    const shown = still ? 1 : Math.min(1, (now - map_view.spots.get(n.key).born) / 600);
    const first = Math.min(1, shown * 2.5), second = Math.max(0, Math.min(1, shown * 2.5 - 1)), typed = Math.max(0, shown * 1.67 - 0.67);
    ctx.save();
    ctx.strokeStyle = n.times.size > 1 || n.flash > 0 ? colors.accent : colors.mute;
    ctx.globalAlpha = 0.7;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineTo(x + (found.ex - x) * first, y + (found.ey - y) * first);
    if (second > 0) ctx.lineTo(found.ex + (found.end - found.ex) * second, found.ey);
    ctx.stroke();
    ctx.globalAlpha = 1;
    ctx.textAlign = "left";
    rows.forEach((row, k) => {
      ctx.fillStyle = k === 0 && n.ip ? colors.ink : colors.mute;
      ctx.fillText(row.slice(0, Math.ceil(row.length * typed)), found.box[0] + 4, found.ey - 4 - (rows.length - 1 - k) * 13);
    });
    ctx.restore();
  }
}

function map_frame(now) {
  const canvas = $("map_canvas");
  if (current_view !== "map" || $("app").hidden || !canvas.clientWidth) { map_view.running = false; return; }
  requestAnimationFrame(map_frame);
  const dt = Math.min(0.05, (now - map_view.last) / 1000 || 0.016);
  map_view.last = now;
  map_build(canvas);
  map_physics(canvas, dt);
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const colors = map_colors();
  const ctx = canvas.getContext("2d");
  const ratio = window.devicePixelRatio || 1;
  if (canvas.width !== Math.round(canvas.clientWidth * ratio)) canvas.width = Math.round(canvas.clientWidth * ratio);
  if (canvas.height !== Math.round(canvas.clientHeight * ratio)) canvas.height = Math.round(canvas.clientHeight * ratio);
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, canvas.clientWidth, canvas.clientHeight);
  const text = (value, x, y, color, size, bold) => {
    ctx.font = (bold ? "600 " : "") + size + 'px system-ui,"Segoe UI",sans-serif';
    ctx.fillStyle = color;
    ctx.textAlign = "center";
    ctx.fillText(value, x, y);
  };
  const { nodes, edges, paths, direct_links, computers } = map_view.graph;

  for (const edge of edges) {
    ctx.save();
    ctx.strokeStyle = colors.mute;
    ctx.globalAlpha = 0.55;
    ctx.lineWidth = 1;
    if (!edge.known) ctx.setLineDash([3, 5]);
    ctx.beginPath();
    map_bend(canvas, edge.a, edge.b).forEach((p, i) => i ? ctx.lineTo(...p) : ctx.moveTo(...p));
    ctx.stroke();
    ctx.restore();
  }

  // Prime (P2P) cesty mezi timto pocitacem a protejsky: zvyraznena cara bez relay.
  for (const info of direct_links.values()) {
    ctx.save();
    ctx.strokeStyle = colors.accent;
    ctx.globalAlpha = info.active ? 0.85 : 0.45;
    ctx.lineWidth = info.active ? 2 : 1.5;
    if (!info.active) ctx.setLineDash([5, 4]);
    ctx.beginPath();
    const pts = map_path(canvas, info.chain).points;
    pts.forEach((p, i) => i ? ctx.lineTo(...p) : ctx.moveTo(...p));
    ctx.stroke();
    ctx.restore();
  }

  // Kulicky: po prime ceste (pokud existuje), jinak pres relay.
  const mine = computers.find((pc) => pc.me);
  const rates = new Map(computers.filter((pc) => !pc.me).map((pc) => [pc.device_id, map_rates(pc.device_id)]));
  const routes_to = new Map();
  for (const [id, chain] of paths) {
    const my_chain = mine && paths.get(mine.device_id);
    if (direct_links.has(id)) {
      routes_to.set(id, map_path(canvas, direct_links.get(id).chain));
    } else if (my_chain && id !== mine.device_id) {
      routes_to.set(id, map_path(canvas, my_chain.concat(chain.slice(0, -1).reverse())));
    }
  }
  const per_second = (bytes) => bytes < 50 ? 0 : Math.min(14, Math.pow(Math.log10(bytes / 50), 2) * 0.6);
  for (const [id, path] of routes_to) {
    for (const way of ["in", "out"]) {
      const bytes = (rates.get(id) || { in: 0, out: 0 })[way];
      const key = id + way;
      let owed = (map_view.acc.get(key) || 0) + per_second(bytes) * dt;
      while (owed >= 1) {
        owed -= 1;
        if (!still) map_view.balls.push({ id, way, d: 0, r: Math.min(4.4, 1.1 + Math.log10(Math.max(1, bytes / 100)) * 0.7) });
      }
      map_view.acc.set(key, owed);
    }
  }
  map_view.balls = map_view.balls.filter((ball) => {
    const path = routes_to.get(ball.id);
    if (!path || (ball.d += dt * 300) >= path.total) return false;
    const [x, y] = map_at(path, ball.way === "in" ? path.total - ball.d : ball.d);
    const lane = ball.way === "in" ? 1.5 : -1.5;
    ctx.fillStyle = colors[ball.way];
    ctx.beginPath();
    ctx.arc(x + lane, y + lane, ball.r, 0, 7);
    ctx.fill();
    for (const n of nodes) {
      const p = map_point(canvas, n);
      if (Math.abs(p[0] - x) < 6 && Math.abs(p[1] - y) < 6) n.flash = 1;
    }
    return true;
  });

  for (const n of nodes) {
    const [x, y] = map_point(canvas, n);
    n.flash = Math.max(0, n.flash - dt * 4);
    ctx.beginPath();
    if (n.kind === "hop") {
      const shared = n.times.size > 1;
      ctx.arc(x, y, (shared ? 5 : 3) + 1.5 * n.flash, 0, 7);
      ctx.fillStyle = shared ? colors.ink : n.ip ? colors.mute : colors.surface;
      ctx.fill();
      if (!n.ip) { ctx.strokeStyle = colors.mute; ctx.lineWidth = 1; ctx.stroke(); }
    } else if (n.kind === "relay") {
      ctx.arc(x, y, 11, 0, 7);
      ctx.fillStyle = colors.surface;
      ctx.fill();
      ctx.strokeStyle = colors.accent;
      ctx.lineWidth = 2;
      ctx.stroke();
      text("relay", x, y + 27, colors.ink, 13, true);
    } else {
      ctx.save();
      if (!n.online) ctx.globalAlpha = 0.35;
      ctx.arc(x, y, 9, 0, 7);
      ctx.fillStyle = n.me ? colors.accent : colors.ink;
      ctx.fill();
      const above = Math.sin(n.angle) < -0.5;
      text(n.name, x, above ? y - 32 : y + 27, colors.ink, 13, true);
      const rate = rates.get(n.device_id);
      const path_note = n.direct_path === "direct" ? (t("path.direct") + (n.direct_endpoint ? " " + n.direct_endpoint : ""))
        : n.direct_path === "relay" ? t("path.relay") : "";
      const rate_note = rate && (rate.in || rate.out) ? "↓ " + bytes_text(rate.in) + "/s   ↑ " + bytes_text(rate.out) + "/s" : "";
      const note = n.me ? t("card.this_device") : !n.online ? t("map.offline")
        : [path_note, rate_note].filter(Boolean).join(" · ");
      if (note) text(note, x, above ? y - 17 : y + 42, n.direct_path === "direct" ? colors.accent : colors.mute, 11, false);
      ctx.restore();
    }
  }
  map_callouts(canvas, ctx, colors, now, still);
  if (mine && !(S().routes || {})[mine.device_id]) text(t("map.measuring"), canvas.clientWidth / 2, 22, colors.mute, 13, false);
}

function render_map() {
  if (current_view !== "map" || map_view.running) return;
  map_view.running = true;
  map_view.last = performance.now();
  requestAnimationFrame(map_frame);
}

function wire_map() {
  const canvas = $("map_canvas"), tip = $("map_tip");
  const mouse = (event) => { const box = canvas.getBoundingClientRect(); return [event.clientX - box.left, event.clientY - box.top]; };
  const hit = ([x, y]) => map_view.graph && map_view.graph.nodes.find((n) => {
    const p = map_point(canvas, n);
    return n.kind !== "pc" && Math.hypot(p[0] - x, p[1] - y) < 12;
  });
  canvas.addEventListener("pointerdown", (event) => {
    const n = hit(mouse(event));
    if (!n) return;
    map_view.drag = { node: n, moved: false };
    canvas.setPointerCapture(event.pointerId);
    tip.hidden = true;
  });
  canvas.addEventListener("pointermove", (event) => {
    const [x, y] = mouse(event);
    const drag = map_view.drag;
    if (drag) {
      drag.node.x = x - canvas.clientWidth / 2;
      drag.node.y = y - canvas.clientHeight / 2;
      drag.moved = true;
      return;
    }
    const n = hit([x, y]);
    tip.hidden = !n || (n.kind === "relay" && !n.ip);
    canvas.classList.toggle("over", !!n);
    if (tip.hidden) return;
    tip.textContent = map_rows(n).join(" ");
    tip.style.left = Math.max(6, Math.min(x + 14, canvas.clientWidth - tip.offsetWidth - 6)) + "px";
    tip.style.top = (y + 14) + "px";
  });
  canvas.addEventListener("pointerleave", () => { tip.hidden = true; });
  canvas.addEventListener("pointerup", () => { if (map_view.drag && map_view.drag.moved) map_view.drag.node.pin = true; map_view.drag = null; });
  canvas.addEventListener("dblclick", () => { if (map_view.graph) for (const n of map_view.graph.nodes) n.pin = false; });
}

// --- udalosti ---

function wire() {
  wire_map();
  $("banner_close").addEventListener("click", () => { if (local_error) { local_error = null; render(); } else act("outcome/dismiss"); });
  $("add_device_button").addEventListener("click", () => $("add_info_dialog").showModal());
  $("add_info_close").addEventListener("click", () => $("add_info_dialog").close());
  $("onboarding_service").addEventListener("click", () => S().status.pending !== "none" ? open_account(account_mode) : show("service"));
  $("onboarding_reset").addEventListener("click", fix_lost_account);
  $("wiz_create").addEventListener("click", () => open_account("register"));
  $("wiz_join").addEventListener("click", () => open_account("add"));
  $("wiz_continue").addEventListener("click", () => open_account(account_mode));
  $("wiz_open_dialog").addEventListener("click", () => open_account(account_mode));
  $("wiz_code_matches").addEventListener("click", () => act("device-add/confirm-pairing"));
  $("wiz_reset").addEventListener("click", fix_lost_account);
  $("wiz_connect").addEventListener("click", () => act("connect"));
  $("setup_done_devices").addEventListener("click", () => show("devices"));
  for (const id of ["wiz_relay", "wiz_name"]) $(id).addEventListener("input", () => { $(id).dataset.dirty = "1"; });
  $("wiz_save").addEventListener("click", async () => {
    if (await act("settings", { values: { relay: $("wiz_relay").value, name: $("wiz_name").value } })) {
      delete $("wiz_relay").dataset.dirty; delete $("wiz_name").dataset.dirty;
      render();
    }
  });
  $("register_button").addEventListener("click", () => open_account("register"));
  $("join_button").addEventListener("click", () => open_account("add"));
  $("account_form").addEventListener("submit", submit_account);
  $("account_dialog").addEventListener("close", () => { if (S().status.pending === "none") account_phase_shown = ""; local_error = null; });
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
  $("reset_button").addEventListener("click", () => ask(["service.reset_title"], "service.reset_text", "service.reset_ok",
    () => act("account/reset")));
  $("forget_key_button").addEventListener("click", () => ask(["service.forget_title"], "service.forget_text", "service.forget_ok",
    () => act("service-key/forget")));
  $("exec_form").addEventListener("submit", submit_exec);
  $("exec_close").addEventListener("click", () => $("exec_dialog").close());
  $("exec_end_access").addEventListener("click", end_exec_access);
  $("exec_dialog").addEventListener("close", () => { $("exec_password").value = ""; $("exec_password_box").hidden = true; });
  $("gate_login").addEventListener("submit", submit_login);
  $("access_password_button").addEventListener("click", open_access_password);
  $("access_dialog_later").addEventListener("click", close_access_password);
  $("access_dialog_form").addEventListener("submit", submit_access_password);
  $("access_allow").addEventListener("change", async () => {
    // Bez hesla zapnout nejde: misto chyby rovnou dialog.
    if ($("access_allow").checked && !S().access.password_set) {
      $("access_allow").checked = false;
      open_access_password();
      return;
    }
    await act("access/allow", { allow: $("access_allow").checked });
    $("access_allow").checked = !!S().access.allow_exec;        // vzdy stav sluzby, i po chybe
  });
  $("settings_log").addEventListener("change", () => act("settings", { values: { "log.level": $("settings_log").value } }));
  $("settings_path").addEventListener("change", () => act("settings", { values: { direct: $("settings_path").value } }));
  $("settings_proxy").addEventListener("change", () => act("settings", { values: { proxy: $("settings_proxy").value.trim() } }));
  $("settings_language").addEventListener("change", () => choose_language($("settings_language").value));
  backend.subscribe(render);
  setInterval(() => { if (S() && S().pending_incoming.length) render_incoming(); }, 1000);
}

init_language();
wire();
backend.start();
