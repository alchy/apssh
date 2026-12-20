import Foundation
import SwiftUI

// MARK: - Parallel CS / EN Localization (L-28 · Variant 2 Bilingual Parity)

public enum APLanguage: String, CaseIterable, Identifiable, Sendable, Equatable {
    case cs
    case en

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .cs: return "Čeština"
        case .en: return "English"
        }
    }

    public func tr(_ cs: String, _ en: String) -> String {
        switch self {
        case .cs: return cs
        case .en: return en
        }
    }
}

/// Parallel CS/EN string table verifying complete 1:1 coverage for L-28.
public enum APStrings {
    public static let csTable: [String: String] = [
        "tab.contacts": "Kontakty",
        "tab.chats": "Chaty",
        "tab.settings": "Nastavení",
        "tab.totp": "TOTP",
        "section.note_to_self": "Píšu sám sobě",
        "vis.online": "Online",
        "vis.hidden": "Skrytý",
        "vis.sleep": "Sleep",
        "vis.unavailable": "Nedostupný",
        "composer.read_ack": "Přečetl jsem",
        "composer.send_message": "Odeslat zprávu",
        "composer.placeholder": "Napiš zprávu…",
        "composer.read_confirmed": "Potvrzeno přečtení (bez odeslání textu)",
        "wizard.step1.title": "Přístupový bod AP",
        "wizard.step2.title": "TOTP trezor a účet",
        "wizard.step3.title": "Registrace zařízení",
        "wizard.step4.title": "Registrace dokončena",
        "wizard.advanced.closed": "▸ Pokročilé…",
        "wizard.advanced.open": "▾ Pokročilé",
        "wizard.account.question": "Máte již registraci účtu na bráně?",
        "wizard.account.new": "Nemám registraci",
        "wizard.account.existing": "Již mám registraci",
        "wizard.totp.autofill": "🔐 Automaticky doplnit z TOTP trezoru.",
        "totp.add": "+ Přidat TOTP",
        "totp.scan_camera": "📷 Naskenovat QR z kamery",
        "totp.multi_qr": "Multi-QR přenos",
        "totp.export_aptotp": "Exportovat .aptotp",
        "totp.import_aptotp": "Importovat .aptotp",
        "backup.export_apbackup": "Exportovat .apbackup",
        "backup.import_apbackup": "Importovat .apbackup",
        "backup.wipe_device": "Kryptograficky smazat toto zařízení…",
        "copy.action": "Kopírovat",
        "copy.done": "Zkopírováno",
        "lock.sender.title": "Jen odesílatel (výchozí)",
        "lock.sender.legend": "Ukáže jméno kontaktu, kdo píše, ale samotný text zprávy na zamčeném displeji skryje.",
        "lock.full.title": "Plný náhled (odesílatel i text)",
        "lock.full.legend": "Ukáže na zamčeném displeji jak jméno kontaktu, tak i text příchozí zprávy.",
        "lock.hidden.title": "Skryté (pouze obecné upozornění)",
        "lock.hidden.legend": "Upozorní na novou zprávu, ale skryje jméno odesílatele i text („APChat · Máte novou zprávu“)."
    ]

    public static let enTable: [String: String] = [
        "tab.contacts": "Contacts",
        "tab.chats": "Chats",
        "tab.settings": "Settings",
        "tab.totp": "TOTP",
        "section.note_to_self": "Note to self",
        "vis.online": "Online",
        "vis.hidden": "Hidden",
        "vis.sleep": "Sleep",
        "vis.unavailable": "Unavailable",
        "composer.read_ack": "I’ve read it",
        "composer.send_message": "Send message",
        "composer.placeholder": "Write a message…",
        "composer.read_confirmed": "Read confirmed (no text message sent)",
        "wizard.step1.title": "AP Access Point",
        "wizard.step2.title": "TOTP Vault & Account",
        "wizard.step3.title": "Device Registration",
        "wizard.step4.title": "Registration Complete",
        "wizard.advanced.closed": "▸ Advanced…",
        "wizard.advanced.open": "▾ Advanced",
        "wizard.account.question": "Do you already have an account on the gateway?",
        "wizard.account.new": "New registration",
        "wizard.account.existing": "I have an account",
        "wizard.totp.autofill": "🔐 Auto-fill from TOTP vault.",
        "totp.add": "+ Add TOTP",
        "totp.scan_camera": "📷 Scan QR from Camera",
        "totp.multi_qr": "Multi-QR Transfer",
        "totp.export_aptotp": "Export .aptotp",
        "totp.import_aptotp": "Import .aptotp",
        "backup.export_apbackup": "Export .apbackup",
        "backup.import_apbackup": "Import .apbackup",
        "backup.wipe_device": "Cryptographically wipe this device…",
        "copy.action": "Copy",
        "copy.done": "Copied",
        "lock.sender.title": "Sender only (default)",
        "lock.sender.legend": "Shows the contact’s name, while keeping the message text hidden on the lock screen.",
        "lock.full.title": "Full preview (sender & text)",
        "lock.full.legend": "Shows both the contact’s name and the incoming message text on the lock screen.",
        "lock.hidden.title": "Hidden (generic alert only)",
        "lock.hidden.legend": "Alerts you to a new message while hiding both sender name and text (\"APChat · You have a new message\")."
    ]

    public static func string(_ key: String, language: APLanguage) -> String {
        switch language {
        case .cs:
            return csTable[key] ?? enTable[key] ?? key
        case .en:
            return enTable[key] ?? csTable[key] ?? key
        }
    }
}

private struct APLanguageKey: EnvironmentKey {
    static let defaultValue: APLanguage = .cs
}

public extension EnvironmentValues {
    var apLanguage: APLanguage {
        get { self[APLanguageKey.self] }
        set { self[APLanguageKey.self] = newValue }
    }
}
