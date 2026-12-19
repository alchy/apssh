import SwiftUI
import APDesignSystem
import APCoreBridge
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct ContactsView: View {
    @Environment(\.apTheme) private var theme
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif
    @Bindable private var viewModel: AppViewModel
    @State private var isShowingCompactDetail: Bool = false

    @State private var isEditingContact: Bool = false
    @State private var draftFirstName: String = ""
    @State private var draftLastName: String = ""
    @State private var draftCompany: String = ""
    @State private var draftNickname: String = ""
    @State private var draftEmail: String = ""
    @State private var draftPrimaryPhone: String = ""
    @State private var draftSecondaryPhone: String = ""
    @State private var draftCustomAttributes: [APCustomAttribute] = []
    @State private var newAttrKey: String = ""
    @State private var newAttrValue: String = ""
    @State private var copiedFieldId: String?
    @State private var contactSearchText: String = ""
    @State private var contactPendingDeletion: APContact?
    @State private var isShowingNewGroupSheet: Bool = false
    @State private var newGroupTitle: String = ""

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        adaptiveContactsLayout
        .background(theme.bgCanvas)
        .onChange(of: viewModel.selectedContactId) { _, _ in
            isEditingContact = false
            copiedFieldId = nil
        }
        .sheet(item: $viewModel.activePairingSession) { session in
            PairingSheetView(
                session: session,
                onAliasChange: { newAlias in
                    viewModel.updatePairingAlias(newAlias)
                },
                onConfirmToggle: {
                    viewModel.togglePairingSafetyConfirmed()
                },
                onRefresh: {
                    viewModel.refreshPairingSession()
                },
                onVerifyManualCode: { code in
                    viewModel.verifyManualInviteCode(code)
                },
                onRejectMismatch: {
                    viewModel.rejectPairingSession()
                },
                onApprove: {
                    viewModel.completePairing()
                },
                onCancel: {
                    viewModel.dismissPairingSession()
                }
            )
            .environment(\.apTheme, theme)
            .preferredColorScheme(viewModel.colorScheme)
        }
        .sheet(isPresented: $isShowingNewGroupSheet) {
            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                Text("Nová skupina (max 32 členů)")
                    .font(APTypography.title)
                    .foregroundStyle(theme.textPrimary)
                TextField("Název skupiny…", text: $newGroupTitle)
                    .textFieldStyle(.plain)
                    .font(APTypography.body)
                    .foregroundStyle(theme.textPrimary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )
                HStack(spacing: theme.spacing.sm) {
                    Button("Zrušit") {
                        newGroupTitle = ""
                        isShowingNewGroupSheet = false
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(theme.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))

                    Button("Vytvořit skupinu") {
                        _ = viewModel.createGroup(title: newGroupTitle, memberCount: 2)
                        newGroupTitle = ""
                        isShowingNewGroupSheet = false
                        viewModel.selectTab(.chats)
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                }
            }
            .padding(theme.spacing.xl)
            .frame(minWidth: 360)
            .background(theme.bgSurface)
            .environment(\.apTheme, theme)
            .preferredColorScheme(viewModel.colorScheme)
        }
        .confirmationDialog(
            "Opravdu odebrat kontakt?",
            isPresented: Binding(
                get: { contactPendingDeletion != nil },
                set: { if !$0 { contactPendingDeletion = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = contactPendingDeletion {
                Button("Odebrat \"\(target.displayName)\"", role: .destructive) {
                    viewModel.removeContact(contactId: target.id)
                    contactPendingDeletion = nil
                }
            }
            Button("Zrušit", role: .cancel) {
                contactPendingDeletion = nil
            }
        } message: {
            if let target = contactPendingDeletion {
                Text("Kontakt \(target.displayName) bude odstraněn z lokálního šifrovaného adresáře.")
            }
        }
    }

    @ViewBuilder
    private var adaptiveContactsLayout: some View {
        #if os(iOS)
        if horizontalSizeClass == .compact {
            NavigationStack {
                contactListPane
                    .navigationTitle("Kontakty")
                    .navigationDestination(isPresented: $isShowingCompactDetail) {
                        contactDetailPane
                    }
            }
        } else {
            HStack(spacing: 0) {
                contactListPane
                    .frame(minWidth: 260, idealWidth: 290, maxWidth: 320)
                Divider().overlay(theme.borderSubtle)
                contactDetailPane
            }
        }
        #else
        HStack(spacing: 0) {
            contactListPane
                .frame(minWidth: 260, idealWidth: 290, maxWidth: 320)
            Divider().overlay(theme.borderSubtle)
            contactDetailPane
        }
        #endif
    }

    private var filteredContacts: [APContact] {
        let q = contactSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return viewModel.contacts }
        return viewModel.contacts.filter {
            $0.displayName.lowercased().contains(q)
                || $0.company.lowercased().contains(q)
                || $0.nickname.lowercased().contains(q)
        }
    }

    private var contactListPane: some View {
        VStack(spacing: 0) {
            // Top search bar with clear button (DRY §2.3)
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12))
                    .foregroundStyle(theme.textMuted)
                TextField("Hledat kontakty…", text: $contactSearchText)
                    .textFieldStyle(.plain)
                    .font(APTypography.subheadline)
                    .foregroundStyle(theme.textPrimary)
                if !contactSearchText.isEmpty {
                    Button {
                        contactSearchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(theme.textMuted)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .strokeBorder(theme.borderSubtle, lineWidth: 1)
            )
            .padding(theme.spacing.md)

            Divider().overlay(theme.borderSubtle)

            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(filteredContacts) { contact in
                        let isSelected = viewModel.selectedContactId == contact.id
                        Button {
                            viewModel.selectedContactId = contact.id
                            isShowingCompactDetail = true
                        } label: {
                            HStack(spacing: theme.spacing.sm) {
                                PresenceBadge(contact.presence.displayKind, compact: true)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(contact.displayName)
                                        .font(APTypography.headline)
                                        .foregroundStyle(theme.textPrimary)
                                        .lineLimit(1)
                                    Text(contact.company.isEmpty ? contact.nickname : contact.company)
                                        .font(APTypography.caption)
                                        .foregroundStyle(theme.textMuted)
                                        .lineLimit(1)
                                }
                                Spacer()
                                if contact.isBlocked {
                                    Image(systemName: "hand.raised.fill")
                                        .font(.system(size: 11))
                                        .foregroundStyle(theme.statusDanger)
                                } else if contact.visibility == .invisible {
                                    Image(systemName: "eye.slash")
                                        .font(.system(size: 11))
                                        .foregroundStyle(theme.textMuted)
                                }
                            }
                            .padding(.horizontal, theme.spacing.md)
                            .padding(.vertical, 9)
                            .background(
                                isSelected ? theme.bgActive : Color.clear,
                                in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            )
                            .padding(.horizontal, 6)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.vertical, theme.spacing.sm)
            }

            // Bottom thumb-zone dock: unhighlighted "+ Nová skupina" directly above highlighted "+ Přidat nový kontakt"
            APBottomActionDock(
                primary: APBottomDockAction(title: "+ Přidat nový kontakt", systemImage: "qrcode") {
                    viewModel.startPairingSession()
                },
                secondary: APBottomDockAction(title: "+ Nová skupina", systemImage: "person.3.fill") {
                    isShowingNewGroupSheet = true
                },
                layout: .stack2
            )
        }
        .background(theme.bgSurfaceGlass)
    }

    @ViewBuilder
    private var contactDetailPane: some View {
        if let contact = viewModel.selectedContact {
            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    // Header with top-right Upravit / (Zrušit + Uložit)
                    HStack(alignment: .top, spacing: theme.spacing.md) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(contact.displayName)
                                .font(APTypography.title)
                                .foregroundStyle(theme.textPrimary)
                            Text("\(contact.company) · @\(contact.nickname)")
                                .font(APTypography.subheadline)
                                .foregroundStyle(theme.textSecondary)
                        }
                        Spacer()
                        HStack(spacing: theme.spacing.sm) {
                            PresenceBadge(contact.presence.displayKind)

                            if isEditingContact {
                                Button("Zrušit") {
                                    isEditingContact = false
                                    newAttrKey = ""
                                    newAttrValue = ""
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(theme.textSecondary)
                                .padding(.horizontal, 11)
                                .padding(.vertical, 6)
                                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                                )

                                Button("Uložit") {
                                    saveEdits(for: contact)
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(theme.textInverse)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            } else {
                                Button {
                                    beginEditing(contact)
                                } label: {
                                    Label("Upravit", systemImage: "pencil")
                                        .font(.system(size: 12.5, weight: .semibold))
                                        .foregroundStyle(theme.textPrimary)
                                        .padding(.horizontal, 11)
                                        .padding(.vertical, 6)
                                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                                .strokeBorder(theme.borderStrong, lineWidth: 1)
                                        )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    // Privacy & Presence Controls (Per-contact)
                    VStack(alignment: .leading, spacing: theme.spacing.md) {
                        SectionHeader("Soukromí & Přítomnost (E2E)")

                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Právo být viděn")
                                    .font(APTypography.headline)
                                    .foregroundStyle(theme.textPrimary)
                                Text(contact.visibility == .visible
                                     ? "Kontakt vidí váš stav Online / Sleep."
                                     : "Kontaktu se zobrazujete jako Nedostupný.")
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.textMuted)

                                if contact.isBlocked {
                                    StatusPill(
                                        "Blokováno · viditelnost potlačena",
                                        tone: .danger,
                                        systemImage: "hand.raised.fill"
                                    )
                                } else if viewModel.isInvisible {
                                    StatusPill(
                                        "Přepsáno globálním režimem Skrytý",
                                        tone: .offline,
                                        systemImage: "eye.slash.fill"
                                    )
                                }
                            }
                            Spacer()
                            Button {
                                viewModel.toggleContactVisibility(contactId: contact.id)
                            } label: {
                                StatusPill(
                                    contact.visibility == .visible ? "Viditelný" : "Neviditelný",
                                    tone: contact.visibility == .visible ? .online : .offline,
                                    systemImage: contact.visibility == .visible ? "eye.fill" : "eye.slash.fill"
                                )
                            }
                            .buttonStyle(.plain)
                        }

                        Divider().overlay(theme.borderSubtle)

                        Toggle(isOn: Binding(
                            get: { contact.onlineAlertEnabled },
                            set: { _ in viewModel.toggleContactOnlineAlert(contactId: contact.id) }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Upozornit, až bude kontakt online")
                                    .font(APTypography.headline)
                                    .foregroundStyle(theme.textPrimary)
                                Text("Lokální notifikace, aktivní jen pokud kontakt sdílí přítomnost.")
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.textMuted)
                            }
                        }
                        .tint(theme.accent)
                    }
                    .padding(theme.spacing.md)
                    .apCard()

                    // Local Encrypted Contact Fields (Read-Only by default with Kopírovat; Edit mode hides Kopírovat)
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Lokální adresář (nikdy nejde na relay)")
                        if isEditingContact {
                            editFieldRow("Křestní jméno", text: $draftFirstName)
                            editFieldRow("Příjmení", text: $draftLastName)
                            editFieldRow("Firma", text: $draftCompany)
                            editFieldRow("Přezdívka", text: $draftNickname)
                            editFieldRow("E-mail", text: $draftEmail)
                            editFieldRow("Telefon primární", text: $draftPrimaryPhone)
                            editFieldRow("Telefon sekundární", text: $draftSecondaryPhone)
                        } else {
                            readOnlyFieldRow(
                                id: "name",
                                label: "Jméno",
                                value: "\(contact.firstName) \(contact.lastName)".trimmingCharacters(in: .whitespaces)
                            )
                            readOnlyFieldRow(id: "company", label: "Firma", value: contact.company)
                            readOnlyFieldRow(id: "nickname", label: "Přezdívka", value: contact.nickname)
                            readOnlyFieldRow(id: "email", label: "E-mail", value: contact.email)
                            readOnlyFieldRow(id: "phone1", label: "Telefon primární", value: contact.primaryPhone)
                            if !contact.secondaryPhone.isEmpty {
                                readOnlyFieldRow(id: "phone2", label: "Telefon sekundární", value: contact.secondaryPhone)
                            }
                        }
                    }
                    .padding(theme.spacing.md)
                    .apCard()

                    // User-defined custom attributes
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Vlastní atributy")
                        if isEditingContact {
                            ForEach($draftCustomAttributes) { $attr in
                                HStack(spacing: theme.spacing.sm) {
                                    TextField("Název", text: $attr.key)
                                        .textFieldStyle(.plain)
                                        .frame(width: 140)
                                        .padding(7)
                                        .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
                                    TextField("Hodnota", text: $attr.value)
                                        .textFieldStyle(.plain)
                                        .padding(7)
                                        .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
                                }
                            }
                            HStack(spacing: theme.spacing.sm) {
                                TextField("Nový atribut", text: $newAttrKey)
                                    .textFieldStyle(.plain)
                                    .frame(width: 140)
                                    .padding(7)
                                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
                                TextField("Hodnota", text: $newAttrValue)
                                    .textFieldStyle(.plain)
                                    .padding(7)
                                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
                                Button("Přidat") {
                                    let k = newAttrKey.trimmingCharacters(in: .whitespacesAndNewlines)
                                    let v = newAttrValue.trimmingCharacters(in: .whitespacesAndNewlines)
                                    guard !k.isEmpty, !v.isEmpty else { return }
                                    draftCustomAttributes.append(APCustomAttribute(key: k, value: v))
                                    newAttrKey = ""
                                    newAttrValue = ""
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(theme.textInverse)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 7)
                                .background(theme.accent, in: RoundedRectangle(cornerRadius: 6))
                            }
                            .padding(.top, 4)
                        } else if contact.customAttributes.isEmpty {
                            Text("Žádné vlastní atributy (přidejte přes Upravit).")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        } else {
                            ForEach(contact.customAttributes) { attr in
                                readOnlyFieldRow(id: "attr-\(attr.id)", label: attr.key, value: attr.value)
                            }
                        }
                    }
                    .padding(theme.spacing.md)
                    .apCard()

                    // Safety code
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Ověření identity · Kód bezpečnosti")
                        HStack {
                            MonospaceCodeView(contact.safetyCode, fontSize: 15, weight: .semibold)
                            Spacer()
                            if !isEditingContact {
                                copyButton(fieldId: "safetyCode", value: contact.safetyCode)
                            }
                        }
                        Text("Otisk klíče: \(contact.userFingerprint)")
                            .font(APTypography.mono(11, weight: .regular))
                            .foregroundStyle(theme.textMuted)
                    }
                    .padding(theme.spacing.md)
                    .apCard()

                    // Destructive action ("Odebrat kontakt") ALWAYS on the LEFT + confirmation dialog (DRY §1 & §2.4)
                    HStack(spacing: theme.spacing.sm) {
                        Button {
                            contactPendingDeletion = contact
                        } label: {
                            Label("Odebrat kontakt", systemImage: "trash")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(theme.statusDanger)
                                .padding(.horizontal, 14)
                                .frame(minHeight: 44)
                                .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)

                        Spacer()

                        Button {
                            viewModel.toggleContactBlocked(contactId: contact.id)
                        } label: {
                            Label(
                                contact.isBlocked ? "Odblokovat" : "Blokovat",
                                systemImage: contact.isBlocked ? "hand.raised.slash" : "hand.raised"
                            )
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(contact.isBlocked ? theme.statusOnline : theme.textSecondary)
                            .padding(.horizontal, 14)
                            .frame(minHeight: 44)
                            .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                    .strokeBorder(theme.borderStrong, lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(theme.spacing.md)
                    .apCard()
                }
                .padding(theme.spacing.lg)
            }
        } else {
            Text("Vyberte kontakt")
                .foregroundStyle(theme.textMuted)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: - Edit / Copy Helpers

    private func beginEditing(_ contact: APContact) {
        draftFirstName = contact.firstName
        draftLastName = contact.lastName
        draftCompany = contact.company
        draftNickname = contact.nickname
        draftEmail = contact.email
        draftPrimaryPhone = contact.primaryPhone
        draftSecondaryPhone = contact.secondaryPhone
        draftCustomAttributes = contact.customAttributes
        newAttrKey = ""
        newAttrValue = ""
        copiedFieldId = nil
        isEditingContact = true
    }

    private func saveEdits(for contact: APContact) {
        var updated = contact
        updated.firstName = draftFirstName.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.lastName = draftLastName.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.company = draftCompany.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.nickname = draftNickname.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.email = draftEmail.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.primaryPhone = draftPrimaryPhone.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.secondaryPhone = draftSecondaryPhone.trimmingCharacters(in: .whitespacesAndNewlines)

        var attrs = draftCustomAttributes.filter {
            !$0.key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let pendingKey = newAttrKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let pendingVal = newAttrValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if !pendingKey.isEmpty && !pendingVal.isEmpty {
            attrs.append(APCustomAttribute(key: pendingKey, value: pendingVal))
        }
        updated.customAttributes = attrs

        viewModel.updateContact(updated)
        isEditingContact = false
        newAttrKey = ""
        newAttrValue = ""
    }

    private func readOnlyFieldRow(id: String, label: String, value: String) -> some View {
        HStack(spacing: theme.spacing.sm) {
            Text(label)
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textMuted)
                .frame(width: 140, alignment: .leading)
            Text(value.isEmpty ? "—" : value)
                .font(APTypography.body)
                .foregroundStyle(theme.textPrimary)
                .textSelection(.enabled)
            Spacer()
            if !value.isEmpty {
                copyButton(fieldId: id, value: value)
            }
        }
        .padding(.vertical, 3)
    }

    private func editFieldRow(_ label: String, text: Binding<String>) -> some View {
        HStack(spacing: theme.spacing.sm) {
            Text(label)
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textMuted)
                .frame(width: 140, alignment: .leading)
            TextField(label, text: text)
                .textFieldStyle(.plain)
                .font(APTypography.body)
                .foregroundStyle(theme.textPrimary)
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
        }
        .padding(.vertical, 2)
    }

    private func copyButton(fieldId: String, value: String) -> some View {
        let isCopied = copiedFieldId == fieldId
        return Button {
            copyToClipboard(value)
            copiedFieldId = fieldId
        } label: {
            Label(isCopied ? "Zkopírováno" : "Kopírovat", systemImage: isCopied ? "checkmark" : "doc.on.doc")
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(isCopied ? theme.statusOnline : theme.textSecondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                        .strokeBorder(isCopied ? theme.statusOnlineBorder : theme.borderSubtle, lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
    }

    private func copyToClipboard(_ value: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = value
        #endif
    }
}

// MARK: - QR Pairing Sheet (CoreImage QR + AVFoundation Scanner + 41-char Crockford Base32 + 5-min timer + Refresh + 64-hex Safety Code + Reject)

private enum PairingInputMode: String, CaseIterable, Identifiable {
    case showQR
    case scanQR
    case manualCode

    var id: String { rawValue }
    var title: String {
        switch self {
        case .showQR: return "Zobrazit QR"
        case .scanQR: return "Skenovat QR"
        case .manualCode: return "Ruční 41zn. kód"
        }
    }
}

private struct PairingSheetView: View {
    @Environment(\.apTheme) private var theme
    let session: APPairingSession
    let onAliasChange: (String) -> Void
    let onConfirmToggle: () -> Void
    let onRefresh: () -> Void
    let onVerifyManualCode: (String) -> Bool
    let onRejectMismatch: () -> Void
    let onApprove: () -> Void
    let onCancel: () -> Void

    @State private var mode: PairingInputMode = .showQR
    @State private var manualCodeInput: String = ""
    @State private var manualError: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = max(0, Int(session.expiresAt.timeIntervalSince(context.date)))
            let mins = remaining / 60
            let secs = remaining % 60
            let countdownText = String(format: "%02d:%02d", mins, secs)
            let hasAlias = !session.alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            let canApprove = session.safetyCodeConfirmed && hasAlias && remaining > 0

            ScrollView {
                VStack(spacing: theme.spacing.lg) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Párování nového kontaktu (QR)")
                                .font(APTypography.title)
                                .foregroundStyle(theme.textPrimary)
                            Text("Platnost jednorázové pozvánky je omezena na 5 minut.")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        }
                        Spacer()
                        HStack(spacing: theme.spacing.xs) {
                            StatusPill("Platí \(countdownText)", tone: remaining > 60 ? .accent : .danger, systemImage: "timer")
                            Button {
                                onRefresh()
                            } label: {
                                Label("Obnovit", systemImage: "arrow.clockwise")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(theme.accent)
                                    .padding(.horizontal, 10)
                                    .frame(minHeight: 44)
                                    .background(theme.accentSoft, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }

                    // Mode switcher: Zobrazit QR / Skenovat QR / Rucni 41zn. kod
                    HStack(spacing: 4) {
                        ForEach(PairingInputMode.allCases) { item in
                            let selected = mode == item
                            Button {
                                mode = item
                                manualError = nil
                            } label: {
                                Text(item.title)
                                    .font(.system(size: 12, weight: selected ? .semibold : .medium))
                                    .foregroundStyle(selected ? theme.bubbleOutText : theme.textSecondary)
                                    .frame(maxWidth: .infinity, minHeight: 44)
                                    .background(
                                        selected ? theme.accent : Color.clear,
                                        in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(3)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))

                    switch mode {
                    case .showQR:
                        VStack(spacing: theme.spacing.sm) {
                            APQRCodeImage(payload: session.qrPayload, size: 176)
                            if !session.manualCode.isEmpty {
                                Text("41zn. Crockford Base32 kód:")
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.textMuted)
                                MonospaceCodeView(session.manualCode, fontSize: 11.5, weight: .semibold)
                            }
                        }

                    case .scanQR:
                        APQRScannerView(
                            onScanned: { scanned in
                                if onVerifyManualCode(scanned) {
                                    mode = .showQR
                                    manualError = nil
                                } else {
                                    manualError = "Naskenovaný QR kód není platná pozvánka APChat v2."
                                }
                            },
                            onSwitchToManual: {
                                mode = .manualCode
                            }
                        )

                    case .manualCode:
                        VStack(alignment: .leading, spacing: theme.spacing.sm) {
                            Text("Zadejte 41znakový Crockford Base32 kód pozvánky:")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textSecondary)
                            TextField("AP2-XXXX-XXXX-...", text: $manualCodeInput)
                                .textFieldStyle(.plain)
                                .font(APTypography.mono(13, weight: .medium))
                                .foregroundStyle(theme.textPrimary)
                                .padding(.horizontal, 10)
                                .frame(minHeight: 44)
                                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.borderStrong, lineWidth: 1)
                                )
                            if let manualError {
                                Text(manualError)
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.statusDanger)
                            }
                            Button("Ověřit ruční kód") {
                                if onVerifyManualCode(manualCodeInput) {
                                    manualError = nil
                                    mode = .showQR
                                } else {
                                    manualError = "Neplatný 41znakový Crockford Base32 kód."
                                }
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(theme.bubbleOutText)
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        }
                        .padding(theme.spacing.sm)
                        .apCard(subtle: true)
                    }

                    // Untrusted peer-proposed name + mandatory local alias
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        if !session.proposedName.isEmpty {
                            HStack {
                                Text("Navržené jméno (zadal protějšek):")
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.textMuted)
                                Text(session.proposedName)
                                    .font(APTypography.headline)
                                    .foregroundStyle(theme.textSecondary)
                                Spacer()
                            }
                        }

                        VStack(alignment: .leading, spacing: 4) {
                            Text("Vlastní místní alias (povinné)")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textPrimary)
                            TextField("Např. Jakub – Studio", text: Binding(
                                get: { session.alias },
                                set: { onAliasChange($0) }
                            ))
                            .textFieldStyle(.plain)
                            .font(APTypography.body)
                            .foregroundStyle(theme.textPrimary)
                            .padding(.horizontal, 10)
                            .frame(minHeight: 44)
                            .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                    .strokeBorder(hasAlias ? theme.borderSubtle : theme.accentBorder, lineWidth: 1)
                            )
                        }
                    }
                    .padding(theme.spacing.sm)
                    .apCard(subtle: true)

                    // 64-hex safetyCode + tlacitko "Kod nesouhlasi" (invite_reject)
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Kód bezpečnosti (64-hex) pro osobní ověření")
                        MonospaceCodeView(formattedSafetyCode(session.safetyCode), fontSize: 13, weight: .bold, highlighted: true)
                    }

                    Toggle(isOn: Binding(
                        get: { session.safetyCodeConfirmed },
                        set: { _ in onConfirmToggle() }
                    )) {
                        Text("Potvrzuji, že 64-hex kód bezpečnosti na obou zařízeních přesně souhlasí.")
                            .font(APTypography.subheadline)
                            .foregroundStyle(theme.textPrimary)
                    }
                    .tint(theme.accent)
                    .padding(theme.spacing.sm)
                    .apCard(subtle: true)

                    // Destruktivni akce ("Kod nesouhlasi") VZDY VLEVO
                    HStack(spacing: theme.spacing.sm) {
                        Button(action: onRejectMismatch) {
                            Label("Kód nesouhlasí", systemImage: "xmark.shield.fill")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(theme.statusDanger)
                                .padding(.horizontal, 12)
                                .frame(minHeight: 44)
                                .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)

                        Button("Zrušit", action: onCancel)
                            .buttonStyle(.plain)
                            .foregroundStyle(theme.textSecondary)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)

                        Spacer()

                        Button("Schválit / Dokončit", action: onApprove)
                            .buttonStyle(.plain)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(theme.bubbleOutText)
                            .padding(.horizontal, 16)
                            .frame(minHeight: 44)
                            .background(
                                canApprove ? theme.accent : theme.borderStrong,
                                in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            )
                            .disabled(!canApprove)
                    }
                }
                .padding(theme.spacing.xl)
            }
            .frame(minWidth: 460)
            .background(theme.bgSurface)
        }
    }

    private func formattedSafetyCode(_ raw: String) -> String {
        let clean = raw.replacingOccurrences(of: " ", with: "")
        guard clean.count >= 16 else { return raw }
        var chunks: [String] = []
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 8, limitedBy: clean.endIndex) ?? clean.endIndex
            chunks.append(String(clean[idx..<next]))
            idx = next
        }
        return chunks.joined(separator: " ")
    }
}
