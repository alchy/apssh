import SwiftUI
import APDesignSystem
import APCoreBridge

public struct ContactsView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var viewModel: AppViewModel

    @State private var newAttrKey: String = ""
    @State private var newAttrValue: String = ""

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        HStack(spacing: 0) {
            contactListPane
                .frame(minWidth: 260, idealWidth: 290, maxWidth: 320)
            Divider().overlay(theme.borderSubtle)
            contactDetailPane
        }
        .background(theme.bgCanvas)
        .sheet(item: $viewModel.activePairingSession) { session in
            PairingSheetView(
                session: session,
                onAliasChange: { newAlias in
                    viewModel.updatePairingAlias(newAlias)
                },
                onConfirmToggle: {
                    viewModel.togglePairingSafetyConfirmed()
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
    }

    private var contactListPane: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Adresář kontaktů")
                    .font(APTypography.headline)
                    .foregroundStyle(theme.textPrimary)
                Spacer()
                Button {
                    viewModel.startPairingSession()
                } label: {
                    Label("QR Párování", systemImage: "qrcode")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }
            .padding(theme.spacing.md)

            Divider().overlay(theme.borderSubtle)

            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(viewModel.contacts) { contact in
                        let isSelected = viewModel.selectedContactId == contact.id
                        Button {
                            viewModel.selectedContactId = contact.id
                        } label: {
                            HStack(spacing: theme.spacing.sm) {
                                PresenceBadge(contact.presence.displayKind, compact: true)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(contact.displayName)
                                        .font(APTypography.headline)
                                        .foregroundStyle(theme.textPrimary)
                                    Text(contact.company.isEmpty ? contact.nickname : contact.company)
                                        .font(APTypography.caption)
                                        .foregroundStyle(theme.textMuted)
                                }
                                Spacer()
                                if contact.visibility == .invisible {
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
        }
        .background(theme.bgSurface)
    }

    @ViewBuilder
    private var contactDetailPane: some View {
        if let contact = viewModel.selectedContact {
            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(contact.displayName)
                                .font(APTypography.title)
                                .foregroundStyle(theme.textPrimary)
                            Text("\(contact.company) · @\(contact.nickname)")
                                .font(APTypography.subheadline)
                                .foregroundStyle(theme.textSecondary)
                        }
                        Spacer()
                        PresenceBadge(contact.presence.displayKind)
                    }

                    // Privacy & Presence Controls (Per-contact)
                    VStack(alignment: .leading, spacing: theme.spacing.md) {
                        SectionHeader("Soukromí & Přítomnost (E2E)")

                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Právo být viděn")
                                    .font(APTypography.headline)
                                    .foregroundStyle(theme.textPrimary)
                                Text(contact.visibility == .visible
                                     ? "Kontakt vidí váš stav Online / Sleep."
                                     : "Kontaktu se zobrazujete jako Nedostupný.")
                                    .font(APTypography.caption)
                                    .foregroundStyle(theme.textMuted)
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

                    // Local Encrypted Contact Fields
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Lokální adresář (nikdy nejde na relay)")
                        fieldRow("Jméno", "\(contact.firstName) \(contact.lastName)")
                        fieldRow("Firma", contact.company)
                        fieldRow("Přezdívka", contact.nickname)
                        fieldRow("E-mail", contact.email)
                        fieldRow("Telefon primární", contact.primaryPhone)
                        if !contact.secondaryPhone.isEmpty {
                            fieldRow("Telefon sekundární", contact.secondaryPhone)
                        }
                    }
                    .padding(theme.spacing.md)
                    .apCard()

                    // User-defined custom attributes
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Vlastní atributy")
                        ForEach(contact.customAttributes) { attr in
                            fieldRow(attr.key, attr.value)
                        }
                        HStack(spacing: theme.spacing.sm) {
                            TextField("Název pole", text: $newAttrKey)
                                .textFieldStyle(.plain)
                                .padding(7)
                                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
                            TextField("Hodnota", text: $newAttrValue)
                                .textFieldStyle(.plain)
                                .padding(7)
                                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: 6))
                                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(theme.borderSubtle, lineWidth: 1))
                            Button("Přidat") {
                                viewModel.addContactAttribute(contactId: contact.id, key: newAttrKey, value: newAttrValue)
                                newAttrKey = ""
                                newAttrValue = ""
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: 6))
                        }
                        .padding(.top, 4)
                    }
                    .padding(theme.spacing.md)
                    .apCard()

                    // Safety code
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        SectionHeader("Ověření identity · Kód bezpečnosti")
                        MonospaceCodeView(contact.safetyCode, fontSize: 15, weight: .semibold)
                        Text("Otisk klíče: \(contact.userFingerprint)")
                            .font(APTypography.mono(11, weight: .regular))
                            .foregroundStyle(theme.textMuted)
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

    private func fieldRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textMuted)
                .frame(width: 140, alignment: .leading)
            Text(value.isEmpty ? "—" : value)
                .font(APTypography.body)
                .foregroundStyle(theme.textPrimary)
            Spacer()
        }
        .padding(.vertical, 2)
    }
}

// MARK: - QR Pairing Sheet (5-min countdown + Proposed Name + Mandatory Alias + Safety Code)

private struct PairingSheetView: View {
    @Environment(\.apTheme) private var theme
    let session: APPairingSession
    let onAliasChange: (String) -> Void
    let onConfirmToggle: () -> Void
    let onApprove: () -> Void
    let onCancel: () -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = max(0, Int(session.expiresAt.timeIntervalSince(context.date)))
            let mins = remaining / 60
            let secs = remaining % 60
            let countdownText = String(format: "%02d:%02d", mins, secs)
            let hasAlias = !session.alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            let canApprove = session.safetyCodeConfirmed && hasAlias && remaining > 0

            VStack(spacing: theme.spacing.lg) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Párování nového kontaktu (QR)")
                            .font(APTypography.title)
                            .foregroundStyle(theme.textPrimary)
                        Text("Platnost jednorázové pozvánky je omezena na 5 minut.")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                    }
                    Spacer()
                    StatusPill("Platí \(countdownText)", tone: remaining > 60 ? .accent : .danger, systemImage: "timer")
                }

                // Stylized QR placeholder matrix (ready for CoreImage CIQRCodeGenerator)
                VStack(spacing: theme.spacing.sm) {
                    ZStack {
                        RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                            .fill(Color.white)
                            .frame(width: 156, height: 156)
                        Image(systemName: "qrcode")
                            .resizable()
                            .interpolation(.none)
                            .scaledToFit()
                            .frame(width: 128, height: 128)
                            .foregroundStyle(Color.black)
                    }
                    Text(session.qrPayload)
                        .font(APTypography.mono(10.5, weight: .regular))
                        .foregroundStyle(theme.textMuted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                // Untrusted peer-proposed name + mandatory local alias
                VStack(alignment: .leading, spacing: theme.spacing.sm) {
                    HStack {
                        Text("Navržené jméno (zadal protějšek):")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                        Text(session.proposedName)
                            .font(APTypography.headline)
                            .foregroundStyle(theme.textSecondary)
                        Spacer()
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
                        .padding(.vertical, 8)
                        .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(hasAlias ? theme.borderSubtle : theme.accentBorder, lineWidth: 1)
                        )
                    }
                }
                .padding(theme.spacing.sm)
                .apCard(subtle: true)

                VStack(spacing: theme.spacing.sm) {
                    SectionHeader("Kód bezpečnosti pro osobní ověření")
                    MonospaceCodeView(session.safetyCode, fontSize: 17, weight: .bold, highlighted: true)
                }

                Toggle(isOn: Binding(
                    get: { session.safetyCodeConfirmed },
                    set: { _ in onConfirmToggle() }
                )) {
                    Text("Potvrzuji, že kód bezpečnosti na obou zařízeních přesně souhlasí.")
                        .font(APTypography.subheadline)
                        .foregroundStyle(theme.textPrimary)
                }
                .tint(theme.accent)
                .padding(theme.spacing.sm)
                .apCard(subtle: true)

                HStack {
                    Button("Zrušit", action: onCancel)
                        .buttonStyle(.plain)
                        .foregroundStyle(theme.textSecondary)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                    Spacer()
                    Button("Schválit / Dokončit párování", action: onApprove)
                        .buttonStyle(.plain)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 9)
                        .background(
                            canApprove ? theme.accent : theme.borderStrong,
                            in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        )
                        .disabled(!canApprove)
                }
            }
            .padding(theme.spacing.xl)
            .frame(minWidth: 460)
            .background(theme.bgSurface)
        }
    }
}
