import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Vrstva 3: Zabezpeceni, R2 Schvalovani novych zarizeni a Okamzite odvolani

public struct SecuritySettingsView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel

    @State private var devicePendingRevocation: AuthorizedDevice?

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    policyAndHardeningCard
                    pendingApprovalsCard
                    authorizedDevicesCard
                }
                .padding(theme.spacing.xl)
            }
        }
        .background(theme.bgCanvas)
        .confirmationDialog(
            "Odvolat autorizované zařízení?",
            isPresented: Binding(
                get: { devicePendingRevocation != nil },
                set: { if !$0 { devicePendingRevocation = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let target = devicePendingRevocation {
                Button("Odvolat \"\(target.name)\"", role: .destructive) {
                    let id = target.id
                    devicePendingRevocation = nil
                    Task { await viewModel.revokeDevice(id) }
                }
            }
            Button("Zrušit", role: .cancel) {
                devicePendingRevocation = nil
            }
        } message: {
            if let target = devicePendingRevocation {
                Text("Zařízení \(target.name) (\(target.fingerprint)) bude okamžitě odstraněno z device_list a ztratí přístup ke všem apssh relacím.")
            }
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Nastavení zabezpečení")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("Politika P2P cest, schvalování R2 párování, Secure Enclave a odvolání zařízení")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            StatusPill("Hardening aktivní", tone: .online, showDot: true)
        }
        .padding(.horizontal, theme.spacing.xl)
        .padding(.vertical, theme.spacing.lg)
        .background(theme.bgSurface)
    }

    private var policyAndHardeningCard: some View {
        VStack(spacing: 0) {
            settingRow(
                title: "Povolit přímé P2P cesty (UDP Hole Punching)",
                subtitle: "Při vypnutí půjde veškerý provoz výhradně přes end-to-end šifrovaný AP Relay."
            ) {
                Toggle("", isOn: Binding(
                    get: { viewModel.directPolicy.allowDirectP2P },
                    set: { allow in
                        Task { await viewModel.setDirectPolicy(allow) }
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .tint(theme.accent)
            }

            Divider().overlay(theme.borderSubtle)

            settingRow(
                title: "Izolace realmu apssh",
                subtitle: "Samostatná binárka, vlastní profil a klíče. Nikdy neobsahuje cizí kontakty ani TOTP trezor."
            ) {
                StatusPill("realm: \(viewModel.gwState.realm)", tone: .neutral, monospaced: true)
            }

            Divider().overlay(theme.borderSubtle)

            settingRow(
                title: "Hardwarové úložiště klíčů (DeviceKeys)",
                subtitle: "Dvojice oddělených P-256 klíčů (.signing + .agreement) v Apple Secure Enclave."
            ) {
                StatusPill(
                    viewModel.gwState.enclaveReady ? "Secure Enclave" : "Software Keystore",
                    tone: viewModel.gwState.enclaveReady ? .online : .sleep,
                    systemImage: "cpu"
                )
            }
        }
        .padding(.horizontal, theme.spacing.lg)
        .apCard()
    }

    private var pendingApprovalsCard: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Čekající žádosti o přidání zařízení (R2 Schvalovatel)") {
                StatusPill(
                    "\(viewModel.pendingDeviceAddRequests.count)",
                    tone: viewModel.pendingDeviceAddRequests.isEmpty ? .neutral : .accent,
                    monospaced: true
                )
            }

            if viewModel.pendingDeviceAddRequests.isEmpty {
                Text("Žádné cizí zařízení momentálně nežádá o přidání k vašemu účtu.")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
            } else {
                ForEach(viewModel.pendingDeviceAddRequests) { request in
                    VStack(alignment: .leading, spacing: theme.spacing.sm) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(request.deviceName) (\(request.deviceClass))")
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(theme.textPrimary)
                                Text("Adresa klienta: \(request.clientAddress.isEmpty ? "neuvedena" : request.clientAddress)")
                                    .font(APSSHTypography.mono(11, weight: .regular))
                                    .foregroundStyle(theme.textMuted)
                            }
                            Spacer()
                            StatusPill("Čeká na schválení", tone: .sleep, showDot: true)
                        }

                        VStack(alignment: .leading, spacing: 4) {
                            Text("FORMÁTOVANÝ PÁROVACÍ KÓD (POROVNEJTE S OBRAZOVKOU NOVÉHO ZAŘÍZENÍ)")
                                .font(APSSHTypography.kicker)
                                .foregroundStyle(theme.textMuted)
                            MonospaceView(request.pairingCodeDisplay, fontSize: 12, weight: .semibold, highlighted: true)

                            Text("PLNÝ 64-HEX PÁROVACÍ KÓD (32 B)")
                                .font(APSSHTypography.kicker)
                                .foregroundStyle(theme.textMuted)
                            MonospaceView(request.pairingCodeHex, fontSize: 11, weight: .regular)

                            if !request.newDeviceIdHex.isEmpty {
                                Text("DEVICE_ID NOVÉHO ZAŘÍZENÍ")
                                    .font(APSSHTypography.kicker)
                                    .foregroundStyle(theme.textMuted)
                                MonospaceView(request.newDeviceIdHex, fontSize: 10.5, weight: .regular)
                            }
                        }

                        // Destruktivni akce ("Zamitnout") VZDY VLEVO
                        HStack(spacing: theme.spacing.sm) {
                            Button {
                                let id = request.pairingIdHex
                                Task { await viewModel.rejectDeviceAdd(id) }
                            } label: {
                                Text("Zamítnout")
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .padding(.horizontal, 12)
                                    .frame(minHeight: 40)
                                    .foregroundStyle(theme.statusDanger)
                                    .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                            .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                                    )
                            }
                            .buttonStyle(.plain)

                            Spacer()

                            Button {
                                let id = request.pairingIdHex
                                Task { await viewModel.approveDeviceAdd(id) }
                            } label: {
                                Text("Schválit zařízení")
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .padding(.horizontal, 14)
                                    .frame(minHeight: 40)
                                    .foregroundStyle(theme.onAccent)
                                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(theme.spacing.md)
                    .apCard(subtle: true)
                }
            }
        }
        .padding(theme.spacing.lg)
        .apCard()
    }

    private var authorizedDevicesCard: some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            SectionHeader("Autorizovaná zařízení v device_list")

            ForEach(Array(viewModel.authorizedDevices.enumerated()), id: \.element.id) { idx, device in
                HStack(spacing: theme.spacing.md) {
                    // Destruktivni akce ("Odvolat") VZDY VLEVO
                    if !device.isCurrent && !device.isRevoked {
                        Button {
                            devicePendingRevocation = device
                        } label: {
                            Text("Odvolat")
                                .font(.system(size: 12, weight: .semibold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .foregroundStyle(theme.statusDanger)
                                .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text(device.name)
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(device.isRevoked ? theme.textMuted : theme.textPrimary)
                        HStack(spacing: 8) {
                            Text(device.keyStorage)
                                .font(APSSHTypography.mono(11.5, weight: .regular))
                                .foregroundStyle(theme.textMuted)
                            Text("·")
                                .foregroundStyle(theme.textMuted)
                            Text("fp \(device.fingerprint)")
                                .font(APSSHTypography.mono(11.5, weight: .regular))
                                .foregroundStyle(theme.textMuted)
                        }
                    }

                    Spacer()

                    Text(device.lastSeen)
                        .font(APSSHTypography.caption)
                        .foregroundStyle(theme.textMuted)

                    if device.isCurrent {
                        StatusPill("Aktuální", tone: .online, showDot: true)
                    } else if device.isRevoked {
                        StatusPill("Odvoláno", tone: .offline)
                    }
                }
                .padding(.vertical, 10)

                if idx < viewModel.authorizedDevices.count - 1 {
                    Divider().overlay(theme.borderSubtle)
                }
            }
        }
        .padding(theme.spacing.lg)
        .apCard()
    }

    private func settingRow<Control: View>(
        title: String,
        subtitle: String,
        @ViewBuilder control: () -> Control
    ) -> some View {
        HStack(spacing: theme.spacing.md) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(theme.textPrimary)
                Text(subtitle)
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textSecondary)
            }
            Spacer()
            control()
        }
        .padding(.vertical, 14)
    }
}
