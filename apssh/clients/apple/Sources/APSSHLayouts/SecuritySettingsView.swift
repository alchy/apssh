import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Layer 3: Security & Device Authorization Settings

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
                Text("Politika P2P cest, izolace realmu apssh, Secure Enclave a odvolání zařízení")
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
                subtitle: "Privátní klíč neopouští bezpečnostní čip (Apple Secure Enclave) a nelze jej exportovat."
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

    private var authorizedDevicesCard: some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            SectionHeader("Autorizovaná zařízení v device_list")

            ForEach(Array(viewModel.authorizedDevices.enumerated()), id: \.element.id) { idx, device in
                HStack(spacing: theme.spacing.md) {
                    // Destructive action ("Odvolat") ALWAYS on the LEFT (DRY §1 & §2.11)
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
