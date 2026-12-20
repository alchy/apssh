import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Vrstva 3: Interaktivni Terminal a jednorazovy apssh_device_exec

public struct TerminalView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel

    @State private var commandInput: String = ""
    @State private var customExecInput: String = ""
    @State private var osPasswordInput: String = ""

    private let execPresets: [String] = [
        "uname -a",
        "df -h /",
        "uptime"
    ]

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: theme.spacing.lg) {
                    terminalPane
                    execSidebar
                        .frame(width: 330)
                }
                .padding(theme.spacing.xl)

                ScrollView {
                    VStack(alignment: .leading, spacing: theme.spacing.lg) {
                        terminalPane
                            .frame(minHeight: 340)
                        execSidebar
                    }
                    .padding(theme.spacing.lg)
                }
            }
        }
        .background(theme.bgCanvas)
        .onDisappear {
            osPasswordInput = ""
        }
    }

    private var header: some View {
        let host = viewModel.selectedDevice
        return HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Terminál & vzdálený exec")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)
                if let host {
                    Text("Aktivní relace: \(host.name) · \(host.routeMode.label) (\(host.rttMs) ms)")
                        .font(APSSHTypography.subheadline)
                        .foregroundStyle(theme.textMuted)
                } else {
                    Text("Žádné spárované zařízení není vybráno")
                        .font(APSSHTypography.subheadline)
                        .foregroundStyle(theme.textMuted)
                }
            }
            Spacer()

            HStack(spacing: theme.spacing.sm) {
                if !viewModel.devices.isEmpty {
                    Picker("Zařízení", selection: Binding(
                        get: { viewModel.selectedDevice?.id ?? "" },
                        set: { viewModel.openTerminal(for: $0) }
                    )) {
                        ForEach(viewModel.devices) { device in
                            Text("\(device.name) (\(device.routeMode.label))")
                                .tag(device.id)
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 230)

                    Button {
                        Task { await viewModel.endRemoteAccess() }
                    } label: {
                        Text("Ukončit přístup")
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

                Button {
                    viewModel.clearTerminal()
                } label: {
                    Text("Vyčistit")
                        .font(.system(size: 12.5, weight: .medium))
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .foregroundStyle(theme.textPrimary)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, theme.spacing.xl)
        .padding(.vertical, theme.spacing.lg)
        .background(theme.bgSurface)
    }

    private var terminalPane: some View {
        let host = viewModel.selectedDevice
        return VStack(spacing: 0) {
            HStack {
                Text("apssh@\(host?.name ?? "nepřipojeno"):~ · E2EE SSH over AP")
                    .font(APSSHTypography.mono(12, weight: .medium))
                    .foregroundStyle(Color(hex: 0xA1A1AA))
                Spacer()
                if let host {
                    PathBadge(host.routeMode == .directP2P ? .directP2P : .relay, rttMs: host.rttMs)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 9)
            .background(Color(hex: 0x1B1D23))
            .overlay(alignment: .bottom) {
                Rectangle().fill(Color(hex: 0x2A2D36)).frame(height: 1)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 5) {
                        ForEach(viewModel.terminalLines) { line in
                            Text(line.text)
                                .font(APSSHTypography.mono(12.5, weight: line.kind == .input ? .semibold : .regular))
                                .foregroundStyle(lineColor(for: line.kind))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                                .id(line.id)
                        }
                    }
                    .padding(16)
                }
                .onChange(of: viewModel.terminalLines.count) { _, _ in
                    if let last = viewModel.terminalLines.last {
                        withAnimation(.easeOut(duration: 0.15)) {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }
            .background(theme.bgTerminal)

            HStack(spacing: 8) {
                Text("$")
                    .font(APSSHTypography.mono(13, weight: .bold))
                    .foregroundStyle(theme.accent)

                TextField(
                    "Zadej vzdálený SSH příkaz (uname -a, uptime, ls, clear)…",
                    text: $commandInput
                )
                .textFieldStyle(.plain)
                .font(APSSHTypography.mono(12.5, weight: .regular))
                .foregroundStyle(theme.textTerminal)
                .onSubmit {
                    submitCommand()
                }

                Button("Spustit") {
                    submitCommand()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .foregroundStyle(theme.onAccent)
                .background(theme.accent, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(Color(hex: 0x101115))
            .overlay(alignment: .top) {
                Rectangle().fill(Color(hex: 0x262830)).frame(height: 1)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                .strokeBorder(theme.borderStrong, lineWidth: 1)
        )
    }

    private var execSidebar: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Jednorázový apssh exec")

            Text("Spustí příkaz přes E2EE relaci (apssh_device_exec). Heslo OS se po odeslání okamžitě vynuluje v paměti.")
                .font(APSSHTypography.subheadline)
                .foregroundStyle(theme.textSecondary)

            VStack(alignment: .leading, spacing: 5) {
                Text(viewModel.requiresPasswordPrompt ? "HESLO ÚČTU OS (VYŽADOVÁNO CÍLEM)" : "HESLO ÚČTU OS (JEN PŘI PRVNÍM SPOJENÍ)")
                    .font(APSSHTypography.kicker)
                    .foregroundStyle(viewModel.requiresPasswordPrompt ? theme.statusDanger : theme.textMuted)

                SecureField("Jednorázové heslo OS na cíli…", text: $osPasswordInput)
                    .textFieldStyle(.plain)
                    .font(APSSHTypography.mono(11.5, weight: .regular))
                    .padding(.horizontal, 9)
                    .padding(.vertical, 7)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(
                                viewModel.requiresPasswordPrompt ? theme.statusDanger : theme.borderSubtle,
                                lineWidth: 1
                            )
                    )
            }

            VStack(spacing: 6) {
                ForEach(execPresets, id: \.self) { preset in
                    Button {
                        let pw = consumePasswordInput()
                        Task { await viewModel.runExec(preset, password: pw) }
                    } label: {
                        HStack {
                            Text(preset)
                                .font(APSSHTypography.mono(11.5, weight: .medium))
                                .foregroundStyle(theme.textPrimary)
                                .lineLimit(1)
                            Spacer()
                            Image(systemName: "play.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(theme.accent)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack(spacing: 6) {
                TextField("Vlastní exec příkaz…", text: $customExecInput)
                    .textFieldStyle(.plain)
                    .font(APSSHTypography.mono(11.5, weight: .regular))
                    .padding(.horizontal, 9)
                    .padding(.vertical, 7)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )
                    .onSubmit { submitExec() }

                Button {
                    submitExec()
                } label: {
                    Image(systemName: "arrow.right")
                        .font(.system(size: 11, weight: .semibold))
                        .padding(8)
                        .foregroundStyle(theme.onAccent)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            Divider().overlay(theme.borderSubtle)

            if let result = viewModel.lastExecResult {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("$ \(result.command)")
                            .font(APSSHTypography.mono(11.5, weight: .semibold))
                            .foregroundStyle(theme.textPrimary)
                            .lineLimit(1)
                        Spacer()
                        StatusPill(
                            "exit \(result.exitCode)",
                            tone: result.exitCode == 0 ? .online : .danger,
                            monospaced: true
                        )
                    }

                    if !result.stdout.isEmpty {
                        MonospaceView(result.stdout, fontSize: 11.5, weight: .regular)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if !result.stderr.isEmpty {
                        MonospaceView(result.stderr, fontSize: 11.5, weight: .regular, highlighted: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    Text("Uzel: \(result.deviceId.prefix(16)) · \(result.durationMs) ms")
                        .font(APSSHTypography.mono(10.5, weight: .regular))
                        .foregroundStyle(theme.textMuted)
                }
            }

            Spacer()
        }
        .padding(theme.spacing.lg)
        .apCard()
    }

    private func lineColor(for kind: TerminalLineKind) -> Color {
        switch kind {
        case .system: return Color(hex: 0xA1A1AA)
        case .input: return theme.accent
        case .output: return theme.textTerminal
        case .error: return theme.statusDanger
        }
    }

    private func consumePasswordInput() -> String? {
        let current = osPasswordInput
        osPasswordInput = ""
        return current.isEmpty ? nil : current
    }

    private func submitCommand() {
        let cmd = commandInput
        commandInput = ""
        let pw = consumePasswordInput()
        Task { await viewModel.runCommand(cmd, password: pw) }
    }

    private func submitExec() {
        let cmd = customExecInput
        customExecInput = ""
        let pw = consumePasswordInput()
        Task { await viewModel.runExec(cmd, password: pw) }
    }
}
