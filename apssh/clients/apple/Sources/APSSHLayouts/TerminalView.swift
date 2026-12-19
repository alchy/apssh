import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Layer 3: Interactive Terminal & One-Shot Exec

public struct TerminalView: View {
    @Environment(\.apsshTheme) private var theme
    private var viewModel: APSSHAppViewModel

    @State private var commandInput: String = ""
    @State private var customExecInput: String = ""

    private let execPresets: [String] = [
        "systemctl is-active ap-relay",
        "df -h /",
        "apssh-route --inspect"
    ]

    public init(viewModel: APSSHAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            header
            Divider().overlay(theme.borderSubtle)

            HStack(alignment: .top, spacing: theme.spacing.lg) {
                terminalPane
                execSidebar
                    .frame(width: 320)
            }
            .padding(theme.spacing.xl)
        }
        .background(theme.bgCanvas)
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
                }
            }
            Spacer()

            HStack(spacing: theme.spacing.sm) {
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
                .frame(width: 230)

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
            // Terminal top bar
            HStack {
                Text("j@\(host?.name ?? "apssh"):~ · Noise IK + KCP")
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

            // Terminal output stream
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

            // Prompt input
            HStack(spacing: 8) {
                Text("$")
                    .font(APSSHTypography.mono(13, weight: .bold))
                    .foregroundStyle(theme.accent)

                TextField(
                    "Zadej příkaz (help, status, route, uname -a, uptime, ls, clear)...",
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

            Text("Spustí příkaz bez alokace PTY a vrátí čistý stdout + exit code.")
                .font(APSSHTypography.subheadline)
                .foregroundStyle(theme.textSecondary)

            VStack(spacing: 6) {
                ForEach(execPresets, id: \.self) { preset in
                    Button {
                        Task { await viewModel.runExec(preset) }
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
                TextField("Vlastní exec příkaz...", text: $customExecInput)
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

                    MonospaceView(result.stdout, fontSize: 11.5, weight: .regular)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    Text("Uzel: \(result.deviceId) · \(result.durationMs) ms")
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

    private func submitCommand() {
        let cmd = commandInput
        commandInput = ""
        Task { await viewModel.runCommand(cmd) }
    }

    private func submitExec() {
        let cmd = customExecInput
        customExecInput = ""
        Task { await viewModel.runExec(cmd) }
    }
}
