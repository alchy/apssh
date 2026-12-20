import SwiftUI
import APDesignSystem
import APTotpContract
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
import UniformTypeIdentifiers
#endif

/// Isolated TOTP Vault UI.
/// Strictly talks only to `TotpVaultViewModel` (`TotpEnclavePort`), NEVER to `APChatCorePort`.
/// Automatically locks the enclave immediately on `.onDisappear`.
public struct TotpVaultView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var viewModel: TotpVaultViewModel
    @State private var entryPendingDeletion: APTotpAccount?
    @State private var isShowingMultiQrSheet: Bool = false

    public init(viewModel: TotpVaultViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        Group {
            if viewModel.isUnlocked {
                unlockedVaultView
            } else {
                lockedVaultView
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(theme.bgCanvas)
        .onDisappear {
            entryPendingDeletion = nil
            isShowingMultiQrSheet = false
            viewModel.lockImmediately()
        }
        .sheet(isPresented: $isShowingMultiQrSheet, onDismiss: {
            viewModel.clearExportSecrets()
        }) {
            TotpMultiQrSheetView(viewModel: viewModel) {
                isShowingMultiQrSheet = false
            }
            .environment(\.apTheme, theme)
        }
        .alert(
            "Odstranit TOTP klíč?",
            isPresented: Binding(
                get: { entryPendingDeletion != nil },
                set: { if !$0 { entryPendingDeletion = nil } }
            ),
            presenting: entryPendingDeletion
        ) { entry in
            Button("Odstranit", role: .destructive) {
                viewModel.removeEntry(id: entry.id)
                entryPendingDeletion = nil
            }
            Button("Zrušit", role: .cancel) {
                entryPendingDeletion = nil
            }
        } message: { entry in
            Text("Klíč pro \(entry.issuer) (\(entry.label)) bude trvale smazán z lokálního trezoru.")
        }
    }

    // MARK: - Locked Screen (Biometrics + 6-digit PIN keypad)

    private var lockedVaultView: some View {
        VStack(spacing: theme.spacing.xl) {
            VStack(spacing: theme.spacing.sm) {
                ZStack {
                    RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                        .fill(theme.accentSoft)
                        .frame(width: 56, height: 56)
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                                .strokeBorder(theme.accentBorder, lineWidth: 1)
                        )
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 24, weight: .semibold))
                        .foregroundStyle(theme.accent)
                }

                Text("TOTP Trezor uzamčen")
                    .font(APTypography.title)
                    .foregroundStyle(theme.textPrimary)

                Text("Izolovaná enkláva · 0 síťových oprávnění · okamžité zamčení při opuštění záložky")
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)
                    .multilineTextAlignment(.center)
            }

            Button {
                Task {
                    await viewModel.unlockWithBiometricsAsync()
                }
            } label: {
                Label("Odemknout biometrikou (Touch ID / Face ID)", systemImage: "touchid")
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .padding(.horizontal, 18)
                    .frame(minHeight: 44)
                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }
            .buttonStyle(.plain)

            // 6-digit PIN indicator
            VStack(spacing: theme.spacing.sm) {
                #if DEBUG
                Text("NEBO ZADEJTE 6MÍSTNÝ PIN (NÁHLED: 123456)")
                    .font(APTypography.kicker)
                    .tracking(0.8)
                    .foregroundStyle(theme.textMuted)
                #else
                Text("NEBO ZADEJTE 6MÍSTNÝ PIN")
                    .font(APTypography.kicker)
                    .tracking(0.8)
                    .foregroundStyle(theme.textMuted)
                #endif

                HStack(spacing: 12) {
                    ForEach(0..<6, id: \.self) { idx in
                        Circle()
                            .fill(idx < viewModel.pinInput.count ? theme.accent : Color.clear)
                            .frame(width: 12, height: 12)
                            .overlay(
                                Circle()
                                    .strokeBorder(
                                        idx < viewModel.pinInput.count ? theme.accent : theme.borderStrong,
                                        lineWidth: 1.5
                                    )
                            )
                    }
                }
                .padding(.vertical, 6)

                if viewModel.lockoutUntilDate != nil {
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        let rem = viewModel.lockoutRemainingSeconds(at: ctx.date)
                        if rem > 0 {
                            StatusPill(
                                "Trezor uzamčen · zkusit za \(rem) s",
                                tone: .danger,
                                systemImage: "clock.badge.exclamationmark"
                            )
                        } else {
                            Color.clear.frame(height: 0)
                                .onAppear { viewModel.clearLockoutIfExpired(at: ctx.date) }
                        }
                    }
                } else if let error = viewModel.errorMessage {
                    Text(error)
                        .font(APTypography.caption)
                        .foregroundStyle(theme.statusDanger)
                }
            }

            pinKeypad
        }
        .padding(theme.spacing.xxl)
        .frame(maxWidth: 420)
    }

    private var pinKeypad: some View {
        let rows: [[String]] = [
            ["1", "2", "3"],
            ["4", "5", "6"],
            ["7", "8", "9"],
            ["", "0", "⌫"]
        ]
        return VStack(spacing: 10) {
            ForEach(rows, id: \.self) { row in
                HStack(spacing: 10) {
                    ForEach(row, id: \.self) { key in
                        if key.isEmpty {
                            Color.clear.frame(width: 68, height: 46)
                        } else {
                            Button {
                                if key == "⌫" {
                                    viewModel.deletePinDigit()
                                } else {
                                    viewModel.appendPinDigit(key)
                                }
                            } label: {
                                Text(key)
                                    .font(APTypography.mono(18, weight: .semibold))
                                    .foregroundStyle(theme.textPrimary)
                                    .frame(width: 68, height: 46)
                                    .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Unlocked Live 30s Countdown List

    private var unlockedVaultView: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let now = context.date
            VStack(spacing: 0) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("TOTP Autentizátor")
                            .font(APTypography.title)
                            .foregroundStyle(theme.textPrimary)
                        Text("Lokální šifrovaný trezor · RFC 6238 · automatické zamčení při opuštění záložky")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                    }

                    Spacer()

                    Button {
                        viewModel.recordActivity()
                        isShowingMultiQrSheet = true
                    } label: {
                        Label("Multi-QR přenos", systemImage: "qrcode.viewfinder")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(theme.accent)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .background(theme.accentSoft, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                    .strokeBorder(theme.accentBorder, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)

                    StatusPill("Enkláva odemčena", tone: .online, systemImage: "lock.open.fill")

                    Button {
                        viewModel.lockImmediately()
                    } label: {
                        Label("Zamknout", systemImage: "lock.fill")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(theme.textPrimary)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                    .strokeBorder(theme.borderStrong, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
                .padding(theme.spacing.lg)
                .background(theme.bgSurface)

                Divider().overlay(theme.borderSubtle)

                ScrollView {
                    LazyVStack(spacing: theme.spacing.md) {
                        ForEach(viewModel.accounts) { account in
                            totpRow(account)
                        }
                    }
                    .padding(theme.spacing.lg)
                }
            }
            .onChange(of: Int(now.timeIntervalSince1970)) { _, _ in
                viewModel.refreshCodes(at: now)
            }
        }
    }

    private func totpRow(_ account: APTotpAccount) -> some View {
        let ratio = Double(account.secondsRemaining) / Double(max(1, account.period))
        let isUrgent = account.secondsRemaining <= 5

        return HStack(spacing: theme.spacing.md) {
            // Destructive action ALWAYS on the LEFT (DRY §1 & §2.8, tap target >= 44 pt)
            Button {
                viewModel.recordActivity()
                entryPendingDeletion = account
            } label: {
                Image(systemName: "trash")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(theme.statusDanger)
                    .frame(width: 44, height: 44)
                    .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .help("Odstranit TOTP klíč")

            VStack(alignment: .leading, spacing: 3) {
                Text(account.issuer)
                    .font(APTypography.headline)
                    .foregroundStyle(theme.textPrimary)
                    .lineLimit(1)
                Text(account.label)
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)
                    .lineLimit(1)
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 6) {
                HStack(spacing: theme.spacing.sm) {
                    MonospaceCodeView(account.formattedCode, fontSize: 22, weight: .bold, highlighted: isUrgent)

                    Button {
                        copySensitive(account.currentCode)
                        viewModel.markCopied(account.id)
                    } label: {
                        Image(systemName: viewModel.copiedAccountId == account.id ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(viewModel.copiedAccountId == account.id ? theme.statusOnline : theme.textSecondary)
                            .frame(width: 44, height: 44)
                            .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help("Kopírovat citlivý kód")
                }

                // Smooth progress bar only — no duplicate numeric seconds counter (DRY §2.8)
                ProgressView(value: ratio)
                    .tint(isUrgent ? theme.statusDanger : theme.accent)
                    .frame(width: 136)
            }
        }
        .padding(theme.spacing.md)
        .apCard()
    }

    private func copySensitive(_ value: String) {
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"))
        let expectedChangeCount = pb.changeCount
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(30))
            if NSPasteboard.general.changeCount == expectedChangeCount {
                NSPasteboard.general.clearContents()
            }
        }
        #elseif os(iOS)
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: value]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(30)
            ]
        )
        #endif
    }
}

// MARK: - Multi-QR Export Carousel & Import Sheet (100% Isolated TOTP Enclave UI)

private enum TotpMultiQrMode: String, CaseIterable, Identifiable {
    case exportCarousel
    case importFrames

    var id: String { rawValue }
    var title: String {
        switch self {
        case .exportCarousel: return "Exportovat Multi-QR karusel"
        case .importFrames: return "Importovat Multi-QR"
        }
    }
}

private struct TotpMultiQrSheetView: View {
    @Environment(\.apTheme) private var theme
    @Bindable var viewModel: TotpVaultViewModel
    let onClose: () -> Void

    @State private var mode: TotpMultiQrMode = .exportCarousel
    @State private var exportPin6: String = ""
    @State private var importPin6: String = ""
    @State private var importKeyHex: String = ""
    @State private var collectedFrames: [String] = []
    @State private var manualFrameInput: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Offline Multi-QR přenos TOTP")
                            .font(APTypography.title)
                            .foregroundStyle(theme.textPrimary)
                        Text("Air-gapped přenos 1–50 účtů (Base45 + AES-GCM) uvnitř izolované TOTP enklávy.")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                    }
                    Spacer()
                    Button("Zavřít") {
                        clearLocalSecrets()
                        viewModel.clearExportSecrets()
                        onClose()
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(theme.textSecondary)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }

                HStack(spacing: 4) {
                    ForEach(TotpMultiQrMode.allCases) { item in
                        let selected = mode == item
                        Button {
                            mode = item
                            viewModel.errorMessage = nil
                        } label: {
                            Text(item.title)
                                .font(.system(size: 12.5, weight: selected ? .semibold : .medium))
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

                if let err = viewModel.errorMessage {
                    Text(err)
                        .font(APTypography.caption)
                        .foregroundStyle(theme.statusDanger)
                }

                switch mode {
                case .exportCarousel:
                    exportPane
                case .importFrames:
                    importPane
                }
            }
            .padding(theme.spacing.xl)
            .frame(minWidth: 480)
        }
        .background(theme.bgSurface)
        .onDisappear {
            clearLocalSecrets()
        }
    }

    private var exportPane: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Generovat šifrovaný Multi-QR karusel")
            HStack(spacing: theme.spacing.sm) {
                SecureField("6místný přenosový PIN", text: $exportPin6)
                    .textFieldStyle(.plain)
                    .font(APTypography.mono(13, weight: .medium))
                    .foregroundStyle(theme.textPrimary)
                    .padding(.horizontal, 10)
                    .frame(minHeight: 44)
                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )

                Button {
                    let pin = exportPin6
                    exportPin6 = ""
                    _ = viewModel.prepareMultiQrExport(pin6: pin)
                } label: {
                    Text("Vytvořit karusel")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(theme.bubbleOutText)
                        .padding(.horizontal, 14)
                        .frame(minHeight: 44)
                        .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            if let exported = viewModel.activeMultiQrExport {
                APMultiQrCarouselView(
                    frames: exported.frames,
                    qrKeyHex: exported.qrKeyHex,
                    size: 184
                )
                .frame(maxWidth: .infinity)
                .padding(theme.spacing.md)
                .apCard(subtle: true)
            }
        }
    }

    private var importPane: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            SectionHeader("Skenovat nebo vložit Multi-QR rámce (\(collectedFrames.count))")

            APQRScannerView(
                onScanned: { frame in
                    if !collectedFrames.contains(frame) {
                        collectedFrames.append(frame)
                    }
                },
                onSwitchToManual: {}
            )

            HStack(spacing: theme.spacing.sm) {
                TextField("Vložit Base45 QR rámec (AQ1...)", text: $manualFrameInput)
                    .textFieldStyle(.plain)
                    .font(APTypography.mono(12, weight: .regular))
                    .foregroundStyle(theme.textPrimary)
                    .padding(.horizontal, 10)
                    .frame(minHeight: 44)
                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )

                Button("Přidat rámec") {
                    let trimmed = manualFrameInput.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    if !collectedFrames.contains(trimmed) {
                        collectedFrames.append(trimmed)
                    }
                    manualFrameInput = ""
                }
                .buttonStyle(.plain)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(theme.textPrimary)
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }

            TextField("64zn. hex přenosový klíč K_qr", text: $importKeyHex)
                .textFieldStyle(.plain)
                .font(APTypography.mono(12.5, weight: .medium))
                .foregroundStyle(theme.textPrimary)
                .padding(.horizontal, 10)
                .frame(minHeight: 44)
                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )

            SecureField("6místný přenosový PIN", text: $importPin6)
                .textFieldStyle(.plain)
                .font(APTypography.mono(13, weight: .medium))
                .foregroundStyle(theme.textPrimary)
                .padding(.horizontal, 10)
                .frame(minHeight: 44)
                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )

            HStack(spacing: theme.spacing.sm) {
                Button("Vymazat rámce") {
                    collectedFrames.removeAll()
                }
                .buttonStyle(.plain)
                .foregroundStyle(theme.statusDanger)
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))

                Spacer()

                Button("Importovat do TOTP trezoru") {
                    let pin = importPin6
                    let key = importKeyHex.replacingOccurrences(of: " ", with: "")
                    importPin6 = ""
                    if viewModel.importMultiQrFrames(frames: collectedFrames, qrKeyHex: key, pin6: pin) != nil {
                        collectedFrames.removeAll()
                        importKeyHex = ""
                    }
                }
                .buttonStyle(.plain)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(theme.bubbleOutText)
                .padding(.horizontal, 16)
                .frame(minHeight: 44)
                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }

            if let summary = viewModel.lastMultiQrImportSummary {
                StatusPill(
                    "Importováno účtů: \(summary.added) · přeskočeno duplicit: \(summary.skippedDuplicates)",
                    tone: .online,
                    systemImage: "checkmark.seal.fill"
                )
            }
        }
    }

    private func clearLocalSecrets() {
        exportPin6 = ""
        importPin6 = ""
        importKeyHex = ""
        manualFrameInput = ""
        collectedFrames.removeAll()
    }
}
