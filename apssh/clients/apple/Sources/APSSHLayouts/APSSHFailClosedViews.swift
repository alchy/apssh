import APSSHCoreBridge
import APSSHDesignSystem
import SwiftUI

// MARK: - Produkcni Fail-Closed chybova obrazovka a iOS Privacy Overlay

public struct APSSHStartupFailure: Sendable, Equatable {
    public let title: String
    public let detail: String
    public let profilePath: String
    public let errorCode: Int32?

    public init(
        title: String,
        detail: String,
        profilePath: String,
        errorCode: Int32? = nil
    ) {
        self.title = title
        self.detail = detail
        self.profilePath = profilePath
        self.errorCode = errorCode
    }
}

public struct APSSHFailClosedErrorView: View {
    private let failure: APSSHStartupFailure
    private let theme: APSSHTheme
    private let onRetry: () -> Void

    public init(
        failure: APSSHStartupFailure,
        theme: APSSHTheme = .dark,
        onRetry: @escaping () -> Void
    ) {
        self.failure = failure
        self.theme = theme
        self.onRetry = onRetry
    }

    public var body: some View {
        ZStack {
            theme.bgCanvas.ignoresSafeArea()

            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                HStack(spacing: 12) {
                    Image(systemName: "xmark.shield.fill")
                        .font(.system(size: 28, weight: .bold))
                        .foregroundStyle(theme.statusDanger)

                    VStack(alignment: .leading, spacing: 3) {
                        Text(failure.title)
                            .font(APSSHTypography.title)
                            .foregroundStyle(theme.textPrimary)
                        Text("Bezpečnostní zastavení startu (Fail-Closed · žádná falešná demo data)")
                            .font(APSSHTypography.caption)
                            .foregroundStyle(theme.statusDanger)
                    }
                }

                Divider().overlay(theme.borderSubtle)

                Text(failure.detail)
                    .font(APSSHTypography.body)
                    .foregroundStyle(theme.textSecondary)
                    .textSelection(.enabled)

                VStack(alignment: .leading, spacing: 6) {
                    Text("CESTA PROFILU")
                        .font(APSSHTypography.kicker)
                        .foregroundStyle(theme.textMuted)
                    MonospaceView(failure.profilePath, fontSize: 11.5, weight: .regular)
                }

                if let code = failure.errorCode {
                    StatusPill("Kód chyby jádra: \(code)", tone: .danger, monospaced: true)
                }

                HStack {
                    Button(action: onRetry) {
                        Label("Zkusit inicializaci znovu", systemImage: "arrow.clockwise")
                            .font(.system(size: 13, weight: .semibold))
                            .padding(.horizontal, 16)
                            .frame(minHeight: 44)
                            .foregroundStyle(theme.onAccent)
                            .background(
                                theme.accent,
                                in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(theme.spacing.xxl)
            .frame(maxWidth: 560)
            .apCard()
            .padding(theme.spacing.xl)
        }
        .environment(\.apsshTheme, theme)
    }
}

public struct APSSHPrivacyOverlayView: View {
    private let theme: APSSHTheme

    public init(theme: APSSHTheme = .dark) {
        self.theme = theme
    }

    /// Vraci `true`, pokud ma byt na iOS zobrazen privacy overlay (`scenePhase != .active`).
    nonisolated public static func shouldShowPrivacyOverlay(for scenePhase: ScenePhase, isIOS: Bool) -> Bool {
        isIOS && (scenePhase != .active)
    }

    public var body: some View {
        ZStack {
            theme.bgCanvas.ignoresSafeArea()

            VStack(spacing: theme.spacing.md) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 38, weight: .semibold))
                    .foregroundStyle(theme.accent)

                Text("APSSH · Soukromí chráněno")
                    .font(APSSHTypography.title)
                    .foregroundStyle(theme.textPrimary)

                Text("Obsah terminálu, otisky a párovací kódy jsou na pozadí skryty.")
                    .font(APSSHTypography.subheadline)
                    .foregroundStyle(theme.textMuted)
                    .multilineTextAlignment(.center)
            }
            .padding(theme.spacing.xxl)
        }
        .environment(\.apsshTheme, theme)
    }
}
