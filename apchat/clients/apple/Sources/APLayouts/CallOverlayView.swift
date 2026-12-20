import SwiftUI
import APDesignSystem
import APCoreBridge

public struct CallOverlayView: View {
    @Environment(\.apTheme) private var theme
    let call: APActiveCall
    let onToggleMusicMode: () -> Void
    let onToggleMute: () -> Void
    let onToggleCamera: () -> Void
    let onEndCall: () -> Void

    public init(
        call: APActiveCall,
        onToggleMusicMode: @escaping () -> Void,
        onToggleMute: @escaping () -> Void,
        onToggleCamera: @escaping () -> Void,
        onEndCall: @escaping () -> Void
    ) {
        self.call = call
        self.onToggleMusicMode = onToggleMusicMode
        self.onToggleMute = onToggleMute
        self.onToggleCamera = onToggleCamera
        self.onEndCall = onEndCall
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: theme.spacing.md) {
            HStack(spacing: theme.spacing.sm) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: theme.spacing.sm) {
                        Text(call.peerName)
                            .font(APTypography.headline)
                            .foregroundStyle(theme.textPrimary)
                        StatusPill(
                            call.transport == .p2pDirect ? "P2P Direct · E2E" : "Relay Fallback",
                            tone: call.transport == .p2pDirect ? .online : .sleep,
                            showDot: true
                        )
                    }
                    Text("\(call.audioCodecLabel) · \(call.videoResolutionLabel)")
                        .font(APTypography.mono(11.5, weight: .medium))
                        .foregroundStyle(theme.textSecondary)
                }

                Spacer()

                // Live bandwidth & link telemetry
                HStack(spacing: theme.spacing.sm) {
                    telemetryChip(label: "PÁSMO", value: "\(call.bandwidthKbps) kbps")
                    telemetryChip(label: "RTT", value: "\(call.rttMs) ms")
                    telemetryChip(label: "ZTRÁTA", value: String(format: "%.1f %%", call.packetLossPercent))
                }
            }

            HStack(spacing: theme.spacing.sm) {
                // Music Mode · PCM 48 kHz toggle
                Button(action: onToggleMusicMode) {
                    HStack(spacing: 6) {
                        Image(systemName: "music.note")
                            .font(.system(size: 12.5, weight: .semibold))
                        Text("Hudební režim · PCM 48 kHz")
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    .foregroundStyle(call.isMusicModeEnabled ? theme.bubbleOutText : theme.textPrimary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(
                        call.isMusicModeEnabled ? theme.accent : theme.bgSubtle,
                        in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(call.isMusicModeEnabled ? theme.accent : theme.borderStrong, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .help("Vypne hlasové DSP (NS/AGC/DTX) a přepne na plné pásmo 48 kHz PCM.")

                Spacer()

                controlButton(
                    icon: call.isMuted ? "mic.slash.fill" : "mic.fill",
                    label: call.isMuted ? "Ztlumeno" : "Mikrofon",
                    active: call.isMuted,
                    action: onToggleMute
                )

                if call.kind == .video {
                    controlButton(
                        icon: call.isCameraEnabled ? "video.fill" : "video.slash.fill",
                        label: call.isCameraEnabled ? "Kamera" : "Vypnuto",
                        active: !call.isCameraEnabled,
                        action: onToggleCamera
                    )
                }

                Button(action: onEndCall) {
                    Label("Zavěsit", systemImage: "phone.down.fill")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(theme.bubbleOutText)
                        .padding(.horizontal, 13)
                        .padding(.vertical, 7)
                        .background(theme.statusDanger, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(theme.spacing.md)
        .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                .strokeBorder(theme.borderStrong, lineWidth: 1)
        )
        .shadow(color: Color.black.opacity(0.42), radius: 20, x: 0, y: 10)
    }

    private func telemetryChip(label: String, value: String) -> some View {
        VStack(alignment: .trailing, spacing: 1) {
            Text(label)
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(0.6)
                .foregroundStyle(theme.textMuted)
            Text(value)
                .font(APTypography.mono(11.5, weight: .semibold))
                .foregroundStyle(theme.textPrimary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.xs, style: .continuous))
    }

    private func controlButton(icon: String, label: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(label, systemImage: icon)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(active ? theme.statusSleep : theme.textPrimary)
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
