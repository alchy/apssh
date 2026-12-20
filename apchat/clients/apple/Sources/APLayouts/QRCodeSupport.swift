import SwiftUI
import APDesignSystem
#if canImport(CoreImage)
import CoreImage
import CoreImage.CIFilterBuiltins
#endif
#if canImport(AVFoundation) && os(iOS)
import AVFoundation
import UIKit
#endif

// MARK: - CoreImage QR Code Generator (CIQRCodeGenerator)

public struct APQRCodeImage: View {
    @Environment(\.apTheme) private var theme
    public let payload: String
    public let size: CGFloat

    public init(payload: String, size: CGFloat = 176) {
        self.payload = payload
        self.size = size
    }

    public var body: some View {
        ZStack {
            // Varianta 2: zadna cista #FFFFFF, kontrastni tlumena podlozka max #EEEEEE pro spolehlive cteni QR
            RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                .fill(Color(hex: 0xEEEEEE))
                .frame(width: size, height: size)

            if let cgImage = Self.generateQRCodeCGImage(from: payload) {
                Image(decorative: cgImage, scale: 1.0, orientation: .up)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: size - 24, height: size - 24)
            } else {
                Image(systemName: "qrcode")
                    .resizable()
                    .interpolation(.none)
                    .scaledToFit()
                    .frame(width: size - 32, height: size - 32)
                    .foregroundStyle(Color(hex: 0x121316))
            }
        }
    }

    /// Vygeneruje ostry QR kod pres `CoreImage` (`CIQRCodeGenerator`).
    public static func generateQRCodeCGImage(from string: String) -> CGImage? {
        #if canImport(CoreImage)
        guard !string.isEmpty, let data = string.data(using: .utf8) else { return nil }
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let outputImage = filter.outputImage else { return nil }
        let transform = CGAffineTransform(scaleX: 10, y: 10)
        let scaled = outputImage.transformed(by: transform)
        return context.createCGImage(scaled, from: scaled.extent)
        #else
        return nil
        #endif
    }
}

// MARK: - Multi-QR Carousel View (Offline Air-Gapped TOTP Transfer)

public struct APMultiQrCarouselView: View {
    @Environment(\.apTheme) private var theme
    public let frames: [String]
    public let qrKeyHex: String?
    public let size: CGFloat

    @State private var currentIndex: Int = 0
    @State private var isAutoPlaying: Bool = true

    public init(frames: [String], qrKeyHex: String? = nil, size: CGFloat = 176) {
        self.frames = frames
        self.qrKeyHex = qrKeyHex
        self.size = size
    }

    public var body: some View {
        if frames.isEmpty {
            Text("Žádné multi-QR rámce k zobrazení.")
                .font(APTypography.caption)
                .foregroundStyle(theme.textMuted)
        } else {
            let safeIndex = min(max(0, currentIndex), frames.count - 1)
            VStack(spacing: theme.spacing.sm) {
                TimelineView(.periodic(from: .now, by: 1.5)) { context in
                    VStack(spacing: theme.spacing.sm) {
                        APQRCodeImage(payload: frames[safeIndex], size: size)

                        HStack(spacing: theme.spacing.sm) {
                            StatusPill(
                                "Rámec \(safeIndex + 1) / \(frames.count)",
                                tone: .accent,
                                systemImage: "qrcode.viewfinder"
                            )

                            if frames.count > 1 {
                                Button {
                                    isAutoPlaying.toggle()
                                } label: {
                                    Label(
                                        isAutoPlaying ? "Pozastavit" : "Přehrávat",
                                        systemImage: isAutoPlaying ? "pause.fill" : "play.fill"
                                    )
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(theme.textPrimary)
                                    .padding(.horizontal, 10)
                                    .frame(minHeight: 36)
                                    .background(theme.bgSubtle, in: Capsule())
                                    .overlay(
                                        Capsule()
                                            .strokeBorder(theme.borderStrong, lineWidth: 1)
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .onChange(of: context.date) { _, _ in
                        guard isAutoPlaying, frames.count > 1 else { return }
                        currentIndex = (safeIndex + 1) % frames.count
                    }
                }

                if frames.count > 1 {
                    HStack(spacing: theme.spacing.sm) {
                        Button {
                            isAutoPlaying = false
                            currentIndex = (safeIndex - 1 + frames.count) % frames.count
                        } label: {
                            Label("Předchozí", systemImage: "chevron.left")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(theme.textPrimary)
                                .padding(.horizontal, 12)
                                .frame(minHeight: 40)
                                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.borderStrong, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)

                        Button {
                            isAutoPlaying = false
                            currentIndex = (safeIndex + 1) % frames.count
                        } label: {
                            Label("Další", systemImage: "chevron.right")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(theme.textPrimary)
                                .padding(.horizontal, 12)
                                .frame(minHeight: 40)
                                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        .strokeBorder(theme.borderStrong, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }

                if let qrKeyHex, !qrKeyHex.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Přenosový klíč K_qr (64-hex):")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                        MonospaceCodeView(Self.formatHex64(qrKeyHex), fontSize: 11.5, weight: .semibold, highlighted: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private static func formatHex64(_ raw: String) -> String {
        let clean = raw.replacingOccurrences(of: " ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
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

// MARK: - AVFoundation QR Scanner with macOS / No-Camera Fallback

public struct APQRScannerView: View {
    @Environment(\.apTheme) private var theme
    public let onScanned: (String) -> Void
    public let onSwitchToManual: () -> Void

    public init(
        onScanned: @escaping (String) -> Void,
        onSwitchToManual: @escaping () -> Void
    ) {
        self.onScanned = onScanned
        self.onSwitchToManual = onSwitchToManual
    }

    public var body: some View {
        #if canImport(AVFoundation) && os(iOS)
        IOSCameraQRScannerContainer(onScanned: onScanned, onSwitchToManual: onSwitchToManual)
        #else
        VStack(spacing: theme.spacing.md) {
            Image(systemName: "camera.viewfinder")
                .font(.system(size: 32, weight: .light))
                .foregroundStyle(theme.textMuted)
            Text("Čtečka QR přes kameru je dostupná na iPhonu / iPadu.")
                .font(APTypography.headline)
                .foregroundStyle(theme.textPrimary)
                .multilineTextAlignment(.center)
            Text("Na macOS nebo bez přístupu ke kameře použijte ruční zadání 41znakového kódu (Crockford Base32).")
                .font(APTypography.caption)
                .foregroundStyle(theme.textMuted)
                .multilineTextAlignment(.center)
            Button {
                onSwitchToManual()
            } label: {
                Text("Zadat 41zn. kód ručně")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .padding(.horizontal, 16)
                    .frame(minHeight: 44)
                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            }
            .buttonStyle(.plain)
        }
        .padding(theme.spacing.lg)
        .frame(maxWidth: .infinity)
        .apCard(subtle: true)
        #endif
    }
}

#if canImport(AVFoundation) && os(iOS)
private struct IOSCameraQRScannerContainer: View {
    @Environment(\.apTheme) private var theme
    let onScanned: (String) -> Void
    let onSwitchToManual: () -> Void
    @State private var authStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)

    var body: some View {
        Group {
            switch authStatus {
            case .authorized:
                IOSQRCodeCameraRepresentable(onScanned: onScanned)
                    .frame(height: 220)
                    .clipShape(RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                            .strokeBorder(theme.accentBorder, lineWidth: 1.5)
                    )
            case .notDetermined:
                VStack(spacing: theme.spacing.sm) {
                    Text("Povolte přístup ke kameře pro skenování QR kódu.")
                        .font(APTypography.subheadline)
                        .foregroundStyle(theme.textSecondary)
                        .multilineTextAlignment(.center)
                    Button {
                        AVCaptureDevice.requestAccess(for: .video) { granted in
                            Task { @MainActor in
                                authStatus = granted ? .authorized : .denied
                            }
                        }
                    } label: {
                        Text("Povolit kameru")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(theme.bubbleOutText)
                            .padding(.horizontal, 16)
                            .frame(minHeight: 44)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
                .padding(theme.spacing.md)
                .apCard(subtle: true)
            default:
                VStack(spacing: theme.spacing.sm) {
                    Text("Přístup ke kameře není povolen nebo kamera není k dispozici.")
                        .font(APTypography.subheadline)
                        .foregroundStyle(theme.textSecondary)
                        .multilineTextAlignment(.center)
                    Button {
                        onSwitchToManual()
                    } label: {
                        Text("Použít ruční 41zn. kód")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(theme.bubbleOutText)
                            .padding(.horizontal, 16)
                            .frame(minHeight: 44)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
                .padding(theme.spacing.md)
                .apCard(subtle: true)
            }
        }
    }
}

private struct IOSQRCodeCameraRepresentable: UIViewControllerRepresentable {
    let onScanned: (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerViewController {
        let vc = QRScannerViewController()
        vc.onScanned = onScanned
        return vc
    }

    func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {}
}

private final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onScanned: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var didEmit = false

    override func viewDidLoad() {
        super.viewDidLoad()
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        output.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.session.startRunning()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.session.stopRunning()
            }
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didEmit,
              let first = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let value = first.stringValue,
              !value.isEmpty else {
            return
        }
        didEmit = true
        session.stopRunning()
        onScanned?(value)
    }
}
#endif
