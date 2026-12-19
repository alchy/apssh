import SwiftUI
import APDesignSystem
import APCoreBridge

public struct ConversationDetailView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var viewModel: AppViewModel

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            if let conversation = viewModel.selectedConversation {
                conversationHeader(conversation)
                Divider().overlay(theme.borderSubtle)

                if viewModel.isShowingScratchpad {
                    ScratchpadView(viewModel: viewModel)
                } else {
                    messageTimeline
                    Divider().overlay(theme.borderSubtle)
                    composerBar
                }
            } else {
                emptyState
            }
        }
        .background(theme.bgCanvas)
    }

    private func conversationHeader(_ conv: APConversation) -> some View {
        HStack(spacing: theme.spacing.md) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: theme.spacing.sm) {
                    Text(conv.title)
                        .font(APTypography.title)
                        .foregroundStyle(theme.textPrimary)
                    if case .direct = conv.kind {
                        PresenceBadge(conv.presence.displayKind)
                    } else if case .group(let count) = conv.kind {
                        StatusPill("\(count) členů · E2E", tone: .neutral, systemImage: "person.3.fill")
                    }
                }
                Text(conv.subtitle)
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)
            }

            Spacer()

            HStack(spacing: theme.spacing.sm) {
                Button {
                    viewModel.isShowingScratchpad.toggle()
                } label: {
                    Label(
                        viewModel.isShowingScratchpad ? "Zpět do chatu" : "Scratch-pad",
                        systemImage: viewModel.isShowingScratchpad ? "bubble.left.and.bubble.right" : "doc.text"
                    )
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(viewModel.isShowingScratchpad ? .white : theme.textPrimary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        viewModel.isShowingScratchpad ? theme.accent : theme.bgSurface,
                        in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(viewModel.isShowingScratchpad ? theme.accent : theme.borderSubtle, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)

                if case .direct = conv.kind {
                    iconActionButton("phone.fill", help: "Hlasový hovor (P2P)") {
                        viewModel.startCall(peerName: conv.title, kind: .voice)
                    }
                    iconActionButton("video.fill", help: "Videohovor (adaptivní H.264)") {
                        viewModel.startCall(peerName: conv.title, kind: .video)
                    }
                }
            }
        }
        .padding(.horizontal, theme.spacing.lg)
        .padding(.vertical, theme.spacing.md)
        .background(theme.bgSurface)
    }

    private func iconActionButton(_ systemName: String, help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(theme.textPrimary)
                .frame(width: 32, height: 32)
                .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
        .help(help)
    }

    private var messageTimeline: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: theme.spacing.md) {
                ForEach(viewModel.messages) { message in
                    messageRow(message)
                }
            }
            .padding(theme.spacing.lg)
        }
    }

    private func messageRow(_ message: APMessage) -> some View {
        HStack(alignment: .bottom) {
            if message.isOutgoing { Spacer(minLength: 64) }

            VStack(alignment: message.isOutgoing ? .trailing : .leading, spacing: 6) {
                if !message.isOutgoing {
                    Text(message.senderName)
                        .font(APTypography.caption)
                        .foregroundStyle(theme.textMuted)
                }

                if let attachment = message.attachment {
                    attachmentView(attachment, messageId: message.id)
                }

                if !message.body.isEmpty {
                    HStack(spacing: 6) {
                        if message.isQuickAck {
                            Image(systemName: "checkmark.seal.fill")
                                .font(.system(size: 13))
                        }
                        Text(message.body)
                            .font(APTypography.body)
                    }
                    .foregroundStyle(message.isOutgoing ? theme.bubbleOutText : theme.bubbleInText)
                    .padding(.horizontal, 13)
                    .padding(.vertical, 9)
                    .background(
                        message.isOutgoing ? theme.bubbleOutBg : theme.bubbleInBg,
                        in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                            .strokeBorder(
                                message.isOutgoing ? Color.clear : theme.borderSubtle,
                                lineWidth: 1
                            )
                    )
                }

                HStack(spacing: 5) {
                    Text(message.sentAt, style: .time)
                        .font(APTypography.mono(10.5, weight: .regular))
                    if message.isSignedVerified {
                        Image(systemName: "checkmark.shield")
                            .font(.system(size: 10))
                    }
                }
                .foregroundStyle(theme.textMuted)
            }
            .frame(maxWidth: 460, alignment: message.isOutgoing ? .trailing : .leading)

            if !message.isOutgoing { Spacer(minLength: 64) }
        }
    }

    @ViewBuilder
    private func attachmentView(_ attachment: APAttachment, messageId: String) -> some View {
        if attachment.isBigTransfer {
            let progressValue: Double? = {
                if case .transferring(let p, _) = attachment.status { return p }
                return nil
            }()
            let failureMessage: String? = {
                if case .failed(let reason) = attachment.status { return reason }
                return nil
            }()
            BigTransferCard(
                filename: attachment.filename,
                sizeLabel: attachment.formattedSize,
                etaLabel: attachment.formattedEta,
                isMedia: attachment.kind != .file,
                progress: progressValue,
                isCompleted: attachment.status == .completed,
                failureMessage: failureMessage,
                onAccept: {
                    viewModel.acceptBigTransfer(messageId: messageId)
                }
            )
        } else {
            // Inline native media (<= 8 MB)
            VStack(alignment: .leading, spacing: theme.spacing.sm) {
                ZStack {
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .fill(theme.bgSubtle)
                        .frame(height: 148)
                    VStack(spacing: 6) {
                        Image(systemName: attachment.previewSystemImage)
                            .font(.system(size: 30, weight: .light))
                            .foregroundStyle(theme.accent)
                        Text(attachment.filename)
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textSecondary)
                    }
                }

                HStack {
                    Text("Direct · \(attachment.formattedSize)")
                        .font(APTypography.mono(11, weight: .medium))
                        .foregroundStyle(theme.textSecondary)
                    Spacer()
                    if attachment.exifStripped {
                        StatusPill("EXIF oříznut", tone: .online, systemImage: "eye.slash.fill")
                    }
                }
            }
            .padding(theme.spacing.sm)
            .apCard()
        }
    }

    private var composerBar: some View {
        let action = viewModel.composerAction
        return HStack(spacing: theme.spacing.sm) {
            TextField("Napište E2E zprávu…", text: $viewModel.draftText)
                .textFieldStyle(.plain)
                .font(APTypography.body)
                .foregroundStyle(theme.textPrimary)
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(theme.borderSubtle, lineWidth: 1)
                )
                .onSubmit {
                    viewModel.submitComposer()
                }

            Button {
                viewModel.submitComposer()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: action.systemImage)
                        .font(.system(size: 13.5, weight: .semibold))
                    Text(action.buttonTitle)
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundStyle(action == .send ? .white : theme.textPrimary)
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                .background(
                    action == .send ? theme.accent : theme.bgSubtle,
                    in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                        .strokeBorder(action == .send ? theme.accent : theme.borderStrong, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, theme.spacing.lg)
        .padding(.vertical, theme.spacing.md)
        .background(theme.bgSurface)
    }

    private var emptyState: some View {
        VStack(spacing: theme.spacing.sm) {
            Image(systemName: "lock.shield")
                .font(.system(size: 30, weight: .light))
                .foregroundStyle(theme.textMuted)
            Text("Vyberte konverzaci")
                .font(APTypography.headline)
                .foregroundStyle(theme.textPrimary)
            Text("Veškerá komunikace je E2E šifrovaná a podepsaná protokolem APChat v2.")
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textMuted)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
