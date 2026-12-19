import SwiftUI
import APDesignSystem
import APCoreBridge

public struct ConversationDetailView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var viewModel: AppViewModel
    @State private var isShowingReminderSheet: Bool = false
    @State private var reminderFireAt: Date = Date().addingTimeInterval(3600)
    @State private var reminderText: String = ""
    @State private var reminderRepeatMask: UInt8 = 0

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
                } else if conversation.kind == .selfNotes {
                    selfNotesOverview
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
        .sheet(isPresented: $isShowingReminderSheet) {
            ReminderComposerSheet(
                fireAt: $reminderFireAt,
                text: $reminderText,
                repeatWeekdaysMask: $reminderRepeatMask,
                onSend: {
                    viewModel.sendReminder(
                        fireAt: reminderFireAt,
                        text: reminderText,
                        repeatWeekdaysMask: reminderRepeatMask
                    )
                    reminderText = ""
                    reminderRepeatMask = 0
                    isShowingReminderSheet = false
                },
                onCancel: {
                    isShowingReminderSheet = false
                }
            )
            .environment(\.apTheme, theme)
            .preferredColorScheme(viewModel.colorScheme)
        }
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
                    .foregroundStyle(viewModel.isShowingScratchpad ? theme.bubbleOutText : theme.textPrimary)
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
                    iconActionButton("alarm.fill", help: "Časová připomínka / Budík (⏰)") {
                        reminderFireAt = Date().addingTimeInterval(3600)
                        reminderText = ""
                        isShowingReminderSheet = true
                    }
                    iconActionButton("phone.fill", help: "Hlasový hovor (P2P)") {
                        viewModel.startCall(peerName: conv.title, kind: .voice)
                    }
                    iconActionButton("video.fill", help: "Videohovor (adaptivní H.264)") {
                        viewModel.startCall(peerName: conv.title, kind: .video)
                    }
                } else {
                    iconActionButton("alarm.fill", help: "Časová připomínka / Budík (⏰)") {
                        reminderFireAt = Date().addingTimeInterval(3600)
                        reminderText = ""
                        isShowingReminderSheet = true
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

    private var selfNotesOverview: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: theme.spacing.lg) {
                    SectionHeader("Vlastní budíky (\(viewModel.selfReminders.count))")

                    if viewModel.selfReminders.isEmpty {
                        Text("Žádné aktivní vlastní budíky. Přidejte nový tlačítkem + Nový budík níže.")
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textMuted)
                            .padding(theme.spacing.md)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .apCard(subtle: true)
                    } else {
                        ForEach(viewModel.selfReminders) { alarm in
                            ReminderCard(
                                senderName: "Vlastní budík",
                                fireAt: alarm.fireAt,
                                text: alarm.text,
                                state: alarm.state.displayState,
                                repeatWeekdaysMask: alarm.repeatWeekdaysMask,
                                onAccept: { viewModel.acceptReminder(alarm.id, conversationId: "conv-self") },
                                onDecline: { viewModel.declineReminder(alarm.id, conversationId: "conv-self") },
                                onAcknowledge: { viewModel.acknowledgeReminder(alarm.id, conversationId: "conv-self") },
                                onSnooze: { viewModel.snooze(reminderId: alarm.id, byMinutes: 5, conversationId: "conv-self") }
                            )
                        }
                    }

                    SectionHeader("Poznámky · Píšu sám sobě")

                    ForEach(viewModel.messages) { message in
                        messageRow(message)
                    }
                }
                .padding(theme.spacing.lg)
            }

            // Bottom thumb-zone dock: unhighlighted "+ Nový budík" directly above highlighted "+ Nová poznámka"
            APBottomActionDock(
                primary: APBottomDockAction(title: "+ Nová poznámka", systemImage: "square.and.pencil") {
                    viewModel.createScratchpad(title: "Poznámka")
                    viewModel.isShowingScratchpad = true
                },
                secondary: APBottomDockAction(title: "⏰ + Nový budík", systemImage: "alarm") {
                    reminderFireAt = Date().addingTimeInterval(3600)
                    reminderText = ""
                    reminderRepeatMask = 0
                    isShowingReminderSheet = true
                },
                layout: .stack2
            )
        }
    }

    private var messageTimeline: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: theme.spacing.md) {
                ForEach(viewModel.messages) { message in
                    messageRow(message)
                }

                if !viewModel.reminders.isEmpty {
                    SectionHeader("Časové připomínky & Budíky")
                        .padding(.top, theme.spacing.sm)
                    ForEach(viewModel.reminders) { reminder in
                        HStack {
                            if reminder.isOutgoing { Spacer(minLength: 64) }
                            ReminderCard(
                                senderName: reminder.senderName,
                                fireAt: reminder.fireAt,
                                text: reminder.text,
                                state: reminder.state.displayState,
                                repeatWeekdaysMask: reminder.repeatWeekdaysMask,
                                onAccept: { viewModel.acceptReminder(reminder.id) },
                                onDecline: { viewModel.declineReminder(reminder.id) },
                                onAcknowledge: { viewModel.acknowledgeReminder(reminder.id) },
                                onSnooze: { viewModel.snooze(reminderId: reminder.id, byMinutes: 5) }
                            )
                            .frame(maxWidth: 460)
                            if !reminder.isOutgoing { Spacer(minLength: 64) }
                        }
                    }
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
            Button {
                reminderFireAt = Date().addingTimeInterval(3600)
                reminderText = ""
                isShowingReminderSheet = true
            } label: {
                Text("⏰")
                    .font(.system(size: 16))
                    .frame(width: 34, height: 34)
                    .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .help("Vytvořit časovou připomínku / budík")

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
                .foregroundStyle(action == .send ? theme.bubbleOutText : theme.textPrimary)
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

private extension APReminderState {
    var displayState: ReminderDisplayState {
        switch self {
        case .pending: return .pending
        case .accepted: return .accepted
        case .declined: return .declined
        case .ringing: return .ringing
        case .acknowledged: return .acknowledged
        }
    }
}

private struct ReminderComposerSheet: View {
    @Environment(\.apTheme) private var theme
    @Binding var fireAt: Date
    @Binding var text: String
    @Binding var repeatWeekdaysMask: UInt8
    let onSend: () -> Void
    let onCancel: () -> Void

    private let weekdayLabels = ["Po", "Út", "St", "Čt", "Pá", "So", "Ne"]

    var body: some View {
        let canSend = !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let isRepeating = (repeatWeekdaysMask & 0x7F) != 0

        VStack(alignment: .leading, spacing: theme.spacing.lg) {
            HStack(spacing: theme.spacing.sm) {
                Image(systemName: "alarm.fill")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(theme.accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Nová časová připomínka / budík")
                        .font(APTypography.title)
                        .foregroundStyle(theme.textPrimary)
                    Text("Jednorázový nebo opakovaný budík (Po–Ne) s možností odložení +5 min.")
                        .font(APTypography.caption)
                        .foregroundStyle(theme.textMuted)
                }
            }

            DatePicker(
                "Datum a čas budíku",
                selection: $fireAt,
                displayedComponents: [.date, .hourAndMinute]
            )
            .font(APTypography.subheadline)
            .foregroundStyle(theme.textPrimary)

            // Jen jednou vs. Opakovaně (Po-Ne)
            VStack(alignment: .leading, spacing: theme.spacing.sm) {
                HStack(spacing: theme.spacing.sm) {
                    Button {
                        repeatWeekdaysMask = 0
                    } label: {
                        Text("Jen jednou")
                            .font(.system(size: 12.5, weight: !isRepeating ? .semibold : .medium))
                            .foregroundStyle(!isRepeating ? theme.bubbleOutText : theme.textSecondary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(!isRepeating ? theme.accent : theme.bgSubtle, in: Capsule())
                    }
                    .buttonStyle(.plain)

                    Button {
                        if repeatWeekdaysMask == 0 {
                            repeatWeekdaysMask = 0b0011111 // Po-Pá default
                        }
                    } label: {
                        Text("Opakovaně")
                            .font(.system(size: 12.5, weight: isRepeating ? .semibold : .medium))
                            .foregroundStyle(isRepeating ? theme.bubbleOutText : theme.textSecondary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(isRepeating ? theme.accent : theme.bgSubtle, in: Capsule())
                    }
                    .buttonStyle(.plain)
                }

                HStack(spacing: 6) {
                    ForEach(0..<7, id: \.self) { idx in
                        let bit = UInt8(1 << idx)
                        let selected = (repeatWeekdaysMask & bit) != 0
                        Button {
                            repeatWeekdaysMask ^= bit
                        } label: {
                            Text(weekdayLabels[idx])
                                .font(.system(size: 12, weight: selected ? .semibold : .medium))
                                .foregroundStyle(selected ? theme.bubbleOutText : theme.textSecondary)
                                .frame(width: 38, height: 38)
                                .background(selected ? theme.accent : theme.bgSubtle, in: Circle())
                                .overlay(
                                    Circle()
                                        .strokeBorder(selected ? theme.accent : theme.borderSubtle, lineWidth: 1)
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Text připomínky")
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)
                TextField("Např. Zvuková zkouška v sále…", text: $text)
                    .textFieldStyle(.plain)
                    .font(APTypography.body)
                    .foregroundStyle(theme.textPrimary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(theme.borderSubtle, lineWidth: 1)
                    )
            }

            HStack {
                Button("Zrušit", action: onCancel)
                    .buttonStyle(.plain)
                    .foregroundStyle(theme.textSecondary)
                Spacer()
                Button("Uložit / Odeslat budík", action: onSend)
                    .buttonStyle(.plain)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(
                        canSend ? theme.accent : theme.borderStrong,
                        in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    )
                    .disabled(!canSend)
            }
        }
        .padding(theme.spacing.xl)
        .frame(minWidth: 420)
        .background(theme.bgSurface)
    }
}
