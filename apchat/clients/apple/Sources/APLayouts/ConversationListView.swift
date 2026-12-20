import SwiftUI
import APDesignSystem
import APCoreBridge

public struct ConversationListView: View {
    @Environment(\.apTheme) private var theme
    @Bindable private var viewModel: AppViewModel

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider().overlay(theme.borderSubtle)
            filterAndSearchBar
            Divider().overlay(theme.borderSubtle)

            ScrollView {
                LazyVStack(spacing: 2) {
                    if let selfNotes = viewModel.filteredConversations.first(where: { $0.kind == .selfNotes }) {
                        SectionHeader("Vlastní poznámky")
                            .padding(.horizontal, theme.spacing.md)
                            .padding(.top, theme.spacing.sm)
                        conversationRow(selfNotes)
                    }

                    let others = viewModel.filteredConversations.filter { $0.kind != .selfNotes }
                    if !others.isEmpty {
                        SectionHeader("Konverzace")
                            .padding(.horizontal, theme.spacing.md)
                            .padding(.top, theme.spacing.md)
                        ForEach(others) { conv in
                            conversationRow(conv)
                        }
                    }
                }
                .padding(.bottom, theme.spacing.lg)
            }
        }
        .background(theme.bgSurface)
    }

    private var headerBar: some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            HStack(spacing: theme.spacing.sm) {
                gatewayPill
                Spacer()
                presenceSelector
            }
        }
        .padding(theme.spacing.md)
    }

    @ViewBuilder
    private var gatewayPill: some View {
        if viewModel.gatewaySnapshot.gatewayStateCode == .pinMismatchMitm {
            StatusPill("GW · MITM BLOKOVÁNO", tone: .danger, systemImage: "exclamationmark.shield.fill")
        } else if case .mitmPinMismatch = viewModel.diagnosticState {
            StatusPill("GW · MITM BLOKOVÁNO", tone: .danger, systemImage: "exclamationmark.shield.fill")
        } else {
            switch viewModel.gatewayState {
            case .connected(let latencyMs, _):
                StatusPill("GW · \(latencyMs) ms", tone: .online, showDot: true)
            case .failover(let latencyMs, _, _):
                StatusPill("Failover · \(latencyMs) ms", tone: .sleep, showDot: true)
            case .connecting:
                StatusPill("GW · Připojování…", tone: .sleep, showDot: true)
            case .offline:
                StatusPill("GW · Offline", tone: .offline, showDot: true)
            }
        }
    }

    private var presenceSelector: some View {
        HStack(spacing: 2) {
            presenceToggleButton(
                title: "Available",
                icon: "circle.fill",
                state: .available,
                activeColor: theme.statusOnline
            )
            presenceToggleButton(
                title: "Sleep",
                icon: "moon.fill",
                state: .sleep,
                activeColor: theme.statusSleep
            )
        }
        .padding(2)
        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                .strokeBorder(theme.borderSubtle, lineWidth: 1)
        )
    }

    private func presenceToggleButton(
        title: String,
        icon: String,
        state: APPresenceState,
        activeColor: Color
    ) -> some View {
        let isActive = viewModel.myPresence == state
        return Button {
            viewModel.setMyPresence(state)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.system(size: 8.5, weight: .bold))
                    .foregroundStyle(isActive ? activeColor : theme.textMuted)
                Text(title)
                    .font(.system(size: 11.5, weight: isActive ? .semibold : .medium))
                    .foregroundStyle(isActive ? theme.textPrimary : theme.textSecondary)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                isActive ? theme.bgSurface : Color.clear,
                in: RoundedRectangle(cornerRadius: 4, style: .continuous)
            )
        }
        .buttonStyle(.plain)
    }

    private var filterAndSearchBar: some View {
        VStack(spacing: theme.spacing.sm) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12))
                    .foregroundStyle(theme.textMuted)
                TextField("Hledat konverzace…", text: $viewModel.searchText)
                    .textFieldStyle(.plain)
                    .font(APTypography.subheadline)
                    .foregroundStyle(theme.textPrimary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .strokeBorder(theme.borderSubtle, lineWidth: 1)
            )

            HStack(spacing: 4) {
                ForEach(APConversationFilter.allCases) { filter in
                    let active = viewModel.conversationFilter == filter
                    Button {
                        viewModel.conversationFilter = filter
                    } label: {
                        Text(filter.title)
                            .font(.system(size: 12, weight: active ? .semibold : .medium))
                            .foregroundStyle(active ? theme.textPrimary : theme.textSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 5)
                            .background(
                                active ? theme.bgActive : Color.clear,
                                in: RoundedRectangle(cornerRadius: theme.radii.xs, style: .continuous)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(2)
            .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
        }
        .padding(.horizontal, theme.spacing.md)
        .padding(.vertical, theme.spacing.sm)
    }

    private func conversationRow(_ conv: APConversation) -> some View {
        let isSelected = viewModel.selectedConversationId == conv.id
        return Button {
            viewModel.selectConversation(conv.id)
        } label: {
            HStack(spacing: theme.spacing.md) {
                avatarView(for: conv)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(conv.title)
                            .font(APTypography.headline)
                            .foregroundStyle(theme.textPrimary)
                            .lineLimit(1)

                        if case .group(let count) = conv.kind {
                            Text("\(count)")
                                .font(APTypography.mono(10.5, weight: .semibold))
                                .foregroundStyle(theme.textMuted)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(theme.bgSubtle, in: Capsule())
                        }

                        Spacer(minLength: 4)

                        Text(conv.lastActivity, style: .time)
                            .font(APTypography.mono(11, weight: .regular))
                            .foregroundStyle(theme.textMuted)
                    }

                    HStack(spacing: 6) {
                        Text(conv.lastMessagePreview)
                            .font(APTypography.subheadline)
                            .foregroundStyle(theme.textSecondary)
                            .lineLimit(1)

                        Spacer(minLength: 4)

                        if conv.unreadCount > 0 {
                            Text("\(conv.unreadCount)")
                                .font(APTypography.mono(10.5, weight: .bold))
                                .foregroundStyle(theme.bubbleOutText)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(theme.accent, in: Capsule())
                        }
                    }
                }
            }
            .padding(.horizontal, theme.spacing.md)
            .padding(.vertical, 10)
            .background(
                isSelected ? theme.bgActive : Color.clear,
                in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
            )
            .padding(.horizontal, 6)
        }
        .buttonStyle(.plain)
    }

    private func avatarView(for conv: APConversation) -> some View {
        ZStack(alignment: .bottomTrailing) {
            ZStack {
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .fill(conv.kind == .selfNotes ? theme.accentSoft : theme.bgSubtle)
                    .frame(width: 38, height: 38)
                    .overlay(
                        RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                            .strokeBorder(
                                conv.kind == .selfNotes ? theme.accentBorder : theme.borderSubtle,
                                lineWidth: 1
                            )
                    )

                switch conv.kind {
                case .selfNotes:
                    Image(systemName: "note.text")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(theme.accent)
                case .group:
                    Image(systemName: "person.3.fill")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(theme.textSecondary)
                case .direct:
                    Text(String(conv.title.prefix(1)).uppercased())
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(theme.textPrimary)
                }
            }

            if case .direct = conv.kind {
                PresenceBadge(conv.presence.displayKind, compact: true)
                    .padding(2)
                    .background(theme.bgSurface, in: Circle())
                    .offset(x: 3, y: 3)
            }
        }
    }
}

public extension APPresenceState {
    var displayKind: PresenceDisplayKind {
        switch self {
        case .available: return .online
        case .sleep: return .sleep
        case .unavailable: return .unavailable
        }
    }
}
