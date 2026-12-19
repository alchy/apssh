import SwiftUI
import APDesignSystem
import APCoreBridge
import APTotpContract

/// Adaptive root view for macOS / iPad (`NavigationSplitView`) and iOS compact (`TabView`).
/// Enforces Variant 2 default Dark Mode (`colorScheme = .dark`) with optional Light switch in Settings,
/// and guarantees immediate TOTP enclave locking on tab change or app backgrounding.
public struct APChatRootView: View {
    @Environment(\.scenePhase) private var scenePhase
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    @Bindable private var viewModel: AppViewModel
    @Bindable private var totpViewModel: TotpVaultViewModel

    public init(viewModel: AppViewModel, totpViewModel: TotpVaultViewModel) {
        self.viewModel = viewModel
        self.totpViewModel = totpViewModel
    }

    private var theme: APTheme {
        APTheme.forScheme(viewModel.colorScheme)
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                globalVisibilityBar
                Divider().overlay(theme.borderSubtle)
                adaptiveLayout
            }

            if let activeCall = viewModel.activeCall {
                CallOverlayView(
                    call: activeCall,
                    onToggleMusicMode: { viewModel.toggleMusicMode() },
                    onToggleMute: { viewModel.toggleMute() },
                    onToggleCamera: { viewModel.toggleCamera() },
                    onEndCall: { viewModel.endCall() }
                )
                .padding(theme.spacing.lg)
                .frame(maxWidth: 680)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .environment(\.apTheme, theme)
        .preferredColorScheme(viewModel.colorScheme)
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                totpViewModel.lockImmediately()
            }
        }
    }

    // MARK: - Global Clickable Visibility Bar (Top of All Pages)

    private var globalVisibilityBar: some View {
        let isInvisible = viewModel.myPresence == .unavailable
        let isSleep = viewModel.myPresence == .sleep
        let barTintBg: Color = isInvisible
            ? theme.statusOfflineBg
            : (isSleep ? theme.statusSleepBg : theme.statusOnlineBg)
        let barTintFg: Color = isInvisible
            ? theme.statusOffline
            : (isSleep ? theme.statusSleep : theme.statusOnline)
        let barTintBorder: Color = isInvisible
            ? theme.statusOfflineBorder
            : (isSleep ? theme.statusSleepBorder : theme.statusOnlineBorder)

        return HStack(spacing: theme.spacing.sm) {
            Button {
                viewModel.toggleGlobalVisibility()
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: isInvisible ? "eye.slash.fill" : "eye.fill")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(isInvisible ? theme.statusOffline : theme.statusOnline)
                    Text(isInvisible ? "Neviditelný" : "Viditelný")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(isInvisible ? theme.textSecondary : theme.statusOnline)
                    Text("·")
                        .foregroundStyle(theme.textMuted)
                    Text(isInvisible
                         ? "Jste skrytí pro všechny kontakty (kliknutím přepnete)"
                         : (isSleep ? "Režim Sleep · zprávy se doručují tiše" : "Online · povolené kontakty vidí vaši přítomnost"))
                        .font(APTypography.caption)
                        .foregroundStyle(theme.textSecondary)
                        .lineLimit(1)
                    Spacer(minLength: 8)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Button {
                viewModel.toggleSleepMode()
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "moon.fill")
                        .font(.system(size: 11, weight: .semibold))
                    Text("Sleep")
                        .font(.system(size: 11.5, weight: isSleep ? .semibold : .medium))
                }
                .foregroundStyle(isSleep ? theme.statusSleep : theme.textSecondary)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(
                    isSleep ? theme.statusSleepBg : theme.bgSubtle,
                    in: Capsule()
                )
                .overlay(
                    Capsule()
                        .strokeBorder(isSleep ? theme.statusSleepBorder : theme.borderSubtle, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .help("Přepnout režim Sleep (zprávy se doručují, nesledujete zařízení)")
        }
        .padding(.horizontal, theme.spacing.md)
        .padding(.vertical, 6)
        .background(barTintBg)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(barTintBorder.opacity(0.6))
                .frame(height: 1)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Globální viditelnost: \(barTintFg == theme.statusOnline ? "Viditelný" : (isSleep ? "Sleep" : "Neviditelný"))")
    }

    @ViewBuilder
    private var adaptiveLayout: some View {
        #if os(iOS)
        if horizontalSizeClass == .compact {
            compactTabLayout
        } else {
            splitViewLayout
        }
        #else
        splitViewLayout
        #endif
    }

    // MARK: - macOS & iPad NavigationSplitView

    private var splitViewLayout: some View {
        NavigationSplitView {
            VStack(spacing: 0) {
                brandHeader
                Divider().overlay(theme.borderSubtle)
                navRail
                Divider().overlay(theme.borderSubtle)

                if viewModel.selectedTab == .chats {
                    ConversationListView(viewModel: viewModel)
                } else {
                    sidebarContextCard
                }
            }
            .background(theme.bgSurface)
            .navigationSplitViewColumnWidth(min: 275, ideal: 305, max: 350)
        } detail: {
            detailContent
        }
        .background(theme.bgCanvas)
    }

    // MARK: - iOS Compact TabView

    private var compactTabLayout: some View {
        TabView(selection: Binding(
            get: { viewModel.selectedTab },
            set: { viewModel.selectTab($0) }
        )) {
            ContactsView(viewModel: viewModel)
                .tabItem { Label(APAppTab.contacts.title, systemImage: APAppTab.contacts.systemImage) }
                .tag(APAppTab.contacts)

            NavigationStack {
                ConversationListView(viewModel: viewModel)
                    .navigationDestination(isPresented: Binding(
                        get: { viewModel.selectedConversationId != nil },
                        set: { if !$0 { viewModel.selectedConversationId = nil } }
                    )) {
                        ConversationDetailView(viewModel: viewModel)
                    }
            }
            .tabItem { Label(APAppTab.chats.title, systemImage: APAppTab.chats.systemImage) }
            .tag(APAppTab.chats)

            settingsView
                .tabItem { Label(APAppTab.settings.title, systemImage: APAppTab.settings.systemImage) }
                .tag(APAppTab.settings)

            TotpVaultView(viewModel: totpViewModel)
                .tabItem { Label(APAppTab.totp.title, systemImage: APAppTab.totp.systemImage) }
                .tag(APAppTab.totp)
        }
        .tint(theme.accent)
    }

    // MARK: - Sidebar Brand & Section Rail

    private var brandHeader: some View {
        HStack(spacing: theme.spacing.sm) {
            ZStack {
                RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    .fill(theme.accent)
                    .frame(width: 26, height: 26)
                Text("AP")
                    .font(.system(size: 11, weight: .heavy, design: .rounded))
                    .foregroundStyle(theme.textInverse)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text("APChat")
                    .font(APTypography.headline)
                    .foregroundStyle(theme.textPrimary)
                Text("Nordic Studio · v2")
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(theme.textMuted)
            }
            Spacer()
            StatusPill("E2E", tone: .accent)
        }
        .padding(.horizontal, theme.spacing.md)
        .padding(.vertical, theme.spacing.sm)
    }

    private var navRail: some View {
        HStack(spacing: 4) {
            ForEach(APAppTab.allCases) { tab in
                let isSelected = viewModel.selectedTab == tab
                Button {
                    viewModel.selectTab(tab)
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: tab.systemImage)
                            .font(.system(size: 13, weight: .semibold))
                        Text(tab.title)
                            .font(.system(size: 10.5, weight: isSelected ? .semibold : .medium))
                    }
                    .foregroundStyle(isSelected ? theme.accent : theme.textSecondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 7)
                    .background(
                        isSelected ? theme.accentSoft : Color.clear,
                        in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                    )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, theme.spacing.sm)
        .padding(.vertical, 6)
    }

    private var sidebarContextCard: some View {
        VStack(alignment: .leading, spacing: theme.spacing.sm) {
            SectionHeader(viewModel.selectedTab.title)
            Text(sidebarHintText)
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textSecondary)
            Spacer()
        }
        .padding(theme.spacing.md)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private var sidebarHintText: String {
        switch viewModel.selectedTab {
        case .chats:
            return ""
        case .contacts:
            return "100 % lokální šifrovaný adresář v apchat.store. Relay nezná jména, vlastní atributy ani soukromí kontaktů."
        case .totp:
            return "TOTP trezor běží v oddělené enklávě bez přístupu k síti. Jakmile přepnete jinam, okamžitě se zamkne."
        case .settings:
            return "Nastavení vzhledu (výchozí tmavý režim Varianty 2), brány a diagnostiky jádra apchat_core."
        }
    }

    // MARK: - Detail Content

    @ViewBuilder
    private var detailContent: some View {
        switch viewModel.selectedTab {
        case .chats:
            ConversationDetailView(viewModel: viewModel)
        case .contacts:
            ContactsView(viewModel: viewModel)
        case .totp:
            TotpVaultView(viewModel: totpViewModel)
        case .settings:
            settingsView
        }
    }

    // MARK: - Settings Screen (Theme Switch + Architecture Diagnostics)

    private var settingsView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                Text("Nastavení")
                    .font(APTypography.title)
                    .foregroundStyle(theme.textPrimary)

                VStack(alignment: .leading, spacing: theme.spacing.md) {
                    SectionHeader("Vzhled · Varianta 2 (Nordic Minimal Studio)")

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Barevný režim")
                                .font(APTypography.headline)
                                .foregroundStyle(theme.textPrimary)
                            Text("Výchozí tmavý grafit (#121316) nebo tlumený světlý kámen (max #EEEEEE).")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        }
                        Spacer()
                        HStack(spacing: 4) {
                            appearanceButton("Tmavý (výchozí)", scheme: .dark, icon: "moon.stars.fill")
                            appearanceButton("Světlý", scheme: .light, icon: "sun.max.fill")
                        }
                        .padding(3)
                        .background(theme.bgSubtle, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                    }
                }
                .padding(theme.spacing.md)
                .apCard()

                VStack(alignment: .leading, spacing: theme.spacing.md) {
                    SectionHeader("Notifikace, Audio & Soukromí zamčené obrazovky")

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Zobrazení na zamčené obrazovce")
                                .font(APTypography.headline)
                                .foregroundStyle(theme.textPrimary)
                            Text("Výchozí režim skrývá text zprávy a zobrazuje jen odesílatele.")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        }
                        Spacer()
                        Picker(
                            "Soukromí",
                            selection: Binding(
                                get: { viewModel.notificationPreferences.lockScreenPrivacy },
                                set: { viewModel.setLockScreenPrivacy($0) }
                            )
                        ) {
                            ForEach(APLockScreenPrivacy.allCases) { option in
                                Text(option.title).tag(option)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 230)
                    }

                    Divider().overlay(theme.borderSubtle)

                    ForEach(APNotificationCategory.allCases) { category in
                        HStack(spacing: theme.spacing.sm) {
                            Image(systemName: category.systemImage)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(theme.accent)
                                .frame(width: 20)
                            Text(category.title)
                                .font(APTypography.subheadline)
                                .foregroundStyle(theme.textPrimary)
                            Spacer()
                            Picker(
                                category.title,
                                selection: Binding(
                                    get: { viewModel.notificationPreferences.sound(for: category) },
                                    set: { viewModel.setNotificationSound($0, for: category) }
                                )
                            ) {
                                ForEach(APNotificationSound.allCases) { sound in
                                    Text(sound.title).tag(sound)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 230)
                        }
                    }
                }
                .padding(theme.spacing.md)
                .apCard()

                VStack(alignment: .leading, spacing: theme.spacing.sm) {
                    SectionHeader("Architektura & Bezpečnost jádra")
                    diagRow("Protokol", "APChat v2 (CBOR + ECDSA P-256 obálky)")
                    diagRow("Událostní smyčka", "apchat_set_wake_callback · 0 % polling")
                    diagRow("TOTP Enkláva", "Izolovaný port (TotpXPC / Secure Enclave)")
                    diagRow("Big Transfer práh", "> 8 MB (token-bucket rate limit + ETA)")
                }
                .padding(theme.spacing.md)
                .apCard()
            }
            .padding(theme.spacing.xl)
            .frame(maxWidth: 720, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(theme.bgCanvas)
    }

    private func appearanceButton(_ title: String, scheme: ColorScheme, icon: String) -> some View {
        let active = viewModel.colorScheme == scheme
        return Button {
            viewModel.colorScheme = scheme
        } label: {
            Label(title, systemImage: icon)
                .font(.system(size: 12, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? theme.textInverse : theme.textSecondary)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(
                    active ? theme.accent : Color.clear,
                    in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                )
        }
        .buttonStyle(.plain)
    }

    private func diagRow(_ key: String, _ value: String) -> some View {
        HStack {
            Text(key)
                .font(APTypography.subheadline)
                .foregroundStyle(theme.textMuted)
                .frame(width: 160, alignment: .leading)
            Text(value)
                .font(APTypography.mono(12, weight: .medium))
                .foregroundStyle(theme.textPrimary)
            Spacer()
        }
        .padding(.vertical, 2)
    }
}
