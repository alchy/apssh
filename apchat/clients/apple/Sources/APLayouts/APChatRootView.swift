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
    @State private var isShowingAlarmSheet: Bool = false
    @State private var wizardModel: APDeviceRegistrationWizardModel?
    @State private var migrationModel: APZeroBrickMigrationModel?
    @State private var backupFilePath: String = ""
    @State private var backupPassphrase: String = ""

    public init(viewModel: AppViewModel, totpViewModel: TotpVaultViewModel) {
        self.viewModel = viewModel
        self.totpViewModel = totpViewModel
    }

    private var activePalette: APColorPalette {
        APColorPalette(rawValue: viewModel.paletteId) ?? .terracotta
    }

    private var activeWallpaper: APWallpaperKind {
        switch viewModel.wallpaperId {
        case "grid": return .grid
        case "none": return .none
        default: return .outline
        }
    }

    private var theme: APTheme {
        APTheme.forScheme(
            viewModel.colorScheme,
            palette: activePalette,
            surfaceAlpha: viewModel.surfaceAlpha
        )
    }

    private var liveSectionTitle: String {
        if viewModel.selectedTab == .chats,
           let conv = viewModel.selectedConversation,
           conv.kind == .selfNotes {
            return "PÍŠU SÁM SOBĚ"
        }
        return viewModel.selectedTab.title.uppercased()
    }

    private var activeAlarmSummary: APAlarmBadgeSummary? {
        guard let alarm = viewModel.nextActiveAlarm else { return nil }
        return APAlarmBadgeSummary(
            id: alarm.id,
            fireAt: alarm.fireAt,
            title: alarm.text,
            isRinging: alarm.state == .ringing
        )
    }

    public var body: some View {
        ZStack {
            APWallpaperLayer(kind: activeWallpaper) {
                if !viewModel.isRegistered {
                    firstRunOnboardingView
                } else {
                    ZStack(alignment: .bottom) {
                        VStack(spacing: 0) {
                            APGlobalVisibilityBar(
                                isInvisible: viewModel.isInvisible,
                                isSleep: viewModel.isSleep,
                                nextActiveAlarm: activeAlarmSummary,
                                sectionTitle: liveSectionTitle,
                                onToggleInvisible: { viewModel.toggleGlobalVisibility() },
                                onOpenAlarm: { isShowingAlarmSheet = true },
                                onToggleSleep: { viewModel.toggleSleepMode() }
                            )
                            Divider().overlay(theme.borderSubtle)
                            if let diag = viewModel.diagnosticState {
                                APDiagnosticBannerView(
                                    state: diag,
                                    lockoutRemainingSeconds: { now in
                                        viewModel.diagnosticLockoutRemainingSeconds(at: now)
                                    },
                                    onRetry: {
                                        viewModel.onNetworkChanged()
                                        viewModel.syncDiagnosticsFromCore()
                                    },
                                    onOpenRelayConfig: {
                                        wizardModel = APDeviceRegistrationWizardModel(realm: "apchat")
                                    },
                                    onDismiss: {
                                        _ = viewModel.dismissDiagnosticBanner()
                                    }
                                )
                            }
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
                }
            }

            #if os(iOS)
            if scenePhase != .active {
                APPrivacyOverlayView()
                    .transition(.opacity)
            }
            #endif
        }
        .environment(\.apTheme, theme)
        .preferredColorScheme(viewModel.colorScheme)
        .onChange(of: viewModel.selectedTab) { oldTab, newTab in
            if oldTab == .totp && newTab != .totp {
                totpViewModel.lockImmediately()
            }
        }
        .onChange(of: scenePhase) { oldPhase, newPhase in
            switch newPhase {
            case .active:
                if oldPhase != .active {
                    viewModel.onForeground()
                }
            case .inactive:
                totpViewModel.lockImmediately()
            case .background:
                totpViewModel.lockImmediately()
                viewModel.onBackground()
            @unknown default:
                totpViewModel.lockImmediately()
            }
        }
        .sheet(isPresented: $isShowingAlarmSheet) {
            alarmQuickActionSheet
                .environment(\.apTheme, theme)
                .preferredColorScheme(viewModel.colorScheme)
        }
        .sheet(isPresented: Binding(
            get: { migrationModel != nil },
            set: { if !$0 { migrationModel = nil } }
        )) {
            if let mModel = migrationModel {
                ZeroBrickMigrationWizardView(
                    model: mModel,
                    viewModel: viewModel,
                    totpEnclave: totpViewModel.enclavePort,
                    onClose: {
                        migrationModel = nil
                    }
                )
                .environment(\.apTheme, theme)
                .preferredColorScheme(viewModel.colorScheme)
            }
        }
        .sheet(isPresented: Binding(
            get: { wizardModel != nil },
            set: { if !$0 { wizardModel = nil } }
        )) {
            if let model = wizardModel {
                APDeviceRegistrationWizardView(
                    model: model,
                    totpEnclave: totpViewModel.enclavePort,
                    corePort: viewModel.corePort,
                    onComplete: { deviceId in
                        let result = APDeviceRegistrationResult(
                            mode: model.registrationMode,
                            deviceIdSha256: deviceId,
                            deviceName: model.deviceName,
                            primaryRelayAddress: model.primaryRelayAddress,
                            primaryServiceKeyX25519: model.primaryServiceKeyX25519,
                            secondaryRelayAddress: model.secondaryRelayAddress.isEmpty ? nil : model.secondaryRelayAddress,
                            secondaryServiceKeyX25519: model.secondaryServiceKeyX25519.isEmpty ? nil : model.secondaryServiceKeyX25519,
                            accountIdentifier: model.accountIdentifier,
                            isHardwareBackedKey: model.isHardwareBackedKey
                        )
                        viewModel.completeRegistration(result)
                        wizardModel = nil
                    },
                    onCancel: {
                        wizardModel = nil
                    }
                )
                .environment(\.apTheme, theme)
                .preferredColorScheme(viewModel.colorScheme)
            }
        }
    }

    @ViewBuilder
    private var firstRunOnboardingView: some View {
        VStack(spacing: theme.spacing.lg) {
            ZStack {
                RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                    .fill(theme.accent)
                    .frame(width: 60, height: 60)
                Text("AP")
                    .font(.system(size: 24, weight: .heavy, design: .rounded))
                    .foregroundStyle(theme.textInverse)
            }

            VStack(spacing: theme.spacing.xs) {
                Text("APChat")
                    .font(APTypography.title)
                    .foregroundStyle(theme.textPrimary)
                Text("End-to-end šifrovaná komunikace s hardwarovým klíčem ECDSA P-256, nezávislými X25519 relay piny a fyzicky oddělenou TOTP enklávou.")
                    .font(APTypography.subheadline)
                    .foregroundStyle(theme.textSecondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Button {
                wizardModel = APDeviceRegistrationWizardModel(realm: "apchat")
            } label: {
                Text("Spustit registraci zařízení")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .frame(maxWidth: .infinity, minHeight: 46)
                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
            }
            .buttonStyle(.plain)
            .padding(.top, theme.spacing.xs)
        }
        .padding(theme.spacing.xl)
        .frame(maxWidth: 420)
        .background(
            theme.bgSurface.opacity(theme.surfaceAlpha),
            in: RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                .strokeBorder(theme.borderStrong, lineWidth: 1)
        )
        .padding(theme.spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private var alarmQuickActionSheet: some View {
        if let alarm = viewModel.nextActiveAlarm {
            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                HStack {
                    Text(alarm.state == .ringing ? "⏰ Vyzvánějící budík" : "⏰ Nejbližší budík")
                        .font(APTypography.title)
                        .foregroundStyle(alarm.state == .ringing ? theme.statusDanger : theme.textPrimary)
                    Spacer()
                    Text(alarm.fireAt, format: .dateTime.hour().minute())
                        .font(APTypography.mono(18, weight: .bold))
                        .foregroundStyle(theme.accent)
                }

                Text(alarm.text)
                    .font(APTypography.body)
                    .foregroundStyle(theme.textPrimary)

                HStack(spacing: theme.spacing.sm) {
                    Button("Zrušit budík") {
                        viewModel.declineReminder(alarm.id)
                        isShowingAlarmSheet = false
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(theme.statusDanger)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))

                    Button("Odložit +5 min") {
                        viewModel.snooze(reminderId: alarm.id, byMinutes: 5)
                        isShowingAlarmSheet = false
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(theme.statusSleep)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 44)
                    .background(theme.statusSleepBg, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))

                    Spacer()

                    Button("Mám to ✓") {
                        viewModel.acknowledgeReminder(alarm.id)
                        isShowingAlarmSheet = false
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(theme.bubbleOutText)
                    .padding(.horizontal, 16)
                    .frame(minHeight: 44)
                    .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                }
            }
            .padding(theme.spacing.xl)
            .frame(minWidth: 420)
            .background(theme.bgSurface)
        } else {
            VStack(spacing: theme.spacing.md) {
                Text("Žádný aktivní budík")
                    .font(APTypography.headline)
                    .foregroundStyle(theme.textPrimary)
                Button("Zavřít") { isShowingAlarmSheet = false }
                    .buttonStyle(.plain)
                    .foregroundStyle(theme.accent)
            }
            .padding(theme.spacing.xl)
            .background(theme.bgSurface)
        }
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
                            Text("Výchozí tmavý grafit (#121316) nebo tlumený světlý kámen (max #EEEEEE, 0 #FFFFFF).")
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

                    Divider().overlay(theme.borderSubtle)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Barevná paleta (4 klidné palety)")
                            .font(APTypography.headline)
                            .foregroundStyle(theme.textPrimary)
                        HStack(spacing: 6) {
                            ForEach(APColorPalette.allCases) { pal in
                                let active = activePalette == pal
                                Button {
                                    viewModel.paletteId = pal.rawValue
                                } label: {
                                    Text(pal.title)
                                        .font(.system(size: 12, weight: active ? .semibold : .medium))
                                        .foregroundStyle(active ? theme.bubbleOutText : theme.textSecondary)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 7)
                                        .background(
                                            active ? theme.accent : theme.bgSubtle,
                                            in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                        )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    Divider().overlay(theme.borderSubtle)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Tapeta pozadí (APWallpaperLayer)")
                            .font(APTypography.headline)
                            .foregroundStyle(theme.textPrimary)
                        HStack(spacing: 6) {
                            wallpaperButton("Obrys", id: "outline", icon: "squareshape.split.2x2")
                            wallpaperButton("Mřížka", id: "grid", icon: "grid")
                            wallpaperButton("Žádná", id: "none", icon: "rectangle.slash")
                        }
                    }

                    Divider().overlay(theme.borderSubtle)

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Průsvitnost povrchů nad tapetou (\(Int(theme.surfaceAlpha * 100)) %)")
                                .font(APTypography.headline)
                                .foregroundStyle(theme.textPrimary)
                            Text("Dark 72–100 %, Light 80–100 %.")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        }
                        Spacer()
                        Slider(
                            value: $viewModel.surfaceAlpha,
                            in: viewModel.colorScheme == .dark ? APTheme.darkSurfaceAlphaRange : APTheme.lightSurfaceAlphaRange
                        )
                        .frame(width: 180)
                        .tint(theme.accent)
                    }
                }
                .padding(theme.spacing.md)
                .apCard()

                VStack(alignment: .leading, spacing: theme.spacing.md) {
                    SectionHeader("Registrace & Moje zařízení (realm apchat)")
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Průvodce registrací zařízení")
                                .font(APTypography.headline)
                                .foregroundStyle(theme.textPrimary)
                            Text("4krokový průvodce: nezávislé X25519 relay piny, TOTP enkláva, ECDSA P-256.")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        }
                        Spacer()
                        Button {
                            wizardModel = APDeviceRegistrationWizardModel(realm: "apchat")
                        } label: {
                            Label("Spustit průvodce", systemImage: "person.badge.key.fill")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(theme.bubbleOutText)
                                .padding(.horizontal, 12)
                                .frame(minHeight: 44)
                                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        }
                        .buttonStyle(.plain)
                    }

                    Divider().overlay(theme.borderSubtle)

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Zero-Brick migrace A → B (5 kroků)")
                                .font(APTypography.headline)
                                .foregroundStyle(theme.textPrimary)
                            Text("Export .aptotp / multi-QR, povinné porovnání 1. 6místného TOTP kódu před wipeDevice().")
                                .font(APTypography.caption)
                                .foregroundStyle(theme.textMuted)
                        }
                        Spacer()
                        Button {
                            migrationModel = APZeroBrickMigrationModel()
                        } label: {
                            Label("Spustit migraci A → B", systemImage: "arrow.left.arrow.right.circle.fill")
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

                VStack(alignment: .leading, spacing: theme.spacing.md) {
                    SectionHeader("Stav 6stavové brány, R2 schvalování & Šifrovaná záloha")

                    diagRow("Stav brány", viewModel.gatewaySnapshot.gatewayStateCode.rawValue)
                    diagRow("Primární relay", viewModel.gatewaySnapshot.relay.isEmpty ? "—" : viewModel.gatewaySnapshot.relay)
                    if !viewModel.gatewaySnapshot.safetyCodeHex.isEmpty {
                        SectionHeader("Kód bezpečnosti účtu (plných 64-hex)")
                        MonospaceCodeView(
                            APSafetyCodeFormatter.formatDisplay(viewModel.gatewaySnapshot.safetyCodeHex),
                            fontSize: 12,
                            weight: .semibold
                        )
                    }

                    if !viewModel.gatewaySnapshot.pendingRequests.isEmpty {
                        Divider().overlay(theme.borderSubtle)
                        SectionHeader("Čekající R2 žádosti o přidání zařízení (pair_approve)")
                        ForEach(viewModel.gatewaySnapshot.pendingRequests) { req in
                            VStack(alignment: .leading, spacing: theme.spacing.sm) {
                                Text("\(req.deviceName) (\(req.deviceClass))")
                                    .font(APTypography.headline)
                                    .foregroundStyle(theme.textPrimary)
                                MonospaceCodeView(
                                    APSafetyCodeFormatter.formatDisplay(req.pairingCodeHex),
                                    fontSize: 12,
                                    weight: .bold,
                                    highlighted: true
                                )
                                HStack(spacing: theme.spacing.sm) {
                                    Button {
                                        _ = viewModel.approvePendingDeviceRequest(pairingIdHex: req.pairingIdHex, approve: false)
                                    } label: {
                                        Text("Zamítnout")
                                            .font(.system(size: 12.5, weight: .semibold))
                                            .foregroundStyle(theme.statusDanger)
                                            .padding(.horizontal, 12)
                                            .frame(minHeight: 40)
                                            .background(theme.statusDangerBg, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                    }
                                    .buttonStyle(.plain)

                                    Spacer()

                                    Button {
                                        _ = viewModel.approvePendingDeviceRequest(pairingIdHex: req.pairingIdHex, approve: true)
                                    } label: {
                                        Text("Schválit R2 zařízení")
                                            .font(.system(size: 12.5, weight: .semibold))
                                            .foregroundStyle(theme.bubbleOutText)
                                            .padding(.horizontal, 14)
                                            .frame(minHeight: 40)
                                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(theme.spacing.sm)
                            .apCard(subtle: true)
                        }
                    }

                    Divider().overlay(theme.borderSubtle)

                    SectionHeader("Šifrovaná záloha databáze (export_backup / import_backup)")
                    TextField("Cesta k souboru zálohy (.apbkp)", text: $backupFilePath)
                        .textFieldStyle(.plain)
                        .font(APTypography.mono(12, weight: .regular))
                        .foregroundStyle(theme.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(minHeight: 40)
                        .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )

                    SecureField("Heslová fráze zálohy", text: $backupPassphrase)
                        .textFieldStyle(.plain)
                        .font(APTypography.mono(12, weight: .regular))
                        .foregroundStyle(theme.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(minHeight: 40)
                        .background(theme.bgCanvas, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.borderSubtle, lineWidth: 1)
                        )

                    HStack(spacing: theme.spacing.sm) {
                        Button {
                            let pass = backupPassphrase
                            backupPassphrase = ""
                            _ = viewModel.exportEncryptedBackup(path: backupFilePath, passphrase: pass)
                        } label: {
                            Label("Exportovat zálohu", systemImage: "square.and.arrow.up")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(theme.bubbleOutText)
                                .padding(.horizontal, 12)
                                .frame(minHeight: 44)
                                .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        }
                        .buttonStyle(.plain)

                        Button {
                            let pass = backupPassphrase
                            backupPassphrase = ""
                            _ = viewModel.importEncryptedBackup(path: backupFilePath, passphrase: pass)
                        } label: {
                            Label("Obnovit ze zálohy", systemImage: "square.and.arrow.down")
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

                    if let msg = viewModel.backupStatusMessage {
                        Text(msg)
                            .font(APTypography.caption)
                            .foregroundStyle(theme.textSecondary)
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

    private func wallpaperButton(_ title: String, id: String, icon: String) -> some View {
        let active = viewModel.wallpaperId == id
        return Button {
            viewModel.wallpaperId = id
        } label: {
            Label(title, systemImage: icon)
                .font(.system(size: 12, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? theme.bubbleOutText : theme.textSecondary)
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                .background(
                    active ? theme.accent : theme.bgSubtle,
                    in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                )
        }
        .buttonStyle(.plain)
    }

    private func appearanceButton(_ title: String, scheme: ColorScheme, icon: String) -> some View {
        let active = viewModel.colorScheme == scheme
        return Button {
            viewModel.colorScheme = scheme
        } label: {
            Label(title, systemImage: icon)
                .font(.system(size: 12, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? theme.bubbleOutText : theme.textSecondary)
                .padding(.horizontal, 10)
                .frame(minHeight: 44)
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

// MARK: - Privacy Overlay (iOS App Switcher / Background Shield)

public struct APPrivacyOverlayView: View {
    @Environment(\.apTheme) private var theme

    public init() {}

    public var body: some View {
        ZStack {
            theme.bgCanvas
                .ignoresSafeArea()

            VStack(spacing: theme.spacing.md) {
                ZStack {
                    RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                        .fill(theme.bgSurface)
                        .frame(width: 64, height: 64)
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                                .strokeBorder(theme.borderStrong, lineWidth: 1)
                        )
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 26, weight: .semibold))
                        .foregroundStyle(theme.accent)
                }

                Text("APChat · Obsah skryt")
                    .font(APTypography.title)
                    .foregroundStyle(theme.textPrimary)

                Text("TOTP enkláva uzamčena · soukromí chráněno mimo aktivní okno.")
                    .font(APTypography.caption)
                    .foregroundStyle(theme.textMuted)
            }
            .padding(theme.spacing.xl)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("APChat obsah skryt pro ochranu soukromí")
    }
}

// MARK: - Dedicated Fail-Closed Production Startup Error Screen (REV-CRIT-12)

public struct APStartupFailureView: View {
    private let title: String
    private let detail: String
    private let onRetry: (() -> Void)?
    private let theme: APTheme

    public init(
        title: String = "Kritická chyba zabezpečeného úložiště",
        detail: String,
        theme: APTheme = .dark,
        onRetry: (() -> Void)? = nil
    ) {
        self.title = title
        self.detail = detail
        self.theme = theme
        self.onRetry = onRetry
    }

    public var body: some View {
        ZStack {
            theme.bgCanvas
                .ignoresSafeArea()

            VStack(alignment: .leading, spacing: theme.spacing.lg) {
                HStack(spacing: theme.spacing.md) {
                    ZStack {
                        RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                            .fill(theme.statusDangerBg)
                            .frame(width: 52, height: 52)
                            .overlay(
                                RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous)
                                    .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                            )
                        Image(systemName: "exclamationmark.shield.fill")
                            .font(.system(size: 24, weight: .bold))
                            .foregroundStyle(theme.statusDanger)
                    }

                    VStack(alignment: .leading, spacing: 3) {
                        Text("APChat · Fail-Closed zastavení startu")
                            .font(APTypography.kicker)
                            .tracking(0.8)
                            .foregroundStyle(theme.statusDanger)
                        Text(title)
                            .font(APTypography.title)
                            .foregroundStyle(theme.textPrimary)
                    }
                }

                Text("Šifrované úložiště APChat v2, klíčenka nebo izolovaná TOTP enkláva nemohly být bezpečně otevřeny. Z bezpečnostních důvodů aplikace odmítla načíst jakákoli náhradní data.")
                    .font(APTypography.body)
                    .foregroundStyle(theme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)

                VStack(alignment: .leading, spacing: 4) {
                    Text("TECHNICKÝ DETAIL")
                        .font(APTypography.kicker)
                        .foregroundStyle(theme.textMuted)
                    Text(detail)
                        .font(APTypography.mono(12, weight: .medium))
                        .foregroundStyle(theme.statusDanger)
                        .textSelection(.enabled)
                        .padding(theme.spacing.sm)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(theme.bgCode, in: RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: theme.radii.sm, style: .continuous)
                                .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
                        )
                }

                if let onRetry {
                    Button(action: onRetry) {
                        Label("Zkusit otevřít znovu", systemImage: "arrow.clockwise")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(theme.bubbleOutText)
                            .frame(maxWidth: .infinity, minHeight: 46)
                            .background(theme.accent, in: RoundedRectangle(cornerRadius: theme.radii.md, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(theme.spacing.xxl)
            .frame(maxWidth: 540)
            .background(theme.bgSurface, in: RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: theme.radii.lg, style: .continuous)
                    .strokeBorder(theme.statusDangerBorder, lineWidth: 1)
            )
            .padding(theme.spacing.xl)
        }
        .environment(\.apTheme, theme)
        .preferredColorScheme(.dark)
    }
}
