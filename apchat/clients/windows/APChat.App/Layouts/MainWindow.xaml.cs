using APChat.App.CoreBridge;
using APChat.App.DesignSystem;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace APChat.App.Layouts;

public sealed partial class MainWindow : Window
{
    private readonly LiveAPChatCoreAdapter _core;
    private readonly ITotpEnclavePort _totp;
    private readonly WindowsTpmKeyAdapter _tpm;
    private readonly APThemeManager _theme;
    private readonly DispatcherTimer _lockoutTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private string _activeSection = "chats";
    private bool _isForeground = true;
    private bool _firstRunPrompted;
    private int _lockoutRemainingSec;

    public MainWindow(
        LiveAPChatCoreAdapter core,
        ITotpEnclavePort totp,
        WindowsTpmKeyAdapter tpm,
        APThemeManager theme)
    {
        _core = core;
        _totp = totp;
        _tpm = tpm;
        _theme = theme;

        InitializeComponent();
        _core.AttachDispatcherQueue(DispatcherQueue);
        TopVisibilityBar.Bind(_core);
        TopVisibilityBar.AlarmBadgeClicked += OnAlarmBadgeClicked;
        _core.CoreEventsDrained += OnCoreEventsDrained;
        _core.DiagnosticChanged += OnDiagnosticChanged;
        _core.AccountRegistrationChanged += OnAccountRegistrationChanged;
        _lockoutTimer.Tick += OnLockoutTimerTick;
        Activated += OnWindowActivated;

        CoreModeLabel.Text = _core.IsNativeConnected ? "realm: apchat · živé jádro" : "realm: apchat · náhled";
        RenderDiagnostic(_core.ActiveDiagnostic);
        NavigateTo("chats");
    }

    private async void OnRootLoaded(object sender, RoutedEventArgs e)
    {
        if (_firstRunPrompted)
        {
            return;
        }

        _firstRunPrompted = true;
        if (!_core.IsAccountRegistered)
        {
            FirstRunGateOverlay.Visibility = Visibility.Visible;
            await ShowFirstRunWizardAsync().ConfigureAwait(true);
        }
    }

    private async Task ShowFirstRunWizardAsync()
    {
        var wizard = new DeviceRegistrationWizardDialog(_totp, _tpm, _core)
        {
            XamlRoot = Content.XamlRoot
        };
        await wizard.ShowAsync();
        if (_core.IsAccountRegistered || wizard.RegistrationCompleted)
        {
            FirstRunGateOverlay.Visibility = Visibility.Collapsed;
            _core.RefreshAllSnapshots();
        }
    }

    private async void OnFirstRunLaunchWizardClick(object sender, RoutedEventArgs e)
    {
        await ShowFirstRunWizardAsync().ConfigureAwait(true);
    }

    private void OnFirstRunEnterPreviewClick(object sender, RoutedEventArgs e)
    {
        FirstRunGateOverlay.Visibility = Visibility.Collapsed;
    }

    private void OnAccountRegistrationChanged(object? sender, EventArgs e)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            FirstRunGateOverlay.Visibility = _core.IsAccountRegistered ? Visibility.Collapsed : Visibility.Visible;
        });
    }

    private void OnCoreEventsDrained(object? sender, string eventsJson)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            CoreModeLabel.Text = _core.IsNativeConnected ? "realm: apchat · živé jádro" : "realm: apchat · náhled";
            TopVisibilityBar.RefreshVisualState();
        });
    }

    private void OnDiagnosticChanged(object? sender, DiagnosticBannerState state)
    {
        DispatcherQueue.TryEnqueue(() => RenderDiagnostic(state));
    }

    private void RenderDiagnostic(DiagnosticBannerState state)
    {
        _lockoutTimer.Stop();
        DiagnosticCountdownText.Visibility = Visibility.Collapsed;

        if (state.Kind == DiagnosticKind.None)
        {
            DiagnosticBanner.Visibility = Visibility.Collapsed;
            return;
        }

        DiagnosticBanner.Visibility = Visibility.Visible;
        DiagnosticTitleText.Text = state.Title;
        DiagnosticDetailText.Text = state.Detail;

        Brush dangerBg = (Brush)Application.Current.Resources["APActiveStatusDangerBgBrush"];
        Brush dangerFg = (Brush)Application.Current.Resources["APActiveStatusDangerBrush"];
        Brush sleepFg = (Brush)Application.Current.Resources["APActiveStatusSleepBrush"];
        Brush subtleBg = (Brush)Application.Current.Resources["APActiveSubtleBrush"];
        Brush borderStrong = (Brush)Application.Current.Resources["APActiveBorderStrongBrush"];

        switch (state.Kind)
        {
            case DiagnosticKind.MitmPinMismatch:
                // Bezpecnostni invariant: cerveny MITM banner NESMI mit tlacitko "Ignorovat" / "Zavrit"!
                DiagnosticBanner.Background = dangerBg;
                DiagnosticBanner.BorderBrush = dangerFg;
                DiagnosticTitleText.Foreground = dangerFg;
                DiagnosticDismissButton.Visibility = Visibility.Collapsed;
                DiagnosticActionButton.Visibility = Visibility.Visible;
                DiagnosticActionButton.Content = "Zkontrolovat X25519 piny";
                break;

            case DiagnosticKind.TotpLockout:
                DiagnosticBanner.Background = dangerBg;
                DiagnosticBanner.BorderBrush = dangerFg;
                DiagnosticTitleText.Foreground = dangerFg;
                DiagnosticDismissButton.Visibility = Visibility.Collapsed;
                DiagnosticActionButton.Visibility = Visibility.Collapsed;
                _lockoutRemainingSec = Math.Max(1, state.RetryAfterSeconds);
                DiagnosticCountdownText.Text = $"Další pokus povolen za: {_lockoutRemainingSec} s";
                DiagnosticCountdownText.Visibility = Visibility.Visible;
                _lockoutTimer.Start();
                break;

            case DiagnosticKind.SecondaryFailover:
                DiagnosticBanner.Background = subtleBg;
                DiagnosticBanner.BorderBrush = sleepFg;
                DiagnosticTitleText.Foreground = sleepFg;
                DiagnosticDismissButton.Visibility = Visibility.Visible;
                DiagnosticActionButton.Visibility = Visibility.Visible;
                DiagnosticActionButton.Content = "Stav Relay";
                break;

            case DiagnosticKind.OfflineDns:
                DiagnosticBanner.Background = subtleBg;
                DiagnosticBanner.BorderBrush = borderStrong;
                DiagnosticTitleText.Foreground = sleepFg;
                DiagnosticDismissButton.Visibility = Visibility.Visible;
                DiagnosticActionButton.Visibility = Visibility.Collapsed;
                break;

            case DiagnosticKind.TpmKeystoreError:
            case DiagnosticKind.StorageCorruptedOrFull:
            default:
                DiagnosticBanner.Background = dangerBg;
                DiagnosticBanner.BorderBrush = dangerFg;
                DiagnosticTitleText.Foreground = dangerFg;
                DiagnosticDismissButton.Visibility = state.CanDismiss ? Visibility.Visible : Visibility.Collapsed;
                DiagnosticActionButton.Visibility = Visibility.Visible;
                DiagnosticActionButton.Content = "Otevřít Nastavení";
                break;
        }
    }

    private void OnLockoutTimerTick(object? sender, object e)
    {
        _lockoutRemainingSec--;
        if (_lockoutRemainingSec <= 0)
        {
            _lockoutTimer.Stop();
            _core.ClearDiagnostic();
            return;
        }

        DiagnosticCountdownText.Text = $"Další pokus povolen za: {_lockoutRemainingSec} s";
    }

    private void OnDiagnosticActionClick(object sender, RoutedEventArgs e)
    {
        NavigateTo("settings");
    }

    private void OnDiagnosticDismissClick(object sender, RoutedEventArgs e)
    {
        _core.ClearDiagnostic();
    }

    public async void NavigateTo(string section)
    {
        // Bezpecnostni invariant: opusteni zalozky TOTP okamzite zamkne izolovanou TOTP enklavu.
        if (_activeSection == "totp" && section != "totp")
        {
            await _totp.LockAsync().ConfigureAwait(true);
        }

        _activeSection = section;
        UpdateNavHighlight();

        switch (section)
        {
            case "contacts":
                TopVisibilityBar.SetSectionTitle("KONTAKTY");
                ContentFrame.Navigate(typeof(ContactsPage), _core);
                break;

            case "chats":
                TopVisibilityBar.SetSectionTitle("CHATY");
                ContentFrame.Navigate(typeof(ChatsPage), _core);
                break;

            case "settings":
                TopVisibilityBar.SetSectionTitle("NASTAVENÍ");
                ContentFrame.Navigate(typeof(SettingsPage), new SettingsNavigationArgs(_core, _totp, _tpm, _theme, () => NavigateTo("totp")));
                break;

            case "totp":
                TopVisibilityBar.SetSectionTitle("TOTP");
                ContentFrame.Navigate(typeof(TotpVaultPage), new TotpVaultNavigationArgs(_totp, _core));
                break;
        }
    }

    private void UpdateNavHighlight()
    {
        Brush subtle = (Brush)Application.Current.Resources["APActiveSubtleBrush"];
        Brush accentSoft = (Brush)Application.Current.Resources["APActiveAccentSoftBrush"];
        Brush borderSubtle = (Brush)Application.Current.Resources["APActiveBorderSubtleBrush"];
        Brush accentBorder = (Brush)Application.Current.Resources["APActiveAccentBorderBrush"];

        SetNavStyle(NavContactsButton, _activeSection == "contacts", accentSoft, subtle, accentBorder, borderSubtle);
        SetNavStyle(NavChatsButton, _activeSection == "chats", accentSoft, subtle, accentBorder, borderSubtle);
        SetNavStyle(NavSettingsButton, _activeSection == "settings", accentSoft, subtle, accentBorder, borderSubtle);
        SetNavStyle(NavTotpButton, _activeSection == "totp", accentSoft, subtle, accentBorder, borderSubtle);
    }

    private static void SetNavStyle(Button button, bool active, Brush activeBg, Brush idleBg, Brush activeBorder, Brush idleBorder)
    {
        button.Background = active ? activeBg : idleBg;
        button.BorderBrush = active ? activeBorder : idleBorder;
        button.BorderThickness = new Thickness(1);
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        // Serializace prechodu zivotniho cyklu synchronne BEZ await pred zmenou stavu.
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            if (ContentFrame.Content is TotpVaultPage totpPage)
            {
                totpPage.ForceLockUi();
            }

            if (_isForeground)
            {
                _isForeground = false;
                _core.OnBackground();
            }

            _ = LockTotpEnclaveSafelyAsync();
        }
        else
        {
            if (!_isForeground)
            {
                _isForeground = true;
                _core.OnForeground();
            }
        }
    }

    private async Task LockTotpEnclaveSafelyAsync()
    {
        try
        {
            await _totp.LockAsync().ConfigureAwait(false);
        }
        catch
        {
            // Odpojeni enklavy rovnez zamkne trezor na strane serveru.
        }
    }

    private async void OnAlarmBadgeClicked(object? sender, AlarmModel alarm)
    {
        var dialog = new ContentDialog
        {
            Title = $"⏰ {alarm.Title} ({alarm.TimeText})",
            Content = alarm.IsRepeating
                ? "Opakovaný budík. Potvrzením se automaticky přeplánuje na další zvolený den."
                : "Jednorázový budík / připomínka.",
            PrimaryButtonText = "Mám to ✓",
            SecondaryButtonText = "Odložit +5 min",
            CloseButtonText = "Zrušit budík",
            XamlRoot = Content.XamlRoot
        };

        ContentDialogResult result = await dialog.ShowAsync();
        if (result == ContentDialogResult.Primary)
        {
            _core.AcknowledgeAlarm(alarm.Id);
        }
        else if (result == ContentDialogResult.Secondary)
        {
            _core.SnoozeAlarm(alarm.Id, 5);
        }
        else
        {
            _core.CancelAlarm(alarm.Id);
        }
    }

    private void OnNavContactsClick(object sender, RoutedEventArgs e) => NavigateTo("contacts");
    private void OnNavChatsClick(object sender, RoutedEventArgs e) => NavigateTo("chats");
    private void OnNavSettingsClick(object sender, RoutedEventArgs e) => NavigateTo("settings");
    private void OnNavTotpClick(object sender, RoutedEventArgs e) => NavigateTo("totp");
}
