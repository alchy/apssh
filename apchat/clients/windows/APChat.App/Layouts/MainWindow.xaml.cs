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
    private string _activeSection = "chats";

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
        TopVisibilityBar.Bind(_core);
        TopVisibilityBar.AlarmBadgeClicked += OnAlarmBadgeClicked;
        Activated += OnWindowActivated;

        NavigateTo("chats");
    }

    public async void NavigateTo(string section)
    {
        // Security invariant: leaving the TOTP tab immediately locks the isolated TOTP enclave.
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
                ContentFrame.Navigate(typeof(TotpVaultPage), _totp);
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

    private async void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            // Lock TOTP UI and isolated enclave immediately on minimize/background/deactivation.
            if (ContentFrame.Content is TotpVaultPage totpPage)
            {
                totpPage.ForceLockUi();
            }

            try
            {
                await _totp.LockAsync().ConfigureAwait(true);
            }
            catch
            {
                // Enclave disconnect also locks the vault server-side.
            }

            _core.OnBackground();
        }
        else
        {
            _core.OnForeground();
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
