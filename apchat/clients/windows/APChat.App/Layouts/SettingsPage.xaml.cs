using APChat.App.CoreBridge;
using APChat.App.DesignSystem;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Navigation;

namespace APChat.App.Layouts;

public sealed record SettingsNavigationArgs(
    LiveAPChatCoreAdapter Core,
    ITotpEnclavePort Totp,
    WindowsTpmKeyAdapter Tpm,
    APThemeManager Theme,
    Action NavigateToTotp);

public sealed partial class SettingsPage : Page
{
    private SettingsNavigationArgs? _args;
    private bool _initializingThemeControls;

    public SettingsPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is SettingsNavigationArgs args)
        {
            _args = args;
            DevicesListView.ItemsSource = args.Core.Devices;

            _initializingThemeControls = true;
            ThemeModeCombo.SelectedIndex = args.Theme.Mode == APThemeMode.Dark ? 0 : 1;
            PaletteCombo.SelectedIndex = (int)args.Theme.Palette;
            SurfaceAlphaSlider.Minimum = args.Theme.Mode == APThemeMode.Dark
                ? APThemeManager.MinSurfaceAlphaDark
                : APThemeManager.MinSurfaceAlphaLight;
            SurfaceAlphaSlider.Value = args.Theme.SurfaceAlpha;
            _initializingThemeControls = false;

            CategoryListView.SelectedIndex = 0;
        }
    }

    private void OnCategorySelected(object sender, SelectionChangedEventArgs e)
    {
        string? tag = (CategoryListView.SelectedItem as ListViewItem)?.Tag as string;
        PanelDevices.Visibility = tag == "devices" ? Visibility.Visible : Visibility.Collapsed;
        PanelRelay.Visibility = tag == "relay" ? Visibility.Visible : Visibility.Collapsed;
        PanelNotifications.Visibility = tag == "notifications" ? Visibility.Visible : Visibility.Collapsed;
        PanelCalls.Visibility = tag == "calls" ? Visibility.Visible : Visibility.Collapsed;
        PanelPrivacy.Visibility = tag == "privacy" ? Visibility.Visible : Visibility.Collapsed;
        PanelAppearance.Visibility = tag == "appearance" ? Visibility.Visible : Visibility.Collapsed;
        PanelBackup.Visibility = tag == "backup" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnThemeOptionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_initializingThemeControls || _args is null)
        {
            return;
        }

        ApplyThemeFromControls();
    }

    private void OnSurfaceAlphaChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_initializingThemeControls || _args is null)
        {
            return;
        }

        ApplyThemeFromControls();
    }

    private void ApplyThemeFromControls()
    {
        if (_args is null)
        {
            return;
        }

        APThemeMode mode = ThemeModeCombo.SelectedIndex == 1 ? APThemeMode.Light : APThemeMode.Dark;
        APColorPalette palette = (APColorPalette)Math.Clamp(PaletteCombo.SelectedIndex, 0, 3);

        double minAlpha = mode == APThemeMode.Dark
            ? APThemeManager.MinSurfaceAlphaDark
            : APThemeManager.MinSurfaceAlphaLight;
        SurfaceAlphaSlider.Minimum = minAlpha;
        double clampedAlpha = Math.Clamp(SurfaceAlphaSlider.Value, minAlpha, APThemeManager.MaxSurfaceAlpha);

        _args.Theme.Apply(mode, palette, clampedAlpha);
    }

    private async void OnRevokeDeviceClick(object sender, RoutedEventArgs e)
    {
        if (_args is null || sender is not Button btn || btn.Tag is not string deviceId)
        {
            return;
        }

        var confirm = new ContentDialog
        {
            Title = "Opravdu odvolat zařízení?",
            Content = $"Zařízení {deviceId[..12]}… ztratí přístup k účtu v realmu apchat.",
            PrimaryButtonText = "Odvolat",
            CloseButtonText = "Zrušit",
            XamlRoot = XamlRoot
        };

        if (await confirm.ShowAsync() == ContentDialogResult.Primary)
        {
            _args.Core.RevokeDevice(deviceId);
        }
    }

    private async void OnLaunchWizardClick(object sender, RoutedEventArgs e)
    {
        if (_args is null)
        {
            return;
        }

        var wizard = new DeviceRegistrationWizardDialog(_args.Totp, _args.Tpm)
        {
            XamlRoot = XamlRoot
        };
        await wizard.ShowAsync();
    }

    private void OnGoToTotpClick(object sender, RoutedEventArgs e)
    {
        _args?.NavigateToTotp();
    }
}
