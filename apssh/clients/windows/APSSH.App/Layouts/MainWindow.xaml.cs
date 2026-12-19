using System.Collections.ObjectModel;
using APSSH.App.CoreBridge;
using APSSH.App.DesignSystem;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;

namespace APSSH.App.Layouts;

public sealed record ApsshDeviceItem(
    string DeviceIdHex,
    string Name,
    bool IsThisDevice,
    string RouteSummary);

public sealed partial class MainWindow : Window
{
    private readonly APThemeManager _theme;
    private readonly WindowsTpmKeyAdapter _tpmKeys;
    private readonly ObservableCollection<ApsshDeviceItem> _devices = new();
    private bool _initTheme;

    public MainWindow(APThemeManager theme, WindowsTpmKeyAdapter tpmKeys)
    {
        _theme = theme;
        _tpmKeys = tpmKeys;
        InitializeComponent();

        _initTheme = true;
        ThemeModeCombo.SelectedIndex = 0;
        PaletteCombo.SelectedIndex = 0;
        AlphaSlider.Value = 0.90;
        _initTheme = false;

        SeedDevicesAndProbeNative();
        DeviceListView.ItemsSource = _devices;
    }

    private void SeedDevicesAndProbeNative()
    {
        try
        {
            uint apiVer = ApsshInterop.ap_api_version();
            int sshAvailable = ApsshInterop.apssh_access_available();
            NativeStatusText.Text = $"apssh_c.dll připojena (API {apiVer}, SSH dostupné: {sshAvailable == 1}) · realm: apssh";
        }
        catch (DllNotFoundException)
        {
            NativeStatusText.Text = "Režim náhledu (apssh_c.dll nebyla nalezena vedle binárky) · realm: apssh";
            ShowDiagnostic(
                "Offline / nativní knihovna apssh_c.dll nenalezena",
                "Aplikace běží v režimu lokálního náhledu. Pro živé SSH/Relay připojení přiložte apssh_c.dll.",
                isMitm: false,
                canDismiss: true);
        }

        _devices.Add(new ApsshDeviceItem(
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            "Windows Admin Workstation (toto zařízení)", true, "direct: auto · relay: primary"));
        _devices.Add(new ApsshDeviceItem(
            "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211",
            "Build Server Linux", false, "direct: QUIC/LAN · failover: relay-primary"));

        RouteMapText.Text =
            "1. Direct cesta (direct=auto): přímé šifrované spojení mezi ověřenými zařízeními\n" +
            "2. Primární Relay (připnutý X25519 service_key): aktivní řídicí spojení + datová noha\n" +
            "3. Sekundární Relay (nezávislý X25519 service_key): Active-Passive failover";
    }

    private async void OnRevokeDeviceClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string deviceId)
        {
            return;
        }

        ApsshDeviceItem? target = _devices.FirstOrDefault(d => d.DeviceIdHex == deviceId);
        if (target is null || target.IsThisDevice)
        {
            return;
        }

        var confirm = new ContentDialog
        {
            Title = "Opravdu odvolat zařízení?",
            Content = $"Zařízení „{target.Name}“ bude odvoláno z device_list v realmu apssh a ztratí SSH oprávnění.",
            PrimaryButtonText = "Odvolat",
            CloseButtonText = "Zrušit",
            XamlRoot = Content.XamlRoot
        };

        if (await confirm.ShowAsync() == ContentDialogResult.Primary)
        {
            _devices.Remove(target);
        }
    }

    private async void OnOpenWizardClick(object sender, RoutedEventArgs e)
    {
        var wizard = new DeviceRegistrationWizardDialog(_tpmKeys)
        {
            XamlRoot = Content.XamlRoot
        };
        await wizard.ShowAsync();
    }

    private void OnNavDevicesClick(object sender, RoutedEventArgs e) => ShowSection("devices");
    private void OnNavRoutesClick(object sender, RoutedEventArgs e) => ShowSection("routes");
    private void OnNavSettingsClick(object sender, RoutedEventArgs e) => ShowSection("settings");

    public void ShowDiagnostic(string title, string detail, bool isMitm, bool canDismiss)
    {
        DiagnosticTitleText.Text = title;
        DiagnosticDetailText.Text = detail;
        // Bezpecnostni invariant: cerveny MITM banner NESMI mit tlacitko Ignorovat / Zavrit.
        DiagnosticDismissButton.Visibility = (!isMitm && canDismiss) ? Visibility.Visible : Visibility.Collapsed;
        DiagnosticBanner.Visibility = Visibility.Visible;
    }

    private void OnDiagnosticDismissClick(object sender, RoutedEventArgs e)
    {
        DiagnosticBanner.Visibility = Visibility.Collapsed;
    }

    private void ShowSection(string section)
    {
        DevicesSection.Visibility = section == "devices" ? Visibility.Visible : Visibility.Collapsed;
        RoutesSection.Visibility = section == "routes" ? Visibility.Visible : Visibility.Collapsed;
        SettingsSection.Visibility = section == "settings" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_initTheme)
        {
            ApplyTheme();
        }
    }

    private void OnAlphaChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (!_initTheme)
        {
            ApplyTheme();
        }
    }

    private void ApplyTheme()
    {
        APThemeMode mode = ThemeModeCombo.SelectedIndex == 1 ? APThemeMode.Light : APThemeMode.Dark;
        APColorPalette palette = (APColorPalette)Math.Clamp(PaletteCombo.SelectedIndex, 0, 3);
        double minAlpha = mode == APThemeMode.Dark ? APThemeManager.MinSurfaceAlphaDark : APThemeManager.MinSurfaceAlphaLight;
        AlphaSlider.Minimum = minAlpha;
        _theme.Apply(mode, palette, Math.Clamp(AlphaSlider.Value, minAlpha, 1.0));
    }
}
