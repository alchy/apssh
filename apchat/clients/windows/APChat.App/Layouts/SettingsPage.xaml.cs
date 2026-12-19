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
    private bool _initializingControls;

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

            _initializingControls = true;

            AppSettingsModel s = args.Core.Settings;
            RelayPrimaryHostBox.Text = s.PrimaryRelay;
            RelayPrimaryKeyBox.Text = s.PrimaryServiceKeyHex;
            RelaySecondaryHostBox.Text = s.SecondaryRelay;
            RelaySecondaryKeyBox.Text = s.SecondaryServiceKeyHex;

            HideNotificationPreviewSwitch.IsOn = s.HideNotificationPreview;
            OnlineAlertSwitch.IsOn = s.OnlineAlertEnabled;
            SoundMessagesSwitch.IsOn = s.SoundMessagesEnabled;
            SoundCallsSwitch.IsOn = s.SoundCallsEnabled;
            SoundAlarmsSwitch.IsOn = s.SoundAlarmsEnabled;

            AudioProfileCombo.SelectedIndex = s.AudioProfile switch
            {
                "music_opus_hq" => 1,
                "music_pcm_48k" => 2,
                _ => 0
            };
            AdaptiveVideoSwitch.IsOn = s.AdaptiveVideoEnabled;

            InvisibleModeSwitch.IsOn = args.Core.IsInvisible;
            SleepModeSwitch.IsOn = args.Core.IsSleep;
            StripExifSwitch.IsOn = s.StripExifGps;

            ThemeModeCombo.SelectedIndex = args.Theme.Mode == APThemeMode.Dark ? 0 : 1;
            PaletteCombo.SelectedIndex = (int)args.Theme.Palette;
            WallpaperCombo.SelectedIndex = (int)args.Theme.WallpaperKind;
            SurfaceAlphaSlider.Minimum = args.Theme.Mode == APThemeMode.Dark
                ? APThemeManager.MinSurfaceAlphaDark
                : APThemeManager.MinSurfaceAlphaLight;
            SurfaceAlphaSlider.Value = args.Theme.SurfaceAlpha;

            _initializingControls = false;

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

    private void OnSaveRelaySettingsClick(object sender, RoutedEventArgs e)
    {
        if (_args is null)
        {
            return;
        }

        AppSettingsModel updated = _args.Core.Settings with
        {
            PrimaryRelay = RelayPrimaryHostBox.Text.Trim(),
            PrimaryServiceKeyHex = RelayPrimaryKeyBox.Text.Trim(),
            SecondaryRelay = RelaySecondaryHostBox.Text.Trim(),
            SecondaryServiceKeyHex = RelaySecondaryKeyBox.Text.Trim()
        };
        _args.Core.SaveAppSettings(updated);
        ShowStatus("Konfigurace Relay a X25519 pinů uložena.");
    }

    private void OnNotificationSettingChanged(object sender, RoutedEventArgs e)
    {
        if (_initializingControls || _args is null)
        {
            return;
        }

        AppSettingsModel updated = _args.Core.Settings with
        {
            HideNotificationPreview = HideNotificationPreviewSwitch.IsOn,
            OnlineAlertEnabled = OnlineAlertSwitch.IsOn,
            SoundMessagesEnabled = SoundMessagesSwitch.IsOn,
            SoundCallsEnabled = SoundCallsSwitch.IsOn,
            SoundAlarmsEnabled = SoundAlarmsSwitch.IsOn
        };
        _args.Core.SaveAppSettings(updated);
        ShowStatus("Nastavení oznámení a zvuků uloženo.");
    }

    private void OnCallSettingChanged(object sender, SelectionChangedEventArgs e)
    {
        SaveCallSettings();
    }

    private void OnCallToggleChanged(object sender, RoutedEventArgs e)
    {
        SaveCallSettings();
    }

    private void SaveCallSettings()
    {
        if (_initializingControls || _args is null)
        {
            return;
        }

        string profile = (AudioProfileCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "voice_opus";
        AppSettingsModel updated = _args.Core.Settings with
        {
            AudioProfile = profile,
            AdaptiveVideoEnabled = AdaptiveVideoSwitch.IsOn
        };
        _args.Core.SaveAppSettings(updated);
        ShowStatus("Nastavení hovorů a audia uloženo.");
    }

    private void OnInvisibleSwitchToggled(object sender, RoutedEventArgs e)
    {
        if (_initializingControls || _args is null)
        {
            return;
        }

        if (_args.Core.IsInvisible != InvisibleModeSwitch.IsOn)
        {
            _args.Core.ToggleInvisible();
        }
        ShowStatus(_args.Core.IsInvisible ? "Globální Neviditelnost zapnuta." : "Globální Neviditelnost vypnuta.");
    }

    private void OnSleepSwitchToggled(object sender, RoutedEventArgs e)
    {
        if (_initializingControls || _args is null)
        {
            return;
        }

        if (_args.Core.IsSleep != SleepModeSwitch.IsOn)
        {
            _args.Core.ToggleSleep();
        }
        ShowStatus(_args.Core.IsSleep ? "Režim Spánek zapnut." : "Režim Spánek vypnut.");
    }

    private void OnPrivacySettingChanged(object sender, RoutedEventArgs e)
    {
        if (_initializingControls || _args is null)
        {
            return;
        }

        AppSettingsModel updated = _args.Core.Settings with
        {
            StripExifGps = StripExifSwitch.IsOn
        };
        _args.Core.SaveAppSettings(updated);
        ShowStatus("Nastavení soukromí a EXIF/GPS uloženo.");
    }

    private void OnThemeOptionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_initializingControls || _args is null)
        {
            return;
        }

        ApplyThemeFromControls();
    }

    private void OnSurfaceAlphaChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_initializingControls || _args is null)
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
        APWallpaperKind wallpaper = (APWallpaperKind)Math.Clamp(WallpaperCombo.SelectedIndex, 0, 2);

        double minAlpha = mode == APThemeMode.Dark
            ? APThemeManager.MinSurfaceAlphaDark
            : APThemeManager.MinSurfaceAlphaLight;
        SurfaceAlphaSlider.Minimum = minAlpha;
        double clampedAlpha = Math.Clamp(SurfaceAlphaSlider.Value, minAlpha, APThemeManager.MaxSurfaceAlpha);

        _args.Theme.Apply(mode, palette, clampedAlpha, wallpaper);
        _args.Core.SaveAppSettings(_args.Core.Settings with
        {
            ThemeMode = mode.ToString(),
            ColorPalette = palette.ToString(),
            WallpaperKind = wallpaper.ToString(),
            SurfaceAlpha = clampedAlpha
        });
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
            Content = $"Zařízení {deviceId[..Math.Min(12, deviceId.Length)]}… ztratí přístup k účtu v realmu apchat.",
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

        var wizard = new DeviceRegistrationWizardDialog(_args.Totp, _args.Tpm, _args.Core)
        {
            XamlRoot = XamlRoot
        };
        await wizard.ShowAsync();
    }

    private async void OnLaunchZeroBrickMigrationClick(object sender, RoutedEventArgs e)
    {
        if (_args is null)
        {
            return;
        }

        var migration = new ZeroBrickMigrationDialog(_args.Core, _args.Totp)
        {
            XamlRoot = XamlRoot
        };
        await migration.ShowAsync();
    }

    private async void OnWipeDeviceClick(object sender, RoutedEventArgs e)
    {
        if (_args is null)
        {
            return;
        }

        var confirm = new ContentDialog
        {
            Title = "Opravdu vymazat toto zařízení (wipeDevice)?",
            Content = "Všechna lokální data, šifrovaná databáze a bloby budou nevratně skartovány. Doporučujeme nejprve použít 5krokový Zero-Brick průvodce migrací A → B.",
            PrimaryButtonText = "Vymazat zařízení",
            CloseButtonText = "Zrušit",
            XamlRoot = XamlRoot
        };

        if (await confirm.ShowAsync() == ContentDialogResult.Primary)
        {
            await _args.Totp.LockAsync().ConfigureAwait(true);
            _args.Core.WipeDevice();
            ShowStatus("Zařízení bylo bezpečně vymazáno (wipeDevice).");
        }
    }

    private void OnGoToTotpClick(object sender, RoutedEventArgs e)
    {
        _args?.NavigateToTotp();
    }

    private void ShowStatus(string text)
    {
        SettingsStatusText.Text = text;
        SettingsStatusText.Visibility = Visibility.Visible;
    }
}
