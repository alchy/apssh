using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;

namespace APChat.App.Layouts;

public sealed partial class TotpVaultPage : Page
{
    private ITotpEnclavePort? _enclave;
    private readonly DispatcherTimer _tickTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly DispatcherTimer _clipboardClearTimer = new() { Interval = TimeSpan.FromSeconds(30) };
    private int _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
    private string? _lastCopiedCode;
    private bool _isUnlocked;

    public TotpVaultPage()
    {
        InitializeComponent();
        _tickTimer.Tick += OnTick;
        _clipboardClearTimer.Tick += OnClipboardClearTick;
    }

    /// <summary>
    /// Immediately hides all TOTP codes and returns the UI to the locked PIN gate.
    /// Called by MainWindow on window deactivation/minimize and on enclave auto-lock.
    /// </summary>
    public void ForceLockUi()
    {
        ShowLockedState();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ITotpEnclavePort enclave)
        {
            _enclave = enclave;
        }
        ShowLockedState();
    }

    protected override async void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        ShowLockedState();
        try
        {
            if (_enclave is not null)
            {
                await _enclave.LockAsync().ConfigureAwait(true);
            }
        }
        catch (Exception ex)
        {
            ShowError($"Chyba při zamykání TOTP enklávy: {ex.Message}");
        }
    }

    private async void OnCreatePinClick(object sender, RoutedEventArgs e)
    {
        if (_enclave is null)
        {
            return;
        }

        string pin = PinBox.Password;
        PinBox.Password = string.Empty;
        try
        {
            TotpOperationResult res = await _enclave.CreatePinAsync(pin).ConfigureAwait(true);
            if (!res.Ok)
            {
                ShowError(res.Error ?? "Nepodařilo se vytvořit PIN.");
                return;
            }

            await EnterUnlockedStateAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnUnlockClick(object sender, RoutedEventArgs e)
    {
        if (_enclave is null)
        {
            return;
        }

        string pin = PinBox.Password;
        PinBox.Password = string.Empty;
        try
        {
            TotpOperationResult res = await _enclave.UnlockWithPinAsync(pin).ConfigureAwait(true);
            if (!res.Ok)
            {
                ShowError(res.Error ?? "Neplatný PIN nebo aktivní backoff.");
                return;
            }

            await EnterUnlockedStateAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async Task EnterUnlockedStateAsync()
    {
        _isUnlocked = true;
        _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
        LockErrorText.Visibility = Visibility.Collapsed;
        LockedPanel.Visibility = Visibility.Collapsed;
        UnlockedPanel.Visibility = Visibility.Visible;
        await RefreshCodesAsync().ConfigureAwait(true);
        if (_isUnlocked)
        {
            _tickTimer.Start();
        }
    }

    private void ShowLockedState()
    {
        _isUnlocked = false;
        _tickTimer.Stop();
        TotpListView.ItemsSource = null;
        UnlockedPanel.Visibility = Visibility.Collapsed;
        LockedPanel.Visibility = Visibility.Visible;
    }

    private async void OnTick(object? sender, object e)
    {
        if (!_isUnlocked || _enclave is null)
        {
            return;
        }

        try
        {
            _autoLockRemainingSec--;
            AutoLockStatusText.Text = $"Auto-lock za {_autoLockRemainingSec} s · Schránka se maže po 30 s (bez historie)";

            if (_autoLockRemainingSec <= 0)
            {
                ShowLockedState();
                await _enclave.LockAsync().ConfigureAwait(true);
                return;
            }

            await RefreshCodesAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            ShowLockedState();
            ShowError(ex.Message);
        }
    }

    private async Task RefreshCodesAsync()
    {
        if (_enclave is null)
        {
            ShowLockedState();
            return;
        }

        try
        {
            IReadOnlyList<TotpCodeItem> codes = await _enclave.ListCodesAsync().ConfigureAwait(true);
            TotpListView.ItemsSource = codes;
        }
        catch
        {
            // Enclave locked (e.g. server-side 90s auto-lock) — immediately hide codes in UI.
            ShowLockedState();
        }
    }

    private void OnCopyCodeClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string code || string.IsNullOrWhiteSpace(code))
        {
            return;
        }

        _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
        _lastCopiedCode = code;

        var dp = new DataPackage();
        dp.SetText(code);
        var options = new ClipboardContentOptions
        {
            IsAllowedInHistory = false,
            IsRoamable = false
        };
        Clipboard.SetContentWithOptions(dp, options);

        _clipboardClearTimer.Stop();
        _clipboardClearTimer.Start();
    }

    private async void OnClipboardClearTick(object? sender, object e)
    {
        _clipboardClearTimer.Stop();
        try
        {
            DataPackageView view = Clipboard.GetContent();
            if (view.Contains(StandardDataFormats.Text))
            {
                string current = await view.GetTextAsync();
                if (string.Equals(current, _lastCopiedCode, StringComparison.Ordinal))
                {
                    Clipboard.Clear();
                }
            }
        }
        catch
        {
            // Ignore clipboard access race
        }
        finally
        {
            _lastCopiedCode = null;
        }
    }

    private async void OnAddTotpClick(object sender, RoutedEventArgs e)
    {
        if (_enclave is null)
        {
            return;
        }

        try
        {
            var uriBox = new PasswordBox { PlaceholderText = "otpauth://totp/APChat:user@example.invalid?secret=...&issuer=APChat" };
            var dialog = new ContentDialog
            {
                Title = "Přidat TOTP klíč",
                Content = uriBox,
                PrimaryButtonText = "Uložit do enklávy",
                CloseButtonText = "Zrušit",
                XamlRoot = XamlRoot
            };

            if (await dialog.ShowAsync() == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(uriBox.Password))
            {
                string uri = uriBox.Password.Trim();
                uriBox.Password = string.Empty;
                _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
                await _enclave.AddOtpAuthUriAsync(uri).ConfigureAwait(true);
                await RefreshCodesAsync().ConfigureAwait(true);
            }
            else
            {
                uriBox.Password = string.Empty;
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnDeleteTotpClick(object sender, RoutedEventArgs e)
    {
        if (_enclave is null || sender is not Button btn || btn.Tag is not string entryId)
        {
            return;
        }

        try
        {
            var confirm = new ContentDialog
            {
                Title = "Opravdu odstranit TOTP klíč?",
                Content = "Odstranění TOTP klíče je nevratné.",
                PrimaryButtonText = "Odstranit",
                CloseButtonText = "Zrušit",
                XamlRoot = XamlRoot
            };

            if (await confirm.ShowAsync() == ContentDialogResult.Primary)
            {
                _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
                TotpOperationResult res = await _enclave.RemoveEntryAsync(entryId).ConfigureAwait(true);
                if (!res.Ok)
                {
                    ShowError(res.Error ?? "Nepodařilo se odstranit TOTP klíč.");
                    return;
                }
                await RefreshCodesAsync().ConfigureAwait(true);
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnLockNowClick(object sender, RoutedEventArgs e)
    {
        ShowLockedState();
        try
        {
            if (_enclave is not null)
            {
                await _enclave.LockAsync().ConfigureAwait(true);
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnMigrationInfoClick(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            Title = "TOTP Migrace (výhradně uvnitř enklávy)",
            Content = "Export/import šifrovaného archivu .aptotp, offline multi-QR i jednorázový otpauth:// QR probíhají výhradně přes izolovaný proces APChat.TotpHelper.",
            CloseButtonText = "Zavřít",
            XamlRoot = XamlRoot
        };
        await dialog.ShowAsync();
    }

    private void ShowError(string message)
    {
        LockErrorText.Text = message;
        LockErrorText.Visibility = Visibility.Visible;
    }
}
