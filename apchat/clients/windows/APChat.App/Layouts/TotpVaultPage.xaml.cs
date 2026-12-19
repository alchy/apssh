using APChat.App.CoreBridge;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace APChat.App.Layouts;

public sealed record TotpVaultNavigationArgs(
    ITotpEnclavePort Enclave,
    LiveAPChatCoreAdapter Core);

public sealed partial class TotpVaultPage : Page
{
    private ITotpEnclavePort? _enclave;
    private LiveAPChatCoreAdapter? _core;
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
    /// Okamzite skryje vsechny TOTP kody a vrati UI na zamcenou PIN branu.
    /// Vola MainWindow pri deaktivaci/minimalizaci okna a pri auto-locku enklavy.
    /// </summary>
    public void ForceLockUi()
    {
        ShowLockedState();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is TotpVaultNavigationArgs navArgs)
        {
            _enclave = navArgs.Enclave;
            _core = navArgs.Core;
        }
        else if (e.Parameter is ITotpEnclavePort enclave)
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
                await CheckAndReportBackoffAsync(res.Error ?? "Neplatný PIN nebo aktivní backoff.").ConfigureAwait(true);
                return;
            }

            await EnterUnlockedStateAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async Task CheckAndReportBackoffAsync(string fallbackError)
    {
        if (_enclave is null)
        {
            ShowError(fallbackError);
            return;
        }

        try
        {
            TotpBackoffStatus status = await _enclave.GetBackoffStatusAsync().ConfigureAwait(true);
            long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (status.LockoutUntilMs > nowMs)
            {
                int retrySec = (int)Math.Ceiling((status.LockoutUntilMs - nowMs) / 1000.0);
                string msg = $"TOTP trezor je uzamčen po {status.FailedAttempts} chybných pokusech. Zkuste znovu za {retrySec} s.";
                _core?.ReportTotpLockout(retrySec, msg);
                ShowError(msg);
                return;
            }
        }
        catch
        {
            // Fallback na puvodni chybu
        }

        ShowError(fallbackError);
    }

    private async Task EnterUnlockedStateAsync()
    {
        _isUnlocked = true;
        _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
        TotpErrorBanner.Visibility = Visibility.Collapsed;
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
            ShowLockedState();
        }
    }

    private async void OnCopyCodeClick(object sender, RoutedEventArgs e)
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

        // Prodlouzeni 90s auto-locku na strane APChat.TotpHelper pri explicitni uzivatelske akci.
        if (_enclave is not null)
        {
            try
            {
                await _enclave.TouchAsync().ConfigureAwait(true);
            }
            catch (Exception ex)
            {
                ShowError($"Nepodařilo se prodloužit platnost TOTP relace: {ex.Message}");
            }
        }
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

    private async void OnExportEntryUriClick(object sender, RoutedEventArgs e)
    {
        if (_enclave is null || sender is not Button btn || btn.Tag is not string entryId)
        {
            return;
        }

        try
        {
            _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
            string uri = await _enclave.ExportEntryUriAsync(entryId).ConfigureAwait(true);
            var uriDisplay = new TextBox
            {
                Text = uri,
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                FontFamily = (Microsoft.UI.Xaml.Media.FontFamily)Application.Current.Resources["APMonoFont"]
            };

            var dialog = new ContentDialog
            {
                Title = "Export jednorázového otpauth:// URI",
                Content = new StackPanel
                {
                    Spacing = 8,
                    Children =
                    {
                        new TextBlock
                        {
                            Text = "Tento řetězec obsahuje tajný TOTP klíč. Naskenujte jej nebo přeneste pouze na své ověřené zařízení.",
                            TextWrapping = TextWrapping.Wrap,
                            FontSize = 12
                        },
                        uriDisplay
                    }
                },
                PrimaryButtonText = "Kopírovat (bez historie)",
                CloseButtonText = "Zavřít",
                XamlRoot = XamlRoot
            };

            if (await dialog.ShowAsync() == ContentDialogResult.Primary)
            {
                var dp = new DataPackage();
                dp.SetText(uri);
                Clipboard.SetContentWithOptions(dp, new ClipboardContentOptions
                {
                    IsAllowedInHistory = false,
                    IsRoamable = false
                });
                _lastCopiedCode = uri;
                _clipboardClearTimer.Stop();
                _clipboardClearTimer.Start();
            }
            uriDisplay.Text = string.Empty;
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

    private async void OnMigrationClick(object sender, RoutedEventArgs e)
    {
        if (_enclave is null)
        {
            return;
        }

        var modeCombo = new ComboBox { Header = "Akce uvnitř izolované TOTP enklávy", SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        modeCombo.Items.Add("Exportovat šifrovaný archiv .aptotp");
        modeCombo.Items.Add("Importovat šifrovaný archiv .aptotp");
        modeCombo.Items.Add("Exportovat offline Multi-QR (6místný PIN)");
        modeCombo.Items.Add("Importovat offline Multi-QR rámce");

        var passphraseBox = new TextBox { Header = "Přenosová fráze / 6místný PIN", PlaceholderText = "Zadejte frázi nebo klikněte na Vygenerovat" };
        var genPassButton = new Button { Content = "Vygenerovat bezpečnou frázi (120 bitů)" };
        var qrKeyBox = new TextBox { Header = "qr_key_hex (jen pro Import Multi-QR, 64 hex)", Visibility = Visibility.Collapsed };
        var framesBox = new TextBox { Header = "Base45 Multi-QR rámce (1 rámec na řádek)", AcceptsReturn = true, MinHeight = 90, Visibility = Visibility.Collapsed };
        var resultText = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12 };

        modeCombo.SelectionChanged += (_, _) =>
        {
            int idx = modeCombo.SelectedIndex;
            genPassButton.Visibility = idx == 0 ? Visibility.Visible : Visibility.Collapsed;
            qrKeyBox.Visibility = idx == 3 ? Visibility.Visible : Visibility.Collapsed;
            framesBox.Visibility = idx == 3 ? Visibility.Visible : Visibility.Collapsed;
            passphraseBox.Header = idx is 2 or 3 ? "6místný přenosový PIN" : "Přenosová fráze (.aptotp)";
        };

        genPassButton.Click += async (_, _) =>
        {
            try
            {
                passphraseBox.Text = await _enclave.GeneratePassphraseAsync().ConfigureAwait(true);
            }
            catch (Exception ex)
            {
                resultText.Text = ex.Message;
            }
        };

        var panel = new StackPanel { Spacing = 10, MinWidth = 420 };
        panel.Children.Add(modeCombo);
        panel.Children.Add(passphraseBox);
        panel.Children.Add(genPassButton);
        panel.Children.Add(qrKeyBox);
        panel.Children.Add(framesBox);
        panel.Children.Add(resultText);

        var dialog = new ContentDialog
        {
            Title = "TOTP Migrace (.aptotp / Multi-QR)",
            Content = new ScrollViewer { Content = panel },
            PrimaryButtonText = "Provést",
            CloseButtonText = "Zavřít",
            XamlRoot = XamlRoot
        };

        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            ContentDialogButtonClickDeferral deferral = args.GetDeferral();
            try
            {
                _autoLockRemainingSec = TotpPipeConstants.AutoLockSeconds;
                int mode = modeCombo.SelectedIndex;
                string secret = passphraseBox.Text.Trim();

                if (mode == 0)
                {
                    if (string.IsNullOrWhiteSpace(secret))
                    {
                        resultText.Text = "Zadejte nebo vygenerujte přenosovou frázi.";
                        return;
                    }
                    byte[] archive = await _enclave.ExportAptotpAsync(secret).ConfigureAwait(true);
                    var savePicker = new FileSavePicker { SuggestedFileName = "apchat-totp-backup" };
                    savePicker.FileTypeChoices.Add("APChat TOTP archiv", new List<string> { ".aptotp" });
                    if (App.MainWindowHandle != IntPtr.Zero)
                    {
                        InitializeWithWindow.Initialize(savePicker, App.MainWindowHandle);
                    }
                    StorageFile? file = await savePicker.PickSaveFileAsync();
                    if (file is not null)
                    {
                        await File.WriteAllBytesAsync(file.Path, archive).ConfigureAwait(true);
                        resultText.Text = $"Archiv .aptotp uložen ({archive.Length} B) → {file.Name}";
                    }
                }
                else if (mode == 1)
                {
                    if (string.IsNullOrWhiteSpace(secret))
                    {
                        resultText.Text = "Zadejte přenosovou frázi archivu .aptotp.";
                        return;
                    }
                    var openPicker = new FileOpenPicker();
                    openPicker.FileTypeFilter.Add(".aptotp");
                    openPicker.FileTypeFilter.Add("*");
                    if (App.MainWindowHandle != IntPtr.Zero)
                    {
                        InitializeWithWindow.Initialize(openPicker, App.MainWindowHandle);
                    }
                    StorageFile? file = await openPicker.PickSingleFileAsync();
                    if (file is not null)
                    {
                        byte[] data = await File.ReadAllBytesAsync(file.Path).ConfigureAwait(true);
                        TotpImportResult imported = await _enclave.ImportAptotpAsync(data, secret).ConfigureAwait(true);
                        resultText.Text = $"Import dokončen: přidáno {imported.Added}, přeskočeno duplicit {imported.SkippedDuplicates}.";
                        await RefreshCodesAsync().ConfigureAwait(true);
                    }
                }
                else if (mode == 2)
                {
                    if (secret.Length != 6 || !secret.All(char.IsDigit))
                    {
                        resultText.Text = "Pro Multi-QR export zadejte přesně 6místný PIN.";
                        return;
                    }
                    TotpMultiQrExportResult mq = await _enclave.ExportMultiQrAsync(secret).ConfigureAwait(true);
                    resultText.Text = $"Transfer ID: {mq.TransferId}\nqr_key_hex: {mq.QrKeyHex}\nPočet QR rámců: {mq.Frames.Count}\n\n"
                        + string.Join("\n", mq.Frames);
                }
                else if (mode == 3)
                {
                    string qrKey = qrKeyBox.Text.Trim();
                    string[] frames = framesBox.Text
                        .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (frames.Length == 0 || qrKey.Length != 64 || secret.Length != 6)
                    {
                        resultText.Text = "Zadejte Base45 rámce, 64znakový qr_key_hex a 6místný PIN.";
                        return;
                    }
                    TotpImportResult imported = await _enclave.ImportMultiQrAsync(frames, qrKey, secret).ConfigureAwait(true);
                    resultText.Text = $"Multi-QR import dokončen: přidáno {imported.Added}, přeskočeno duplicit {imported.SkippedDuplicates}.";
                    await RefreshCodesAsync().ConfigureAwait(true);
                }
            }
            catch (Exception ex)
            {
                resultText.Text = ex.Message;
                ShowError(ex.Message);
            }
            finally
            {
                deferral.Complete();
            }
        };

        await dialog.ShowAsync();
        passphraseBox.Text = string.Empty;
    }

    private void OnDismissErrorClick(object sender, RoutedEventArgs e)
    {
        TotpErrorBanner.Visibility = Visibility.Collapsed;
    }

    private void ShowError(string message)
    {
        TotpErrorText.Text = message;
        TotpErrorBanner.Visibility = Visibility.Visible;
    }
}
