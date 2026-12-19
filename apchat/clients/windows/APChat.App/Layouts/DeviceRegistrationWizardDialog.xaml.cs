using System.Security.Cryptography;
using APChat.App.CoreBridge;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace APChat.App.Layouts;

public sealed partial class DeviceRegistrationWizardDialog : ContentDialog
{
    private const string Realm = "apchat";
    private readonly ITotpEnclavePort _totpEnclave;
    private readonly WindowsTpmKeyAdapter _tpmKeys;
    private readonly LiveAPChatCoreAdapter? _core;
    private int _step = 1;

    public bool RegistrationCompleted { get; private set; }

    public DeviceRegistrationWizardDialog(
        ITotpEnclavePort totpEnclave,
        WindowsTpmKeyAdapter tpmKeys,
        LiveAPChatCoreAdapter? core = null)
    {
        _totpEnclave = totpEnclave;
        _tpmKeys = tpmKeys;
        _core = core;
        InitializeComponent();

        if (_core is not null)
        {
            if (!string.IsNullOrWhiteSpace(_core.Settings.PrimaryRelay))
            {
                PrimaryRelayBox.Text = _core.Settings.PrimaryRelay;
            }
            if (!string.IsNullOrWhiteSpace(_core.Settings.PrimaryServiceKeyHex))
            {
                PrimaryKeyBox.Text = _core.Settings.PrimaryServiceKeyHex;
            }
            if (!string.IsNullOrWhiteSpace(_core.Settings.SecondaryRelay))
            {
                SecondaryRelayBox.Text = _core.Settings.SecondaryRelay;
            }
            if (!string.IsNullOrWhiteSpace(_core.Settings.SecondaryServiceKeyHex))
            {
                SecondaryKeyBox.Text = _core.Settings.SecondaryServiceKeyHex;
            }
        }

        UpdateStepVisuals();
    }

    private bool IsR2Mode => RegistrationModeCombo.SelectedIndex == 1;

    private void OnRegistrationModeChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateStep2ModePanels();
    }

    private void UpdateStep2ModePanels()
    {
        if (R1TotpPanel is null || R2TotpPanel is null)
        {
            return;
        }

        R1TotpPanel.Visibility = IsR2Mode ? Visibility.Collapsed : Visibility.Visible;
        R2TotpPanel.Visibility = IsR2Mode ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ClearSensitiveInputs()
    {
        TotpUriBox.Password = string.Empty;
        EnclavePinBox.Password = string.Empty;
        R2TotpCodeBox.Text = string.Empty;
    }

    private async Task RefreshEnclaveStatusAsync()
    {
        try
        {
            TotpStatusResponse status = await _totpEnclave.GetStatusAsync().ConfigureAwait(true);
            EnclaveUnlockPanel.Visibility = status.IsUnlocked ? Visibility.Collapsed : Visibility.Visible;
        }
        catch
        {
            EnclaveUnlockPanel.Visibility = Visibility.Visible;
        }
    }

    private async void OnUnlockEnclaveClick(object sender, RoutedEventArgs e)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;
        string pin = EnclavePinBox.Password.Trim();
        EnclavePinBox.Password = string.Empty;

        if (pin.Length < 6)
        {
            ShowError("Zadejte alespoň 6místný PIN TOTP enklávy.");
            return;
        }

        try
        {
            TotpOperationResult res = await _totpEnclave.UnlockWithPinAsync(pin).ConfigureAwait(true);
            if (res.Ok)
            {
                EnclaveUnlockPanel.Visibility = Visibility.Collapsed;
            }
            else
            {
                ShowError(res.Error ?? "Odemčení TOTP enklávy selhalo. Pokud trezor neexistuje, založte nový PIN.");
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnCreateEnclavePinClick(object sender, RoutedEventArgs e)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;
        string pin = EnclavePinBox.Password.Trim();
        EnclavePinBox.Password = string.Empty;

        if (pin.Length < 6)
        {
            ShowError("Nový PIN TOTP enklávy musí mít alespoň 6 znaků.");
            return;
        }

        try
        {
            TotpOperationResult res = await _totpEnclave.CreatePinAsync(pin).ConfigureAwait(true);
            if (res.Ok)
            {
                EnclaveUnlockPanel.Visibility = Visibility.Collapsed;
            }
            else
            {
                ShowError(res.Error ?? "Nepodařilo se založit PIN TOTP enklávy.");
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;

        if (_step == 4)
        {
            ClearSensitiveInputs();
            return;
        }

        args.Cancel = true;
        ContentDialogButtonClickDeferral deferral = args.GetDeferral();
        try
        {
            if (_step == 1)
            {
                if (!TryValidateHostPort(PrimaryRelayBox.Text))
                {
                    ShowError("Zadejte platnou adresu primárního relay ve formátu host:port (port 1–65535).");
                    return;
                }

                if (!TryParseValidX25519Key(PrimaryKeyBox.Text, out byte[] primaryKey))
                {
                    ShowError("Primární X25519 service_key musí být přesně 64 hex znaků (32 nenulových bajtů).");
                    return;
                }

                if (!string.IsNullOrWhiteSpace(SecondaryRelayBox.Text))
                {
                    if (!TryValidateHostPort(SecondaryRelayBox.Text))
                    {
                        ShowError("Zadejte platnou adresu sekundárního relay ve formátu host:port (port 1–65535).");
                        return;
                    }

                    if (!TryParseValidX25519Key(SecondaryKeyBox.Text, out byte[] secondaryKey))
                    {
                        ShowError("Při zadaném sekundárním relay je povinný platný 32B nenulový X25519 service_key (64 hex).");
                        return;
                    }

                    if (CryptographicOperations.FixedTimeEquals(primaryKey, secondaryKey))
                    {
                        ShowError("Sekundární relay musí mít vlastní nezávislý X25519 service_key (nikdy sdílený).");
                        return;
                    }
                }

                _step = 2;
                UpdateStep2ModePanels();
                await RefreshEnclaveStatusAsync().ConfigureAwait(true);
            }
            else if (_step == 2)
            {
                string totpUri = TotpUriBox.Password.Trim();
                string r2Code = R2TotpCodeBox.Text.Trim();
                try
                {
                    if (string.IsNullOrWhiteSpace(AccountEmailBox.Text))
                    {
                        ShowError("Zadejte účet na Gateway.");
                        return;
                    }

                    if (IsR2Mode)
                    {
                        if (r2Code.Length != 6 || !r2Code.All(char.IsDigit))
                        {
                            ShowError("V režimu R2 zadejte platný 6místný jednorázový TOTP kód.");
                            return;
                        }
                    }
                    else if (!string.IsNullOrWhiteSpace(totpUri))
                    {
                        if (!TryValidateOtpAuthIssuerForRealm(totpUri, Realm, out string? parsedIssuer))
                        {
                            ShowError($"Neplatné otpauth:// URI nebo issuer '{parsedIssuer ?? "(chybí)"}' neodpovídá realmu '{Realm}'.");
                            return;
                        }

                        // Delegace zalozeni 1. TOTP zaznamu primo do izolovaneho procesu APChat.TotpHelper.
                        await _totpEnclave.AddOtpAuthUriAsync(totpUri).ConfigureAwait(true);
                    }
                }
                finally
                {
                    ClearSensitiveInputs();
                }
                _step = 3;
            }
            else if (_step == 3)
            {
                if (string.IsNullOrWhiteSpace(DeviceNameBox.Text))
                {
                    ShowError("Zadejte název zařízení.");
                    return;
                }

                string fp;
                try
                {
                    fp = _tpmKeys.EnsureHardwareKeyAndGetFingerprintHex();
                }
                catch (CryptographicException ex)
                {
                    _core?.ReportTpmError(ex.Message);
                    ShowError(ex.Message);
                    return;
                }

                _core?.MarkAccountRegistered(
                    AccountEmailBox.Text.Trim(),
                    DeviceNameBox.Text.Trim(),
                    fp,
                    PrimaryRelayBox.Text.Trim(),
                    PrimaryKeyBox.Text.Trim(),
                    string.IsNullOrWhiteSpace(SecondaryRelayBox.Text) ? null : SecondaryRelayBox.Text.Trim(),
                    string.IsNullOrWhiteSpace(SecondaryKeyBox.Text) ? null : SecondaryKeyBox.Text.Trim());

                RegistrationCompleted = true;
                CompletionTitleText.Text = IsR2Mode
                    ? "Zařízení bylo přidáno k existujícímu účtu (R2 · realm: apchat)."
                    : "Registrace nového účtu a zařízení dokončena (R1 · realm: apchat).";
                DeviceFingerprintText.Text = fp;
                _step = 4;
            }

            UpdateStepVisuals();
        }
        catch (Exception ex)
        {
            ClearSensitiveInputs();
            ShowError(ex.Message);
        }
        finally
        {
            deferral.Complete();
        }
    }

    public static bool TryValidateHostPort(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.Any(char.IsWhiteSpace))
        {
            return false;
        }

        string host;
        string portText;
        if (trimmed.StartsWith('['))
        {
            int closeIdx = trimmed.IndexOf(']');
            if (closeIdx <= 1 || closeIdx + 2 >= trimmed.Length || trimmed[closeIdx + 1] != ':')
            {
                return false;
            }
            host = trimmed.Substring(1, closeIdx - 1);
            portText = trimmed.Substring(closeIdx + 2);
        }
        else
        {
            int colonIdx = trimmed.LastIndexOf(':');
            if (colonIdx <= 0 || colonIdx + 1 >= trimmed.Length)
            {
                return false;
            }
            host = trimmed.Substring(0, colonIdx);
            portText = trimmed.Substring(colonIdx + 1);
            if (host.Contains(':'))
            {
                return false;
            }
        }

        return !string.IsNullOrWhiteSpace(host)
            && int.TryParse(portText, out int port)
            && port >= 1 && port <= 65535;
    }

    public static bool TryValidateOtpAuthIssuerForRealm(string otpAuthUri, string expectedRealm, out string? issuer)
    {
        issuer = null;
        if (!Uri.TryCreate(otpAuthUri, UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, "otpauth", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(uri.Host, "totp", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string query = uri.Query.TrimStart('?');
        foreach (string part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }
            string key = Uri.UnescapeDataString(part.Substring(0, eq));
            string val = Uri.UnescapeDataString(part.Substring(eq + 1));
            if (string.Equals(key, "issuer", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(val))
            {
                issuer = val.Trim();
                break;
            }
        }

        if (issuer is null)
        {
            string path = Uri.UnescapeDataString(uri.AbsolutePath.Trim('/'));
            int colon = path.IndexOf(':');
            if (colon > 0)
            {
                issuer = path.Substring(0, colon).Trim();
            }
        }

        return issuer is not null && string.Equals(issuer, expectedRealm, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryParseValidX25519Key(string? hexText, out byte[] keyBytes)
    {
        keyBytes = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(hexText))
        {
            return false;
        }

        string trimmed = hexText.Trim();
        if (trimmed.Length != 64)
        {
            return false;
        }

        try
        {
            byte[] decoded = Convert.FromHexString(trimmed);
            if (decoded.Length != 32 || !decoded.Any(b => b != 0))
            {
                return false;
            }

            keyBytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private void OnSecondaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        ClearSensitiveInputs();
        if (_step > 1)
        {
            _step--;
            WizardErrorText.Visibility = Visibility.Collapsed;
            UpdateStepVisuals();
        }
    }

    private void OnCloseButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        ClearSensitiveInputs();
    }

    private void OnDialogClosing(ContentDialog sender, ContentDialogClosingEventArgs args)
    {
        ClearSensitiveInputs();
    }

    private void UpdateStepVisuals()
    {
        Step1Panel.Visibility = _step == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2Panel.Visibility = _step == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _step == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _step == 4 ? Visibility.Visible : Visibility.Collapsed;

        StepIndicatorText.Text = _step switch
        {
            1 => "Krok 1 / 4 — Režim R1/R2 & Relay",
            2 => IsR2Mode ? "Krok 2 / 4 — Účet & R2 ověření TOTP kódem" : "Krok 2 / 4 — Účet & R1 založení TOTP enklávy",
            3 => "Krok 3 / 4 — TPM 2.0 ECDSA P-256 & Název zařízení",
            _ => "Krok 4 / 4 — Hotovo"
        };

        IsSecondaryButtonEnabled = _step > 1 && _step < 4;
        PrimaryButtonText = _step == 4 ? "Dokončit" : "Další";
    }

    private void ShowError(string message)
    {
        WizardErrorText.Text = message;
        WizardErrorText.Visibility = Visibility.Visible;
    }
}
