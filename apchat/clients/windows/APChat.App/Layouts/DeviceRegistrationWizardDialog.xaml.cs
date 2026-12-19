using System.Security.Cryptography;
using APChat.App.CoreBridge;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace APChat.App.Layouts;

public sealed partial class DeviceRegistrationWizardDialog : ContentDialog
{
    private readonly ITotpEnclavePort _totpEnclave;
    private readonly WindowsTpmKeyAdapter _tpmKeys;
    private int _step = 1;

    public DeviceRegistrationWizardDialog(ITotpEnclavePort totpEnclave, WindowsTpmKeyAdapter tpmKeys)
    {
        _totpEnclave = totpEnclave;
        _tpmKeys = tpmKeys;
        InitializeComponent();
        UpdateStepVisuals();
    }

    private async void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        WizardErrorText.Visibility = Visibility.Collapsed;

        if (_step == 4)
        {
            return;
        }

        args.Cancel = true;
        ContentDialogButtonClickDeferral deferral = args.GetDeferral();
        try
        {
            if (_step == 1)
            {
                if (string.IsNullOrWhiteSpace(PrimaryRelayBox.Text))
                {
                    ShowError("Zadejte adresu primárního relay.");
                    return;
                }

                if (!TryParseValidX25519Key(PrimaryKeyBox.Text, out byte[] primaryKey))
                {
                    ShowError("Primární X25519 service_key musí být přesně 64 hex znaků (32 nenulových bajtů).");
                    return;
                }

                if (!string.IsNullOrWhiteSpace(SecondaryRelayBox.Text))
                {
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
            }
            else if (_step == 2)
            {
                string totpUri = TotpUriBox.Password.Trim();
                try
                {
                    if (!string.IsNullOrWhiteSpace(totpUri))
                    {
                        // Delegate 1st TOTP entry creation directly to isolated TOTP enclave process.
                        await _totpEnclave.AddOtpAuthUriAsync(totpUri).ConfigureAwait(true);
                    }
                }
                finally
                {
                    // Immediately clear secret URI from PasswordBox control.
                    TotpUriBox.Password = string.Empty;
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

                string fp = _tpmKeys.EnsureHardwareKeyAndGetFingerprintHex();
                DeviceFingerprintText.Text = fp;
                _step = 4;
            }

            UpdateStepVisuals();
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            deferral.Complete();
        }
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
        if (_step > 1)
        {
            _step--;
            WizardErrorText.Visibility = Visibility.Collapsed;
            UpdateStepVisuals();
        }
    }

    private void UpdateStepVisuals()
    {
        Step1Panel.Visibility = _step == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2Panel.Visibility = _step == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _step == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _step == 4 ? Visibility.Visible : Visibility.Collapsed;

        StepIndicatorText.Text = _step switch
        {
            1 => "Krok 1 / 4 — Gateway & Relay",
            2 => "Krok 2 / 4 — Účet & TOTP enkláva",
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
