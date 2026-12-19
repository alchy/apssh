using System.Security.Cryptography;
using APSSH.App.CoreBridge;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace APSSH.App.Layouts;

public sealed partial class DeviceRegistrationWizardDialog : ContentDialog
{
    private readonly WindowsTpmKeyAdapter _tpmKeys;
    private int _step = 1;

    public DeviceRegistrationWizardDialog(WindowsTpmKeyAdapter tpmKeys)
    {
        _tpmKeys = tpmKeys;
        InitializeComponent();
        UpdateVisuals();
    }

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        if (_step == 4)
        {
            return;
        }

        args.Cancel = true;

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
                if (string.IsNullOrWhiteSpace(AccountEmailBox.Text))
                {
                    ShowError("Zadejte účet v realmu apssh.");
                    return;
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
                ResultSummaryText.Text =
                    $"Realm: apssh\nZařízení: {DeviceNameBox.Text.Trim()}\nRelay: {PrimaryRelayBox.Text.Trim()}\nSHA-256 device_id: {fp}";
                _step = 4;
            }

            UpdateVisuals();
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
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
            ErrorText.Visibility = Visibility.Collapsed;
            UpdateVisuals();
        }
    }

    private void UpdateVisuals()
    {
        Step1Panel.Visibility = _step == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2Panel.Visibility = _step == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _step == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _step == 4 ? Visibility.Visible : Visibility.Collapsed;

        StepHeaderText.Text = _step switch
        {
            1 => "Krok 1 / 4 — Gateway & Relay (realm: apssh)",
            2 => "Krok 2 / 4 — Účet & TOTP (realm: apssh)",
            3 => "Krok 3 / 4 — TPM 2.0 ECDSA P-256 & Název zařízení",
            _ => "Krok 4 / 4 — Hotovo"
        };

        IsSecondaryButtonEnabled = _step > 1 && _step < 4;
        PrimaryButtonText = _step == 4 ? "Dokončit" : "Další";
    }

    private void ShowError(string msg)
    {
        ErrorText.Text = msg;
        ErrorText.Visibility = Visibility.Visible;
    }
}
