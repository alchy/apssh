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

    private void ClearSensitiveInputs()
    {
        TotpCodeBox.Text = string.Empty;
    }

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        if (_step == 4)
        {
            ClearSensitiveInputs();
            return;
        }

        args.Cancel = true;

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
            }
            else if (_step == 2)
            {
                if (string.IsNullOrWhiteSpace(AccountEmailBox.Text))
                {
                    ClearSensitiveInputs();
                    ShowError("Zadejte účet v realmu apssh.");
                    return;
                }
                ClearSensitiveInputs();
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
            ClearSensitiveInputs();
            ShowError(ex.Message);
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
            ErrorText.Visibility = Visibility.Collapsed;
            UpdateVisuals();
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
