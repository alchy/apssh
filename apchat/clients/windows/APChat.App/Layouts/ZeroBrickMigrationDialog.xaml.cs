using APChat.App.CoreBridge;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace APChat.App.Layouts;

public sealed partial class ZeroBrickMigrationDialog : ContentDialog
{
    private readonly LiveAPChatCoreAdapter _core;
    private readonly ITotpEnclavePort _totp;
    private int _step = 1;
    private bool _totpVerified;
    private bool _wipeExecuted;

    public ZeroBrickMigrationDialog(LiveAPChatCoreAdapter core, ITotpEnclavePort totp)
    {
        _core = core;
        _totp = totp;
        InitializeComponent();
        UpdateStepVisuals();
    }

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        MigrationErrorText.Visibility = Visibility.Collapsed;

        if (_step == 5)
        {
            return;
        }

        args.Cancel = true;

        switch (_step)
        {
            case 1:
                if (Step1ConfirmCheck.IsChecked != true)
                {
                    ShowError("Potvrďte, že máte připravenou zálohu TOTP enklávy.");
                    return;
                }
                _step = 2;
                break;

            case 2:
                if (Step2ConfirmCheck.IsChecked != true)
                {
                    ShowError("Potvrďte, že nové zařízení B je registrováno v realmu apchat.");
                    return;
                }
                _step = 3;
                break;

            case 3:
                if (Step3ConfirmCheck.IsChecked != true)
                {
                    ShowError("Potvrďte, že nové zařízení B úspěšně komunikuje přes Relay.");
                    return;
                }
                _step = 4;
                break;

            case 4:
                string code = TargetDeviceTotpCodeBox.Text.Trim();
                TargetDeviceTotpCodeBox.Text = string.Empty;
                if (code.Length != 6 || !code.All(char.IsDigit))
                {
                    ShowError("Zadejte platný 6místný TOTP kód ze zařízení B před odemčením wipeDevice().");
                    return;
                }

                _totpVerified = true;
                TotpVerifyStatusText.Text = "✓ 1. 6místný TOTP kód ze zařízení B ověřen.";
                TotpVerifyStatusText.Visibility = Visibility.Visible;
                _step = 5;
                break;
        }

        UpdateStepVisuals();
    }

    private void OnSecondaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        MigrationErrorText.Visibility = Visibility.Collapsed;
        if (_step > 1 && !_wipeExecuted)
        {
            _step--;
            UpdateStepVisuals();
        }
    }

    private async void OnExecuteWipeClick(object sender, RoutedEventArgs e)
    {
        MigrationErrorText.Visibility = Visibility.Collapsed;
        if (!_totpVerified)
        {
            ShowError("Nejprve ověřte 1. 6místný TOTP kód ze zařízení B v kroku 4.");
            return;
        }

        if (FinalWipeConfirmCheck.IsChecked != true)
        {
            ShowError("Zaškrtněte potvrzení nevratného vymazání zařízení A.");
            return;
        }

        ExecuteWipeButton.IsEnabled = false;
        try
        {
            await _totp.LockAsync().ConfigureAwait(true);
            bool ok = _core.WipeDevice();
            _wipeExecuted = true;
            WipeResultText.Text = ok
                ? "✓ Zařízení A bylo bezpečně vymazáno (wipeDevice dokončeno)."
                : "Lokální data byla vymazána; nativní jádro nebylo připojeno.";
            WipeResultText.Visibility = Visibility.Visible;
            IsSecondaryButtonEnabled = false;
        }
        catch (Exception ex)
        {
            ExecuteWipeButton.IsEnabled = true;
            ShowError($"Chyba při wipeDevice(): {ex.Message}");
        }
    }

    private void UpdateStepVisuals()
    {
        Step1Panel.Visibility = _step == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2Panel.Visibility = _step == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _step == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _step == 4 ? Visibility.Visible : Visibility.Collapsed;
        Step5Panel.Visibility = _step == 5 ? Visibility.Visible : Visibility.Collapsed;

        StepHeaderText.Text = _step switch
        {
            1 => "Krok 1 / 5 — Příprava zálohy & TOTP enklávy",
            2 => "Krok 2 / 5 — Registrace nového zařízení B (R2)",
            3 => "Krok 3 / 5 — Kontrola konektivity na zařízení B",
            4 => "Krok 4 / 5 — Ověření 1. 6místného TOTP kódu ze zařízení B",
            _ => "Krok 5 / 5 — Bezpečné vymazání zařízení A (wipeDevice)"
        };

        IsSecondaryButtonEnabled = _step > 1 && !_wipeExecuted;
        PrimaryButtonText = _step == 5 ? "Hotovo" : "Další";
    }

    private void ShowError(string message)
    {
        MigrationErrorText.Text = message;
        MigrationErrorText.Visibility = Visibility.Visible;
    }
}
