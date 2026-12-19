using APChat.App.CoreBridge;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Devices.Enumeration;

namespace APChat.App.Layouts;

public sealed partial class QrPairingDialog : ContentDialog
{
    private readonly LiveAPChatCoreAdapter _core;
    private readonly DispatcherTimer _ttlTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private InviteCreateResult? _activeInvite;
    private InviteVerifyResult? _pendingVerify;
    private int _remainingSec;

    public bool ContactAdded { get; private set; }

    public QrPairingDialog(LiveAPChatCoreAdapter core)
    {
        _core = core;
        InitializeComponent();
        _ttlTimer.Tick += OnTtlTick;
        GenerateNewInvite();
        _ = ProbeCameraAvailabilityAsync();
    }

    private async Task ProbeCameraAvailabilityAsync()
    {
        try
        {
            DeviceInformationCollection cameras = await DeviceInformation.FindAllAsync(DeviceClass.VideoCapture);
            if (cameras.Count > 0)
            {
                CameraStatusText.Text = $"Kamera připravena ({cameras[0].Name}) · QR skenování i 41zn. Base32 aktivní.";
            }
            else
            {
                CameraStatusText.Text = "Kamera nebyla nalezena — použijte záložní 41znakový Crockford Base32 kód níže.";
            }
        }
        catch
        {
            CameraStatusText.Text = "Přístup ke kameře není dostupný — použit bezpečný 41znakový Crockford Base32 fallback.";
        }
    }

    private void GenerateNewInvite()
    {
        if (_activeInvite is not null)
        {
            _core.CancelContactInvite(_activeInvite.InviteId);
        }

        _activeInvite = _core.CreateContactInvite();
        QrPayloadText.Text = _activeInvite.QrPayload;
        OwnBase32Box.Text = _activeInvite.CodeBase32;
        _remainingSec = Math.Max(1, _activeInvite.ExpiresInSeconds);
        UpdateCountdownLabel();
        _ttlTimer.Start();
    }

    private void OnTtlTick(object? sender, object e)
    {
        _remainingSec--;
        if (_remainingSec <= 0)
        {
            _ttlTimer.Stop();
            CountdownText.Text = "Platnost pozvánky vypršela (00:00) — klikněte na Obnovit.";
            return;
        }

        UpdateCountdownLabel();
    }

    private void UpdateCountdownLabel()
    {
        int mins = _remainingSec / 60;
        int secs = _remainingSec % 60;
        CountdownText.Text = $"Platnost pozvánky: {mins:D2}:{secs:D2}";
    }

    private void OnRefreshInviteClick(object sender, RoutedEventArgs e)
    {
        PairingErrorText.Visibility = Visibility.Collapsed;
        GenerateNewInvite();
    }

    private void OnVerifyPeerCodeClick(object sender, RoutedEventArgs e)
    {
        PairingErrorText.Visibility = Visibility.Collapsed;
        string peerCode = PeerCodeBox.Text.Trim();
        if (peerCode.Length < 16)
        {
            ShowError("Zadejte platný naskenovaný QR řetězec nebo 41znakový Crockford Base32 kód protistrany.");
            return;
        }

        _pendingVerify = _core.AcceptContactInvite(peerCode);
        SafetyCodeText.Text = FormatHexGroups(_pendingVerify.SafetyCodeHex64);
        PairingStepPanel.Visibility = Visibility.Collapsed;
        SafetyVerifyPanel.Visibility = Visibility.Visible;
    }

    private void OnConfirmSafetyCodeClick(object sender, RoutedEventArgs e)
    {
        if (_pendingVerify is null)
        {
            return;
        }

        string displayName = string.IsNullOrWhiteSpace(PeerNameBox.Text)
            ? _pendingVerify.PeerDisplayName
            : PeerNameBox.Text.Trim();
        _core.CompleteContactInvite(_pendingVerify.InviteId, displayName);
        ContactAdded = true;
        _ttlTimer.Stop();
        Hide();
    }

    private void OnRejectSafetyCodeClick(object sender, RoutedEventArgs e)
    {
        if (_pendingVerify is not null)
        {
            _core.RejectContactInvite(_pendingVerify.InviteId);
            _pendingVerify = null;
        }

        SafetyVerifyPanel.Visibility = Visibility.Collapsed;
        PairingStepPanel.Visibility = Visibility.Visible;
        ShowError("Párování bylo okamžitě zamítnuto (invite_reject) z důvodu neshody bezpečnostního kódu!");
        GenerateNewInvite();
    }

    private void OnDialogClosing(ContentDialog sender, ContentDialogClosingEventArgs args)
    {
        _ttlTimer.Stop();
    }

    private static string FormatHexGroups(string hex64)
    {
        if (string.IsNullOrWhiteSpace(hex64))
        {
            return string.Empty;
        }

        var parts = new List<string>();
        for (int i = 0; i < hex64.Length; i += 4)
        {
            int len = Math.Min(4, hex64.Length - i);
            parts.Add(hex64.Substring(i, len));
        }
        return string.Join(" ", parts);
    }

    private void ShowError(string message)
    {
        PairingErrorText.Text = message;
        PairingErrorText.Visibility = Visibility.Visible;
    }
}
