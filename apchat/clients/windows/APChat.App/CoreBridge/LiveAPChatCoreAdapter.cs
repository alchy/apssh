using System.Collections.ObjectModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.UI.Dispatching;
using Microsoft.Win32.SafeHandles;

namespace APChat.App.CoreBridge;

public enum PresenceKind
{
    Online,
    Sleep,
    Offline
}

public enum DiagnosticKind
{
    None,
    OfflineDns,
    MitmPinMismatch,
    TotpLockout,
    SecondaryFailover,
    TpmKeystoreError,
    StorageCorruptedOrFull
}

public sealed record DiagnosticBannerState(
    DiagnosticKind Kind,
    string Title,
    string Detail,
    int RetryAfterSeconds = 0,
    bool CanDismiss = true);

public sealed record AppSettingsModel(
    string PrimaryRelay,
    string PrimaryServiceKeyHex,
    string SecondaryRelay,
    string SecondaryServiceKeyHex,
    bool HideNotificationPreview,
    bool OnlineAlertEnabled,
    bool SoundMessagesEnabled,
    bool SoundCallsEnabled,
    bool SoundAlarmsEnabled,
    string AudioProfile,
    bool AdaptiveVideoEnabled,
    bool StripExifGps,
    string ThemeMode,
    string ColorPalette,
    string WallpaperKind,
    double SurfaceAlpha);

public sealed record InviteCreateResult(
    string InviteId,
    string CodeBase32,
    string QrPayload,
    int ExpiresInSeconds);

public sealed record InviteVerifyResult(
    string InviteId,
    string PeerDisplayName,
    string SafetyCodeHex64);

public sealed record ContactModel(
    string Id,
    string DisplayName,
    string Handle,
    string? Company,
    string? Email,
    string? Phone,
    PresenceKind Presence,
    string? LastSeenText,
    bool IsBlocked,
    bool SharePresenceWithContact,
    Dictionary<string, string> CustomAttributes)
{
    public string InlinePresenceGlyph => Presence switch
    {
        PresenceKind.Online => "●",
        PresenceKind.Sleep => "☾",
        _ => "○"
    };
}

public sealed record ChatSummaryModel(
    string ConversationId,
    string Title,
    bool IsGroup,
    int MemberCount,
    PresenceKind Presence,
    string LastMessagePreview,
    string TimestampText,
    int UnreadCount,
    bool IsMuted,
    bool KeyChangedWarning)
{
    public string InlinePresenceGlyph => Presence switch
    {
        PresenceKind.Online => "●",
        PresenceKind.Sleep => "☾",
        _ => "○"
    };
}

public sealed record ChatMessageModel(
    string Id,
    string ConversationId,
    string SenderName,
    bool IsOutgoing,
    string Text,
    string TimestampText,
    bool IsDelivered,
    string? AttachmentName = null,
    long? AttachmentSizeBytes = null,
    bool IsInlineVideo = false);

public sealed record NoteModel(
    string Id,
    string Title,
    string Body,
    string UpdatedText,
    bool IsChecklist,
    string ScopeConversationId);

public sealed record AlarmModel(
    string Id,
    string Title,
    DateTimeOffset FireAtLocal,
    byte RepeatWeekdaysMask,
    bool IsRinging)
{
    public string TimeText => FireAtLocal.ToString("HH:mm");
    public bool IsRepeating => RepeatWeekdaysMask != 0;
}

public sealed record DeviceRecordModel(
    string DeviceIdHex,
    string Name,
    string DeviceClass,
    bool IsThisDevice,
    bool IsOnline,
    string AddedAtText);

/// <summary>
/// Udalostmi rizeny most nad apchat_v2.dll (nulovy polling pres apchat_v2_set_wake_callback).
/// Udrzuje striktne nezavisle stavy IsInvisible vs IsSleep, per-konverzacni historii,
/// 6stavovou diagnostiku a Win32 HANDLE import priloh bez MSVC CRT fd.
/// </summary>
public sealed class LiveAPChatCoreAdapter : IDisposable
{
    private IntPtr _serviceHandle = IntPtr.Zero;
    private APChatV2Interop.WakeCallback? _pinnedWakeCallback;
    private readonly ReaderWriterLockSlim _handleLock = new(LockRecursionPolicy.NoRecursion);
    private readonly Dictionary<string, List<ChatMessageModel>> _localMessagesByConversation = new(StringComparer.Ordinal);
    private DispatcherQueue? _dispatcherQueue;
    private string? _storeDir;
    private string? _activeConversationId;
    private int _wakeScheduled;
    private bool _disposed;

    public bool IsNativeConnected
    {
        get
        {
            if (_disposed)
            {
                return false;
            }

            try
            {
                _handleLock.EnterReadLock();
                try
                {
                    return !_disposed && _serviceHandle != IntPtr.Zero;
                }
                finally
                {
                    _handleLock.ExitReadLock();
                }
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Zda uz bylo toto zarizeni registrovano (First-Run brana pro R1/R2 pruvodce).
    /// </summary>
    public bool IsAccountRegistered { get; private set; }

    /// <summary>
    /// Nezávisly globalni stav Neviditelnost. Prepnuti IsSleep NIKDY nemeni IsInvisible.
    /// </summary>
    public bool IsInvisible { get; private set; }

    /// <summary>
    /// Nezávisly stav rezimu Spanek.
    /// </summary>
    public bool IsSleep { get; private set; }

    public AppSettingsModel Settings { get; private set; } = new(
        PrimaryRelay: string.Empty,
        PrimaryServiceKeyHex: string.Empty,
        SecondaryRelay: string.Empty,
        SecondaryServiceKeyHex: string.Empty,
        HideNotificationPreview: true,
        OnlineAlertEnabled: true,
        SoundMessagesEnabled: true,
        SoundCallsEnabled: true,
        SoundAlarmsEnabled: true,
        AudioProfile: "voice_opus",
        AdaptiveVideoEnabled: true,
        StripExifGps: true,
        ThemeMode: "Dark",
        ColorPalette: "Terracotta",
        WallpaperKind: "Outline",
        SurfaceAlpha: 0.90);

    public DiagnosticBannerState ActiveDiagnostic { get; private set; } =
        new(DiagnosticKind.None, string.Empty, string.Empty);

    public APChatStructuredError? LastStructuredError { get; private set; }

    public ObservableCollection<ContactModel> Contacts { get; } = new();
    public ObservableCollection<ChatSummaryModel> Chats { get; } = new();
    public ObservableCollection<ChatMessageModel> ActiveMessages { get; } = new();
    public ObservableCollection<NoteModel> SelfNotes { get; } = new();
    public ObservableCollection<AlarmModel> Alarms { get; } = new();
    public ObservableCollection<DeviceRecordModel> Devices { get; } = new();

    public event EventHandler? PresenceOrAlarmChanged;
    public event EventHandler<string>? CoreEventsDrained;
    public event EventHandler<DiagnosticBannerState>? DiagnosticChanged;
    public event EventHandler? AccountRegistrationChanged;

    public LiveAPChatCoreAdapter()
    {
        _dispatcherQueue = DispatcherQueue.GetForCurrentThread();
        SeedInitialViewState();
    }

    public void AttachDispatcherQueue(DispatcherQueue? dispatcherQueue)
    {
        _dispatcherQueue = dispatcherQueue;
    }

    public bool TryOpenNative(string storeDir, byte[] masterKey32)
    {
        if (masterKey32.Length != 32)
        {
            throw new ArgumentException("Master key must be exactly 32 bytes.", nameof(masterKey32));
        }

        _storeDir = storeDir;
        LoadLocalRegistrationMarker();

        byte[] hexAscii = new byte[64];
        byte[]? configBytes = null;
        MemoryStream? ms = null;
        try
        {
            Directory.CreateDirectory(storeDir);
            EncodeLowerHexAscii(masterKey32, hexAscii);

            ms = new MemoryStream(256);
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("store_dir", storeDir);
                writer.WritePropertyName("master_key_hex");
                writer.WriteStringValue(hexAscii);
                writer.WriteEndObject();
            }

            configBytes = ms.ToArray();

            uint apiVer = APChatV2Interop.apchat_v2_api_version();
            if (apiVer != APChatV2Interop.ExpectedApiVersion)
            {
                ReportDiagnostic(new DiagnosticBannerState(
                    DiagnosticKind.StorageCorruptedOrFull,
                    "Neshoda verze nativního jádra",
                    $"Očekávaná verze ABI {APChatV2Interop.ExpectedApiVersion}, nalezena {apiVer}."));
                return false;
            }

            IntPtr openedHandle = IntPtr.Zero;
            _handleLock.EnterWriteLock();
            try
            {
                if (_disposed || _serviceHandle != IntPtr.Zero)
                {
                    return false;
                }

                int rc = APChatV2Interop.apchat_v2_open(configBytes, (nuint)configBytes.Length, out openedHandle);
                if (rc != APChatV2Interop.ApOk || openedHandle == IntPtr.Zero)
                {
                    CaptureLastStructuredError();
                    return false;
                }

                _pinnedWakeCallback = OnNativeWake;
                APChatV2Interop.apchat_v2_set_wake_callback(openedHandle, _pinnedWakeCallback, IntPtr.Zero);
                _serviceHandle = openedHandle;
            }
            finally
            {
                _handleLock.ExitWriteLock();
            }

            // NIKDY nedrzet _handleLock pres apchat_v2_start (prevence deadlocku s C++ wake callbackem).
            int startRc = APChatV2Interop.apchat_v2_start(openedHandle);
            if (startRc != APChatV2Interop.ApOk)
            {
                CaptureLastStructuredError();
                IntPtr failedHandle = IntPtr.Zero;
                _handleLock.EnterWriteLock();
                try
                {
                    if (_serviceHandle == openedHandle)
                    {
                        APChatV2Interop.apchat_v2_set_wake_callback(openedHandle, null, IntPtr.Zero);
                        _serviceHandle = IntPtr.Zero;
                        failedHandle = openedHandle;
                    }
                }
                finally
                {
                    _handleLock.ExitWriteLock();
                }

                if (failedHandle != IntPtr.Zero)
                {
                    APChatV2Interop.apchat_v2_close(failedHandle);
                    APChatV2Interop.apchat_v2_free(failedHandle);
                }
                return false;
            }

            RefreshAllSnapshots();
            return true;
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (IOException ex)
        {
            ReportDiagnostic(new DiagnosticBannerState(
                DiagnosticKind.StorageCorruptedOrFull,
                "Chyba lokálního úložiště / plný disk",
                ex.Message));
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            if (ms is not null)
            {
                if (ms.TryGetBuffer(out ArraySegment<byte> seg) && seg.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(seg.Array.AsSpan(seg.Offset, seg.Count));
                }
                ms.Dispose();
            }
            CryptographicOperations.ZeroMemory(masterKey32);
            CryptographicOperations.ZeroMemory(hexAscii);
            if (configBytes is not null)
            {
                CryptographicOperations.ZeroMemory(configBytes);
            }
        }
    }

    public string? ReadSnapshotJson(string kind, object? paramsObj = null)
    {
        if (!IsNativeConnected)
        {
            return null;
        }

        string? paramsJson = paramsObj is null ? null : JsonSerializer.Serialize(paramsObj);
        try
        {
            _handleLock.EnterReadLock();
            try
            {
                if (_disposed || _serviceHandle == IntPtr.Zero)
                {
                    return null;
                }

                APChatV2Interop.ApBuffer outBuf = default;
                try
                {
                    int rc;
                    if (string.IsNullOrEmpty(paramsJson))
                    {
                        rc = APChatV2Interop.apchat_v2_snapshot(_serviceHandle, kind, null, 0, out outBuf);
                    }
                    else
                    {
                        rc = APChatV2Interop.WithZeroedUtf8(paramsJson, bytes =>
                            APChatV2Interop.apchat_v2_snapshot(_serviceHandle, kind, bytes, (nuint)bytes.Length, out outBuf));
                    }

                    if (rc != APChatV2Interop.ApOk)
                    {
                        CaptureLastStructuredError();
                        return null;
                    }

                    return APChatV2Interop.ConsumeUtf8Buffer(ref outBuf);
                }
                finally
                {
                    APChatV2Interop.apchat_v2_buffer_free(ref outBuf);
                }
            }
            finally
            {
                _handleLock.ExitReadLock();
            }
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    public void RefreshAllSnapshots()
    {
        if (!IsNativeConnected)
        {
            return;
        }

        string? selfJson = ReadSnapshotJson("self");
        if (!string.IsNullOrWhiteSpace(selfJson))
        {
            TryApplySelfSnapshot(selfJson);
        }

        string? contactsJson = ReadSnapshotJson("contacts");
        if (!string.IsNullOrWhiteSpace(contactsJson))
        {
            TryApplyContactsSnapshot(contactsJson);
        }

        string? convsJson = ReadSnapshotJson("conversations");
        if (!string.IsNullOrWhiteSpace(convsJson))
        {
            TryApplyConversationsSnapshot(convsJson);
        }

        string? settingsJson = ReadSnapshotJson("app_settings");
        if (!string.IsNullOrWhiteSpace(settingsJson))
        {
            TryApplySettingsSnapshot(settingsJson);
        }

        if (!string.IsNullOrWhiteSpace(_activeConversationId))
        {
            LoadConversationHistory(_activeConversationId);
        }
    }

    /// <summary>
    /// Vzdy vycisti ActiveMessages a nacte zpravy pro zvolenou konverzaci ze ziveho jadra
    /// (apchat_v2_snapshot("history", ...)) nebo z per-konverzacni cache v rezimu nahledu.
    /// </summary>
    public void LoadConversationHistory(string conversationId)
    {
        _activeConversationId = conversationId;
        ActiveMessages.Clear();

        if (string.IsNullOrWhiteSpace(conversationId))
        {
            return;
        }

        if (IsNativeConnected)
        {
            string? historyJson = ReadSnapshotJson("history", new { conversation_id = conversationId, limit = 100 });
            if (!string.IsNullOrWhiteSpace(historyJson) && TryParseHistoryIntoActiveMessages(historyJson, conversationId))
            {
                return;
            }
        }

        if (_localMessagesByConversation.TryGetValue(conversationId, out List<ChatMessageModel>? cached))
        {
            foreach (ChatMessageModel msg in cached)
            {
                ActiveMessages.Add(msg);
            }
        }
    }

    /// <summary>
    /// Streamovany import prilohy pres Win32 HANDLE (SafeFileHandle.DangerousGetHandle())
    /// bez pouziti MSVC CRT fd. Nulovy plaintext na disku, MediaGuard strip EXIF/GPS v C++ jadru.
    /// </summary>
    public bool ImportBlobFromFile(string filePath, string conversationId, string mimeHint, string? caption, out string? responseJson)
    {
        responseJson = null;
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath) || string.IsNullOrWhiteSpace(conversationId))
        {
            return false;
        }

        string fileName = Path.GetFileName(filePath);
        long fileLength = new FileInfo(filePath).Length;

        if (!IsNativeConnected)
        {
            var localMsg = new ChatMessageModel(
                Guid.NewGuid().ToString("N"),
                conversationId,
                "Já",
                IsOutgoing: true,
                string.IsNullOrWhiteSpace(caption) ? $"📎 {fileName}" : caption.Trim(),
                DateTimeOffset.Now.ToString("HH:mm"),
                IsDelivered: false,
                AttachmentName: fileName,
                AttachmentSizeBytes: fileLength);
            AppendMessageToConversation(conversationId, localMsg);
            return true;
        }

        using SafeFileHandle handle = File.OpenHandle(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        bool addedRef = false;
        try
        {
            handle.DangerousAddRef(ref addedRef);
            IntPtr win32Handle = handle.DangerousGetHandle();

            _handleLock.EnterReadLock();
            try
            {
                if (_disposed || _serviceHandle == IntPtr.Zero)
                {
                    return false;
                }

                APChatV2Interop.ApBuffer outBuf = default;
                try
                {
                    int rc = APChatV2Interop.apchat_v2_blob_import_handle(
                        _serviceHandle,
                        win32Handle,
                        conversationId,
                        string.IsNullOrWhiteSpace(mimeHint) ? "application/octet-stream" : mimeHint,
                        fileName,
                        caption,
                        out outBuf);
                    if (rc != APChatV2Interop.ApOk)
                    {
                        CaptureLastStructuredError();
                        return false;
                    }

                    responseJson = APChatV2Interop.ConsumeUtf8Buffer(ref outBuf);
                }
                finally
                {
                    APChatV2Interop.apchat_v2_buffer_free(ref outBuf);
                }
            }
            finally
            {
                _handleLock.ExitReadLock();
            }

            var sentMsg = new ChatMessageModel(
                Guid.NewGuid().ToString("N"),
                conversationId,
                "Já",
                IsOutgoing: true,
                string.IsNullOrWhiteSpace(caption) ? $"📎 {fileName}" : caption.Trim(),
                DateTimeOffset.Now.ToString("HH:mm"),
                IsDelivered: true,
                AttachmentName: fileName,
                AttachmentSizeBytes: fileLength);
            AppendMessageToConversation(conversationId, sentMsg);
            return true;
        }
        catch (IOException ex)
        {
            ReportDiagnostic(new DiagnosticBannerState(
                DiagnosticKind.StorageCorruptedOrFull,
                "Chyba při čtení přílohy",
                ex.Message));
            return false;
        }
        finally
        {
            if (addedRef)
            {
                handle.DangerousRelease();
            }
        }
    }

    public void MarkAccountRegistered(
        string accountEmail,
        string deviceName,
        string deviceFingerprintHex,
        string primaryRelay,
        string primaryKeyHex,
        string? secondaryRelay,
        string? secondaryKeyHex)
    {
        IsAccountRegistered = true;

        Settings = Settings with
        {
            PrimaryRelay = primaryRelay.Trim(),
            PrimaryServiceKeyHex = primaryKeyHex.Trim(),
            SecondaryRelay = secondaryRelay?.Trim() ?? string.Empty,
            SecondaryServiceKeyHex = secondaryKeyHex?.Trim() ?? string.Empty
        };
        SaveAppSettings(Settings);

        DeviceRecordModel? existingSelf = Devices.FirstOrDefault(d => d.IsThisDevice);
        if (existingSelf is not null)
        {
            Devices.Remove(existingSelf);
        }
        Devices.Insert(0, new DeviceRecordModel(
            deviceFingerprintHex,
            $"{deviceName.Trim()} (toto zařízení)",
            "computer",
            IsThisDevice: true,
            IsOnline: true,
            AddedAtText: $"Účet {accountEmail.Trim()} · Dnes"));

        PersistLocalRegistrationMarker(accountEmail, deviceName, deviceFingerprintHex);
        AccountRegistrationChanged?.Invoke(this, EventArgs.Empty);
    }

    public void SaveAppSettings(AppSettingsModel updated)
    {
        Settings = updated;
        if (IsNativeConnected)
        {
            DispatchIntent("save_app_settings", new
            {
                primary_relay = updated.PrimaryRelay,
                primary_service_key_hex = updated.PrimaryServiceKeyHex,
                secondary_relay = updated.SecondaryRelay,
                secondary_service_key_hex = updated.SecondaryServiceKeyHex,
                hide_notification_preview = updated.HideNotificationPreview,
                online_alert_enabled = updated.OnlineAlertEnabled,
                sound_messages_enabled = updated.SoundMessagesEnabled,
                sound_calls_enabled = updated.SoundCallsEnabled,
                sound_alarms_enabled = updated.SoundAlarmsEnabled,
                audio_profile = updated.AudioProfile,
                adaptive_video_enabled = updated.AdaptiveVideoEnabled,
                strip_exif_gps = updated.StripExifGps,
                theme_mode = updated.ThemeMode,
                color_palette = updated.ColorPalette,
                wallpaper_kind = updated.WallpaperKind,
                surface_alpha = updated.SurfaceAlpha
            }, out _);
        }
    }

    public InviteCreateResult CreateContactInvite()
    {
        if (IsNativeConnected && DispatchIntent("invite_create", new { ttl_sec = 300 }, out string? json) && !string.IsNullOrWhiteSpace(json))
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                JsonElement root = doc.RootElement;
                string id = GetJsonString(root, "invite_id") ?? Guid.NewGuid().ToString("N");
                string code = GetJsonString(root, "code") ?? GenerateCrockfordBase32Code41();
                string qr = GetJsonString(root, "qr_payload") ?? $"apchat://invite/{code}";
                int ttl = root.TryGetProperty("ttl_sec", out JsonElement ttlEl) && ttlEl.TryGetInt32(out int v) ? v : 300;
                return new InviteCreateResult(id, code, qr, ttl);
            }
            catch
            {
                // Fallback nize
            }
        }

        string fallbackCode = GenerateCrockfordBase32Code41();
        return new InviteCreateResult(
            Guid.NewGuid().ToString("N"),
            fallbackCode,
            $"apchat://invite/{fallbackCode}",
            300);
    }

    public InviteVerifyResult AcceptContactInvite(string peerCodeOrQr)
    {
        string normalized = peerCodeOrQr.Trim();
        if (normalized.StartsWith("apchat://invite/", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized["apchat://invite/".Length..];
        }

        if (IsNativeConnected && DispatchIntent("invite_accept", new { code = normalized }, out string? json) && !string.IsNullOrWhiteSpace(json))
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                JsonElement root = doc.RootElement;
                string inviteId = GetJsonString(root, "invite_id") ?? Guid.NewGuid().ToString("N");
                string peerName = GetJsonString(root, "peer_name") ?? "Nový kontakt";
                string safetyCode = GetJsonString(root, "safety_code") ?? ComputePreviewSafetyCode64(normalized);
                return new InviteVerifyResult(inviteId, peerName, safetyCode);
            }
            catch
            {
                // Fallback nize
            }
        }

        return new InviteVerifyResult(
            Guid.NewGuid().ToString("N"),
            "Ověřovaný kontakt",
            ComputePreviewSafetyCode64(normalized));
    }

    public bool CompleteContactInvite(string inviteId, string displayName)
    {
        if (IsNativeConnected)
        {
            DispatchIntent("invite_done", new { invite_id = inviteId, display_name = displayName }, out _);
        }

        Contacts.Add(new ContactModel(
            Guid.NewGuid().ToString("N"),
            displayName,
            $"@{displayName.ToLowerInvariant().Replace(" ", "")}",
            null,
            null,
            null,
            PresenceKind.Online,
            "Ověřeno osobním QR kódem",
            false,
            true,
            new Dictionary<string, string>()));
        return true;
    }

    public void RejectContactInvite(string inviteId)
    {
        if (IsNativeConnected)
        {
            DispatchIntent("invite_reject", new { invite_id = inviteId, reason = "safety_code_mismatch" }, out _);
        }
    }

    public void CancelContactInvite(string inviteId)
    {
        if (IsNativeConnected)
        {
            DispatchIntent("invite_cancel", new { invite_id = inviteId }, out _);
        }
    }

    public void SetConversationMuted(string conversationId, bool muted)
    {
        if (IsNativeConnected)
        {
            DispatchIntent("set_conversation_muted", new { conversation_id = conversationId, muted }, out _);
        }
    }

    public void MarkConversationRead(string conversationId)
    {
        if (IsNativeConnected)
        {
            DispatchIntent("mark_read", new { conversation_id = conversationId }, out _);
        }
    }

    public bool WipeDevice()
    {
        bool nativeOk = true;
        if (IsNativeConnected)
        {
            try
            {
                _handleLock.EnterReadLock();
                try
                {
                    if (!_disposed && _serviceHandle != IntPtr.Zero)
                    {
                        int rc = APChatV2Interop.apchat_v2_wipe_device(_serviceHandle);
                        if (rc != APChatV2Interop.ApOk)
                        {
                            CaptureLastStructuredError();
                            nativeOk = false;
                        }
                    }
                }
                finally
                {
                    _handleLock.ExitReadLock();
                }
            }
            catch (ObjectDisposedException)
            {
                nativeOk = false;
            }
        }

        Contacts.Clear();
        Chats.Clear();
        ActiveMessages.Clear();
        _localMessagesByConversation.Clear();
        SelfNotes.Clear();
        Alarms.Clear();
        Devices.Clear();
        IsAccountRegistered = false;
        DeleteLocalRegistrationMarker();
        AccountRegistrationChanged?.Invoke(this, EventArgs.Empty);
        return nativeOk;
    }

    public void ReportDiagnostic(DiagnosticBannerState state)
    {
        ActiveDiagnostic = state;
        DiagnosticChanged?.Invoke(this, state);
    }

    public void ClearDiagnostic()
    {
        // Bezpecnostni pravidlo: MITM pin mismatch nelze jednoduse ignorovat bez zmeny konfigurace.
        if (ActiveDiagnostic.Kind == DiagnosticKind.MitmPinMismatch)
        {
            return;
        }

        ActiveDiagnostic = new DiagnosticBannerState(DiagnosticKind.None, string.Empty, string.Empty);
        DiagnosticChanged?.Invoke(this, ActiveDiagnostic);
    }

    public void ReportTpmError(string message)
    {
        ReportDiagnostic(new DiagnosticBannerState(
            DiagnosticKind.TpmKeystoreError,
            "Chyba hardwarového TPM 2.0 (SafeNCrypt)",
            message,
            CanDismiss: true));
    }

    public void ReportTotpLockout(int retryAfterSec, string? detail = null)
    {
        ReportDiagnostic(new DiagnosticBannerState(
            DiagnosticKind.TotpLockout,
            "Dočasné zamknutí TOTP (exponenciální backoff)",
            detail ?? "Příliš mnoho neplatných pokusů o ověření PINu.",
            RetryAfterSeconds: Math.Max(1, retryAfterSec),
            CanDismiss: false));
    }

    public bool DispatchIntent(string action, object payload, out string? responseJson)
    {
        responseJson = null;
        string paramsJson = JsonSerializer.Serialize(payload);
        try
        {
            _handleLock.EnterReadLock();
            try
            {
                if (_disposed || _serviceHandle == IntPtr.Zero)
                {
                    return false;
                }

                APChatV2Interop.ApBuffer outBuf = default;
                try
                {
                    int rc = APChatV2Interop.WithZeroedUtf8(paramsJson, bytes =>
                        APChatV2Interop.apchat_v2_dispatch_intent(_serviceHandle, action, bytes, (nuint)bytes.Length, out outBuf));
                    if (rc != APChatV2Interop.ApOk)
                    {
                        CaptureLastStructuredError();
                        return false;
                    }

                    responseJson = APChatV2Interop.ConsumeUtf8Buffer(ref outBuf);
                    return true;
                }
                finally
                {
                    APChatV2Interop.apchat_v2_buffer_free(ref outBuf);
                }
            }
            finally
            {
                _handleLock.ExitReadLock();
            }
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private void CaptureLastStructuredError()
    {
        APChatStructuredError? err = APChatV2Interop.ReadLastErrorJson();
        if (err is null)
        {
            return;
        }

        LastStructuredError = err;
        DiagnosticBannerState? mapped = MapStructuredErrorToDiagnostic(err);
        if (mapped is not null)
        {
            ReportDiagnostic(mapped);
        }
    }

    public static DiagnosticBannerState? MapStructuredErrorToDiagnostic(APChatStructuredError err)
    {
        string detail = string.IsNullOrWhiteSpace(err.RelayError) ? err.Code : $"{err.Code} ({err.RelayError})";
        return err.Category?.ToLowerInvariant() switch
        {
            "network" => new DiagnosticBannerState(
                DiagnosticKind.OfflineDns,
                "Offline / chyba DNS nebo připojení k Relay",
                detail,
                CanDismiss: true),
            "mitm" => new DiagnosticBannerState(
                DiagnosticKind.MitmPinMismatch,
                "VAROVÁNÍ MITM: Neshoda připnutého X25519 klíče Relay!",
                $"Připojení bylo z bezpečnostních důvodů zablokováno ({detail}). Ověřte X25519 service_key v Nastavení.",
                CanDismiss: false),
            "totp_lockout" => new DiagnosticBannerState(
                DiagnosticKind.TotpLockout,
                "TOTP ověření dočasně uzamčeno",
                detail,
                RetryAfterSeconds: Math.Max(1, err.RetryAfterSec),
                CanDismiss: false),
            "keystore" => new DiagnosticBannerState(
                DiagnosticKind.TpmKeystoreError,
                "Chyba hardwarového TPM 2.0 (SafeNCrypt)",
                detail,
                CanDismiss: true),
            "storage" => new DiagnosticBannerState(
                DiagnosticKind.StorageCorruptedOrFull,
                "Poškozená databáze nebo plný disk",
                detail,
                CanDismiss: true),
            _ => null
        };
    }

    private static void EncodeLowerHexAscii(ReadOnlySpan<byte> src, Span<byte> dstAscii)
    {
        const string HexChars = "0123456789abcdef";
        for (int i = 0; i < src.Length; i++)
        {
            dstAscii[i * 2] = (byte)HexChars[src[i] >> 4];
            dstAscii[i * 2 + 1] = (byte)HexChars[src[i] & 0x0F];
        }
    }

    private void OnNativeWake(IntPtr _)
    {
        // NIKDY neziskavat _handleLock ani nedrainovat synchronne na C++ Core Worker vlakne!
        if (Interlocked.Exchange(ref _wakeScheduled, 1) != 0)
        {
            return;
        }

        DispatcherQueue? queue = _dispatcherQueue;
        if (queue is not null && queue.TryEnqueue(DrainEventsAsyncCore))
        {
            return;
        }

        _ = Task.Run(DrainEventsAsyncCore);
    }

    private void DrainEventsAsyncCore()
    {
        Interlocked.Exchange(ref _wakeScheduled, 0);

        string? eventsJson = null;
        try
        {
            _handleLock.EnterReadLock();
            try
            {
                if (_disposed || _serviceHandle == IntPtr.Zero)
                {
                    return;
                }

                APChatV2Interop.ApBuffer outBuf = default;
                try
                {
                    int rc = APChatV2Interop.apchat_v2_drain_events(_serviceHandle, out outBuf);
                    if (rc == APChatV2Interop.ApOk)
                    {
                        eventsJson = APChatV2Interop.ConsumeUtf8Buffer(ref outBuf);
                    }
                }
                finally
                {
                    APChatV2Interop.apchat_v2_buffer_free(ref outBuf);
                }
            }
            finally
            {
                _handleLock.ExitReadLock();
            }
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(eventsJson))
        {
            ProcessDrainedEvents(eventsJson);
            CoreEventsDrained?.Invoke(this, eventsJson);
        }
    }

    private void ProcessDrainedEvents(string eventsJson)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(eventsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return;
            }

            bool needsRefresh = false;
            foreach (JsonElement ev in doc.RootElement.EnumerateArray())
            {
                string? type = GetJsonString(ev, "type") ?? GetJsonString(ev, "event");
                if (string.IsNullOrWhiteSpace(type))
                {
                    continue;
                }

                switch (type)
                {
                    case "mitm_pin_mismatch":
                    case "relay_pin_mismatch":
                        ReportDiagnostic(new DiagnosticBannerState(
                            DiagnosticKind.MitmPinMismatch,
                            "VAROVÁNÍ MITM: Neshoda připnutého X25519 klíče Relay!",
                            GetJsonString(ev, "detail") ?? "Server představil jiný X25519 klíč než připnutý pin. Spojení bylo odmítnuto.",
                            CanDismiss: false));
                        break;

                    case "relay_failover":
                    case "failover_active":
                        ReportDiagnostic(new DiagnosticBannerState(
                            DiagnosticKind.SecondaryFailover,
                            "Aktivní sekundární Relay (Failover)",
                            GetJsonString(ev, "detail") ?? "Primární relay není dostupný, komunikace běží přes sekundární relay.",
                            CanDismiss: true));
                        break;

                    case "network_offline":
                    case "dns_error":
                        ReportDiagnostic(new DiagnosticBannerState(
                            DiagnosticKind.OfflineDns,
                            "Offline / chyba DNS",
                            GetJsonString(ev, "detail") ?? "Zkontrolujte připojení k internetu nebo DNS konfiguraci.",
                            CanDismiss: true));
                        break;

                    case "totp_lockout":
                        int retrySec = ev.TryGetProperty("retry_after_sec", out JsonElement rEl) && rEl.TryGetInt32(out int sec) ? sec : 30;
                        ReportTotpLockout(retrySec, GetJsonString(ev, "detail"));
                        break;

                    case "storage_error":
                    case "db_corrupted":
                        ReportDiagnostic(new DiagnosticBannerState(
                            DiagnosticKind.StorageCorruptedOrFull,
                            "Poškozená databáze nebo plný disk",
                            GetJsonString(ev, "detail") ?? "Nepodařilo se zapsat do šifrované lokální databáze.",
                            CanDismiss: true));
                        break;

                    case "relay_connected":
                        if (ActiveDiagnostic.Kind is DiagnosticKind.OfflineDns or DiagnosticKind.SecondaryFailover)
                        {
                            ClearDiagnostic();
                        }
                        needsRefresh = true;
                        break;

                    case "message_received":
                    case "conversation_updated":
                    case "contact_updated":
                    case "presence_updated":
                        needsRefresh = true;
                        break;
                }
            }

            if (needsRefresh)
            {
                RefreshAllSnapshots();
            }
        }
        catch
        {
            // Ignorovat neznamou strukturu udalosti
        }
    }

    public void ToggleInvisible()
    {
        IsInvisible = !IsInvisible;
        DispatchPresenceIntent();
        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public void ToggleSleep()
    {
        // Striktne nezavisle: prepnuti Sleep NIKDY nemeni IsInvisible.
        IsSleep = !IsSleep;
        DispatchPresenceIntent();
        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public AlarmModel? GetNextActiveAlarm()
    {
        return Alarms
            .OrderByDescending(a => a.IsRinging)
            .ThenBy(a => a.FireAtLocal)
            .FirstOrDefault();
    }

    public void AcknowledgeAlarm(string alarmId)
    {
        AlarmModel? alarm = Alarms.FirstOrDefault(a => a.Id == alarmId);
        if (alarm is null)
        {
            return;
        }

        if (IsNativeConnected)
        {
            DispatchIntent("reminder_ack", new { id = alarmId }, out _);
        }

        Alarms.Remove(alarm);
        if (alarm.IsRepeating)
        {
            DateTimeOffset nextFire = ComputeNextWeekdayOccurrence(alarm.FireAtLocal, alarm.RepeatWeekdaysMask);
            Alarms.Add(alarm with { FireAtLocal = nextFire, IsRinging = false });
        }

        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public void SnoozeAlarm(string alarmId, int minutes = 5)
    {
        AlarmModel? alarm = Alarms.FirstOrDefault(a => a.Id == alarmId);
        if (alarm is null)
        {
            return;
        }

        if (IsNativeConnected)
        {
            DispatchIntent("reminder_snooze", new { id = alarmId, minutes }, out _);
        }

        int idx = Alarms.IndexOf(alarm);
        Alarms[idx] = alarm with
        {
            FireAtLocal = DateTimeOffset.Now.AddMinutes(minutes),
            IsRinging = false
        };
        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public void CancelAlarm(string alarmId)
    {
        AlarmModel? alarm = Alarms.FirstOrDefault(a => a.Id == alarmId);
        if (alarm is not null)
        {
            if (IsNativeConnected)
            {
                DispatchIntent("reminder_cancel", new { id = alarmId }, out _);
            }
            Alarms.Remove(alarm);
            PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public void AddAlarm(string title, DateTimeOffset fireAtLocal, byte repeatMask)
    {
        Alarms.Add(new AlarmModel(Guid.NewGuid().ToString("N"), title, fireAtLocal, repeatMask, IsRinging: false));
        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public bool SendText(string conversationId, string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string trimmed = text.Trim();
        bool delivered = false;
        if (IsNativeConnected)
        {
            delivered = DispatchIntent("send_text", new { conversation_id = conversationId, text = trimmed }, out _);
        }

        var msg = new ChatMessageModel(
            Guid.NewGuid().ToString("N"),
            conversationId,
            "Já",
            IsOutgoing: true,
            trimmed,
            DateTimeOffset.Now.ToString("HH:mm"),
            IsDelivered: delivered);

        AppendMessageToConversation(conversationId, msg);
        return delivered;
    }

    private void AppendMessageToConversation(string conversationId, ChatMessageModel msg)
    {
        if (!_localMessagesByConversation.TryGetValue(conversationId, out List<ChatMessageModel>? list))
        {
            list = new List<ChatMessageModel>();
            _localMessagesByConversation[conversationId] = list;
        }
        list.Add(msg);

        if (string.Equals(_activeConversationId, conversationId, StringComparison.Ordinal))
        {
            ActiveMessages.Add(msg);
        }
    }

    public void RevokeDevice(string deviceIdHex)
    {
        DeviceRecordModel? target = Devices.FirstOrDefault(d => d.DeviceIdHex == deviceIdHex && !d.IsThisDevice);
        if (target is not null)
        {
            Devices.Remove(target);
        }
    }

    public void OnBackground()
    {
        WithReadLockedService(handle => APChatV2Interop.apchat_v2_on_background(handle));
    }

    public void OnForeground()
    {
        WithReadLockedService(handle => APChatV2Interop.apchat_v2_on_foreground(handle));
    }

    public void OnNetworkChanged()
    {
        WithReadLockedService(handle => APChatV2Interop.apchat_v2_on_network_changed(handle));
    }

    public void OnPushWake(uint budgetMs)
    {
        WithReadLockedService(handle => APChatV2Interop.apchat_v2_on_push_wake(handle, budgetMs));
    }

    private void WithReadLockedService(Action<IntPtr> action)
    {
        try
        {
            _handleLock.EnterReadLock();
            try
            {
                if (!_disposed && _serviceHandle != IntPtr.Zero)
                {
                    action(_serviceHandle);
                }
            }
            finally
            {
                _handleLock.ExitReadLock();
            }
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void DispatchPresenceIntent()
    {
        if (!IsNativeConnected)
        {
            return;
        }

        string state = IsInvisible ? "unavailable" : (IsSleep ? "sleep" : "available");
        DispatchIntent("set_presence", new { state, note = string.Empty }, out _);
    }

    private void TryApplySelfSnapshot(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            string? userFp = GetJsonString(root, "self_user_fp_hex") ?? GetJsonString(root, "user_fp_hex");
            if (!string.IsNullOrWhiteSpace(userFp))
            {
                IsAccountRegistered = true;
            }
        }
        catch
        {
        }
    }

    private void TryApplyContactsSnapshot(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array || doc.RootElement.GetArrayLength() == 0)
            {
                return;
            }

            Contacts.Clear();
            foreach (JsonElement el in doc.RootElement.EnumerateArray())
            {
                string id = GetJsonString(el, "id") ?? GetJsonString(el, "contact_id") ?? Guid.NewGuid().ToString("N");
                string name = GetJsonString(el, "display_name") ?? GetJsonString(el, "name") ?? id;
                string handle = GetJsonString(el, "handle") ?? $"@{id[..Math.Min(8, id.Length)]}";
                PresenceKind presence = ParsePresence(GetJsonString(el, "presence"));
                bool blocked = el.TryGetProperty("is_blocked", out JsonElement blk) && blk.ValueKind == JsonValueKind.True;
                Contacts.Add(new ContactModel(
                    id,
                    name,
                    handle,
                    GetJsonString(el, "company"),
                    GetJsonString(el, "email"),
                    GetJsonString(el, "phone"),
                    presence,
                    GetJsonString(el, "last_seen"),
                    blocked,
                    true,
                    new Dictionary<string, string>()));
            }
        }
        catch
        {
        }
    }

    private void TryApplyConversationsSnapshot(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array || doc.RootElement.GetArrayLength() == 0)
            {
                return;
            }

            Chats.Clear();
            foreach (JsonElement el in doc.RootElement.EnumerateArray())
            {
                string id = GetJsonString(el, "conversation_id") ?? GetJsonString(el, "id") ?? Guid.NewGuid().ToString("N");
                string title = GetJsonString(el, "title") ?? id;
                bool isGroup = el.TryGetProperty("is_group", out JsonElement grp) && grp.ValueKind == JsonValueKind.True;
                int members = el.TryGetProperty("member_count", out JsonElement mc) && mc.TryGetInt32(out int m) ? m : (isGroup ? 2 : 2);
                int unread = el.TryGetProperty("unread_count", out JsonElement uc) && uc.TryGetInt32(out int u) ? u : 0;
                bool muted = el.TryGetProperty("is_muted", out JsonElement mt) && mt.ValueKind == JsonValueKind.True;
                bool keyWarn = el.TryGetProperty("key_changed_warning", out JsonElement kw) && kw.ValueKind == JsonValueKind.True;
                Chats.Add(new ChatSummaryModel(
                    id,
                    title,
                    isGroup,
                    members,
                    ParsePresence(GetJsonString(el, "presence")),
                    GetJsonString(el, "last_message_preview") ?? string.Empty,
                    GetJsonString(el, "timestamp_text") ?? string.Empty,
                    unread,
                    muted,
                    keyWarn));
            }
        }
        catch
        {
        }
    }

    private void TryApplySettingsSnapshot(string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement r = doc.RootElement;
            Settings = Settings with
            {
                PrimaryRelay = GetJsonString(r, "primary_relay") ?? Settings.PrimaryRelay,
                PrimaryServiceKeyHex = GetJsonString(r, "primary_service_key_hex") ?? Settings.PrimaryServiceKeyHex,
                SecondaryRelay = GetJsonString(r, "secondary_relay") ?? Settings.SecondaryRelay,
                SecondaryServiceKeyHex = GetJsonString(r, "secondary_service_key_hex") ?? Settings.SecondaryServiceKeyHex,
                HideNotificationPreview = GetJsonBool(r, "hide_notification_preview", Settings.HideNotificationPreview),
                OnlineAlertEnabled = GetJsonBool(r, "online_alert_enabled", Settings.OnlineAlertEnabled),
                SoundMessagesEnabled = GetJsonBool(r, "sound_messages_enabled", Settings.SoundMessagesEnabled),
                SoundCallsEnabled = GetJsonBool(r, "sound_calls_enabled", Settings.SoundCallsEnabled),
                SoundAlarmsEnabled = GetJsonBool(r, "sound_alarms_enabled", Settings.SoundAlarmsEnabled),
                AudioProfile = GetJsonString(r, "audio_profile") ?? Settings.AudioProfile,
                AdaptiveVideoEnabled = GetJsonBool(r, "adaptive_video_enabled", Settings.AdaptiveVideoEnabled),
                StripExifGps = GetJsonBool(r, "strip_exif_gps", Settings.StripExifGps),
                ThemeMode = GetJsonString(r, "theme_mode") ?? Settings.ThemeMode,
                ColorPalette = GetJsonString(r, "color_palette") ?? Settings.ColorPalette,
                WallpaperKind = GetJsonString(r, "wallpaper_kind") ?? Settings.WallpaperKind
            };
        }
        catch
        {
        }
    }

    private bool TryParseHistoryIntoActiveMessages(string json, string conversationId)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            foreach (JsonElement el in doc.RootElement.EnumerateArray())
            {
                string id = GetJsonString(el, "id") ?? Guid.NewGuid().ToString("N");
                bool isOutgoing = GetJsonBool(el, "is_outgoing", false);
                string sender = GetJsonString(el, "sender_name") ?? (isOutgoing ? "Já" : "Kontakt");
                string text = GetJsonString(el, "text") ?? string.Empty;
                string ts = GetJsonString(el, "timestamp_text") ?? string.Empty;
                bool delivered = GetJsonBool(el, "is_delivered", true);
                ActiveMessages.Add(new ChatMessageModel(id, conversationId, sender, isOutgoing, text, ts, delivered));
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void LoadLocalRegistrationMarker()
    {
        if (string.IsNullOrWhiteSpace(_storeDir))
        {
            return;
        }

        string markerPath = Path.Combine(_storeDir, "device-registered.json");
        IsAccountRegistered = File.Exists(markerPath);
    }

    private void PersistLocalRegistrationMarker(string accountEmail, string deviceName, string fingerprintHex)
    {
        if (string.IsNullOrWhiteSpace(_storeDir))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(_storeDir);
            string markerPath = Path.Combine(_storeDir, "device-registered.json");
            string payload = JsonSerializer.Serialize(new
            {
                realm = "apchat",
                account = accountEmail,
                device_name = deviceName,
                device_id_hex = fingerprintHex,
                registered_utc = DateTimeOffset.UtcNow.ToString("O")
            });
            File.WriteAllText(markerPath, payload, Encoding.UTF8);
        }
        catch (IOException ex)
        {
            ReportDiagnostic(new DiagnosticBannerState(
                DiagnosticKind.StorageCorruptedOrFull,
                "Nelze uložit stav registrace zařízení",
                ex.Message));
        }
    }

    private void DeleteLocalRegistrationMarker()
    {
        if (string.IsNullOrWhiteSpace(_storeDir))
        {
            return;
        }

        try
        {
            string markerPath = Path.Combine(_storeDir, "device-registered.json");
            if (File.Exists(markerPath))
            {
                File.Delete(markerPath);
            }
        }
        catch
        {
        }
    }

    private static PresenceKind ParsePresence(string? raw) => raw?.ToLowerInvariant() switch
    {
        "available" or "online" => PresenceKind.Online,
        "sleep" => PresenceKind.Sleep,
        _ => PresenceKind.Offline
    };

    private static string? GetJsonString(JsonElement el, string prop)
        => el.TryGetProperty(prop, out JsonElement val) && val.ValueKind == JsonValueKind.String ? val.GetString() : null;

    private static bool GetJsonBool(JsonElement el, string prop, bool fallback)
        => el.TryGetProperty(prop, out JsonElement val) && (val.ValueKind == JsonValueKind.True || val.ValueKind == JsonValueKind.False)
            ? val.GetBoolean()
            : fallback;

    private static string GenerateCrockfordBase32Code41()
    {
        const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        byte[] rnd = RandomNumberGenerator.GetBytes(41);
        char[] chars = new char[41];
        for (int i = 0; i < 41; i++)
        {
            chars[i] = Alphabet[rnd[i] % Alphabet.Length];
        }
        return new string(chars);
    }

    private static string ComputePreviewSafetyCode64(string peerCode)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes($"apchat-safety/1\0{peerCode}"));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    private static DateTimeOffset ComputeNextWeekdayOccurrence(DateTimeOffset current, byte mask)
    {
        for (int offsetDays = 1; offsetDays <= 7; offsetDays++)
        {
            DateTimeOffset candidate = current.AddDays(offsetDays);
            int bit = candidate.DayOfWeek == DayOfWeek.Sunday ? 6 : ((int)candidate.DayOfWeek - 1);
            if ((mask & (1 << bit)) != 0)
            {
                return candidate;
            }
        }
        return current.AddDays(1);
    }

    private void SeedInitialViewState()
    {
        Contacts.Add(new ContactModel(
            "c-1", "Klára Novotná", "@klara", "Studio Sever", "klara@example.invalid", "+420 600 000 101",
            PresenceKind.Online, null, false, true,
            new Dictionary<string, string> { ["Role"] = "Produktový design" }));
        Contacts.Add(new ContactModel(
            "c-2", "Tomáš Dvořák", "@tomas", "Infra Lab", "tomas@example.invalid", "+420 600 000 102",
            PresenceKind.Sleep, null, false, true,
            new Dictionary<string, string> { ["Role"] = "Bezpečnostní architekt" }));
        Contacts.Add(new ContactModel(
            "c-3", "Eva Králová", "@eva", null, "eva@example.invalid", null,
            PresenceKind.Offline, "Naposledy dnes 14:20", false, true,
            new Dictionary<string, string>()));

        Chats.Add(new ChatSummaryModel("conv-1", "Klára Novotná", false, 2, PresenceKind.Online,
            "Posílám návrh palety a kontrolní náhled.", "16:42", 1, false, false));
        Chats.Add(new ChatSummaryModel("conv-2", "Infra tým", true, 6, PresenceKind.Online,
            "Tomáš: Připomínka rotace relay klíčů v 09:00.", "15:10", 0, false, false));
        Chats.Add(new ChatSummaryModel("conv-3", "Tomáš Dvořák", false, 2, PresenceKind.Sleep,
            "Bezpečnostní kód ověřen.", "Včera", 0, true, false));

        _localMessagesByConversation["conv-1"] = new List<ChatMessageModel>
        {
            new("m-1", "conv-1", "Klára Novotná", false,
                "Ahoj, kontrolovala jsem světlý motiv — strop #EEEEEE drží perfektně.", "16:40", true),
            new("m-2", "conv-1", "Já", true,
                "Super, právě ladím WinUI 3 klienta a izolovaný TOTP helper.", "16:42", true)
        };
        _localMessagesByConversation["conv-2"] = new List<ChatMessageModel>
        {
            new("m-3", "conv-2", "Tomáš Dvořák", false,
                "Připomínka rotace relay klíčů v 09:00.", "15:10", true)
        };
        _localMessagesByConversation["conv-3"] = new List<ChatMessageModel>
        {
            new("m-4", "conv-3", "Tomáš Dvořák", false,
                "Bezpečnostní kód ověřen.", "Včera", true)
        };

        LoadConversationHistory("conv-1");

        SelfNotes.Add(new NoteModel("n-1", "Kontrolní seznam vydání",
            "- Ověřit izolaci TOTP enklávy\n- Zkontrolovat 90s auto-lock\n- Otestovat TPM 2.0 ECDSA P-256",
            "Dnes 16:00", true, "self"));

        Alarms.Add(new AlarmModel("a-1", "Ranní synchronizace",
            DateTimeOffset.Now.Date.AddDays(1).AddHours(9), 0b0010101, IsRinging: false));

        Devices.Add(new DeviceRecordModel(
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "Windows Workstation (toto zařízení)", "computer", true, true, "Dnes"));
        Devices.Add(new DeviceRecordModel(
            "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f",
            "iPhone 16 Pro", "phone", false, true, "Před 3 dny"));
    }

    public void Dispose()
    {
        IntPtr handleToClose = IntPtr.Zero;
        try
        {
            _handleLock.EnterWriteLock();
            try
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;
                handleToClose = _serviceHandle;
                if (handleToClose != IntPtr.Zero)
                {
                    APChatV2Interop.apchat_v2_set_wake_callback(handleToClose, null, IntPtr.Zero);
                }
                _serviceHandle = IntPtr.Zero;
            }
            finally
            {
                _handleLock.ExitWriteLock();
            }
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        if (handleToClose != IntPtr.Zero)
        {
            APChatV2Interop.apchat_v2_close(handleToClose);
            APChatV2Interop.apchat_v2_free(handleToClose);
        }
        _pinnedWakeCallback = null;
        _handleLock.Dispose();
    }
}
