using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace APChat.App.CoreBridge;

public enum PresenceKind
{
    Online,
    Sleep,
    Offline
}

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
/// Event-driven bridge over apchat_v2.dll (zero polling via apchat_v2_set_wake_callback).
/// Maintains strictly independent IsInvisible vs IsSleep states and a chronological alarm queue.
/// </summary>
public sealed class LiveAPChatCoreAdapter : IDisposable
{
    private IntPtr _serviceHandle = IntPtr.Zero;
    private APChatV2Interop.WakeCallback? _pinnedWakeCallback;
    private readonly object _gate = new();
    private bool _disposed;

    public bool IsNativeConnected => _serviceHandle != IntPtr.Zero;

    /// <summary>
    /// Independent global invisible state. Toggling IsSleep NEVER clears IsInvisible.
    /// </summary>
    public bool IsInvisible { get; private set; }

    /// <summary>
    /// Independent Sleep mode state.
    /// </summary>
    public bool IsSleep { get; private set; }

    public ObservableCollection<ContactModel> Contacts { get; } = new();
    public ObservableCollection<ChatSummaryModel> Chats { get; } = new();
    public ObservableCollection<ChatMessageModel> ActiveMessages { get; } = new();
    public ObservableCollection<NoteModel> SelfNotes { get; } = new();
    public ObservableCollection<AlarmModel> Alarms { get; } = new();
    public ObservableCollection<DeviceRecordModel> Devices { get; } = new();

    public event EventHandler? PresenceOrAlarmChanged;
    public event EventHandler<string>? CoreEventsDrained;

    public LiveAPChatCoreAdapter()
    {
        SeedInitialViewState();
    }

    public bool TryOpenNative(string storeDir, byte[] masterKey32)
    {
        if (masterKey32.Length != 32)
        {
            throw new ArgumentException("Master key must be exactly 32 bytes.", nameof(masterKey32));
        }

        byte[] hexAscii = new byte[64];
        byte[]? configBytes = null;
        try
        {
            EncodeLowerHexAscii(masterKey32, hexAscii);

            using var ms = new MemoryStream(256);
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("store_dir", storeDir);
                writer.WritePropertyName("master_key_hex");
                writer.WriteStringValue(hexAscii);
                writer.WriteEndObject();
            }

            configBytes = ms.ToArray();
            if (ms.TryGetBuffer(out ArraySegment<byte> seg) && seg.Array is not null)
            {
                CryptographicOperations.ZeroMemory(seg.Array.AsSpan(seg.Offset, seg.Count));
            }

            uint apiVer = APChatV2Interop.apchat_v2_api_version();
            if (apiVer != APChatV2Interop.ExpectedApiVersion)
            {
                return false;
            }

            lock (_gate)
            {
                if (_disposed)
                {
                    return false;
                }

                int rc = APChatV2Interop.apchat_v2_open(configBytes, (nuint)configBytes.Length, out _serviceHandle);
                if (rc != APChatV2Interop.ApOk || _serviceHandle == IntPtr.Zero)
                {
                    return false;
                }

                _pinnedWakeCallback = OnNativeWake;
                APChatV2Interop.apchat_v2_set_wake_callback(_serviceHandle, _pinnedWakeCallback, IntPtr.Zero);
                APChatV2Interop.apchat_v2_start(_serviceHandle);
                return true;
            }
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey32);
            CryptographicOperations.ZeroMemory(hexAscii);
            if (configBytes is not null)
            {
                CryptographicOperations.ZeroMemory(configBytes);
            }
        }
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
        string? eventsJson = null;
        lock (_gate)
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

        if (!string.IsNullOrWhiteSpace(eventsJson))
        {
            CoreEventsDrained?.Invoke(this, eventsJson);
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
        // Strictly independent: toggling Sleep NEVER modifies IsInvisible.
        IsSleep = !IsSleep;
        DispatchPresenceIntent();
        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public AlarmModel? GetNextActiveAlarm()
    {
        // Ringing alarms always take precedence; otherwise earliest chronological fire time.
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
            Alarms.Remove(alarm);
            PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public void AddAlarm(string title, DateTimeOffset fireAtLocal, byte repeatMask)
    {
        Alarms.Add(new AlarmModel(Guid.NewGuid().ToString("N"), title, fireAtLocal, repeatMask, IsRinging: false));
        PresenceOrAlarmChanged?.Invoke(this, EventArgs.Empty);
    }

    public void SendText(string conversationId, string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        ActiveMessages.Add(new ChatMessageModel(
            Guid.NewGuid().ToString("N"),
            conversationId,
            "Já",
            IsOutgoing: true,
            text.Trim(),
            DateTimeOffset.Now.ToString("HH:mm"),
            IsDelivered: IsNativeConnected));

        if (_serviceHandle != IntPtr.Zero)
        {
            string payload = JsonSerializer.Serialize(new { conv_id = conversationId, text = text.Trim() });
            DispatchIntentInternal("send_text", payload);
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
        if (_serviceHandle != IntPtr.Zero)
        {
            APChatV2Interop.apchat_v2_on_background(_serviceHandle);
        }
    }

    public void OnForeground()
    {
        if (_serviceHandle != IntPtr.Zero)
        {
            APChatV2Interop.apchat_v2_on_foreground(_serviceHandle);
        }
    }

    private void DispatchPresenceIntent()
    {
        if (_serviceHandle == IntPtr.Zero)
        {
            return;
        }

        string status = IsInvisible ? "invisible" : (IsSleep ? "sleep" : "online");
        string payload = JsonSerializer.Serialize(new
        {
            invisible = IsInvisible,
            sleep = IsSleep,
            status
        });
        DispatchIntentInternal("set_presence", payload);
    }

    private void DispatchIntentInternal(string action, string paramsJson)
    {
        APChatV2Interop.ApBuffer outBuf = default;
        try
        {
            APChatV2Interop.WithZeroedUtf8(paramsJson, bytes =>
                APChatV2Interop.apchat_v2_dispatch_intent(_serviceHandle, action, bytes, (nuint)bytes.Length, out outBuf));
        }
        finally
        {
            APChatV2Interop.apchat_v2_buffer_free(ref outBuf);
        }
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

        ActiveMessages.Add(new ChatMessageModel("m-1", "conv-1", "Klára Novotná", false,
            "Ahoj, kontrolovala jsem světlý motiv — strop #EEEEEE drží perfektně.", "16:40", true));
        ActiveMessages.Add(new ChatMessageModel("m-2", "conv-1", "Já", true,
            "Super, právě ladím WinUI 3 klienta a izolovaný TOTP helper.", "16:42", true));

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
        IntPtr handleToClose;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            handleToClose = _serviceHandle;
            if (handleToClose != IntPtr.Zero)
            {
                // Unregister wake callback while still holding _gate before closing/freeing.
                APChatV2Interop.apchat_v2_set_wake_callback(handleToClose, null, IntPtr.Zero);
            }
            _serviceHandle = IntPtr.Zero;
        }

        if (handleToClose != IntPtr.Zero)
        {
            APChatV2Interop.apchat_v2_close(handleToClose);
            APChatV2Interop.apchat_v2_free(handleToClose);
        }
        _pinnedWakeCallback = null;
    }
}
