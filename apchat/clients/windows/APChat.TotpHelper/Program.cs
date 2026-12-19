using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using APChat.TotpContract;

namespace APChat.TotpHelper;

/// <summary>
/// Physically isolated TOTP enclave helper designed to run in a Windows AppContainer / Low-IL process.
/// Exposes a local Named Pipe restricted via explicit PipeSecurity ACL to the current user's SID only,
/// using 4-byte little-endian length-prefixed framing capped at TotpPipeConstants.MaxMessageBytes (64 KiB).
/// </summary>
internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private static IntPtr _vaultHandle = IntPtr.Zero;
    private static readonly object VaultGate = new();
    private static DateTimeOffset _lastActivityUtc = DateTimeOffset.UtcNow;

    public static async Task<int> Main(string[] args)
    {
        using CancellationTokenSource cts = new();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        AppDomain.CurrentDomain.ProcessExit += (_, _) => LockAndFreeVault();

        uint apiVersion = TotpNativeInterop.apchat_totp_api_version();
        if (apiVersion != TotpNativeInterop.ExpectedApiVersion)
        {
            Console.Error.WriteLine($"Unsupported apchat_totp.dll ABI version: {apiVersion}");
            return 2;
        }

        string vaultPath = ResolveVaultPath(args);
        Directory.CreateDirectory(Path.GetDirectoryName(vaultPath)!);

        int openRc = TotpNativeInterop.apchat_totp_open(vaultPath, 0, out _vaultHandle);
        if (openRc != TotpNativeInterop.ApOk || _vaultHandle == IntPtr.Zero)
        {
            Console.Error.WriteLine($"Failed to open TOTP vault: {TotpNativeInterop.ReadLastError()}");
            return 3;
        }

        string pipeName = BuildUserScopedPipeName();
        using var autoLockTimer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        Task autoLockTask = RunAutoLockLoopAsync(autoLockTimer, cts.Token);

        try
        {
            while (!cts.IsCancellationRequested)
            {
                using NamedPipeServerStream server = CreateAclRestrictedPipe(pipeName);
                await server.WaitForConnectionAsync(cts.Token).ConfigureAwait(false);
                await HandleClientSessionAsync(server, cts.Token).ConfigureAwait(false);
                // Immediately lock vault when the UI client disconnects.
                LockVaultInternal();
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
        finally
        {
            cts.Cancel();
            try { await autoLockTask.ConfigureAwait(false); } catch { }
            LockAndFreeVault();
        }

        return 0;
    }

    private static string ResolveVaultPath(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--vault", StringComparison.OrdinalIgnoreCase))
            {
                return Path.GetFullPath(args[i + 1]);
            }
        }

        string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(appData, "APChat", "totp-enclave", "vault.aptotp");
    }

    private static string BuildUserScopedPipeName()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new InvalidOperationException("Unable to resolve current user SID.");
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(sid));
        return TotpPipeConstants.PipeNamePrefix + Convert.ToHexString(hash[..8]).ToLowerInvariant();
    }

    private static NamedPipeServerStream CreateAclRestrictedPipe(string pipeName)
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier currentUserSid = identity.User
            ?? throw new InvalidOperationException("Current user SID is required for Named Pipe ACL.");

        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            currentUserSid,
            PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance,
            AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,
            inBufferSize: TotpPipeConstants.MaxMessageBytes,
            outBufferSize: TotpPipeConstants.MaxMessageBytes,
            pipeSecurity: security);
    }

    private static async Task RunAutoLockLoopAsync(PeriodicTimer timer, CancellationToken ct)
    {
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            lock (VaultGate)
            {
                if (_vaultHandle == IntPtr.Zero)
                {
                    continue;
                }

                if (TotpNativeInterop.apchat_totp_is_unlocked(_vaultHandle, out int unlocked) == TotpNativeInterop.ApOk
                    && unlocked == 1
                    && (DateTimeOffset.UtcNow - _lastActivityUtc).TotalSeconds >= TotpPipeConstants.AutoLockSeconds)
                {
                    TotpNativeInterop.apchat_totp_lock(_vaultHandle);
                }
            }
        }
    }

    /// <summary>
    /// Reads 4-byte little-endian length-prefixed frames with a hard ceiling of MaxMessageBytes BEFORE allocation.
    /// Immediately closes the connection on oversized frames or malformed framing.
    /// </summary>
    private static async Task HandleClientSessionAsync(NamedPipeServerStream stream, CancellationToken ct)
    {
        byte[] header = new byte[4];

        while (stream.IsConnected && !ct.IsCancellationRequested)
        {
            bool gotHeader = await TryReadExactAsync(stream, header, ct).ConfigureAwait(false);
            if (!gotHeader)
            {
                break;
            }

            uint frameLength = BinaryPrimitives.ReadUInt32LittleEndian(header);
            if (frameLength == 0 || frameLength > TotpPipeConstants.MaxMessageBytes)
            {
                // Hard DoS cap: abort and close connection immediately before allocating payload.
                break;
            }

            byte[] payload = new byte[frameLength];
            try
            {
                bool gotBody = await TryReadExactAsync(stream, payload, ct).ConfigureAwait(false);
                if (!gotBody)
                {
                    break;
                }

                TotpIpcResponse response = DispatchRequest(payload);
                await WriteFramedResponseAsync(stream, response, ct).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
    }

    private static async Task<bool> TryReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read == 0)
            {
                return false;
            }
            offset += read;
        }
        return true;
    }

    private static async Task WriteFramedResponseAsync(Stream stream, TotpIpcResponse response, CancellationToken ct)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(response, JsonOpts);
        try
        {
            if (body.Length > TotpPipeConstants.MaxMessageBytes)
            {
                throw new InvalidOperationException("Response exceeds MaxMessageBytes.");
            }

            byte[] header = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)body.Length);
            await stream.WriteAsync(header, ct).ConfigureAwait(false);
            await stream.WriteAsync(body, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    private static TotpIpcResponse DispatchRequest(ReadOnlySpan<byte> utf8Json)
    {
        TotpIpcRequest? req;
        try
        {
            req = JsonSerializer.Deserialize<TotpIpcRequest>(utf8Json, JsonOpts);
        }
        catch
        {
            return new TotpIpcResponse(false, "Malformed JSON request");
        }

        if (req is null || string.IsNullOrWhiteSpace(req.Operation))
        {
            return new TotpIpcResponse(false, "Missing operation");
        }

        lock (VaultGate)
        {
            if (_vaultHandle == IntPtr.Zero)
            {
                return new TotpIpcResponse(false, "Vault handle closed");
            }

            switch (req.Operation)
            {
                case "status":
                {
                    int rc = TotpNativeInterop.apchat_totp_is_unlocked(_vaultHandle, out int unlocked);
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    return new TotpIpcResponse(
                        true,
                        Status: new TotpStatusResponse(
                            unlocked == 1,
                            TotpNativeInterop.ExpectedApiVersion,
                            TotpPipeConstants.AutoLockSeconds));
                }

                case "touch":
                {
                    if (TotpNativeInterop.apchat_totp_is_unlocked(_vaultHandle, out int unlocked) == TotpNativeInterop.ApOk
                        && unlocked == 1)
                    {
                        _lastActivityUtc = DateTimeOffset.UtcNow;
                    }
                    return new TotpIpcResponse(true);
                }

                case "create_pin":
                {
                    if (string.IsNullOrEmpty(req.Pin))
                    {
                        return new TotpIpcResponse(false, "PIN is required");
                    }

                    int rc = TotpNativeInterop.WithSensitiveUtf8(req.Pin, bytes =>
                        TotpNativeInterop.apchat_totp_create_pin(_vaultHandle, bytes, (nuint)bytes.Length));
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    _lastActivityUtc = DateTimeOffset.UtcNow;
                    return new TotpIpcResponse(true);
                }

                case "unlock_pin":
                {
                    if (string.IsNullOrEmpty(req.Pin))
                    {
                        return new TotpIpcResponse(false, "PIN is required");
                    }

                    ulong nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                    int rc = TotpNativeInterop.WithSensitiveUtf8(req.Pin, bytes =>
                        TotpNativeInterop.apchat_totp_unlock_pin(_vaultHandle, bytes, (nuint)bytes.Length, nowMs));
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    _lastActivityUtc = DateTimeOffset.UtcNow;
                    return new TotpIpcResponse(true);
                }

                case "lock":
                {
                    LockVaultInternal();
                    return new TotpIpcResponse(true);
                }

                case "add_uri":
                {
                    if (string.IsNullOrWhiteSpace(req.Uri))
                    {
                        return new TotpIpcResponse(false, "otpauth:// URI is required");
                    }

                    TotpNativeInterop.ApBuffer outBuf = default;
                    int rc = TotpNativeInterop.WithSensitiveUtf8(req.Uri, bytes =>
                        TotpNativeInterop.apchat_totp_add_uri(_vaultHandle, bytes, (nuint)bytes.Length, out outBuf));
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    _lastActivityUtc = DateTimeOffset.UtcNow;
                    string entryJson = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                    TotpEntryMetadata? meta = string.IsNullOrWhiteSpace(entryJson)
                        ? null
                        : JsonSerializer.Deserialize<TotpEntryMetadata>(entryJson, JsonOpts);
                    return new TotpIpcResponse(true, Entry: meta);
                }

                case "remove_entry":
                {
                    if (string.IsNullOrWhiteSpace(req.EntryId))
                    {
                        return new TotpIpcResponse(false, "entry_id is required");
                    }

                    int rc = TotpNativeInterop.apchat_totp_remove_entry(_vaultHandle, req.EntryId);
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    _lastActivityUtc = DateTimeOffset.UtcNow;
                    return new TotpIpcResponse(true);
                }

                case "list_codes":
                {
                    // Bezpecnostni invariant: periodicke list_codes NESMI resetovat _lastActivityUtc (90s auto-lock).
                    ulong nowSec = (ulong)(req.NowSec ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                    int rc = TotpNativeInterop.apchat_totp_list_codes(_vaultHandle, nowSec, out TotpNativeInterop.ApBuffer outBuf);
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    string json = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                    IReadOnlyList<TotpCodeItem> codes = string.IsNullOrWhiteSpace(json)
                        ? Array.Empty<TotpCodeItem>()
                        : JsonSerializer.Deserialize<List<TotpCodeItem>>(json, JsonOpts) ?? new List<TotpCodeItem>();
                    return new TotpIpcResponse(true, Codes: codes);
                }

                case "backoff_status":
                {
                    int rc = TotpNativeInterop.apchat_totp_backoff_status(_vaultHandle, out TotpNativeInterop.ApBuffer outBuf);
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    string json = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                    TotpBackoffStatus? status = string.IsNullOrWhiteSpace(json)
                        ? new TotpBackoffStatus(0, 0)
                        : JsonSerializer.Deserialize<TotpBackoffStatus>(json, JsonOpts) ?? new TotpBackoffStatus(0, 0);
                    return new TotpIpcResponse(true, Backoff: status);
                }

                case "export_aptotp":
                {
                    if (string.IsNullOrWhiteSpace(req.Passphrase))
                    {
                        return new TotpIpcResponse(false, "Passphrase is required");
                    }

                    TotpNativeInterop.ApBuffer outBuf = default;
                    int rc = TotpNativeInterop.WithSensitiveUtf8(req.Passphrase, passBytes =>
                        TotpNativeInterop.apchat_totp_export_aptotp(_vaultHandle, passBytes, (nuint)passBytes.Length, out outBuf));
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    byte[] raw = TotpNativeInterop.ConsumeBinaryBuffer(ref outBuf);
                    try
                    {
                        string b64 = Convert.ToBase64String(raw);
                        if (b64.Length > TotpPipeConstants.MaxMessageBytes - 1024)
                        {
                            return new TotpIpcResponse(false, "Exportovany archiv .aptotp prekracuje 64 KiB IPC limit.");
                        }

                        _lastActivityUtc = DateTimeOffset.UtcNow;
                        return new TotpIpcResponse(true, AptotpBase64: b64);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(raw);
                    }
                }

                case "import_aptotp":
                {
                    if (string.IsNullOrWhiteSpace(req.AptotpBase64) || string.IsNullOrWhiteSpace(req.Passphrase))
                    {
                        return new TotpIpcResponse(false, "aptotp_b64 and passphrase are required");
                    }

                    byte[] raw;
                    try
                    {
                        raw = Convert.FromBase64String(req.AptotpBase64);
                    }
                    catch (FormatException)
                    {
                        return new TotpIpcResponse(false, "Neplatny base64 obsah .aptotp souboru");
                    }

                    try
                    {
                        TotpNativeInterop.ApBuffer outBuf = default;
                        int rc = TotpNativeInterop.WithSensitiveUtf8(req.Passphrase, passBytes =>
                            TotpNativeInterop.apchat_totp_import_aptotp(
                                _vaultHandle, raw, (nuint)raw.Length, passBytes, (nuint)passBytes.Length, out outBuf));
                        if (rc != TotpNativeInterop.ApOk)
                        {
                            TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                            return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                        }

                        _lastActivityUtc = DateTimeOffset.UtcNow;
                        string json = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                        TotpImportResult? result = string.IsNullOrWhiteSpace(json)
                            ? new TotpImportResult(0, 0)
                            : JsonSerializer.Deserialize<TotpImportResult>(json, JsonOpts) ?? new TotpImportResult(0, 0);
                        return new TotpIpcResponse(true, ImportResult: result);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(raw);
                    }
                }

                case "export_multi_qr":
                {
                    if (string.IsNullOrWhiteSpace(req.Pin))
                    {
                        return new TotpIpcResponse(false, "6mistny PIN je povinny");
                    }

                    TotpNativeInterop.ApBuffer outBuf = default;
                    int rc = TotpNativeInterop.WithSensitiveUtf8(req.Pin, pinBytes =>
                        TotpNativeInterop.apchat_totp_export_multi_qr(_vaultHandle, pinBytes, (nuint)pinBytes.Length, out outBuf));
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    _lastActivityUtc = DateTimeOffset.UtcNow;
                    string json = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                    TotpMultiQrExportResult? result = string.IsNullOrWhiteSpace(json)
                        ? null
                        : JsonSerializer.Deserialize<TotpMultiQrExportResult>(json, JsonOpts);
                    return new TotpIpcResponse(true, MultiQr: result);
                }

                case "import_multi_qr":
                {
                    if (req.Frames is null || req.Frames.Count == 0
                        || string.IsNullOrWhiteSpace(req.QrKeyHex)
                        || string.IsNullOrWhiteSpace(req.Pin))
                    {
                        return new TotpIpcResponse(false, "frames, qr_key_hex and pin are required");
                    }

                    IntPtr[] framePtrs = new IntPtr[req.Frames.Count];
                    try
                    {
                        for (int i = 0; i < req.Frames.Count; i++)
                        {
                            framePtrs[i] = Marshal.StringToCoTaskMemUTF8(req.Frames[i]);
                        }

                        TotpNativeInterop.ApBuffer outBuf = default;
                        int rc = TotpNativeInterop.WithSensitiveUtf8(req.Pin, pinBytes =>
                            TotpNativeInterop.apchat_totp_import_multi_qr(
                                _vaultHandle,
                                framePtrs,
                                (nuint)framePtrs.Length,
                                req.QrKeyHex.Trim(),
                                pinBytes,
                                (nuint)pinBytes.Length,
                                out outBuf));
                        if (rc != TotpNativeInterop.ApOk)
                        {
                            TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                            return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                        }

                        _lastActivityUtc = DateTimeOffset.UtcNow;
                        string json = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                        TotpImportResult? result = string.IsNullOrWhiteSpace(json)
                            ? new TotpImportResult(0, 0)
                            : JsonSerializer.Deserialize<TotpImportResult>(json, JsonOpts) ?? new TotpImportResult(0, 0);
                        return new TotpIpcResponse(true, ImportResult: result);
                    }
                    finally
                    {
                        for (int i = 0; i < framePtrs.Length; i++)
                        {
                            if (framePtrs[i] != IntPtr.Zero)
                            {
                                Marshal.ZeroFreeCoTaskMemUTF8(framePtrs[i]);
                            }
                        }
                    }
                }

                case "generate_passphrase":
                {
                    int rc = TotpNativeInterop.apchat_totp_generate_passphrase(out TotpNativeInterop.ApBuffer outBuf);
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    string passphrase = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                    return new TotpIpcResponse(true, Passphrase: passphrase);
                }

                case "export_entry_uri":
                {
                    if (string.IsNullOrWhiteSpace(req.EntryId))
                    {
                        return new TotpIpcResponse(false, "entry_id is required");
                    }

                    int rc = TotpNativeInterop.apchat_totp_export_entry_uri(_vaultHandle, req.EntryId, out TotpNativeInterop.ApBuffer outBuf);
                    if (rc != TotpNativeInterop.ApOk)
                    {
                        TotpNativeInterop.apchat_totp_buffer_free(ref outBuf);
                        return new TotpIpcResponse(false, TotpNativeInterop.ReadLastError());
                    }

                    _lastActivityUtc = DateTimeOffset.UtcNow;
                    string uri = TotpNativeInterop.ConsumeUtf8Buffer(ref outBuf);
                    return new TotpIpcResponse(true, Uri: uri);
                }

                default:
                    return new TotpIpcResponse(false, $"Unknown operation: {req.Operation}");
            }
        }
    }

    private static void LockVaultInternal()
    {
        lock (VaultGate)
        {
            if (_vaultHandle != IntPtr.Zero)
            {
                TotpNativeInterop.apchat_totp_lock(_vaultHandle);
            }
        }
    }

    private static void LockAndFreeVault()
    {
        lock (VaultGate)
        {
            if (_vaultHandle != IntPtr.Zero)
            {
                TotpNativeInterop.apchat_totp_lock(_vaultHandle);
                TotpNativeInterop.apchat_totp_free(_vaultHandle);
                _vaultHandle = IntPtr.Zero;
            }
        }
    }
}
