using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using APChat.TotpContract;
using Microsoft.Win32.SafeHandles;

namespace APChat.App.CoreBridge;

/// <summary>
/// Named Pipe IPC client communicating with the physically isolated APChat.TotpHelper process
/// launched in a zero-capability Windows AppContainer (PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES).
/// Uses 4-byte length-prefixed framing capped at TotpPipeConstants.MaxMessageBytes (64 KiB).
/// APChat.App NEVER links or loads apchat_totp.dll directly.
/// </summary>
public sealed class NamedPipeTotpClient : ITotpEnclavePort
{
    private const string AppContainerName = "APChat.TotpEnclave.AppContainer";
    private const string AppContainerDisplayName = "APChat Isolated TOTP Enclave";
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009;
    private const uint STILL_ACTIVE = 259;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly SemaphoreSlim _ioGate = new(1, 1);
    private NamedPipeClientStream? _pipe;
    private SafeProcessHandle? _helperProcessHandle;

    public async Task<TotpStatusResponse> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("status"), cancellationToken).ConfigureAwait(false);
        return resp.Status ?? new TotpStatusResponse(false, 20000, TotpPipeConstants.AutoLockSeconds);
    }

    public async Task<TotpOperationResult> TouchAsync(CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("touch"), cancellationToken).ConfigureAwait(false);
        return new TotpOperationResult(resp.Ok, resp.Error);
    }

    public async Task<TotpBackoffStatus> GetBackoffStatusAsync(CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("backoff_status"), cancellationToken).ConfigureAwait(false);
        return resp.Backoff ?? new TotpBackoffStatus(0, 0);
    }

    public async Task<TotpOperationResult> CreatePinAsync(string pin, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("create_pin", Pin: pin), cancellationToken).ConfigureAwait(false);
        return new TotpOperationResult(resp.Ok, resp.Error);
    }

    public async Task<TotpOperationResult> UnlockWithPinAsync(string pin, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("unlock_pin", Pin: pin), cancellationToken).ConfigureAwait(false);
        return new TotpOperationResult(resp.Ok, resp.Error);
    }

    public async Task<TotpOperationResult> LockAsync(CancellationToken cancellationToken = default)
    {
        if (_pipe is null || !_pipe.IsConnected)
        {
            return new TotpOperationResult(true);
        }

        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("lock"), cancellationToken).ConfigureAwait(false);
        return new TotpOperationResult(resp.Ok, resp.Error);
    }

    public async Task<TotpEntryMetadata?> AddOtpAuthUriAsync(string otpAuthUri, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("add_uri", Uri: otpAuthUri), cancellationToken).ConfigureAwait(false);
        if (!resp.Ok)
        {
            throw new InvalidOperationException(resp.Error ?? "Nepodařilo se přidat TOTP záznam.");
        }
        return resp.Entry;
    }

    public async Task<TotpOperationResult> RemoveEntryAsync(string entryIdHex, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("remove_entry", EntryId: entryIdHex), cancellationToken).ConfigureAwait(false);
        return new TotpOperationResult(resp.Ok, resp.Error);
    }

    public async Task<IReadOnlyList<TotpCodeItem>> ListCodesAsync(long? unixTimeSeconds = null, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(
            new TotpIpcRequest("list_codes", NowSec: unixTimeSeconds),
            cancellationToken).ConfigureAwait(false);
        if (!resp.Ok)
        {
            throw new InvalidOperationException(resp.Error ?? "TOTP trezor je zamčený.");
        }
        return resp.Codes ?? Array.Empty<TotpCodeItem>();
    }

    public async Task<byte[]> ExportAptotpAsync(string passphrase, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(
            new TotpIpcRequest("export_aptotp", Passphrase: passphrase),
            cancellationToken).ConfigureAwait(false);
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.AptotpBase64))
        {
            throw new InvalidOperationException(resp.Error ?? "Export archivu .aptotp selhal.");
        }

        return Convert.FromBase64String(resp.AptotpBase64);
    }

    public async Task<TotpImportResult> ImportAptotpAsync(byte[] data, string passphrase, CancellationToken cancellationToken = default)
    {
        string b64 = Convert.ToBase64String(data);
        TotpIpcResponse resp = await SendAsync(
            new TotpIpcRequest("import_aptotp", Passphrase: passphrase, AptotpBase64: b64),
            cancellationToken).ConfigureAwait(false);
        if (!resp.Ok || resp.ImportResult is null)
        {
            throw new InvalidOperationException(resp.Error ?? "Import archivu .aptotp selhal.");
        }

        return resp.ImportResult;
    }

    public async Task<TotpMultiQrExportResult> ExportMultiQrAsync(string pin6, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(
            new TotpIpcRequest("export_multi_qr", Pin: pin6),
            cancellationToken).ConfigureAwait(false);
        if (!resp.Ok || resp.MultiQr is null)
        {
            throw new InvalidOperationException(resp.Error ?? "Export multi-QR selhal.");
        }

        return resp.MultiQr;
    }

    public async Task<TotpImportResult> ImportMultiQrAsync(
        IReadOnlyList<string> frames,
        string qrKeyHex,
        string pin6,
        CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(
            new TotpIpcRequest("import_multi_qr", Pin: pin6, Frames: frames, QrKeyHex: qrKeyHex),
            cancellationToken).ConfigureAwait(false);
        if (!resp.Ok || resp.ImportResult is null)
        {
            throw new InvalidOperationException(resp.Error ?? "Import multi-QR selhal.");
        }

        return resp.ImportResult;
    }

    public async Task<string> GeneratePassphraseAsync(CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(new TotpIpcRequest("generate_passphrase"), cancellationToken).ConfigureAwait(false);
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.Passphrase))
        {
            throw new InvalidOperationException(resp.Error ?? "Nepodařilo se vygenerovat přenosovou frázi.");
        }

        return resp.Passphrase;
    }

    public async Task<string> ExportEntryUriAsync(string entryIdHex, CancellationToken cancellationToken = default)
    {
        TotpIpcResponse resp = await SendAsync(
            new TotpIpcRequest("export_entry_uri", EntryId: entryIdHex),
            cancellationToken).ConfigureAwait(false);
        if (!resp.Ok || string.IsNullOrWhiteSpace(resp.Uri))
        {
            throw new InvalidOperationException(resp.Error ?? "Export otpauth:// URI selhal.");
        }

        return resp.Uri;
    }

    private async Task<TotpIpcResponse> SendAsync(TotpIpcRequest request, CancellationToken ct)
    {
        await _ioGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await EnsureConnectedAsync(ct).ConfigureAwait(false);

            byte[] reqBytes = JsonSerializer.SerializeToUtf8Bytes(request, JsonOpts);
            try
            {
                if (reqBytes.Length == 0 || reqBytes.Length > TotpPipeConstants.MaxMessageBytes)
                {
                    return new TotpIpcResponse(false, "Požadavek překračuje maximální délku IPC rámce.");
                }

                byte[] header = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)reqBytes.Length);
                await _pipe!.WriteAsync(header, ct).ConfigureAwait(false);
                await _pipe.WriteAsync(reqBytes, ct).ConfigureAwait(false);
                await _pipe.FlushAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(reqBytes);
            }

            byte[] respHeader = new byte[4];
            if (!await TryReadExactAsync(_pipe!, respHeader, ct).ConfigureAwait(false))
            {
                ResetConnection();
                return new TotpIpcResponse(false, "TOTP helper uzavřel spojení.");
            }

            uint respLen = BinaryPrimitives.ReadUInt32LittleEndian(respHeader);
            if (respLen == 0 || respLen > TotpPipeConstants.MaxMessageBytes)
            {
                ResetConnection();
                return new TotpIpcResponse(false, "Neplatná délka odpovědi TOTP enklávy.");
            }

            byte[] respBody = new byte[respLen];
            try
            {
                if (!await TryReadExactAsync(_pipe!, respBody, ct).ConfigureAwait(false))
                {
                    ResetConnection();
                    return new TotpIpcResponse(false, "TOTP helper předčasně ukončil odpověď.");
                }

                return JsonSerializer.Deserialize<TotpIpcResponse>(respBody, JsonOpts)
                    ?? new TotpIpcResponse(false, "Neplatná odpověď TOTP enklávy.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(respBody);
            }
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            ResetConnection();
            return new TotpIpcResponse(false, $"TOTP helper nedostupný: {ex.Message}");
        }
        finally
        {
            _ioGate.Release();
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

    private async Task EnsureConnectedAsync(CancellationToken ct)
    {
        if (_pipe is not null && _pipe.IsConnected)
        {
            return;
        }

        ResetConnection();
        EnsureHelperRunningInAppContainer();

        string pipeName = BuildUserScopedPipeName();
        var client = new NamedPipeClientStream(
            serverName: ".",
            pipeName: pipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

        try
        {
            await client.ConnectAsync(timeout: 2500, ct).ConfigureAwait(false);
            _pipe = client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private void EnsureHelperRunningInAppContainer()
    {
        if (_helperProcessHandle is not null && !_helperProcessHandle.IsInvalid && !_helperProcessHandle.IsClosed)
        {
            if (GetExitCodeProcess(_helperProcessHandle, out uint exitCode) && exitCode == STILL_ACTIVE)
            {
                return;
            }

            _helperProcessHandle.Dispose();
            _helperProcessHandle = null;
        }

        string helperPath = Path.Combine(AppContext.BaseDirectory, "APChat.TotpHelper.exe");
        if (!File.Exists(helperPath))
        {
            throw new FileNotFoundException("Izolovaný TOTP helper (APChat.TotpHelper.exe) nebyl nalezen.", helperPath);
        }

        _helperProcessHandle = LaunchInAppContainer(helperPath);
    }

    /// <summary>
    /// Fail-closed launch of APChat.TotpHelper.exe inside a zero-capability Windows AppContainer
    /// (PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES with CapabilityCount = 0 — no network access).
    /// </summary>
    private static SafeProcessHandle LaunchInAppContainer(string helperExePath)
    {
        IntPtr appContainerSid = IntPtr.Zero;
        IntPtr attrList = IntPtr.Zero;
        IntPtr secCapsPtr = IntPtr.Zero;
        bool attrListInitialized = false;

        try
        {
            int hr = CreateAppContainerProfile(
                AppContainerName,
                AppContainerDisplayName,
                "Zero-network AppContainer sandbox for APChat TOTP enclave",
                IntPtr.Zero,
                0,
                out appContainerSid);

            const int HRESULT_ALREADY_EXISTS = unchecked((int)0x800700B7);
            if (hr == HRESULT_ALREADY_EXISTS)
            {
                hr = DeriveAppContainerSidFromAppContainerName(AppContainerName, out appContainerSid);
            }

            if (hr != 0 || appContainerSid == IntPtr.Zero)
            {
                throw new InvalidOperationException(
                    $"Fail-closed: Nepodařilo se vytvořit/odvodit AppContainer SID (HRESULT 0x{hr:X8}).");
            }

            nint attrListSize = 0;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrListSize);
            if (attrListSize <= 0)
            {
                throw new InvalidOperationException("Fail-closed: InitializeProcThreadAttributeList size query selhal.");
            }

            attrList = Marshal.AllocHGlobal(attrListSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref attrListSize))
            {
                throw new InvalidOperationException(
                    $"Fail-closed: InitializeProcThreadAttributeList selhal (Win32 {Marshal.GetLastWin32Error()}).");
            }
            attrListInitialized = true;

            var secCaps = new SECURITY_CAPABILITIES
            {
                AppContainerSid = appContainerSid,
                Capabilities = IntPtr.Zero,
                CapabilityCount = 0, // Zero capabilities: no internetClient, no privateNetworkClientServer
                Reserved = 0
            };
            secCapsPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SECURITY_CAPABILITIES>());
            Marshal.StructureToPtr(secCaps, secCapsPtr, fDeleteOld: false);

            if (!UpdateProcThreadAttribute(
                attrList,
                0,
                (IntPtr)PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                secCapsPtr,
                (nint)Marshal.SizeOf<SECURITY_CAPABILITIES>(),
                IntPtr.Zero,
                IntPtr.Zero))
            {
                throw new InvalidOperationException(
                    $"Fail-closed: UpdateProcThreadAttribute(SECURITY_CAPABILITIES) selhal (Win32 {Marshal.GetLastWin32Error()}).");
            }

            var startupInfo = new STARTUPINFOEX();
            startupInfo.StartupInfo.cb = Marshal.SizeOf<STARTUPINFOEX>();
            startupInfo.lpAttributeList = attrList;

            string commandLine = $"\"{helperExePath}\"";
            if (!CreateProcessW(
                helperExePath,
                commandLine,
                IntPtr.Zero,
                IntPtr.Zero,
                bInheritHandles: false,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                IntPtr.Zero,
                Path.GetDirectoryName(helperExePath),
                ref startupInfo,
                out PROCESS_INFORMATION procInfo))
            {
                throw new InvalidOperationException(
                    $"Fail-closed: CreateProcessW v AppContaineru selhal (Win32 {Marshal.GetLastWin32Error()}).");
            }

            if (procInfo.hThread != IntPtr.Zero)
            {
                CloseHandle(procInfo.hThread);
            }

            return new SafeProcessHandle(procInfo.hProcess, ownsHandle: true);
        }
        finally
        {
            if (attrListInitialized && attrList != IntPtr.Zero)
            {
                DeleteProcThreadAttributeList(attrList);
            }
            if (attrList != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(attrList);
            }
            if (secCapsPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(secCapsPtr);
            }
            if (appContainerSid != IntPtr.Zero)
            {
                FreeSid(appContainerSid);
            }
        }
    }

    private static string BuildUserScopedPipeName()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new InvalidOperationException("Cannot determine user SID.");
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(sid));
        return TotpPipeConstants.PipeNamePrefix + Convert.ToHexString(hash[..8]).ToLowerInvariant();
    }

    private void ResetConnection()
    {
        _pipe?.Dispose();
        _pipe = null;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await LockAsync().ConfigureAwait(false);
        }
        catch
        {
            // Ignore shutdown errors
        }

        ResetConnection();
        _helperProcessHandle?.Dispose();
        _helperProcessHandle = null;
        _ioGate.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_CAPABILITIES
    {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOEX
    {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int CreateAppContainerProfile(
        string pszAppContainerName,
        string pszDisplayName,
        string pszDescription,
        IntPtr pCapabilities,
        uint dwCapabilityCount,
        out IntPtr ppSidAppContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(
        string pszAppContainerName,
        out IntPtr ppsidAppContainerSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr pSid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList, uint dwAttributeCount, uint dwFlags, ref nint lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, nint cbSize,
        IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        string? lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
