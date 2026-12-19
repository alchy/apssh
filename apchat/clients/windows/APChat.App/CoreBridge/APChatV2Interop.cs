using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace APChat.App.CoreBridge;

public sealed record APChatStructuredError(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("relay_error")] string RelayError,
    [property: JsonPropertyName("retry_after_sec")] int RetryAfterSec);

/// <summary>
/// P/Invoke bindings exclusively for apchat_v2.dll (include/apchat/v2/apchat_c_v2.h).
/// NEVER links or loads apchat_totp.dll.
/// Guarantees apchat_v2_buffer_free on every branch and CryptographicOperations.ZeroMemory on sensitive buffers.
/// </summary>
public static class APChatV2Interop
{
    private const string DllName = "apchat_v2.dll";
    public const uint ExpectedApiVersion = 20000;
    public const int ApOk = 0;

    [StructLayout(LayoutKind.Sequential)]
    public struct ApBuffer
    {
        public IntPtr Data;
        public nuint Size;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate void WakeCallback(IntPtr context);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern uint apchat_v2_api_version();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void apchat_v2_buffer_free(ref ApBuffer buffer);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_last_error(out ApBuffer outText);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_last_error_json(out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_open(byte[] configJson, nuint configSize, out IntPtr outService);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void apchat_v2_free(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_start(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_close(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_wipe_device(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_set_wake_callback(IntPtr service, WakeCallback? cb, IntPtr ctx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_drain_events(IntPtr service, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_wait_events(IntPtr service, int timeoutMs, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_on_foreground(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_on_background(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_on_network_changed(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_on_push_wake(IntPtr service, uint budgetMs);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_snapshot(
        IntPtr service,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string kind,
        byte[]? paramsJson,
        nuint paramsSize,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_dispatch_intent(
        IntPtr service,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string action,
        byte[]? paramsJson,
        nuint paramsSize,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_blob_import_fd(
        IntPtr service,
        int fd,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string convIdHex,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string mimeHint,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string filename,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? caption,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_blob_import_handle(
        IntPtr service,
        IntPtr win32Handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string convIdHex,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string mimeHint,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string filename,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? caption,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_blob_reader_open(
        IntPtr service,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string blobIdHex,
        out IntPtr outReader);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apchat_v2_blob_reader_read_at(
        IntPtr reader,
        ulong offset,
        byte[] dst,
        nuint len,
        out nuint outRead);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void apchat_v2_blob_reader_close(IntPtr reader);

    /// <summary>
    /// Extracts UTF-8 string from native ap_buffer, zeroes intermediate managed bytes,
    /// and ALWAYS frees native memory via apchat_v2_buffer_free.
    /// </summary>
    public static string ConsumeUtf8Buffer(ref ApBuffer buffer)
    {
        try
        {
            if (buffer.Data == IntPtr.Zero || buffer.Size == 0)
            {
                return string.Empty;
            }

            int len = checked((int)buffer.Size);
            byte[] managed = new byte[len];
            try
            {
                Marshal.Copy(buffer.Data, managed, 0, len);
                return Encoding.UTF8.GetString(managed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(managed);
            }
        }
        finally
        {
            apchat_v2_buffer_free(ref buffer);
        }
    }

    public static string ReadLastError()
    {
        ApBuffer errBuf = default;
        try
        {
            int rc = apchat_v2_last_error(out errBuf);
            if (rc != ApOk)
            {
                return "Native apchat_v2 error";
            }

            string msg = ConsumeUtf8Buffer(ref errBuf);
            return string.IsNullOrWhiteSpace(msg) ? "Native apchat_v2 operation failed" : msg;
        }
        finally
        {
            apchat_v2_buffer_free(ref errBuf);
        }
    }

    public static APChatStructuredError? ReadLastErrorJson()
    {
        ApBuffer errBuf = default;
        try
        {
            int rc = apchat_v2_last_error_json(out errBuf);
            if (rc != ApOk)
            {
                return null;
            }

            string json = ConsumeUtf8Buffer(ref errBuf);
            if (string.IsNullOrWhiteSpace(json))
            {
                return null;
            }

            return JsonSerializer.Deserialize<APChatStructuredError>(json);
        }
        catch
        {
            return null;
        }
        finally
        {
            apchat_v2_buffer_free(ref errBuf);
        }
    }

    public static int WithZeroedUtf8(string json, Func<byte[], int> call)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(json);
        try
        {
            return call(utf8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }
}
