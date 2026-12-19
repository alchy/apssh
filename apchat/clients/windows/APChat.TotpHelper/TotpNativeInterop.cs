using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace APChat.TotpHelper;

/// <summary>
/// P/Invoke wrapper exclusively targeting apchat_totp.dll (include/apchat/totp/totp_c.h).
/// This process NEVER loads apchat_v2.dll or any networking library.
/// </summary>
internal static class TotpNativeInterop
{
    private const string DllName = "apchat_totp.dll";
    public const uint ExpectedApiVersion = 20000;
    public const int ApOk = 0;

    [StructLayout(LayoutKind.Sequential)]
    internal struct ApBuffer
    {
        public IntPtr Data;
        public nuint Size;
    }

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern uint apchat_totp_api_version();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void apchat_totp_buffer_free(ref ApBuffer buffer);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_last_error(out ApBuffer outText);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_open(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string vaultPath,
        uint kdfIterations,
        out IntPtr outVault);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void apchat_totp_free(IntPtr vault);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_create_pin(IntPtr vault, byte[] pin, nuint pinLen);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_unlock_pin(IntPtr vault, byte[] pin, nuint pinLen, ulong nowMs);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_lock(IntPtr vault);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_is_unlocked(IntPtr vault, out int outUnlocked);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_add_uri(
        IntPtr vault,
        byte[] otpAuthUri,
        nuint uriLen,
        out ApBuffer outEntryJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_remove_entry(
        IntPtr vault,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string entryIdHex);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_list_codes(
        IntPtr vault,
        ulong nowSec,
        out ApBuffer outJson);

    internal static string ConsumeUtf8Buffer(ref ApBuffer buffer)
    {
        try
        {
            if (buffer.Data == IntPtr.Zero || buffer.Size == 0)
            {
                return string.Empty;
            }

            int length = checked((int)buffer.Size);
            byte[] managed = new byte[length];
            try
            {
                Marshal.Copy(buffer.Data, managed, 0, length);
                return Encoding.UTF8.GetString(managed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(managed);
            }
        }
        finally
        {
            apchat_totp_buffer_free(ref buffer);
        }
    }

    internal static string ReadLastError()
    {
        ApBuffer errBuf = default;
        try
        {
            if (apchat_totp_last_error(out errBuf) != ApOk)
            {
                return "Unknown TOTP native error";
            }

            string text = ConsumeUtf8Buffer(ref errBuf);
            return string.IsNullOrWhiteSpace(text) ? "TOTP operation failed" : text;
        }
        finally
        {
            apchat_totp_buffer_free(ref errBuf);
        }
    }

    internal static int WithSensitiveUtf8(string secret, Func<byte[], int> action)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            return action(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
