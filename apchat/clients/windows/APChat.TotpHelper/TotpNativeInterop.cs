using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace APChat.TotpHelper;

/// <summary>
/// P/Invoke obalka vyhradne pro apchat_totp.dll (include/apchat/totp/totp_c.h).
/// Tento proces NIKDY nenacita apchat_v2.dll ani zadnou sitovou knihovnu.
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

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_export_aptotp(
        IntPtr vault,
        byte[] passphrase,
        nuint passphraseLen,
        out ApBuffer outBuf);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_import_aptotp(
        IntPtr vault,
        byte[] data,
        nuint dataLen,
        byte[] passphrase,
        nuint passphraseLen,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_export_multi_qr(
        IntPtr vault,
        byte[] pin6,
        nuint pin6Len,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_import_multi_qr(
        IntPtr vault,
        IntPtr[] frames,
        nuint frameCount,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string qrKeyHex,
        byte[] pin6,
        nuint pin6Len,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_multi_qr_create(out IntPtr outAssembler);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void apchat_totp_multi_qr_destroy(IntPtr assembler);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_multi_qr_feed(
        IntPtr assembler,
        byte[] frame,
        nuint frameLen,
        out ApBuffer outProgressJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_multi_qr_finalize_import(
        IntPtr assembler,
        IntPtr vault,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string qrKeyHex,
        byte[] pin6,
        nuint pin6Len,
        out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_generate_passphrase(out ApBuffer outPassphrase);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_export_entry_uri(
        IntPtr vault,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string entryIdHex,
        out ApBuffer outUri);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int apchat_totp_backoff_status(
        IntPtr vault,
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

    internal static byte[] ConsumeBinaryBuffer(ref ApBuffer buffer)
    {
        try
        {
            if (buffer.Data == IntPtr.Zero || buffer.Size == 0)
            {
                return Array.Empty<byte>();
            }

            int length = checked((int)buffer.Size);
            byte[] managed = new byte[length];
            Marshal.Copy(buffer.Data, managed, 0, length);
            return managed;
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
                return "Neznama nativni chyba TOTP";
            }

            string text = ConsumeUtf8Buffer(ref errBuf);
            return string.IsNullOrWhiteSpace(text) ? "Operace TOTP selhala" : text;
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
