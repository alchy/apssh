using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace APSSH.App.CoreBridge;

/// <summary>
/// P/Invoke wrapper over apssh_c.dll (ithaca/ap/ap_c.h + apssh/apssh_access_c.h).
/// Strictly isolated to realm "apssh"; zeroes all password and native output buffers after use.
/// </summary>
public static class ApsshInterop
{
    private const string DllName = "apssh_c.dll";
    public const int ApOk = 0;

    [StructLayout(LayoutKind.Sequential)]
    public struct ApBuffer
    {
        public IntPtr Data;
        public nuint Size;
    }

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern uint ap_api_version();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void ap_buffer_free(ref ApBuffer buffer);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_last_error(out ApBuffer outText);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_open(byte[]? optionsJson, nuint optionsSize, out IntPtr outDevice);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void ap_device_free(IntPtr device);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_status(IntPtr device, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_set_setting(
        IntPtr device,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string key,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string value);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_connect(IntPtr device);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_disconnect(IntPtr device);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_devices(IntPtr device, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_revoke(IntPtr device, byte[] deviceId, nuint size);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int ap_device_wait_events(IntPtr device, int timeoutMs, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_access_available();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_access_service_open(
        IntPtr device, byte[]? optionsJson, nuint optionsSize, out IntPtr outService);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern void apssh_access_service_free(IntPtr service);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_access_service_info(IntPtr service, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_access_service_set_allow_exec(IntPtr service, int allow);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_access_service_grants(IntPtr service, out ApBuffer outJson);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_access_service_revoke(IntPtr service, byte[] deviceId, nuint size);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_device_exec(
        IntPtr device,
        byte[] deviceId,
        nuint deviceIdSize,
        byte[] requestJson,
        nuint requestSize,
        byte[]? input,
        nuint inputSize,
        byte[]? password,
        nuint passwordSize,
        out ApBuffer outResultJson,
        out ApBuffer outStdout,
        out ApBuffer outStderr);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int apssh_device_end_access(IntPtr device, byte[] deviceId, nuint size, int timeoutMs);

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
            ap_buffer_free(ref buffer);
        }
    }

    public static int ExecWithZeroedPassword(
        IntPtr device,
        byte[] deviceId32,
        string requestJson,
        string? password,
        out string resultJson,
        out string stdoutText,
        out string stderrText)
    {
        byte[] reqBytes = Encoding.UTF8.GetBytes(requestJson);
        byte[]? pwdBytes = string.IsNullOrEmpty(password) ? null : Encoding.UTF8.GetBytes(password);
        ApBuffer resBuf = default;
        ApBuffer outBuf = default;
        ApBuffer errBuf = default;
        try
        {
            int rc = apssh_device_exec(
                device,
                deviceId32,
                (nuint)deviceId32.Length,
                reqBytes,
                (nuint)reqBytes.Length,
                null,
                0,
                pwdBytes,
                (nuint)(pwdBytes?.Length ?? 0),
                out resBuf,
                out outBuf,
                out errBuf);

            resultJson = ConsumeUtf8Buffer(ref resBuf);
            stdoutText = ConsumeUtf8Buffer(ref outBuf);
            stderrText = ConsumeUtf8Buffer(ref errBuf);
            return rc;
        }
        finally
        {
            ap_buffer_free(ref resBuf);
            ap_buffer_free(ref outBuf);
            ap_buffer_free(ref errBuf);
            CryptographicOperations.ZeroMemory(reqBytes);
            if (pwdBytes is not null)
            {
                CryptographicOperations.ZeroMemory(pwdBytes);
            }
        }
    }
}
