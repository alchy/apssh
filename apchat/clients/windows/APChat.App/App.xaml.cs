using System.Runtime.InteropServices;
using System.Security.Cryptography;
using APChat.App.CoreBridge;
using APChat.App.DesignSystem;
using APChat.App.Layouts;
using APChat.TotpContract;
using Microsoft.UI.Xaml;
using WinRT.Interop;

namespace APChat.App;

public partial class App : Application
{
    public static LiveAPChatCoreAdapter Core { get; private set; } = null!;
    public static ITotpEnclavePort TotpEnclave { get; private set; } = null!;
    public static WindowsTpmKeyAdapter TpmKeys { get; private set; } = null!;
    public static APThemeManager ThemeManager { get; private set; } = null!;
    public static IntPtr MainWindowHandle { get; private set; } = IntPtr.Zero;

    private MainWindow? _mainWindow;

    public App()
    {
        InitializeComponent();
        RequestedTheme = ApplicationTheme.Dark;
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        ThemeManager = new APThemeManager(Resources);
        ThemeManager.Apply(APThemeMode.Dark, APColorPalette.Terracotta, surfaceAlpha: 0.90);

        TpmKeys = new WindowsTpmKeyAdapter(realm: "apchat");
        Core = new LiveAPChatCoreAdapter();
        TotpEnclave = new NamedPipeTotpClient();

        InitializeNativeCore();

        _mainWindow = new MainWindow(Core, TotpEnclave, TpmKeys, ThemeManager);
        MainWindowHandle = WindowNative.GetWindowHandle(_mainWindow);
        _mainWindow.Closed += async (_, _) =>
        {
            await TotpEnclave.LockAsync().ConfigureAwait(false);
            await TotpEnclave.DisposeAsync().ConfigureAwait(false);
            Core.Dispose();
        };
        _mainWindow.Activate();
    }

    private static void InitializeNativeCore()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string storeDir = Path.Combine(localAppData, "APChat", "store");
        byte[]? masterKey = null;
        try
        {
            Directory.CreateDirectory(storeDir);
            masterKey = LoadOrCreateDpapiMasterKey(Path.Combine(storeDir, "master.key.dpapi"));
            if (Core.TryOpenNative(storeDir, masterKey))
            {
                Core.RefreshAllSnapshots();
            }
        }
        catch (Exception ex)
        {
            Core.ReportDiagnostic(new DiagnosticBannerState(
                DiagnosticKind.StorageCorruptedOrFull,
                "Nepodařilo se inicializovat šifrované úložiště",
                ex.Message));
        }
        finally
        {
            if (masterKey is not null)
            {
                CryptographicOperations.ZeroMemory(masterKey);
            }
        }
    }

    private static byte[] LoadOrCreateDpapiMasterKey(string dpapiKeyPath)
    {
        if (File.Exists(dpapiKeyPath))
        {
            byte[] protectedBytes = File.ReadAllBytes(dpapiKeyPath);
            byte[]? unprotected = UnprotectDpapi(protectedBytes);
            if (unprotected is not null && unprotected.Length == 32)
            {
                return unprotected;
            }
        }

        byte[] freshKey = RandomNumberGenerator.GetBytes(32);
        byte[]? wrapped = ProtectDpapi(freshKey);
        if (wrapped is not null)
        {
            File.WriteAllBytes(dpapiKeyPath, wrapped);
        }
        return freshKey;
    }

    private static byte[]? ProtectDpapi(byte[] plain)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB outBlob = default;
        try
        {
            inBlob.cbData = plain.Length;
            inBlob.pbData = Marshal.AllocHGlobal(plain.Length);
            Marshal.Copy(plain, 0, inBlob.pbData, plain.Length);

            if (!CryptProtectData(ref inBlob, "APChatMasterKey", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x01, out outBlob))
            {
                return null;
            }

            byte[] result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            if (inBlob.pbData != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(inBlob.pbData);
            }
            if (outBlob.pbData != IntPtr.Zero)
            {
                LocalFree(outBlob.pbData);
            }
        }
    }

    private static byte[]? UnprotectDpapi(byte[] cipher)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB outBlob = default;
        try
        {
            inBlob.cbData = cipher.Length;
            inBlob.pbData = Marshal.AllocHGlobal(cipher.Length);
            Marshal.Copy(cipher, 0, inBlob.pbData, cipher.Length);

            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x01, out outBlob))
            {
                return null;
            }

            byte[] result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            if (inBlob.pbData != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(inBlob.pbData);
            }
            if (outBlob.pbData != IntPtr.Zero)
            {
                LocalFree(outBlob.pbData);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
