using APChat.App.CoreBridge;
using APChat.App.DesignSystem;
using APChat.App.Layouts;
using APChat.TotpContract;
using Microsoft.UI.Xaml;

namespace APChat.App;

public partial class App : Application
{
    public static LiveAPChatCoreAdapter Core { get; private set; } = null!;
    public static ITotpEnclavePort TotpEnclave { get; private set; } = null!;
    public static WindowsTpmKeyAdapter TpmKeys { get; private set; } = null!;
    public static APThemeManager ThemeManager { get; private set; } = null!;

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

        _mainWindow = new MainWindow(Core, TotpEnclave, TpmKeys, ThemeManager);
        _mainWindow.Closed += async (_, _) =>
        {
            await TotpEnclave.LockAsync().ConfigureAwait(false);
            await TotpEnclave.DisposeAsync().ConfigureAwait(false);
            Core.Dispose();
        };
        _mainWindow.Activate();
    }
}
