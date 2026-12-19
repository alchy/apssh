using APSSH.App.CoreBridge;
using APSSH.App.DesignSystem;
using APSSH.App.Layouts;
using Microsoft.UI.Xaml;

namespace APSSH.App;

public partial class App : Application
{
    public static APThemeManager ThemeManager { get; private set; } = null!;
    public static WindowsTpmKeyAdapter TpmKeys { get; private set; } = null!;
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

        TpmKeys = new WindowsTpmKeyAdapter(realm: "apssh");
        _mainWindow = new MainWindow(ThemeManager, TpmKeys);
        _mainWindow.Activate();
    }
}
