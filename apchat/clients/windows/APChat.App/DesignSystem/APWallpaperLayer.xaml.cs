using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace APChat.App.DesignSystem;

/// <summary>
/// Root wallpaper layer rendering ap-logo-final-outline.svg at subtle opacity (0.065 dark / 0.07 light)
/// underneath translucent glass surfaces controlled by APThemeManager.SurfaceAlpha.
/// </summary>
public sealed partial class APWallpaperLayer : UserControl
{
    public static readonly DependencyProperty InnerContentProperty = DependencyProperty.Register(
        nameof(InnerContent),
        typeof(UIElement),
        typeof(APWallpaperLayer),
        new PropertyMetadata(null, OnInnerContentChanged));

    public UIElement? InnerContent
    {
        get => (UIElement?)GetValue(InnerContentProperty);
        set => SetValue(InnerContentProperty, value);
    }

    public APWallpaperLayer()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (App.ThemeManager is not null)
        {
            App.ThemeManager.ThemeChanged += OnThemeChanged;
            RefreshWatermark();
        }
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        if (App.ThemeManager is not null)
        {
            App.ThemeManager.ThemeChanged -= OnThemeChanged;
        }
    }

    private void OnThemeChanged(object? sender, EventArgs e) => RefreshWatermark();

    private void RefreshWatermark()
    {
        APThemeManager tm = App.ThemeManager;
        WatermarkImage.Visibility = tm.WallpaperKind == APWallpaperKind.None
            ? Visibility.Collapsed
            : Visibility.Visible;
        WatermarkImage.Opacity = tm.WallpaperLogoOpacity;
    }

    private static void OnInnerContentChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is APWallpaperLayer layer)
        {
            layer.LayerContent.Content = e.NewValue;
        }
    }
}
