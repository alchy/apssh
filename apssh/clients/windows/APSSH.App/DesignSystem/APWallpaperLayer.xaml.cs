using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace APSSH.App.DesignSystem;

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
        Loaded += (_, _) =>
        {
            if (App.ThemeManager is not null)
            {
                App.ThemeManager.ThemeChanged += OnThemeChanged;
                WatermarkImage.Opacity = App.ThemeManager.WallpaperLogoOpacity;
            }
        };
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        WatermarkImage.Opacity = App.ThemeManager.WallpaperLogoOpacity;
    }

    private static void OnInnerContentChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is APWallpaperLayer layer)
        {
            layer.LayerContent.Content = e.NewValue;
        }
    }
}
