using APChat.App.CoreBridge;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace APChat.App.Layouts;

public sealed partial class GlobalVisibilityBar : UserControl
{
    private LiveAPChatCoreAdapter? _core;

    public event EventHandler<AlarmModel>? AlarmBadgeClicked;

    public GlobalVisibilityBar()
    {
        InitializeComponent();
    }

    public void Bind(LiveAPChatCoreAdapter core)
    {
        if (_core is not null)
        {
            _core.PresenceOrAlarmChanged -= OnCoreChanged;
        }

        _core = core;
        _core.PresenceOrAlarmChanged += OnCoreChanged;
        RefreshVisualState();
    }

    public void SetSectionTitle(string title)
    {
        SectionTitleText.Text = title.ToUpperInvariant();
    }

    private void OnCoreChanged(object? sender, EventArgs e)
    {
        DispatcherQueue.TryEnqueue(RefreshVisualState);
    }

    public void RefreshVisualState()
    {
        if (_core is null)
        {
            return;
        }

        if (_core.IsInvisible)
        {
            VisibilityLabel.Text = "○ Skrytý";
            VisibilityLabel.Foreground = (Brush)Application.Current.Resources["APActiveStatusOfflineBrush"];
        }
        else
        {
            VisibilityLabel.Text = "● Online";
            VisibilityLabel.Foreground = (Brush)Application.Current.Resources["APActiveStatusOnlineBrush"];
        }

        if (_core.IsSleep)
        {
            SleepLabel.Text = "☾ Sleep zapnut";
            SleepLabel.Foreground = (Brush)Application.Current.Resources["APActiveStatusSleepBrush"];
            SleepToggleButton.BorderBrush = (Brush)Application.Current.Resources["APActiveStatusSleepBrush"];
        }
        else
        {
            SleepLabel.Text = "☾ Sleep";
            SleepLabel.Foreground = (Brush)Application.Current.Resources["APActiveTextSecondaryBrush"];
            SleepToggleButton.BorderBrush = (Brush)Application.Current.Resources["APActiveBorderStrongBrush"];
        }

        AlarmModel? nextAlarm = _core.GetNextActiveAlarm();
        if (nextAlarm is null)
        {
            AlarmBadgeButton.Visibility = Visibility.Collapsed;
        }
        else
        {
            AlarmBadgeButton.Visibility = Visibility.Visible;
            AlarmBadgeLabel.Text = $"⏰ {nextAlarm.TimeText}";
            if (nextAlarm.IsRinging)
            {
                AlarmBadgeButton.Background = (Brush)Application.Current.Resources["APActiveStatusDangerBgBrush"];
                AlarmBadgeButton.BorderBrush = (Brush)Application.Current.Resources["APActiveStatusDangerBrush"];
                AlarmBadgeLabel.Foreground = (Brush)Application.Current.Resources["APActiveStatusDangerBrush"];
            }
            else
            {
                AlarmBadgeButton.Background = (Brush)Application.Current.Resources["APActiveAccentSoftBrush"];
                AlarmBadgeButton.BorderBrush = (Brush)Application.Current.Resources["APActiveAccentBorderBrush"];
                AlarmBadgeLabel.Foreground = (Brush)Application.Current.Resources["APActiveAccentBrush"];
            }
        }
    }

    private void OnVisibilityToggleClick(object sender, RoutedEventArgs e)
    {
        _core?.ToggleInvisible();
    }

    private void OnSleepToggleClick(object sender, RoutedEventArgs e)
    {
        _core?.ToggleSleep();
    }

    private void OnAlarmBadgeClick(object sender, RoutedEventArgs e)
    {
        AlarmModel? next = _core?.GetNextActiveAlarm();
        if (next is not null)
        {
            AlarmBadgeClicked?.Invoke(this, next);
        }
    }
}
