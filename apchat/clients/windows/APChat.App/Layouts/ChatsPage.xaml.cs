using APChat.App.CoreBridge;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace APChat.App.Layouts;

public sealed partial class ChatsPage : Page
{
    private LiveAPChatCoreAdapter? _core;
    private ChatSummaryModel? _activeChat;
    private string _filterMode = "all";

    public ChatsPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is LiveAPChatCoreAdapter core)
        {
            _core = core;
            MessagesListView.ItemsSource = _core.ActiveMessages;
            ApplyFilter();
        }
    }

    private void ApplyFilter()
    {
        if (_core is null)
        {
            return;
        }

        string q = SearchBox.Text.Trim();
        IEnumerable<ChatSummaryModel> query = _core.Chats;

        if (_filterMode == "unread")
        {
            query = query.Where(c => c.UnreadCount > 0);
        }
        else if (_filterMode == "groups")
        {
            query = query.Where(c => c.IsGroup);
        }

        if (!string.IsNullOrEmpty(q))
        {
            query = query.Where(c =>
                c.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                c.LastMessagePreview.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        List<ChatSummaryModel> items = query.ToList();
        ChatsListView.ItemsSource = items;
        if (_activeChat is null || !items.Contains(_activeChat))
        {
            ChatsListView.SelectedItem = items.FirstOrDefault();
        }
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void OnClearSearchClick(object sender, RoutedEventArgs e)
    {
        SearchBox.Text = string.Empty;
        SearchBox.Focus(FocusState.Programmatic);
    }

    private void OnFilterAllClick(object sender, RoutedEventArgs e) { _filterMode = "all"; ApplyFilter(); }
    private void OnFilterUnreadClick(object sender, RoutedEventArgs e) { _filterMode = "unread"; ApplyFilter(); }
    private void OnFilterGroupsClick(object sender, RoutedEventArgs e) { _filterMode = "groups"; ApplyFilter(); }

    private void OnChatSelected(object sender, SelectionChangedEventArgs e)
    {
        _activeChat = ChatsListView.SelectedItem as ChatSummaryModel;
        SelfNotesPanel.Visibility = Visibility.Collapsed;
        ConversationPanel.Visibility = Visibility.Visible;

        if (_activeChat is not null)
        {
            ActiveChatTitle.Text = $"{_activeChat.InlinePresenceGlyph} {_activeChat.Title}";
            ActiveChatMeta.Text = _activeChat.IsGroup
                ? $"Skupina · {_activeChat.MemberCount} členů (max 32)"
                : (_activeChat.IsMuted ? "Notifikace ztlumeny" : "E2EE · ověřená relace");

            // Vzdy vycistit a nacist zpravy vybrane konverzace ze ziveho jadra (nebo lokalni cache).
            _core?.LoadConversationHistory(_activeChat.ConversationId);
            _core?.MarkConversationRead(_activeChat.ConversationId);
        }
        else
        {
            _core?.ActiveMessages.Clear();
        }
    }

    private void OnSendMessageClick(object sender, RoutedEventArgs e)
    {
        if (_core is null || _activeChat is null || string.IsNullOrWhiteSpace(MessageInputBox.Text))
        {
            return;
        }

        _core.SendText(_activeChat.ConversationId, MessageInputBox.Text);
        MessageInputBox.Text = string.Empty;
    }

    private async void OnAttachFileClick(object sender, RoutedEventArgs e)
    {
        if (_core is null || _activeChat is null)
        {
            return;
        }

        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            if (App.MainWindowHandle != IntPtr.Zero)
            {
                InitializeWithWindow.Initialize(picker, App.MainWindowHandle);
            }

            StorageFile? file = await picker.PickSingleFileAsync();
            if (file is null || string.IsNullOrWhiteSpace(file.Path))
            {
                return;
            }

            string mime = string.IsNullOrWhiteSpace(file.ContentType) ? "application/octet-stream" : file.ContentType;
            string? caption = string.IsNullOrWhiteSpace(MessageInputBox.Text) ? null : MessageInputBox.Text.Trim();
            if (_core.ImportBlobFromFile(file.Path, _activeChat.ConversationId, mime, caption, out _))
            {
                MessageInputBox.Text = string.Empty;
            }
        }
        catch (Exception ex)
        {
            _core.ReportDiagnostic(new DiagnosticBannerState(
                DiagnosticKind.StorageCorruptedOrFull,
                "Nepodařilo se připojit přílohu",
                ex.Message));
        }
    }

    private void OnToggleMuteClick(object sender, RoutedEventArgs e)
    {
        if (_core is null || _activeChat is null)
        {
            return;
        }

        int idx = _core.Chats.IndexOf(_activeChat);
        ChatSummaryModel updated = _activeChat with { IsMuted = !_activeChat.IsMuted };
        if (idx >= 0)
        {
            _core.Chats[idx] = updated;
        }
        _activeChat = updated;
        _core.SetConversationMuted(updated.ConversationId, updated.IsMuted);
        ActiveChatMeta.Text = updated.IsMuted ? "Notifikace ztlumeny" : "E2EE · ověřená relace";
    }

    private void OnOpenSelfNotesClick(object sender, RoutedEventArgs e)
    {
        ConversationPanel.Visibility = Visibility.Collapsed;
        SelfNotesPanel.Visibility = Visibility.Visible;
        NoteModel? first = _core?.SelfNotes.FirstOrDefault();
        if (first is not null)
        {
            SelfNoteTitleBox.Text = first.Title;
            SelfNoteBodyBox.Text = first.Body;
        }
    }

    private void OnBackToChatsClick(object sender, RoutedEventArgs e)
    {
        SelfNotesPanel.Visibility = Visibility.Collapsed;
        ConversationPanel.Visibility = Visibility.Visible;
    }

    private void OnSaveSelfNoteClick(object sender, RoutedEventArgs e)
    {
        if (_core is null || string.IsNullOrWhiteSpace(SelfNoteTitleBox.Text))
        {
            return;
        }

        _core.SelfNotes.Insert(0, new NoteModel(
            Guid.NewGuid().ToString("N"),
            SelfNoteTitleBox.Text.Trim(),
            SelfNoteBodyBox.Text,
            DateTimeOffset.Now.ToString("HH:mm"),
            false,
            "self"));
        SelfNoteTitleBox.Text = string.Empty;
        SelfNoteBodyBox.Text = string.Empty;
    }

    private async void OnNewAlarmClick(object sender, RoutedEventArgs e)
    {
        var titleBox = new TextBox { PlaceholderText = "Název budíku / připomínky" };
        var repeatCheck = new CheckBox { Content = "Opakovaně (Po · St · Pá)" };
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(titleBox);
        panel.Children.Add(repeatCheck);

        var dialog = new ContentDialog
        {
            Title = "Nový budík",
            Content = panel,
            PrimaryButtonText = "Uložit budík",
            CloseButtonText = "Zrušit",
            XamlRoot = XamlRoot
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(titleBox.Text))
        {
            byte mask = repeatCheck.IsChecked == true ? (byte)0b0010101 : (byte)0;
            _core?.AddAlarm(titleBox.Text.Trim(), DateTimeOffset.Now.AddMinutes(15), mask);
        }
    }
}
