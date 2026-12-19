using APChat.App.CoreBridge;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;

namespace APChat.App.Layouts;

public sealed partial class ContactsPage : Page
{
    private LiveAPChatCoreAdapter? _core;
    private ContactModel? _selected;
    private bool _isEditing;

    public ContactsPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is LiveAPChatCoreAdapter core)
        {
            _core = core;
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
        var filtered = string.IsNullOrEmpty(q)
            ? _core.Contacts.ToList()
            : _core.Contacts.Where(c =>
                c.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                c.Handle.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

        ContactsListView.ItemsSource = filtered;
        if (_selected is null || !filtered.Contains(_selected))
        {
            ContactsListView.SelectedItem = filtered.FirstOrDefault();
        }
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void OnClearSearchClick(object sender, RoutedEventArgs e)
    {
        SearchBox.Text = string.Empty;
        SearchBox.Focus(FocusState.Programmatic);
    }

    private void OnContactSelected(object sender, SelectionChangedEventArgs e)
    {
        _selected = ContactsListView.SelectedItem as ContactModel;
        _isEditing = false;
        RenderDetail();
    }

    private void RenderDetail()
    {
        if (_selected is null)
        {
            DetailPanel.Visibility = Visibility.Collapsed;
            return;
        }

        DetailPanel.Visibility = Visibility.Visible;
        ContactNameTitle.Text = $"{_selected.InlinePresenceGlyph} {_selected.DisplayName}";

        if (_selected.IsBlocked)
        {
            ContactVisibilityHint.Text = "Blokováno · kontakt nevidí vaši přítomnost";
        }
        else if (_core?.IsInvisible == true)
        {
            ContactVisibilityHint.Text = "Přepsáno globálním režimem Skrytý";
        }
        else
        {
            ContactVisibilityHint.Text = _selected.LastSeenText ?? "Sdílení přítomnosti aktivní";
        }

        EmailReadText.Text = string.IsNullOrWhiteSpace(_selected.Email) ? "—" : _selected.Email;
        PhoneReadText.Text = string.IsNullOrWhiteSpace(_selected.Phone) ? "—" : _selected.Phone;
        CompanyReadText.Text = string.IsNullOrWhiteSpace(_selected.Company) ? "—" : _selected.Company;

        EmailEditBox.Text = _selected.Email ?? string.Empty;
        PhoneEditBox.Text = _selected.Phone ?? string.Empty;
        CompanyEditBox.Text = _selected.Company ?? string.Empty;

        Visibility readVis = _isEditing ? Visibility.Collapsed : Visibility.Visible;
        Visibility editVis = _isEditing ? Visibility.Visible : Visibility.Collapsed;

        EmailReadText.Visibility = readVis;
        PhoneReadText.Visibility = readVis;
        CompanyReadText.Visibility = readVis;
        CopyEmailButton.Visibility = readVis;
        CopyPhoneButton.Visibility = readVis;
        CopyCompanyButton.Visibility = readVis;

        EmailEditBox.Visibility = editVis;
        PhoneEditBox.Visibility = editVis;
        CompanyEditBox.Visibility = editVis;
        CancelEditButton.Visibility = editVis;
        EditSaveButton.Content = _isEditing ? "Uložit" : "Upravit";
    }

    private void OnEditOrSaveClick(object sender, RoutedEventArgs e)
    {
        if (_selected is null || _core is null)
        {
            return;
        }

        if (!_isEditing)
        {
            _isEditing = true;
            RenderDetail();
            return;
        }

        int idx = _core.Contacts.IndexOf(_selected);
        ContactModel updated = _selected with
        {
            Email = EmailEditBox.Text.Trim(),
            Phone = PhoneEditBox.Text.Trim(),
            Company = CompanyEditBox.Text.Trim()
        };
        if (idx >= 0)
        {
            _core.Contacts[idx] = updated;
        }
        _selected = updated;
        _isEditing = false;
        ApplyFilter();
        RenderDetail();
    }

    private void OnCancelEditClick(object sender, RoutedEventArgs e)
    {
        _isEditing = false;
        RenderDetail();
    }

    private async void OnRemoveContactClick(object sender, RoutedEventArgs e)
    {
        if (_selected is null || _core is null)
        {
            return;
        }

        var confirm = new ContentDialog
        {
            Title = "Opravdu odebrat kontakt?",
            Content = $"Kontakt „{_selected.DisplayName}“ bude odebrán z lokálního adresáře.",
            PrimaryButtonText = "Odebrat",
            CloseButtonText = "Zrušit",
            XamlRoot = XamlRoot
        };

        if (await confirm.ShowAsync() == ContentDialogResult.Primary)
        {
            _core.Contacts.Remove(_selected);
            _selected = null;
            ApplyFilter();
            RenderDetail();
        }
    }

    private void OnToggleBlockClick(object sender, RoutedEventArgs e)
    {
        if (_selected is null || _core is null)
        {
            return;
        }

        int idx = _core.Contacts.IndexOf(_selected);
        ContactModel updated = _selected with { IsBlocked = !_selected.IsBlocked };
        if (idx >= 0)
        {
            _core.Contacts[idx] = updated;
        }
        _selected = updated;
        RenderDetail();
    }

    private async void OnNewGroupClick(object sender, RoutedEventArgs e)
    {
        var input = new TextBox { PlaceholderText = "Název skupiny (max 32 členů)" };
        var dialog = new ContentDialog
        {
            Title = "Nová skupina",
            Content = input,
            PrimaryButtonText = "Vytvořit",
            CloseButtonText = "Zrušit",
            XamlRoot = XamlRoot
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(input.Text))
        {
            _core?.Chats.Insert(0, new ChatSummaryModel(
                $"grp-{Guid.NewGuid():N}", input.Text.Trim(), true, 1, PresenceKind.Online,
                "Skupina vytvořena", DateTimeOffset.Now.ToString("HH:mm"), 0, false, false));
        }
    }

    private async void OnAddContactClick(object sender, RoutedEventArgs e)
    {
        var input = new TextBox { PlaceholderText = "Jméno nebo 41zn. Crockford Base32 kód" };
        var dialog = new ContentDialog
        {
            Title = "Přidat nový kontakt",
            Content = input,
            PrimaryButtonText = "Přidat",
            CloseButtonText = "Zrušit",
            XamlRoot = XamlRoot
        };

        if (await dialog.ShowAsync() == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(input.Text))
        {
            _core?.Contacts.Add(new ContactModel(
                Guid.NewGuid().ToString("N"), input.Text.Trim(), "@novy", null, null, null,
                PresenceKind.Offline, "Čeká na QR ověření", false, true, new Dictionary<string, string>()));
            ApplyFilter();
        }
    }

    private void OnCopyEmailClick(object sender, RoutedEventArgs e) => CopyText(_selected?.Email);
    private void OnCopyPhoneClick(object sender, RoutedEventArgs e) => CopyText(_selected?.Phone);
    private void OnCopyCompanyClick(object sender, RoutedEventArgs e) => CopyText(_selected?.Company);

    private static void CopyText(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var dp = new DataPackage();
        dp.SetText(value);
        Clipboard.SetContent(dp);
    }
}
