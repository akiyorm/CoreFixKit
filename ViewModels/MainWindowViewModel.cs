namespace WhyCantIDelete.ViewModels;

/// <summary>
/// Severity of a shell toast. Shared by the window chrome and the extracted
/// views so a single toast host can render messages coming from any page.
/// </summary>
public enum StatusKind
{
    Info,
    Success,
    Warning,
    Error
}

public sealed class MainWindowViewModel : ViewModelBase
{
    private int _activeTabIndex;
    private string _headerTitle = "CoreFixLib";

    public int ActiveTabIndex
    {
        get => _activeTabIndex;
        set => SetProperty(ref _activeTabIndex, value);
    }

    public string HeaderTitle
    {
        get => _headerTitle;
        set => SetProperty(ref _headerTitle, value);
    }
}
