namespace WhyCantIDelete.ViewModels;

public sealed class UpdatesViewModel : ViewModelBase
{
    private bool _isChecking;
    private string _statusMessage = "Update status has not been checked.";

    public bool IsChecking
    {
        get => _isChecking;
        set => SetProperty(ref _isChecking, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }
}
