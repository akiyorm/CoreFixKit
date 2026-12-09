namespace WhyCantIDelete.ViewModels;

public sealed class CoreFixLibViewModel : ViewModelBase
{
    private string _targetPath = string.Empty;
    private bool _isBusy;

    public string TargetPath
    {
        get => _targetPath;
        set => SetProperty(ref _targetPath, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        set => SetProperty(ref _isBusy, value);
    }
}
