using System;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using WhyCantIDelete.Services;
using WhyCantIDelete.ViewModels;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Views;

public partial class UpdatesView : UserControl
{
    private readonly UpdateService _updateService = new();

    public UpdatesView()
    {
        InitializeComponent();
    }

    public UpdatesViewModel ViewModel { get; } = new();

    /// <summary>Raised when this page needs the shell to surface a toast message.</summary>
    public event Action<string, StatusKind>? ToastRequested;

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel || viewModel.IsUpdateBusy)
        {
            return;
        }

        viewModel.IsUpdateBusy = true;
        ViewModel.IsChecking = true;
        viewModel.UpdateStatusText = Loc.T("Checking GitHub for the latest release...");
        ViewModel.StatusMessage = viewModel.UpdateStatusText;

        try
        {
            UpdateCheckResult result = await _updateService.CheckAsync();
            viewModel.ApplyUpdateResult(result);
            ViewModel.StatusMessage = viewModel.UpdateStatusText;

            ToastRequested?.Invoke(
                result.Summary,
                !result.CheckSucceeded || result.UpdateAvailable ? StatusKind.Warning : StatusKind.Success);
        }
        catch (Exception ex)
        {
            viewModel.UpdateStatusText = Loc.T("Update check failed: ") + ex.Message;
            ViewModel.StatusMessage = viewModel.UpdateStatusText;
            ToastRequested?.Invoke(viewModel.UpdateStatusText, StatusKind.Error);
        }
        finally
        {
            viewModel.IsUpdateBusy = false;
            ViewModel.IsChecking = false;
        }
    }

    private void OpenRelease_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        string? url = viewModel.ReleaseUrl;

        if (string.IsNullOrWhiteSpace(url) ||
            !Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            ToastRequested?.Invoke(Loc.T("No release page is available yet."), StatusKind.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Could not open the release page: ") + ex.Message, StatusKind.Error);
        }
    }
}
