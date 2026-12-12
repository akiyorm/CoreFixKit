using System;
using System.Windows;
using System.Windows.Controls;
using WhyCantIDelete.Services;
using WhyCantIDelete.ViewModels;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Views;

public partial class UpdatesView : UserControl
{
    private readonly UpdateService _updateService = new();
    private readonly List<VersionNotesEntry> _versionNotes = new();

    public UpdatesView()
    {
        InitializeComponent();
        LoadVersionNotes();
    }

    /// <summary>One changelog entry embedded in the assembly at build time.</summary>
    public sealed class VersionNotesEntry
    {
        public string Version { get; init; } = string.Empty;

        public string Label { get; init; } = string.Empty;

        public string Body { get; init; } = string.Empty;

        public override string ToString() => Label;
    }

    private void LoadVersionNotes()
    {
        const string prefix = "WhyCantIDelete.changelogs.";
        const string suffix = ".txt";

        System.Reflection.Assembly assembly = typeof(UpdatesView).Assembly;

        foreach (string resource in assembly.GetManifestResourceNames())
        {
            if (!resource.StartsWith(prefix, StringComparison.Ordinal) ||
                !resource.EndsWith(suffix, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                using System.IO.Stream? stream = assembly.GetManifestResourceStream(resource);

                if (stream is null)
                {
                    continue;
                }

                using var reader = new System.IO.StreamReader(stream);
                string version = resource[prefix.Length..^suffix.Length];

                _versionNotes.Add(new VersionNotesEntry
                {
                    Version = version,
                    Label = version,
                    Body = reader.ReadToEnd().Trim()
                });
            }
            catch (Exception ex)
            {
                ToastRequested?.Invoke(Loc.T("A version note could not be read: ") + ex.Message, StatusKind.Warning);
            }
        }

        // Newest first. Version.TryParse handles both 0.3.7 and 0.2.5.1.
        _versionNotes.Sort((left, right) => CompareVersions(right.Version, left.Version));

        ShowVersionNotes(AppInfo.AppVersion, null);
    }

    /// <summary>
    /// Shows the notes of one version. A newer release uses the notes published with that
    /// release; otherwise the changelog embedded in this build is shown.
    /// </summary>
    private void ShowVersionNotes(string version, string? releaseNotes)
    {
        string normalized = (version ?? string.Empty).Trim().TrimStart('v', 'V');
        string body = string.IsNullOrWhiteSpace(releaseNotes)
            ? FindNotes(normalized)?.Body ?? string.Empty
            : releaseNotes!.Trim();

        body = CleanNotes(body);

        VersionNotesLabel.Text = normalized.Length == 0 ? string.Empty : "v" + normalized;
        VersionNotesBody.Text = body;
        VersionNotesEmpty.Visibility = body.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>
    /// Drops the markdown section titles (lines that start with ###) and the --- separator
    /// lines, so only the Added, Changed, Fixed and Removed items remain.
    /// </summary>
    private static string CleanNotes(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return string.Empty;
        }

        var kept = new List<string>();

        foreach (string line in body.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
        {
            string trimmed = line.Trim();

            if (trimmed.StartsWith("###", StringComparison.Ordinal) ||
                trimmed.Length > 0 && trimmed.Trim('-').Length == 0)
            {
                continue;
            }

            // Do not leave a run of empty lines behind a removed title.
            if (trimmed.Length == 0 && kept.Count > 0 && kept[^1].Trim().Length == 0)
            {
                continue;
            }

            kept.Add(line.TrimEnd());
        }

        return string.Join("\n", kept).Trim();
    }

    private VersionNotesEntry? FindNotes(string version)
    {
        VersionNotesEntry? match = _versionNotes.Find(entry =>
            string.Equals(entry.Version.TrimStart('v', 'V'), version, StringComparison.OrdinalIgnoreCase));

        if (match is not null)
        {
            return match;
        }

        return _versionNotes.Count > 0 ? _versionNotes[0] : null;
    }

    private static int CompareVersions(string left, string right)
    {
        static Version Parse(string value)
            => Version.TryParse(value.TrimStart('v', 'V'), out Version? parsed) ? parsed : new Version(0, 0);

        return Parse(left).CompareTo(Parse(right));
    }

    private void CopyVersionNotes_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(VersionNotesBody.Text))
        {
            ToastRequested?.Invoke(Loc.T("There are no version notes to copy."), StatusKind.Warning);
            return;
        }

        try
        {
            Clipboard.SetText(VersionNotesBody.Text);
            ToastRequested?.Invoke(Loc.T("Version notes copied."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Could not copy the version notes: ") + ex.Message, StatusKind.Error);
        }
    }

    public UpdatesViewModel ViewModel { get; } = new();

    /// <summary>Raised when this page needs the shell to surface a toast message.</summary>
    public event Action<string, StatusKind>? ToastRequested;

    /// <summary>
    /// Writes one check result to the page: the version card, the button text and the notes.
    /// A newer release replaces the changelog with the notes published with that release.
    /// </summary>
    public void PresentCheckResult(UpdateCheckResult result)
    {
        if (DataContext is MainViewModel viewModel)
        {
            viewModel.ApplyUpdateResult(result);
        }

        bool newer = result.UpdateAvailable && !string.IsNullOrWhiteSpace(result.LatestVersion);

        ShowVersionNotes(newer ? result.LatestVersion : AppInfo.AppVersion, newer ? result.Notes : null);
    }

    /// <summary>
    /// Start-up check: reads the release channel only. It never downloads and never installs.
    /// Returns the result, or null when the channel could not be read.
    /// </summary>
    public async Task<UpdateCheckResult?> RunStartupCheckAsync()
    {
        try
        {
            UpdateCheckResult result = await _updateService.CheckAsync();
            PresentCheckResult(result);
            return result;
        }
        catch
        {
            // A failed start-up check must not disturb the rest of the application.
            return null;
        }
    }

    /// <summary>Runs the download and install, for the button and for a start-up notice.</summary>
    public void StartInstall()
    {
        if (DataContext is MainViewModel viewModel && !viewModel.IsUpdateBusy && viewModel.CanInstallUpdate)
        {
            _ = InstallUpdateAsync(viewModel);
        }
    }

    /// <summary>One button: check first, install only when a newer release is known.</summary>
    private async void UpdateAction_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel || viewModel.IsUpdateBusy)
        {
            return;
        }

        if (viewModel.CanInstallUpdate)
        {
            await InstallUpdateAsync(viewModel);
            return;
        }

        await CheckForUpdatesAsync(viewModel);
    }

    private async Task CheckForUpdatesAsync(MainViewModel viewModel)
    {
        viewModel.IsUpdateBusy = true;
        ViewModel.IsChecking = true;
        viewModel.UpdateStatusText = Loc.T("Checking GitHub for the latest release...");
        ViewModel.StatusMessage = viewModel.UpdateStatusText;

        try
        {
            UpdateCheckResult result = await _updateService.CheckAsync();
            PresentCheckResult(result);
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

    /// <summary>
    /// Downloads the release installer and starts it in silent mode. No browser and no wizard
    /// opens; the application closes so the installer can replace its files.
    /// </summary>
    private async Task InstallUpdateAsync(MainViewModel viewModel)
    {
        string? url = viewModel.ReleaseDownloadUrl;

        if (string.IsNullOrWhiteSpace(url))
        {
            ToastRequested?.Invoke(
                Loc.T("No update file is available for this release."), StatusKind.Warning);
            return;
        }

        viewModel.IsUpdateBusy = true;
        viewModel.UpdateProgress = 0;

        try
        {
            viewModel.UpdateStatusText = Loc.Format("Downloading the update... {0}%", 0);
            ViewModel.StatusMessage = viewModel.UpdateStatusText;

            // One scale for the bar and the text: the download fills 0-50, the install 50-100.
            var progress = new Progress<double>(fraction =>
            {
                int percent = (int)Math.Round(fraction * 50);
                viewModel.UpdateProgress = percent;
                viewModel.UpdateStatusText = Loc.Format("Downloading the update... {0}%", percent);
            });

            string installerPath = await _updateService.DownloadInstallerAsync(url, progress);

            // The download filled the first half. The second half runs while the installer
            // starts, so the bar reaches 100% before the window closes.
            for (int percent = 50; percent <= 100; percent += 2)
            {
                viewModel.UpdateProgress = percent;
                viewModel.UpdateStatusText = Loc.Format("Installing the update... {0}%", percent);
                await Task.Delay(45);
            }

            viewModel.UpdateStatusText = Loc.T("Update started. CoreFixKit closes now.");
            ViewModel.StatusMessage = viewModel.UpdateStatusText;

            UpdateInstaller.MarkPendingInstall(viewModel.LatestReleaseVersion);

            try
            {
                UpdateInstaller.Launch(installerPath);
            }
            catch
            {
                UpdateInstaller.ClearPendingInstall();
                viewModel.UpdateProgress = 0;
                throw;
            }

            // The installer replaces the files this process holds, so the window must close.
            // It starts CoreFixKit again, and the update page shows 100% on that start.
            await Task.Delay(600);

            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            viewModel.UpdateStatusText = Loc.T("The update could not be started: ") + ex.Message;
            ViewModel.StatusMessage = viewModel.UpdateStatusText;
            viewModel.UpdateProgress = 0;
            ToastRequested?.Invoke(viewModel.UpdateStatusText, StatusKind.Error);
        }
        finally
        {
            viewModel.IsUpdateBusy = false;
        }
    }
}
