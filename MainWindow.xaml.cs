using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using WhyCantIDelete.Dialogs;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;

namespace WhyCantIDelete;

public partial class MainWindow : Window
{
    private enum StatusKind
    {
        Info,
        Success,
        Warning,
        Error
    }

    private readonly ObservableCollection<LockedProcessInfo> _processes = new();
    private readonly FileLockDetector _detector = new();
    private readonly HandleCloser _handleCloser = new();

    private CancellationTokenSource? _scanCts;
    private ScanResult? _lastResult;
    private bool _isBusy;
    private bool _isScanning;
    private bool _isAdmin;
    private bool _contextMenuRegistered;

    public MainWindow()
    {
        InitializeComponent();

        ProcessList.ItemsSource = _processes;
        ProcessList.SizeChanged += (_, _) => AdjustLockedFilesColumn();

        UpdatePrivilegeUi();
        UpdateContextMenuUi();
        SetStatus("Ready. Choose a file or folder to inspect.", StatusKind.Info);
        SetDiagnostics("No scan performed yet.");
    }

    private LockedProcessInfo? SelectedProcess => ProcessList.SelectedItem as LockedProcessInfo;

    // ------------------------------------------------------------------ window lifecycle

    private void Window_SourceInitialized(object? sender, EventArgs e)
    {
        try
        {
            IntPtr handle = new WindowInteropHelper(this).Handle;
            int enabled = 1;
            int result = NativeMethods.DwmSetWindowAttribute(
                handle,
                NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE,
                ref enabled,
                sizeof(int));

            if (result != 0)
            {
                NativeMethods.DwmSetWindowAttribute(handle, 19, ref enabled, sizeof(int));
            }
        }
        catch
        {
            // Older Windows builds may not support immersive dark title bars.
        }
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        UpdatePrivilegeUi();
        UpdateContextMenuUi();
        AdjustLockedFilesColumn();

        if (!string.IsNullOrWhiteSpace(App.StartupPath))
        {
            PathBox.Text = App.StartupPath;
            await ScanAsync();
        }
        else if (string.IsNullOrWhiteSpace(PathBox.Text))
        {
            PathBox.Focus();
        }
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        try
        {
            _scanCts?.Cancel();
            _scanCts?.Dispose();
        }
        catch
        {
            // Shutdown must never be blocked.
        }
    }

    private void AdjustLockedFilesColumn()
    {
        if (ProcessList.View is not GridView view || view.Columns.Count < 2)
        {
            return;
        }

        double fixedWidth = 0;
        for (int index = 0; index < view.Columns.Count - 1; index++)
        {
            fixedWidth += view.Columns[index].Width;
        }

        double available = ProcessList.ActualWidth - fixedWidth - 28;
        view.Columns[view.Columns.Count - 1].Width = Math.Max(110, available);
    }

    // ------------------------------------------------------------------ target selection

    private async void BrowseFileButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select a file to inspect",
            CheckFileExists = true,
            Multiselect = false,
            Filter = "All files (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) == true)
        {
            PathBox.Text = dialog.FileName;
            await ScanAsync();
        }
    }

    private async void BrowseFolderButton_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a folder to inspect",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false,
            SelectedPath = Directory.Exists(PathBox.Text) ? PathBox.Text : string.Empty
        };

        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            PathBox.Text = dialog.SelectedPath;
            await ScanAsync();
        }
    }

    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        await ScanAsync();
    }

    private async void PathBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            await ScanAsync();
        }
    }

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        _scanCts?.Cancel();
        PathBox.Clear();
        ClearResults();
        SetStatus("Ready. Choose a file or folder to inspect.", StatusKind.Info);
        SetDiagnostics("No scan performed yet.");
        PathBox.Focus();
    }

    // ------------------------------------------------------------------ drag and drop

    private void Window_DragEnter(object sender, DragEventArgs e)
    {
        UpdateDragState(e);
    }

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        UpdateDragState(e);
    }

    private void Window_DragLeave(object sender, DragEventArgs e)
    {
        Point position = e.GetPosition(this);
        bool outside = position.X < 0 || position.Y < 0 ||
                       position.X > ActualWidth || position.Y > ActualHeight;

        if (outside)
        {
            DropOverlay.Visibility = Visibility.Collapsed;
        }
    }

    private void Window_Drop(object sender, DragEventArgs e)
    {
        DropOverlay.Visibility = Visibility.Collapsed;

        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            return;
        }

        if (e.Data.GetData(DataFormats.FileDrop) is not string[] dropped || dropped.Length == 0)
        {
            return;
        }

        PathBox.Text = dropped[0];

        if (dropped.Length > 1)
        {
            SetStatus($"Multiple items were dropped; inspecting the first one: {dropped[0]}", StatusKind.Warning);
        }

        _ = ScanAsync();
    }

    private void UpdateDragState(DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
            DropOverlay.Visibility = Visibility.Visible;
        }
        else
        {
            e.Effects = DragDropEffects.None;
            DropOverlay.Visibility = Visibility.Collapsed;
        }

        e.Handled = true;
    }

    // ------------------------------------------------------------------ scanning

    private async Task ScanAsync()
    {
        if (_isBusy)
        {
            return;
        }

        string path = PathBox.Text.Trim().Trim('"');

        if (string.IsNullOrWhiteSpace(path))
        {
            SetStatus("Enter a file or folder path, or drop one onto the window.", StatusKind.Warning);
            return;
        }

        if (!PathExists(path))
        {
            SetStatus("The path does not exist: " + path, StatusKind.Error);
            SetDiagnostics("The target path could not be found. Check the spelling, drive letter or network location.");
            return;
        }

        PathBox.Text = path;
        _scanCts = new CancellationTokenSource();
        _isScanning = true;
        SetBusy(true, "Starting lock analysis...");

        try
        {
            _lastResult = await _detector.ScanPathAsync(
                path,
                new Progress<string>(message =>
                {
                    if (_isScanning)
                    {
                        SetStatus(message, StatusKind.Info);
                    }
                }),
                _scanCts.Token);

            _isScanning = false;
            PopulateResults(_lastResult);

            if (_lastResult.HasLocks)
            {
                SetStatus(
                    $"{_lastResult.Processes.Count} process(es) are locking the target. Choose an unlock action.",
                    StatusKind.Warning);
            }
            else
            {
                SetStatus(
                    _lastResult.ProbeLocked
                        ? "A lock was detected but no process could be identified. Try running as Administrator."
                        : "No locking process was detected. The target can be modified.",
                    _lastResult.ProbeLocked ? StatusKind.Warning : StatusKind.Success);
            }
        }
        catch (OperationCanceledException)
        {
            SetStatus("Scan cancelled.", StatusKind.Info);
        }
        catch (Exception ex)
        {
            SetStatus("Scan failed: " + ex.Message, StatusKind.Error);
            SetDiagnostics("The lock analysis failed.\n\n" + ex);
        }
        finally
        {
            _isScanning = false;
            _scanCts?.Dispose();
            _scanCts = null;
            SetBusy(false);
        }
    }

    private void PopulateResults(ScanResult result)
    {
        _processes.Clear();

        foreach (LockedProcessInfo process in result.Processes)
        {
            _processes.Add(process);
        }

        ProcessList.SelectedItem = null;
        ProcessCountText.Text = _processes.Count.ToString();
        ScanModeText.Text = result.DeepScanPerformed
            ? $"RM + NT + Modules{(result.CwdScanPerformed ? " + CWD" : string.Empty)} + Services"
            : "Restart Manager / direct probe";

        TargetSummaryText.Text = result.TargetIsDirectory
            ? $"Folder · {result.FilesScanned} file(s)"
            : "Single file";

        int moduleOwners = result.Processes.Count(p => p.LoadedModuleDetected);
        int cwdOwners = result.Processes.Count(p => p.CwdDetected);
        int criticalOwners = result.Processes.Count(p => p.IsCritical);
        int serviceOwners = result.Processes.Count(p => p.Services.Count > 0);

        StatsText.Text =
            $"{result.FilesScanned} file(s) · {result.Duration.TotalSeconds:0.0}s · " +
            $"{result.Processes.Count} lock owner(s) · {moduleOwners} module · {cwdOwners} CWD · " +
            $"{serviceOwners} service · {criticalOwners} protected";

        SetDiagnostics(BuildScanDiagnostics(result));
        UpdateSelectionPanel();
        UpdateActionStates();
    }

    private string BuildScanDiagnostics(ScanResult result)
    {
        var builder = new StringBuilder();

        builder.AppendLine("Target: " + result.TargetPath);
        builder.AppendLine(
            $"Type: {(result.TargetIsDirectory ? "Folder" : "File")} · {result.FilesScanned} file(s) scanned");

        builder.AppendLine(
            result.ProbeLocked
                ? "Direct probe: sharing/lock violation detected"
                : "Direct probe: exclusive open succeeded");

        if (result.ProbeErrorCode != 0)
        {
            builder.AppendLine("Probe result: " + NativeMethods.FormatWin32Error(result.ProbeErrorCode));
        }

        builder.AppendLine(
            "Deep NT kernel scan: " + (result.DeepScanPerformed ? "performed" : "not required"));

        builder.AppendLine(
            "Loaded module scan: " + (result.ModuleScanPerformed
                ? $"{result.Processes.Count(p => p.LoadedModuleDetected)} lock owner(s)"
                : "not performed"));

        builder.AppendLine(
            "CWD / PEB scan: " + (result.CwdScanPerformed
                ? $"{result.Processes.Count(p => p.CwdDetected)} lock owner(s)"
                : "not required (file target)"));

        builder.AppendLine(
            "Windows service attribution: " + (result.ServiceScanPerformed
                ? $"{result.Processes.Count(p => p.Services.Count > 0)} process(es) attributed"
                : "unavailable"));

        builder.AppendLine(
            "Restart Manager: " + (result.Processes.Any(p => p.RestartManagerDetected) ? "lock owners found" : "no lock owner"));

        builder.AppendLine("Privilege level: " + (_isAdmin ? "Administrator" : "Standard User"));
        builder.AppendLine("SeDebugPrivilege: " + PrivilegeManager.StatusText);

        builder.AppendLine();

        if (result.Warnings.Count == 0)
        {
            builder.AppendLine("No warnings. Analysis completed cleanly.");
        }
        else
        {
            builder.AppendLine("Warnings and hints:");
            foreach (string warning in result.Warnings)
            {
                builder.AppendLine("• " + warning);
            }
        }

        if (!_isAdmin)
        {
            builder.AppendLine();
            builder.AppendLine(
                "Hint: use 'Restart as Administrator' for protected processes, kernel handles and reboot deletion.");
        }

        return builder.ToString().TrimEnd();
    }

    private void ClearResults()
    {
        _lastResult = null;
        _processes.Clear();
        ProcessCountText.Text = "0";
        ScanModeText.Text = "No scan yet";
        TargetSummaryText.Text = "No target selected";
        StatsText.Text = string.Empty;
        UpdateSelectionPanel();
        UpdateActionStates();
    }

    // ------------------------------------------------------------------ selection

    private void ProcessList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateSelectionPanel();
        UpdateActionStates();
    }

    private void UpdateSelectionPanel()
    {
        LockedProcessInfo? selected = SelectedProcess;

        if (selected is null)
        {
            DetailsPanel.Visibility = Visibility.Collapsed;
            DetailsPanel.DataContext = null;
            NoSelectionText.Visibility = Visibility.Visible;
            SelectionHint.Text = "Pick a process";
            return;
        }

        DetailsPanel.DataContext = selected;
        DetailsPanel.Visibility = Visibility.Visible;
        NoSelectionText.Visibility = Visibility.Collapsed;
        SelectionHint.Text = $"PID {selected.ProcessId}";
    }

    private void UpdateActionStates()
    {
        LockedProcessInfo? selected = SelectedProcess;
        bool hasTarget = PathExists(PathBox.Text.Trim().Trim('"'));
        bool idle = !_isBusy;
        bool selectedCritical = selected is not null &&
                                (selected.IsCritical || selected.IsCriticalSystemProcess);
        bool selectedAlive = selected is not null && selected.IsRunning;

        CloseHandleButton.IsEnabled = idle && selected is not null &&
                                      selected.SourceHandles.Count > 0 &&
                                      !selectedCritical &&
                                      selectedAlive;

        CloseHandleButton.ToolTip = selectedCritical
            ? "Blocked: this is a critical OS process. Closing its handles could destabilize Windows."
            : selected is not null && selected.IsLoadedModuleOnly
                ? "Loaded Module (DLL/EXE) locks cannot be closed with DuplicateHandle. Use Kill Process or Schedule Delete on Reboot."
                : "Closes the captured NT file handle inside the process without terminating it.";

        KillSelectedButton.IsEnabled = idle && selected is not null &&
                                       !selectedCritical &&
                                       selectedAlive &&
                                       selected.ProcessId != Environment.ProcessId;

        KillSelectedButton.ToolTip = selectedCritical
            ? "Blocked: terminating this process would trigger CRITICAL_PROCESS_DIED (BSOD 0xEF)."
            : "Terminates the selected locking process.";

        KillAllButton.IsEnabled = idle &&
                                  _processes.Any(p =>
                                      !p.IsCritical &&
                                      !p.IsCriticalSystemProcess &&
                                      p.IsRunning &&
                                      p.ProcessId != Environment.ProcessId);

        RestartExplorerButton.IsEnabled = idle && _processes.Any(p => ProcessInspector.IsShellProcess(p.ProcessName));

        StopServiceButton.IsEnabled = idle && selected is not null &&
                                      selected.HasSingleStoppableService &&
                                      !selected.IsCriticalSystemProcess &&
                                      selectedAlive;

        StopServiceButton.ToolTip = selected is null
            ? "Select a process with exactly one attributable, stoppable Windows service."
            : selected.IsCriticalSystemProcess
                ? "Blocked: service actions on a critical OS process host are disabled."
                : selected.HasSingleStoppableService
                    ? $"Stops {selected.SingleStoppableService!.Label} safely through the Service Control Manager."
                    : "Stop Service requires exactly one attributable service that accepts Stop. The complete list is shown in the inspector.";

        RecycleButton.IsEnabled = idle && hasTarget;
        ForceDeleteButton.IsEnabled = idle && hasTarget;
        RenameMoveButton.IsEnabled = idle && hasTarget;
        RebootDeleteButton.IsEnabled = idle && hasTarget;
    }

    private void SetBusy(bool busy, string? statusMessage = null)
    {
        _isBusy = busy;

        BusyBar.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        ScanButton.IsEnabled = !busy;
        BrowseFileButton.IsEnabled = !busy;
        BrowseFolderButton.IsEnabled = !busy;
        ClearButton.IsEnabled = !busy;
        PathBox.IsEnabled = !busy;

        if (busy && !string.IsNullOrWhiteSpace(statusMessage))
        {
            SetStatus(statusMessage!, StatusKind.Info);
        }

        UpdateActionStates();
    }

    // ------------------------------------------------------------------ unlock actions

    private async void CloseHandleButton_Click(object sender, RoutedEventArgs e)
    {
        LockedProcessInfo? selected = SelectedProcess;

        if (selected is null)
        {
            return;
        }

        if (selected.IsCritical || selected.IsCriticalSystemProcess)
        {
            ShowInformation(
                "Protected system process",
                $"{selected.DisplayName} (PID {selected.ProcessId}) is a critical OS process. " +
                "Closing its handles is blocked to prevent a CRITICAL_PROCESS_DIED (0xEF) bugcheck.");
            return;
        }

        if (selected.SourceHandles.Count == 0)
        {
            string message = selected.LoadedModuleDetected
                ? "Only a Loaded Module (DLL/EXE) lock was detected. Memory-mapped modules cannot be closed with DuplicateHandle.\n\n" +
                  "Use Kill Selected Process or Delete on Next Reboot instead."
                : selected.CwdDetected
                    ? "Only a Working Directory (CWD) lock was detected. A process's current directory cannot be closed as a handle.\n\n" +
                      "Close the process or change its working directory."
                    : "No NT file handle was captured for this process. Rescan the target path and make sure the deep scan completes.";

            ShowInformation("No closable file handle", message);
            return;
        }

        var confirm = new ConfirmDialog(
            "Close file handles without killing",
            $"Close {selected.SourceHandles.Count} captured file handle(s) inside {selected.DisplayName} " +
            $"(PID {selected.ProcessId})?\n\nThe process keeps running, but it may crash or lose data if it is actively using the file.",
            "Close handles",
            danger: false,
            detail: string.Join(Environment.NewLine, selected.LockedFiles.Take(8)));

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            "Closing captured file handles...",
            () => _handleCloser.CloseSpecificHandlesAsync(selected));
    }

    private async void KillSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        LockedProcessInfo? selected = SelectedProcess;

        if (selected is null)
        {
            return;
        }

        if (selected.IsCritical || selected.IsCriticalSystemProcess)
        {
            ShowInformation(
                "Protected system process",
                $"{selected.DisplayName} (PID {selected.ProcessId}) is a critical Windows component. " +
                "Terminating it would trigger CRITICAL_PROCESS_DIED (BSOD 0xEF) and is disabled.");
            return;
        }

        var confirm = new ConfirmDialog(
            "Terminate locking process",
            $"{selected.DisplayName} (PID {selected.ProcessId}) will be terminated. " +
            "Any unsaved work in that application will be lost.",
            "Kill process",
            danger: true,
            detail: selected.WindowTitle);

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            $"Terminating {selected.DisplayName}...",
            () => _handleCloser.TerminateProcessAsync(selected));
    }

    private async void KillAllButton_Click(object sender, RoutedEventArgs e)
    {
        List<LockedProcessInfo> killable = _processes
            .Where(p => !p.IsCritical && !p.IsCriticalSystemProcess && p.IsRunning && p.ProcessId != Environment.ProcessId)
            .ToList();

        if (killable.Count == 0)
        {
            ShowInformation(
                "Nothing to terminate",
                "Only critical system processes are locking this target. They are protected and will not be terminated.");
            return;
        }

        var detail = new StringBuilder();
        foreach (LockedProcessInfo process in killable.Take(10))
        {
            detail.AppendLine($"{process.DisplayName} (PID {process.ProcessId})");
        }

        if (killable.Count > 10)
        {
            detail.AppendLine($"… and {killable.Count - 10} more.");
        }

        var confirm = new ConfirmDialog(
            "Terminate all locking processes",
            $"{killable.Count} process(es) will be terminated. Critical system processes are skipped automatically.\n\n" +
            "Unsaved work in these applications will be lost.",
            $"Kill {killable.Count} process(es)",
            danger: true,
            detail: detail.ToString().TrimEnd());

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            "Terminating locking processes...",
            () => _handleCloser.TerminateAllProcessesAsync(killable));
    }

    private async void RestartExplorerButton_Click(object sender, RoutedEventArgs e)
    {
        var confirm = new ConfirmDialog(
            "Restart Windows Explorer",
            "explorer.exe will be terminated and relaunched. The taskbar and desktop will disappear for a few seconds; " +
            "open File Explorer windows will be closed.\n\n" +
            "This releases folder preview, thumbnail and shell extension locks.",
            "Restart Explorer",
            danger: false);

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            "Restarting Windows Explorer...",
            () => _handleCloser.RestartExplorerAsync());
    }

    private async void StopServiceButton_Click(object sender, RoutedEventArgs e)
    {
        LockedProcessInfo? selected = SelectedProcess;

        if (selected is null)
        {
            return;
        }

        ServiceInfo? service = selected.SingleStoppableService;

        if (service is null)
        {
            ShowInformation(
                "Stop Service unavailable",
                "Stop Service requires exactly one attributable Windows service that accepts Stop. " +
                "The complete service list is shown in the inspector.");
            return;
        }

        if (selected.IsCriticalSystemProcess)
        {
            ShowInformation(
                "Protected OS process",
                $"{selected.DisplayName} is a critical OS process. Service actions on this host are blocked.");
            return;
        }

        var confirm = new ConfirmDialog(
            "Stop Windows service",
            $"Stop the Windows service \"{service.Label}\" hosted by {selected.DisplayName} " +
            $"(PID {selected.ProcessId})?\n\n" +
            "The Service Control Manager will send SERVICE_CONTROL_STOP. " +
            "Dependent services and applications may stop working until it is started again.",
            "Stop service",
            danger: true,
            detail: service.Name);

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            $"Stopping Windows service {service.Name}...",
            () => _handleCloser.StopServiceAsync(selected, service));
    }

    // ------------------------------------------------------------------ file operations

    private async void RecycleButton_Click(object sender, RoutedEventArgs e)
    {
        string path = PathBox.Text.Trim().Trim('"');

        if (!ValidateTarget(path))
        {
            return;
        }

        var confirm = new ConfirmDialog(
            "Move to Recycle Bin",
            $"Move the selected {(Directory.Exists(path) ? "folder" : "file")} to the Recycle Bin?\n\n" +
            "The lock must be released first; otherwise Windows will refuse the operation.",
            "Move to Recycle Bin",
            danger: false,
            detail: path);

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            "Moving target to the Recycle Bin...",
            () => FileOperations.MoveToRecycleBinAsync(path),
            () =>
            {
                ClearResults();
                PathBox.Clear();
                return Task.CompletedTask;
            });
    }

    private async void ForceDeleteButton_Click(object sender, RoutedEventArgs e)
    {
        string path = PathBox.Text.Trim().Trim('"');

        if (!ValidateTarget(path))
        {
            return;
        }

        var confirm = new ConfirmDialog(
            "Permanent force delete",
            "The target will be deleted permanently. This cannot be undone.\n\n" +
            "Restrictive ReadOnly / Hidden / System attributes are removed first.",
            "Delete permanently",
            danger: true,
            detail: path);

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            "Deleting the target permanently...",
            () => FileOperations.ForceDeletePermanentAsync(path),
            () =>
            {
                ClearResults();
                PathBox.Clear();
                return Task.CompletedTask;
            });
    }

    private async void RenameMoveButton_Click(object sender, RoutedEventArgs e)
    {
        string path = PathBox.Text.Trim().Trim('"');

        if (!ValidateTarget(path))
        {
            return;
        }

        bool isDirectory = Directory.Exists(path);
        var dialog = new RenameMoveDialog(path, isDirectory) { Owner = this };

        if (dialog.ShowDialog() != true || string.IsNullOrWhiteSpace(dialog.NewPath))
        {
            return;
        }

        string destination = dialog.NewPath!;

        await RunOperationAsync(
            "Moving the target...",
            () => FileOperations.MoveOrRenameAsync(path, destination),
            async () =>
            {
                PathBox.Text = destination;
                await ScanAsync();
            });
    }

    private async void RebootDeleteButton_Click(object sender, RoutedEventArgs e)
    {
        string path = PathBox.Text.Trim().Trim('"');

        if (!ValidateTarget(path))
        {
            return;
        }

        var confirm = new ConfirmDialog(
            "Delete on next reboot",
            "Windows will delete the target during the next boot using MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT).\n\n" +
            "This is the recommended option for files locked by drivers or the kernel. Administrator rights are required.",
            "Schedule deletion",
            danger: true,
            detail: path);

        confirm.Owner = this;
        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunOperationAsync(
            "Scheduling deletion on the next reboot...",
            () => Task.FromResult(FileOperations.ScheduleDeleteOnReboot(path)),
            () => Task.CompletedTask);
    }

    // ------------------------------------------------------------------ header actions

    private void ElevateButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isAdmin)
        {
            return;
        }

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = ShellIntegration.ExecutablePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            string path = PathBox.Text.Trim().Trim('"');
            if (!string.IsNullOrWhiteSpace(path))
            {
                startInfo.Arguments = $"\"{path}\"";
            }

            Process.Start(startInfo);
            Application.Current.Shutdown();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == NativeMethods.ERROR_CANCELLED)
        {
            SetStatus("Administrator elevation was cancelled.", StatusKind.Warning);
        }
        catch (Exception ex)
        {
            SetStatus("Could not restart as Administrator: " + ex.Message, StatusKind.Error);
        }
    }

    private void ContextMenuButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            OperationOutcome outcome = _contextMenuRegistered
                ? ShellIntegration.UnregisterContextMenu()
                : ShellIntegration.RegisterContextMenu();

            ShowOutcome(outcome);
            UpdateContextMenuUi();
        }
        catch (Exception ex)
        {
            SetStatus("Explorer context menu update failed: " + ex.Message, StatusKind.Error);
        }
    }

    private void UpdateContextMenuUi()
    {
        try
        {
            _contextMenuRegistered = ShellIntegration.IsContextMenuRegistered();
        }
        catch
        {
            _contextMenuRegistered = false;
        }

        ContextMenuButton.Content = _contextMenuRegistered
            ? "Remove Explorer Context Menu"
            : "Add Explorer Context Menu";
    }

    private void UpdatePrivilegeUi()
    {
        PrivilegeManager.EnsureDebugPrivilege();
        _isAdmin = ProcessInspector.IsAdministrator;

        string privilegeText = _isAdmin
            ? (PrivilegeManager.DebugPrivilegeEnabled ? "Administrator · SeDebug" : "Administrator")
            : "Standard User";

        PrivilegeText.Text = privilegeText;
        PrivilegeText.Foreground = HexBrush(_isAdmin ? "#8BE28B" : "#F0C46A");
        PrivilegeDot.Fill = (Brush)FindResource(_isAdmin ? "SuccessBrush" : "WarningBrush");
        PrivilegeBadge.Background = HexBrush(_isAdmin ? "#16291C" : "#2A2418");
        PrivilegeBadge.BorderBrush = HexBrush(_isAdmin ? "#2F5C3A" : "#5C4A22");

        ElevateButton.Content = _isAdmin ? "Running as Administrator" : "Restart as Administrator";
        ElevateButton.IsEnabled = !_isAdmin;
    }

    // ------------------------------------------------------------------ helpers

    private async Task RunOperationAsync(
        string busyMessage,
        Func<Task<OperationOutcome>> operation,
        Func<Task>? afterSuccess = null)
    {
        if (_isBusy)
        {
            return;
        }

        SetBusy(true, busyMessage);

        OperationOutcome outcome;

        try
        {
            outcome = await operation();
        }
        catch (Exception ex)
        {
            SetBusy(false);
            SetStatus("Operation failed: " + ex.Message, StatusKind.Error);
            SetDiagnostics("The operation threw an unexpected exception.\n\n" + ex);
            MessageBox.Show(
                this,
                ex.Message,
                "WhyCan'tIDelete — Operation failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            return;
        }

        SetBusy(false);
        ShowOutcome(outcome);

        if (!outcome.Success)
        {
            var details = new StringBuilder(outcome.Message);
            foreach (string line in outcome.Details.Take(8))
            {
                details.AppendLine().Append("• ").Append(line);
            }

            MessageBox.Show(
                this,
                details.ToString(),
                "WhyCan'tIDelete — Action failed",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        if (outcome.Success && afterSuccess is not null)
        {
            await afterSuccess();
        }
        else if (outcome.Success && outcome.AffectedCount > 0 && _lastResult is not null)
        {
            await Task.Delay(250);
            await ScanAsync();
            SetStatus(outcome.Message, StatusKind.Success);
            SetDiagnostics(outcome.Message + "\n\n" + DiagnosticsText.Text);
        }
    }

    private bool ValidateTarget(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !PathExists(path))
        {
            SetStatus("Choose an existing file or folder first.", StatusKind.Warning);
            return false;
        }

        return true;
    }

    private static bool PathExists(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            return File.Exists(path) || Directory.Exists(path);
        }
        catch
        {
            return false;
        }
    }

    private void SetStatus(string message, StatusKind kind)
    {
        StatusText.Text = message;

        StatusDot.Fill = kind switch
        {
            StatusKind.Success => (Brush)FindResource("SuccessBrush"),
            StatusKind.Warning => (Brush)FindResource("WarningBrush"),
            StatusKind.Error => (Brush)FindResource("DangerBrush"),
            _ => (Brush)FindResource("AccentBrush")
        };
    }

    private void SetDiagnostics(string text)
    {
        DiagnosticsText.Text = text;
    }

    private void ShowOutcome(OperationOutcome outcome)
    {
        SetStatus(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);

        var builder = new StringBuilder(outcome.Message);

        if (outcome.Details.Count > 0)
        {
            builder.AppendLine().AppendLine();
            foreach (string detail in outcome.Details.Take(15))
            {
                builder.AppendLine("• " + detail);
            }

            if (outcome.Details.Count > 15)
            {
                builder.AppendLine($"… and {outcome.Details.Count - 15} more.");
            }
        }

        SetDiagnostics(builder.ToString().TrimEnd());
    }

    private void ShowInformation(string title, string message)
    {
        MessageBox.Show(this, message, title, MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private static SolidColorBrush HexBrush(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}
