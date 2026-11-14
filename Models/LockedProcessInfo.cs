using System.Windows.Media;

namespace WhyCantIDelete.Models;

public enum RiskLevel
{
    UserProcess,
    WindowsShell,
    ElevatedSystem,
    CriticalSystem
}

public enum DetectionMethod
{
    None,
    RestartManager,
    NtKernelHandle,
    RestartManagerAndNtKernel
}

/// <summary>
/// Describes one process that currently owns a handle (or an RM registration) for the scanned path.
/// The object is populated on a background thread and then bound read-only by the UI.
/// </summary>
public sealed class LockedProcessInfo
{
    public int ProcessId { get; init; }

    public string ProcessName { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    public string? ExecutablePath { get; set; }

    public string? WindowTitle { get; set; }

    public bool IsElevated { get; set; }

    public bool IsCritical { get; set; }

    public bool IsRunning { get; set; } = true;

    /// <summary>UTC start time captured during the scan, used to detect PID reuse before closing handles.</summary>
    public DateTime? StartTimeUtc { get; set; }

    public RiskLevel Risk { get; set; } = RiskLevel.UserProcess;

    public bool RestartManagerDetected { get; set; }

    public bool NtHandleDetected { get; set; }

    public bool LoadedModuleDetected { get; set; }

    public bool CwdDetected { get; set; }

    /// <summary>
    /// True when the multi-layer anti-BSOD guard identifies this as a Windows-critical
    /// process (PID 0/4, mandatory System32 image, or ProcessBreakOnTermination != 0).
    /// </summary>
    public bool IsCriticalSystemProcess { get; set; }

    public string? RestartManagerAppName { get; set; }

    public string? RestartManagerServiceName { get; set; }

    public ImageSource? Icon { get; set; }

    public HashSet<string> LockedFiles { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<string> LoadedModules { get; } = new();

    public List<string> WorkingDirectories { get; } = new();

    public List<ServiceInfo> Services { get; } = new();

    /// <summary>Source handle values captured by the NT kernel scanner. Used for targeted handle closing.</summary>
    public List<IntPtr> SourceHandles { get; } = new();

    public bool HasFileHandleLock => RestartManagerDetected || NtHandleDetected;

    public IReadOnlyList<string> LockTypes
    {
        get
        {
            var types = new List<string>(3);

            if (HasFileHandleLock)
            {
                types.Add("File Handle");
            }

            if (LoadedModuleDetected)
            {
                types.Add("Loaded Module (DLL/EXE)");
            }

            if (CwdDetected)
            {
                types.Add("Working Directory (CWD)");
            }

            return types;
        }
    }

    public string LockTypeText => LockTypes.Count == 0
        ? "Direct probe"
        : string.Join(" · ", LockTypes);

    public bool IsLoadedModuleOnly => LoadedModuleDetected && !HasFileHandleLock && !CwdDetected;

    public ServiceInfo? SingleStoppableService
    {
        get
        {
            List<ServiceInfo> stoppable = Services.Where(service => service.CanStop).ToList();
            return stoppable.Count == 1 ? stoppable[0] : null;
        }
    }

    public bool HasSingleStoppableService => SingleStoppableService is not null;

    public string ServiceSummaryText
    {
        get
        {
            if (Services.Count == 0)
            {
                return "No Windows service attribution.";
            }

            return string.Join(Environment.NewLine, Services.Select(service => service.Label));
        }
    }

    public string ProcessLineText
    {
        get
        {
            if (Services.Count == 0)
            {
                return ProcessName;
            }

            List<string> labels = Services
                .Select(service => string.IsNullOrWhiteSpace(service.DisplayName)
                    ? service.Name
                    : service.DisplayName)
                .Take(2)
                .ToList();

            if (Services.Count == 1)
            {
                return $"{ProcessName} [Service: {labels[0]}]";
            }

            string suffix = Services.Count > 2 ? $" (+{Services.Count - 2})" : string.Empty;
            return $"{ProcessName} [Services: {string.Join(", ", labels)}{suffix}]";
        }
    }

    public string CriticalBadgeText => "CRITICAL OS PROCESS (Protected)";

    public DetectionMethod Detection =>
        RestartManagerDetected && NtHandleDetected
            ? DetectionMethod.RestartManagerAndNtKernel
            : RestartManagerDetected
                ? DetectionMethod.RestartManager
                : NtHandleDetected
                    ? DetectionMethod.NtKernelHandle
                    : DetectionMethod.None;

    public string MethodText => Detection switch
    {
        DetectionMethod.RestartManager => "Restart Manager",
        DetectionMethod.NtKernelHandle => "NT Kernel Handle",
        DetectionMethod.RestartManagerAndNtKernel => "Restart Manager + NT Kernel",
        _ => LoadedModuleDetected || CwdDetected ? "PEB / Module scan" : "Direct probe"
    };

    public string RiskLabel => Risk switch
    {
        RiskLevel.CriticalSystem => "CRITICAL SYSTEM",
        RiskLevel.ElevatedSystem => "ELEVATED / SYSTEM",
        RiskLevel.WindowsShell => "WINDOWS SHELL",
        _ => "USER PROCESS"
    };

    public string StatusLabel
    {
        get
        {
            if (!IsRunning)
            {
                return "Exited";
            }

            if (IsCritical)
            {
                return "Critical";
            }

            if (IsElevated)
            {
                return "Elevated";
            }

            return "Standard";
        }
    }

    public string HandleCountText => SourceHandles.Count == 0
        ? "No NT handle captured"
        : $"{SourceHandles.Count} NT handle(s) captured";

    public string LockedFilesSummary
    {
        get
        {
            if (LockedFiles.Count == 0)
            {
                return RestartManagerDetected
                    ? "Lock reported by Restart Manager"
                    : "Lock reported while probing the target";
            }

            string first = LockedFiles.First();
            return LockedFiles.Count == 1 ? first : $"{first}  (+{LockedFiles.Count - 1} more)";
        }
    }

    public string ExecutablePathText => string.IsNullOrWhiteSpace(ExecutablePath)
        ? "Executable path unavailable (elevated or protected process)"
        : ExecutablePath;

    public string WindowTitleText => string.IsNullOrWhiteSpace(WindowTitle)
        ? "No visible main window"
        : WindowTitle;
}
