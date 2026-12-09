using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;

namespace WhyCantIDelete.Models.CoreFix;

/// <summary>One application folder that was audited during a library scan.</summary>
public sealed class BatchAppTarget
{
    public string ApplicationName { get; init; } = string.Empty;

    public string Folder { get; init; } = string.Empty;

    public string ExecutablePath { get; init; } = string.Empty;

    public bool Success { get; init; }

    public string? Error { get; init; }

    public int DependencyCount { get; init; }

    public int MissingCount { get; init; }

    public int ProblemCount { get; init; }

    public string StatusText => Success ? "SCANNED" : "SKIPPED";
}

/// <summary>
/// One deduplicated runtime package in a library plan: every missing DLL and every affected
/// application that maps onto the same redistributable + architecture.
/// </summary>
public sealed class BatchPlanItem : INotifyPropertyChanged
{
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush MutedBrush = Frozen("#8B92A0");

    private bool _isInstalling;
    private double _progressValue;
    private bool _isIndeterminate;
    private string _statusText = "Ready";
    private string _statusColor = "#8B92A0";

    public string PackageId { get; init; } = string.Empty;

    public string DisplayName { get; init; } = string.Empty;

    public string ArchitectureText { get; init; } = string.Empty;

    public RuntimePackageSpec Spec { get; init; } = new();

    public List<string> DllNames { get; init; } = new();

    public List<string> Applications { get; init; } = new();

    public string DllsText => DllNames.Count == 0
        ? "No missing DLL mapped to this package"
        : string.Join(", ", DllNames.Take(8)) + (DllNames.Count > 8 ? "  +" + (DllNames.Count - 8) + " more" : string.Empty);

    public string AppsText => Applications.Count == 1
        ? "Needed by " + Applications[0]
        : "Needed by " + Applications.Count + " applications · " +
          string.Join(", ", Applications.Take(3)) + (Applications.Count > 3 ? " …" : string.Empty);

    public bool IsInstalling
    {
        get => _isInstalling;
        set => SetField(ref _isInstalling, value);
    }

    public double ProgressValue
    {
        get => _progressValue;
        set => SetField(ref _progressValue, Math.Clamp(value, 0d, 100d));
    }

    public bool IsIndeterminate
    {
        get => _isIndeterminate;
        set => SetField(ref _isIndeterminate, value);
    }

    public string StatusText
    {
        get => _statusText;
        set => SetField(ref _statusText, value ?? string.Empty);
    }

    /// <summary>Green after a success, amber while running, red after a failure.</summary>
    public string StatusColor
    {
        get => _statusColor;
        set
        {
            if (SetField(ref _statusColor, value ?? "#8B92A0"))
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StatusBrush)));
            }
        }
    }

    public Brush StatusBrush => StatusColor switch
    {
        "#10B981" => EmeraldBrush,
        "#F59E0B" => AmberBrush,
        "#EF4444" => RoseBrush,
        _ => MutedBrush
    };

    public event PropertyChangedEventHandler? PropertyChanged;

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        return true;
    }

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Complete output of one library-wide runtime scan.</summary>
public sealed class BatchRuntimePlan
{
    public string RootPath { get; init; } = string.Empty;

    public List<BatchAppTarget> Applications { get; init; } = new();

    /// <summary>Packages that can be installed unattended, deduplicated by package + architecture.</summary>
    public List<BatchPlanItem> Installables { get; init; } = new();

    /// <summary>Distinct missing DLL names that no silent installer covers.</summary>
    public int ManualFindingCount { get; init; }

    /// <summary>Distinct missing DLL names across every scanned application.</summary>
    public int MissingDllCount { get; init; }

    public int ScannedAppCount => Applications.Count;

    public int FailedAppCount => Applications.Count(a => !a.Success);

    public TimeSpan Duration { get; init; }

    public bool HasInstallables => Installables.Count > 0;

    public string SummaryText => ScannedAppCount + " application(s) scanned · " +
                                 MissingDllCount + " missing runtime DLL(s) · " +
                                 Installables.Count + " silent package(s)";

    public string DetailText
    {
        get
        {
            string detail = Applications
                .Where(a => a.Success && a.MissingCount > 0)
                .OrderByDescending(a => a.MissingCount)
                .Take(4)
                .Select(a => a.ApplicationName + ": " + a.MissingCount)
                .Aggregate(string.Empty, (current, item) =>
                    current.Length == 0 ? item : current + "  ·  " + item);

            if (detail.Length == 0)
            {
                detail = MissingDllCount == 0
                    ? "Every audited application resolves its imports; no runtime is missing."
                    : "The missing modules are listed below.";
            }

            if (ManualFindingCount > 0)
            {
                detail += "  " + ManualFindingCount +
                          " missing DLL(s) have no silent installer and need the vendor page or a game-file check.";
            }

            if (FailedAppCount > 0)
            {
                detail += "  " + FailedAppCount + " folder(s) could not be audited.";
            }

            return detail;
        }
    }
}

/// <summary>Outcome of the sequential "install all" pass over a library plan.</summary>
public sealed class BatchInstallOutcome
{
    public int Total { get; init; }

    public int Succeeded { get; init; }

    public int Failed { get; init; }

    public string SummaryText => Succeeded + " of " + Total + " package(s) installed" +
                                 (Failed == 0 ? "." : " · " + Failed + " failed.");
}
