using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;

namespace WhyCantIDelete.Models.CoreFix;

/// <summary>Classification produced by the dependency audit.</summary>
public enum DependencyStatus
{
    OkLocal,
    OkSystem,
    ApiSetUcrt,
    ApiSetOs,
    Missing,
    ArchitectureMismatch,
    CorruptedImage,
    /// <summary>
    /// The resolved physical DLL/EXE exists, but its export table does not satisfy
    /// the symbols imported by the current dependency edge.
    /// </summary>
    IncompatibleDll
}

/// <summary>One executable candidate found inside a selected game/application folder.</summary>
public sealed class ExecutableCandidate
{
    public string FullPath { get; init; } = string.Empty;

    public string FileName => Path.GetFileName(FullPath);

    public long SizeBytes { get; init; }

    public string SizeText => FormatSize(SizeBytes);

    public string DirectoryText => Path.GetDirectoryName(FullPath) ?? string.Empty;

    public override string ToString() => FileName;

    private static string FormatSize(long bytes)
    {
        if (bytes >= 1024L * 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d * 1024d)).ToString("0.00") + " GB";
        }

        if (bytes >= 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d)).ToString("0.0") + " MB";
        }

        if (bytes >= 1024L)
        {
            return (bytes / 1024d).ToString("0") + " KB";
        }

        return bytes + " B";
    }
}

/// <summary>A downloadable/installable runtime package that fixes one or more missing DLLs.</summary>
public sealed class RuntimePackage
{
    public string Id { get; init; } = string.Empty;

    public string FamilyName { get; init; } = string.Empty;

    public string Guidance { get; init; } = string.Empty;

    public string? WingetIdX86 { get; init; }

    public string? WingetIdX64 { get; init; }

    public string? DownloadUrlX86 { get; init; }

    public string? DownloadUrlX64 { get; init; }

    /// <summary>Direct official redistributable binary (never a landing page) for x86.</summary>
    public string? DirectDownloadUrlX86 { get; init; }

    /// <summary>Direct official redistributable binary (never a landing page) for x64.</summary>
    public string? DirectDownloadUrlX64 { get; init; }

    public string? InstallerFileNameX86 { get; init; }

    public string? InstallerFileNameX64 { get; init; }

    /// <summary>Pinned SHA-256 of the exact x86 installer build at <see cref="DirectDownloadUrlX86"/>.</summary>
    public string? ExpectedSha256X86 { get; init; }

    /// <summary>Pinned SHA-256 of the exact x64 installer build at <see cref="DirectDownloadUrlX64"/>.</summary>
    public string? ExpectedSha256X64 { get; init; }

    /// <summary>Silent switches understood by the vendor installer.</summary>
    public string? SilentInstallArgs { get; init; }

    /// <summary>Official page shown when no silent direct binary exists.</summary>
    public string? InfoOrManualUrl { get; init; }

    public bool IsQuarantineAdvisory { get; init; }

    /// <summary>
    /// True when this package can be downloaded and installed unattended for at least one
    /// architecture (direct binary URL plus silent switches).
    /// </summary>
    public bool SupportsSilentInstall =>
        !string.IsNullOrWhiteSpace(SilentInstallArgs) &&
        (!string.IsNullOrWhiteSpace(DirectDownloadUrlX86) || !string.IsNullOrWhiteSpace(DirectDownloadUrlX64));

    public string DisplayName(PeArchitecture architecture)
    {
        string arch = architecture switch { PeArchitecture.X86 => "x86", PeArchitecture.X64 => "x64", PeArchitecture.Arm64 => "ARM64", _ => "unknown" };
        return FamilyName + " (" + arch + ")";
    }

    public string? WingetId(PeArchitecture architecture)
        => architecture switch { PeArchitecture.X86 => WingetIdX86, PeArchitecture.X64 => WingetIdX64, _ => null };

    public string? DownloadUrl(PeArchitecture architecture)
        => architecture switch { PeArchitecture.X86 => DownloadUrlX86, PeArchitecture.X64 => DownloadUrlX64, _ => null };

    public string? DirectDownloadUrl(PeArchitecture architecture)
        => architecture switch { PeArchitecture.X86 => DirectDownloadUrlX86, PeArchitecture.X64 => DirectDownloadUrlX64, _ => null };

    public string? ExpectedSha256(PeArchitecture architecture)
        => architecture switch { PeArchitecture.X86 => ExpectedSha256X86, PeArchitecture.X64 => ExpectedSha256X64, _ => null };

    public string? InstallerFileName(PeArchitecture architecture)
    {
        if (architecture is not (PeArchitecture.X86 or PeArchitecture.X64)) return null;
        string? explicitName = architecture == PeArchitecture.X86
            ? InstallerFileNameX86
            : InstallerFileNameX64;

        if (!string.IsNullOrWhiteSpace(explicitName))
        {
            return explicitName;
        }

        string? url = DirectDownloadUrl(architecture);

        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }

        string fileName = Path.GetFileName(new Uri(url).LocalPath);
        return string.IsNullOrWhiteSpace(fileName) ? null : fileName;
    }

    /// <summary>Install-time projection for one architecture (pure data, no WPF types).</summary>
    public RuntimePackageSpec CreateSpec(PeArchitecture architecture) => new()
    {
        PackageId = Id,
        DisplayName = DisplayName(architecture),
        InstallerFileName = InstallerFileName(architecture) ?? string.Empty,
        DirectDownloadUrl = DirectDownloadUrl(architecture),
        SilentInstallArgs = SilentInstallArgs,
        ExpectedSha256 = ExpectedSha256(architecture),
        InfoOrManualUrl = InfoOrManualUrl
    };
}

/// <summary>
/// Flattened installer description handed to <see cref="RuntimeInstallerService"/>: exactly one
/// architecture, one official binary URL and one silent switch string.
/// </summary>
public sealed class RuntimePackageSpec
{
    public string PackageId { get; init; } = string.Empty;

    public string DisplayName { get; init; } = string.Empty;

    public string InstallerFileName { get; init; } = string.Empty;

    public string? DirectDownloadUrl { get; init; }

    public string? SilentInstallArgs { get; init; }

    public string? InfoOrManualUrl { get; init; }

    /// <summary>
    /// Pinned SHA-256 of the exact installer build. Automated installation requires this value:
    /// a package without a pin is rejected before any download, and a downloaded file whose
    /// digest differs from the pin is rejected before any process is created.
    /// </summary>
    public string? ExpectedSha256 { get; init; }

    public bool SupportsSilentInstall =>
        !string.IsNullOrWhiteSpace(DirectDownloadUrl) &&
        !string.IsNullOrWhiteSpace(SilentInstallArgs);
}

/// <summary>One audited DLL dependency, including resolution evidence and remediation data.</summary>
public sealed class DependencyFinding : INotifyPropertyChanged
{
    private static readonly Brush BlueBrush = Frozen("#38BDF8");
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush PurpleBrush = Frozen("#8B5CF6");
    private static readonly Brush MutedBrush = Frozen("#8B92A0");

    public string DllName { get; init; } = string.Empty;

    public DependencyStatus Status { get; set; }

    public string? ResolvedPath { get; set; }

    public PeArchitecture ExpectedArchitecture { get; set; }

    public PeArchitecture FoundArchitecture { get; set; }

    public RuntimePackage? Runtime { get; set; }

    public string? Guidance { get; set; }

    public bool IsResolutionUnverified { get; set; }

    public bool IsLocalFile { get; set; }

    /// <summary>
    /// True when this dependency is reached only through Data Directory #13
    /// (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT), i.e. the loader resolves it on demand
    /// instead of before process startup. An eager import of the same DLL always wins.
    /// </summary>
    public bool IsDelayLoad { get; set; }

    // ---------------------------------------------------------------- UI presentation

    private bool _isInstalling;
    private double _installProgressValue;
    private bool _isInstallProgressIndeterminate;
    private string _installStatusText = string.Empty;

    /// <summary>Full original path the quarantined backup would be restored to.</summary>
    public string? QuarantineRestorePath { get; set; }

    /// <summary>Populated by the audit when a matching <c>.bak</c> exists in <c>.corefix_quarantine</c>.</summary>
    public bool CanRestoreQuarantine { get; set; }

    /// <summary>
    /// Eagerly imported symbols/ordinals that are not exported by the resolved physical DLL.
    /// Capped during audit for UI/report readability.
    /// </summary>
    public List<string> MissingExports { get; } = new();

    /// <summary>
    /// When a bad local DLL shadows a valid system/runtime DLL, this points to the
    /// shadowed system path for diagnostics only. Never quarantine this path.
    /// </summary>
    public string? ShadowedSystemPath { get; set; }

    /// <summary>
    /// True when the resolved bad local DLL is incompatible and the matched system/runtime
    /// DLL is also missing, incompatible, or cannot satisfy the same imports.
    /// </summary>
    public bool AlsoNeedsRuntimeRepair { get; set; }

    public bool ShowDelayLoadBadge => IsDelayLoad;

    public bool CanInstallRuntime =>
        (Status == DependencyStatus.Missing || AlsoNeedsRuntimeRepair) &&
        Runtime?.SupportsSilentInstall == true && !string.IsNullOrWhiteSpace(Runtime.DirectDownloadUrl(ExpectedArchitecture));

    public bool CanOpenDownloadPage =>
        (Status == DependencyStatus.Missing || AlsoNeedsRuntimeRepair) &&
        !CanInstallRuntime &&
        !string.IsNullOrWhiteSpace(Runtime?.InfoOrManualUrl);

    /// <summary>Label reflects the privilege level: the action itself only proceeds elevated.</summary>
    public string InstallButtonText => IsProcessElevated ? "Install Runtime" : "Install (Admin)";

    public bool IsInstalling
    {
        get => _isInstalling;
        set
        {
            if (SetField(ref _isInstalling, value))
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CanStartInstall)));
            }
        }
    }

    /// <summary>Keeps the action button enabled until an install is actually running.</summary>
    public bool CanStartInstall => !IsInstalling;

    public double InstallProgressValue
    {
        get => _installProgressValue;
        set => SetField(ref _installProgressValue, Math.Clamp(value, 0d, 100d));
    }

    public bool IsInstallProgressIndeterminate
    {
        get => _isInstallProgressIndeterminate;
        set => SetField(ref _isInstallProgressIndeterminate, value);
    }

    public string InstallStatusText
    {
        get => _installStatusText;
        set => SetField(ref _installStatusText, value ?? string.Empty);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private static readonly Lazy<bool> ElevatedProbe = new(() => ProcessInspector.IsAdministrator);

    private static bool IsProcessElevated => ElevatedProbe.Value;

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

    public HashSet<string> RequiredBy { get; } = new(StringComparer.OrdinalIgnoreCase);

    // An API Set is resolved by the OS schema, which a static audit cannot read. It stays
    // unverified by design (IsResolutionUnverified), but it is not a defect of the image.
    public bool HasProblem =>
        (Status is DependencyStatus.Missing or
            DependencyStatus.ArchitectureMismatch or
            DependencyStatus.CorruptedImage or
            DependencyStatus.IncompatibleDll) ||
        (IsResolutionUnverified &&
         Status is not DependencyStatus.ApiSetOs and not DependencyStatus.ApiSetUcrt);

    public bool CanQuarantine => !IsResolutionUnverified && IsLocalFile &&
        Status is DependencyStatus.ArchitectureMismatch
            or DependencyStatus.CorruptedImage
            or DependencyStatus.IncompatibleDll;

    public bool CanWinget => Runtime is { IsQuarantineAdvisory: false } &&
        !string.IsNullOrWhiteSpace(Runtime.WingetId(ExpectedArchitecture)) &&
        Status == DependencyStatus.Missing;

    public bool CanDownload => Runtime is { IsQuarantineAdvisory: false } &&
        !string.IsNullOrWhiteSpace(Runtime.DownloadUrl(ExpectedArchitecture));

    public bool HasRuntime => Runtime is not null;

    public string StatusText => IsResolutionUnverified ? "UNVERIFIED" : Status switch
    {
        DependencyStatus.Missing => "MISSING",
        DependencyStatus.ArchitectureMismatch => "ARCH MISMATCH",
        DependencyStatus.CorruptedImage => "CORRUPT FILE",
        DependencyStatus.IncompatibleDll => "INCOMPATIBLE",
        DependencyStatus.ApiSetUcrt => "UCRT",
        DependencyStatus.ApiSetOs => "WINDOWS API SET",
        DependencyStatus.OkLocal => "LOCAL",
        _ => "SYSTEM"
    };

    public string StatusTitle => IsResolutionUnverified ? "Static resolution is incomplete" : Status switch
    {
        DependencyStatus.Missing => "Required DLL is missing",
        DependencyStatus.ArchitectureMismatch => "Architecture mismatch · causes 0xc000007b",
        DependencyStatus.CorruptedImage => "Corrupt or zero-byte image · causes 0xc000007b / 0xc000012f",
        DependencyStatus.IncompatibleDll => "Export/import mismatch · causes 0xc000007b / 0xc0000135",
        DependencyStatus.ApiSetUcrt => "Resolved by the Universal C Runtime",
        DependencyStatus.ApiSetOs => "Built-in Windows API set",
        DependencyStatus.OkLocal => "Resolved from the application folder",
        _ => "Resolved by Windows"
    };

    public Brush StatusBrush => IsResolutionUnverified ? AmberBrush : Status switch
    {
        DependencyStatus.Missing => AmberBrush,
        DependencyStatus.ArchitectureMismatch => RoseBrush,
        DependencyStatus.CorruptedImage => RoseBrush,
        DependencyStatus.IncompatibleDll => RoseBrush,
        DependencyStatus.ApiSetUcrt => BlueBrush,
        DependencyStatus.ApiSetOs => MutedBrush,
        DependencyStatus.OkLocal => PurpleBrush,
        _ => EmeraldBrush
    };

    public string DetailText
    {
        get
        {
            string detail = BuildDetailText();
            return IsDelayLoad ? "[Delay-Load] " + detail : detail;
        }
    }

    private string BuildDetailText()
    {
        if (IsResolutionUnverified) return Guidance ?? "The loader mapping could not be verified on this host.";
        if (Status == DependencyStatus.ArchitectureMismatch)
        {
            return "Expected: " + ArchitectureText(ExpectedArchitecture) +
                   " | Found: " + ArchitectureText(FoundArchitecture) +
                   " at " + (ResolvedPath ?? "unknown path");
        }

        if (Status == DependencyStatus.CorruptedImage)
        {
            return "Invalid or empty PE image at " + (ResolvedPath ?? "unknown path") +
                   ". Quarantine it, then reinstall the component that owns it.";
        }

        if (Status == DependencyStatus.IncompatibleDll)
        {
            string exportSummary = FormatMissingExports(MissingExports);

            string detail = "Resolved module at " + (ResolvedPath ?? "unknown path") +
                            " does not export required entr" + (MissingExports.Count == 1 ? "y" : "ies") +
                            ": " + exportSummary + ".";

            if (!string.IsNullOrWhiteSpace(ShadowedSystemPath))
            {
                detail += " The compatible system copy was detected at " + ShadowedSystemPath +
                          " but this local file will load first (DLL shadowing).";
            }

            if (IsLocalFile && CanQuarantine)
            {
                detail += " Quarantine the local file so Windows can resolve the system/runtime copy.";
            }

            if (AlsoNeedsRuntimeRepair)
            {
                detail += " The expected system/runtime copy is also missing or incompatible, so runtime repair is required after quarantining the local file.";
            }

            return detail;
        }

        if (Status == DependencyStatus.Missing)
        {
            return Runtime?.IsQuarantineAdvisory == true
                ? "Game-bundled library, usually removed by antivirus. Restore it from Windows Security Protection History or verify the game files."
                : "Not found in the application folder, " +
                  (ExpectedArchitecture == PeArchitecture.X86 ? "SysWOW64" : "System32") +
                  ", the Windows folder or PATH.";
        }

        if (!string.IsNullOrWhiteSpace(ResolvedPath))
        {
            return ResolvedPath!;
        }

        return "Resolved by the Windows loader.";
    }

    private static string FormatMissingExports(IReadOnlyList<string> exports)
    {
        if (exports.Count == 0)
        {
            return "(not available)";
        }

        const int max = 8;
        var shown = exports.Take(max).ToList();
        string joined = string.Join(", ", shown);

        if (exports.Count > max)
        {
            joined += ", +" + (exports.Count - max) + " more";
        }

        return joined;
    }

    public string RemediationText => Runtime?.DisplayName(ExpectedArchitecture)
        ?? (Status == DependencyStatus.Missing
            ? "Unknown dependency — verify the game files or reinstall the application"
            : string.Empty);

    public string RequiredByText => RequiredBy.Count == 0
        ? string.Empty
        : "Required by: " + string.Join(", ", RequiredBy.OrderBy(name => name, StringComparer.OrdinalIgnoreCase));

    /// <summary>Short label for where the loader resolves this DLL, with the path as evidence.</summary>
    public string ResolutionSourceText
    {
        get
        {
            if (string.IsNullOrWhiteSpace(ResolvedPath))
            {
                return "Not resolved on disk · expected " + ArchitectureText(ExpectedArchitecture);
            }

            string source = "Other location";

            if (IsLocalFile)
            {
                source = "Application folder";
            }
            else
            {
                try
                {
                    string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    string systemDir = Environment.SystemDirectory;

                    if (!string.IsNullOrWhiteSpace(systemDir) &&
                        ResolvedPath.StartsWith(systemDir, StringComparison.OrdinalIgnoreCase))
                    {
                        source = "Windows system folder";
                    }
                    else if (!string.IsNullOrWhiteSpace(windowsDir) &&
                             ResolvedPath.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase))
                    {
                        source = "Windows folder";
                    }
                    else
                    {
                        source = "PATH or system fallback";
                    }
                }
                catch
                {
                    source = "Resolved path";
                }
            }

            return source + " · " + ResolvedPath;
        }
    }

    private static string ArchitectureText(PeArchitecture architecture) => architecture switch
    {
        PeArchitecture.X86 => "x86",
        PeArchitecture.X64 => "x64",
        PeArchitecture.Arm64 => "ARM64",
        _ => "unknown"
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Installed runtime / redistributable inventory row.</summary>
public sealed class InstalledRuntime
{
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush MutedBrush = Frozen("#5A606E");

    public string Name { get; init; } = string.Empty;

    public string ArchitectureText { get; init; } = string.Empty;

    public bool Installed { get; init; }

    public string Detail { get; init; } = string.Empty;

    public bool IsPrimary { get; init; } = true;

    public string StatusText => Installed ? "INSTALLED" : (IsPrimary ? "MISSING" : "NOT FOUND");

    public Brush StatusBrush => Installed ? EmeraldBrush : (IsPrimary ? AmberBrush : MutedBrush);

    public string RowText => Name + "  ·  " + ArchitectureText;

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Complete output of one CoreFixLib audit.</summary>
public sealed class DependencyAuditResult
{
    public bool Success { get; set; }

    public string? Error { get; set; }

    public string InputPath { get; set; } = string.Empty;

    public bool InputIsDirectory { get; set; }

    public string TargetExecutable { get; set; } = string.Empty;

    public PeImageInfo? TargetImage { get; set; }

    public List<ExecutableCandidate> ExecutableCandidates { get; } = new();

    public List<DependencyFinding> Findings { get; } = new();

    public List<InstalledRuntime> InstalledRuntimes { get; } = new();

    public int ImportCount { get; set; }

    public int LocalDependencyCount { get; set; }

    public int ApiSetCount { get; set; }

    /// <summary>Findings that were discovered solely through delay-load import edges.</summary>
    public int DelayLoadCount { get; set; }

    public int DelayLoadProblemCount => Findings.Count(f => f.HasProblem && f.IsDelayLoad);

    public TimeSpan Duration { get; set; }

    public int MissingCount => Findings.Count(f => f.Status == DependencyStatus.Missing);

    public int MismatchCount => Findings.Count(f => f.Status == DependencyStatus.ArchitectureMismatch);

    public int CorruptCount => Findings.Count(f => f.Status == DependencyStatus.CorruptedImage);

    public int IncompatibleCount => Findings.Count(f => f.Status == DependencyStatus.IncompatibleDll);

    public int ProblemCount => Findings.Count(f => f.HasProblem);

    public IEnumerable<DependencyFinding> ProblemFindings => Findings
        .Where(f => f.HasProblem)
        .OrderBy(f => f.Status == DependencyStatus.Missing ? 2 : 0)
        .ThenBy(f => f.DllName, StringComparer.OrdinalIgnoreCase);
}

/// <summary>One backup file inside a <c>.corefix_quarantine</c> folder.</summary>
public sealed class QuarantineEntry
{
    public string BackupPath { get; init; } = string.Empty;

    public string OriginalPath { get; init; } = string.Empty;

    public long SizeBytes { get; init; }

    public DateTime CapturedUtc { get; init; }

    public string FileName => Path.GetFileName(OriginalPath);

    public string SizeText => SizeBytes >= 1024L * 1024L
        ? (SizeBytes / (1024d * 1024d)).ToString("0.0") + " MB"
        : SizeBytes >= 1024L
            ? (SizeBytes / 1024d).ToString("0.0") + " KB"
            : SizeBytes + " B";

    public bool OriginalMissing => !File.Exists(OriginalPath);

    public string DetailText =>
        SizeText + " · " + CapturedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") +
        " · " + (OriginalMissing ? "original is missing" : "original file exists");
}

/// <summary>One indented row of the static dependency tree.</summary>
public sealed class DependencyTreeRow
{
    public int Depth { get; init; }

    public string Text { get; init; } = string.Empty;

    public string StatusText { get; init; } = string.Empty;

    public Brush StatusBrush { get; init; } = Brushes.Gray;

    public System.Windows.Thickness Indent => new(Depth * 12, 0, 0, 0);
}

/// <summary>Result of the Launch &amp; Monitor crash trap.</summary>
public sealed class LaunchMonitorResult
{
    public bool Started { get; set; }

    public string? Error { get; set; }

    public string ExecutablePath { get; set; } = string.Empty;

    public int? ExitCode { get; set; }

    public uint? NtStatusCode { get; set; }

    public bool StillRunning { get; set; }

    public TimeSpan Duration { get; set; }

    public string Headline { get; set; } = string.Empty;

    public string Diagnosis { get; set; } = string.Empty;

    public string Suggestion { get; set; } = string.Empty;

    public string Severity { get; set; } = "Info";

    public List<string> LoadedModules { get; } = new();

    public string ExitCodeText => ExitCode is int code ? "0x" + unchecked((uint)code).ToString("X8") : "—";

    public string DurationText => Duration.TotalSeconds.ToString("0.0") + " s";
}
