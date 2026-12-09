using System.Globalization;
using System.Windows.Media;
using WhyCantIDelete.Services.CoreFix;

namespace WhyCantIDelete.Models.CoreFix;

/// <summary>Where a crash record came from.</summary>
public enum CrashSourceKind
{
    Unknown = 0,
    WerReport = 1,
    MiniDump = 2,
    LiveMonitor = 3,
    KernelDump = 4
}

/// <summary>One module that was mapped into the crashing process.</summary>
public sealed class CrashModuleInfo
{
    public string Name { get; init; } = string.Empty;

    public string Path { get; init; } = string.Empty;

    public ulong BaseAddress { get; init; }

    public uint SizeOfImage { get; init; }

    public string RecordedVersion { get; init; } = string.Empty;
    public string CurrentVersion { get; init; } = string.Empty;
    public bool IsDiskIdentityVerified { get; init; }
    public uint RecordedTimeDateStamp { get; init; }
    public uint CurrentTimeDateStamp { get; init; }
    public uint CurrentSizeOfImage { get; init; }
    public string DiskIdentityText => IsDiskIdentityVerified
        ? "Current file matches the recorded metadata."
        : "Current disk identity is unverified; disk findings do not establish the crash-time state.";

    public bool IsFaulting { get; init; }

    /// <summary>Architecture encoded in the module's own PE header, when readable.</summary>
    public PeArchitecture Architecture { get; init; }

    public string ArchitectureText => Architecture switch
    {
        PeArchitecture.X86 => "x86",
        PeArchitecture.X64 => "x64",
        PeArchitecture.Arm64 => "ARM64",
        _ => "unknown"
    };

    public bool FileExists { get; init; }

    public long? FileSizeBytes { get; init; }

    public bool IsValidImage { get; init; }

    public string? ImageError { get; init; }

    public bool IsManaged { get; init; }

    /// <summary>True when the module lives under System32, SysWOW64, WinSxS or the Windows folder.</summary>
    public bool IsSystemModule { get; init; }

    /// <summary>True when the module was loaded from the application folder (shadowing candidate).</summary>
    public bool IsLocalOverlay { get; init; }

    /// <summary>Same-named module that Windows would load from System32/SysWOW64 instead.</summary>
    public string? ShadowedSystemPath { get; init; }

    public bool IsCorrupt => FileExists && (!IsValidImage || FileSizeBytes == 0);

    public string SizeText => FileSizeBytes switch
    {
        null => "—",
        0 => "0 B (empty file)",
        < 1024 => FileSizeBytes.Value.ToString("0", CultureInfo.InvariantCulture) + " B",
        < 1024 * 1024 => (FileSizeBytes.Value / 1024d).ToString("0.0", CultureInfo.InvariantCulture) + " KB",
        _ => (FileSizeBytes.Value / (1024d * 1024d)).ToString("0.0", CultureInfo.InvariantCulture) + " MB"
    };

    public string BaseOffsetText => BaseAddress == 0
        ? "—"
        : "0x" + BaseAddress.ToString("X");

    public string EvidenceText => BuildEvidence();

    private string BuildEvidence()
    {
        if (string.IsNullOrWhiteSpace(Path))
        {
            return "Loaded by the process; the crash record did not expose a file path.";
        }

        if (!FileExists)
        {
            return "The recorded module path no longer exists on disk.";
        }

        if (!IsDiskIdentityVerified) return DiskIdentityText + " Current file: " + (IsValidImage ? "readable PE image." : "unreadable or empty PE image.");

        if (FileSizeBytes == 0)
        {
            return "The file exists but is 0 bytes — Windows cannot map a valid image from it.";
        }

        if (!IsValidImage)
        {
            return "The file is not a readable PE image" +
                   (string.IsNullOrWhiteSpace(ImageError) ? "." : ": " + ImageError + ".");
        }

        if (IsLocalOverlay)
        {
            return string.IsNullOrWhiteSpace(ShadowedSystemPath)
                ? "Loaded from the application folder, so it always takes priority over a system copy."
                : "Loaded from the application folder, so it shadows the system copy (DLL shadowing).";
        }

        return IsSystemModule
            ? "Loaded from the protected Windows system folder."
            : "Loaded from a non-system folder.";
    }
}

/// <summary>One actionable conclusion produced by the crash analysis.</summary>
public sealed class CrashFinding
{
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush BlueBrush = Frozen("#38BDF8");

    public string Code { get; init; } = string.Empty;

    public string Severity { get; init; } = "Info";

    public string Title { get; init; } = string.Empty;

    public string Detail { get; init; } = string.Empty;

    public string? Remediation { get; init; }

    public string? Subject { get; init; }

    public RuntimePackage? Runtime { get; init; }

    public PeArchitecture Architecture { get; init; }

    public Brush SeverityBrush => Severity switch
    {
        "Error" => RoseBrush,
        "Warning" => AmberBrush,
        "Success" => EmeraldBrush,
        _ => BlueBrush
    };

    public string SeverityText => Severity.ToUpperInvariant();

    public string RemediationText => Remediation ?? string.Empty;

    public bool HasRemediation => !string.IsNullOrWhiteSpace(Remediation);

    public bool HasRuntime => Runtime is not null;

    public string RuntimeText => Runtime?.DisplayName(Architecture) ?? string.Empty;

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Compact row in the "recent crashes on this PC" list.</summary>
public sealed class CrashRecord
{
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush MutedBrush = Frozen("#8B92A0");

    public string SourcePath { get; init; } = string.Empty;

    public CrashSourceKind Source { get; init; }

    public string ApplicationName { get; init; } = string.Empty;

    public string ApplicationPath { get; init; } = string.Empty;

    public DateTime? EventTimeLocal { get; init; }

    public string ExceptionCodeText { get; init; } = string.Empty;

    public string ExceptionName { get; init; } = string.Empty;

    public string FaultingModule { get; init; } = string.Empty;

    public string Headline { get; init; } = string.Empty;

    public string Severity { get; init; } = "Warning";

    public string SourceText => Source switch
    {
        CrashSourceKind.WerReport => "WER",
        CrashSourceKind.MiniDump => "DUMP",
        CrashSourceKind.LiveMonitor => "LIVE",
        CrashSourceKind.KernelDump => "KERNEL",
        _ => "—"
    };

    public string ApplicationText => string.IsNullOrWhiteSpace(ApplicationName)
        ? "Unknown application"
        : ApplicationName;

    public string TimeText => EventTimeLocal?.ToString("yyyy-MM-dd HH:mm:ss") ?? "Unknown time";

    public string FaultingModuleText => string.IsNullOrWhiteSpace(FaultingModule)
        ? "Faulting module not recorded"
        : FaultingModule;

    public string SubtitleText => FaultingModuleText + "  ·  " + ExceptionCodeText;

    public Brush SeverityBrush => Severity switch
    {
        "Error" => RoseBrush,
        "Warning" => AmberBrush,
        _ => MutedBrush
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Complete output of one CrashFix analysis (WER report, minidump or live launch).</summary>
public sealed class CrashAnalysisResult
{
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush BlueBrush = Frozen("#38BDF8");

    public bool IsPartial { get; set; }
    public List<string> EvidenceWarnings { get; } = new();
    public uint? RawExitCode { get; set; }
    public bool StillRunning { get; set; }
    public ulong? AccessAddress { get; set; }
    public string AccessAddressText => AccessAddress is null ? "—" : "0x" + AccessAddress.Value.ToString("X");

    public bool Success { get; set; }

    public string? Error { get; set; }

    public string InputPath { get; set; } = string.Empty;

    public CrashSourceKind Source { get; set; }

    public string EventType { get; set; } = string.Empty;

    public string ApplicationName { get; set; } = string.Empty;

    public string ApplicationPath { get; set; } = string.Empty;

    public string ApplicationVersion { get; set; } = string.Empty;

    public string ReportId { get; set; } = string.Empty;

    public DateTime? EventTimeUtc { get; set; }

    public uint? ExceptionCode { get; set; }

    public ulong? ExceptionAddress { get; set; }

    public ulong? ExceptionOffset { get; set; }

    public uint? ThreadId { get; set; }

    /// <summary>Read / Write / Execute (DEP) for access violations; empty otherwise.</summary>
    public string AccessType { get; set; } = string.Empty;

    public string FaultingModuleName { get; set; } = string.Empty;

    public string FaultingModulePath { get; set; } = string.Empty;

    public string FaultingModuleVersion { get; set; } = string.Empty;

    public uint? FaultingModuleTimeDateStamp { get; set; }

    public ulong? FaultingModuleBase { get; set; }

    public ulong? FaultingModuleOffset { get; set; }

    public PeArchitecture ProcessArchitecture { get; set; }

    public string Headline { get; set; } = string.Empty;

    public string Diagnosis { get; set; } = string.Empty;

    public string Suggestion { get; set; } = string.Empty;

    public string Severity { get; set; } = "Info";

    public string Category { get; set; } = string.Empty;

    public TimeSpan Duration { get; set; }

    public List<CrashModuleInfo> Modules { get; } = new();

    public List<CrashFinding> Findings { get; } = new();

    public List<string> Recommendations { get; } = new();

    public string ExceptionCodeText => ExceptionCode is null
        ? "—"
        : "0x" + ExceptionCode.Value.ToString("X8");

    public string ExceptionName { get; set; } = string.Empty;

    // ---------------------------------------------------------------- kernel dump (D6)

    /// <summary>"Small (triage)", "Kernel", "Full" or "Bitmap" — read from DUMP_HEADER64.</summary>
    public string DumpKindText { get; set; } = string.Empty;

    /// <summary>Kernel build / processor count summary from the dump header.</summary>
    public string KernelBuildText { get; set; } = string.Empty;

    /// <summary>Number of loaded drivers the kernel dump record actually exposed.</summary>
    public int KernelModuleCount { get; set; }

    /// <summary>Set when the triage driver list existed but could not be trusted/read.</summary>
    public string KernelReaderNote { get; set; } = string.Empty;

    /// <summary>The four bugcheck parameters, formatted as 0x-prefixed hex values.</summary>
    public List<string> BugCheckParameters { get; } = new();

    public string BugCheckParametersText => BugCheckParameters.Count == 0
        ? "—"
        : string.Join("  ·  ", BugCheckParameters);

    /// <summary>Kernel stack return addresses mapped to loaded drivers, top first.</summary>
    public List<KernelStackHit> StackHits { get; } = new();

    public bool IsKernelDump => Source == CrashSourceKind.KernelDump;

    public string ExceptionText => ExceptionCode is null
        ? "No exception code recorded"
        : ExceptionCodeText + "  ·  " + ExceptionName;

    public string ThreadText => ThreadId is null ? "—" : ThreadId.Value.ToString();

    public string EventTimeText => EventTimeUtc is null
        ? "—"
        : EventTimeUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");

    public string ProcessArchitectureText => ProcessArchitecture switch
    {
        PeArchitecture.X86 => "x86",
        PeArchitecture.X64 => "x64",
        PeArchitecture.Arm64 => "ARM64",
        _ => "unknown"
    };

    public string SourceText => Source switch
    {
        CrashSourceKind.WerReport => "Windows Error Reporting (.wer)",
        CrashSourceKind.MiniDump => "Minidump (.dmp)",
        CrashSourceKind.LiveMonitor => "Live launch monitor",
        CrashSourceKind.KernelDump => "Kernel memory dump (MEMORY.DMP / Minidump)",
        _ => "Unknown source"
    };

    public string FaultingModuleText => string.IsNullOrWhiteSpace(FaultingModuleName)
        ? "Faulting module not recorded"
        : FaultingModuleName;

    public string ModuleOffsetText => FaultingModuleOffset is null
        ? "—"
        : "+0x" + FaultingModuleOffset.Value.ToString("X");

    public string ApplicationText => string.IsNullOrWhiteSpace(ApplicationName)
        ? "Unknown application"
        : ApplicationName;

    public string DurationText => Duration.TotalMilliseconds.ToString("0") + " ms";

    public Brush SeverityBrush => Severity switch
    {
        "Error" => RoseBrush,
        "Warning" => AmberBrush,
        "Success" => EmeraldBrush,
        _ => BlueBrush
    };

    public int ErrorCount => Findings.Count(f => f.Severity == "Error");

    public int WarningCount => Findings.Count(f => f.Severity == "Warning");

    public bool HasFaultingModule => !string.IsNullOrWhiteSpace(FaultingModuleName);

    public bool HasLocalOverlay => Modules.Any(m => m.IsLocalOverlay && m.IsFaulting);

    /// <summary>Faulting module first, then local overlays, then the rest.</summary>
    public IEnumerable<CrashModuleInfo> OrderedModules => Modules
        .OrderByDescending(m => m.IsFaulting)
        .ThenByDescending(m => m.IsLocalOverlay)
        .ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase);

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Raw, still-unresolved content of one <c>Report.wer</c> file.</summary>
public sealed class WerReportData
{
    public string FilePath { get; init; } = string.Empty;

    public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<KeyValuePair<string, string>> Signature { get; } = new();

    public List<KeyValuePair<string, string>> DynamicSignature { get; } = new();

    public List<string> LoadedModules { get; } = new();

    public string? Value(string key) => Values.TryGetValue(key, out string? value) ? value : null;

    /// <summary>
    /// Looks up a <c>Sig[n]</c> value by name. Comparison ignores spaces, underscores and dashes
    /// because Windows uses both <c>Fault Module Name</c> and <c>FaultModuleName</c>.
    /// </summary>
    public string? SignatureValue(string name)
    {
        string wanted = NormalizeSignatureName(name);

        foreach (var pair in Signature)
        {
            if (string.Equals(NormalizeSignatureName(pair.Key), wanted, StringComparison.OrdinalIgnoreCase))
            {
                return pair.Value;
            }
        }

        return null;
    }

    private static string NormalizeSignatureName(string name)
    {
        var builder = new System.Text.StringBuilder(name.Length);

        foreach (char character in name)
        {
            if (character is ' ' or '_' or '-')
            {
                continue;
            }

            builder.Append(character);
        }

        return builder.ToString();
    }
}

/// <summary>Raw, still-unresolved content of one minidump file.</summary>
public sealed class MiniDumpData
{
    public string FilePath { get; init; } = string.Empty;

    public bool IsPartial { get; set; }
    public List<string> Warnings { get; } = new();

    public bool IsValid { get; set; }

    public string? Error { get; set; }

    public uint Version { get; set; }

    public uint StreamCount { get; set; }

    public uint TimeDateStamp { get; set; }

    public uint? ExceptionCode { get; set; }

    public ulong? ExceptionAddress { get; set; }

    public uint? ThreadId { get; set; }

    /// <summary>Raw <c>ExceptionInformation[0]</c> for access violations.</summary>
    public ulong? AccessKind { get; set; }

    public ulong? AccessAddress { get; set; }

    public PeArchitecture ProcessArchitecture { get; set; }

    public List<MiniDumpModule> Modules { get; } = new();

    public DateTime? CrashTimeUtc => TimeDateStamp == 0
        ? null
        : DateTimeOffset.FromUnixTimeSeconds(TimeDateStamp).UtcDateTime;
}

/// <summary>
/// One loaded driver recorded by a kernel triage dump (<c>TRIAGE_DUMP64</c> driver list).
/// <see cref="BaseAddress"/> and <see cref="SizeOfImage"/> are the values the kernel had loaded,
/// so the faulting address can be attributed without any symbol server.
/// </summary>
public sealed class KernelDumpModule
{
    public string Name { get; init; } = string.Empty;

    public ulong BaseAddress { get; init; }

    public uint SizeOfImage { get; init; }

    public uint TimeDateStamp { get; init; }

    public uint CheckSum { get; init; }

    public bool Contains(ulong address) =>
        SizeOfImage > 0 && address >= BaseAddress && address - BaseAddress < SizeOfImage;

    public string RangeText => "0x" + BaseAddress.ToString("X") +
                               (SizeOfImage == 0 ? string.Empty : " + 0x" + SizeOfImage.ToString("X"));
}

/// <summary>One kernel-stack return address resolved to a loaded driver.</summary>
public sealed class KernelStackHit
{
    public string DriverName { get; init; } = string.Empty;

    public ulong Offset { get; init; }

    public string Text => DriverName + "+0x" + Offset.ToString("X");
}

/// <summary>Raw, still-unresolved content of one kernel memory dump (DUMP_HEADER64).</summary>
public sealed class KernelDumpData
{
    public string FilePath { get; init; } = string.Empty;

    public bool IsValid { get; set; }

    public string? Error { get; set; }

    public uint MajorVersion { get; set; }

    public uint BuildNumber { get; set; }

    public uint NumberProcessors { get; set; }

    public uint MachineImageType { get; set; }

    public PeArchitecture ProcessArchitecture { get; set; }

    public uint DumpType { get; set; }

    public string DumpKindText { get; set; } = string.Empty;

    public uint? BugCheckCode { get; set; }

    public ulong[] BugCheckParameters { get; set; } = new ulong[4];

    /// <summary>Set when the dump is a triage dump whose driver list could not be trusted.</summary>
    public string? TriageLayoutError { get; set; }

    public List<KernelDumpModule> Modules { get; } = new();

    public List<KernelStackHit> StackHits { get; } = new();
}

/// <summary>One module entry from <c>MINIDUMP_MODULE_LIST</c>.</summary>
public sealed class MiniDumpModule
{
    public string Name { get; init; } = string.Empty;

    public string Path { get; init; } = string.Empty;

    public ulong BaseAddress { get; init; }

    public uint SizeOfImage { get; init; }

    public uint TimeDateStamp { get; init; }

    public string FileVersion { get; init; } = string.Empty;
}
