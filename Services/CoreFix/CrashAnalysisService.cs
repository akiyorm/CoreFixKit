using System.Diagnostics;
using System.Globalization;
using System.IO;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// CrashFix engine: turns a Windows Error Reporting report, a minidump or a live launch into
/// one explainable result. The faulting module is always re-validated through
/// <see cref="PeBinaryParser"/> and mapped onto <see cref="RuntimeKnowledgeBase"/> before any
/// remediation is suggested, so the tool never blames a file it has not actually inspected.
/// </summary>
public sealed class CrashAnalysisService
{
    /// <summary>Local (application-folder) modules that get a full PE parse per analysis.</summary>
    private const int MaxLocalModuleParses = 12;

    /// <summary>Modules reported in the UI / JSON payload.</summary>
    private const int MaxReportedModules = 96;

    private readonly CrashMonitorService _monitor = new();

    public IReadOnlyList<CrashRecord> ScanRecentCrashes(int limit = 25)
        => WerReportReader.FindRecentReports(limit);

    /// <summary>CrashFix input dispatch by file extension.</summary>
    public async Task<CrashAnalysisResult> AnalyzeAsync(string path, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return Fail(path ?? string.Empty, "No crash report or dump was provided.");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path.Trim().Trim('"'));
        }
        catch (Exception ex)
        {
            return Fail(path, "Invalid path: " + ex.Message);
        }

        try
        {
            if (Directory.Exists(fullPath))
            {
                return Fail(fullPath, "Select a .wer report or .dmp minidump file.");
            }

            if (!File.Exists(fullPath))
            {
                return Fail(fullPath, "The selected file does not exist.");
            }

            if (WerReportReader.LooksLikeWerReport(fullPath))
            {
                return await Task.Run(() => AnalyzeWerReport(fullPath), cancellationToken).ConfigureAwait(false);
            }

            // A kernel dump also ends in .dmp but starts with PAGE/DU64, not MDMP, so the
            // signature decides before the extension-based minidump path is considered.
            if (KernelDumpReader.LooksLikeKernelDump(fullPath))
            {
                return await Task.Run(() => AnalyzeKernelDump(fullPath), cancellationToken).ConfigureAwait(false);
            }

            if (MiniDumpReader.LooksLikeMiniDump(fullPath))
            {
                return await Task.Run(() => AnalyzeMiniDump(fullPath), cancellationToken).ConfigureAwait(false);
            }

            if (fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return Fail(fullPath, "Use the explicit Launch & Monitor action to run an executable.");
            }

            return Fail(fullPath, "Unsupported input. Select a .wer report or .dmp minidump. Use Launch & Monitor to run an executable.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Fail(fullPath, ex.GetType().Name + ": " + ex.Message);
        }
    }

    // ------------------------------------------------------------------ WER

    public CrashAnalysisResult AnalyzeWerReport(string path)
    {
        var stopwatch = Stopwatch.StartNew();
        WerReportData data = WerReportReader.Read(path);

        if (data.Values.TryGetValue("ReadError", out string? readError))
        {
            return Fail(path, "The WER report could not be read: " + readError);
        }

        if (data.Values.Count == 0)
        {
            return Fail(path, "The WER report is empty or not a Windows Error Reporting document.");
        }

        string eventType = data.Value("EventType") ?? string.Empty;

        if (!WerReportReader.IsCrashReport(data))
        {
            var nonCrash = new CrashAnalysisResult
            {
                Success = false,
                InputPath = path,
                Source = CrashSourceKind.WerReport,
                EventType = eventType,
                Error = "This WER record is not an application crash report (event type: " +
                        (string.IsNullOrWhiteSpace(eventType) ? "unknown" : eventType) +
                        "). CrashFix only analyzes process crash and hang reports.",
                Headline = "Not a crash report",
                Diagnosis = "Windows Error Reporting stores servicing, update and driver failures in the same archive as application crashes.",
                Suggestion = "Pick a report whose event type starts with APPCRASH or a .dmp file from CrashDumps.",
                Severity = "Info",
                Duration = stopwatch.Elapsed
            };

            nonCrash.ApplicationName = WerReportReader.FirstNonEmpty(
                data.SignatureValue("Application Name"),
                data.Value("AppName"),
                data.Value("OriginalFilename"));
            nonCrash.Modules.Clear();
            return nonCrash;
        }

        uint? exceptionCode = WerReportReader.TryParseHexUInt32(data.SignatureValue("Exception Code"));
        ulong? exceptionOffset = WerReportReader.TryParseHexUInt64(data.SignatureValue("Exception Offset"));

        string applicationPath = WerReportReader.FirstNonEmpty(
            data.SignatureValue("Application Path"),
            data.Value("AppPath"));

        string faultingModuleName = WerReportReader.FirstNonEmpty(
            data.SignatureValue("Fault Module Name"),
            data.Value("FaultingModule"));

        var result = new CrashAnalysisResult
        {
            Success = true,
            InputPath = path,
            Source = CrashSourceKind.WerReport,
            EventType = eventType,
            ApplicationName = WerReportReader.FirstNonEmpty(
                data.SignatureValue("Application Name"),
                data.Value("AppName"),
                data.Value("OriginalFilename")),
            ApplicationPath = applicationPath,
            ApplicationVersion = WerReportReader.FirstNonEmpty(
                data.SignatureValue("Application Version"),
                data.Value("AppVer")),
            ReportId = WerReportReader.FirstNonEmpty(
                data.Value("ReportIdentifier"),
                data.Value("IntegratorReportIdentifier")),
            EventTimeUtc = WerReportReader.ParseEventTime(data.Value("EventTime"))?.ToUniversalTime(),
            ExceptionCode = exceptionCode,
            ExceptionOffset = exceptionOffset,
            FaultingModuleName = faultingModuleName,
            FaultingModuleVersion = WerReportReader.FirstNonEmpty(data.SignatureValue("Fault Module Version")),
            FaultingModuleTimeDateStamp = WerReportReader.TryParseHexUInt32(data.SignatureValue("Fault Module Timestamp")),
            FaultingModuleOffset = exceptionOffset,
            ProcessArchitecture = ResolveExecutableArchitecture(applicationPath)
        };

        var modulePaths = new List<(string Name, string Path, ulong Base, uint Size)>();
        foreach (string loaded in data.LoadedModules)
        {
            modulePaths.Add((Path.GetFileName(loaded), loaded, 0, 0));
        }

        // A faulting module can be recorded without appearing in the LoadedModule block
        // (WER truncates long module lists). Resolve it from disk before giving up on it.
        if (!string.IsNullOrWhiteSpace(faultingModuleName) &&
            !modulePaths.Any(m => string.Equals(m.Name, faultingModuleName, StringComparison.OrdinalIgnoreCase)))
        {
            string resolved = ResolveModulePath(faultingModuleName, applicationPath, result.ProcessArchitecture);
            if (!string.IsNullOrEmpty(resolved))
            {
                modulePaths.Add((faultingModuleName, resolved, 0, 0));
            }
            else
            {
                modulePaths.Add((faultingModuleName, string.Empty, 0, 0));
            }
        }

        PopulateModules(result, modulePaths, faultingModuleName, applicationPath, recordedPaths: new HashSet<string>(data.LoadedModules, StringComparer.OrdinalIgnoreCase));
        Complete(result, stopwatch.Elapsed);
        return result;
    }

    // ------------------------------------------------------------------ minidump

    public CrashAnalysisResult AnalyzeMiniDump(string path)
    {
        var stopwatch = Stopwatch.StartNew();
        MiniDumpData dump = MiniDumpReader.Read(path);

        if (!dump.IsValid)
        {
            return Fail(path, "The minidump could not be parsed: " + (dump.Error ?? "unknown format error"));
        }

        var result = new CrashAnalysisResult
        {
            Success = true,
            InputPath = path,
            Source = CrashSourceKind.MiniDump,
            EventType = "MiniDump",
            ExceptionCode = dump.ExceptionCode,
            ExceptionAddress = dump.ExceptionAddress,
            IsPartial = dump.IsPartial,
            ThreadId = dump.ThreadId,
            EventTimeUtc = dump.CrashTimeUtc,
            ProcessArchitecture = dump.ProcessArchitecture
        };

        // The access kind (ExceptionInformation[0]) is only meaningful for an access
        // violation; reporting "Write" next to STATUS_HEAP_CORRUPTION would be a
        // fabricated detail, so it is decoded for 0xC0000005 only.
        if (dump.ExceptionCode == 0xC0000005)
        {
            result.AccessType = CrashCodeKnowledgeBase.DescribeAccessKind(dump.AccessKind);
            result.AccessAddress = dump.AccessAddress;
        }

        // The executable is always present in the module list, so the application identity
        // must not depend on whether the exception address happened to land inside a module.
        MiniDumpModule? executable = dump.Modules
            .FirstOrDefault(m => m.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));

        if (executable is not null)
        {
            result.ApplicationPath = executable.Path;
            result.ApplicationName = Path.GetFileName(executable.Path);
        }

        var faultCandidates = dump.ExceptionAddress is null ? new List<MiniDumpModule>() : dump.Modules
            .Where(module => module.BaseAddress <= dump.ExceptionAddress.Value &&
                dump.ExceptionAddress.Value - module.BaseAddress < module.SizeOfImage).Take(2).ToList();
        MiniDumpModule? faulting = faultCandidates.Count == 1 ? faultCandidates[0] : null;
        if (faultCandidates.Count > 1)
        {
            result.IsPartial = true;
            result.EvidenceWarnings.Add("The instruction address matches overlapping module ranges; attribution is ambiguous.");
        }

        if (faulting is not null)
        {
            result.FaultingModuleName = faulting.Name;
            result.FaultingModulePath = faulting.Path;
            result.FaultingModuleBase = faulting.BaseAddress;

            // Show the offset inside the image as well as the absolute address; the former is
            // what a symbol server needs.
            result.FaultingModuleOffset = dump.ExceptionAddress!.Value - faulting.BaseAddress;
        }
        result.EvidenceWarnings.AddRange(dump.Warnings);



        var modulePaths = dump.Modules
            .Select(m => (m.Name, m.Path, m.BaseAddress, m.SizeOfImage))
            .ToList();

        PopulateModules(result, modulePaths, result.FaultingModuleName, result.ApplicationPath,
            dump.Modules.GroupBy(module => module.BaseAddress).ToDictionary(group => group.Key, group => group.First()));
        Complete(result, stopwatch.Elapsed);
        return result;
    }

    // ------------------------------------------------------------------ kernel dump (D6)

    /// <summary>
    /// Kernel dump analysis: the DUMP_HEADER64 gives the bugcheck and its four parameters. A
    /// small (triage) dump also carries the loaded-driver list, so the faulting address can be
    /// attributed to a driver without symbols. Other dump kinds are reported as header-only
    /// instead of pretending a driver was identified.
    /// </summary>
    public CrashAnalysisResult AnalyzeKernelDump(string path)
    {
        var stopwatch = Stopwatch.StartNew();
        KernelDumpData dump = KernelDumpReader.Read(path);

        if (!dump.IsValid || dump.BugCheckCode is null)
        {
            return Fail(path, "The kernel dump could not be parsed: " +
                              (dump.Error ?? "unknown format error"));
        }

        var result = new CrashAnalysisResult
        {
            Success = true,
            InputPath = path,
            Source = CrashSourceKind.KernelDump,
            EventType = "KernelDump",
            ApplicationName = "Windows kernel",
            ExceptionCode = dump.BugCheckCode,
            ProcessArchitecture = dump.ProcessArchitecture,
            DumpKindText = dump.DumpKindText,
            KernelModuleCount = dump.Modules.Count,
            KernelReaderNote = dump.TriageLayoutError ?? string.Empty,
            KernelBuildText = "build " + dump.BuildNumber.ToString(CultureInfo.InvariantCulture) +
                              "  ·  " + dump.NumberProcessors.ToString(CultureInfo.InvariantCulture) + " processor(s)"
        };

        foreach (ulong parameter in dump.BugCheckParameters)
        {
            result.BugCheckParameters.Add("0x" + parameter.ToString("X", CultureInfo.InvariantCulture));
        }

        BugCheckInfo? info = BugCheckKnowledgeBase.Resolve(dump.BugCheckCode.Value);

        // Only a code whose documented parameter is an instruction address is attributed.
        if (info?.FaultingParameterIndex is int index && index is >= 0 and < 4)
        {
            ulong address = dump.BugCheckParameters[index];
            result.ExceptionAddress = address;

            KernelDumpModule? faulting = KernelDumpReader.FindModule(dump.Modules, address);
            if (faulting is not null)
            {
                result.FaultingModuleName = faulting.Name;
                result.FaultingModuleBase = faulting.BaseAddress;
                result.FaultingModuleOffset = address - faulting.BaseAddress;
                result.FaultingModulePath = ResolveDriverPath(faulting.Name, dump.ProcessArchitecture);
            }
        }

        PopulateKernelModules(result, dump);

        foreach (KernelStackHit hit in dump.StackHits)
        {
            result.StackHits.Add(hit);
        }

        Complete(result, stopwatch.Elapsed);
        return result;
    }

    /// <summary>
    /// Maps the recorded driver list onto <see cref="CrashModuleInfo"/> rows. The driver file is
    /// resolved under System32\drivers (then System32) and its PE header is validated on disk, so
    /// a driver that was removed or replaced after the crash is visible.
    /// </summary>
    private static void PopulateKernelModules(CrashAnalysisResult result, KernelDumpData dump)
    {
        const int maxReported = 160;
        int reported = 0;

        foreach (KernelDumpModule module in dump.Modules
                     .OrderByDescending(m => string.Equals(
                         m.Name,
                         result.FaultingModuleName,
                         StringComparison.OrdinalIgnoreCase)))
        {
            if (reported++ >= maxReported)
            {
                break;
            }

            string driverPath = ResolveDriverPath(module.Name, dump.ProcessArchitecture);

            bool exists = false;
            long? fileSize = null;

            if (!string.IsNullOrWhiteSpace(driverPath))
            {
                try
                {
                    var file = new FileInfo(driverPath);
                    exists = file.Exists;
                    if (exists)
                    {
                        fileSize = file.Length;
                    }
                }
                catch
                {
                    exists = false;
                }
            }

            PeArchitecture architecture = PeArchitecture.Unknown;
            bool isValid = false;
            string? imageError = null;

            if (exists && fileSize > 0)
            {
                architecture = PeBinaryParser.ReadArchitecture(driverPath);
                isValid = architecture != PeArchitecture.Unknown;
                imageError = isValid ? null : "The PE header could not be read.";
            }
            else if (exists && fileSize == 0)
            {
                imageError = "The file is 0 bytes.";
            }

            bool isFaultingDriver = result.FaultingModuleBase is ulong recordedBase && module.BaseAddress == recordedBase;
            PeImageInfo? diskImage = isFaultingDriver && exists ? PeBinaryParser.Parse(driverPath) : null;
            bool diskIdentityVerified = diskImage is { IsValid: true } && module.TimeDateStamp != 0 &&
                diskImage.TimeDateStamp == module.TimeDateStamp && diskImage.SizeOfImage == module.SizeOfImage;
            result.Modules.Add(new CrashModuleInfo
            {
                Name = module.Name,
                Path = driverPath,
                BaseAddress = module.BaseAddress,
                SizeOfImage = module.SizeOfImage,
                IsFaulting = isFaultingDriver,
                IsDiskIdentityVerified = diskIdentityVerified,
                RecordedTimeDateStamp = module.TimeDateStamp,
                CurrentTimeDateStamp = diskImage?.TimeDateStamp ?? 0,
                CurrentSizeOfImage = diskImage?.SizeOfImage ?? 0,
                Architecture = architecture,
                FileExists = exists,
                FileSizeBytes = fileSize,
                IsValidImage = isValid,
                ImageError = imageError,
                IsSystemModule = true
            });
        }
    }

    /// <summary>
    /// Resolves a driver image the way Windows keeps it: System32\drivers first, then the
    /// architecture-matched system folder. Returns an empty string when it is not on disk.
    /// </summary>
    public static string ResolveDriverPath(string driverName, PeArchitecture architecture)
    {
        if (string.IsNullOrWhiteSpace(driverName))
        {
            return string.Empty;
        }

        try
        {
            string fileName = Path.GetFileName(driverName.Trim());
            string systemDirectory = architecture == PeArchitecture.X86
                ? Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)
                : Environment.SystemDirectory;

            if (string.IsNullOrWhiteSpace(systemDirectory))
            {
                return string.Empty;
            }

            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

            var candidates = new List<string>
            {
                Path.Combine(systemDirectory, "drivers", fileName)
            };

            if (!string.IsNullOrWhiteSpace(windows) &&
                !string.Equals(windows, systemDirectory, StringComparison.OrdinalIgnoreCase))
            {
                candidates.Add(Path.Combine(windows, "System32", "drivers", fileName));
            }

            candidates.Add(Path.Combine(systemDirectory, fileName));

            foreach (string candidate in candidates)
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }
        catch
        {
            // A malformed driver name must not abort the analysis.
        }

        return string.Empty;
    }

    // ------------------------------------------------------------------ live monitor

    public async Task<CrashAnalysisResult> AnalyzeLiveAsync(string executablePath, CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();
        LaunchMonitorResult launch = await _monitor
            .LaunchAsync(executablePath, TimeSpan.FromSeconds(10), cancellationToken)
            .ConfigureAwait(false);

        if (!launch.Started || launch.Error is not null)
        {
            return Fail(executablePath, launch.Error ?? "Windows did not start the process.");
        }

        var result = new CrashAnalysisResult
        {
            Success = true,
            InputPath = executablePath,
            Source = CrashSourceKind.LiveMonitor,
            EventType = "LaunchMonitor",
            RawExitCode = launch.ExitCode is int raw ? unchecked((uint)raw) : null,
            StillRunning = launch.StillRunning,
            ApplicationName = Path.GetFileName(executablePath),
            ApplicationPath = executablePath,
            ProcessArchitecture = PeBinaryParser.ReadArchitecture(executablePath),
            EventTimeUtc = DateTime.UtcNow,
            ExceptionCode = launch.NtStatusCode,
            Headline = launch.Headline,
            Diagnosis = launch.Diagnosis,
            Suggestion = launch.Suggestion,
            Severity = launch.Severity
        };

        var modulePaths = launch.LoadedModules
            .Select(module => (Path.GetFileName(module), module, 0UL, 0u))
            .ToList();

        PopulateModules(result, modulePaths, string.Empty, executablePath);

        if (launch.StillRunning || launch.NtStatusCode is null or 0)
        {
            result.Severity = "Info";
            result.Headline = launch.StillRunning
                ? "Process is still running"
                : launch.ExitCode == 0 ? "Exited successfully" : "Process exited";
            result.Diagnosis = launch.StillRunning
                ? "No crash was captured inside the 10 second monitoring window."
                : "The process exited with raw code " + launch.ExitCode + "; no exception event was observed.";
            result.Suggestion = "CrashFix only records crashes. If the application fails later, analyze the generated .dmp or Report.wer file.";
            result.Recommendations.Add("Nothing to fix: the launch produced no crash signature.");
            result.Duration = stopwatch.Elapsed;
            return result;
        }

        Complete(result, stopwatch.Elapsed);
        return result;
    }

    // ------------------------------------------------------------------ shared analysis

    /// <summary>
    /// Builds <see cref="CrashModuleInfo"/> rows, PE-validates the faulting module and a bounded
    /// set of application-folder modules, then classifies the crash.
    /// </summary>
    private static void PopulateModules(
        CrashAnalysisResult result,
        List<(string Name, string Path, ulong Base, uint Size)> modules,
        string faultingModuleName,
        string applicationPath,
        IReadOnlyDictionary<ulong, MiniDumpModule>? timestamps = null,
        ISet<string>? recordedPaths = null)
    {
        string applicationDirectory = string.Empty;
        try
        {
            applicationDirectory = string.IsNullOrWhiteSpace(applicationPath)
                ? string.Empty
                : Path.GetDirectoryName(applicationPath) ?? string.Empty;
        }
        catch
        {
            applicationDirectory = string.Empty;
        }

        int localParses = 0;

        // WER truncates its LoadedModule block and the faulting module is appended after that
        // list, so a plain Take() could drop the only module that explains the crash. Rank the
        // faulting module first (stable order for everything else) before applying the cap.
        List<(string Name, string Path, ulong Base, uint Size)> ordered = modules
            .OrderByDescending(module =>
                !string.IsNullOrWhiteSpace(faultingModuleName) &&
                string.Equals(module.Name, faultingModuleName, StringComparison.OrdinalIgnoreCase))
            .Take(MaxReportedModules)
            .ToList();

        foreach (var module in ordered)
        {
            bool isFaulting = result.Source == CrashSourceKind.MiniDump
                ? result.FaultingModuleBase is ulong faultBase && module.Base == faultBase &&
                  string.Equals(module.Path, result.FaultingModulePath, StringComparison.OrdinalIgnoreCase)
                : !string.IsNullOrWhiteSpace(faultingModuleName) &&
                  string.Equals(module.Name, faultingModuleName, StringComparison.OrdinalIgnoreCase) &&
                  modules.Count(candidate => string.Equals(candidate.Name, faultingModuleName, StringComparison.OrdinalIgnoreCase)) == 1;

            CrashModuleInfo info = InspectModule(
                module.Name,
                module.Path,
                module.Base,
                module.Size,
                ref localParses,
                applicationDirectory,
                result.ProcessArchitecture);

            MiniDumpModule? recorded = timestamps?.GetValueOrDefault(module.Base);
            uint recordedStamp = recorded?.TimeDateStamp ?? 0;
            string recordedVersion = recorded?.FileVersion ?? (isFaulting ? result.FaultingModuleVersion : string.Empty);
            bool matchedIdentity = result.Source == CrashSourceKind.MiniDump && recordedStamp != 0 &&
                info.IsValidImage && info.CurrentTimeDateStamp == recordedStamp && info.CurrentSizeOfImage == module.Size &&
                (string.IsNullOrWhiteSpace(recordedVersion) || string.Equals(recordedVersion, info.CurrentVersion, StringComparison.Ordinal));
            if (result.Source == CrashSourceKind.WerReport && isFaulting && recordedPaths?.Contains(module.Path) == true &&
                result.FaultingModuleTimeDateStamp is uint werStamp && werStamp != 0 && info.IsValidImage &&
                info.CurrentTimeDateStamp == werStamp && !string.IsNullOrWhiteSpace(recordedVersion))
            {
                recordedStamp = werStamp;
                matchedIdentity = string.Equals(recordedVersion, info.CurrentVersion, StringComparison.Ordinal);
            }
            // WER often records no module timestamp/size. A basename or current file alone is not identity proof.
            if (isFaulting && result.Source == CrashSourceKind.WerReport) result.FaultingModulePath = module.Path;
            result.Modules.Add(new CrashModuleInfo
            {
                RecordedVersion = recordedVersion,
                CurrentVersion = info.CurrentVersion,
                IsDiskIdentityVerified = matchedIdentity,
                RecordedTimeDateStamp = recordedStamp,
                CurrentTimeDateStamp = info.CurrentTimeDateStamp,
                CurrentSizeOfImage = info.CurrentSizeOfImage,
                Name = isFaulting && string.IsNullOrWhiteSpace(info.Name) ? faultingModuleName : info.Name,
                Path = info.Path,
                BaseAddress = info.BaseAddress,
                SizeOfImage = info.SizeOfImage,
                IsFaulting = isFaulting,
                Architecture = info.Architecture,
                FileExists = info.FileExists,
                FileSizeBytes = info.FileSizeBytes,
                IsValidImage = info.IsValidImage,
                ImageError = info.ImageError,
                IsManaged = info.IsManaged,
                IsSystemModule = info.IsSystemModule,
                IsLocalOverlay = info.IsLocalOverlay,
                ShadowedSystemPath = info.ShadowedSystemPath
            });
        }
    }

    private static CrashModuleInfo InspectModule(
        string name,
        string path,
        ulong baseAddress,
        uint sizeOfImage,
        ref int localParses,
        string applicationDirectory,
        PeArchitecture expectedArchitecture)
    {
        bool fileExists = false;
        long? fileSize = null;

        if (!string.IsNullOrWhiteSpace(path))
        {
            try
            {
                var file = new FileInfo(path);
                fileExists = file.Exists;
                if (fileExists)
                {
                    fileSize = file.Length;
                }
            }
            catch
            {
                fileExists = false;
            }
        }

        bool isSystemModule = IsSystemPath(path);
        bool isLocalOverlay = false;

        if (!string.IsNullOrWhiteSpace(path) && fileExists && !isSystemModule &&
            !string.IsNullOrWhiteSpace(applicationDirectory))
        {
            try
            {
                string directory = Path.GetDirectoryName(path) ?? string.Empty;
                isLocalOverlay = string.Equals(
                    directory.TrimEnd(Path.DirectorySeparatorChar),
                    applicationDirectory.TrimEnd(Path.DirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                isLocalOverlay = false;
            }
        }

        PeArchitecture architecture = PeArchitecture.Unknown;
        bool isValid = false;
        string? imageError = null;
        bool isManaged = false;
        uint currentStamp = 0, currentImageSize = 0;
        string currentVersion = string.Empty;

        if (!fileExists || string.IsNullOrWhiteSpace(path))
        {
            // Nothing to inspect: the finding is driven by the missing file itself.
        }
        else if (fileSize == 0)
        {
            isValid = false;
            imageError = "The file is 0 bytes.";
        }
        else if ((isLocalOverlay || isSystemModule) && localParses < MaxLocalModuleParses)
        {
            // Full parse (imports + exports) is reserved for the modules that can actually
            // explain the crash: the faulting/system module and application-folder overlays.
            localParses++;
            PeImageInfo image = PeBinaryParser.Parse(path);
            architecture = image.Architecture;
            isValid = image.IsValid;
            imageError = image.Error;
            isManaged = image.IsManaged;
            try
            {
                var version = FileVersionInfo.GetVersionInfo(path);
                currentVersion = $"{version.FileMajorPart}.{version.FileMinorPart}.{version.FileBuildPart}.{version.FilePrivatePart}";
            }
            catch { }
            currentStamp = image.TimeDateStamp;
            currentImageSize = image.SizeOfImage;

            if (image.FileSize > 0)
            {
                fileSize ??= image.FileSize;
            }
        }
        else
        {
            // Cheap header-only probe for every other module in the crash record.
            architecture = PeBinaryParser.ReadArchitecture(path);
            isValid = architecture != PeArchitecture.Unknown;
            imageError = isValid ? null : "The PE header could not be read.";
        }

        string? shadowedSystemPath = null;
        if (isLocalOverlay && !string.IsNullOrWhiteSpace(name))
        {
            string candidate = ResolveModulePath(name, string.Empty, expectedArchitecture);
            if (!string.IsNullOrEmpty(candidate) &&
                !string.Equals(candidate, path, StringComparison.OrdinalIgnoreCase))
            {
                shadowedSystemPath = candidate;
            }
        }

        return new CrashModuleInfo
        {
            CurrentVersion = currentVersion,
            CurrentTimeDateStamp = currentStamp,
            CurrentSizeOfImage = currentImageSize,
            Name = string.IsNullOrWhiteSpace(name) ? Path.GetFileName(path) : name,
            Path = path,
            BaseAddress = baseAddress,
            SizeOfImage = sizeOfImage,
            Architecture = architecture,
            FileExists = fileExists,
            FileSizeBytes = fileSize,
            IsValidImage = isValid,
            ImageError = imageError,
            IsManaged = isManaged,
            IsSystemModule = isSystemModule,
            IsLocalOverlay = isLocalOverlay,
            ShadowedSystemPath = shadowedSystemPath
        };
    }

    /// <summary>Applies the status-code knowledge base and derives findings/recommendations.</summary>
    private static void Complete(CrashAnalysisResult result, TimeSpan duration)
    {
        result.Duration = duration;
        if (result.IsPartial)
            AddFinding(result, new CrashFinding { Code = "PartialDumpEvidence", Severity = "Warning",
                Title = "Dump analysis is partial", Detail = string.Join("; ", result.EvidenceWarnings) });

        if (result.Source == CrashSourceKind.KernelDump)
        {
            BugCheckInfo? bugCheck = result.ExceptionCode is null
                ? null
                : BugCheckKnowledgeBase.Resolve(result.ExceptionCode.Value);

            result.ExceptionName = bugCheck?.Name ?? "Unrecognized bugcheck code";
            result.Category = "Kernel";
            result.Headline = bugCheck?.Headline ?? "Kernel bug check recorded";
            result.Diagnosis = bugCheck?.Diagnosis ??
                               "The kernel stopped with a bugcheck code that CoreFixKit does not describe. " +
                               "The four parameters are reported verbatim.";
            result.Suggestion = bugCheck?.Suggestion ??
                                "Look the bugcheck code and its parameters up in Microsoft's bug check reference.";
            result.Severity = bugCheck?.Severity ?? "Error";

            BuildFindings(result, null);
            BuildRecommendations(result);
            return;
        }

        CrashCodeInfo? info = result.ExceptionCode is null
            ? null
            : CrashCodeKnowledgeBase.Resolve(result.ExceptionCode.Value);

        result.ExceptionName = info?.Name ?? (result.ExceptionCode is null ? string.Empty : "Unrecognized status code");
        result.Category = info?.Category ?? "Unknown";
        result.Headline = info?.Headline ?? "Crash recorded";
        result.Diagnosis = info?.Diagnosis ?? "The crash record does not carry a status code that CoreFixKit can decode.";
        result.Suggestion = info?.Suggestion ?? "Inspect the application's own logs and the faulting module noted above.";
        result.Severity = info?.Severity ?? "Warning";

        if (result.Source == CrashSourceKind.LiveMonitor && info is not null)
        {
            // The live monitor already produced a tailored diagnosis; keep it and only take
            // the severity/category classification from the knowledge base.
            result.Severity = info.Severity;
            result.Category = info.Category;
        }

        if (result.Source != CrashSourceKind.LiveMonitor) BuildFindings(result, info);
        BuildRecommendations(result);
        if (result.IsPartial) result.Headline = "Partial evidence: " + result.Headline;
        if (result.Source == CrashSourceKind.LiveMonitor)
        {
            result.Headline = "Process exit status observed: " + result.ExceptionCodeText;
            result.Diagnosis = "The exit code matches a known failure status. It does not establish an observed exception. " + result.Diagnosis;
        }
    }

    private static void BuildFindings(CrashAnalysisResult result, CrashCodeInfo? info)
    {
        if (result.Source == CrashSourceKind.KernelDump)
        {
            BuildKernelFindings(result);
            return;
        }

        CrashModuleInfo? faulting = result.Modules.FirstOrDefault(m => m.IsFaulting);

        if (faulting is not null)
        {
            string subject = faulting.Name;
            string location = string.IsNullOrWhiteSpace(faulting.Path) ? "(path unknown)" : faulting.Path;

            if (!faulting.IsDiskIdentityVerified)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "HistoricalModuleIdentityUnverified", Severity = "Warning",
                    Title = "The recorded module and current file could not be matched", Subject = subject,
                    Detail = "Recorded fault: " + subject + ". " + faulting.DiskIdentityText + " " + faulting.EvidenceText,
                    Remediation = "Use a matching archived binary or symbols before attributing this crash to today's file."
                });
            }
            else if (!faulting.FileExists)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "FaultingModuleMissing",
                    Severity = "Error",
                    Title = "The faulting module is no longer on disk",
                    Subject = subject,
                    Runtime = RuntimeKnowledgeBase.Resolve(subject, result.ProcessArchitecture),
                    Architecture = result.ProcessArchitecture,
                    Detail = subject + " was mapped into the crashing process at " + location +
                             ", but that file no longer exists. A cleanup tool, antivirus quarantine " +
                             "or an interrupted patch has removed it.",
                    Remediation = BuildRemediation(subject, result.ProcessArchitecture) ??
                                  "Verify the application files or reinstall the component that owns this module."
                });
            }
            else if (faulting.FileSizeBytes == 0 || !faulting.IsValidImage)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "FaultingModuleCorrupt",
                    Severity = "Error",
                    Title = "The faulting module is not a valid PE image",
                    Subject = subject,
                    Runtime = RuntimeKnowledgeBase.Resolve(subject, result.ProcessArchitecture),
                    Architecture = result.ProcessArchitecture,
                    Detail = subject + " at " + location + " is " +
                             (faulting.FileSizeBytes == 0 ? "0 bytes" : "unreadable as a PE image") +
                             (string.IsNullOrWhiteSpace(faulting.ImageError) ? "." : " (" + faulting.ImageError + ").") +
                             " Windows cannot map a valid image from a damaged file, which matches " +
                             result.ExceptionCodeText + ".",
                    Remediation = BuildRemediation(subject, result.ProcessArchitecture) ??
                                  "Reinstall the component that owns this module, then re-check the crash."
                });
            }
            else if (faulting.Architecture != PeArchitecture.Unknown &&
                     result.ProcessArchitecture != PeArchitecture.Unknown &&
                     faulting.Architecture != result.ProcessArchitecture)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "FaultingModuleArchitectureMismatch",
                    Severity = "Error",
                    Title = "The faulting module has the wrong architecture",
                    Subject = subject,
                    Runtime = RuntimeKnowledgeBase.Resolve(subject, result.ProcessArchitecture),
                    Architecture = result.ProcessArchitecture,
                    Detail = subject + " is " + faulting.ArchitectureText + " but the process is " +
                             result.ProcessArchitectureText + ". This is the classic 0xc000007b signature.",
                    Remediation = "Replace the " + faulting.ArchitectureText + " copy with the " +
                                  result.ProcessArchitectureText + " build of the same DLL, then re-run the CoreFixLib dependency audit."
                });
            }

            if (faulting.IsDiskIdentityVerified && faulting.IsLocalOverlay && !string.IsNullOrWhiteSpace(faulting.ShadowedSystemPath))
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "DllShadowing",
                    Severity = "Warning",
                    Title = "The application folder shadows a system DLL",
                    Subject = subject,
                    Detail = subject + " was loaded from the application folder (" + location +
                             "), so Windows never reached the system copy at " +
                             faulting.ShadowedSystemPath + ". A local copy always wins over System32/SysWOW64 unless it is a KnownDLL.",
                    Remediation = "Quarantine the local copy from CoreFixLib and let Windows load the system DLL, then reproduce the crash."
                });
            }

            if (faulting.IsDiskIdentityVerified && faulting.IsSystemModule && faulting.FileExists && faulting.IsValidImage)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "SystemModuleFault",
                    Severity = "Warning",
                    Title = "A protected system module faulted",
                    Subject = subject,
                    Detail = subject + " was loaded from the Windows system folder. A crash inside a " +
                             "system module is normally caused by a driver, an injected overlay/anti-cheat " +
                             "component, unstable memory/overclock or a corrupted system file — not by a missing redistributable.",
                    Remediation = "Run sfc /scannow and DISM /RestoreHealth, disable GPU/overlay hooks for this game and " +
                                  "remove any overclock before testing again."
                });
            }
        }
        else if (!string.IsNullOrWhiteSpace(result.FaultingModuleName))
        {
            AddFinding(result, new CrashFinding
            {
                Code = "FaultingModulePathUnknown",
                Severity = "Info",
                Title = "Faulting module recorded without a path",
                Subject = result.FaultingModuleName,
                Detail = "The report names " + result.FaultingModuleName +
                         " but does not carry its file path, so the module could not be validated on disk.",
                Remediation = "Analyze a .dmp file for the same crash — minidumps always contain the full module list."
            });
        }

        // Every other application-folder module is a shadowing suspect in its own right.
        foreach (CrashModuleInfo module in result.Modules
                     .Where(m => !m.IsFaulting && m.IsDiskIdentityVerified && m.IsLocalOverlay)
                     .Where(m => !m.FileExists || m.FileSizeBytes == 0 || !m.IsValidImage ||
                                 (m.Architecture != PeArchitecture.Unknown &&
                                  result.ProcessArchitecture != PeArchitecture.Unknown &&
                                  m.Architecture != result.ProcessArchitecture))
                     .Take(6))
        {
            AddFinding(result, new CrashFinding
            {
                Code = "SuspectLocalModule",
                Severity = "Warning",
                Title = "Application-folder module looks damaged",
                Subject = module.Name,
                Runtime = RuntimeKnowledgeBase.Resolve(module.Name, result.ProcessArchitecture),
                Architecture = result.ProcessArchitecture,
                Detail = module.Name + " (" + module.Path + ") " +
                         (!module.FileExists
                             ? "is missing."
                             : module.FileSizeBytes == 0
                                 ? "is a 0-byte file."
                                 : !module.IsValidImage
                                     ? "is not a readable PE image."
                                     : "is " + module.ArchitectureText + " inside a " + result.ProcessArchitectureText + " process.") +
                         " It did not fault directly, but a damaged local DLL corrupts the loader state around it.",
                Remediation = "Audit the folder in CoreFixLib and quarantine the damaged copy."
            });
        }

        if (info is not null && info.Category == "Loader")
        {
            AddFinding(result, new CrashFinding
            {
                Code = "LoaderFailure",
                Severity = "Error",
                Title = "The failure happened before the application started",
                Detail = info.Name + " is produced by the Windows loader while resolving imports, not by the " +
                         "application's own code. The root cause is a missing, mismatched or corrupt DLL.",
                Remediation = "Run the CoreFixLib dependency audit on " +
                              (string.IsNullOrWhiteSpace(result.ApplicationPath) ? "the executable" : result.ApplicationPath) +
                              " and repair the reported dependency."
            });
        }

        if (info is not null && info.Code == 0xE0434352)
        {
            // Managed crash: point at the .NET runtime, not at an arbitrary native DLL.
            AddFinding(result, new CrashFinding
            {
                Code = "ManagedException",
                Severity = "Error",
                Title = "Unhandled managed exception",
                Detail = "The CLR aborted the process. The exception type is stored in the application's own logs; " +
                         "CoreFixKit only sees the CLR termination code.",
                Remediation = "Install the .NET Desktop Runtime version the application targets and capture the application log for the exception type."
            });
        }

        if (info is not null && info.Code == 0xC0000005)
        {
            string access = string.IsNullOrWhiteSpace(result.AccessType)
                ? "invalid memory"
                : result.AccessType + " access";

            AddFinding(result, new CrashFinding
            {
                Code = "AccessViolation",
                Severity = "Error",
                Title = "Invalid " + access,
                Detail = "The process touched memory it does not own" +
                         (string.IsNullOrWhiteSpace(result.FaultingModuleName)
                             ? "."
                             : " inside " + result.FaultingModuleName + " (" + result.ModuleOffsetText + ").") +
                         " Typical causes are a corrupt asset/shader cache, an unstable GPU driver, " +
                         "overclocked memory or an injected overlay.",
                Remediation = "Delete the game's shader/config cache, disable overlays and overclocking, " +
                              "then retest before replacing any DLL."
            });
        }

        if (result.Findings.Count == 0)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "NoActionableFinding",
                Severity = "Info",
                Title = "No defective module was found",
                Detail = "Every module that could be validated is present and readable, and no architecture " +
                         "mismatch or shadowing was detected. The remaining causes are runtime state: " +
                         "configuration, drivers, anti-cheat or hardware stability.",
                Remediation = "Reproduce the crash with a .dmp capture enabled, then compare the faulting offset across runs."
            });
        }
    }

    /// <summary>
    /// Kernel-dump findings. Unlike an application crash there is no redistributable to install:
    /// the actionable evidence is the bugcheck parameter that points at an instruction, the
    /// driver that owns it, and whether the dump even carried a driver list.
    /// </summary>
    private static void BuildKernelFindings(CrashAnalysisResult result)
    {
        BugCheckInfo? info = result.ExceptionCode is null
            ? null
            : BugCheckKnowledgeBase.Resolve(result.ExceptionCode.Value);

        CrashModuleInfo? faulting = result.Modules.FirstOrDefault(m => m.IsFaulting);

        if (info is null)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "KernelBugCheckUnknown",
                Severity = "Info",
                Title = "Bugcheck code is not in CoreFixKit's table",
                Detail = result.ExceptionCodeText +
                         " is not described in the bundled bugcheck knowledge base. The four parameters are " +
                         "reported verbatim so they can be matched against Microsoft's reference.",
                Remediation = "Search the code and parameters in Microsoft's bug check reference, then check the driver " +
                              "or hardware they identify."
            });
        }
        else if (info.FaultingParameterIndex is null)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "KernelNoFaultAddress",
                Severity = "Info",
                Title = "This bugcheck carries no faulting instruction address",
                Subject = info.Name,
                Detail = info.Name + " records state (power request, process, error record or watchdog context) instead of an " +
                         "instruction address, so no driver can be attributed from the dump header alone. Reporting one would be a guess.",
                Remediation = "Follow the bugcheck-specific guidance, and enable Driver Verifier plus a small memory dump to " +
                              "capture the next occurrence with a full driver list."
            });
        }

        if (faulting is not null)
        {
            string location = string.IsNullOrWhiteSpace(faulting.Path) ? "(file not found on disk)" : faulting.Path;
            string address = result.ExceptionAddress is null ? "the faulting address" : "0x" + result.ExceptionAddress.Value.ToString("X");
            string stack = result.StackHits.Count == 0
                ? string.Empty
                : " The kernel stack also points into: " +
                  string.Join(", ", result.StackHits.Take(6).Select(hit => hit.Text)) + ".";

            if (!faulting.IsDiskIdentityVerified)
            {
                AddFinding(result, new CrashFinding { Code = "KernelDiskIdentityUnverified", Severity = "Warning",
                    Title = "Recorded driver range; current disk identity unverified", Subject = faulting.Name,
                    Detail = faulting.Name + " contained " + address + " in the dump. Today's file was not matched to its recorded identity." });
            }
            else if (!faulting.FileExists)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "FaultingDriverMissing",
                    Severity = "Error",
                    Title = "The faulting driver is no longer on disk",
                    Subject = faulting.Name,
                    Detail = faulting.Name + " owned " + address + " at crash time, but no copy exists at " + location +
                             ". The driver was removed, rolled back or renamed after the crash. " + stack,
                    Remediation = "Reinstall the component that ships " + faulting.Name + ", or roll back the driver update that removed it."
                });
            }
            else if (faulting.FileSizeBytes == 0 || !faulting.IsValidImage)
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "FaultingDriverCorrupt",
                    Severity = "Error",
                    Title = "The faulting driver image is damaged",
                    Subject = faulting.Name,
                    Detail = faulting.Name + " at " + location + " is " +
                             (faulting.FileSizeBytes == 0 ? "0 bytes" : "not a readable PE image") +
                             (string.IsNullOrWhiteSpace(faulting.ImageError) ? "." : " (" + faulting.ImageError + ").") +
                             " A damaged driver image loaded in kernel mode can trigger the bugcheck directly.",
                    Remediation = "Reinstall the driver package, run sfc /scannow and DISM /RestoreHealth, then retest."
                });
            }
            else
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "FaultingDriver",
                    Severity = "Error",
                    Title = "Faulting driver: " + faulting.Name,
                    Subject = faulting.Name,
                    Detail = "The faulting address " + address + " falls inside " + faulting.Name +
                             (result.FaultingModuleOffset is null
                                 ? string.Empty
                                 : " at +0x" + result.FaultingModuleOffset.Value.ToString("X")) +
                             " (base 0x" + (result.FaultingModuleBase ?? 0).ToString("X") + "). The file on disk is a valid " +
                             faulting.ArchitectureText + " PE image matching the recorded metadata. The instruction address identifies the executing code; " +
                             "symbols and stack evidence are needed to establish the underlying cause." + stack,
                    Remediation = "Update or roll back " + faulting.Name + ". If it is a Microsoft driver, run sfc /scannow, " +
                                  "DISM /RestoreHealth and Windows Memory Diagnostic; if it is a third-party driver, install the " +
                                  "vendor's current release and enable Driver Verifier to confirm it."
                });
            }
        }
        else if (info?.FaultingParameterIndex is not null)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "KernelFaultAddressUnmapped",
                Severity = "Warning",
                Title = "No loaded driver owns the faulting address",
                Detail = "The faulting instruction address is not inside any driver recorded in this dump. That happens " +
                         "when the code was already unloaded, ran from pool, or the recorded driver list is incomplete.",
                Remediation = "Enable Driver Verifier and small memory dumps, reproduce the crash, and check the storage and " +
                              "memory health before replacing drivers."
            });
        }

        if (result.KernelModuleCount == 0)
        {
            if (!string.IsNullOrWhiteSpace(result.KernelReaderNote))
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "KernelDriverListUnreadable",
                    Severity = "Warning",
                    Title = "The dump driver list could not be read",
                    Detail = result.KernelReaderNote +
                             " The bugcheck code and its parameters were still read from the dump header, but driver attribution " +
                             "is withheld rather than guessed.",
                    Remediation = "Analyze the dump with WinDbg (!analyze -v) for a symbol-resolved stack, and configure small " +
                                  "memory dumps so future crashes carry a readable driver list."
                });
            }
            else
            {
                AddFinding(result, new CrashFinding
                {
                    Code = "KernelDriverListUnavailable",
                    Severity = "Info",
                    Title = "This dump does not carry a driver list",
                    Detail = "This is a " + (string.IsNullOrWhiteSpace(result.DumpKindText) ? "kernel memory dump" : result.DumpKindText) +
                             ". The bugcheck and its parameters are read from the dump header, but the loaded-driver list is only " +
                             "stored in a small memory dump (triage), so no driver can be named from this file.",
                    Remediation = "Set 'Small memory dump' in System Properties > Advanced > Startup and Recovery so the next " +
                                  "bugcheck writes a dump CoreFixKit can attribute to a driver."
                });
            }
        }

        if (result.ExceptionCode == 0x00000124)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "WheaHardwareError",
                Severity = "Error",
                Title = "Hardware reported an uncorrectable error",
                Detail = "WHEA_UNCORRECTABLE_ERROR is not a software fault: the processor, memory controller, cache or a PCIe " +
                         "device reported an error it could not correct. Overclocking and unstable power delivery are the most " +
                         "common causes on a machine that was previously stable.",
                Remediation = "Load BIOS/UEFI defaults, disable XMP/EXPO and overclocking, run Windows Memory Diagnostic and a " +
                              "CPU/GPU stress test, and review WHEA-Logger events for the failing component."
            });
        }

        if (result.ExceptionCode == 0x0000009F)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "PowerTransitionBlocked",
                Severity = "Warning",
                Title = "A device blocked a power transition",
                Detail = "The parameters point at the power request and the device object that did not complete the transition " +
                         "in time. The blocked device is identified by the driver that owns that object.",
                Remediation = "Update chipset, network, storage and GPU drivers, disable fast startup, and run powercfg /energy " +
                              "to see which device reports a power-state problem."
            });
        }

        if (result.Findings.Count == 0)
        {
            AddFinding(result, new CrashFinding
            {
                Code = "KernelNoActionableFinding",
                Severity = "Info",
                Title = "No defective driver was identified",
                Detail = "The dump was parsed successfully and no driver image on disk is missing, damaged or " +
                         "architecture-incompatible. The bugcheck-specific guidance above remains the next step.",
                Remediation = "Enable Driver Verifier and small memory dumps to catch the next occurrence with full attribution."
            });
        }
    }

    private static void BuildRecommendations(CrashAnalysisResult result)
    {
        void Add(string? text)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return;
            }

            string value = text.Trim();
            if (!result.Recommendations.Contains(value, StringComparer.OrdinalIgnoreCase))
            {
                result.Recommendations.Add(value);
            }
        }

        foreach (CrashFinding finding in result.Findings.OrderByDescending(f => f.Severity == "Error"))
        {
            Add(finding.Remediation);
        }

        bool alreadyRecommendsAudit = result.Recommendations.Any(recommendation =>
            recommendation.Contains("CoreFixLib dependency audit", StringComparison.OrdinalIgnoreCase));

        if (!alreadyRecommendsAudit &&
            !string.IsNullOrWhiteSpace(result.ApplicationPath) &&
            File.Exists(result.ApplicationPath))
        {
            Add("Run the CoreFixLib dependency audit on " + result.ApplicationPath +
                " to confirm every imported DLL resolves to the expected architecture.");
        }

        if (result.Source == CrashSourceKind.WerReport)
        {
            Add("Enable local dump collection (HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps) " +
                "to capture a .dmp for the next occurrence and get exact module offsets.");
        }

        if (result.Source == CrashSourceKind.KernelDump)
        {
            if (result.KernelModuleCount == 0)
            {
                Add("Configure System Properties > Advanced > Startup and Recovery to write a small memory dump " +
                    "(C:\\Windows\\Minidump) so the next bugcheck includes the loaded-driver list.");
            }

            Add("Reproduce the bugcheck with Driver Verifier enabled for third-party drivers; the verifier names the " +
                "driver that violates its contract instead of leaving only a stop code.");

            if (result.ExceptionCode == 0x00000124)
            {
                Add("Reset BIOS/UEFI to defaults, disable XMP/EXPO and overclocking, then run Windows Memory Diagnostic " +
                    "and review WHEA-Logger events before replacing any hardware.");
            }
        }
    }

    private static void AddFinding(CrashAnalysisResult result, CrashFinding finding)
    {
        if (result.Findings.Any(existing =>
                string.Equals(existing.Code, finding.Code, StringComparison.Ordinal) &&
                string.Equals(existing.Subject, finding.Subject, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        result.Findings.Add(finding);
    }

    private static string? BuildRemediation(string moduleName, PeArchitecture architecture)
    {
        RuntimePackage? package = RuntimeKnowledgeBase.Resolve(moduleName, architecture);
        if (package is null)
        {
            return null;
        }

        if (package.IsQuarantineAdvisory)
        {
            return moduleName + " is a game-bundled Steam library. Restore it from Windows Security " +
                   "Protection History or verify the game files in Steam — never download it from a DLL site.";
        }

        return "Install " + package.DisplayName(architecture) +
               (string.IsNullOrWhiteSpace(package.WingetId(architecture))
                   ? " from the official vendor page."
                   : " with winget: " + DiagnosticRunner.BuildWingetCommand(package.WingetId(architecture)));
    }

    // ------------------------------------------------------------------ helpers

    public static bool IsSystemPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(windows))
            {
                string normalizedWindows = windows.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                if (path.StartsWith(normalizedWindows, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            string systemDirectory = Environment.SystemDirectory;
            if (!string.IsNullOrWhiteSpace(systemDirectory) &&
                path.StartsWith(systemDirectory.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        catch
        {
            // Path probing must never abort an analysis.
        }

        return false;
    }

    /// <summary>Finds a module by name: application folder, then the architecture-matched system folder.</summary>
    public static string ResolveModulePath(string moduleName, string applicationPath, PeArchitecture architecture)
    {
        if (string.IsNullOrWhiteSpace(moduleName))
        {
            return string.Empty;
        }

        bool hasExtension = Path.HasExtension(moduleName);
        string fileName = moduleName.Trim();

        var candidates = new List<string>();

        try
        {
            if (!string.IsNullOrWhiteSpace(applicationPath))
            {
                string? directory = Directory.Exists(applicationPath)
                    ? applicationPath
                    : Path.GetDirectoryName(applicationPath);

                if (!string.IsNullOrWhiteSpace(directory))
                {
                    candidates.Add(Path.Combine(directory, fileName));
                    if (!hasExtension)
                    {
                        candidates.Add(Path.Combine(directory, fileName + ".dll"));
                    }
                }
            }

            string systemDirectory = architecture switch
            {
                PeArchitecture.X86 => Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
                _ => Environment.SystemDirectory
            };

            if (!string.IsNullOrWhiteSpace(systemDirectory))
            {
                candidates.Add(Path.Combine(systemDirectory, fileName));
                if (!hasExtension)
                {
                    candidates.Add(Path.Combine(systemDirectory, fileName + ".dll"));
                }
            }

            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(windows))
            {
                candidates.Add(Path.Combine(windows, fileName));
            }
        }
        catch
        {
            return string.Empty;
        }

        foreach (string candidate in candidates)
        {
            try
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch
            {
                // Invalid characters in a module name: keep probing the remaining candidates.
            }
        }

        return string.Empty;
    }

    private static PeArchitecture ResolveExecutableArchitecture(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return PeArchitecture.Unknown;
        }

        try
        {
            return File.Exists(executablePath)
                ? PeBinaryParser.ReadArchitecture(executablePath)
                : PeArchitecture.Unknown;
        }
        catch
        {
            return PeArchitecture.Unknown;
        }
    }

    private static CrashAnalysisResult Fail(string path, string error) => new()
    {
        Success = false,
        Error = error,
        InputPath = path,
        Source = CrashSourceKind.Unknown,
        Headline = "Analysis failed",
        Diagnosis = error,
        Suggestion = "Provide a Windows Error Reporting .wer report, a .dmp minidump or an .exe to monitor.",
        Severity = "Error"
    };

    /// <summary>Formats a severity badge the way the shell expects (Info / Warning / Error / Success).</summary>
    public static string SeverityText(string severity) => string.IsNullOrWhiteSpace(severity)
        ? "INFO"
        : severity.ToUpperInvariant();
}
