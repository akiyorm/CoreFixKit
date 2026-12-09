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
            return Fail(path ?? string.Empty, "No crash report, dump or executable was provided.");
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
                return Fail(fullPath, "CrashFix expects a .wer report, a .dmp minidump or an .exe to monitor, not a folder.");
            }

            if (!File.Exists(fullPath))
            {
                return Fail(fullPath, "The selected file does not exist.");
            }

            if (WerReportReader.LooksLikeWerReport(fullPath))
            {
                return await Task.Run(() => AnalyzeWerReport(fullPath), cancellationToken).ConfigureAwait(false);
            }

            if (MiniDumpReader.LooksLikeMiniDump(fullPath))
            {
                return await Task.Run(() => AnalyzeMiniDump(fullPath), cancellationToken).ConfigureAwait(false);
            }

            if (fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                return await AnalyzeLiveAsync(fullPath, cancellationToken).ConfigureAwait(false);
            }

            return Fail(fullPath, "Unsupported input. Drop a .wer report, a .dmp minidump or an .exe to monitor.");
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

        PopulateModules(result, modulePaths, faultingModuleName, applicationPath);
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

        MiniDumpModule? faulting = dump.ExceptionAddress is null
            ? null
            : dump.Modules.FirstOrDefault(m => m.BaseAddress <= dump.ExceptionAddress.Value &&
                                               m.BaseAddress + m.SizeOfImage > dump.ExceptionAddress.Value);

        if (faulting is not null)
        {
            result.FaultingModuleName = faulting.Name;
            result.FaultingModulePath = faulting.Path;
            result.FaultingModuleBase = faulting.BaseAddress;

            // Show the offset inside the image as well as the absolute address; the former is
            // what a symbol server needs.
            result.FaultingModuleOffset = dump.ExceptionAddress!.Value - faulting.BaseAddress;
        }
        else if (dump.ExceptionAddress is not null)
        {
            result.FaultingModuleOffset = dump.ExceptionAddress;
        }

        if (result.ProcessArchitecture == PeArchitecture.Unknown && faulting is not null)
        {
            result.ProcessArchitecture = PeBinaryParser.ReadArchitecture(faulting.Path);
        }

        var modulePaths = dump.Modules
            .Select(m => (m.Name, m.Path, m.BaseAddress, m.SizeOfImage))
            .ToList();

        PopulateModules(result, modulePaths, result.FaultingModuleName, result.ApplicationPath);
        Complete(result, stopwatch.Elapsed);
        return result;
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
                : "Exited successfully";
            result.Diagnosis = launch.StillRunning
                ? "No crash was captured inside the 10 second monitoring window."
                : "The process exited with code 0.";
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
        string applicationPath)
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
            bool isFaulting = !string.IsNullOrWhiteSpace(faultingModuleName) &&
                              string.Equals(module.Name, faultingModuleName, StringComparison.OrdinalIgnoreCase);

            CrashModuleInfo info = InspectModule(
                module.Name,
                module.Path,
                module.Base,
                module.Size,
                ref localParses,
                applicationDirectory,
                result.ProcessArchitecture);

            result.Modules.Add(new CrashModuleInfo
            {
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

        BuildFindings(result, info);
        BuildRecommendations(result);
    }

    private static void BuildFindings(CrashAnalysisResult result, CrashCodeInfo? info)
    {
        CrashModuleInfo? faulting = result.Modules.FirstOrDefault(m => m.IsFaulting);

        if (faulting is not null)
        {
            string subject = faulting.Name;
            string location = string.IsNullOrWhiteSpace(faulting.Path) ? "(path unknown)" : faulting.Path;

            if (!faulting.FileExists)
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

            if (faulting.IsLocalOverlay && !string.IsNullOrWhiteSpace(faulting.ShadowedSystemPath))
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

            if (faulting.IsSystemModule && faulting.FileExists && faulting.IsValidImage)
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
                     .Where(m => !m.IsFaulting && m.IsLocalOverlay)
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
