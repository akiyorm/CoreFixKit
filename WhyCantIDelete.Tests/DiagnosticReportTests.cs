using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Windows.Media;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Verifies that diagnostic exports stay a flat, primitive-only JSON contract and that the
/// suggested report file names can never contain path-invalid characters.
/// </summary>
public sealed class DiagnosticReportTests
{
    private static readonly string[] ForbiddenKeys = { "Icon", "StatusBrush", "SourceHandles" };

    [Fact]
    public void DeleteFixTextReportIsBuiltFromPopulatedModels()
    {
        ScanResult scan = BuildScanResult();

        string text = DiagnosticReportService.BuildDeleteFixTextReport(
            scan,
            scan.TargetPath,
            isAdmin: true,
            privilegeText: "SeDebugPrivilege acquired");

        Assert.Contains("COREFIXKIT · DELETEFIX", text, StringComparison.Ordinal);
        Assert.Contains("LOCK OWNERS", text, StringComparison.Ordinal);
        Assert.Contains("locker.exe", text, StringComparison.Ordinal);
        Assert.Contains("SeDebugPrivilege acquired", text, StringComparison.Ordinal);
    }

    [Fact]
    public void DeleteFixJsonReportExposesOnlyPrimitiveMembers()
    {
        ScanResult scan = BuildScanResult();

        string json = DiagnosticReportService.BuildDeleteFixJsonReport(
            scan,
            scan.TargetPath,
            isAdmin: true,
            privilegeText: "SeDebugPrivilege acquired");

        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.True(root.TryGetProperty("SchemaVersion", out _));
        Assert.True(root.TryGetProperty("Product", out JsonElement product));
        Assert.Equal("CoreFixKit", product.GetString());
        Assert.True(root.TryGetProperty("Locks", out JsonElement locks));
        Assert.Equal(JsonValueKind.Array, locks.ValueKind);
        Assert.Equal(1, locks.GetArrayLength());
        Assert.Equal(1, root.GetProperty("LockCount").GetInt32());

        AssertForbiddenKeysAbsent(root);
    }

    [Fact]
    public void CoreFixTextReportIsBuiltFromPopulatedModels()
    {
        DependencyAuditResult audit = BuildAuditResult();

        string text = DiagnosticReportService.BuildCoreFixTextReport(audit);

        Assert.Contains("COREFIXKIT · COREFIXLIB", text, StringComparison.Ordinal);
        Assert.Contains("DEPENDENCY FINDINGS", text, StringComparison.Ordinal);
        Assert.Contains("vcruntime140.dll", text, StringComparison.Ordinal);
    }

    [Fact]
    public void CoreFixJsonReportExposesOnlyPrimitiveMembers()
    {
        DependencyAuditResult audit = BuildAuditResult();

        string json = DiagnosticReportService.BuildCoreFixJsonReport(audit);

        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.True(root.TryGetProperty("SchemaVersion", out _));
        Assert.True(root.TryGetProperty("Product", out JsonElement product));
        Assert.Equal("CoreFixKit", product.GetString());
        Assert.True(root.TryGetProperty("Findings", out JsonElement findings));
        Assert.Equal(JsonValueKind.Array, findings.ValueKind);
        Assert.Equal(2, findings.GetArrayLength());
        Assert.Equal(1, root.GetProperty("CorruptCount").GetInt32());

        AssertForbiddenKeysAbsent(root);
    }

    [Fact]
    public void CoreFixReportsTagDelayLoadFindingsAndCountThem()
    {
        var audit = new DependencyAuditResult
        {
            Success = true,
            InputPath = @"C:\Apps\sample.exe",
            InputIsDirectory = false,
            TargetExecutable = @"C:\Apps\sample.exe",
            DelayLoadCount = 2,
            Duration = TimeSpan.FromMilliseconds(50)
        };

        var resolvedDelay = new DependencyFinding
        {
            DllName = "dbghelp.dll",
            Status = DependencyStatus.OkSystem,
            ExpectedArchitecture = PeArchitecture.X64,
            ResolvedPath = @"C:\Windows\System32\dbghelp.dll",
            IsDelayLoad = true
        };
        resolvedDelay.RequiredBy.Add("sample.exe");

        var missingDelay = new DependencyFinding
        {
            DllName = "missing_delay_plugin_xyz.dll",
            Status = DependencyStatus.Missing,
            ExpectedArchitecture = PeArchitecture.X64,
            IsDelayLoad = true
        };
        missingDelay.RequiredBy.Add("sample.exe");

        audit.Findings.Add(resolvedDelay);
        audit.Findings.Add(missingDelay);

        Assert.Equal(2, audit.DelayLoadCount);
        Assert.Equal(1, audit.DelayLoadProblemCount);

        string text = DiagnosticReportService.BuildCoreFixTextReport(audit);

        Assert.Contains("Delay-load imports", text, StringComparison.Ordinal);
        Assert.Contains("Delay-load issues", text, StringComparison.Ordinal);
        Assert.Contains("[Delay-Load] dbghelp.dll", text, StringComparison.Ordinal);
        Assert.Contains("[Delay-Load] missing_delay_plugin_xyz.dll", text, StringComparison.Ordinal);

        string json = DiagnosticReportService.BuildCoreFixJsonReport(audit);

        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        Assert.Equal(2, root.GetProperty("DelayLoadCount").GetInt32());
        Assert.Equal(1, root.GetProperty("DelayLoadProblemCount").GetInt32());

        JsonElement delayFindings = root.GetProperty("Findings");
        Assert.Equal(2, delayFindings.GetArrayLength());

        foreach (JsonElement finding in delayFindings.EnumerateArray())
        {
            Assert.True(finding.GetProperty("IsDelayLoad").GetBoolean());

            string detailText = finding.GetProperty("DetailText").GetString() ?? string.Empty;

            Assert.StartsWith("[Delay-Load] ", detailText, StringComparison.Ordinal);

            // The model already prefixes delayed findings; the JSON projection must not add a
            // second "[Delay-Load]" tag on top of it.
            Assert.DoesNotContain("[Delay-Load] [Delay-Load]", detailText, StringComparison.Ordinal);
            Assert.Equal(detailText.IndexOf("[Delay-Load]", StringComparison.Ordinal),
                detailText.LastIndexOf("[Delay-Load]", StringComparison.Ordinal));
        }

        AssertForbiddenKeysAbsent(root);
    }

    [Fact]
    public void DiagnosePeJsonPublishesDelayLoadFieldsAdditively()
    {
        var image = new PeImageInfo
        {
            FilePath = @"C:\Apps\sample.exe",
            IsValid = true,
            Machine = 0x8664,
            Architecture = PeArchitecture.X64,
            OptionalMagic = 0x020B,
            Subsystem = 3,
            FileSize = 4096
        };

        image.ImportModules.Add("kernel32.dll");
        image.DelayLoadModules.Add("dbghelp.dll");
        image.DelayLoadModules.Add("urlmon.dll");

        var audit = new DependencyAuditResult
        {
            Success = true,
            InputPath = @"C:\Apps\sample.exe",
            TargetExecutable = @"C:\Apps\sample.exe",
            TargetImage = image,
            ImportCount = 3,
            ApiSetCount = 1,
            DelayLoadCount = 2,
            Duration = TimeSpan.FromMilliseconds(10)
        };

        audit.Findings.Add(new DependencyFinding
        {
            DllName = "dbghelp.dll",
            Status = DependencyStatus.OkSystem,
            ExpectedArchitecture = PeArchitecture.X64,
            ResolvedPath = @"C:\Windows\System32\dbghelp.dll",
            IsDelayLoad = true
        });

        audit.Findings.Add(new DependencyFinding
        {
            DllName = "kernel32.dll",
            Status = DependencyStatus.OkSystem,
            ExpectedArchitecture = PeArchitecture.X64,
            ResolvedPath = @"C:\Windows\System32\kernel32.dll"
        });

        string json = DiagnosticRunner.BuildDiagnosePeJson(audit);

        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        // Every CoreFixLib payload is versioned like the CrashFix reports.
        Assert.Equal(CoreFixSchema.Version, root.GetProperty("schemaVersion").GetString());

        // Pre-existing contract keys are untouched.
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.Equal(@"C:\Apps\sample.exe", root.GetProperty("targetExecutable").GetString());
        Assert.Equal(3, root.GetProperty("summary").GetProperty("importCount").GetInt32());
        Assert.Equal(1, root.GetProperty("target").GetProperty("importModules").GetArrayLength());

        // Additive delay-load keys sit next to the eager import list.
        JsonElement target = root.GetProperty("target");
        Assert.Equal(2, target.GetProperty("delayLoadCount").GetInt32());

        JsonElement delayModules = target.GetProperty("delayLoadModules");
        Assert.Equal(2, delayModules.GetArrayLength());
        Assert.Equal("dbghelp.dll", delayModules[0].GetString());
        Assert.Equal("urlmon.dll", delayModules[1].GetString());

        JsonElement summary = root.GetProperty("summary");
        Assert.Equal(2, summary.GetProperty("delayLoadCount").GetInt32());
        Assert.Equal(0, summary.GetProperty("delayLoadProblemCount").GetInt32());

        JsonElement dependencies = root.GetProperty("dependencies");
        Assert.Equal(2, dependencies.GetArrayLength());
        Assert.True(dependencies[0].GetProperty("isDelayLoad").GetBoolean());
        Assert.False(dependencies[1].GetProperty("isDelayLoad").GetBoolean());

        AssertForbiddenKeysAbsent(root);
    }

    [Fact]
    public void SuggestedFileNameSanitizesInvalidPathCharacters()
    {
        string name = DiagnosticReportService.BuildSuggestedFileName(
            "CoreFixKit_DeleteFix",
            @"C:\Temp\my file?.txt",
            "txt");

        Assert.StartsWith("CoreFixKit_DeleteFix_my file_", name, StringComparison.Ordinal);
        Assert.EndsWith(".txt", name, StringComparison.Ordinal);
        Assert.DoesNotContain("?", name, StringComparison.Ordinal);
        Assert.DoesNotContain("/", name, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\", name, StringComparison.Ordinal);
    }

    [Fact]
    public void SuggestedFileNameCollapsesDuplicateUnderscores()
    {
        string name = DiagnosticReportService.BuildSuggestedFileName(
            "CoreFixKit",
            @"C:\Temp\a___b.txt",
            "txt");

        Assert.StartsWith("CoreFixKit_a_b_", name, StringComparison.Ordinal);
        Assert.DoesNotContain("__", name, StringComparison.Ordinal);
    }

    [Fact]
    public void SuggestedFileNameSanitizesThePrefixToo()
    {
        string name = DiagnosticReportService.BuildSuggestedFileName(
            "A<B>C",
            @"C:\Temp\target.txt",
            "txt");

        Assert.StartsWith("A_B_C_target_", name, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void SuggestedFileNameFallsBackToReportWhenTargetIsMissing(string? targetPath)
    {
        string name = DiagnosticReportService.BuildSuggestedFileName("CoreFixKit", targetPath, "json");

        Assert.StartsWith("CoreFixKit_report_", name, StringComparison.Ordinal);
        Assert.EndsWith(".json", name, StringComparison.Ordinal);
    }

    private static void AssertForbiddenKeysAbsent(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (string forbidden in ForbiddenKeys)
                {
                    Assert.False(
                        element.TryGetProperty(forbidden, out _),
                        "The JSON report leaked the '" + forbidden + "' member.");
                }

                foreach (JsonProperty property in element.EnumerateObject())
                {
                    AssertForbiddenKeysAbsent(property.Value);
                }

                break;

            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    AssertForbiddenKeysAbsent(item);
                }

                break;
        }
    }

    private static ScanResult BuildScanResult()
    {
        var owner = new LockedProcessInfo
        {
            ProcessId = 4242,
            ProcessName = "locker.exe",
            DisplayName = "Locker Application",
            ExecutablePath = @"C:\Apps\locker.exe",
            WindowTitle = "Locker Window",
            IsRunning = true,
            IsElevated = true,
            SessionId = 1,
            StartTimeUtc = new DateTime(2026, 11, 16, 1, 0, 0, DateTimeKind.Utc),
            RestartManagerDetected = true,
            NtHandleDetected = true,
            Risk = RiskLevel.UserProcess,
            Icon = new DrawingImage()
        };

        owner.LockedFiles.Add(@"C:\Apps\data\cache.bin");
        owner.LoadedModules.Add(@"C:\Apps\locker.dll");
        owner.WorkingDirectories.Add(@"C:\Apps\data");
        owner.SourceHandles.Add(new IntPtr(0x1A2B));
        owner.HandleDetails.Add(@"Handle 0x1A2B -> C:\Apps\data\cache.bin");
        owner.Services.Add(new ServiceInfo
        {
            Name = "SampleService",
            DisplayName = "Sample Service",
            ProcessId = 4242,
            CanStop = true,
            State = 4
        });

        var scan = new ScanResult
        {
            TargetPath = @"C:\Apps\data\cache.bin",
            TargetExists = true,
            TargetIsDirectory = false,
            ProbeLocked = true,
            ProbeErrorCode = 32,
            FilesScanned = 12,
            Duration = TimeSpan.FromMilliseconds(1234),
            DeepScanPerformed = true,
            ModuleScanPerformed = true,
            CwdScanPerformed = true,
            ServiceScanPerformed = true
        };

        scan.Processes.Add(owner);
        scan.Warnings.Add("Deep handle enumeration required SeDebugPrivilege.");
        return scan;
    }

    private static DependencyAuditResult BuildAuditResult()
    {
        var audit = new DependencyAuditResult
        {
            Success = true,
            InputPath = @"C:\Apps\sample.exe",
            InputIsDirectory = false,
            TargetExecutable = @"C:\Apps\sample.exe",
            TargetImage = new PeImageInfo
            {
                FilePath = @"C:\Apps\sample.exe",
                IsValid = true,
                Architecture = PeArchitecture.X64,
                Subsystem = 2,
                FileSize = 4096
            },
            ImportCount = 2,
            ApiSetCount = 0,
            LocalDependencyCount = 0,
            Duration = TimeSpan.FromMilliseconds(321)
        };

        var missing = new DependencyFinding
        {
            DllName = "vcruntime140.dll",
            Status = DependencyStatus.Missing,
            ExpectedArchitecture = PeArchitecture.X64,
            ResolvedPath = null,
            Runtime = new RuntimePackage
            {
                Id = "vc142-x64",
                FamilyName = "Microsoft Visual C++ 2015-2022 Redistributable",
                Guidance = string.Empty,
                WingetIdX64 = "Microsoft.VCRedist.2015+.x64"
            }
        };
        missing.RequiredBy.Add("sample.exe");

        var corrupt = new DependencyFinding
        {
            DllName = "broken.dll",
            Status = DependencyStatus.CorruptedImage,
            ExpectedArchitecture = PeArchitecture.X64,
            ResolvedPath = @"C:\Apps\broken.dll",
            IsLocalFile = true
        };
        corrupt.RequiredBy.Add("sample.exe");

        audit.Findings.Add(missing);
        audit.Findings.Add(corrupt);

        audit.InstalledRuntimes.Add(new InstalledRuntime
        {
            Name = "Microsoft Visual C++ 2015-2022 (x64)",
            ArchitectureText = "x64",
            Installed = true,
            Detail = "Registry + vcruntime140_1.dll verified",
            IsPrimary = true
        });

        return audit;
    }
}
