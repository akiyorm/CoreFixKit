using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Win32;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Covers the v1.1 always-on layer: the crash diary store, the sentinel's path filtering,
/// the LocalDumps registry contract and the new settings defaults.
/// </summary>
public sealed class SentinelFeatureTests : IDisposable
{
    private readonly string _root;

    public SentinelFeatureTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "CoreFixKitTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
            // Test cleanup is best effort.
        }
    }

    // ------------------------------------------------------------------ crash diary

    [Fact]
    public void DiaryRecordsAndLoadsOneCrash()
    {
        var store = new CrashHistoryStore(Path.Combine(_root, "history.jsonl"));

        bool recorded = store.Record(BuildResult("game.exe", "0xC0000005", "ntdll.dll", 1));

        Assert.True(recorded);

        CrashHistoryEntry entry = Assert.Single(store.Load());
        Assert.Equal("WER", entry.Source);
        Assert.Equal("game.exe", entry.ApplicationName);
        Assert.Equal(0xC0000005u, entry.ExceptionCode);
        Assert.Equal("ntdll.dll", entry.FaultingModule);
        Assert.Equal("0xC0000005", entry.CodeText);
        Assert.Equal("ntdll.dll  ·  0xC0000005", entry.SubtitleText);
        Assert.Equal(CrashHistorySchema.Version, entry.HistoryVersion);
    }

    [Fact]
    public void DiaryIgnoresTheSameCrashTwice()
    {
        var store = new CrashHistoryStore(Path.Combine(_root, "history.jsonl"));
        CrashAnalysisResult result = BuildResult("game.exe", "0xC0000005", "ntdll.dll", 1);

        Assert.True(store.Record(result));
        Assert.False(store.Record(result));
        Assert.Single(store.Load());
    }

    [Fact]
    public void DiarySkipsFailedAnalysesAndIdentitylessResults()
    {
        var store = new CrashHistoryStore(Path.Combine(_root, "history.jsonl"));

        CrashAnalysisResult failed = BuildResult("game.exe", "0xC0000005", "ntdll.dll", 1);
        failed.Success = false;

        var empty = new CrashAnalysisResult
        {
            Success = true,
            InputPath = Path.Combine(_root, "empty"),
            Source = CrashSourceKind.Unknown
        };

        Assert.False(store.Record(failed));
        Assert.False(store.Record(empty));
        Assert.Empty(store.Load());
    }

    [Fact]
    public void DiaryToleratesADamagedLine()
    {
        string path = Path.Combine(_root, "history.jsonl");
        File.WriteAllText(path, "{ this is not json }\n");

        var store = new CrashHistoryStore(path);
        Assert.True(store.Record(BuildResult("game.exe", "0xC0000005", "ntdll.dll", 1)));

        Assert.Single(store.Load());
    }

    [Fact]
    public void DiaryKeepsOnlyTheNewestEntriesUpToTheCap()
    {
        var store = new CrashHistoryStore(Path.Combine(_root, "history.jsonl"), maxEntries: 10);

        for (int index = 1; index <= 14; index++)
        {
            Assert.True(store.Record(BuildResult("game" + index + ".exe", "0xC0000005", "ntdll.dll", index)));
        }

        IReadOnlyList<CrashHistoryEntry> entries = store.Load(100);

        Assert.Equal(10, entries.Count);
        Assert.Contains(entries, entry => entry.ApplicationName == "game14.exe");
        Assert.DoesNotContain(entries, entry => entry.ApplicationName == "game1.exe");
    }

    [Fact]
    public void DiaryWritesTheVersionedCamelCaseSchema()
    {
        string path = Path.Combine(_root, "history.jsonl");
        var store = new CrashHistoryStore(path);

        Assert.True(store.Record(BuildResult("game.exe", "0xC0000005", "ntdll.dll", 1)));

        string json = File.ReadAllText(path);

        Assert.Contains("\"historyVersion\":\"1.0\"", json);
        Assert.Contains("\"applicationName\":\"game.exe\"", json);
        Assert.Contains("\"exceptionCode\":3221225477", json);
        // The crash diary is a separate contract: it must not borrow the report schema key.
        Assert.DoesNotContain("\"schemaVersion\"", json);
        Assert.DoesNotContain("\"ApplicationName\"", json);
    }

    [Fact]
    public void DiaryCanBeClearedWithoutTouchingSettings()
    {
        string path = Path.Combine(_root, "history.jsonl");
        var store = new CrashHistoryStore(path);

        Assert.True(store.Record(BuildResult("game.exe", "0xC0000005", "ntdll.dll", 1)));

        OperationOutcome outcome = store.Clear();

        Assert.True(outcome.Success);
        Assert.False(File.Exists(path));
        Assert.Empty(store.Load());
    }

    [Fact]
    public void DiaryStatsSummariseRecentCrashesAndTheMostFrequentModule()
    {
        DateTime now = DateTime.UtcNow;

        var entries = new List<CrashHistoryEntry>
        {
            Entry("game.exe", 0xC0000005u, "ntdll.dll", now.AddDays(-1)),
            Entry("game.exe", 0xC0000005u, "ntdll.dll", now.AddDays(-2)),
            Entry("editor.exe", 0xC0000374u, "ntdll.dll", now.AddDays(-3)),
            Entry("old.exe", 0xC000007Bu, "kernelbase.dll", now.AddDays(-45))
        };

        CrashHistoryStats stats = CrashHistoryStats.Build(entries, now);

        Assert.Equal(4, stats.Total);
        Assert.Equal(3, stats.Last30Days);
        Assert.Equal(3, stats.ApplicationCount);
        Assert.Equal("ntdll.dll", stats.TopModule);
        Assert.Equal("0xC0000005", stats.TopCode);
        Assert.Contains("4 crashes", stats.SummaryText);
        Assert.Contains("ntdll.dll", stats.SummaryText);
    }

    [Fact]
    public void DiaryStatsOnAnEmptyDiarySaySo()
    {
        CrashHistoryStats stats = CrashHistoryStats.Build(Array.Empty<CrashHistoryEntry>(), DateTime.UtcNow);

        Assert.Equal(0, stats.Total);
        Assert.Equal("No crash has been recorded yet.", stats.SummaryText);
    }

    // ------------------------------------------------------------------ sentinel filtering

    [Theory]
    [InlineData("C:\\dumps\\game.dmp", true)]
    [InlineData("C:\\dumps\\game.DMP", true)]
    [InlineData("C:\\dumps\\game.mdmp", true)]
    [InlineData("C:\\WER\\Report.wer", false)]
    [InlineData("C:\\dumps\\game.txt", false)]
    public void SentinelOnlyTreatsDumpExtensionsAsDumps(string path, bool expected)
        => Assert.Equal(expected, CrashSentinel.IsDumpPath(path));

    [Fact]
    public void SentinelWatchesTheDataRootForLaterCreatedDumpFolders()
    {
        IReadOnlyList<string> directories = CrashSentinel.GetWatchDirectories();

        Assert.Contains(AppInfo.DataDirectory, directories);
        Assert.All(WerReportReader.GetStandardReportDirectories(), directory => Assert.True(Directory.Exists(directory)));
    }

    // ------------------------------------------------------------------ crash trend

    [Fact]
    public void CrashTrendCountsOnlyTheDisplayedDays()
    {
        DateTime now = new DateTime(2026, 12, 12, 10, 0, 0, DateTimeKind.Local);

        var entries = new List<CrashHistoryEntry>
        {
            new() { Id = "a", RecordedAtUtc = now.ToUniversalTime(), ApplicationName = "game.exe" },
            new() { Id = "b", RecordedAtUtc = now.AddDays(-1).ToUniversalTime(), ApplicationName = "game.exe" },
            new() { Id = "c", RecordedAtUtc = now.AddDays(-30).ToUniversalTime(), ApplicationName = "game.exe" }
        };

        IReadOnlyList<CrashTrendPoint> points = CrashTrend.Build(entries, now);

        Assert.Equal(CrashTrend.DefaultDays, points.Count);
        Assert.Equal(1, points[^1].Count);
        Assert.Equal(1, points[^2].Count);
        Assert.Equal(2, points.Sum(point => point.Count));
        Assert.Contains("2 crashes", CrashTrend.BuildSummary(points), StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ LocalDumps wizard

    [Fact]
    public void DumpWizardWritesTheDocumentedValues()
    {
        IReadOnlyList<RegistryValueSpec> specs =
            LocalDumpsConfigurator.BuildValueSpecs(@"C:\Users\test\CoreFixKit\dumps", 1, 10);

        Assert.Equal(3, specs.Count);

        RegistryValueSpec folder = Assert.Single(specs, spec => spec.Name == "DumpFolder");
        Assert.Equal(RegistryValueKind.ExpandString, folder.Kind);
        Assert.Equal(@"C:\Users\test\CoreFixKit\dumps", folder.Value);

        RegistryValueSpec type = Assert.Single(specs, spec => spec.Name == "DumpType");
        Assert.Equal(RegistryValueKind.DWord, type.Kind);
        Assert.Equal(1, type.Value);

        RegistryValueSpec count = Assert.Single(specs, spec => spec.Name == "DumpCount");
        Assert.Equal(RegistryValueKind.DWord, count.Kind);
        Assert.Equal(10, count.Value);
    }

    [Fact]
    public void DumpWizardExpandsEnvironmentVariablesAndRejectsRelativeFolders()
    {
        string expanded = LocalDumpsConfigurator.NormalizeDumpFolder("%LOCALAPPDATA%\\CoreFixKit\\dumps");

        Assert.True(Path.IsPathRooted(expanded));
        Assert.DoesNotContain("%", expanded);
        Assert.EndsWith(Path.Combine("CoreFixKit", "dumps"), expanded, StringComparison.OrdinalIgnoreCase);

        Assert.Throws<ArgumentException>(() => LocalDumpsConfigurator.NormalizeDumpFolder("relative\\dumps"));
    }

    [Fact]
    public void DumpStatusExplainsTheOffStateInsteadOfPretendingItWorks()
    {
        var status = new LocalDumpsStatus
        {
            Enabled = false,
            DumpFolder = @"C:\dumps",
            DumpType = 1,
            DumpCount = 10
        };

        Assert.Equal("NOT CONFIGURED", status.BadgeText);
        Assert.Contains("not collecting", status.SummaryText);
        Assert.Contains("Administrator", status.ActionHintText);
    }

    [Fact]
    public void DumpStatusUsesTheConfiguredDumpTypeAndCount()
    {
        var status = new LocalDumpsStatus
        {
            Enabled = true,
            DumpFolder = @"C:\dumps",
            DumpType = 2,
            DumpCount = 5,
            IsAdministrator = true
        };

        Assert.Equal("ENABLED", status.BadgeText);
        Assert.Contains("full dump", status.SummaryText);
        Assert.Contains("5 per application", status.SummaryText);
        Assert.Contains(@"C:\dumps", status.DetailText);
    }

    // ------------------------------------------------------------------ settings / startup

    [Fact]
    public void CrashSentinelIsOnByDefaultAndTrayBehaviourIsOptIn()
    {
        var settings = new AppSettings();

        Assert.True(settings.CrashSentinelEnabled);
        Assert.False(settings.MinimizeToTray);
        Assert.False(settings.RunAtStartup);
    }

    [Fact]
    public void StartupRegistrationUsesTheTrayFlagAndQuotedPath()
    {
        string command = StartupRegistration.BuildCommand(@"C:\Apps\CoreFixKit.exe");

        Assert.Equal("\"C:\\Apps\\CoreFixKit.exe\" --tray", command);
    }

    // ------------------------------------------------------------------ helpers

    private static CrashAnalysisResult BuildResult(string application, string code, string module, int index)
        => new()
        {
            Success = true,
            InputPath = Path.Combine("C:\\Reports", application, index.ToString(), "Report.wer"),
            Source = CrashSourceKind.WerReport,
            EventTimeUtc = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc).AddMinutes(index),
            ApplicationName = application,
            ApplicationPath = "C:\\Apps\\" + application,
            ExceptionCode = Convert.ToUInt32(code, 16),
            ExceptionName = "STATUS_ACCESS_VIOLATION",
            FaultingModuleName = module,
            Headline = application + " crashed",
            Severity = "Error"
        };

    private static CrashHistoryEntry Entry(string application, uint code, string module, DateTime eventTimeUtc)
        => new()
        {
            Id = Guid.NewGuid().ToString("N"),
            RecordedAtUtc = eventTimeUtc,
            Source = "WER",
            SourcePath = "C:\\Reports\\" + application + "\\Report.wer",
            EventTimeUtc = eventTimeUtc,
            ApplicationName = application,
            ApplicationPath = "C:\\Apps\\" + application,
            ExceptionCode = code,
            FaultingModule = module,
            Headline = application + " crashed",
            Severity = "Error"
        };
}
