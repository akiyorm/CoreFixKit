using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

public sealed class P2ReliabilityTests
{
    [Theory]
    [InlineData(@"C:\", @"C:\")]
    [InlineData(@"\\?\C:\", @"C:\")]
    [InlineData(@"\\?\UNC\server\share\folder\", @"\\server\share\folder")]
    public void NormalizationPreservesAbsoluteRootsAndUncIdentity(string input, string expected)
        => Assert.Equal(expected, DeleteFixPathMatcher.Normalize(input));

    [Theory]
    [InlineData("1.0.0", "1.0.0-rc.2", 1)]
    [InlineData("1.0.0-rc.10", "1.0.0-rc.2", 1)]
    [InlineData("1.0.0-alpha.1", "1.0.0-alpha.beta", -1)]
    [InlineData("v1.2.0+abc", "1.2.0+def", 0)]
    [InlineData("1.2.0", "1.3.0", -1)]
    public void ReleaseOrderingHandlesPrereleasesAndBuildMetadata(string a, string b, int expected)
        => Assert.Equal(expected, Math.Sign(UpdateService.CompareReleaseVersions(a, b)!.Value));

    [Fact]
    public void InvalidReleaseVersionCannotBePresentedAsCurrent()
        => Assert.Null(UpdateService.CompareReleaseVersions("1.0.0-rc..1", "1.0.0"));

    [Fact]
    public void Arm64AndUnknownTargetsNeverReceiveAnX64Installer()
    {
        var package = RuntimeKnowledgeBase.Resolve("vcruntime140.dll", PeArchitecture.Arm64)!;
        foreach (var architecture in new[] { PeArchitecture.Arm64, PeArchitecture.Unknown })
        {
            Assert.Null(package.DirectDownloadUrl(architecture));
            Assert.Null(package.InstallerFileName(architecture));
            Assert.False(package.CreateSpec(architecture).SupportsSilentInstall);
        }
    }

    [Theory]
    [InlineData("AppHangB1")]
    [InlineData("AppHangXProcB1")]
    public void HangReportsDoNotNeedAFaultModule(string eventType)
        => Assert.True(WerReportReader.IsCrashReport(WerReportReader.Parse("EventType=" + eventType)));

    [Fact]
    public void AccessDeniedIsIndeterminateWithoutInventingAnOwner()
    {
        var result = new ScanResult { TargetExists = true, ProbeErrorCode = 5 };
        Assert.True(result.IsIndeterminate);
        Assert.False(result.ProbeLocked);
        Assert.False(result.HasLocks);
    }

    [Fact]
    public void LiveExitObservationsAreExcludedFromCrashStatistics()
    {
        foreach (uint code in new[] { 0u, 1u, 0xC0000005u })
        {
            Assert.Null(CrashHistoryStore.CreateEntry(new CrashAnalysisResult
            {
                Success = true, Source = CrashSourceKind.LiveMonitor, RawExitCode = code,
                ApplicationName = "example.exe", InputPath = "example.exe", ExceptionCode = code
            }));
        }
    }

    [Fact]
    public void UndoSelectsItsRecordedBackupEvenWhenANewerBackupExists()
    {
        string root = NewDirectory();
        try
        {
            string original = Path.Combine(root, "provider.dll");
            string quarantine = Path.Combine(root, ".corefix_quarantine");
            Directory.CreateDirectory(quarantine);
            string oldBackup = Path.Combine(quarantine, "provider.dll.20260101_old.bak");
            string newerBackup = Path.Combine(quarantine, "provider.dll.20261201_new.bak");
            File.WriteAllText(oldBackup, "old version");
            File.WriteAllText(newerBackup, "new version");
            var journal = new ActionJournal(Path.Combine(root, "journal.jsonl"));
            Assert.True(journal.Record(ActionKinds.Quarantine, original, "Saved old version.",
                ActionUndoKinds.QuarantineRestore, oldBackup));
            var action = Assert.Single(journal.Load());
            Assert.True(journal.Undo(action).Success);
            Assert.Equal("old version", File.ReadAllText(original));
            Assert.Equal("new version", File.ReadAllText(newerBackup));
            Assert.False(journal.Undo(action).Success);
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public async Task IndependentJournalInstancesPreserveConcurrentWrites()
    {
        string root = NewDirectory();
        try
        {
            string path = Path.Combine(root, "journal.jsonl");
            var a = new ActionJournal(path);
            var b = new ActionJournal(path);
            await Task.WhenAll(Enumerable.Range(0, 40).Select(i => Task.Run(() =>
                Assert.True((i % 2 == 0 ? a : b).Record(ActionKinds.Delete, "item-" + i, "completed")))));
            Assert.Equal(40, a.Load().Count);
            Assert.Equal(40, a.Load().Select(item => item.Target).Distinct().Count());
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void CorruptWatchlistCannotBeOverwrittenByARemove()
    {
        string root = NewDirectory();
        try
        {
            string path = Path.Combine(root, "watchlist.json");
            File.WriteAllText(path, "{broken");
            var watchlist = new WatchlistService(path);
            Assert.False(watchlist.Remove("any-id").Success);
            Assert.Equal("{broken", File.ReadAllText(path));
        }
        finally { Directory.Delete(root, true); }
    }

    private static string NewDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "CoreFixKit-P2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
