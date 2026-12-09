using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Covers the v1.2 "accumulation and trust" layer: the append-only action journal with real
/// undo, the watchlist fingerprint diff, installer SHA-256 + Authenticode verification and the
/// sanitized support bundle. A4 (scheduled scan) is intentionally absent: nothing here starts a
/// scheduled task or a poll loop.
/// </summary>
public sealed class V12FeatureTests : IDisposable
{
    private readonly string _root;

    public V12FeatureTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "CoreFixKitTests", "v12", Guid.NewGuid().ToString("N"));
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

    // ------------------------------------------------------------------ action journal

    [Fact]
    public void JournalRecordsAndReturnsTheNewestFirst()
    {
        var journal = NewJournal();

        Assert.True(journal.Record(ActionKinds.Delete, @"C:\Games\old.iso", "Moved to the Recycle Bin."));
        Assert.True(journal.Record(ActionKinds.HandleClose, "explorer (PID 1234)", "Closed 2 handles."));

        IReadOnlyList<ActionJournalEntry> entries = journal.Load();

        Assert.Equal(2, entries.Count);
        Assert.Equal(ActionKinds.HandleClose, entries[0].Kind);
        Assert.Equal(ActionKinds.Delete, entries[1].Kind);
        Assert.Equal("RECORDED", entries[0].StatusText);
        Assert.False(entries[0].CanUndo);
    }

    [Fact]
    public void JournalUndoMarkerFoldsIntoItsActionAndIsNotListedTwice()
    {
        string path = Path.Combine(_root, "journal.jsonl");
        var journal = new ActionJournal(path);

        Assert.True(journal.Record(
            ActionKinds.Quarantine,
            @"C:\Games\bad.dll",
            "Moved to .corefix_quarantine.",
            ActionUndoKinds.QuarantineRestore));

        ActionJournalEntry action = Assert.Single(journal.Load());
        Assert.True(action.CanUndo);
        Assert.Equal("UNDOABLE", action.StatusText);

        File.AppendAllText(path, BuildUndoLine(action.Id, "Restored bad.dll."));

        ActionJournalEntry folded = Assert.Single(journal.Load());

        Assert.False(folded.CanUndo);
        Assert.NotNull(folded.UndoneAtUtc);
        Assert.Equal("UNDONE", folded.StatusText);
        Assert.Equal("Restored bad.dll.", folded.UndoResultMessage);

        ActionJournalStats stats = journal.GetStats();
        Assert.Equal(1, stats.Total);
        Assert.Equal(1, stats.Reversed);
        Assert.Equal(0, stats.Undoable);
    }

    [Fact]
    public void JournalUndoRestoresAQuarantinedDll()
    {
        var journal = NewJournal();
        string appFolder = Path.Combine(_root, "app");
        string quarantine = Path.Combine(appFolder, ".corefix_quarantine");
        Directory.CreateDirectory(quarantine);

        string original = Path.Combine(appFolder, "vcruntime140.dll");
        File.WriteAllText(Path.Combine(quarantine, "vcruntime140.dll.20260101_120000.bak"), "backup-bytes");

        Assert.True(journal.Record(
            ActionKinds.Quarantine,
            original,
            "Moved to quarantine.",
            ActionUndoKinds.QuarantineRestore, Path.Combine(quarantine, "vcruntime140.dll.20260101_120000.bak")));

        ActionJournalEntry entry = Assert.Single(journal.Load());
        OperationOutcome outcome = journal.Undo(entry);

        Assert.True(outcome.Success);
        Assert.True(File.Exists(original));
        Assert.Equal("backup-bytes", File.ReadAllText(original));

        ActionJournalEntry afterUndo = Assert.Single(journal.Load());
        Assert.False(afterUndo.CanUndo);
        Assert.NotNull(afterUndo.UndoneAtUtc);
    }

    [Fact]
    public void JournalUndoRefusesIrreversibleActionsWithoutLying()
    {
        var journal = NewJournal();
        Assert.True(journal.Record(ActionKinds.Delete, @"C:\Games\save.dat", "Permanently deleted."));

        ActionJournalEntry entry = Assert.Single(journal.Load());
        OperationOutcome outcome = journal.Undo(entry);

        Assert.False(outcome.Success);
        Assert.Contains("cannot be reversed", outcome.Message);

        ActionJournalEntry still = Assert.Single(journal.Load());
        Assert.Null(still.UndoneAtUtc);
    }

    [Fact]
    public void JournalToleratesADamagedLineAndCapsItsSize()
    {
        string path = Path.Combine(_root, "journal.jsonl");
        File.WriteAllText(path, "{ not json }\n");

        var journal = new ActionJournal(path, maxEntries: 20);

        for (int index = 0; index < 25; index++)
        {
            Assert.True(journal.Record(ActionKinds.Delete, @"C:\temp\" + index, "Permanently deleted."));
        }

        IReadOnlyList<ActionJournalEntry> entries = journal.Load(100);

        Assert.Equal(20, entries.Count);
        Assert.DoesNotContain(entries, entry => entry.Target == @"C:\temp\0");
        Assert.Contains(entries, entry => entry.Target == @"C:\temp\24");
    }

    [Fact]
    public void JournalWritesItsOwnVersionedCamelCaseSchema()
    {
        string path = Path.Combine(_root, "journal.jsonl");
        var journal = new ActionJournal(path);

        Assert.True(journal.Record(
            ActionKinds.Quarantine,
            @"C:\Games\bad.dll",
            "Moved to .corefix_quarantine.",
            ActionUndoKinds.QuarantineRestore));

        string json = File.ReadAllText(path);

        Assert.Contains("\"journalVersion\":\"1.0\"", json);
        Assert.Contains("\"kind\":\"Quarantine\"", json);
        Assert.Contains("\"undoKind\":\"QuarantineRestore\"", json);
        // Neither the CoreFix report schema nor the frozen DeleteFix payload may leak in here.
        Assert.DoesNotContain("\"schemaVersion\"", json);
        Assert.DoesNotContain("\"Success\":", json);
    }

    // ------------------------------------------------------------------ watchlist comparison

    [Fact]
    public void WatchlistReportsANewlyMissingDllOnlyOnce()
    {
        WatchlistEntry entry = Entry("GameA");

        var baseline = Snapshot(entry, ("vcruntime140.dll", "OkSystem"), ("msvcp140.dll", "OkSystem"));
        var current = Snapshot(entry, ("vcruntime140.dll", "Missing"), ("msvcp140.dll", "OkSystem"));

        List<WatchlistChange> changes = WatchlistService.Compare(entry, baseline, current);

        WatchlistChange change = Assert.Single(changes);
        Assert.Equal(WatchlistChangeKinds.MissingDll, change.Kind);
        Assert.Equal(WatchlistSeverities.Error, change.Severity);
        Assert.Equal("vcruntime140.dll", change.Subject);
        Assert.Contains("missing", change.Message);

        // Already known: the stored fingerprint now contains the missing state, so no repeat alarm.
        List<WatchlistChange> second = WatchlistService.Compare(entry, current, current);
        Assert.Empty(second);
    }

    [Fact]
    public void WatchlistDetectsArchitectureMismatchAndCorruption()
    {
        WatchlistEntry entry = Entry("GameA");

        var baseline = Snapshot(entry, ("d3d9.dll", "OkSystem"), ("xinput1_3.dll", "OkSystem"));
        var current = Snapshot(entry, ("d3d9.dll", "ArchitectureMismatch"), ("xinput1_3.dll", "CorruptedImage"));

        List<WatchlistChange> changes = WatchlistService.Compare(entry, baseline, current);

        Assert.Equal(2, changes.Count);
        Assert.Contains(changes, change => change.Kind == WatchlistChangeKinds.ArchitectureMismatch);
        Assert.Contains(changes, change => change.Kind == WatchlistChangeKinds.CorruptedDll);
    }

    [Fact]
    public void WatchlistDetectsALostRedistributable()
    {
        WatchlistEntry entry = Entry("GameA");

        var baseline = SnapshotWithRuntime(entry, "Visual C++ 2015–2022", "x64", installed: true);
        var current = SnapshotWithRuntime(entry, "Visual C++ 2015–2022", "x64", installed: false);

        WatchlistChange change = Assert.Single(WatchlistService.Compare(entry, baseline, current));

        Assert.Equal(WatchlistChangeKinds.RuntimeLost, change.Kind);
        Assert.Equal(WatchlistSeverities.Error, change.Severity);
        Assert.Contains("Visual C++ 2015–2022", change.Subject);
    }

    [Fact]
    public void WatchlistDetectsTheLocalShadowLayerDisappearing()
    {
        WatchlistEntry entry = Entry("GameA");

        var baseline = new WatchlistSnapshot
        {
            EntryId = entry.Id,
            TargetExecutable = @"C:\Games\GameA\game.exe",
            Architecture = "x64",
            Dependencies =
            {
                new WatchlistDependencyState
                {
                    DllName = "d3d11.dll",
                    Status = "OkLocal",
                    IsLocalFile = true,
                    ResolvedPath = @"C:\Games\GameA\d3d11.dll"
                }
            }
        };

        var current = new WatchlistSnapshot
        {
            EntryId = entry.Id,
            TargetExecutable = @"C:\Games\GameA\game.exe",
            Architecture = "x64",
            Dependencies =
            {
                new WatchlistDependencyState
                {
                    DllName = "d3d11.dll",
                    Status = "OkSystem",
                    IsLocalFile = false,
                    ResolvedPath = @"C:\Windows\System32\d3d11.dll"
                }
            }
        };

        WatchlistChange change = Assert.Single(WatchlistService.Compare(entry, baseline, current));

        Assert.Equal(WatchlistChangeKinds.ShadowLayerChanged, change.Kind);
        Assert.Equal(WatchlistSeverities.Warning, change.Severity);
    }

    [Fact]
    public void WatchlistSummaryNamesEveryAffectedTarget()
    {
        WatchlistEntry gameA = Entry("GameA");
        WatchlistEntry gameB = Entry("GameB");

        var baselineA = Snapshot(gameA, ("vcruntime140.dll", "OkSystem"));
        var baselineB = Snapshot(gameB, ("vcruntime140.dll", "OkSystem"));
        var current = Snapshot(gameA, ("vcruntime140.dll", "Missing"));

        List<WatchlistChange> changes = new();
        changes.AddRange(WatchlistService.Compare(gameA, baselineA, current));
        changes.AddRange(WatchlistService.Compare(gameB, baselineB, current));

        var result = new WatchlistCheckResult
        {
            EntriesChecked = 2,
            Changes = changes
        };

        Assert.True(result.HasChanges);
        Assert.Contains("vcruntime140.dll", result.SummaryText);
        Assert.Contains("GameA", result.SummaryText);
        Assert.Contains("GameB", result.SummaryText);
        Assert.Contains("2 watched targets affected", result.NotificationText);
    }

    [Fact]
    public void WatchlistAddFingerprintsARealExecutableAndPersistsItsSchema()
    {
        string folder = Path.Combine(_root, "GameFolder");
        Directory.CreateDirectory(folder);
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(folder, "game.exe"));

        string path = Path.Combine(_root, "watchlist.json");
        var service = new WatchlistService(path);

        OperationOutcome outcome = service.Add(folder);

        Assert.True(outcome.Success);

        WatchlistDocument document = service.Load();
        WatchlistEntry entry = Assert.Single(document.Entries);
        WatchlistSnapshot snapshot = Assert.Single(document.Snapshots);

        Assert.Equal("GameFolder", entry.Label);
        Assert.True(snapshot.Dependencies.Count > 0);
        Assert.True(snapshot.Runtimes.Count > 0);
        Assert.EndsWith("game.exe", snapshot.TargetExecutable, StringComparison.OrdinalIgnoreCase);

        string json = File.ReadAllText(path);
        Assert.Contains("\"watchlistVersion\": \"1.0\"", json);
        Assert.Contains("\"entries\"", json);
        Assert.DoesNotContain("\"schemaVersion\"", json);
    }

    [Fact]
    public void WatchlistAddRejectsDuplicatesAndMissingPaths()
    {
        string folder = Path.Combine(_root, "GameFolder");
        Directory.CreateDirectory(folder);
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(folder, "game.exe"));

        var service = new WatchlistService(Path.Combine(_root, "watchlist.json"));

        Assert.True(service.Add(folder).Success);
        Assert.False(service.Add(folder).Success);
        Assert.Contains("already", service.Add(folder).Message);
        Assert.False(service.Add(Path.Combine(_root, "does-not-exist")).Success);
        Assert.False(service.Add(Path.Combine(folder, "game.exe") + ".txt").Success);
    }

    [Fact]
    public void WatchlistCheckAllRefingerprintsWithoutChanges()
    {
        string folder = Path.Combine(_root, "GameFolder");
        Directory.CreateDirectory(folder);
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(folder, "game.exe"));

        var service = new WatchlistService(Path.Combine(_root, "watchlist.json"));
        Assert.True(service.Add(folder).Success);

        WatchlistCheckResult result = service.CheckAll();

        Assert.True(result.Success);
        Assert.Equal(1, result.EntriesChecked);
        Assert.Empty(result.Changes);
        Assert.Single(result.Rows);
        Assert.Equal("UNCHANGED", result.Rows[0].StatusText);
    }

    [Fact]
    public void WatchlistCheckAllReportsADisconnectedTarget()
    {
        string folder = Path.Combine(_root, "GameFolder");
        Directory.CreateDirectory(folder);
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(folder, "game.exe"));

        var service = new WatchlistService(Path.Combine(_root, "watchlist.json"));
        Assert.True(service.Add(folder).Success);

        Directory.Delete(folder, recursive: true);

        WatchlistCheckResult result = service.CheckAll();

        WatchlistChange change = Assert.Single(result.Changes);
        Assert.Equal(WatchlistChangeKinds.TargetMissing, change.Kind);
        Assert.Equal("MISSING", result.Rows[0].StatusText);
    }

    [Fact]
    public void WatchlistRemoveDeletesTheEntryAndItsFingerprint()
    {
        string folder = Path.Combine(_root, "GameFolder");
        Directory.CreateDirectory(folder);
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), Path.Combine(folder, "game.exe"));

        var service = new WatchlistService(Path.Combine(_root, "watchlist.json"));
        Assert.True(service.Add(folder).Success);

        string id = service.Load().Entries[0].Id;
        OperationOutcome outcome = service.Remove(id);

        Assert.True(outcome.Success);
        Assert.Empty(service.Load().Entries);
        Assert.Empty(service.Load().Snapshots);
    }

    // ------------------------------------------------------------------ installer integrity

    [Fact]
    public void IntegrityComputesTheRealSha256()
    {
        string path = Path.Combine(_root, "payload.bin");
        File.WriteAllText(path, "hello");

        InstallerIntegrityResult result = InstallerIntegrity.Verify(path);

        Assert.True(result.FileExists);
        Assert.Equal(
            "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824",
            result.Sha256);
        Assert.False(result.IsAcceptable);
        Assert.Contains("No Authenticode signature", result.SummaryText);
    }

    [Fact]
    public void IntegrityAcceptsAMicrosoftSignedSystemBinary()
    {
        string path = Path.Combine(Environment.SystemDirectory, "notepad.exe");

        InstallerIntegrityResult result = InstallerIntegrity.Verify(path);

        Assert.True(result.FileExists);
        Assert.NotEmpty(result.Sha256);
        Assert.True(result.IsSigned);
        Assert.True(result.IsCatalogSigned);
        Assert.True(result.SignatureValid);
        Assert.True(result.IsMicrosoftSigned);
        Assert.True(result.IsAcceptable);
        Assert.Equal("Valid catalog signature", result.StatusText);
        Assert.Equal(unchecked((int)0x800B0100), result.TrustStatus);
    }

    [Fact]
    public void IntegrityRejectsAnUnsignedExecutable()
    {
        string path = Path.Combine(_root, "unsigned.exe");
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes("MZ this is not a signed installer"));

        InstallerIntegrityResult result = InstallerIntegrity.Verify(path);

        Assert.True(result.FileExists);
        Assert.False(result.IsSigned);
        Assert.False(result.SignatureValid);
        Assert.False(InstallerIntegrity.IsAcceptable(result));
    }

    [Fact]
    public void IntegrityHandlesAMissingFileWithoutThrowing()
    {
        InstallerIntegrityResult result = InstallerIntegrity.Verify(Path.Combine(_root, "missing.exe"));

        Assert.False(result.FileExists);
        Assert.False(result.IsAcceptable);
        Assert.Equal("The installer file does not exist.", result.StatusText);
    }

    // ------------------------------------------------------------------ support bundle

    [Fact]
    public async Task SupportBundleContainsSanitizedHostInfoAndInventory()
    {
        string destination = Path.Combine(_root, "support.zip");

        SupportBundleResult result = await SupportBundleService.CreateAsync(destination);

        Assert.True(result.Success, result.Message);
        Assert.True(File.Exists(destination));
        Assert.True(result.FileCount >= 3);
        Assert.True(result.SizeBytes > 0);

        using ZipArchive archive = ZipFile.OpenRead(destination);
        Assert.Contains(archive.Entries, entry => entry.FullName == "host-info.json");
        Assert.Contains(archive.Entries, entry => entry.FullName == "runtime-inventory.json");
        Assert.Contains(archive.Entries, entry => entry.FullName == "README.txt");

        string hostInfo = ReadEntry(archive, "host-info.json");

        Assert.Contains("\"machineId\"", hostInfo);
        Assert.Contains("\"userHash\"", hostInfo);
        Assert.DoesNotContain("\"machineName\"", hostInfo);
        Assert.DoesNotContain(Environment.MachineName, hostInfo);
        Assert.DoesNotContain(Environment.UserName + "\"", hostInfo);

        string inventory = ReadEntry(archive, "runtime-inventory.json");
        Assert.True(inventory.Contains("Visual C++", StringComparison.Ordinal), inventory);
        Assert.Contains("\"schemaVersion\": \"1.0\"", inventory);
    }

    [Fact]
    public async Task SupportBundleRejectsAnEmptyPath()
    {
        SupportBundleResult result = await SupportBundleService.CreateAsync("   ");

        Assert.False(result.Success);
        Assert.Contains("destination", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------ helpers

    private ActionJournal NewJournal() => new(Path.Combine(_root, "actions.jsonl"));

    private static WatchlistEntry Entry(string label) => new()
    {
        Id = Guid.NewGuid().ToString("N"),
        Label = label,
        Path = @"C:\Games\" + label,
        AddedUtc = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)
    };

    private static WatchlistSnapshot Snapshot(WatchlistEntry entry, params (string Name, string Status)[] dependencies)
    {
        var snapshot = new WatchlistSnapshot
        {
            EntryId = entry.Id,
            TargetExecutable = @"C:\Games\" + entry.Label + @"\game.exe",
            Architecture = "x64",
            CapturedUtc = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)
        };

        foreach ((string name, string status) in dependencies)
        {
            snapshot.Dependencies.Add(new WatchlistDependencyState
            {
                DllName = name,
                Status = status
            });
        }

        return snapshot;
    }

    private static WatchlistSnapshot SnapshotWithRuntime(
        WatchlistEntry entry,
        string name,
        string architecture,
        bool installed)
    {
        var snapshot = Snapshot(entry);

        snapshot.Runtimes.Add(new WatchlistRuntimeState
        {
            Name = name,
            Architecture = architecture,
            Installed = installed
        });

        return snapshot;
    }

    private static string BuildUndoLine(string actionId, string message)
        => "{\"journalVersion\":\"1.0\",\"id\":\"" + Guid.NewGuid().ToString("N") +
           "\",\"timestampUtc\":\"2026-01-01T00:00:00Z\",\"kind\":\"Undo\",\"target\":\"x\"," +
           "\"undoOfId\":\"" + actionId + "\",\"undoMessage\":\"" + message + "\"}\n";

    private static string ReadEntry(ZipArchive archive, string name)
    {
        ZipArchiveEntry entry = archive.Entries.First(item => item.FullName == name);

        using Stream stream = entry.Open();
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
