using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Watches up to <see cref="MaxEntries"/> application/game targets and fingerprints their
/// dependency graph, local DLL layer and redistributable inventory. A check compares the live
/// machine against the stored fingerprint and reports only real differences, so Windows Update,
/// an antivirus quarantine or a partial uninstall is surfaced as one concrete message.
/// There is no scheduled task and no polling: the check runs when the user asks for it or once at
/// application start.
/// </summary>
public sealed class WatchlistService
{
    public const int MaxEntries = 10;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    private readonly object _gate = new();

    public WatchlistService(string? filePath = null)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath) ? DefaultPath : filePath;
    }

    public static string DefaultPath => Path.Combine(AppInfo.DataDirectory, "watchlist", "watchlist.json");

    public string FilePath { get; }

    public string? LastError { get; private set; }

    /// <summary>Reads the document. A missing, locked or corrupt file degrades to an empty watchlist.</summary>
    public WatchlistDocument Load()
    {
        lock (_gate)
        {
            return LoadUnlocked();
        }
    }

    /// <summary>
    /// Adds one folder or executable and captures its first fingerprint. Rejects duplicates,
    /// missing paths and the <see cref="MaxEntries"/> cap instead of silently dropping the target.
    /// </summary>
    public OperationOutcome Add(string path)
    {
        try { return AddCore(path); }
        catch (Exception ex) { LastError = ex.Message; return OperationOutcome.Fail("Watchlist update failed: " + ex.Message); }
    }

    private OperationOutcome AddCore(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return OperationOutcome.Fail("No path was supplied.");
        }

        string fullPath;

        try
        {
            fullPath = Path.GetFullPath(path.Trim().Trim('"'));
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Invalid path: " + ex.Message);
        }

        bool isDirectory = Directory.Exists(fullPath);
        bool isFile = File.Exists(fullPath);

        if (!isDirectory && !isFile)
        {
            return OperationOutcome.Fail("The selected path does not exist.");
        }

        if (isFile && !fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return OperationOutcome.Fail("Only an .exe file or an application folder can be watched.");
        }

        var entry = new WatchlistEntry
        {
            Id = Guid.NewGuid().ToString("N"),
            Path = fullPath,
            Label = BuildLabel(fullPath, isDirectory),
            AddedUtc = DateTime.UtcNow
        };

        WatchlistSnapshot? snapshot = CaptureSnapshot(entry);

        if (snapshot is null)
        {
            return OperationOutcome.Fail(
                "The target could not be fingerprinted. Select an .exe or a folder that contains one.");
        }

        lock (_gate)
        {
            using var transaction = PersistentFile.Acquire(FilePath);
            WatchlistDocument document = LoadUnlocked();
            if (LastError is not null) return OperationOutcome.Fail("Watchlist could not be read: " + LastError);

            if (document.Entries.Any(entry =>
                    string.Equals(entry.Path, fullPath, StringComparison.OrdinalIgnoreCase)))
            {
                return OperationOutcome.Fail("This target is already on the watchlist.");
            }

            if (document.Entries.Count >= MaxEntries)
            {
                return OperationOutcome.Fail(
                    $"The watchlist holds at most {MaxEntries} targets. Remove one before adding another.");
            }

            document.Entries.Add(entry);
            document.Snapshots.RemoveAll(item => item.EntryId == entry.Id);
            document.Snapshots.Add(snapshot);
            document.UpdatedUtc = DateTime.UtcNow;

            SaveUnlocked(document);
            if (LastError is not null) return OperationOutcome.Fail("Watchlist could not be saved: " + LastError);

            return OperationOutcome.Ok(
                $"Watching {entry.Label} — {snapshot.Dependencies.Count} dependencies fingerprinted.", 1);
        }
    }

    public OperationOutcome Remove(string entryId)
    {
        try { return RemoveCore(entryId); }
        catch (Exception ex) { LastError = ex.Message; return OperationOutcome.Fail("Watchlist update failed: " + ex.Message); }
    }

    private OperationOutcome RemoveCore(string entryId)
    {
        if (string.IsNullOrWhiteSpace(entryId))
        {
            return OperationOutcome.Fail("No watchlist entry was selected.");
        }

        lock (_gate)
        {
            using var transaction = PersistentFile.Acquire(FilePath);
            WatchlistDocument document = LoadUnlocked();
            if (LastError is not null) return OperationOutcome.Fail("Watchlist could not be read: " + LastError);
            WatchlistEntry? entry = document.Entries.FirstOrDefault(item =>
                string.Equals(item.Id, entryId, StringComparison.Ordinal));

            if (entry is null)
            {
                return OperationOutcome.Fail("The watchlist entry no longer exists.");
            }

            document.Entries.Remove(entry);
            document.Snapshots.RemoveAll(item => string.Equals(item.EntryId, entryId, StringComparison.Ordinal));
            document.UpdatedUtc = DateTime.UtcNow;
            SaveUnlocked(document);
            if (LastError is not null) return OperationOutcome.Fail("Watchlist could not be saved: " + LastError);

            return OperationOutcome.Ok($"Stopped watching {entry.Label}.", 1);
        }
    }

    /// <summary>
    /// Re-fingerprints every watched target, compares it with the stored snapshot and returns the
    /// differences. The new snapshot is stored only when its target scanned successfully, so an
    /// unplugged drive or a temporarily missing game does not erase the baseline.
    /// </summary>
    public WatchlistCheckResult CheckAll()
    {
        WatchlistDocument document;
        List<WatchlistEntry> entries;

        lock (_gate)
        {
            document = LoadUnlocked();
            if (LastError is not null) throw new IOException("Watchlist could not be read: " + LastError);
            entries = document.Entries.ToList();
        }

        if (entries.Count == 0)
        {
            return new WatchlistCheckResult
            {
                EntriesChecked = 0,
                CheckedUtc = DateTime.UtcNow,
                Rows = new List<WatchlistRow>()
            };
        }

        var changes = new List<WatchlistChange>();
        var rows = new List<WatchlistRow>();
        var captured = new List<WatchlistSnapshot>();
        bool updated = false;

        foreach (WatchlistEntry entry in entries)
        {
            bool targetExists = Directory.Exists(entry.Path) || File.Exists(entry.Path);

            if (!targetExists)
            {
                changes.Add(new WatchlistChange
                {
                    Kind = WatchlistChangeKinds.TargetMissing,
                    Severity = WatchlistSeverities.Error,
                    Subject = entry.Label,
                    EntryLabel = entry.Label,
                    TargetPath = entry.Path,
                    Message = entry.Label + " is no longer at " + entry.Path + "."
                });

                rows.Add(new WatchlistRow
                {
                    EntryId = entry.Id,
                    Label = entry.Label,
                    PathText = entry.Path,
                    StatusText = "MISSING",
                    DetailText = "The watched path does not exist. Reconnect the drive or remove the entry.",
                    StatusBrushHex = "#EF4444"
                });

                continue;
            }

            WatchlistSnapshot? current = CaptureSnapshot(entry);
            if (current is null)
            {
                rows.Add(new WatchlistRow
                {
                    EntryId = entry.Id,
                    Label = entry.Label,
                    PathText = entry.Path,
                    StatusText = "NOT SCANNED",
                    DetailText = "No executable could be fingerprinted at this path.",
                    StatusBrushHex = "#F59E0B"
                });

                continue;
            }

            WatchlistSnapshot? previous = document.Snapshots.FirstOrDefault(snapshot =>
                string.Equals(snapshot.EntryId, entry.Id, StringComparison.Ordinal));

            List<WatchlistChange> entryChanges = previous is null
                ? new List<WatchlistChange>()
                : Compare(entry, previous, current);

            changes.AddRange(entryChanges);

            rows.Add(new WatchlistRow
            {
                EntryId = entry.Id,
                Label = entry.Label,
                PathText = entry.Path,
                StatusText = entryChanges.Count == 0
                    ? "UNCHANGED"
                    : entryChanges.Any(change => change.Severity == WatchlistSeverities.Error)
                        ? "CHANGED"
                        : "CHECK",
                DetailText = entryChanges.Count == 0
                    ? current.Dependencies.Count + " dependencies · " + current.Runtimes.Count +
                      " runtimes · fingerprinted " + current.CapturedUtc.ToLocalTime().ToString("HH:mm")
                    : string.Join("  ·  ", entryChanges.Select(change => change.Message).Distinct().Take(2)),
                StatusBrushHex = entryChanges.Count == 0
                    ? "#10B981"
                    : entryChanges.Any(change => change.Severity == WatchlistSeverities.Error)
                        ? "#EF4444"
                        : "#F59E0B"
            });

            document.Snapshots.RemoveAll(snapshot =>
                string.Equals(snapshot.EntryId, entry.Id, StringComparison.Ordinal));
            document.Snapshots.Add(current);
            captured.Add(current);
            updated = true;
        }

        if (updated)
        {
            lock (_gate)
            {
                using var transaction = PersistentFile.Acquire(FilePath);
                WatchlistDocument latest = LoadUnlocked();
                if (LastError is not null) throw new IOException("Watchlist could not be read: " + LastError);
                foreach (var snapshot in captured)
                {
                    var original = entries.First(entry => entry.Id == snapshot.EntryId);
                    if (!latest.Entries.Any(entry => entry.Id == original.Id && entry.Path == original.Path)) continue;
                    var baseline = latest.Snapshots.FirstOrDefault(item => item.EntryId == snapshot.EntryId);
                    if (baseline is not null && baseline.CapturedUtc > snapshot.CapturedUtc) continue;
                    latest.Snapshots.RemoveAll(item => item.EntryId == snapshot.EntryId);
                    latest.Snapshots.Add(snapshot);
                }
                latest.UpdatedUtc = DateTime.UtcNow;
                SaveUnlocked(latest);
                if (LastError is not null) throw new IOException("Watchlist could not be saved: " + LastError);
            }
        }

        return new WatchlistCheckResult
        {
            EntriesChecked = entries.Count,
            CheckedUtc = DateTime.UtcNow,
            Changes = changes,
            Rows = rows
        };
    }

    public Task<WatchlistCheckResult> CheckAllAsync() => Task.Run(CheckAll);

    /// <summary>Pure comparison used by the service and by tests.</summary>
    internal static List<WatchlistChange> Compare(
        WatchlistEntry entry,
        WatchlistSnapshot previous,
        WatchlistSnapshot current)
    {
        var changes = new List<WatchlistChange>();

        Dictionary<string, WatchlistDependencyState> before = previous.Dependencies
            .GroupBy(dependency => dependency.DllName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);

        Dictionary<string, WatchlistDependencyState> now = current.Dependencies
            .GroupBy(dependency => dependency.DllName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var pair in now)
        {
            string name = pair.Key;
            DependencyStatus status = ParseStatus(pair.Value.Status);
            WatchlistDependencyState? old = before.GetValueOrDefault(name);
            DependencyStatus? oldStatus = old is null ? null : ParseStatus(old.Status);
            bool hadProblemBefore = old is not null && oldStatus != DependencyStatus.OkSystem;
            bool newProblem = oldStatus != status;

            if (status == DependencyStatus.Missing && newProblem)
            {
                changes.Add(new WatchlistChange
                {
                    Kind = WatchlistChangeKinds.MissingDll,
                    Severity = WatchlistSeverities.Error,
                    Subject = name,
                    EntryLabel = entry.Label,
                    TargetPath = entry.Path,
                    Message = name + " is missing"
                });
            }
            else if (status == DependencyStatus.ArchitectureMismatch && newProblem)
            {
                changes.Add(new WatchlistChange
                {
                    Kind = WatchlistChangeKinds.ArchitectureMismatch,
                    Severity = WatchlistSeverities.Error,
                    Subject = name,
                    EntryLabel = entry.Label,
                    TargetPath = entry.Path,
                    Message = name + " has the wrong architecture (0xc000007b)"
                });
            }
            else if (status == DependencyStatus.CorruptedImage && newProblem)
            {
                changes.Add(new WatchlistChange
                {
                    Kind = WatchlistChangeKinds.CorruptedDll,
                    Severity = WatchlistSeverities.Error,
                    Subject = name,
                    EntryLabel = entry.Label,
                    TargetPath = entry.Path,
                    Message = name + " is corrupted or truncated"
                });
            }
            else if (old is not null && old.IsLocalFile && !pair.Value.IsLocalFile && hadProblemBefore)
            {
                changes.Add(new WatchlistChange
                {
                    Kind = WatchlistChangeKinds.ShadowLayerChanged,
                    Severity = WatchlistSeverities.Warning,
                    Subject = name,
                    EntryLabel = entry.Label,
                    TargetPath = entry.Path,
                    Message = name + " is no longer provided by the application folder"
                });
            }
        }

        Dictionary<string, WatchlistRuntimeState> runtimesBefore = previous.Runtimes
            .GroupBy(runtime => runtime.Name + "|" + runtime.Architecture, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);

        foreach (WatchlistRuntimeState runtime in current.Runtimes)
        {
            string key = runtime.Name + "|" + runtime.Architecture;

            if (runtime.Installed ||
                !runtimesBefore.TryGetValue(key, out WatchlistRuntimeState? old) ||
                !old.Installed)
            {
                continue;
            }

            changes.Add(new WatchlistChange
            {
                Kind = WatchlistChangeKinds.RuntimeLost,
                Severity = WatchlistSeverities.Error,
                Subject = runtime.Name + " (" + runtime.Architecture + ")",
                EntryLabel = entry.Label,
                TargetPath = entry.Path,
                Message = runtime.Name + " (" + runtime.Architecture + ") is no longer installed"
            });
        }

        return changes;
    }

    private WatchlistSnapshot? CaptureSnapshot(WatchlistEntry entry)
    {
        try
        {
            var audit = new DependencyAuditService();
            DependencyAuditResult result = audit.Audit(entry.Path);

            if (!result.Success || result.TargetImage is null ||
                string.IsNullOrWhiteSpace(result.TargetExecutable))
            {
                return null;
            }

            var snapshot = new WatchlistSnapshot
            {
                EntryId = entry.Id,
                TargetExecutable = result.TargetExecutable,
                Architecture = result.TargetImage.ArchitectureText,
                CapturedUtc = DateTime.UtcNow
            };

            foreach (DependencyFinding finding in result.Findings)
            {
                if (finding.IsDelayLoad)
                {
                    continue;
                }

                snapshot.Dependencies.Add(new WatchlistDependencyState
                {
                    DllName = finding.DllName,
                    Status = finding.Status.ToString(),
                    ResolvedPath = finding.ResolvedPath,
                    SizeBytes = TryGetSize(finding.ResolvedPath),
                    IsLocalFile = finding.IsLocalFile
                });
            }

            foreach (InstalledRuntime runtime in result.InstalledRuntimes)
            {
                snapshot.Runtimes.Add(new WatchlistRuntimeState
                {
                    Name = runtime.Name,
                    Architecture = runtime.ArchitectureText,
                    Installed = runtime.Installed
                });
            }

            return snapshot;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            return null;
        }
    }

    private static long? TryGetSize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            var info = new FileInfo(path);
            return info.Exists ? info.Length : null;
        }
        catch
        {
            return null;
        }
    }

    private static DependencyStatus ParseStatus(string? status)
        => Enum.TryParse(status, ignoreCase: true, out DependencyStatus parsed)
            ? parsed
            : DependencyStatus.OkSystem;

    private static string BuildLabel(string fullPath, bool isDirectory)
    {
        try
        {
            string trimmed = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string name = isDirectory ? Path.GetFileName(trimmed) : Path.GetFileNameWithoutExtension(trimmed);
            return string.IsNullOrWhiteSpace(name) ? fullPath : name;
        }
        catch
        {
            return fullPath;
        }
    }

    private WatchlistDocument LoadUnlocked()
    {
        LastError = null;
        try
        {
            if (!File.Exists(FilePath))
            {
                return new WatchlistDocument();
            }

            WatchlistDocument? document = JsonSerializer.Deserialize<WatchlistDocument>(
                File.ReadAllText(FilePath),
                SerializerOptions);

            if (document is null) throw new InvalidDataException("The watchlist document is empty or invalid.");

            document.Entries.RemoveAll(entry => string.IsNullOrWhiteSpace(entry.Id) ||
                                                string.IsNullOrWhiteSpace(entry.Path));
            return document;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            return new WatchlistDocument();
        }
    }

    private void SaveUnlocked(WatchlistDocument document)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath) ?? AppInfo.DataDirectory);
            PersistentFile.Write(FilePath, JsonSerializer.Serialize(document, SerializerOptions));
            LastError = null;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
    }
}

/// <summary>Process-wide watchlist shared by the shell and CoreFixLib.</summary>
public static class AppWatchlist
{
    public static WatchlistService Default { get; } = new();
}
