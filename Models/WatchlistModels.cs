using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Serialization;
using System.Windows.Media;

namespace WhyCantIDelete.Models;

/// <summary>
/// Watchlist file format marker. This schema is deliberately separate from the CoreFix report
/// schema 1.2, the crash diary 1.0 and the frozen DeleteFix 1.1 payload.
/// </summary>
public static class WatchlistSchema
{
    public const string Version = "1.0";
}

/// <summary>One watched application/game folder or executable.</summary>
public sealed class WatchlistEntry
{
    public string Id { get; init; } = string.Empty;

    public string Path { get; init; } = string.Empty;

    public string Label { get; init; } = string.Empty;

    public DateTime AddedUtc { get; init; }

    [JsonIgnore]
    public string PathText => Path;

    [JsonIgnore]
    public string AddedText => AddedUtc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    [JsonIgnore]
    public bool IsDirectory
    {
        get
        {
            try
            {
                return System.IO.Directory.Exists(Path);
            }
            catch
            {
                return false;
            }
        }
    }
}

/// <summary>One resolved dependency recorded inside a watchlist fingerprint.</summary>
public sealed class WatchlistDependencyState
{
    public string DllName { get; init; } = string.Empty;

    /// <summary>Persisted <see cref="DependencyStatus"/> name.</summary>
    public string Status { get; init; } = string.Empty;

    public string? ResolvedPath { get; init; }

    public long? SizeBytes { get; init; }

    public bool IsLocalFile { get; init; }
}

/// <summary>One redistributable observed at fingerprint time.</summary>
public sealed class WatchlistRuntimeState
{
    public string Name { get; init; } = string.Empty;

    public string Architecture { get; init; } = string.Empty;

    public bool Installed { get; init; }
}

/// <summary>Fingerprint of one watched target at a point in time.</summary>
public sealed class WatchlistSnapshot
{
    public string EntryId { get; init; } = string.Empty;

    public string TargetExecutable { get; init; } = string.Empty;

    public string Architecture { get; init; } = string.Empty;

    public DateTime CapturedUtc { get; init; }

    public List<WatchlistDependencyState> Dependencies { get; init; } = new();

    public List<WatchlistRuntimeState> Runtimes { get; init; } = new();
}

/// <summary>On-disk watchlist document: entries plus their latest fingerprint.</summary>
public sealed class WatchlistDocument
{
    public string WatchlistVersion { get; init; } = WatchlistSchema.Version;

    public DateTime UpdatedUtc { get; set; }

    public List<WatchlistEntry> Entries { get; init; } = new();

    public List<WatchlistSnapshot> Snapshots { get; init; } = new();
}

/// <summary>Severities a watchlist change can carry.</summary>
public static class WatchlistSeverities
{
    public const string Error = "Error";
    public const string Warning = "Warning";
    public const string Info = "Info";
}

/// <summary>Stable change kinds produced by a watchlist comparison.</summary>
public static class WatchlistChangeKinds
{
    public const string MissingDll = "MissingDll";
    public const string CorruptedDll = "CorruptedDll";
    public const string ArchitectureMismatch = "ArchitectureMismatch";
    public const string RuntimeLost = "RuntimeLost";
    public const string TargetMissing = "TargetMissing";
    public const string ShadowLayerChanged = "ShadowLayerChanged";
}

/// <summary>One detected difference between a stored fingerprint and the live machine.</summary>
public sealed class WatchlistChange
{
    public string Kind { get; init; } = string.Empty;

    public string Severity { get; init; } = WatchlistSeverities.Error;

    /// <summary>DLL name, runtime name or the target path.</summary>
    public string Subject { get; init; } = string.Empty;

    public string EntryLabel { get; init; } = string.Empty;

    public string TargetPath { get; init; } = string.Empty;

    public string Message { get; init; } = string.Empty;
}

/// <summary>A UI row for one watched target.</summary>
public sealed class WatchlistRow
{
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush MutedBrush = Frozen("#8B92A0");

    public string EntryId { get; init; } = string.Empty;

    public string Label { get; init; } = string.Empty;

    public string PathText { get; init; } = string.Empty;

    public string StatusText { get; init; } = "WATCHING";

    public string DetailText { get; init; } = string.Empty;

    public string StatusBrushHex { get; init; } = "#8B92A0";

    [JsonIgnore]
    public Brush StatusBrush => StatusBrushHex switch
    {
        "#10B981" => EmeraldBrush,
        "#F59E0B" => AmberBrush,
        "#EF4444" => RoseBrush,
        _ => MutedBrush
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Result of one watchlist audit, ready for the UI and the tray notification.</summary>
public sealed class WatchlistCheckResult
{
    public bool Success { get; init; } = true;

    public string? Error { get; init; }

    public int EntriesChecked { get; init; }

    public DateTime CheckedUtc { get; init; } = DateTime.UtcNow;

    public List<WatchlistChange> Changes { get; init; } = new();

    public List<WatchlistRow> Rows { get; init; } = new();

    public bool HasChanges => Changes.Count > 0;

    public string CheckedText => CheckedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    /// <summary>One line per distinct subject, with every affected watched target named.</summary>
    public string SummaryText
    {
        get
        {
            if (!Success)
            {
                return Error ?? "The watchlist check failed.";
            }

            if (EntriesChecked == 0)
            {
                return "No application is being watched yet.";
            }

            if (Changes.Count == 0)
            {
                return EntriesChecked + " watched target(s) unchanged since the last fingerprint.";
            }

            var lines = new List<string>();

            foreach (var group in GroupBySubject())
            {
                string targets = string.Join(", ", group.Value
                    .Select(change => change.EntryLabel)
                    .Where(label => !string.IsNullOrWhiteSpace(label))
                    .Distinct(StringComparer.OrdinalIgnoreCase));

                lines.Add(group.Key + (targets.Length > 0 ? " — " + targets : string.Empty));
            }

            return string.Join(Environment.NewLine, lines);
        }
    }

    /// <summary>Single-line notification body for the tray balloon.</summary>
    public string NotificationText
    {
        get
        {
            if (!HasChanges)
            {
                return string.Empty;
            }

            WatchlistChange first = Changes[0];
            int affected = Changes
                .Select(change => change.EntryLabel)
                .Where(label => !string.IsNullOrWhiteSpace(label))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            string text = first.Message;

            if (affected > 1)
            {
                text += " (" + affected + " watched targets affected)";
            }

            return text;
        }
    }

    /// <summary>Groups changes by kind and subject so the summary never repeats a DLL name.</summary>
    public Dictionary<string, List<WatchlistChange>> GroupBySubject()
    {
        var groups = new Dictionary<string, List<WatchlistChange>>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();

        foreach (WatchlistChange change in Changes)
        {
            string key = change.Subject;

            if (!groups.TryGetValue(key, out List<WatchlistChange>? list))
            {
                list = new List<WatchlistChange>();
                groups[key] = list;
                order.Add(key);
            }

            list.Add(change);
        }

        var ordered = new Dictionary<string, List<WatchlistChange>>(StringComparer.OrdinalIgnoreCase);
        foreach (string key in order)
        {
            ordered[key] = groups[key];
        }

        return ordered;
    }
}
