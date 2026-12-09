using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Serialization;
using System.Windows.Media;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Models;

/// <summary>
/// One persisted crash record. This is the CoreFixKit crash diary schema
/// (<c>historyVersion</c> 1.0), deliberately separate from the frozen CoreFix report schema 1.2.
/// </summary>
public sealed class CrashHistoryEntry
{
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush MutedBrush = Frozen("#8B92A0");

    public string HistoryVersion { get; init; } = CrashHistorySchema.Version;

    public string Id { get; init; } = string.Empty;

    public DateTime RecordedAtUtc { get; init; }

    public string SourcePath { get; init; } = string.Empty;

    /// <summary>WER, DUMP or LIVE.</summary>
    public string Source { get; init; } = string.Empty;

    public DateTime? EventTimeUtc { get; init; }

    public string ApplicationName { get; init; } = string.Empty;

    public string ApplicationPath { get; init; } = string.Empty;

    public uint? ExceptionCode { get; init; }

    public string ExceptionName { get; init; } = string.Empty;

    public string FaultingModule { get; init; } = string.Empty;

    public string Headline { get; init; } = string.Empty;

    public string Severity { get; init; } = "Info";

    public int ErrorCount { get; init; }

    [JsonIgnore]
    public string ApplicationText => string.IsNullOrWhiteSpace(ApplicationName)
        ? "Unknown application"
        : ApplicationName;

    [JsonIgnore]
    public string CodeText => ExceptionCode is null
        ? "—"
        : "0x" + ExceptionCode.Value.ToString("X8", CultureInfo.InvariantCulture);

    [JsonIgnore]
    public string FaultingModuleText => string.IsNullOrWhiteSpace(FaultingModule)
        ? "Faulting module not recorded"
        : FaultingModule;

    [JsonIgnore]
    public string SubtitleText => FaultingModuleText + "  ·  " + CodeText;

    [JsonIgnore]
    public DateTime DisplayTimeLocal => (EventTimeUtc ?? RecordedAtUtc).ToLocalTime();

    [JsonIgnore]
    public string TimeText => DisplayTimeLocal.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    [JsonIgnore]
    public string SourceText => Source switch
    {
        "WER" => "WER",
        "DUMP" => "DUMP",
        "LIVE" => "LIVE",
        _ => "—"
    };

    [JsonIgnore]
    public Brush SeverityBrush => Severity switch
    {
        "Error" => RoseBrush,
        "Warning" => AmberBrush,
        "Success" => EmeraldBrush,
        _ => MutedBrush
    };

    [JsonIgnore]
    public bool HasSourceFile => !string.IsNullOrWhiteSpace(SourcePath) && System.IO.File.Exists(SourcePath);

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Version markers for the crash diary file format.</summary>
public static class CrashHistorySchema
{
    public const string Version = "1.0";
}

/// <summary>Aggregate view of the diary shown above the list.</summary>
public sealed class CrashHistoryStats
{
    public int Total { get; init; }

    public int Last30Days { get; init; }

    public int ApplicationCount { get; init; }

    public string TopModule { get; init; } = string.Empty;

    public string TopCode { get; init; } = string.Empty;

    public string SummaryText
    {
        get
        {
            if (Total == 0)
            {
                return "No crash has been recorded yet.";
            }

            var parts = new List<string>
            {
                Total + (Total == 1 ? " crash" : " crashes"),
                Last30Days + " in the last 30 days",
                ApplicationCount + (ApplicationCount == 1 ? " application" : " applications")
            };

            if (!string.IsNullOrWhiteSpace(TopModule))
            {
                parts.Add("most frequent module: " + TopModule);
            }

            if (!string.IsNullOrWhiteSpace(TopCode))
            {
                parts.Add("most frequent code: " + TopCode);
            }

            return string.Join("  ·  ", parts);
        }
    }

    /// <summary>Builds the summary from recorded entries. Pure, so it is directly testable.</summary>
    public static CrashHistoryStats Build(IReadOnlyList<CrashHistoryEntry> entries, DateTime nowUtc)
    {
        if (entries.Count == 0)
        {
            return new CrashHistoryStats();
        }

        DateTime threshold = nowUtc.AddDays(-30);

        string topModule = entries
            .Where(entry => !string.IsNullOrWhiteSpace(entry.FaultingModule))
            .GroupBy(entry => entry.FaultingModule, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(group => group.Count())
            .ThenBy(group => group.Key, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.Key)
            .FirstOrDefault() ?? string.Empty;

        string topCode = entries
            .Where(entry => entry.ExceptionCode is not null)
            .GroupBy(entry => entry.ExceptionCode!.Value)
            .OrderByDescending(group => group.Count())
            .ThenBy(group => group.Key)
            .Select(group => "0x" + group.Key.ToString("X8", CultureInfo.InvariantCulture))
            .FirstOrDefault() ?? string.Empty;

        return new CrashHistoryStats
        {
            Total = entries.Count,
            Last30Days = entries.Count(entry => entry.DisplayTimeLocal.ToUniversalTime() >= threshold),
            ApplicationCount = entries
                .Select(entry => string.IsNullOrWhiteSpace(entry.ApplicationPath)
                    ? entry.ApplicationName
                    : entry.ApplicationPath)
                .Where(name => !string.IsNullOrWhiteSpace(name))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count(),
            TopModule = topModule,
            TopCode = topCode
        };
    }
}
