namespace WhyCantIDelete.Models;

/// <summary>
/// A Windows service attributed to a locking process (usually svchost.exe).
/// Populated by the SCM enumeration and enriched through QueryServiceConfigW.
/// </summary>
public sealed class ServiceInfo
{
    public string Name { get; init; } = string.Empty;

    public string DisplayName { get; init; } = string.Empty;

    public int ProcessId { get; init; }

    public bool CanStop { get; init; }

    public bool IsProtected { get; init; }

    public uint State { get; init; }

    public string Label => string.IsNullOrWhiteSpace(DisplayName) ||
                           string.Equals(Name, DisplayName, StringComparison.OrdinalIgnoreCase)
        ? Name
        : $"{DisplayName} ({Name})";

    public string StateText => State switch
    {
        1 => "Stopped",
        2 => "Start pending",
        3 => "Stop pending",
        4 => "Running",
        5 => "Continue pending",
        6 => "Pause pending",
        7 => "Paused",
        _ => "Unknown"
    };

    public string ActionText => IsProtected
        ? "Protected service — stopping is blocked"
        : CanStop
            ? "Stoppable"
            : "This service does not accept Stop";
}
