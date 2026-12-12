namespace WhyCantIDelete.Models;

/// <summary>
/// File identity of one handle captured during the NT handle scan. The pair of volume
/// serial number and file index is stable for a file object on one volume, so a reused
/// handle ID that points at another file fails the action-time comparison.
/// </summary>
/// <param name="Handle">Handle value inside the owning process.</param>
/// <param name="VolumeSerialNumber">Volume serial number from BY_HANDLE_FILE_INFORMATION.</param>
/// <param name="FileIndexHigh">High part of the file index.</param>
/// <param name="FileIndexLow">Low part of the file index.</param>
public sealed record HandleFileIdentity(
    IntPtr Handle,
    uint VolumeSerialNumber,
    uint FileIndexHigh,
    uint FileIndexLow)
{
    /// <summary>True when the observed identity is the same file object.</summary>
    public bool Matches(uint volumeSerialNumber, uint fileIndexHigh, uint fileIndexLow)
        => VolumeSerialNumber == volumeSerialNumber
           && FileIndexHigh == fileIndexHigh
           && FileIndexLow == fileIndexLow;

    public string Describe()
        => $"{VolumeSerialNumber:X8}:{FileIndexHigh:X8}{FileIndexLow:X8}";
}
