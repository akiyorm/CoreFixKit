using System.Diagnostics;
using System.IO;

namespace WhyCantIDelete.Services;

/// <summary>
/// Stages the downloaded release installer and starts it without a wizard. The installer closes
/// the running copy through Restart Manager, replaces the installed files and does not restart the
/// application after a silent install.
/// </summary>
public static class UpdateInstaller
{
    /// <summary>Upper bound for a downloaded installer (300 MB).</summary>
    public const long MaxInstallerBytes = 300L * 1024 * 1024;

    /// <summary>Inno Setup switches: no wizard, no message boxes, no restart, no start after setup.</summary>
    private const string SilentArguments =
        "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /NOCANCEL";

    /// <summary>Folder that holds the installer until it is started.</summary>
    public static string StagingDirectory => Path.Combine(Path.GetTempPath(), "CoreFixKit-update");

    /// <summary>File that records the version a silent install is about to write.</summary>
    public static string PendingInstallMarkerPath =>
        Path.Combine(StagingDirectory, "pending-install.txt");

    /// <summary>
    /// Records the version the installer must produce. The next start compares this value with
    /// the running build, so the update page can show a finished state after the restart.
    /// </summary>
    public static void MarkPendingInstall(string version)
    {
        try
        {
            Directory.CreateDirectory(StagingDirectory);
            File.WriteAllText(PendingInstallMarkerPath, version);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Without the marker the update still installs; only the finish state is skipped.
        }
    }

    /// <summary>Removes the marker without reading it, for a cancelled start.</summary>
    public static void ClearPendingInstall()
    {
        try
        {
            if (File.Exists(PendingInstallMarkerPath))
            {
                File.Delete(PendingInstallMarkerPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A stale marker is removed by the next update attempt.
        }
    }

    /// <summary>
    /// Reads and deletes the marker. Returns the expected version, or null when no silent
    /// install was pending.
    /// </summary>
    public static string? TakePendingInstall()
    {
        try
        {
            if (!File.Exists(PendingInstallMarkerPath))
            {
                return null;
            }

            string expected = File.ReadAllText(PendingInstallMarkerPath).Trim();
            File.Delete(PendingInstallMarkerPath);
            return expected.Length == 0 ? null : expected;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Removes an installer left behind by an earlier attempt. Failures are ignored.</summary>
    public static void ClearStaging()
    {
        try
        {
            if (Directory.Exists(StagingDirectory))
            {
                Directory.Delete(StagingDirectory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A stale installer in the temp folder does not block a new download.
        }
    }

    /// <summary>
    /// Starts the installer in silent mode. The installer asks Windows for elevation itself, so a
    /// cancelled consent prompt throws and the caller keeps the application open.
    /// </summary>
    public static void Launch(string installerPath)
    {
        if (string.IsNullOrWhiteSpace(installerPath) || !File.Exists(installerPath))
        {
            throw new FileNotFoundException(
                "The update installer is missing.", installerPath);
        }

        var startInfo = new ProcessStartInfo(installerPath, SilentArguments)
        {
            UseShellExecute = true,
            WorkingDirectory = Path.GetDirectoryName(installerPath) ?? StagingDirectory
        };

        Process.Start(startInfo);
    }
}
