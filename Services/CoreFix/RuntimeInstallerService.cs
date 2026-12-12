using System.Diagnostics;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Principal;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>One real progress observation from <see cref="RuntimeInstallerService"/>.</summary>
public sealed class RuntimeInstallProgress
{
    /// <summary>"Downloading", "Installing", "Completed" or "Failed".</summary>
    public string Stage { get; init; } = string.Empty;

    /// <summary>
    /// Real completion percentage (0–100) when the server reported Content-Length,
    /// or <c>null</c> when the total size is unknown / during the silent install phase.
    /// </summary>
    public double? Percentage { get; init; }

    public string StatusText { get; init; } = string.Empty;
}

/// <summary>
/// Downloads an official redistributable binary over HTTP with genuine byte-accurate progress
/// and runs it with the vendor's silent switches. Every stage reflects an observed fact: the
/// percentage comes from received bytes against Content-Length, and success comes from the
/// installer's real process exit code. Nothing here is simulated.
/// </summary>
public sealed class RuntimeInstallerService
{
    private const long MinimumInstallerBytes = 10240;
    internal const long MaximumInstallerBytes = 512L * 1024 * 1024;
    private const int DownloadBufferSize = 65536;
    private const string UserAgentValue = "CoreFixKit/1.0";

    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(5);

    private static readonly HttpClient Client = CreateClient();

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = DownloadTimeout };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgentValue);
        return client;
    }

    /// <summary>Protected parent for per-installation staging directories.</summary>
    public static string RuntimeCacheDirectory
        => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "CoreFixKit-RuntimeCache");

    /// <summary>
    /// Downloads and silently installs one runtime package. Requires an elevated process: an
    /// unelevated caller is rejected before any network access or disk write.
    /// </summary>
    public async Task<OperationOutcome> DownloadAndInstallAsync(
        RuntimePackageSpec package,
        bool isAdministrator,
        IProgress<RuntimeInstallProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(package);

        if (!isAdministrator)
        {
            return Fail(progress, "Administrator privileges are required to install system runtimes.");
        }

        if (!package.SupportsSilentInstall)
        {
            return Fail(progress, "This component does not have an automated silent installer.");
        }

        if (!ProcessInspector.IsAdministrator)
            return Fail(progress, "Administrator privileges are required to install system runtimes.");

        string installerFileName = Path.GetFileName(package.InstallerFileName);

        if (string.IsNullOrWhiteSpace(installerFileName))
        {
            return Fail(progress, "The package does not declare an installer file name.");
        }

        if (package.PackageId is not ("vc2005" or "vc2008" or "vc2010" or "vc2012" or "vc2013" or "vc2015plus" or "dotnet8-desktop"))
            return Fail(progress, "This package has no configured installer publisher policy.");

        // Without a pinned digest the downloaded build cannot be compared with the exact bytes
        // this catalog ships for; refuse instead of silently skipping the check.
        if (!HasPinnedDigest(package))
        {
            return Fail(
                progress,
                "This package has no pinned SHA-256 digest, so its exact build cannot be verified. " +
                "Automated installation was blocked; use the official download page instead.");
        }
        if (!Uri.TryCreate(package.DirectDownloadUrl, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
            return Fail(progress, "An HTTPS installer URL is required.");

        string staging = Path.Combine(RuntimeCacheDirectory, "CoreFixKit-runtime-" + Guid.NewGuid().ToString("N"));
        string installerPath = Path.Combine(staging, installerFileName);
        string partialPath = installerPath + ".partial";

        try
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            foreach (WellKnownSidType type in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
            {
                security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(type, null),
                    FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            }
            var cache = new DirectoryInfo(RuntimeCacheDirectory);
            cache.Create(security);
            using var pinnedCache = NativeMethods.CreateFileW(RuntimeCacheDirectory, 0x80,
                NativeMethods.FILE_SHARE_READ, IntPtr.Zero, NativeMethods.OPEN_EXISTING,
                NativeMethods.FILE_FLAG_BACKUP_SEMANTICS | NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (pinnedCache.IsInvalid || (cache.Attributes & FileAttributes.ReparsePoint) != 0)
                return Fail(progress, "The installer cache could not be secured.");
            cache.SetAccessControl(security);
            new DirectoryInfo(staging).Create(security);

            OperationOutcome? downloadFailure = await DownloadAsync(
                package.DirectDownloadUrl!,
                installerFileName,
                partialPath,
                progress,
                cancellationToken).ConfigureAwait(false);

            if (downloadFailure is not null)
            {
                return downloadFailure;
            }

            long downloadedLength = new FileInfo(partialPath).Length;

            if (downloadedLength <= MinimumInstallerBytes)
            {
                return Fail(
                    progress,
                    "The downloaded installer is only " + downloadedLength +
                    " bytes — the server returned an error page instead of the redistributable.");
            }

            File.Move(partialPath, installerPath);
            // Keep the verified bytes immutable until the installer has exited.
            using var verifiedFile = new FileStream(installerPath, FileMode.Open, FileAccess.Read, FileShare.Read);

            // Trust gate: the bytes must hash and carry a trusted Authenticode signature before
            // anything is executed. A tampered download is rejected here, not after install.
            progress?.Report(new RuntimeInstallProgress
            {
                Stage = "Verifying",
                Percentage = null,
                StatusText = "Verifying the SHA-256 digest and Authenticode signature of " + installerFileName + "..."
            });

            InstallerIntegrityResult integrity = InstallerIntegrity.Verify(installerPath);

            // A pinned digest for a fixed vendor build is compared before any process creation.
            if (!string.IsNullOrWhiteSpace(package.ExpectedSha256) &&
                !string.Equals(package.ExpectedSha256.Trim(), integrity.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return Fail(
                    progress,
                    "The installer SHA-256 does not match the pinned digest for this package. Expected " +
                    package.ExpectedSha256.Trim() + ", observed " + integrity.Sha256 +
                    ". Nothing was executed.");
            }

            if (!InstallerIntegrity.IsAcceptable(integrity) ||
                !string.Equals(integrity.SignerCommonName, "Microsoft Corporation", StringComparison.Ordinal))
            {
                return Fail(
                    progress,
                    "The downloaded installer was rejected before execution. " + integrity.SummaryText);
            }

            progress?.Report(new RuntimeInstallProgress
            {
                Stage = "Installing",
                Percentage = null,
                StatusText = "Installing " + installerFileName + " silently..."
            });

            int exitCode = await RunInstallerAsync(
                installerPath,
                package.SilentInstallArgs!,
                cancellationToken).ConfigureAwait(false);

            OperationOutcome outcome = InterpretExitCode(exitCode);

            if (outcome.Success)
            {
                bool recorded = ActionLog.Default.Record(
                    ActionKinds.RuntimeInstall,
                    package.DisplayName,
                    "SHA-256 " + integrity.Sha256 + "  ·  " + integrity.SignerCommonName +
                    "  ·  installer exit code " + exitCode);
                ActionLog.WithRecordResult(outcome, recorded);
            }

            progress?.Report(new RuntimeInstallProgress
            {
                Stage = outcome.Success ? "Completed" : "Failed",
                Percentage = outcome.Success ? 100d : null,
                StatusText = outcome.Message
            });

            return outcome;
        }
        catch (OperationCanceledException)
        {
            return Fail(progress, cancellationToken.IsCancellationRequested
                ? "Cancelled before installer launch."
                : "The installer download exceeded its five-minute deadline.");
        }
        catch (HttpRequestException ex)
        {
            return Fail(progress, "Download failed: " + ex.Message);
        }
        catch (IOException ex)
        {
            return Fail(progress, "File operation failed: " + ex.Message);
        }
        catch (UnauthorizedAccessException ex)
        {
            return Fail(progress, "Access denied while staging the installer: " + ex.Message);
        }
        catch (InvalidOperationException ex)
        {
            return Fail(progress, "Installer could not be started: " + ex.Message);
        }
        finally
        {
            TryDelete(partialPath);
            TryDelete(installerPath);
            try { Directory.Delete(staging, recursive: false); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>
    /// Streams the installer to disk, reporting progress from real received bytes against the
    /// server's Content-Length. Returns <c>null</c> on success or a failure outcome.
    /// </summary>
    internal static async Task<OperationOutcome?> DownloadAsync(
        string url,
        string installerFileName,
        string destinationPath,
        IProgress<RuntimeInstallProgress>? progress,
        CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(DownloadTimeout);
        cancellationToken = deadline.Token;
        using HttpResponseMessage response = await Client.GetAsync(
            url,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            return OperationOutcome.Fail(
                "The download server returned HTTP " + (int)response.StatusCode +
                " (" + (response.ReasonPhrase ?? "unknown reason") + ").");
        }

        long? totalBytes = response.Content.Headers.ContentLength;
        if (totalBytes > MaximumInstallerBytes)
            return Fail(progress, "The installer exceeds the 512 MiB download limit.");

        progress?.Report(new RuntimeInstallProgress
        {
            Stage = "Downloading",
            Percentage = 0d,
            StatusText = "Downloading " + installerFileName +
                         (totalBytes is > 0 ? " (" + FormatBytes(totalBytes.Value) + ")..." : "...")
        });

        await using Stream source = await response.Content
            .ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);

        await using (var destination = new FileStream(
                         destinationPath,
                         FileMode.Create,
                         FileAccess.Write,
                         FileShare.None,
                         DownloadBufferSize,
                         useAsync: true))
        {
            byte[] buffer = new byte[DownloadBufferSize];
            long receivedBytes = 0;
            int read;

            while ((read = await source
                       .ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                       .ConfigureAwait(false)) > 0)
            {
                if (receivedBytes > MaximumInstallerBytes - read)
                    return Fail(progress, "The installer exceeds the 512 MiB download limit.");
                await destination
                    .WriteAsync(buffer.AsMemory(0, read), cancellationToken)
                    .ConfigureAwait(false);

                receivedBytes += read;

                progress?.Report(new RuntimeInstallProgress
                {
                    Stage = "Downloading",
                    Percentage = totalBytes is > 0
                        ? Math.Clamp(receivedBytes * 100d / totalBytes.Value, 0d, 100d)
                        : null,
                    StatusText = "Downloading " + installerFileName + " (" +
                                 FormatBytes(receivedBytes) +
                                 (totalBytes is > 0 ? " / " + FormatBytes(totalBytes.Value) : string.Empty) +
                                 ")..."
                });
            }
            if (totalBytes is long expected && receivedBytes != expected)
                return Fail(progress, "The installer response ended before the declared length was received.");
        }

        return null;
    }

    private static async Task<int> RunInstallerAsync(
        string installerPath,
        string silentArguments,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var startInfo = new ProcessStartInfo
        {
            FileName = installerPath,
            Arguments = silentArguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = Path.GetDirectoryName(installerPath)!
        };

        using Process? process = Process.Start(startInfo);

        if (process is null)
        {
            throw new InvalidOperationException("the process did not start");
        }

        await process.WaitForExitAsync().ConfigureAwait(false);
        return process.ExitCode;
    }

    /// <summary>
    /// Maps a real installer exit code to an outcome: 0 = installed, 3010/1641 = installed but a
    /// reboot completes registration, 1638 = a newer or matching version is already present,
    /// 1602 = the user cancelled the installer UI.
    /// </summary>
    internal static OperationOutcome InterpretExitCode(int exitCode) => exitCode switch
    {
        0 => OperationOutcome.Ok("Installed successfully."),
        3010 => OperationOutcome.Ok("Installed successfully. A system restart may be required to complete registration."),
        1641 => OperationOutcome.Ok("Installed successfully. A system restart may be required to complete registration."),
        1638 => OperationOutcome.Ok("A newer or matching version is already installed."),
        1602 => OperationOutcome.Fail("Runtime installation was cancelled."),
        _ => OperationOutcome.Fail(
            "Installer exited with code " + exitCode + " (0x" + exitCode.ToString("X") + ").")
    };

    /// <summary>True when the package carries a pinned digest; automation is refused otherwise.</summary>
    internal static bool HasPinnedDigest(RuntimePackageSpec package)
        => !string.IsNullOrWhiteSpace(package.ExpectedSha256);

    private static OperationOutcome Fail(IProgress<RuntimeInstallProgress>? progress, string message)
    {
        progress?.Report(new RuntimeInstallProgress
        {
            Stage = "Failed",
            Percentage = null,
            StatusText = message
        });

        return OperationOutcome.Fail(message);
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes >= 1024L * 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d * 1024d)).ToString("0.00") + " GB";
        }

        if (bytes >= 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d)).ToString("0.0") + " MB";
        }

        if (bytes >= 1024L)
        {
            return (bytes / 1024d).ToString("0.0") + " KB";
        }

        return bytes + " B";
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // A leftover protected staging file must never fail a completed installation.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
