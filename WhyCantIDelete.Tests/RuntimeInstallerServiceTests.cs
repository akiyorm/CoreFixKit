using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Locks down the real installer pipeline: the elevation guard must reject a Standard User
/// before any network or disk activity, the catalog must only advertise verified direct
/// redistributable binaries, and installer exit codes must map exactly to the documented
/// outcome (including the reboot-required and already-installed codes).
/// </summary>
public sealed class RuntimeInstallerServiceTests
{
    private static RuntimePackageSpec SpecFor(string dllName, PeArchitecture architecture)
    {
        RuntimePackage? package = RuntimeKnowledgeBase.Resolve(dllName, architecture);
        Assert.NotNull(package);
        return package!.CreateSpec(architecture);
    }

    [Fact]
    public async Task NonElevatedCallerIsRejectedBeforeAnyNetworkOrDiskAccess()
    {
        RuntimePackageSpec spec = SpecFor("vcruntime140.dll", PeArchitecture.X64);

        var service = new RuntimeInstallerService();
        OperationOutcome outcome = await service.DownloadAndInstallAsync(spec, isAdministrator: false);

        Assert.False(outcome.Success);
        Assert.Equal("Administrator privileges are required to install system runtimes.", outcome.Message);
    }

    [Fact]
    public async Task NonElevatedCallerWritesNothingIntoTheStagingDirectory()
    {
        string stagingDirectory = RuntimeInstallerService.RuntimeCacheDirectory;
        int filesBefore = Directory.Exists(stagingDirectory)
            ? Directory.GetFiles(stagingDirectory).Length
            : 0;

        var service = new RuntimeInstallerService();
        OperationOutcome outcome = await service.DownloadAndInstallAsync(
            SpecFor("msvcp140.dll", PeArchitecture.X86),
            isAdministrator: false);

        Assert.False(outcome.Success);

        int filesAfter = Directory.Exists(stagingDirectory)
            ? Directory.GetFiles(stagingDirectory).Length
            : 0;

        Assert.Equal(filesBefore, filesAfter);
    }

    [Fact]
    public async Task PackageWithoutSilentInstallerIsRejected()
    {
        RuntimePackageSpec steam = SpecFor("steam_api64.dll", PeArchitecture.X64);

        Assert.False(steam.SupportsSilentInstall);

        var service = new RuntimeInstallerService();
        OperationOutcome outcome = await service.DownloadAndInstallAsync(steam, isAdministrator: true);

        Assert.False(outcome.Success);
        Assert.Equal("This component does not have an automated silent installer.", outcome.Message);
    }

    [Theory]
    [InlineData("vcruntime140.dll")]
    [InlineData("vcruntime140_1.dll")]
    [InlineData("msvcp140.dll")]
    [InlineData("concrt140.dll")]
    [InlineData("ucrtbase.dll")]
    [InlineData("msvcr120.dll")]
    [InlineData("msvcr110.dll")]
    [InlineData("msvcr100.dll")]
    [InlineData("msvcr90.dll")]
    [InlineData("msvcr80.dll")]
    [InlineData("hostfxr.dll")]
    public void SupportedCatalogEntriesPublishVerifiedDirectInstallers(string dllName)
    {
        RuntimePackageSpec spec = SpecFor(dllName, PeArchitecture.X64);

        Assert.True(spec.SupportsSilentInstall, spec.PackageId + " must support a silent install.");
        Assert.False(string.IsNullOrWhiteSpace(spec.InstallerFileName));
        Assert.EndsWith(".exe", spec.InstallerFileName, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(spec.DirectDownloadUrl);
        Assert.StartsWith("https://", spec.DirectDownloadUrl!, StringComparison.OrdinalIgnoreCase);
        Assert.False(string.IsNullOrWhiteSpace(spec.SilentInstallArgs));
        Assert.Contains("/", spec.SilentInstallArgs!, StringComparison.Ordinal);

        // Every automated installer must carry a real pinned digest, so the download is always
        // compared with the exact build the catalog ships. A missing pin blocks the install.
        Assert.True(RuntimeInstallerService.HasPinnedDigest(spec), spec.PackageId + " must pin a SHA-256.");
        Assert.Equal(64, spec.ExpectedSha256!.Length);
        Assert.True(spec.ExpectedSha256.All(Uri.IsHexDigit), spec.ExpectedSha256 + " is not a hex digest.");

        RuntimePackageSpec x86 = SpecFor(dllName, PeArchitecture.X86);
        Assert.True(x86.SupportsSilentInstall, x86.PackageId + " must support a silent install.");
        Assert.True(RuntimeInstallerService.HasPinnedDigest(x86), x86.PackageId + " must pin an x86 SHA-256.");
        Assert.Equal(64, x86.ExpectedSha256!.Length);
    }

    [Fact]
    public void PackageWithoutPinnedDigestIsNotAcceptedForAutomation()
    {
        var unpinned = new RuntimePackageSpec
        {
            PackageId = "vc2015plus",
            DisplayName = "Test Runtime (x64)",
            InstallerFileName = "vc_redist.x64.exe",
            DirectDownloadUrl = "https://example.invalid/vc_redist.x64.exe",
            SilentInstallArgs = "/install /quiet /norestart"
        };

        Assert.False(RuntimeInstallerService.HasPinnedDigest(unpinned));
        Assert.True(RuntimeInstallerService.HasPinnedDigest(SpecFor("vcruntime140.dll", PeArchitecture.X64)));
    }

    [Theory]
    [InlineData("steam_api64.dll")]
    [InlineData("openal32.dll")]
    [InlineData("d3dx9_43.dll")]
    [InlineData("physxloader.dll")]
    [InlineData("vulkan-1.dll")]
    public void ManualOnlyComponentsExposeAnOfficialPageInsteadOfASilentInstaller(string dllName)
    {
        RuntimePackageSpec spec = SpecFor(dllName, PeArchitecture.X64);

        Assert.False(spec.SupportsSilentInstall);
        Assert.Null(spec.DirectDownloadUrl);
        Assert.Null(spec.SilentInstallArgs);
        Assert.False(string.IsNullOrWhiteSpace(spec.InfoOrManualUrl));
        Assert.StartsWith("https://", spec.InfoOrManualUrl!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LegacyRuntimesUseTheQuietSwitchAndModernBundlesUseTheFullTriple()
    {
        Assert.Equal("/q", SpecFor("msvcr80.dll", PeArchitecture.X86).SilentInstallArgs);
        Assert.Equal("/q", SpecFor("msvcr90.dll", PeArchitecture.X86).SilentInstallArgs);
        Assert.Equal("/q", SpecFor("msvcr100.dll", PeArchitecture.X86).SilentInstallArgs);
        Assert.Equal("/install /quiet /norestart", SpecFor("msvcr110.dll", PeArchitecture.X86).SilentInstallArgs);
        Assert.Equal("/install /quiet /norestart", SpecFor("msvcr120.dll", PeArchitecture.X64).SilentInstallArgs);
        Assert.Equal("/install /quiet /norestart", SpecFor("vcruntime140.dll", PeArchitecture.X64).SilentInstallArgs);
        Assert.Equal("/install /quiet /norestart", SpecFor("hostfxr.dll", PeArchitecture.X64).SilentInstallArgs);
    }

    [Fact]
    public void SpecIsArchitectureSpecific()
    {
        RuntimePackageSpec x64 = SpecFor("vcruntime140.dll", PeArchitecture.X64);
        RuntimePackageSpec x86 = SpecFor("vcruntime140.dll", PeArchitecture.X86);

        Assert.Equal("vc_redist.x64.exe", x64.InstallerFileName);
        Assert.Equal("vc_redist.x86.exe", x86.InstallerFileName);
        Assert.EndsWith("vc_redist.x64.exe", x64.DirectDownloadUrl!, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith("vc_redist.x86.exe", x86.DirectDownloadUrl!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("(x64)", x64.DisplayName, StringComparison.Ordinal);
        Assert.Contains("(x86)", x86.DisplayName, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(3010, true)]
    [InlineData(1641, true)]
    [InlineData(1638, true)]
    [InlineData(1603, false)]
    [InlineData(5, false)]
    [InlineData(-1, false)]
    public void InstallerExitCodesMapToTheDocumentedOutcome(int exitCode, bool expectedSuccess)
    {
        OperationOutcome outcome = RuntimeInstallerService.InterpretExitCode(exitCode);

        Assert.Equal(expectedSuccess, outcome.Success);
    }

    [Fact]
    public void RestartRequiredExitCodesExplainTheReboot()
    {
        OperationOutcome outcome = RuntimeInstallerService.InterpretExitCode(3010);

        Assert.True(outcome.Success);
        Assert.Contains("restart", outcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AlreadyInstalledExitCodeIsReportedAsSuccess()
    {
        OperationOutcome outcome = RuntimeInstallerService.InterpretExitCode(1638);

        Assert.True(outcome.Success);
        Assert.Contains("already installed", outcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FailingExitCodeReportsBothDecimalAndHexadecimalCode()
    {
        OperationOutcome outcome = RuntimeInstallerService.InterpretExitCode(1603);

        Assert.False(outcome.Success);
        Assert.Contains("1603", outcome.Message, StringComparison.Ordinal);
        Assert.Contains("0x643", outcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    // ---------------------------------------------------------------- real streaming download

    [Fact]
    public async Task StreamingDownloadReportsRealByteProgressAndWritesTheExactPayload()
    {
        byte[] payload = new byte[512 * 1024];
        new Random(1234).NextBytes(payload);

        using var server = new LocalHttpServer(payload);
        string destination = Path.Combine(
            Path.GetTempPath(),
            "corefixkit-download-" + Guid.NewGuid().ToString("N") + ".partial");

        var reports = new List<RuntimeInstallProgress>();

        try
        {
            OperationOutcome? failure = await RuntimeInstallerService.DownloadAsync(
                server.Url,
                "installer.exe",
                destination,
                new ImmediateProgress(reports.Add),
                CancellationToken.None);

            Assert.Null(failure);

            // The file on disk must be byte-identical in length to what the server sent.
            Assert.Equal(payload.Length, new FileInfo(destination).Length);

            List<RuntimeInstallProgress> downloading = reports
                .Where(report => report.Stage == "Downloading")
                .ToList();

            Assert.True(downloading.Count > 1, "progress must be reported more than once for 512 KB");
            Assert.Equal(0d, downloading[0].Percentage);
            Assert.All(downloading.Skip(1), report => Assert.NotNull(report.Percentage));

            // Percentages come from received bytes against Content-Length, so they are monotonic.
            for (int index = 1; index < downloading.Count; index++)
            {
                Assert.True(
                    downloading[index].Percentage >= downloading[index - 1].Percentage,
                    "progress went backwards at report " + index);
            }

            Assert.InRange(downloading[^1].Percentage!.Value, 99d, 100d);
            Assert.Contains("installer.exe", downloading[0].StatusText, StringComparison.Ordinal);
            Assert.Contains("KB", downloading[^1].StatusText, StringComparison.Ordinal);
            Assert.Contains("/", downloading[^1].StatusText, StringComparison.Ordinal);
        }
        finally
        {
            if (File.Exists(destination))
            {
                File.Delete(destination);
            }
        }
    }

    [Fact]
    public async Task UncataloguedPackageIsRejectedBeforeAnyInstallerCanRun()
    {
        var package = new RuntimePackageSpec
        {
            PackageId = "test-tiny",
            DisplayName = "Test Runtime (x64)",
            InstallerFileName = "corefixkit_test_tiny_installer.exe",
            DirectDownloadUrl = "https://example.invalid/untrusted-installer.exe",
            SilentInstallArgs = "/q"
        };

        var service = new RuntimeInstallerService();
        OperationOutcome outcome = await service.DownloadAndInstallAsync(package, isAdministrator: true);
        Assert.False(outcome.Success);
        Assert.True(outcome.Message.Contains("publisher", StringComparison.OrdinalIgnoreCase) ||
                    outcome.Message.Contains("Administrator", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task HttpErrorResponseFailsWithoutRunningAnything()
    {
        using var server = new LocalHttpServer(new byte[0], statusCode: 404);

        var package = new RuntimePackageSpec
        {
            PackageId = "test-404",
            DisplayName = "Missing Runtime (x64)",
            InstallerFileName = "corefixkit_test_404_installer.exe",
            DirectDownloadUrl = server.Url,
            SilentInstallArgs = "/q"
        };

        string destination = Path.Combine(Path.GetTempPath(), "CoreFixKit-test-" + Guid.NewGuid().ToString("N"));
        OperationOutcome? outcome = await RuntimeInstallerService.DownloadAsync(
            server.Url, package.InstallerFileName, destination, null, default);
        Assert.NotNull(outcome);
        Assert.False(outcome!.Success);
        Assert.Contains("HTTP 404", outcome.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(destination));
    }

    [Fact]
    public async Task NullPackageIsRejected()
    {
        var service = new RuntimeInstallerService();

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            service.DownloadAndInstallAsync(null!, isAdministrator: true));
    }

    /// <summary>IProgress that records synchronously so assertions see every report.</summary>
    private sealed class ImmediateProgress : IProgress<RuntimeInstallProgress>
    {
        private readonly Action<RuntimeInstallProgress> _report;

        public ImmediateProgress(Action<RuntimeInstallProgress> report) => _report = report;

        public void Report(RuntimeInstallProgress value) => _report(value);
    }

    /// <summary>
    /// Minimal loopback HTTP/1.1 server. Used to prove the download stage streams real bytes and
    /// derives its percentage from Content-Length — no network dependency, no elevation needed.
    /// </summary>
    private sealed class LocalHttpServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _serveTask;

        public LocalHttpServer(byte[] body, int statusCode = 200)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();

            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            Url = "http://127.0.0.1:" + port + "/runtimes/installer.exe";
            _serveTask = Task.Run(() => ServeAsync(body, statusCode));
        }

        public string Url { get; }

        private async Task ServeAsync(byte[] body, int statusCode)
        {
            try
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync();
                await using NetworkStream stream = client.GetStream();

                using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
                string? line;

                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync()))
                {
                }

                string reason = statusCode == 200 ? "OK" : "Not Found";
                string header =
                    "HTTP/1.1 " + statusCode + " " + reason + "\r\n" +
                    "Content-Length: " + body.Length + "\r\n" +
                    "Content-Type: application/octet-stream\r\n" +
                    "Connection: close\r\n\r\n";

                await stream.WriteAsync(Encoding.ASCII.GetBytes(header));

                if (statusCode == 200 && body.Length > 0)
                {
                    await stream.WriteAsync(body);
                }

                await stream.FlushAsync();
            }
            catch (Exception)
            {
                // The client may close early; the test assertions cover the meaningful failures.
            }
        }

        public void Dispose()
        {
            try
            {
                _listener.Stop();
            }
            catch (SocketException)
            {
            }

            try
            {
                _serveTask.Wait(TimeSpan.FromSeconds(2));
            }
            catch (AggregateException)
            {
            }
        }
    }
}
