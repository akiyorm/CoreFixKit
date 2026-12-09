using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading.Tasks;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Permanent guardrails for the anti-BSOD handle-closing engine. Every test here must prove
/// that a destructive Win32 call is refused <em>before</em> it can run, or that the raw handle
/// probe helpers classify real kernel handles correctly.
/// </summary>
public sealed class HandleCloserSafetyTests
{
    private const uint FileTypePipe = 0x0003;

    [Fact]
    public async Task RefusesCriticalProcessFlaggedByPidFour()
    {
        LockedProcessInfo info = CreateInfo(4, "System");
        info.IsCritical = true;
        info.IsCriticalSystemProcess = true;
        info.SourceHandles.Add(new IntPtr(0x1A2B));

        OperationOutcome outcome = await new HandleCloser().CloseSpecificHandlesAsync(info);

        Assert.False(outcome.Success);
        Assert.Equal(0, outcome.AffectedCount);
        Assert.Contains("critical", outcome.Message, StringComparison.OrdinalIgnoreCase);

        // A refusal never reaches the DuplicateHandle loop, so no per-handle result is logged.
        Assert.Empty(outcome.Details);
    }

    [Fact]
    public async Task RefusesCsrssByImageNameAndSystem32Path()
    {
        string csrssPath = Path.Combine(Environment.SystemDirectory, "csrss.exe");
        LockedProcessInfo info = CreateInfo(123456789, "csrss.exe", csrssPath);
        info.SourceHandles.Add(new IntPtr(0x44));

        OperationOutcome outcome = await new HandleCloser().CloseSpecificHandlesAsync(info);

        Assert.False(outcome.Success);
        Assert.Contains("critical", outcome.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(outcome.Details);
    }

    [Fact]
    public async Task RefusesToCloseItsOwnHandles()
    {
        LockedProcessInfo info = CreateInfo(Environment.ProcessId, "testhost.exe");
        info.SourceHandles.Add(new IntPtr(0x9000));

        OperationOutcome outcome = await new HandleCloser().CloseSpecificHandlesAsync(info);

        Assert.False(outcome.Success);
        Assert.Contains("own handles", outcome.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(outcome.Details);
    }

    [Fact]
    public async Task ReportsGuidanceForLoadedModuleOnlyLock()
    {
        LockedProcessInfo info = CreateInfo(43210, "app.exe");
        info.LoadedModuleDetected = true;

        OperationOutcome outcome = await new HandleCloser().CloseSpecificHandlesAsync(info);

        Assert.False(outcome.Success);
        Assert.Contains("Loaded Module", outcome.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Schedule Delete on Reboot", outcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ReportsGuidanceForWorkingDirectoryOnlyLock()
    {
        LockedProcessInfo info = CreateInfo(43210, "app.exe");
        info.CwdDetected = true;

        OperationOutcome outcome = await new HandleCloser().CloseSpecificHandlesAsync(info);

        Assert.False(outcome.Success);
        Assert.Contains("Working Directory", outcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ReportsGuidanceWhenNoHandleWasCaptured()
    {
        LockedProcessInfo info = CreateInfo(43210, "app.exe");

        OperationOutcome outcome = await new HandleCloser().CloseSpecificHandlesAsync(info);

        Assert.False(outcome.Success);
        Assert.Contains("No NT file handle was captured", outcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RealFileHandleIsDiskTypeAndNormalizesLongPathPrefix()
    {
        string tempPath = Path.Combine(
            Path.GetTempPath(),
            "corefixkit-handle-" + Guid.NewGuid().ToString("N") + ".tmp");

        try
        {
            // FileShare.None reproduces the exact exclusive lock that blocks a user delete.
            using (var file = new FileStream(tempPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                IntPtr handle = file.SafeFileHandle.DangerousGetHandle();

                Assert.Equal(NativeMethods.FILE_TYPE_DISK, NativeMethods.GetFileType(handle));

                var buffer = new StringBuilder(1024);
                uint written = NativeMethods.GetFinalPathNameByHandleW(
                    handle,
                    buffer,
                    (uint)buffer.Capacity,
                    0);

                Assert.InRange(written, 1u, (uint)buffer.Capacity - 1u);

                string resolved = buffer.ToString();
                Assert.StartsWith(@"\\?\", resolved, StringComparison.Ordinal);

                // Stripping the \\?\ prefix must reproduce the real path exactly.
                Assert.Equal(Path.GetFullPath(tempPath), resolved.Substring(4), ignoreCase: true);
            }
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    [Fact]
    public void PipeHandlesAreRejectedBeforePathResolution()
    {
        using var server = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.None);
        IntPtr handle = server.SafePipeHandle.DangerousGetHandle();

        Assert.Equal(FileTypePipe, NativeMethods.GetFileType(handle));

        // GetFinalPathNameByHandleW must never be used on a pipe: it returns 0, which is why
        // HandleCloser filters on GetFileType == FILE_TYPE_DISK first.
        var buffer = new StringBuilder(1024);
        uint written = NativeMethods.GetFinalPathNameByHandleW(
            handle,
            buffer,
            (uint)buffer.Capacity,
            0);

        Assert.Equal(0u, written);
    }

    [Fact]
    public void ServiceStopStaysAvailableOnCriticalServiceHosts()
    {
        LockedProcessInfo host = CreateInfo(
            4242,
            "svchost.exe",
            Path.Combine(Environment.SystemDirectory, "svchost.exe"));

        host.IsCritical = true;
        host.IsCriticalSystemProcess = true;
        host.Services.Add(new ServiceInfo { Name = "Themes", CanStop = true, State = 4 });

        // Stopping a service is an SCM operation; the host process itself stays unkillable.
        Assert.True(host.CanStopService);
        Assert.Equal("Themes", host.SingleStoppableService?.Name);
        Assert.False(host.CanKill);

        host.IsKernelAntiCheatProtected = true;
        Assert.False(host.CanStopService);
    }

    [Fact]
    public async Task ServiceStopIsRefusedOnAntiCheatHostsButNotOnCriticalHosts()
    {
        LockedProcessInfo criticalHost = CreateInfo(4243, "svchost.exe");
        criticalHost.IsCriticalSystemProcess = true;

        // Deliberately not attributed, so the refusal proves the critical-host guard no longer
        // short-circuits service actions; the attribution check is what rejects it.
        OperationOutcome criticalOutcome = await new HandleCloser().StopServiceAsync(
            criticalHost,
            new ServiceInfo { Name = "Themes", CanStop = true, State = 4 });

        Assert.False(criticalOutcome.Success);
        Assert.Contains("no longer attributed", criticalOutcome.Message, StringComparison.OrdinalIgnoreCase);

        LockedProcessInfo antiCheatHost = CreateInfo(4244, "EasyAntiCheat.exe");
        antiCheatHost.IsKernelAntiCheatProtected = true;

        OperationOutcome antiCheatOutcome = await new HandleCloser().StopServiceAsync(
            antiCheatHost,
            new ServiceInfo { Name = "EasyAntiCheat", CanStop = true, State = 4 });

        Assert.False(antiCheatOutcome.Success);
        Assert.Contains("anti-cheat", antiCheatOutcome.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static LockedProcessInfo CreateInfo(int processId, string processName, string? imagePath = null) => new()
    {
        ProcessId = processId,
        ProcessName = processName,
        DisplayName = processName,
        ExecutablePath = imagePath,
        IsRunning = true
    };
}
