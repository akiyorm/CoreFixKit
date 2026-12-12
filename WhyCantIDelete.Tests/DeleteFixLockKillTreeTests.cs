using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;
using WhyCantIDelete.ViewModels;
using Xunit;

namespace WhyCantIDelete.Tests;

public sealed class DeleteFixLockKillTreeTests
{
    [Fact]
    public void SystemExtendedHandleInformation_Has64BitPidAndHandleFields_AndCanonicalPathBoundaryMatching()
    {
        // 64-bit parsing: extended handle entry must expose full-size PID/handle values.
        Type t = typeof(NativeMethods).GetNestedType("SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX", BindingFlags.NonPublic)
                 ?? throw new InvalidOperationException("SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX not found");

        var pidField = t.GetField("UniqueProcessId");
        var handleField = t.GetField("HandleValue");
        Assert.NotNull(pidField);
        Assert.NotNull(handleField);
        Assert.Equal(typeof(IntPtr), pidField!.FieldType);
        Assert.Equal(typeof(IntPtr), handleField!.FieldType);
        Assert.Equal(IntPtr.Size, Marshal.SizeOf(pidField.FieldType));
        Assert.Equal(IntPtr.Size, Marshal.SizeOf(handleField.FieldType));

        // SystemExtendedHandleInformation class constant (64) must be used by detector path.
        const int SystemExtendedHandleInformation = 64;
        Assert.Equal(SystemExtendedHandleInformation, NativeMethods.SystemExtendedHandleInformation);

        // Round-trip large 64-bit PID value through marshaling to ensure no 16-bit truncation semantics.
        var entry = new NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
        {
            UniqueProcessId = new IntPtr(0x0001000200030004L),
            HandleValue = new IntPtr(0x0000ABCDEF123456L),
            GrantedAccess = 0x120089,
            ObjectTypeIndex = 42
        };
        Assert.Equal(0x0001000200030004L, entry.UniqueProcessId.ToInt64());
        Assert.Equal(0x0000ABCDEF123456L, entry.HandleValue.ToInt64());

        string tempRoot = Path.Combine(Path.GetTempPath(), "corefixkit-deletefix-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            string target = Path.Combine(tempRoot, "sdfsad");
            string sibling = Path.Combine(tempRoot, "sdfsad2");
            string child = Path.Combine(target, "nested", "file.txt");

            // Canonical boundary-safe matching: same path or true descendant only, never sibling prefix collisions.
            Assert.True(DeleteFixPathMatcher.IsPathMatchOrDescendant(target, target, true));
            Assert.True(DeleteFixPathMatcher.IsPathMatchOrDescendant(child, target, true));
            Assert.False(DeleteFixPathMatcher.IsPathMatchOrDescendant(sibling, target, true));
            Assert.False(DeleteFixPathMatcher.IsPathMatchOrDescendant(sibling + "\\x.txt", target, true));
            Assert.False(DeleteFixPathMatcher.IsPathMatchOrDescendant(target, sibling, true));
            Assert.True(DeleteFixPathMatcher.IsPathMatchOrDescendant(target, target, false));
            Assert.False(DeleteFixPathMatcher.IsPathMatchOrDescendant(child, target, false));

            // NT/Win32 style prefix normalization should still match canonically.
            Assert.True(DeleteFixPathMatcher.IsPathMatchOrDescendant(@"\\?\" + child, target, true));
            Assert.False(DeleteFixPathMatcher.IsPathMatchOrDescendant(@"\\?\" + sibling, target, true));
        }
        finally
        {
            try { Directory.Delete(tempRoot, true); } catch { }
        }
    }

    [Fact]
    public void ProcessTree_ResolvesHierarchy_StopsAtProtectedOsAntiCheatAndShellBoundaries_AndValidatesPidReuse()
    {
        string target = Path.Combine(Path.GetTempPath(), "tree-target-" + Guid.NewGuid().ToString("N"));
        long t0 = 1000;

        var nodes = new Dictionary<int, ProcessTreeService.ProcessNode>
        {
            [100] = new(100, 0, "explorer", @"C:\Windows\explorer.exe", t0),
            [200] = new(200, 100, "parentapp", @"C:\Apps\Parent\parentapp.exe", t0 + 10),
            [300] = new(300, 200, "worker", @"C:\Apps\Parent\worker.exe", t0 + 20),
            [301] = new(301, 200, "worker2", @"C:\Apps\Parent\worker2.exe", t0 + 21),
            [400] = new(400, 500, "cmd", @"C:\Windows\System32\cmd.exe", t0 + 5),
            [401] = new(401, 400, "tool", @"C:\Tools\tool.exe", t0 + 30),
            [500] = new(500, 0, "WindowsTerminal", @"C:\Program Files\WindowsApps\wt.exe", t0),
            [600] = new(600, 700, "child", @"C:\X\child.exe", t0 + 50),
            [700] = new(700, 0, "reusedparent", @"C:\X\parent.exe", t0 + 100), // newer than child -> PID reuse, must not climb
            [800] = new(800, 801, "lockedchild", @"C:\Game\lockedchild.exe", t0 + 40),
            [801] = new(801, 0, "vgc", @"C:\Program Files\Riot Vanguard\vgc.exe", t0 + 1), // anti-cheat boundary
            [802] = new(802, 803, "lockedchild2", @"C:\App\lockedchild2.exe", t0 + 41),
            [803] = new(803, 0, "services", @"C:\Windows\System32\services.exe", t0 + 1), // critical OS boundary
            [4] = new(4, 0, "System", "System", 0)
        };

        var tree1 = ProcessTreeService.BuildProcessTree(new[] { 300 }, target, nodes);
        Assert.Contains(300, tree1.Pids);
        Assert.Contains(301, tree1.Pids);
        Assert.Contains(200, tree1.Pids);
        Assert.DoesNotContain(100, tree1.Pids); // must stop before explorer when climbing from child app
        Assert.Equal(200, Assert.Single(tree1.RootPids));

        var tree2 = ProcessTreeService.BuildProcessTree(new[] { 401 }, target, nodes);
        Assert.Contains(401, tree2.Pids);
        Assert.DoesNotContain(400, tree2.Pids); // cmd is protected boundary
        Assert.DoesNotContain(500, tree2.Pids); // WindowsTerminal is protected boundary

        var tree3 = ProcessTreeService.BuildProcessTree(new[] { 600 }, target, nodes);
        Assert.Contains(600, tree3.Pids);
        Assert.DoesNotContain(700, tree3.Pids); // parent creation time after child => PID reuse guard

        var tree4 = ProcessTreeService.BuildProcessTree(new[] { 4, Environment.ProcessId }, target, nodes);
        Assert.Empty(tree4.Pids);

        // Strict zero-touch: never climb into or include anti-cheat and critical OS parents.
        var tree5 = ProcessTreeService.BuildProcessTree(new[] { 800 }, target, nodes);
        Assert.Contains(800, tree5.Pids);
        Assert.DoesNotContain(801, tree5.Pids);

        var tree6 = ProcessTreeService.BuildProcessTree(new[] { 802 }, target, nodes);
        Assert.Contains(802, tree6.Pids);
        Assert.DoesNotContain(803, tree6.Pids);
    }

    [Fact]
    public async Task ProtectedSystemPath_IsHardBlocked_ForImmediateDeleteAndRebootScheduling()
    {
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.True(CriticalProcessGuard.IsProtectedSystemPath(windowsDir));
        Assert.True(CriticalProcessGuard.IsProtectedSystemPath(Path.Combine(windowsDir, "System32")));
        Assert.True(CriticalProcessGuard.IsProtectedSystemPath(Path.Combine(windowsDir, "System32", "drivers", "etc")));
        Assert.True(CriticalProcessGuard.IsProtectedSystemPath(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\"));

        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Assert.True(CriticalProcessGuard.IsProtectedSystemPath(programFiles));

        string tempUserPath = Path.Combine(Path.GetTempPath(), "corefixkit-protected-test-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            File.WriteAllText(tempUserPath, "x");
            Assert.False(CriticalProcessGuard.IsProtectedSystemPath(tempUserPath));

            // ForceDeletePermanentAsync and ScheduleDeleteOnReboot must hard-block protected OS paths.
            var deleteOutcome = await FileOperations.ForceDeletePermanentAsync(windowsDir);
            Assert.False(deleteOutcome.Success);
            Assert.True(deleteOutcome.IsProtectedSystemPathBlocked);
            Assert.Equal("Protected Windows OS path cannot be deleted or scheduled for boot deletion", deleteOutcome.Message);

            var rebootOutcome = FileOperations.ScheduleDeleteOnReboot(windowsDir);
            Assert.False(rebootOutcome.Success);
            Assert.True(rebootOutcome.IsProtectedSystemPathBlocked);
            Assert.Equal("Protected Windows OS path cannot be deleted or scheduled for boot deletion", rebootOutcome.Message);

            // A move removes the source entry, so it is blocked on both sides of the operation.
            string protectedFile = Path.Combine(windowsDir, "system.ini");
            var moveSourceOutcome = await FileOperations.MoveOrRenameAsync(protectedFile, tempUserPath);
            Assert.False(moveSourceOutcome.Success);
            Assert.True(moveSourceOutcome.IsProtectedSystemPathBlocked);
            Assert.Equal("Protected Windows OS path cannot be moved.", moveSourceOutcome.Message);

            var moveDestinationOutcome = await FileOperations.MoveOrRenameAsync(tempUserPath, protectedFile);
            Assert.False(moveDestinationOutcome.Success);
            Assert.True(moveDestinationOutcome.IsProtectedSystemPathBlocked);
        }
        finally
        {
            try { if (File.Exists(tempUserPath)) File.Delete(tempUserPath); } catch { }
        }
    }

    [Fact]
    public void ContextualActionMode_ProtectedOnlyLocks_DisablePrimaryAction_And_DeleteFixUi_HasNoReportButtons()
    {
        var viewModel = new MainViewModel(new AppSettings());
        viewModel.SetTarget(Path.Combine(Path.GetTempPath(), "cfk-non-os-target-" + Guid.NewGuid().ToString("N")));

        var handleOnly = new LockedProcessInfo
        {
            ProcessId = 1234,
            ProcessName = "app",
            NtHandleDetected = true,
            IsRunning = true
        };
        handleOnly.SourceHandles.Add(new IntPtr(0x10));
        viewModel.SetLocks(new[] { handleOnly });
        Assert.False(viewModel.RequiresProcessTreeMode);
        Assert.False(viewModel.AllLocksProtectedOnly);
        Assert.Equal("Unlock & Delete", viewModel.PrimaryDeleteActionText);
        viewModel.SelectedLock = handleOnly;
        Assert.Equal("Unlock", viewModel.SelectedPerItemActionText);
        Assert.True(viewModel.CanExecutePrimaryDeleteAction);

        var moduleLock = new LockedProcessInfo
        {
            ProcessId = 2345,
            ProcessName = "app2",
            LoadedModuleDetected = true,
            IsRunning = true
        };
        viewModel.SetLocks(new[] { moduleLock });
        Assert.True(viewModel.RequiresProcessTreeMode);
        Assert.Equal("Kill Process Tree & Delete", viewModel.PrimaryDeleteActionText);
        viewModel.SelectedLock = moduleLock;
        Assert.Equal("Kill Process Tree", viewModel.SelectedPerItemActionText);

        // Protected-only mode: kill action disabled, reboot delete allowed only for valid non-OS paths.
        var protectedLock = new LockedProcessInfo
        {
            ProcessId = 4,
            ProcessName = "System",
            IsRunning = true,
            IsCritical = true,
            IsCriticalSystemProcess = true,
            ProtectionLabel = CriticalProcessGuard.CriticalWindowsOsLabel
        };
        viewModel.SetLocks(new[] { protectedLock });
        Assert.True(viewModel.AllLocksProtectedOnly);
        Assert.False(viewModel.CanExecutePrimaryDeleteAction);
        Assert.True(viewModel.CanScheduleRebootDeleteForTarget);

        viewModel.SetTarget(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        Assert.False(viewModel.CanScheduleRebootDeleteForTarget);

        string xamlPath = FindRepositoryFile("Views", "DeleteFixView.xaml");
        Assert.True(File.Exists(xamlPath), "DeleteFixView.xaml not found at " + xamlPath);
        string xaml = File.ReadAllText(xamlPath);
        Assert.DoesNotContain("Copy Report", xaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Export Report...", xaml, StringComparison.Ordinal);
        Assert.DoesNotContain("CopyLockReport_Click", xaml, StringComparison.Ordinal);
        Assert.DoesNotContain("ExportLockReport_Click", xaml, StringComparison.Ordinal);

        string codeBehindPath = FindRepositoryFile("Views", "DeleteFixView.xaml.cs");
        Assert.True(File.Exists(codeBehindPath), "DeleteFixView.xaml.cs not found at " + codeBehindPath);
        string code = File.ReadAllText(codeBehindPath);
        // Two-stage reboot confirmation flow markers (Stage 1 15s cooldown + Stage 2 high-severity warning).
        Assert.Contains("Yes, Continue (15s)", code, StringComparison.Ordinal);
        Assert.Contains("HIGH-SEVERITY WARNING: Reboot Delete", code, StringComparison.Ordinal);
        Assert.Contains("PendingFileRenameOperations", code, StringComparison.Ordinal);
        Assert.Contains("MOVEFILE_DELAY_UNTIL_REBOOT", code, StringComparison.Ordinal);
        Assert.Contains("Schedule Reboot Delete", code, StringComparison.Ordinal);
    }

    /// <summary>
    /// Walks up from the test output folder until the repository file is found. A fixed number
    /// of ".." segments breaks as soon as the build adds a platform segment (bin/x64/Debug/...).
    /// </summary>
    private static string FindRepositoryFile(params string[] relativeParts)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(new[] { directory.FullName }.Concat(relativeParts).ToArray());
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        return Path.Combine(new[] { AppContext.BaseDirectory }.Concat(relativeParts).ToArray());
    }
}
