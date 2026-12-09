using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

public sealed class P1SafetyTests
{
    [Fact]
    public void TerminationPlanIncludesOnlyTheSelectedOwnerAndItsDescendants()
    {
        DateTime started = DateTime.UtcNow;
        long creation = started.ToFileTimeUtc();
        int owner = int.MaxValue - 2;
        int child = int.MaxValue - 1;
        int parent = int.MaxValue - 3;
        int sibling = int.MaxValue;
        var nodes = new Dictionary<int, ProcessTreeService.ProcessNode>
        {
            [parent] = new(parent, 0, "launcher", @"C:\Apps\launcher.exe", creation - 100),
            [owner] = new(owner, parent, "worker", @"C:\Apps\worker.exe", creation),
            [child] = new(child, owner, "child", @"C:\Apps\child.exe", creation + 100),
            [sibling] = new(sibling, parent, "sibling", @"C:\Apps\sibling.exe", creation + 100)
        };
        var info = new LockedProcessInfo { ProcessId = owner, StartTimeUtc = started };
        var plan = ProcessTreeService.PrepareTermination(new[] { info }, nodes);
        Assert.Null(plan.Error);
        Assert.Equal(2, plan.Processes.Count);
        Assert.Contains(plan.Processes, item => item.Pid == owner);
        Assert.Contains(plan.Processes, item => item.Pid == child);
        info.StartTimeUtc = started.AddTicks(1);
        Assert.NotNull(ProcessTreeService.PrepareTermination(new[] { info }, nodes).Error);
        info.StartTimeUtc = null;
        Assert.NotNull(ProcessTreeService.PrepareTermination(new[] { info }, nodes).Error);
    }

    [Fact]
    public async Task GenericCrashAnalysisNeverLaunchesAnExecutable()
    {
        // A valid Windows executable would launch if generic analysis regressed.
        string executable = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var result = await new CrashAnalysisService().AnalyzeAsync(executable);
        Assert.False(result.Success);
        Assert.Contains("explicit", result.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SupportBundleExcludesPrivateJournalFieldsAndRawLogs()
    {
        string secret = "PRIVATE-" + Guid.NewGuid().ToString("N");
        ActionLog.Default.Record(ActionKinds.Delete, @"C:\Users\Private\" + secret, "Sensitive " + secret);
        string destination = Path.Combine(Path.GetTempPath(), "CoreFixKit-private-" + Guid.NewGuid().ToString("N") + ".zip");
        try
        {
            var result = await SupportBundleService.CreateAsync(destination);
            Assert.True(result.Success, result.Message);
            using var zip = ZipFile.OpenRead(destination);
            foreach (var entry in zip.Entries)
            {
                Assert.False(entry.FullName.StartsWith("logs/", StringComparison.OrdinalIgnoreCase));
                using var reader = new StreamReader(entry.Open());
                string text = await reader.ReadToEndAsync();
                Assert.DoesNotContain(secret, text);
                Assert.DoesNotContain(@"C:\Users\Private", text);
            }
        }
        finally { File.Delete(destination); }
    }
}
