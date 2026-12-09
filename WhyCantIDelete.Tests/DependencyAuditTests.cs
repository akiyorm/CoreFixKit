using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Locks down the CoreFixLib dependency audit contract: real Win32 binaries must audit clean,
/// virtual API sets must never be reported as missing DLLs, and the corrupt-image badge text.
/// </summary>
public sealed class DependencyAuditTests
{
    [Fact]
    public void System32NotepadAuditsAsHealthyX64()
    {
        const string target = @"C:\Windows\System32\notepad.exe";
        Assert.True(File.Exists(target), target + " must exist on a Windows 11 host.");

        DependencyAuditResult result = Audit(target);

        Assert.True(result.Success);
        Assert.Null(result.Error);
        Assert.NotNull(result.TargetImage);
        Assert.True(result.TargetImage!.IsValid);
        Assert.Equal(PeArchitecture.X64, result.TargetImage.Architecture);
        Assert.Equal(0, result.MissingCount);
        Assert.Equal(0, result.MismatchCount);
        Assert.Equal(0, result.CorruptCount);
        Assert.Equal(0, result.ProblemCount);
    }

    [Fact]
    public void SysWow64CmdAuditsAsHealthyX86AndResolvesNtdllFromSystem()
    {
        const string target = @"C:\Windows\SysWOW64\cmd.exe";
        Assert.True(File.Exists(target), target + " must exist on a Windows 11 host.");

        DependencyAuditResult result = Audit(target);

        Assert.True(result.Success);
        Assert.NotNull(result.TargetImage);
        Assert.Equal(PeArchitecture.X86, result.TargetImage!.Architecture);
        Assert.Equal(0, result.MissingCount);
        Assert.Equal(0, result.ProblemCount);

        DependencyFinding ntdll = Assert.Single(
            result.Findings,
            finding => string.Equals(finding.DllName, "ntdll.dll", StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.OkSystem, ntdll.Status);
        Assert.NotNull(ntdll.ResolvedPath);
        Assert.EndsWith(@"SysWOW64\ntdll.dll", ntdll.ResolvedPath!, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\notepad.exe")]
    [InlineData(@"C:\Windows\SysWOW64\cmd.exe")]
    [InlineData(@"C:\Windows\System32\ApplicationFrame.dll")]
    public void VirtualApiSetsAreNeverReportedAsMissing(string target)
    {
        Assert.True(File.Exists(target), target + " must exist on a Windows 11 host.");

        DependencyAuditResult result = Audit(target);
        Assert.True(result.Success);

        List<DependencyFinding> apiSets = result.Findings
            .Where(finding =>
                finding.DllName.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase) ||
                finding.DllName.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.NotEmpty(apiSets);

        foreach (DependencyFinding finding in apiSets)
        {
            Assert.NotEqual(DependencyStatus.Missing, finding.Status);
            Assert.True(
                finding.Status is DependencyStatus.ApiSetOs or DependencyStatus.ApiSetUcrt,
                finding.DllName + " was classified as " + finding.Status);
        }
    }

    [Theory]
    [InlineData(@"C:\Windows\SysWOW64\cmd.exe", "api-ms-win-core-file-l1-1-0.dll")]
    [InlineData(@"C:\Windows\System32\ACPBackgroundManagerPolicy.dll", "api-ms-win-core-winrt-l1-1-0.dll")]
    [InlineData(@"C:\Windows\System32\ApplicationFrame.dll", "ext-ms-win-ntuser-window-l1-1-0.dll")]
    public void NamedVirtualApiSetContractsResolveThroughTheOsSchema(string target, string contract)
    {
        Assert.True(File.Exists(target), target + " must exist on a Windows 11 host.");

        DependencyAuditResult result = Audit(target);
        Assert.True(result.Success);

        DependencyFinding finding = Assert.Single(
            result.Findings,
            candidate => string.Equals(candidate.DllName, contract, StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.ApiSetOs, finding.Status);
        Assert.Contains("Virtual API Set", finding.ResolvedPath ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CorruptedImageKeepsEnumNameButDisplaysCorruptFile()
    {
        var finding = new DependencyFinding
        {
            DllName = "broken.dll",
            Status = DependencyStatus.CorruptedImage
        };

        // The enum member name is serialized in exports and must never change.
        Assert.True(Enum.IsDefined(typeof(DependencyStatus), "CorruptedImage"));
        Assert.Equal(DependencyStatus.CorruptedImage, Enum.Parse<DependencyStatus>("CorruptedImage"));

        // Only the human-facing badge text changed.
        Assert.Equal("CORRUPT FILE", finding.StatusText);
        Assert.True(finding.HasProblem);
        Assert.Contains("Corrupt", finding.StatusTitle, StringComparison.Ordinal);
    }

    private static DependencyAuditResult Audit(string target)
        => new DependencyAuditService().Audit(target);
}
