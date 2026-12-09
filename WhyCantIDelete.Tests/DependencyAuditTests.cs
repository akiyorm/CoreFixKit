using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using WhyCantIDelete.Models;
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

    [Fact]
    public void SyntheticPe32PlusDelayLoadsAreParsedSeparatelyFromEagerImports()
    {
        Assert.True(
            File.Exists(@"C:\Windows\System32\dbghelp.dll"),
            "C:\\Windows\\System32\\dbghelp.dll must exist on a Windows 11 host.");

        string path = WriteSyntheticDelayLoadPe();

        try
        {
            PeImageInfo image = PeBinaryParser.Parse(path);

            Assert.Null(image.Error);
            Assert.True(image.IsValid);
            Assert.Equal(PeArchitecture.X64, image.Architecture);

            // Data Directory #1 only.
            Assert.Contains("kernel32.dll", image.ImportModules, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("dbghelp.dll", image.ImportModules, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(
                "missing_delay_plugin_xyz.dll",
                image.ImportModules,
                StringComparer.OrdinalIgnoreCase);

            // Data Directory #13 only, in descriptor order.
            Assert.Equal(
                new[] { "dbghelp.dll", "missing_delay_plugin_xyz.dll" },
                image.DelayLoadModules,
                StringComparer.OrdinalIgnoreCase);

            DependencyAuditResult result = Audit(path);

            Assert.True(result.Success);
            Assert.Null(result.Error);
            Assert.Equal(1, result.MissingCount);
            Assert.Equal(1, result.ProblemCount);
            Assert.Equal(2, result.DelayLoadCount);
            Assert.Equal(1, result.DelayLoadProblemCount);

            DependencyFinding dbghelp = Assert.Single(
                result.Findings,
                finding => string.Equals(finding.DllName, "dbghelp.dll", StringComparison.OrdinalIgnoreCase));

            Assert.Equal(DependencyStatus.OkSystem, dbghelp.Status);
            Assert.True(dbghelp.IsDelayLoad);
            Assert.StartsWith("[Delay-Load] ", dbghelp.DetailText, StringComparison.Ordinal);

            DependencyFinding missingPlugin = Assert.Single(
                result.Findings,
                finding => string.Equals(
                    finding.DllName,
                    "missing_delay_plugin_xyz.dll",
                    StringComparison.OrdinalIgnoreCase));

            Assert.Equal(DependencyStatus.Missing, missingPlugin.Status);
            Assert.True(missingPlugin.IsDelayLoad);
            Assert.StartsWith("[Delay-Load] ", missingPlugin.DetailText, StringComparison.Ordinal);

            DependencyFinding kernel32 = Assert.Single(
                result.Findings,
                finding => string.Equals(finding.DllName, "kernel32.dll", StringComparison.OrdinalIgnoreCase));

            Assert.False(kernel32.IsDelayLoad);
            Assert.DoesNotContain("[Delay-Load]", kernel32.DetailText, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\notepad.exe")]
    [InlineData(@"C:\Windows\SysWOW64\cmd.exe")]
    public void RealWindowsDelayLoadsProduceNoFalsePositives(string target)
    {
        Assert.True(File.Exists(target), target + " must exist on a Windows 11 host.");

        PeImageInfo image = PeBinaryParser.Parse(target);
        Assert.True(image.IsValid);
        Assert.NotEmpty(image.DelayLoadModules);

        // Delay-load edges must never duplicate the eager import list.
        Assert.All(
            image.DelayLoadModules,
            module => Assert.DoesNotContain(
                image.ImportModules,
                eager => string.Equals(eager, module, StringComparison.OrdinalIgnoreCase)));

        DependencyAuditResult result = Audit(target);

        Assert.True(result.Success);
        Assert.Equal(0, result.MissingCount);
        Assert.Equal(0, result.ProblemCount);
        Assert.Equal(0, result.DelayLoadProblemCount);
        Assert.True(result.DelayLoadCount > 0);

        Assert.All(
            result.Findings.Where(finding => finding.IsDelayLoad),
            finding =>
            {
                Assert.False(finding.HasProblem, finding.DllName + " was reported as " + finding.Status);
                Assert.StartsWith("[Delay-Load] ", finding.DetailText, StringComparison.Ordinal);
            });
    }

    // ---------------------------------------------------------------- quarantine restore

    [Fact]
    public void QuarantinedDllCanBeRestoredFromItsBackup()
    {
        using var folder = new TempFolder();
        string dllPath = Path.Combine(folder.Path, "broken_runtime.dll");
        byte[] original = BuildFakeDllBytes();
        File.WriteAllBytes(dllPath, original);

        OperationOutcome quarantined = DependencyAuditService.QuarantineBadDll(dllPath);

        Assert.True(quarantined.Success, quarantined.Message);
        Assert.False(File.Exists(dllPath));
        Assert.True(DependencyAuditService.HasQuarantinedBackup(dllPath));

        OperationOutcome restored = DependencyAuditService.RestoreQuarantinedDll(dllPath);

        Assert.True(restored.Success, restored.Message);
        Assert.Equal(original, File.ReadAllBytes(dllPath));
        Assert.False(DependencyAuditService.HasQuarantinedBackup(dllPath));
    }

    [Fact]
    public void RestoreRefusesToOverwriteAnExistingFile()
    {
        using var folder = new TempFolder();
        string dllPath = Path.Combine(folder.Path, "dup.dll");
        File.WriteAllBytes(dllPath, BuildFakeDllBytes());

        Assert.True(DependencyAuditService.QuarantineBadDll(dllPath).Success);

        // A fresh, healthy DLL appeared in the meantime — restoring must never destroy it.
        byte[] replacement = BuildFakeDllBytes();
        File.WriteAllBytes(dllPath, replacement);

        OperationOutcome restored = DependencyAuditService.RestoreQuarantinedDll(dllPath);

        Assert.False(restored.Success);
        Assert.Contains("already exists", restored.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(replacement, File.ReadAllBytes(dllPath));
    }

    [Fact]
    public void RestoreFailsCleanlyWhenNoBackupExists()
    {
        using var folder = new TempFolder();
        string dllPath = Path.Combine(folder.Path, "never_quarantined.dll");

        Assert.False(DependencyAuditService.HasQuarantinedBackup(dllPath));

        OperationOutcome restored = DependencyAuditService.RestoreQuarantinedDll(dllPath);

        Assert.False(restored.Success);
        Assert.Contains("No quarantined backup", restored.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RestorePicksTheMostRecentBackup()
    {
        using var folder = new TempFolder();
        string dllPath = Path.Combine(folder.Path, "older.dll");
        string quarantine = DependencyAuditService.QuarantineDirectoryFor(folder.Path);
        Directory.CreateDirectory(quarantine);

        string older = Path.Combine(quarantine, "older.dll.20250101_010101.bak");
        string newer = Path.Combine(quarantine, "older.dll.20260101_010101.bak");
        File.WriteAllText(older, "old-backup");
        File.WriteAllText(newer, "new-backup");

        Assert.True(DependencyAuditService.HasQuarantinedBackup(dllPath));

        OperationOutcome restored = DependencyAuditService.RestoreQuarantinedDll(dllPath);

        Assert.True(restored.Success, restored.Message);
        Assert.Equal("new-backup", File.ReadAllText(dllPath));
        Assert.True(File.Exists(older), "the superseded backup must be left untouched");
    }

    [Fact]
    public void AuditMarksMissingDllAsRestorableWhenABackupExists()
    {
        using var folder = new TempFolder();
        string exePath = WriteSyntheticDelayLoadPe(folder.Path);
        string missingDll = Path.Combine(folder.Path, "missing_delay_plugin_xyz.dll");
        string quarantine = DependencyAuditService.QuarantineDirectoryFor(folder.Path);

        Directory.CreateDirectory(quarantine);
        File.WriteAllBytes(
            Path.Combine(quarantine, "missing_delay_plugin_xyz.dll.20260101_010101.bak"),
            BuildFakeDllBytes());

        DependencyAuditResult result = Audit(exePath);

        Assert.True(result.Success);

        DependencyFinding finding = Assert.Single(
            result.Findings,
            candidate => string.Equals(
                candidate.DllName,
                "missing_delay_plugin_xyz.dll",
                StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.Missing, finding.Status);
        Assert.True(finding.CanRestoreQuarantine);
        Assert.True(
            string.Equals(missingDll, finding.QuarantineRestorePath, StringComparison.OrdinalIgnoreCase),
            "expected " + missingDll + " but was " + finding.QuarantineRestorePath);
        Assert.False(finding.CanInstallRuntime);
    }

    private static DependencyAuditResult Audit(string target)
        => new DependencyAuditService().Audit(target);

    private static byte[] BuildFakeDllBytes()
    {
        byte[] bytes = new byte[512];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        return bytes;
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    private sealed class TempFolder : IDisposable
    {
        public TempFolder()
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "corefixkit-tests-" + Guid.NewGuid().ToString("N"));

            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose() => TryDeleteDirectory(Path);
    }

    /// <summary>
    /// Builds a minimal but structurally valid PE32+ (x64) image that eagerly imports
    /// kernel32.dll and delay-loads dbghelp.dll plus one DLL that does not exist anywhere.
    /// Layout: DOS stub @0x00, PE header @0x80, optional header @0x98 (240 bytes),
    /// one .rdata section (RVA 0x1000, raw 0x200, 0x400 bytes).
    /// </summary>
    private static string WriteSyntheticDelayLoadPe(string? directory = null)
    {
        const int peOffset = 0x80;
        const int optionalSize = 240;
        const int optionalOffset = peOffset + 24;
        const int sectionTableOffset = optionalOffset + optionalSize;
        const int rawDataOffset = 0x200;
        const int rdataRva = 0x1000;
        const int rdataSize = 0x400;

        byte[] image = new byte[rawDataOffset + rdataSize];

        void WriteU16(int offset, ushort value)
            => BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(offset, 2), value);

        void WriteU32(int offset, uint value)
            => BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset, 4), value);

        void WriteU64(int offset, ulong value)
            => BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(offset, 8), value);

        void WriteAscii(int offset, string text)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            Buffer.BlockCopy(bytes, 0, image, offset, bytes.Length);
            image[offset + bytes.Length] = 0;
        }

        // DOS header + PE signature + IMAGE_FILE_HEADER.
        WriteU16(0x00, 0x5A4D);
        WriteU32(0x3C, peOffset);
        WriteU32(peOffset, 0x00004550);
        WriteU16(peOffset + 4, 0x8664);
        WriteU16(peOffset + 6, 1);
        WriteU16(peOffset + 20, optionalSize);

        // IMAGE_OPTIONAL_HEADER64.
        WriteU16(optionalOffset, 0x020B);
        WriteU64(optionalOffset + 24, 0x140000000UL);
        WriteU32(optionalOffset + 60, rawDataOffset);
        WriteU16(optionalOffset + 68, 3);
        WriteU32(optionalOffset + 108, 16);

        int directories = optionalOffset + 112;

        // Data Directory #1 (eager import): one descriptor + terminator.
        WriteU32(directories + (1 * 8), rdataRva + 0x80);
        WriteU32(directories + (1 * 8) + 4, 40);

        // Data Directory #13 (delay import): two descriptors + terminator.
        WriteU32(directories + (13 * 8), rdataRva);
        WriteU32(directories + (13 * 8) + 4, 96);

        // Single .rdata section header.
        WriteAscii(sectionTableOffset, ".rdata");
        WriteU32(sectionTableOffset + 8, rdataSize);
        WriteU32(sectionTableOffset + 12, rdataRva);
        WriteU32(sectionTableOffset + 16, rdataSize);
        WriteU32(sectionTableOffset + 20, rawDataOffset);

        void WriteDelayDescriptor(int offset, uint nameRva)
        {
            WriteU32(offset, 1); // grAttrs bit 0 -> RVA-based descriptor
            WriteU32(offset + 0x04, nameRva);
        }

        WriteDelayDescriptor(rawDataOffset, rdataRva + 0x120);
        WriteDelayDescriptor(rawDataOffset + 32, rdataRva + 0x140);

        // Eager descriptor: Name at +12, thunk tables left at zero.
        WriteU32(rawDataOffset + 0x80 + 12, rdataRva + 0x100);

        WriteAscii(rawDataOffset + 0x100, "kernel32.dll");
        WriteAscii(rawDataOffset + 0x120, "dbghelp.dll");
        WriteAscii(rawDataOffset + 0x140, "missing_delay_plugin_xyz.dll");

        string path = Path.Combine(
            directory ?? Path.GetTempPath(),
            "corefixkit-delayload-" + Guid.NewGuid().ToString("N") + ".exe");

        File.WriteAllBytes(path, image);
        return path;
    }
}
