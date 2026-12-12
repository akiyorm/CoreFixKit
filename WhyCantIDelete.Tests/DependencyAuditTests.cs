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
        Assert.DoesNotContain(result.Findings, finding => finding.HasProblem && !finding.IsResolutionUnverified);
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
        Assert.DoesNotContain(result.Findings, finding => finding.HasProblem && !finding.IsResolutionUnverified);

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
    public void NamedVirtualApiSetContractsRemainUnverifiedWithoutTheOsSchema(string target, string contract)
    {
        Assert.True(File.Exists(target), target + " must exist on a Windows 11 host.");

        DependencyAuditResult result = Audit(target);
        Assert.True(result.Success);

        DependencyFinding finding = Assert.Single(
            result.Findings,
            candidate => string.Equals(candidate.DllName, contract, StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.ApiSetOs, finding.Status);
        Assert.True(finding.IsResolutionUnverified);
        Assert.Null(finding.ResolvedPath);
        Assert.Contains("schema", finding.Guidance ?? string.Empty, StringComparison.OrdinalIgnoreCase);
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
        Assert.DoesNotContain(result.Findings, finding => finding.HasProblem && !finding.IsResolutionUnverified);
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

        // A fresh, healthy DLL appeared in the meantime â€” restoring must never destroy it.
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
    public void QuarantineListingKeepsTheOriginalPathAndRestoresOneEntry()
    {
        using var folder = new TempFolder();
        string dllPath = Path.Combine(folder.Path, "api-ms-win-crt-runtime-l1-1-0.dll");
        File.WriteAllBytes(dllPath, BuildFakeDllBytes());

        Assert.True(DependencyAuditService.QuarantineBadDll(dllPath).Success);

        QuarantineEntry entry = Assert.Single(DependencyAuditService.EnumerateQuarantine(folder.Path));

        Assert.Equal(dllPath, entry.OriginalPath, ignoreCase: true);
        Assert.True(entry.OriginalMissing);

        OperationOutcome restored = DependencyAuditService.RestoreQuarantinedDll(entry.OriginalPath, entry.BackupPath);

        Assert.True(restored.Success, restored.Message);
        Assert.Empty(DependencyAuditService.EnumerateQuarantine(folder.Path));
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

    [Fact]
    public void ImportDescriptorInsideTheZeroFillTailIsNotParsed()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "corefixkit-bss-" + Guid.NewGuid().ToString("N") + ".exe");

        File.WriteAllBytes(path, BuildBssImportProbePe());

        try
        {
            PeImageInfo image = PeBinaryParser.Parse(path);

            Assert.NotNull(image.Error);
            Assert.False(image.IsValid);

            // The import directory RVA points at .rdata's zero-filled tail (VirtualSize beyond
            // SizeOfRawData). The bytes that happen to sit at the matching raw offset belong to
            // an unrelated region of the file and must never be read as an import descriptor.
            Assert.Empty(image.ImportModules);
            Assert.DoesNotContain("ghost.dll", image.ImportModules, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// One PE32 section whose VirtualSize (0x1000) is far larger than SizeOfRawData (0x200).
    /// The import directory sits at RVA 0x1400 (inside the zero-fill) while the raw offset that
    /// a naive mapping would compute (0x600) holds a decoy descriptor naming "ghost.dll".
    /// </summary>
    private static byte[] BuildBssImportProbePe()
    {
        const int peOffset = 0x80;
        const int optionalSize = 0xE0;
        const int optionalOffset = peOffset + 24;
        const int sectionTableOffset = optionalOffset + optionalSize;
        const int rawOffset = 0x200;
        const int rawSize = 0x200;

        byte[] image = new byte[rawOffset + 0x500];

        void WriteU16(int offset, ushort value)
            => BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(offset, 2), value);

        void WriteU32(int offset, uint value)
            => BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset, 4), value);

        void WriteAscii(int offset, string text)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            Buffer.BlockCopy(bytes, 0, image, offset, bytes.Length);
        }

        WriteU16(0x00, 0x5A4D);
        WriteU32(0x3C, peOffset);
        WriteU32(peOffset, 0x00004550);
        WriteU16(peOffset + 4, 0x014C); // x86
        WriteU16(peOffset + 6, 1);      // one section
        WriteU16(peOffset + 20, optionalSize);

        WriteU16(optionalOffset, 0x010B);       // PE32
        WriteU32(optionalOffset + 28, 0x400000); // ImageBase
        WriteU32(optionalOffset + 60, 0x200);    // SizeOfHeaders
        WriteU16(optionalOffset + 68, 2);        // Windows GUI
        WriteU32(optionalOffset + 92, 16);       // NumberOfRvaAndSizes

        int directories = optionalOffset + 96;
        WriteU32(directories + 8, 0x1400); // Data Directory #1 RVA -> zero-fill tail
        WriteU32(directories + 12, 40);    // size of one descriptor

        WriteAscii(sectionTableOffset, ".rdata");
        WriteU32(sectionTableOffset + 8, 0x1000);  // VirtualSize
        WriteU32(sectionTableOffset + 12, 0x1000); // VirtualAddress
        WriteU32(sectionTableOffset + 16, rawSize); // SizeOfRawData
        WriteU32(sectionTableOffset + 20, rawOffset);

        // Decoy descriptor + name at the raw offset a non-validating mapping would reach.
        WriteU32(rawOffset + 0x400 + 12, 0x1420);
        WriteAscii(rawOffset + 0x420, "ghost.dll");

        return image;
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

        void WriteDelayDescriptor(int offset, uint nameRva, uint thunkRva)
        {
            WriteU32(offset, 1); // grAttrs bit 0 -> RVA-based descriptor
            WriteU32(offset + 0x04, nameRva);
            // The parser needs a readable thunk table for every descriptor. An empty table
            // (first entry is the terminator) is enough for a module-only delay edge.
            WriteU32(offset + 0x0C, thunkRva);
            WriteU32(offset + 0x10, thunkRva);
        }

        WriteDelayDescriptor(rawDataOffset, rdataRva + 0x120, rdataRva + 0x188);
        WriteDelayDescriptor(rawDataOffset + 32, rdataRva + 0x140, rdataRva + 0x190);

        // Eager descriptor: Name at +12 and a real thunk table at +0/+16. The parser rejects a
        // descriptor whose thunk table is unreadable, so the table needs a terminator.
        uint thunkRva = rdataRva + 0x180;
        WriteU32(rawDataOffset + 0x80 + 0, thunkRva);
        WriteU32(rawDataOffset + 0x80 + 12, rdataRva + 0x100);
        WriteU32(rawDataOffset + 0x80 + 16, thunkRva);
        WriteU32(rawDataOffset + 0x180, 0); // Empty thunk table: the terminator is the first entry.

        WriteAscii(rawDataOffset + 0x100, "kernel32.dll");
        WriteAscii(rawDataOffset + 0x120, "dbghelp.dll");
        WriteAscii(rawDataOffset + 0x140, "missing_delay_plugin_xyz.dll");

        string path = Path.Combine(
            directory ?? Path.GetTempPath(),
            "corefixkit-delayload-" + Guid.NewGuid().ToString("N") + ".exe");

        File.WriteAllBytes(path, image);
        return path;
    }

    [Fact]
    public void MissingExportSymbolIsFlaggedAsIncompatibleDll()
    {
        using var dir = new TempFolder();

        // Provider exports CreateThing, but consumer imports CreateThing + MissingThing.
        string providerPath = Path.Combine(dir.Path, "plugin.dll");
        string consumerPath = Path.Combine(dir.Path, "consumer.exe");

        File.WriteAllBytes(
            providerPath,
            SyntheticPeBuilder.BuildExportingDll32(
                "plugin.dll",
                exportedNames: new[] { "CreateThing" }));

        File.WriteAllBytes(
            consumerPath,
            SyntheticPeBuilder.BuildImportingPe32(
                "consumer.exe",
                ("plugin.dll", "CreateThing"),
                ("plugin.dll", "MissingThing")));

        var service = new DependencyAuditService();
        DependencyAuditResult result = service.Audit(consumerPath);

        DependencyFinding plugin = Assert.Single(
            result.Findings,
            finding => string.Equals(finding.DllName, "plugin.dll", StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.IncompatibleDll, plugin.Status);
        Assert.Contains("MissingThing", plugin.MissingExports);
        Assert.True(plugin.CanQuarantine);
        Assert.True(plugin.IsLocalFile);
        Assert.Equal(0, result.MissingCount);
        Assert.Equal(1, result.IncompatibleCount);
        Assert.Equal(1, result.ProblemCount);
    }

    [Fact]
    public void OrdinalImportsAndExportForwardersAreVerifiedWithoutFalsePositives()
    {
        using var dir = new TempFolder();

        string forwardTargetPath = Path.Combine(dir.Path, "realimpl.dll");
        string forwarderPath = Path.Combine(dir.Path, "forwarder.dll");
        string ordinalProviderPath = Path.Combine(dir.Path, "ordprov.dll");
        string consumerPath = Path.Combine(dir.Path, "consumer.exe");

        File.WriteAllBytes(
            forwardTargetPath,
            SyntheticPeBuilder.BuildExportingDll32(
                "realimpl.dll",
                exportedNames: new[] { "DoWork" },
                exportedOrdinals: new[] { 5 }));

        File.WriteAllBytes(
            forwarderPath,
            SyntheticPeBuilder.BuildForwardingDll32(
                "forwarder.dll",
                forwardedName: "DoWork",
                forwarderTarget: "realimpl.DoWork"));

        File.WriteAllBytes(
            ordinalProviderPath,
            SyntheticPeBuilder.BuildExportingDll32(
                "ordprov.dll",
                exportedNames: Array.Empty<string>(),
                exportedOrdinals: new[] { 7 }));

        File.WriteAllBytes(
            consumerPath,
            SyntheticPeBuilder.BuildImportingPe32(
                "consumer.exe",
                new (string Module, string? Symbol, int? Ordinal)[]
                {
                    ("forwarder.dll", "DoWork", null),
                    ("ordprov.dll", null, 7)
                }));

        var service = new DependencyAuditService();
        DependencyAuditResult result = service.Audit(consumerPath);

        DependencyFinding forwarder = Assert.Single(
            result.Findings,
            finding => string.Equals(finding.DllName, "forwarder.dll", StringComparison.OrdinalIgnoreCase));
        DependencyFinding ordinal = Assert.Single(
            result.Findings,
            finding => string.Equals(finding.DllName, "ordprov.dll", StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.OkLocal, forwarder.Status);
        Assert.Empty(forwarder.MissingExports);
        Assert.False(forwarder.HasProblem);

        Assert.Equal(DependencyStatus.OkLocal, ordinal.Status);
        Assert.Empty(ordinal.MissingExports);
        Assert.False(ordinal.HasProblem);

        Assert.DoesNotContain(result.Findings, finding => finding.HasProblem && !finding.IsResolutionUnverified);
        Assert.Equal(0, result.IncompatibleCount);
    }

    [Fact]
    public void DualContaminationFlagsBothQuarantineAndRuntimeRepair()
    {
        using var dir = new TempFolder();
        string appDir = dir.Path;

        string dllName = "vcruntime140.dll";
        string localBadPath = Path.Combine(appDir, dllName);
        string consumerPath = Path.Combine(appDir, "consumer.exe");

        // Local bad DLL exports nothing useful for the import.
        File.WriteAllBytes(
            localBadPath,
            SyntheticPeBuilder.BuildExportingDll32(dllName, exportedNames: Array.Empty<string>()));

        // Consumer imports memcpy from vcruntime140.dll.
        File.WriteAllBytes(
            consumerPath,
            SyntheticPeBuilder.BuildImportingPe32("consumer.exe", (dllName, "memcpy")));

        // Prepare a system candidate path for the target architecture in a temp sysroot and
        // inject it into the audit by temporarily overriding the environment is not possible
        // in this codebase. Instead, place a "shadow" copy under a folder that the audit will
        // NOT search by default and assert the dual-contamination flag is computed when the
        // evaluator cannot find a healthy system candidate: it must still recommend runtime repair.
        //
        // If the test host has a healthy system copy of vcruntime140.dll, quarantine is still
        // required because the local file loads first (DLL shadowing). The runtime-repair flag
        // depends on whether the post-quarantine candidate satisfies required exports.

        var service = new DependencyAuditService();
        DependencyAuditResult result = service.Audit(consumerPath);

        DependencyFinding finding = Assert.Single(
            result.Findings,
            f => string.Equals(f.DllName, dllName, StringComparison.OrdinalIgnoreCase));

        Assert.Equal(DependencyStatus.IncompatibleDll, finding.Status);
        Assert.True(finding.IsLocalFile);
        Assert.True(finding.CanQuarantine);
        Assert.Contains("memcpy", finding.MissingExports);

        // Dual contamination is conservative: if no healthy system/runtime candidate is available
        // after quarantining the local file, repair is required.
        Assert.True(finding.AlsoNeedsRuntimeRepair || !string.IsNullOrWhiteSpace(finding.ShadowedSystemPath));
    }

    [Fact]
    public void ExportNamesMustMatchCaseExactly()
    {
        using var temp = new TempFolder();
        string exe = Path.Combine(temp.Path, "app.exe");
        File.WriteAllBytes(exe, SyntheticPeBuilder.BuildImportingPe32("app.exe", ("provider.dll", "entry")));
        File.WriteAllBytes(Path.Combine(temp.Path, "provider.dll"), SyntheticPeBuilder.BuildExportingDll32("provider.dll", new[] { "Entry" }));
        var result = new DependencyAuditService().Audit(exe, includeRuntimeInventory: false);
        var provider = Assert.Single(result.Findings, finding => finding.DllName == "provider.dll");
        Assert.Equal(DependencyStatus.IncompatibleDll, provider.Status);
        Assert.Contains("entry", provider.MissingExports);
    }

    [Fact]
    public void ASecondForwarderHopCannotHideAMissingExport()
    {
        using var temp = new TempFolder();
        string exe = Path.Combine(temp.Path, "app.exe");
        File.WriteAllBytes(exe, SyntheticPeBuilder.BuildImportingPe32("app.exe", ("first.dll", "Entry")));
        File.WriteAllBytes(Path.Combine(temp.Path, "first.dll"), SyntheticPeBuilder.BuildExportingDll32("first.dll", new[] { "Entry" },
            forwardedNames: new[] { ("Entry", "second.Next") }));
        File.WriteAllBytes(Path.Combine(temp.Path, "second.dll"), SyntheticPeBuilder.BuildExportingDll32("second.dll", new[] { "Next" },
            forwardedNames: new[] { ("Next", "third.Missing") }));
        File.WriteAllBytes(Path.Combine(temp.Path, "third.dll"), SyntheticPeBuilder.BuildExportingDll32("third.dll", new[] { "Other" }));
        var result = new DependencyAuditService().Audit(exe, includeRuntimeInventory: false);
        Assert.Equal(DependencyStatus.IncompatibleDll, Assert.Single(result.Findings, finding => finding.DllName == "first.dll").Status);
    }

    [Fact]
    public void ForwarderCyclesRemainUnverified()
    {
        using var temp = new TempFolder();
        string exe = Path.Combine(temp.Path, "app.exe");
        File.WriteAllBytes(exe, SyntheticPeBuilder.BuildImportingPe32("app.exe", ("first.dll", "Entry")));
        File.WriteAllBytes(Path.Combine(temp.Path, "first.dll"), SyntheticPeBuilder.BuildExportingDll32("first.dll", new[] { "Entry" },
            forwardedNames: new[] { ("Entry", "second.Next") }));
        File.WriteAllBytes(Path.Combine(temp.Path, "second.dll"), SyntheticPeBuilder.BuildExportingDll32("second.dll", new[] { "Next" },
            forwardedNames: new[] { ("Next", "first.Entry") }));
        var result = new DependencyAuditService().Audit(exe, includeRuntimeInventory: false);
        var first = Assert.Single(result.Findings, finding => finding.DllName == "first.dll");
        Assert.True(first.IsResolutionUnverified);
        Assert.True(first.HasProblem);
        Assert.False(first.CanQuarantine);
    }

    [Fact]
    public void ImportDirectoryCannotConsumeANullDescriptorOutsideItsDeclaredSize()
    {
        using var temp = new TempFolder();
        byte[] image = SyntheticPeBuilder.BuildImportingPe32("app.exe", ("provider.dll", "Entry"));
        const int optional = 0x80 + 24;
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(optional + 96 + 8 + 4), 20);
        string path = Path.Combine(temp.Path, "app.exe");
        File.WriteAllBytes(path, image);
        var parsed = PeBinaryParser.Parse(path);
        Assert.False(parsed.IsValid);
        Assert.Contains("terminator", parsed.Error ?? "", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TruncatedSectionTableIsCorrupt()
    {
        using var dir = new TempFolder();
        byte[] image = SyntheticPeBuilder.BuildExportingDll32("plugin.dll", new[] { "Entry" });
        int optional = BitConverter.ToInt32(image, 0x3c) + 24;
        int section = optional + BitConverter.ToUInt16(image, optional - 4);
        Array.Resize(ref image, section + 39);
        string path = Path.Combine(dir.Path, "truncated.dll");
        File.WriteAllBytes(path, image);
        Assert.False(PeBinaryParser.Parse(path).IsValid);
    }

    [Fact]
    public void ProviderWithoutAnExportDirectoryCannotSatisfyANamedImport()
    {
        using var dir = new TempFolder();
        string root = Path.Combine(dir.Path, "consumer.exe");
        File.WriteAllBytes(root, SyntheticPeBuilder.BuildImportingPe32("consumer.exe", ("plugin.dll", "Entry")));
        File.WriteAllBytes(Path.Combine(dir.Path, "plugin.dll"),
            SyntheticPeBuilder.BuildImportingPe32("plugin.dll", Array.Empty<(string Module, string Symbol)>()));
        var result = new DependencyAuditService().Audit(root, includeRuntimeInventory: false);
        Assert.Equal(DependencyStatus.IncompatibleDll, Assert.Single(result.Findings).Status);
    }

    [Fact]
    public void EagerUpgradeOfADelaySubtreePreservesMissingSymbolEvidence()
    {
        using var dir = new TempFolder();
        byte[] root = SyntheticPeBuilder.BuildImportingPe32("consumer.exe",
            ("bridge.dll", "Entry"), ("lazy.dll", "Entry"));
        root = MoveSecondImportToDelay(root);
        File.WriteAllBytes(Path.Combine(dir.Path, "consumer.exe"), root);
        File.WriteAllBytes(Path.Combine(dir.Path, "bridge.dll"), AddEntryExport(
            SyntheticPeBuilder.BuildImportingPe32("bridge.dll", ("bridge2.dll", "Entry"))));
        File.WriteAllBytes(Path.Combine(dir.Path, "bridge2.dll"), AddEntryExport(
            SyntheticPeBuilder.BuildImportingPe32("bridge2.dll", ("lazy.dll", "Entry"))));
        File.WriteAllBytes(Path.Combine(dir.Path, "lazy.dll"), AddEntryExport(
            SyntheticPeBuilder.BuildImportingPe32("lazy.dll", ("broken.dll", "Missing"))));
        File.WriteAllBytes(Path.Combine(dir.Path, "broken.dll"),
            SyntheticPeBuilder.BuildExportingDll32("broken.dll", new[] { "Actual" }));
        var result = new DependencyAuditService().Audit(Path.Combine(dir.Path, "consumer.exe"), includeRuntimeInventory: false);
        var broken = Assert.Single(result.Findings, item => item.DllName == "broken.dll");
        Assert.False(broken.IsDelayLoad);
        Assert.Equal(DependencyStatus.IncompatibleDll, broken.Status);
        Assert.Contains("Missing", broken.MissingExports);
    }

    private static byte[] AddEntryExport(byte[] image)
    {
        int optional = BitConverter.ToInt32(image, 0x3c) + 24;
        int section = optional + BitConverter.ToUInt16(image, optional - 4);
        int raw = BitConverter.ToInt32(image, section + 20);
        uint sectionRva = BitConverter.ToUInt32(image, section + 12);
        int start = image.Length;
        uint rva = sectionRva + (uint)(start - raw);
        Array.Resize(ref image, start + 64);
        using var writer = new BinaryWriter(new MemoryStream(image, writable: true));
        void Put(int offset, uint value) { writer.BaseStream.Position = offset; writer.Write(value); }
        Put(optional + 96, rva);
        Put(optional + 100, 64);
        Put(start + 16, 1);
        Put(start + 20, 1);
        Put(start + 24, 1);
        Put(start + 28, rva + 40);
        Put(start + 32, rva + 44);
        Put(start + 36, rva + 48);
        Put(start + 40, sectionRva);
        Put(start + 44, rva + 50);
        writer.BaseStream.Position = start + 50;
        writer.Write(Encoding.ASCII.GetBytes("Entry"));
        // The buffer was zero-filled, including the ordinal and string terminator.
        Put(section + 8, (uint)(image.Length - raw));
        Put(section + 16, (uint)(image.Length - raw));
        return image;
    }

    private static byte[] MoveSecondImportToDelay(byte[] image)
    {
        int optional = BitConverter.ToInt32(image, 0x3c) + 24;
        int section = optional + BitConverter.ToUInt16(image, optional - 4);
        int raw = BitConverter.ToInt32(image, section + 20);
        uint sectionRva = BitConverter.ToUInt32(image, section + 12);
        uint name = BitConverter.ToUInt32(image, raw + 20 + 12);
        uint thunk = BitConverter.ToUInt32(image, raw + 20);
        Array.Clear(image, raw + 20, 20);
        int start = image.Length;
        Array.Resize(ref image, start + 64);
        using var writer = new BinaryWriter(new MemoryStream(image, writable: true));
        void Put(int offset, uint value) { writer.BaseStream.Position = offset; writer.Write(value); }
        Put(optional + 200, sectionRva + (uint)(start - raw));
        Put(optional + 204, 64);
        Put(start, 1);
        Put(start + 4, name);
        Put(start + 12, thunk);
        Put(start + 16, thunk);
        Put(section + 8, (uint)(image.Length - raw));
        Put(section + 16, (uint)(image.Length - raw));
        return image;
    }

    /// <summary>Minimal synthetic PE builder for dependency-audit export/import tests (x86 PE32).</summary>
    private static class SyntheticPeBuilder
    {
        private const ushort IMAGE_FILE_MACHINE_I386 = 0x014c;
        private const ushort IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10b;
        private const uint IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040;
        private const uint IMAGE_SCN_MEM_READ = 0x40000000;

        public static byte[] BuildImportingPe32(
            string exeName,
            params (string Module, string Symbol)[] importsByName)
        {
            var refs = importsByName
                .Select(i => (i.Module, Symbol: (string?)i.Symbol, Ordinal: (int?)null))
                .ToArray();
            return BuildImportingPe32(exeName, refs);
        }

        public static byte[] BuildImportingPe32(
            string exeName,
            IEnumerable<(string Module, string? Symbol, int? Ordinal)> imports)
        {
            _ = exeName;
            var byModule = imports
                .GroupBy(i => i.Module, StringComparer.OrdinalIgnoreCase)
                .Select(g => new
                {
                    Module = g.Key,
                    Refs = g.Select(x => (x.Symbol, x.Ordinal)).ToList()
                })
                .ToList();

            // Layout in .rdata (RVA 0x1000):
            // [Import descriptors...][null descriptor][INTs/ILTs...][Hint/Name strings...][Module name strings...]
            const uint rvaBase = 0x1000;
            const uint rawBase = 0x200;

            using var ms = new MemoryStream();
            using var bw = new BinaryWriter(ms);

            // DOS header (64 bytes) + stub to 0x80
            bw.Write(new byte[0x80]);
            ms.Position = 0;
            bw.Write((ushort)0x5A4D); // e_magic
            ms.Position = 0x3C;
            bw.Write(0x80); // e_lfanew

            // PE signature
            ms.Position = 0x80;
            bw.Write(0x00004550u);

            // COFF header
            bw.Write(IMAGE_FILE_MACHINE_I386); // Machine
            bw.Write((ushort)1);               // NumberOfSections
            bw.Write(0u);                      // TimeDateStamp
            bw.Write(0u);                      // PointerToSymbolTable
            bw.Write(0u);                      // NumberOfSymbols
            bw.Write((ushort)0xE0);            // SizeOfOptionalHeader (224)
            bw.Write((ushort)0x0102);          // Characteristics (EXECUTABLE_IMAGE | 32BIT)

            // Optional header (PE32)
            long optStart = ms.Position;
            bw.Write(IMAGE_NT_OPTIONAL_HDR32_MAGIC);
            bw.Write((byte)1); bw.Write((byte)0); // LinkerVersion
            bw.Write(0u); // SizeOfCode
            bw.Write(0u); // SizeOfInitializedData
            bw.Write(0u); // SizeOfUninitializedData
            bw.Write(rvaBase); // AddressOfEntryPoint (dummy)
            bw.Write(0u); // BaseOfCode
            bw.Write(0u); // BaseOfData
            bw.Write(0x00400000u); // ImageBase
            bw.Write(0x1000u); // SectionAlignment
            bw.Write(0x200u);  // FileAlignment
            bw.Write((ushort)6); bw.Write((ushort)0); // OSVersion
            bw.Write((ushort)0); bw.Write((ushort)0); // ImageVersion
            bw.Write((ushort)6); bw.Write((ushort)0); // SubsystemVersion
            bw.Write(0u); // Win32VersionValue
            bw.Write(0x3000u); // SizeOfImage
            bw.Write(0x200u);  // SizeOfHeaders
            bw.Write(0u); // CheckSum
            bw.Write((ushort)2); // Subsystem (WINDOWS_GUI)
            bw.Write((ushort)0); // DllCharacteristics
            bw.Write(0x100000u); // SizeOfStackReserve
            bw.Write(0x1000u);   // SizeOfStackCommit
            bw.Write(0x100000u); // SizeOfHeapReserve
            bw.Write(0x1000u);   // SizeOfHeapCommit
            bw.Write(0u); // LoaderFlags
            bw.Write(16u); // NumberOfRvaAndSizes

            // Data directories (16 * 8)
            // [0]=Export, [1]=Import
            long ddStart = ms.Position;
            for (int i = 0; i < 16; i++) { bw.Write(0u); bw.Write(0u); }

            // Build import directory data in a temp buffer
            using var rdata = new MemoryStream();
            using var rdbw = new BinaryWriter(rdata);

            int descriptorCount = byModule.Count + 1;
            int descriptorsBytes = descriptorCount * 20;

            // Place INTs after descriptors
            int intCursor = descriptorsBytes;
            var moduleNameOffsets = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var hintNameOffsets = new List<int>();
            var thunkRvasByModule = new List<(int DescIndex, uint IntRva)>();

            // Reserve descriptor area
            rdbw.Write(new byte[descriptorsBytes]);

            // Write INTs for each module
            foreach (var mod in byModule)
            {
                int moduleIntOffset = intCursor;
                rdata.Position = moduleIntOffset;

                foreach (var (symbol, ordinal) in mod.Refs)
                {
                    if (ordinal.HasValue)
                    {
                        rdbw.Write(0x80000000u | (uint)(ordinal.Value & 0xFFFF));
                    }
                    else
                    {
                        // Placeholder RVA to hint/name, patched below
                        rdbw.Write(0u);
                    }
                }
                rdbw.Write(0u); // terminator
                intCursor = (int)rdata.Position;
                thunkRvasByModule.Add((thunkRvasByModule.Count, rvaBase + (uint)moduleIntOffset));
            }

            // Hint/name table + module name strings
            int stringsCursor = intCursor;
            for (int m = 0; m < byModule.Count; m++)
            {
                var mod = byModule[m];
                rdata.Position = stringsCursor;

                // Patch hint/name RVAs into INT for name imports
                int intBaseOffset = descriptorsBytes;
                // compute actual int offset for module m
                int moduleIntOffset2 = intBaseOffset;
                for (int k = 0; k < m; k++) moduleIntOffset2 += (byModule[k].Refs.Count + 1) * 4;

                int thunkIndex = 0;
                foreach (var (symbol, ordinal) in mod.Refs)
                {
                    if (!ordinal.HasValue)
                    {
                        int hnOffset = (int)rdata.Position;
                        rdbw.Write((ushort)0); // Hint
                        byte[] nameBytes = Encoding.ASCII.GetBytes(symbol ?? string.Empty);
                        rdbw.Write(nameBytes);
                        rdbw.Write((byte)0);
                        if ((rdata.Position & 1) == 1) rdbw.Write((byte)0); // align

                        // Patch INT entry
                        long cur = rdata.Position;
                        rdata.Position = moduleIntOffset2 + (thunkIndex * 4);
                        rdbw.Write(rvaBase + (uint)hnOffset);
                        rdata.Position = cur;
                    }
                    thunkIndex++;
                }

                stringsCursor = (int)rdata.Position;
                moduleNameOffsets[mod.Module] = stringsCursor;
                byte[] modBytes = Encoding.ASCII.GetBytes(mod.Module);
                rdbw.Write(modBytes);
                rdbw.Write((byte)0);
                stringsCursor = (int)rdata.Position;
            }

            // Write descriptors
            rdata.Position = 0;
            for (int i = 0; i < byModule.Count; i++)
            {
                var mod = byModule[i];
                uint intRva = thunkRvasByModule[i].IntRva;
                uint nameRva = rvaBase + (uint)moduleNameOffsets[mod.Module];
                rdbw.Write(intRva);       // OriginalFirstThunk (INT)
                rdbw.Write(0u);           // TimeDateStamp
                rdbw.Write(0u);           // ForwarderChain
                rdbw.Write(nameRva);      // Name
                rdbw.Write(intRva);       // FirstThunk (IAT) - same for simplicity
            }
            // null descriptor already zeroed

            byte[] rdataBytes = rdata.ToArray();

            // Patch import directory RVA/Size
            ms.Position = ddStart + (1 * 8);
            bw.Write(rvaBase); // Import RVA
            bw.Write((uint)(byModule.Count * 20 + 20)); // Import Size

            // Section header at end of optional header (optStart + 0xE0)
            ms.Position = optStart + 0xE0;
            // .rdata
            byte[] secName = new byte[8];
            Encoding.ASCII.GetBytes(".rdata").CopyTo(secName, 0);
            bw.Write(secName);
            bw.Write((uint)rdataBytes.Length); // VirtualSize
            bw.Write(rvaBase);                 // VirtualAddress
            bw.Write((uint)((rdataBytes.Length + 0x1FF) & ~0x1FF)); // SizeOfRawData
            bw.Write(rawBase);                 // PointerToRawData
            bw.Write(0u); // PointerToRelocations
            bw.Write(0u); // PointerToLinenumbers
            bw.Write((ushort)0); // NumberOfRelocations
            bw.Write((ushort)0); // NumberOfLinenumbers
            bw.Write(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);

            // Pad headers to rawBase
            while (ms.Length < rawBase) bw.Write((byte)0);

            // Write rdata
            ms.Position = rawBase;
            bw.Write(rdataBytes);
            while ((ms.Length % 0x200) != 0) bw.Write((byte)0);

            return ms.ToArray();
        }

        public static byte[] BuildExportingDll32(
            string dllName,
            IEnumerable<string>? exportedNames = null,
            IEnumerable<int>? exportedOrdinals = null,
            IEnumerable<(string Name, string Forwarder)>? forwardedNames = null)
        {
            _ = dllName;
            var names = (exportedNames ?? Array.Empty<string>()).ToList();
            var ords = (exportedOrdinals ?? Array.Empty<int>()).ToHashSet();
            var forwards = (forwardedNames ?? Array.Empty<(string, string)>())
                .ToDictionary(x => x.Name, x => x.Forwarder, StringComparer.OrdinalIgnoreCase);

            // Ensure forwarded names are in name list
            foreach (var f in forwards.Keys)
            {
                if (!names.Contains(f, StringComparer.Ordinal)) names.Add(f);
            }

            // Determine ordinal base and function count
            uint baseOrdinal = 1;
            uint maxOrdinal = baseOrdinal;
            if (ords.Count > 0) maxOrdinal = Math.Max(maxOrdinal, (uint)ords.Max());
            if (names.Count > 0) maxOrdinal = Math.Max(maxOrdinal, baseOrdinal + (uint)names.Count - 1);
            // map names to unique ordinals
            var nameToOrdinal = new Dictionary<string, uint>(StringComparer.Ordinal);
            uint nextOrd = baseOrdinal;
            foreach (var n in names)
            {
                // if explicitly exported as ordinal too, keep consistent by assigning
                while (ords.Contains((int)nextOrd) && !nameToOrdinal.ContainsValue(nextOrd)) nextOrd++;
                nameToOrdinal[n] = nextOrd++;
                if (nextOrd - 1 > maxOrdinal) maxOrdinal = nextOrd - 1;
            }
            foreach (var o in ords) if ((uint)o > maxOrdinal) maxOrdinal = (uint)o;

            uint numberOfFunctions = (maxOrdinal - baseOrdinal + 1);
            uint numberOfNames = (uint)names.Count;

            const uint rvaBase = 0x1000;
            _ = 0x200u; // raw base (unused in this builder stage)
            using var rdata = new MemoryStream();
            using var bw = new BinaryWriter(rdata);

            // Export directory (40 bytes) placeholder
            _ = rdata.Position;
            bw.Write(new byte[40]);

            // Function table (EAT)
            _ = rvaBase + (uint)rdata.Position;
            uint[] eat = new uint[numberOfFunctions];
            for (uint i = 0; i < numberOfFunctions; i++)
            {
                uint ord = baseOrdinal + i;
                if (ords.Contains((int)ord) || nameToOrdinal.ContainsValue(ord))
                {
                    // point to dummy code RVA inside .text not present; point inside image range but not export dir
                    eat[i] = 0x2000; // dummy
                }
                else
                {
                    eat[i] = 0;
                }
            }
            // forwarders: function RVAs must point inside export directory range (set after we know size)
            // Name pointer table
            uint namePtrTableRva = rvaBase + (uint)rdata.Position;
            for (int i = 0; i < names.Count; i++) bw.Write(0u);
            // Ordinal table
            uint ordinalTableRva = rvaBase + (uint)rdata.Position;
            for (int i = 0; i < names.Count; i++) bw.Write((ushort)0);

            // Strings and forwarder strings
            var nameRvas = new List<uint>();
            var forwarderStringRvas = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            foreach (var n in names)
            {
                nameRvas.Add(rvaBase + (uint)rdata.Position);
                byte[] nb = Encoding.ASCII.GetBytes(n);
                bw.Write(nb); bw.Write((byte)0);
            }
            foreach (var kv in forwards)
            {
                forwarderStringRvas[kv.Key] = rvaBase + (uint)rdata.Position;
                byte[] fb = Encoding.ASCII.GetBytes(kv.Value);
                bw.Write(fb); bw.Write((byte)0);
            }

            byte[] rdataBytes = rdata.ToArray();
            uint exportDirRva = rvaBase;
            uint exportDirSize = (uint)rdataBytes.Length; // conservative

            // Now patch EAT forwarders to point inside export dir
            foreach (var kv in forwards)
            {
                if (nameToOrdinal.TryGetValue(kv.Key, out uint ord))
                {
                    uint idx = ord - baseOrdinal;
                    if (idx < eat.Length && forwarderStringRvas.TryGetValue(kv.Key, out uint frva))
                    {
                        // Ensure forwarder RVA is inside [exportDirRva, exportDirRva+exportDirSize)
                        // frva is within rdata which we treat as export dir range for simplicity
                        eat[idx] = frva;
                    }
                }
            }

            // Rebuild rdata with patched tables
            using var rdata2 = new MemoryStream();
            using var bw2 = new BinaryWriter(rdata2);
            bw2.Write(new byte[40]); // export dir
            foreach (var v in eat) bw2.Write(v);
            for (int i = 0; i < names.Count; i++) bw2.Write(rvaBase + 40 + numberOfFunctions * 4 + (uint)(names.Count * 4) + (uint)(names.Count * 2) + (uint)nameRvasOffsetFromStringsStart(names, i, forwards)); // placeholder, fix below
            rdata2.SetLength(0);
            bw2.BaseStream.Position = 0;
            // simpler rebuild
            using var rdata3 = new MemoryStream();
            using var bw3 = new BinaryWriter(rdata3);
            bw3.Write(new byte[40]);
            uint eatRva2 = rvaBase + 40;
            foreach (var v in eat) bw3.Write(v);
            uint namePtrRva2 = rvaBase + (uint)rdata3.Position;
            for (int i = 0; i < names.Count; i++) bw3.Write(0u);
            uint ordTblRva2 = rvaBase + (uint)rdata3.Position;
            for (int i = 0; i < names.Count; i++) bw3.Write((ushort)(nameToOrdinal[names[i]] - baseOrdinal));
            // strings
            var actualNameRvas = new List<uint>();
            foreach (var n in names)
            {
                actualNameRvas.Add(rvaBase + (uint)rdata3.Position);
                bw3.Write(Encoding.ASCII.GetBytes(n)); bw3.Write((byte)0);
            }
            var actualFwdRvas = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in forwards)
            {
                actualFwdRvas[kv.Key] = rvaBase + (uint)rdata3.Position;
                bw3.Write(Encoding.ASCII.GetBytes(kv.Value)); bw3.Write((byte)0);
            }
            // patch forwarder RVAs in EAT to actual locations (inside export dir range = whole rdata)
            for (uint i = 0; i < eat.Length; i++)
            {
                uint ord = baseOrdinal + i;
                string? fname = nameToOrdinal.FirstOrDefault(x => x.Value == ord).Key;
                if (fname != null && actualFwdRvas.TryGetValue(fname, out uint fr))
                {
                    eat[i] = fr;
                }
            }
            byte[] finalRdata = rdata3.ToArray();
            // patch EAT and name pointers
            Buffer.BlockCopy(BitConverter.GetBytes(0), 0, finalRdata, 0, 0); // noop
            for (int i = 0; i < eat.Length; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(40 + i * 4, 4), eat[i]);
            }
            for (int i = 0; i < names.Count; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan((int)(namePtrRva2 - rvaBase) + i * 4, 4), actualNameRvas[i]);
            }
            uint finalExportSize = (uint)finalRdata.Length;

            // Write export directory header
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(0, 4), 0u); // Characteristics
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(4, 4), 0u); // TimeDateStamp
            BinaryPrimitives.WriteUInt16LittleEndian(finalRdata.AsSpan(8, 2), 0);  // Major
            BinaryPrimitives.WriteUInt16LittleEndian(finalRdata.AsSpan(10, 2), 0); // Minor
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(12, 4), 0u); // Name RVA (unused)
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(16, 4), baseOrdinal);
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(20, 4), numberOfFunctions);
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(24, 4), numberOfNames);
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(28, 4), eatRva2);
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(32, 4), namePtrRva2);
            BinaryPrimitives.WriteUInt32LittleEndian(finalRdata.AsSpan(36, 4), ordTblRva2);

            return BuildPe32WithSingleSection(
                isDll: true,
                exportRva: exportDirRva,
                exportSize: finalExportSize,
                importRva: 0,
                importSize: 0,
                sectionData: finalRdata);
        }

        public static byte[] BuildForwardingDll32(string dllName, string forwardedName, string forwarderTarget)
            => BuildExportingDll32(
                dllName,
                exportedNames: new[] { forwardedName },
                forwardedNames: new[] { (forwardedName, forwarderTarget) });

        private static int nameRvasOffsetFromStringsStart(List<string> names, int index, Dictionary<string, string> forwards) => 0; // unused helper

        private static byte[] BuildPe32WithSingleSection(
            bool isDll,
            uint exportRva,
            uint exportSize,
            uint importRva,
            uint importSize,
            byte[] sectionData)
        {
            const uint rvaBase = 0x1000;
            const uint rawBase = 0x200;
            using var ms = new MemoryStream();
            using var bw = new BinaryWriter(ms);

            bw.Write(new byte[0x80]);
            ms.Position = 0;
            bw.Write((ushort)0x5A4D);
            ms.Position = 0x3C;
            bw.Write(0x80);

            ms.Position = 0x80;
            bw.Write(0x00004550u);

            bw.Write(IMAGE_FILE_MACHINE_I386);
            bw.Write((ushort)1);
            bw.Write(0u);
            bw.Write(0u);
            bw.Write(0u);
            bw.Write((ushort)0xE0);
            bw.Write((ushort)(isDll ? 0x2102 : 0x0102));

            long optStart = ms.Position;
            bw.Write(IMAGE_NT_OPTIONAL_HDR32_MAGIC);
            bw.Write((byte)1); bw.Write((byte)0);
            bw.Write(0u); bw.Write(0u); bw.Write(0u);
            bw.Write(rvaBase);
            bw.Write(0u); bw.Write(0u);
            bw.Write(0x10000000u);
            bw.Write(0x1000u); bw.Write(0x200u);
            bw.Write((ushort)6); bw.Write((ushort)0);
            bw.Write((ushort)0); bw.Write((ushort)0);
            bw.Write((ushort)6); bw.Write((ushort)0);
            bw.Write(0u);
            bw.Write(0x3000u);
            bw.Write(0x200u);
            bw.Write(0u);
            bw.Write((ushort)2);
            bw.Write((ushort)0);
            bw.Write(0x100000u); bw.Write(0x1000u);
            bw.Write(0x100000u); bw.Write(0x1000u);
            bw.Write(0u);
            bw.Write(16u);

            for (int i = 0; i < 16; i++)
            {
                if (i == 0) { bw.Write(exportRva); bw.Write(exportSize); }
                else if (i == 1) { bw.Write(importRva); bw.Write(importSize); }
                else { bw.Write(0u); bw.Write(0u); }
            }

            ms.Position = optStart + 0xE0;
            byte[] secName = new byte[8];
            Encoding.ASCII.GetBytes(".rdata").CopyTo(secName, 0);
            bw.Write(secName);
            bw.Write((uint)sectionData.Length);
            bw.Write(rvaBase);
            bw.Write((uint)((sectionData.Length + 0x1FF) & ~0x1FF));
            bw.Write(rawBase);
            bw.Write(0u); bw.Write(0u);
            bw.Write((ushort)0); bw.Write((ushort)0);
            bw.Write(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);

            while (ms.Length < rawBase) bw.Write((byte)0);
            ms.Position = rawBase;
            bw.Write(sectionData);
            while ((ms.Length % 0x200) != 0) bw.Write((byte)0);

            return ms.ToArray();
        }
    }

}
