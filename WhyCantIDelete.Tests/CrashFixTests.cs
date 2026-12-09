using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// CrashFix engine coverage: WER signature parsing, minidump stream parsing, module validation
/// against real Windows binaries, and the versioned CoreFix JSON contract.
/// </summary>
public sealed class CrashFixTests : IDisposable
{
    private readonly string _root;

    public CrashFixTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "CoreFixKit_CrashTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch
        {
            // Best-effort cleanup; a locked test artifact must not fail the suite.
        }
    }

    // ------------------------------------------------------------------ WER

    [Fact]
    public void WerReportParsesUtf16AppCrashSignature()
    {
        string appPath = Path.Combine(_root, "game.exe");
        File.WriteAllBytes(appPath, Array.Empty<byte>());

        string wer = BuildWerText(appPath, "bad.dll", "c0000005", "0000000000001234", "APPCRASH");
        string path = WriteWerFile(wer, Encoding.Unicode);

        WerReportData data = WerReportReader.Read(path);

        Assert.Equal("APPCRASH", data.Value("EventType"));
        Assert.True(WerReportReader.IsCrashReport(data));
        Assert.Equal("game.exe", data.SignatureValue("Application Name"));
        Assert.Equal("bad.dll", data.SignatureValue("Fault Module Name"));
        Assert.Equal(3, data.LoadedModules.Count);
    }

    [Fact]
    public void WerReportNormalizesSignatureNamesWithoutSpaces()
    {
        string appPath = Path.Combine(_root, "game.exe");
        File.WriteAllBytes(appPath, Array.Empty<byte>());

        string wer =
            "Version=1\r\nEventType=APPCRASH\r\n" +
            "Sig[0].Name=ApplicationName\r\nSig[0].Value=game.exe\r\n" +
            "Sig[1].Name=FaultModuleName\r\nSig[1].Value=engine.dll\r\n" +
            "Sig[2].Name=ExceptionCode\r\nSig[2].Value=c0000005\r\n";

        WerReportData data = WerReportReader.Parse(wer, Path.Combine(_root, "Report.wer"));

        Assert.Equal("game.exe", data.SignatureValue("Application Name"));
        Assert.Equal("engine.dll", data.SignatureValue("Fault Module Name"));
        Assert.Equal("c0000005", data.SignatureValue("Exception Code"));
    }

    [Fact]
    public void WerReportRejectsNonCrashRecords()
    {
        string wer =
            "Version=1\r\nEventType=WindowsServicingFailureInfo\r\n" +
            "Sig[0].Name=OsVersion\r\nSig[0].Value=10.0.19041.7838:1\r\n";

        WerReportData data = WerReportReader.Parse(wer, Path.Combine(_root, "Report.wer"));

        Assert.False(WerReportReader.IsCrashReport(data));

        string path = WriteWerFile(wer, Encoding.UTF8);
        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);

        Assert.False(result.Success);
        Assert.Contains("not an application crash report", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------------ minidump

    [Fact]
    public void MiniDumpReaderParsesExceptionAndModuleList()
    {
        string path = Path.Combine(_root, "crash.dmp");
        File.WriteAllBytes(path, BuildMiniDump());

        MiniDumpData dump = MiniDumpReader.Read(path);

        Assert.True(dump.IsValid, dump.Error);
        Assert.Equal(0xC0000005u, dump.ExceptionCode);
        Assert.Equal(0x180001234ul, dump.ExceptionAddress);
        Assert.Equal(4242u, dump.ThreadId);
        Assert.Equal(PeArchitecture.X64, dump.ProcessArchitecture);
        Assert.Equal(2, dump.Modules.Count);
        Assert.Equal("game.exe", dump.Modules[0].Name);
        Assert.Equal("bad.dll", dump.Modules[1].Name);
    }

    [Fact]
    public void MiniDumpAnalysisResolvesFaultingModuleAndAccessType()
    {
        string path = Path.Combine(_root, "crash.dmp");
        File.WriteAllBytes(path, BuildMiniDump());

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeMiniDump(path);

        Assert.True(result.Success, result.Error);
        Assert.Equal(CrashSourceKind.MiniDump, result.Source);
        Assert.Equal("bad.dll", result.FaultingModuleName);
        Assert.Equal(0x1234ul, result.FaultingModuleOffset);
        Assert.Equal("Write", result.AccessType);
        Assert.Equal("x64", result.ProcessArchitectureText);
        Assert.Contains(result.Findings, finding => finding.Code == "AccessViolation");
    }

    [Fact]
    public void MiniDumpApplicationIdentityIsResolvedWithoutAFaultingModule()
    {
        string path = Path.Combine(_root, "crash.dmp");

        // An exception address that does not fall inside any mapped image (e.g. a corrupted
        // return address) must not erase the application identity that the dump still carries.
        File.WriteAllBytes(path, BuildMiniDump(exceptionAddress: 0x7FFF0000));

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeMiniDump(path);

        Assert.True(result.Success, result.Error);
        Assert.Empty(result.FaultingModuleName);
        Assert.Equal("game.exe", result.ApplicationName);
        Assert.Equal(@"C:\Games\game.exe", result.ApplicationPath);
        Assert.Equal(2, result.Modules.Count);
    }

    [Fact]
    public void WerFaultingModuleIsNotDroppedByTheModuleCap()
    {
        string appPath = CreateFakeExe("game.exe");
        string moduleName = "bad_generated_plugin.dll";

        var signature = new StringBuilder();
        signature.Append("Version=1\r\nEventType=APPCRASH\r\n");
        signature.Append("Sig[0].Name=Application Name\r\nSig[0].Value=game.exe\r\n");
        signature.Append("Sig[1].Name=Application Path\r\nSig[1].Value=").Append(appPath).Append("\r\n");
        signature.Append("Sig[2].Name=Fault Module Name\r\nSig[2].Value=").Append(moduleName).Append("\r\n");
        signature.Append("Sig[3].Name=Exception Code\r\nSig[3].Value=c0000135\r\n");
        signature.Append("Sig[4].Name=Exception Offset\r\nSig[4].Value=0000000000000010\r\n");

        // Windows truncates the LoadedModule block and the faulting module is appended after
        // it, so the cap must never be able to hide the module that explains the crash.
        string systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        for (int index = 0; index < 130; index++)
        {
            signature.Append("LoadedModule[").Append(index).Append("]=")
                .Append(Path.Combine(systemDirectory, "module" + index + ".dll"))
                .Append("\r\n");
        }

        string path = WriteWerFile(signature.ToString(), Encoding.Unicode);
        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);

        Assert.True(result.Success, result.Error);
        Assert.Equal(96, result.Modules.Count);

        CrashModuleInfo faulting = Assert.Single(result.Modules, module => module.IsFaulting);
        Assert.Equal(moduleName, faulting.Name);
        Assert.False(faulting.FileExists);
        Assert.Contains(result.Findings, finding => finding.Code == "HistoricalModuleIdentityUnverified");
    }

    [Fact]
    public void UnverifiedHistoricalModuleDoesNotRecommendARuntimeFromTodaysEmptyFile()
    {
        string appPath = CreateFakeExe("game.exe");
        File.WriteAllBytes(Path.Combine(_root, "vcruntime140.dll"), Array.Empty<byte>());
        string path = WriteWerFile(BuildWerText(appPath, "vcruntime140.dll", "c000007b", "0", "APPCRASH"), Encoding.Unicode);
        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);
        var identity = Assert.Single(result.Findings, finding => finding.Code == "HistoricalModuleIdentityUnverified");
        Assert.Null(identity.Runtime);
        Assert.DoesNotContain(result.Findings, finding => finding.Code == "FaultingModuleCorrupt");
        using JsonDocument json = JsonDocument.Parse(CrashReportService.BuildJsonReport(result));
        Assert.False(json.RootElement.GetProperty("modules").EnumerateArray().First(module => module.GetProperty("faulting").GetBoolean())
            .GetProperty("diskIdentityVerified").GetBoolean());
    }

    // ------------------------------------------------------------------ module validation

    [Fact]
    public void TodaysZeroByteModuleDoesNotEstablishHistoricalCorruption()
    {
        string appPath = CreateFakeExe("game.exe");
        string modulePath = Path.Combine(_root, "bad.dll");
        File.WriteAllBytes(modulePath, Array.Empty<byte>());

        string path = WriteWerFile(
            BuildWerText(appPath, "bad.dll", "c000007b", "0000000000000000", "APPCRASH"),
            Encoding.Unicode);

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);

        Assert.True(result.Success, result.Error);
        CrashFinding finding = Assert.Single(result.Findings, f => f.Code == "HistoricalModuleIdentityUnverified");
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal(0L, Assert.Single(result.Modules, module => module.IsFaulting).FileSizeBytes);
        Assert.DoesNotContain(result.Findings, f => f.Code == "FaultingModuleCorrupt");
    }

    [Fact]
    public void ArchitectureMismatchUsesRealWindowsBinaries()
    {
        string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string sysWow64 = Environment.GetFolderPath(Environment.SpecialFolder.SystemX86);
        string sourceX64 = Path.Combine(system32, "notepad.exe");
        string sourceX86 = Path.Combine(sysWow64, "cmd.exe");

        // The test host is x64-only; skip when the WOW64 directory is unavailable.
        if (!File.Exists(sourceX64) || !File.Exists(sourceX86))
        {
            return;
        }

        string appPath = Path.Combine(_root, "app.exe");
        string modulePath = Path.Combine(_root, "bad.dll");
        File.Copy(sourceX64, appPath, overwrite: true);
        File.Copy(sourceX86, modulePath, overwrite: true);

        string path = WriteWerFile(
            BuildWerText(appPath, "bad.dll", "c000007b", "0000000000000000", "APPCRASH"),
            Encoding.Unicode);

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);

        Assert.Equal("x64", result.ProcessArchitectureText);
        Assert.Single(result.Findings, f => f.Code == "HistoricalModuleIdentityUnverified");
        Assert.DoesNotContain(result.Findings, f => f.Code == "FaultingModuleArchitectureMismatch");
        Assert.Equal(PeArchitecture.X86, Assert.Single(result.Modules, module => module.IsFaulting).Architecture);
        Assert.Contains(result.Findings, f => f.Code == "LoaderFailure");
    }

    [Fact]
    public void DllShadowingIsDetectedForLocalCopy()
    {
        string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string source = Path.Combine(system32, "version.dll");

        if (!File.Exists(source))
        {
            return;
        }

        string appPath = Path.Combine(_root, "app.exe");
        File.Copy(Path.Combine(system32, "notepad.exe"), appPath, overwrite: true);
        File.Copy(source, Path.Combine(_root, "version.dll"), overwrite: true);

        string path = WriteWerFile(
            BuildWerText(appPath, "version.dll", "c0000005", "0000000000000010", "APPCRASH"),
            Encoding.Unicode);

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);

        Assert.Single(result.Findings, f => f.Code == "HistoricalModuleIdentityUnverified");
        Assert.DoesNotContain(result.Findings, f => f.Code == "DllShadowing");
        Assert.True(Assert.Single(result.Modules, module => module.IsFaulting).IsLocalOverlay);
    }

    [Fact]
    public void InvalidSelectedStreamYieldsPartialEvidenceWithoutInventingAModuleOffset()
    {
        byte[] bytes = BuildMiniDump();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(32 + 24 + 8), 0xFFFFFFF0);
        string path = Path.Combine(_root, "partial.dmp");
        File.WriteAllBytes(path, bytes);
        var result = new CrashAnalysisService().AnalyzeMiniDump(path);
        Assert.True(result.Success);
        Assert.True(result.IsPartial);
        Assert.NotEmpty(result.EvidenceWarnings);
        Assert.Null(result.FaultingModuleOffset);
        Assert.Equal(0x180001234ul, result.ExceptionAddress);
        Assert.Equal(0xDEADBEEFul, result.AccessAddress);
        using var json = JsonDocument.Parse(CrashReportService.BuildJsonReport(result));
        Assert.True(json.RootElement.GetProperty("crash").GetProperty("partial").GetBoolean());
        Assert.Equal(0xDEADBEEFul, json.RootElement.GetProperty("crash").GetProperty("accessAddress").GetUInt64());
    }

    [Fact]
    public void AValidDumpWithoutAnExceptionRemainsPartialAndDoesNotEnterTheCrashDiary()
    {
        byte[] bytes = BuildMiniDump();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(32 + 12), 99);
        string path = Path.Combine(_root, "no-exception.dmp");
        File.WriteAllBytes(path, bytes);
        var result = new CrashAnalysisService().AnalyzeMiniDump(path);
        Assert.True(result.Success);
        Assert.True(result.IsPartial);
        Assert.Null(result.ExceptionCode);
        Assert.Null(CrashHistoryStore.CreateEntry(result));
    }

    [Fact]
    public void SameNamedDumpModulesAreAttributedByRecordedRange()
    {
        string path = Path.Combine(_root, "same-name.dmp");
        File.WriteAllBytes(path, BuildMiniDump(exePath: @"C:\one\same.dll", dllPath: @"C:\two\same.dll"));
        var result = new CrashAnalysisService().AnalyzeMiniDump(path);
        var faulting = Assert.Single(result.Modules, module => module.IsFaulting);
        Assert.Equal(0x180000000ul, faulting.BaseAddress);
        Assert.Equal(@"C:\two\same.dll", faulting.Path);
        Assert.False(faulting.IsDiskIdentityVerified);
    }

    // ------------------------------------------------------------------ knowledge base / schema

    [Fact]
    public void StatusCodeKnowledgeBaseKeepsLaunchMonitorWording()
    {
        CrashCodeInfo info = CrashCodeKnowledgeBase.Resolve(0xC000007B)!;

        Assert.Equal("Invalid image format", info.Headline);
        Assert.Equal("Loader", info.Category);
        Assert.Equal("STATUS_INVALID_IMAGE_FORMAT", info.Name);

        CrashCodeInfo overrun = CrashCodeKnowledgeBase.Resolve(0xC0000409)!;
        Assert.Equal("Memory", overrun.Category);

        Assert.Null(CrashCodeKnowledgeBase.Resolve(0x12345678));
    }

    [Fact]
    public void CrashJsonUsesCoreFixSchema12WithEnglishKeys()
    {
        string appPath = CreateFakeExe("game.exe");
        string path = WriteWerFile(
            BuildWerText(appPath, "missing.dll", "c0000135", "0000000000000000", "APPCRASH"),
            Encoding.Unicode);

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeWerReport(path);
        string json = CrashReportService.BuildJsonReport(result);

        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;

        Assert.Equal("1.2", root.GetProperty("schemaVersion").GetString());
        Assert.Equal("crashAnalysis", root.GetProperty("reportType").GetString());
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.Equal("WerReport", root.GetProperty("input").GetProperty("source").GetString());
        Assert.Equal("0xC0000135", root.GetProperty("crash").GetProperty("exceptionCode").GetString());
        Assert.Equal("missing.dll", root.GetProperty("crash").GetProperty("faultingModule").GetString());
        Assert.Equal(JsonValueKind.Array, root.GetProperty("findings").ValueKind);
        Assert.True(root.GetProperty("summary").GetProperty("findingCount").GetInt32() > 0);
    }

    [Fact]
    public void CrashTextReportContainsForensicSections()
    {
        string path = Path.Combine(_root, "crash.dmp");
        File.WriteAllBytes(path, BuildMiniDump());

        CrashAnalysisResult result = new CrashAnalysisService().AnalyzeMiniDump(path);
        string text = CrashReportService.BuildTextReport(result);

        Assert.Contains("COREFIXKIT · CRASHFIX", text, StringComparison.Ordinal);
        Assert.Contains("CRASH SIGNATURE", text, StringComparison.Ordinal);
        Assert.Contains("MODULE INSPECTION", text, StringComparison.Ordinal);
        Assert.Contains("bad.dll", text, StringComparison.Ordinal);
        Assert.Contains("schema 1.2", text, StringComparison.Ordinal);
        Assert.DoesNotContain("TODO", text, StringComparison.Ordinal);
    }

    [Fact]
    public void DeleteFixJsonSchemaStaysFrozenAt11()
    {
        var scan = new ScanResult
        {
            TargetPath = Path.Combine(_root, "locked.txt"),
            TargetExists = true
        };

        string json = DiagnosticReportService.BuildDeleteFixJsonReport(
            scan,
            scan.TargetPath,
            isAdmin: false,
            privilegeText: "Standard User");

        using JsonDocument document = JsonDocument.Parse(json);
        Assert.Equal("1.1", document.RootElement.GetProperty("SchemaVersion").GetString());
        Assert.Equal("CoreFixKit", document.RootElement.GetProperty("Product").GetString());

        string coreFixJson = DiagnosticReportService.BuildCoreFixJsonReport(new DependencyAuditResult());
        using JsonDocument coreFixDocument = JsonDocument.Parse(coreFixJson);
        Assert.Equal("1.2", coreFixDocument.RootElement.GetProperty("SchemaVersion").GetString());
    }

    [Fact]
    public async Task UnsupportedInputFailsWithoutThrowing()
    {
        string path = Path.Combine(_root, "notes.txt");
        File.WriteAllText(path, "not a crash record");

        CrashAnalysisResult result = await new CrashAnalysisService().AnalyzeAsync(path);

        Assert.False(result.Success);
        Assert.False(string.IsNullOrWhiteSpace(result.Error));
    }

    // ------------------------------------------------------------------ helpers

    private string CreateFakeExe(string fileName)
    {
        string path = Path.Combine(_root, fileName);
        File.WriteAllBytes(path, Array.Empty<byte>());
        return path;
    }

    private string WriteWerFile(string content, Encoding encoding)
    {
        string directory = Path.Combine(_root, "wer_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "Report.wer");
        File.WriteAllText(path, content, encoding);
        return path;
    }

    private static string BuildWerText(string appPath, string moduleName, string exceptionCode, string offset, string eventType)
    {
        string modulePath = Path.Combine(Path.GetDirectoryName(appPath)!, moduleName);

        return
            "Version=1\r\n" +
            "EventType=" + eventType + "\r\n" +
            "EventTime=134000000000000000\r\n" +
            "ReportIdentifier=11111111-2222-3333-4444-555555555555\r\n" +
            "Sig[0].Name=Application Name\r\nSig[0].Value=" + Path.GetFileName(appPath) + "\r\n" +
            "Sig[1].Name=Application Version\r\nSig[1].Value=1.0.0.0\r\n" +
            "Sig[2].Name=Application Path\r\nSig[2].Value=" + appPath + "\r\n" +
            "Sig[3].Name=Fault Module Name\r\nSig[3].Value=" + moduleName + "\r\n" +
            "Sig[4].Name=Fault Module Version\r\nSig[4].Value=1.0.0.0\r\n" +
            "Sig[5].Name=Fault Module Timestamp\r\nSig[5].Value=5F000000\r\n" +
            "Sig[6].Name=Exception Code\r\nSig[6].Value=" + exceptionCode + "\r\n" +
            "Sig[7].Name=Exception Offset\r\nSig[7].Value=" + offset + "\r\n" +
            "LoadedModule[0]=" + Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "ntdll.dll") + "\r\n" +
            "LoadedModule[1]=" + modulePath + "\r\n" +
            "LoadedModule[2]=" + appPath + "\r\n";
    }

    /// <summary>
    /// Hand-built minidump: header + 3 directory entries + SystemInfo + ExceptionStream +
    /// ModuleListStream + two MINIDUMP_STRING names. The exception address sits inside module 2.
    /// </summary>
    private static byte[] BuildMiniDump(ulong exceptionAddress = 0x180001234, string? exePath = null, string? dllPath = null)
    {
        const int headerSize = 32;
        const int directoryEntrySize = 12;
        const int streamCount = 3;

        int directoryRva = headerSize;
        int systemInfoRva = directoryRva + streamCount * directoryEntrySize;
        int exceptionRva = systemInfoRva + 56;
        int moduleListRva = exceptionRva + 8 + 152;

        const int moduleCount = 2;
        int moduleListSize = 4 + moduleCount * 108;
        int stringsRva = moduleListRva + moduleListSize;

        exePath ??= @"C:\Games\game.exe";
        dllPath ??= @"C:\Games\bad.dll";

        int exeNameRva = stringsRva;
        int exeNameBytes = exePath.Length * 2;
        int dllNameRva = exeNameRva + 4 + exeNameBytes;
        int dllNameBytes = dllPath.Length * 2;
        int totalSize = dllNameRva + 4 + dllNameBytes;

        byte[] buffer = new byte[totalSize];

        // MINIDUMP_HEADER
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0), 0x504D444D);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(4), 0xA793);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8), streamCount);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(12), (uint)directoryRva);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(20), 0x5F000000);

        // MINIDUMP_DIRECTORY[0] = SystemInfoStream
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva), 7);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 4), 56);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 8), (uint)systemInfoRva);

        // MINIDUMP_DIRECTORY[1] = ExceptionStream
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 12), 6);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 16), 8 + 152);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 20), (uint)exceptionRva);

        // MINIDUMP_DIRECTORY[2] = ModuleListStream
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 24), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 28), (uint)moduleListSize);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(directoryRva + 32), (uint)moduleListRva);

        // MINIDUMP_SYSTEM_INFO.ProcessorArchitecture = AMD64
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(systemInfoRva), 9);

        // MINIDUMP_EXCEPTION_STREAM
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(exceptionRva), 4242);
        int record = exceptionRva + 8;
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(record), 0xC0000005);
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(record + 16), exceptionAddress);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(record + 24), 2);
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(record + 32), 1); // write
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(record + 40), 0xDEADBEEF);

        // MINIDUMP_MODULE_LIST
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(moduleListRva), moduleCount);

        int module0 = moduleListRva + 4;
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(module0), 0x140000000);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(module0 + 8), 0x10000);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(module0 + 16), 0x5F000000);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(module0 + 20), (uint)exeNameRva);

        int module1 = module0 + 108;
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(module1), 0x180000000);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(module1 + 8), 0x10000);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(module1 + 16), 0x5F000000);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(module1 + 20), (uint)dllNameRva);

        // MINIDUMP_STRING values
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(exeNameRva), (uint)exeNameBytes);
        Encoding.Unicode.GetBytes(exePath).CopyTo(buffer, exeNameRva + 4);

        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(dllNameRva), (uint)dllNameBytes);
        Encoding.Unicode.GetBytes(dllPath).CopyTo(buffer, dllNameRva + 4);

        return buffer;
    }
}
