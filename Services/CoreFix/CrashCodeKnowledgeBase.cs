namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Explanation of one Windows exit / exception status code.</summary>
public sealed class CrashCodeInfo
{
    public uint Code { get; init; }

    public string Name { get; init; } = string.Empty;

    public string Headline { get; init; } = string.Empty;

    public string Diagnosis { get; init; } = string.Empty;

    public string Suggestion { get; init; } = string.Empty;

    public string Severity { get; init; } = "Error";

    /// <summary>Loader / Runtime / Memory / Managed / Hardware / Debug.</summary>
    public string Category { get; init; } = string.Empty;

    public string CodeText => "0x" + Code.ToString("X8");
}

/// <summary>
/// Single source of truth for NTSTATUS and structured-exception decoding. Shared by the live
/// launch monitor (CoreFixLib) and CrashFix so both always report the same explanation.
/// </summary>
public static class CrashCodeKnowledgeBase
{
    private static readonly Dictionary<uint, CrashCodeInfo> Codes = BuildCodes();

    public static CrashCodeInfo? Resolve(uint code)
        => Codes.TryGetValue(code, out CrashCodeInfo? info) ? info : null;

    public static string NameOf(uint code)
        => Codes.TryGetValue(code, out CrashCodeInfo? info) ? info.Name : "Unrecognized status code";

    public static IReadOnlyDictionary<uint, CrashCodeInfo> All => Codes;

    /// <summary>Human description of a minidump access violation access type.</summary>
    public static string DescribeAccessKind(ulong? accessKind) => accessKind switch
    {
        0 => "Read",
        1 => "Write",
        8 => "Execute (DEP / NX)",
        _ => string.Empty
    };

    private static Dictionary<uint, CrashCodeInfo> BuildCodes()
    {
        var codes = new Dictionary<uint, CrashCodeInfo>
        {
            [0xC000007B] = new CrashCodeInfo
            {
                Code = 0xC000007B,
                Name = "STATUS_INVALID_IMAGE_FORMAT",
                Headline = "Invalid image format",
                Diagnosis = "A 32-bit/64-bit architecture mismatch or corrupted runtime DLL caused STATUS_INVALID_IMAGE_FORMAT.",
                Suggestion = "Audit the local DLLs and quarantine the mismatched image, then install the correct x86/x64 runtime.",
                Severity = "Error",
                Category = "Loader"
            },
            [0xC0000135] = new CrashCodeInfo
            {
                Code = 0xC0000135,
                Name = "STATUS_DLL_NOT_FOUND",
                Headline = "DLL not found",
                Diagnosis = "A required DLL was not found in the application folder, System32/SysWOW64, Windows or PATH.",
                Suggestion = "Run the dependency audit and install the mapped redistributable or verify the application files.",
                Severity = "Error",
                Category = "Loader"
            },
            [0xC0000142] = new CrashCodeInfo
            {
                Code = 0xC0000142,
                Name = "STATUS_DLL_INIT_FAILED",
                Headline = "DLL initialization failed",
                Diagnosis = "A DLL failed during DllMain initialization; overlays, damaged runtimes and system corruption are common causes.",
                Suggestion = "Disable overlays, reinstall the identified runtime and consider running sfc /scannow.",
                Severity = "Error",
                Category = "Loader"
            },
            [0xC0000005] = new CrashCodeInfo
            {
                Code = 0xC0000005,
                Name = "STATUS_ACCESS_VIOLATION",
                Headline = "Access violation",
                Diagnosis = "The process faulted while accessing memory during startup.",
                Suggestion = "Check shader/config caches, GPU drivers, DEP/Exploit Protection and application integrity.",
                Severity = "Error",
                Category = "Memory"
            },
            [0xC000001D] = new CrashCodeInfo
            {
                Code = 0xC000001D,
                Name = "STATUS_ILLEGAL_INSTRUCTION",
                Headline = "Illegal instruction",
                Diagnosis = "The binary executed an instruction unsupported by this CPU.",
                Suggestion = "Check the application's CPU requirements and install an architecture-compatible build.",
                Severity = "Error",
                Category = "Hardware"
            },
            [0xC000012F] = new CrashCodeInfo
            {
                Code = 0xC000012F,
                Name = "STATUS_INVALID_IMAGE_NOT_MZ",
                Headline = "Invalid image",
                Diagnosis = "The executable or a loaded DLL is not a valid MZ/PE image.",
                Suggestion = "Quarantine the corrupt local DLL and reinstall the owning runtime or application.",
                Severity = "Error",
                Category = "Loader"
            },
            [0xE0434352] = new CrashCodeInfo
            {
                Code = 0xE0434352,
                Name = "CLR_EXCEPTION",
                Headline = "Unhandled .NET exception",
                Diagnosis = "The CLR terminated the process because an unhandled managed exception escaped.",
                Suggestion = "Inspect the application's own logs and install the required .NET runtime.",
                Severity = "Error",
                Category = "Managed"
            },
            [0xC00000FD] = new CrashCodeInfo
            {
                Code = 0xC00000FD,
                Name = "STATUS_STACK_OVERFLOW",
                Headline = "Stack overflow",
                Diagnosis = "The process exhausted its native stack during startup.",
                Suggestion = "Check startup plugins, recursive configuration and the application's crash logs.",
                Severity = "Error",
                Category = "Memory"
            },
            [0xC0000409] = new CrashCodeInfo
            {
                Code = 0xC0000409,
                Name = "STATUS_STACK_BUFFER_OVERRUN",
                Headline = "Stack buffer overrun / fast-fail",
                Diagnosis = "The process hit a __fastfail path: a /GS security-cookie overrun, a corrupted stack frame, or an exploit-protection block.",
                Suggestion = "Verify the binary's own integrity, disable overclocking/AGS, and review Windows Exploit Protection mitigations for this executable.",
                Severity = "Error",
                Category = "Memory"
            },
            [0xC0000374] = new CrashCodeInfo
            {
                Code = 0xC0000374,
                Name = "STATUS_HEAP_CORRUPTION",
                Headline = "Heap corruption",
                Diagnosis = "The Windows heap manager detected a corrupted allocation, usually from a buffer overrun or a mismatched allocator/free across CRT versions.",
                Suggestion = "Check for mixed Visual C++ runtime versions, disable unsupported mods/plugins and enable Application Verifier for the application.",
                Severity = "Error",
                Category = "Memory"
            },
            [0xC0000006] = new CrashCodeInfo
            {
                Code = 0xC0000006,
                Name = "STATUS_IN_PAGE_ERROR",
                Headline = "In-page I/O error",
                Diagnosis = "A page of a mapped image could not be read from disk; the backing file is damaged or the storage device returned an I/O error.",
                Suggestion = "Verify the game files or reinstall the application, then check the drive with chkdsk and the SMART status of the disk.",
                Severity = "Error",
                Category = "Storage"
            },
            [0xC0000094] = new CrashCodeInfo
            {
                Code = 0xC0000094,
                Name = "STATUS_INTEGER_DIVIDE_BY_ZERO",
                Headline = "Integer divide by zero",
                Diagnosis = "The process executed an integer division by zero, typically from corrupt configuration data or an uninitialized setting.",
                Suggestion = "Reset the application's configuration files and remove stale settings or mods.",
                Severity = "Error",
                Category = "Application"
            },
            [0xC0000096] = new CrashCodeInfo
            {
                Code = 0xC0000096,
                Name = "STATUS_PRIVILEGED_INSTRUCTION",
                Headline = "Privileged instruction",
                Diagnosis = "The process executed an instruction that requires a privilege it does not hold.",
                Suggestion = "Check anti-cheat or virtualization layers and update the GPU/audio drivers involved in the faulting module.",
                Severity = "Error",
                Category = "Application"
            },
            [0xC0000017] = new CrashCodeInfo
            {
                Code = 0xC0000017,
                Name = "STATUS_NO_MEMORY",
                Headline = "Out of memory",
                Diagnosis = "Windows could not commit the memory the process requested during startup.",
                Suggestion = "Close memory-heavy applications, increase the page file and check for a 32-bit (2 GB) address-space limit in the target.",
                Severity = "Error",
                Category = "Memory"
            },
            [0xC0000139] = new CrashCodeInfo
            {
                Code = 0xC0000139,
                Name = "STATUS_ENTRYPOINT_NOT_FOUND",
                Headline = "Entry point not found",
                Diagnosis = "A DLL was resolved, but the imported entry point does not exist in that copy of the DLL — an old or mismatched version is shadowing the correct one.",
                Suggestion = "Run the dependency audit, quarantine the stale local DLL and reinstall the owning runtime.",
                Severity = "Error",
                Category = "Loader"
            },
            [0x80000003] = new CrashCodeInfo
            {
                Code = 0x80000003,
                Name = "STATUS_BREAKPOINT",
                Headline = "Breakpoint exception",
                Diagnosis = "A breakpoint instruction was hit without a debugger attached, often from anti-debug code, a packer or a debug build.",
                Suggestion = "Run the application outside a debugger, disable packing/injection overlays and verify the binary signature.",
                Severity = "Warning",
                Category = "Debug"
            },
            [0xE06D7363] = new CrashCodeInfo
            {
                Code = 0xE06D7363,
                Name = "MSVC_CPP_EXCEPTION",
                Headline = "Unhandled C++ exception",
                Diagnosis = "An unhandled Microsoft C++ exception terminated the process.",
                Suggestion = "Check the application's own logs; a mismatched Visual C++ runtime version is a common cause.",
                Severity = "Error",
                Category = "Application"
            }
        };

        return codes;
    }
}
