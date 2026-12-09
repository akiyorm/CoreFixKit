namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Explanation of one kernel bugcheck (stop) code.</summary>
public sealed class BugCheckInfo
{
    public uint Code { get; init; }

    public string Name { get; init; } = string.Empty;

    public string Headline { get; init; } = string.Empty;

    public string Diagnosis { get; init; } = string.Empty;

    public string Suggestion { get; init; } = string.Empty;

    public string Severity { get; init; } = "Error";

    /// <summary>
    /// Zero-based index of the bugcheck parameter that holds the faulting instruction address,
    /// or <c>null</c> when the code is documented as carrying no faulting address.
    /// </summary>
    public int? FaultingParameterIndex { get; init; }

    public string CodeText => "0x" + Code.ToString("X8");
}

/// <summary>
/// Kernel bugcheck (BSOD) knowledge base shared by CrashFix's kernel-dump path. Parameter
/// semantics follow Microsoft's bug check code reference; a code whose parameters are not an
/// instruction address is marked as such so the analysis never blames a random driver.
/// </summary>
public static class BugCheckKnowledgeBase
{
    private static readonly Dictionary<uint, BugCheckInfo> Codes = BuildCodes();

    public static BugCheckInfo? Resolve(uint code)
        => Codes.TryGetValue(code, out BugCheckInfo? info) ? info : null;

    public static IReadOnlyDictionary<uint, BugCheckInfo> All => Codes;

    private static Dictionary<uint, BugCheckInfo> BuildCodes() => new()
    {
        [0x0000000A] = new BugCheckInfo
        {
            Code = 0x0000000A,
            Name = "IRQL_NOT_LESS_OR_EQUAL",
            Headline = "A driver touched pageable memory at a raised IRQL",
            Diagnosis = "Kernel code, almost always a driver, accessed pageable memory while the IRQL was too high to page it in.",
            Suggestion = "Update or roll back the driver named in the faulting address, run Driver Verifier against third-party drivers and remove overclocking before testing again.",
            FaultingParameterIndex = 3
        },
        [0x00000018] = new BugCheckInfo
        {
            Code = 0x00000018,
            Name = "REFERENCE_BY_POINTER",
            Headline = "An object was referenced with the wrong type",
            Diagnosis = "A driver decremented or incremented an object reference count as the wrong object type.",
            Suggestion = "Enable Driver Verifier with the standard settings and reproduce the crash; the verifier names the offending driver.",
            FaultingParameterIndex = null
        },
        [0x0000001A] = new BugCheckInfo
        {
            Code = 0x0000001A,
            Name = "MEMORY_MANAGEMENT",
            Headline = "The memory manager detected a fatal inconsistency",
            Diagnosis = "A page-table or PFN database entry was corrupted. Failing RAM, an unstable memory overclock or a faulty driver can all produce it.",
            Suggestion = "Run Windows Memory Diagnostic (mdsched.exe), disable XMP/EXPO and memory overclocking, then retest. If it persists, test the drive and run sfc /scannow.",
            FaultingParameterIndex = null
        },
        [0x0000001E] = new BugCheckInfo
        {
            Code = 0x0000001E,
            Name = "KMODE_EXCEPTION_NOT_HANDLED",
            Headline = "A kernel-mode exception was not handled",
            Diagnosis = "A kernel component raised an exception that no handler caught; the second parameter points at the instruction that raised it.",
            Suggestion = "Identify the driver that owns the faulting address, update or remove it, and run Driver Verifier. Stop any overclock first.",
            FaultingParameterIndex = 1
        },
        [0x0000003B] = new BugCheckInfo
        {
            Code = 0x0000003B,
            Name = "SYSTEM_SERVICE_EXCEPTION",
            Headline = "A system service raised an unhandled exception",
            Diagnosis = "A kernel routine executed while servicing a system call raised an exception. The second parameter holds the instruction address.",
            Suggestion = "Update the GPU and chipset drivers, disable overlay/injection hooks, and check the system files with sfc /scannow and DISM /RestoreHealth.",
            FaultingParameterIndex = 1
        },
        [0x00000044] = new BugCheckInfo
        {
            Code = 0x00000044,
            Name = "MULTIPLE_IRP_COMPLETE_REQUESTS",
            Headline = "An IRP was completed more than once",
            Diagnosis = "A driver completed the same I/O request packet twice, corrupting the I/O manager's state.",
            Suggestion = "Enable Driver Verifier and reproduce the crash; update the storage, filter or antivirus driver that is identified.",
            FaultingParameterIndex = null
        },
        [0x0000004E] = new BugCheckInfo
        {
            Code = 0x0000004E,
            Name = "PFN_LIST_CORRUPT",
            Headline = "The page frame number list is corrupted",
            Diagnosis = "The PFN list that tracks physical pages was corrupted, usually by a driver passing a bad memory descriptor or by failing RAM.",
            Suggestion = "Run Windows Memory Diagnostic, then enable Driver Verifier. A storage or antivirus filter driver is a common culprit.",
            FaultingParameterIndex = null
        },
        [0x00000050] = new BugCheckInfo
        {
            Code = 0x00000050,
            Name = "PAGE_FAULT_IN_NONPAGED_AREA",
            Headline = "Invalid memory was referenced in non-paged area",
            Diagnosis = "A driver or the kernel referenced a page that is not resident; the referenced address and the referencing instruction are recorded in the parameters.",
            Suggestion = "Update the driver that owns the referencing address, run chkdsk and Windows Memory Diagnostic, and remove any overclock.",
            FaultingParameterIndex = 2
        },
        [0x0000007A] = new BugCheckInfo
        {
            Code = 0x0000007A,
            Name = "KERNEL_DATA_INPAGE_ERROR",
            Headline = "A kernel page could not be read from disk",
            Diagnosis = "A page required by the kernel could not be read from the paging file or a mapped file. The status code in the second parameter identifies the I/O failure.",
            Suggestion = "Check the drive with chkdsk /f and its SMART status, replace failing storage, and confirm the paging file is on a healthy volume.",
            FaultingParameterIndex = null
        },
        [0x0000007E] = new BugCheckInfo
        {
            Code = 0x0000007E,
            Name = "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
            Headline = "A system thread raised an unhandled exception",
            Diagnosis = "A kernel-mode system thread raised an exception without a handler. The second parameter is the address of the faulting instruction.",
            Suggestion = "Update the driver at the faulting address, run Driver Verifier, and disable GPU/audio enhancements that inject kernel hooks.",
            FaultingParameterIndex = 1
        },
        [0x0000007F] = new BugCheckInfo
        {
            Code = 0x0000007F,
            Name = "UNEXPECTED_KERNEL_MODE_TRAP",
            Headline = "The processor raised an unexpected trap",
            Diagnosis = "The CPU raised a trap the kernel did not expect (double fault, invalid TSS, segment error). Hardware instability or a bad driver can trigger it.",
            Suggestion = "Check CPU temperature and overclocking, run Windows Memory Diagnostic, and update the chipset and storage drivers.",
            FaultingParameterIndex = null
        },
        [0x0000008E] = new BugCheckInfo
        {
            Code = 0x0000008E,
            Name = "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
            Headline = "Kernel code raised an unhandled exception",
            Diagnosis = "A kernel-mode exception was not handled; the second parameter identifies the instruction that raised it.",
            Suggestion = "Update or remove the driver at the faulting address, run Driver Verifier, and check for failing RAM.",
            FaultingParameterIndex = 1
        },
        [0x0000009C] = new BugCheckInfo
        {
            Code = 0x0000009C,
            Name = "MACHINE_CHECK_EXCEPTION",
            Headline = "The CPU reported a machine-check exception",
            Diagnosis = "The processor detected a hardware error: overheating, unstable power delivery, failing CPU or bad overclocking.",
            Suggestion = "Reset BIOS/UEFI to defaults, remove overclocking, verify cooling and PSU, then run a hardware stress test.",
            FaultingParameterIndex = null
        },
        [0x0000009F] = new BugCheckInfo
        {
            Code = 0x0000009F,
            Name = "DRIVER_POWER_STATE_FAILURE",
            Headline = "A driver failed a power state transition",
            Diagnosis = "A driver did not complete a sleep, hibernate or shutdown transition in time. The parameters describe the power request and the blocked device object, not an instruction address.",
            Suggestion = "Update chipset, network, storage and GPU drivers, disable fast startup, and check powercfg /energy for devices blocking sleep.",
            FaultingParameterIndex = null
        },
        [0x000000A0] = new BugCheckInfo
        {
            Code = 0x000000A0,
            Name = "INTERNAL_POWER_ERROR",
            Headline = "The power policy manager failed",
            Diagnosis = "The power manager hit an internal inconsistency while changing power state, often from a driver mishandling power IRPs.",
            Suggestion = "Update the chipset and storage drivers, disable fast startup, and remove third-party power-management utilities.",
            FaultingParameterIndex = null
        },
        [0x000000BE] = new BugCheckInfo
        {
            Code = 0x000000BE,
            Name = "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
            Headline = "A driver wrote to read-only memory",
            Diagnosis = "A driver attempted to write to a page marked read-only.",
            Suggestion = "Enable Driver Verifier and reproduce the crash; update the driver that is identified.",
            FaultingParameterIndex = null
        },
        [0x000000C2] = new BugCheckInfo
        {
            Code = 0x000000C2,
            Name = "BAD_POOL_CALLER",
            Headline = "A driver made an invalid pool request",
            Diagnosis = "A driver freed or allocated pool memory incorrectly, corrupting the kernel pool.",
            Suggestion = "Enable Driver Verifier with pool tracking and update the driver it reports, especially antivirus and filter drivers.",
            FaultingParameterIndex = null
        },
        [0x000000C5] = new BugCheckInfo
        {
            Code = 0x000000C5,
            Name = "DRIVER_CORRUPTED_EXPOOL",
            Headline = "A driver corrupted the kernel pool",
            Diagnosis = "A driver accessed an invalid pool address at a raised IRQL; the fourth parameter is the address that made the reference.",
            Suggestion = "Enable Driver Verifier and reproduce the crash to identify the driver, then update or remove it.",
            FaultingParameterIndex = 3
        },
        [0x000000D1] = new BugCheckInfo
        {
            Code = 0x000000D1,
            Name = "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            Headline = "A driver accessed invalid memory at a raised IRQL",
            Diagnosis = "A driver tried to access pageable or invalid memory while the IRQL was too high. The fourth parameter is the faulting instruction address.",
            Suggestion = "Update or roll back the driver named in the faulting address; run Driver Verifier and disable network/GPU offload tools that hook the stack.",
            FaultingParameterIndex = 3
        },
        [0x000000EF] = new BugCheckInfo
        {
            Code = 0x000000EF,
            Name = "CRITICAL_PROCESS_DIED",
            Headline = "A critical system process terminated",
            Diagnosis = "A process the kernel cannot run without (for example csrss.exe or wininit.exe) exited or was terminated. The parameters identify the process, not an instruction.",
            Suggestion = "Run sfc /scannow and DISM /RestoreHealth, check the drive, and scan for malware that terminates system processes.",
            FaultingParameterIndex = null
        },
        [0x000000FC] = new BugCheckInfo
        {
            Code = 0x000000FC,
            Name = "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
            Headline = "A driver executed non-executable memory",
            Diagnosis = "Code attempted to run from a page that is marked non-executable (DEP).",
            Suggestion = "Update the driver involved, remove injected overlays or anti-cheat hooks, and check for failing RAM.",
            FaultingParameterIndex = null
        },
        [0x00000101] = new BugCheckInfo
        {
            Code = 0x00000101,
            Name = "CLOCK_WATCHDOG_TIMEOUT",
            Headline = "A processor did not respond to the clock interrupt",
            Diagnosis = "A secondary processor failed to service its clock interrupt within the timeout, typically from unstable overclocking, power delivery or a stuck driver.",
            Suggestion = "Reset BIOS/UEFI defaults, disable CPU overclocking and undervolting, update the chipset driver and check cooling.",
            FaultingParameterIndex = null
        },
        [0x00000109] = new BugCheckInfo
        {
            Code = 0x00000109,
            Name = "CRITICAL_STRUCTURE_CORRUPTION",
            Headline = "A critical kernel structure was modified",
            Diagnosis = "The kernel detected that a critical code or data structure was modified, which is what a faulty driver, a patcher or malware does.",
            Suggestion = "Run sfc /scannow and DISM /RestoreHealth, remove kernel-level patchers/overlays, and enable Driver Verifier.",
            FaultingParameterIndex = null
        },
        [0x00000124] = new BugCheckInfo
        {
            Code = 0x00000124,
            Name = "WHEA_UNCORRECTABLE_ERROR",
            Headline = "The hardware reported an uncorrectable error",
            Diagnosis = "Windows Hardware Error Architecture recorded a fatal machine error: failing RAM, CPU, cache, PCIe device or an unstable overclock. The second parameter points at the WHEA error record.",
            Suggestion = "Reset BIOS/UEFI to defaults, disable XMP/EXPO and overclocking, run Windows Memory Diagnostic and a CPU/GPU stress test, and check WHEA-Logger events in Event Viewer.",
            FaultingParameterIndex = null
        },
        [0x00000133] = new BugCheckInfo
        {
            Code = 0x00000133,
            Name = "DPC_WATCHDOG_VIOLATION",
            Headline = "A deferred procedure call ran too long",
            Diagnosis = "A driver's DPC or ISR exceeded its time budget. The first parameter identifies the type of violation; there is no faulting instruction address in the parameters.",
            Suggestion = "Update storage, network, GPU and chipset drivers, disconnect problematic USB devices, and check the drive's SMART status.",
            FaultingParameterIndex = null
        },
        [0x00000139] = new BugCheckInfo
        {
            Code = 0x00000139,
            Name = "KERNEL_SECURITY_CHECK_FAILURE",
            Headline = "The kernel detected corrupted critical state",
            Diagnosis = "A kernel structure (stack cookie, list entry or object type) failed its integrity check, usually from a driver writing out of bounds.",
            Suggestion = "Run Driver Verifier, update the drivers it reports, run sfc /scannow, and check for failing RAM.",
            FaultingParameterIndex = null
        }
    };
}
