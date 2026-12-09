using System.Buffers.Binary;
using System.Text;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Defensive reader for Windows kernel crash dumps (MEMORY.DMP and the small dumps under
/// C:\Windows\Minidump). Only the documented <c>DUMP_HEADER64</c> fields and — for a triage
/// (small memory) dump — the <c>TRIAGE_DUMP64</c> driver list are read. Every offset is
/// bounds-checked; when the layout does not match, the reader says so instead of guessing.
/// </summary>
public static class KernelDumpReader
{
    private const int DumpHeaderSize = 0x2000;
    private const int TriageHeaderOffset = 0x2000;
    private const int TriageFieldCount = 18;
    private const int DriverEntrySize = 0x90;
    private const int MaxDrivers = 4096;
    private const int MaxDriverNameChars = 300;
    private const int MaxStackBytes = 65536;
    private const int MaxStackHits = 32;

    // DUMP_HEADER64 offsets (Microsoft DUMP_HEADER64 layout).
    private const int OffsetSignature = 0x00;
    private const int OffsetValidDump = 0x04;
    private const int OffsetMajorVersion = 0x08;
    private const int OffsetBuildNumber = 0x0C;
    private const int OffsetMachineImageType = 0x30;
    private const int OffsetNumberProcessors = 0x34;
    private const int OffsetBugCheckCode = 0x38;
    private const int OffsetBugCheckParameters = 0x40;
    private const int OffsetDumpType = 0xF98;

    // TRIAGE_DUMP64 ULONG field indices.
    private const int TriageFieldValidOffset = 2;
    private const int TriageFieldCallStackOffset = 10;
    private const int TriageFieldSizeOfCallStack = 11;
    private const int TriageFieldDriverListOffset = 12;
    private const int TriageFieldDriverCount = 13;
    private const int TriageFieldStringPoolOffset = 14;
    private const int TriageFieldStringPoolSize = 15;

    private const uint TriageValidSignature = 0x44475254; // "TRGD"
    private const uint TriageDumpType = 4;

    private const long MaxDumpFileSize = 256L * 1024L * 1024L * 1024L;

    /// <summary>
    /// True when the file begins with the 8-byte kernel-dump signature (<c>PAGEDU64</c> for
    /// 64-bit dumps, <c>PAGEDUMP</c> for the legacy 32-bit layout).
    /// </summary>
    public static bool LooksLikeKernelDump(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            if (stream.Length < 8)
            {
                return false;
            }

            var signature = new byte[8];
            stream.Position = 0;

            if (stream.Read(signature, 0, signature.Length) != signature.Length)
            {
                return false;
            }

            return signature.AsSpan().SequenceEqual("PAGEDU64"u8) ||
                   signature.AsSpan().SequenceEqual("PAGEDUMP"u8);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static KernelDumpData Read(string path)
    {
        var data = new KernelDumpData { FilePath = path };

        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            long length = stream.Length;

            if (length < DumpHeaderSize)
            {
                data.Error = "The dump file is smaller than a DUMP_HEADER64 (8 KB).";
                return data;
            }

            if (length > MaxDumpFileSize)
            {
                data.Error = "The dump file exceeds the 256 GB safety limit.";
                return data;
            }

            var header = new byte[DumpHeaderSize];
            if (!ReadExactly(stream, 0, header, header.Length))
            {
                data.Error = "The dump header could not be read.";
                return data;
            }

            ReadOnlySpan<byte> span = header;

            uint signature = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetSignature));
            uint validDump = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetValidDump));

            // "PAGE" is the little-endian reading of the ASCII signature bytes.
            if (signature != 0x45474150)
            {
                data.Error = "Missing PAGE signature — this is not a Windows kernel dump.";
                return data;
            }

            if (validDump == 0x504D5544) // "DUMP" — the 32-bit layout.
            {
                data.Error = "This is a 32-bit kernel dump; CoreFixKit reads the 64-bit kernel dump layout.";
                return data;
            }

            if (validDump != 0x34365544) // "DU64"
            {
                data.Error = "The dump header does not carry the DU64 valid-dump marker.";
                return data;
            }

            data.MajorVersion = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetMajorVersion));
            data.BuildNumber = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetBuildNumber));
            data.MachineImageType = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetMachineImageType));
            data.NumberProcessors = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetNumberProcessors));
            data.DumpType = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetDumpType));

            data.ProcessArchitecture = data.MachineImageType switch
            {
                0x014C => PeArchitecture.X86,
                0x8664 => PeArchitecture.X64,
                0xAA64 => PeArchitecture.Arm64,
                _ => PeArchitecture.Unknown
            };

            data.DumpKindText = DescribeDumpType(data.DumpType);

            uint bugCheckCode = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(OffsetBugCheckCode));

            if (bugCheckCode == 0)
            {
                data.Error = "The dump header does not contain a bugcheck code.";
                return data;
            }

            data.BugCheckCode = bugCheckCode;

            for (int i = 0; i < 4; i++)
            {
                data.BugCheckParameters[i] = BinaryPrimitives.ReadUInt64LittleEndian(
                    span.Slice(OffsetBugCheckParameters + (i * 8)));
            }

            data.IsValid = true;

            // The loaded-driver list only exists in a small (triage) memory dump. A kernel or
            // full dump keeps it in kernel memory, which would require page-table walking; the
            // analysis reports that limitation instead of inventing a driver.
            if (data.DumpType == TriageDumpType)
            {
                ReadTriageDriverList(stream, length, data);
            }

            return data;
        }
        catch (Exception ex)
        {
            data.IsValid = false;
            data.Error = ex.GetType().Name + ": " + ex.Message;
            return data;
        }
    }

    public static string DescribeDumpType(uint dumpType) => dumpType switch
    {
        1 => "Full memory dump",
        2 => "Kernel memory dump",
        3 => "Bitmap (active) dump",
        4 => "Small memory dump (triage)",
        5 => "Automatic memory dump",
        _ => "Dump type " + dumpType
    };

    /// <summary>
    /// <c>TRIAGE_DUMP64</c> at 0x2000 is a row of ULONG fields. The driver list is only used when
    /// the "TRGD" marker sits exactly where <c>ValidOffset</c> says it does and every entry looks
    /// like a kernel driver (canonical, page-aligned base and a plausible name).
    /// </summary>
    private static void ReadTriageDriverList(FileStream stream, long length, KernelDumpData data)
    {
        int triageLength = TriageFieldCount * 4;
        var triage = new byte[triageLength];

        if (!ReadExactly(stream, TriageHeaderOffset, triage, triageLength))
        {
            data.TriageLayoutError = "The TRIAGE_DUMP64 header is truncated.";
            return;
        }

        uint Field(int index) => BinaryPrimitives.ReadUInt32LittleEndian(triage.AsSpan(index * 4));

        uint validOffset = Field(TriageFieldValidOffset);
        uint driverListOffset = Field(TriageFieldDriverListOffset);
        uint driverCount = Field(TriageFieldDriverCount);
        uint stringPoolOffset = Field(TriageFieldStringPoolOffset);
        uint stringPoolSize = Field(TriageFieldStringPoolSize);
        uint callStackOffset = Field(TriageFieldCallStackOffset);
        uint callStackSize = Field(TriageFieldSizeOfCallStack);

        var marker = new byte[4];

        if (validOffset < 4 ||
            validOffset + 4L > length ||
            !ReadExactly(stream, validOffset, marker, marker.Length) ||
            BinaryPrimitives.ReadUInt32LittleEndian(marker) != TriageValidSignature)
        {
            data.TriageLayoutError =
                "No TRGD marker where TRIAGE_DUMP64.ValidOffset points; the driver list was not read.";
            return;
        }

        if (driverListOffset == 0 ||
            driverListOffset >= length ||
            stringPoolOffset == 0 ||
            stringPoolOffset >= length ||
            driverCount == 0 ||
            driverCount > MaxDrivers ||
            (long)driverListOffset + ((long)driverCount * DriverEntrySize) > length ||
            (long)stringPoolOffset + stringPoolSize > length)
        {
            data.TriageLayoutError =
                "TRIAGE_DUMP64 driver-list offsets fall outside the file; the driver list was not read.";
            return;
        }

        int entryBytes = (int)driverCount * DriverEntrySize;
        var entries = new byte[entryBytes];

        if (!ReadExactly(stream, driverListOffset, entries, entryBytes))
        {
            data.TriageLayoutError = "The TRIAGE_DUMP64 driver list is truncated.";
            return;
        }

        for (int i = 0; i < driverCount; i++)
        {
            int entryOffset = i * DriverEntrySize;
            ReadOnlySpan<byte> entry = entries.AsSpan(entryOffset, DriverEntrySize);

            uint nameOffset = BinaryPrimitives.ReadUInt32LittleEndian(entry);
            ulong baseAddress = BinaryPrimitives.ReadUInt64LittleEndian(entry.Slice(0x38));
            uint sizeOfImage = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(0x48));
            uint checkSum = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(0x80));
            uint timeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(0x88));

            // Canonical kernel address, page aligned: this is the shape of a real driver entry.
            if ((baseAddress >> 47) != 0x1FFFF || (baseAddress & 0xFFF) != 0)
            {
                data.TriageLayoutError =
                    "A TRIAGE_DUMP64 driver entry is not a canonical kernel address; the driver list was discarded.";
                data.Modules.Clear();
                return;
            }

            string name = ReadPoolString(stream, nameOffset, length);

            if (string.IsNullOrWhiteSpace(name))
            {
                data.TriageLayoutError =
                    "A TRIAGE_DUMP64 driver name could not be read from the string pool; the driver list was discarded.";
                data.Modules.Clear();
                return;
            }

            data.Modules.Add(new KernelDumpModule
            {
                Name = name,
                BaseAddress = baseAddress,
                SizeOfImage = sizeOfImage,
                CheckSum = checkSum,
                TimeDateStamp = timeDateStamp
            });
        }

        ReadStackHits(stream, length, callStackOffset, callStackSize, data);
    }

    /// <summary>String-pool entry: ULONG character count followed by UTF-16 characters.</summary>
    private static string ReadPoolString(FileStream stream, uint offset, long length)
    {
        if (offset == 0 || offset + 4L > length)
        {
            return string.Empty;
        }

        var lengthBuffer = new byte[4];
        if (!ReadExactly(stream, offset, lengthBuffer, lengthBuffer.Length))
        {
            return string.Empty;
        }

        uint characterCount = BinaryPrimitives.ReadUInt32LittleEndian(lengthBuffer);

        if (characterCount == 0 || characterCount > MaxDriverNameChars)
        {
            return string.Empty;
        }

        if (offset + 4L + (characterCount * 2L) > length)
        {
            return string.Empty;
        }

        var text = new byte[characterCount * 2];
        if (!ReadExactly(stream, offset + 4L, text, text.Length))
        {
            return string.Empty;
        }

        return Encoding.Unicode.GetString(text).TrimEnd('\0');
    }

    /// <summary>
    /// Walks the recorded kernel call stack (bounded) and resolves each return address onto a
    /// loaded driver. Consecutive hits inside the same driver are folded into one row.
    /// </summary>
    private static void ReadStackHits(
        FileStream stream,
        long length,
        uint callStackOffset,
        uint callStackSize,
        KernelDumpData data)
    {
        if (data.Modules.Count == 0 || callStackOffset == 0 || callStackSize < 8)
        {
            return;
        }

        long boundedSize = Math.Min(callStackSize, MaxStackBytes);

        if (callStackOffset >= length || callStackOffset + boundedSize > length)
        {
            return;
        }

        var buffer = new byte[boundedSize];
        if (!ReadExactly(stream, callStackOffset, buffer, (int)boundedSize))
        {
            return;
        }

        string? previous = null;

        for (int offset = 0; offset + 8 <= buffer.Length; offset += 8)
        {
            ulong address = BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(offset));

            KernelDumpModule? module = FindModule(data.Modules, address);
            if (module is null)
            {
                continue;
            }

            if (string.Equals(previous, module.Name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            previous = module.Name;

            data.StackHits.Add(new KernelStackHit
            {
                DriverName = module.Name,
                Offset = address - module.BaseAddress
            });

            if (data.StackHits.Count >= MaxStackHits)
            {
                return;
            }
        }
    }

    public static KernelDumpModule? FindModule(IReadOnlyList<KernelDumpModule> modules, ulong address)
    {
        foreach (KernelDumpModule module in modules)
        {
            if (module.Contains(address))
            {
                return module;
            }
        }

        return null;
    }

    private static bool ReadExactly(FileStream stream, long offset, byte[] buffer, int count)
    {
        if (offset < 0 || count < 0 || offset + count > stream.Length)
        {
            return false;
        }

        stream.Position = offset;
        int total = 0;

        while (total < count)
        {
            int read = stream.Read(buffer, total, count - total);
            if (read <= 0)
            {
                return false;
            }

            total += read;
        }

        return true;
    }
}
