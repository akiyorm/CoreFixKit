using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Parsed IMAGE_DIRECTORY_ENTRY_EXPORT metadata for a PE image.</summary>
public sealed class PeExportTable
{
    public bool IsValid { get; init; }

    public uint NumberOfNames { get; init; }

    public uint NumberOfFunctions { get; init; }

    public HashSet<string> ExportedNames { get; } = new(StringComparer.Ordinal);

    public HashSet<int> ExportedOrdinals { get; } = new();

    public Dictionary<string, string> ForwardedNames { get; } = new(StringComparer.Ordinal);

    public Dictionary<int, string> ForwardedOrdinals { get; } = new();
}

/// <summary>Architecture encoded in IMAGE_FILE_HEADER.Machine.</summary>
public enum PeArchitecture
{
    Unknown = 0,
    X86 = 1,
    X64 = 2,
    Arm64 = 3
}

/// <summary>One imported symbol or ordinal from a PE import descriptor.</summary>
public sealed class PeImportReference
{
    public string Module { get; init; } = string.Empty;

    public string? Symbol { get; init; }

    public int? Ordinal { get; init; }

    public bool IsDelayLoad { get; init; }

    public bool IsOrdinal => Ordinal.HasValue;
}

/// <summary>Structured result of a PE/COFF header and import-table audit.</summary>
public sealed class PeImageInfo
{
    public string FilePath { get; init; } = string.Empty;

    public bool IsValid { get; set; }

    public string? Error { get; set; }

    public bool IsPartial { get; set; }

    public List<string> Warnings { get; } = new();

    public uint TimeDateStamp { get; set; }

    public uint SizeOfImage { get; set; }

    public ushort Machine { get; set; }

    public PeArchitecture Architecture { get; set; }

    public ushort OptionalMagic { get; set; }

    public ulong ImageBase { get; set; }

    public ushort Subsystem { get; set; }

    public long FileSize { get; set; }

    public bool IsManaged { get; set; }

    public List<PeImportReference> Imports { get; } = new();

    /// <summary>
    /// Unique eagerly imported module names in first-seen order (Data Directory #1 only).
    /// A missing module in this list prevents the process from starting at all.
    /// </summary>
    public List<string> ImportModules { get; } = new();

    /// <summary>
    /// Unique module names referenced by Data Directory #13
    /// (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT). These are resolved on demand at runtime and
    /// can never block process startup, so they are tracked separately from eager imports.
    /// </summary>
    public List<string> DelayLoadModules { get; } = new();

    /// <summary>IMAGE_DIRECTORY_ENTRY_EXPORT table, when present and parseable.</summary>
    public PeExportTable? Exports { get; set; }

    public string ArchitectureText => Architecture switch
    {
        PeArchitecture.X86 => "x86",
        PeArchitecture.X64 => "x64",
        PeArchitecture.Arm64 => "ARM64",
        _ => "unknown"
    };

    public string SubsystemText => Subsystem switch
    {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows Console",
        5 => "OS/2 Console",
        7 => "POSIX Console",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows Boot Application",
        _ => "Unknown (" + Subsystem + ")"
    };

    public string MachineText => "0x" + Machine.ToString("X4");
}

/// <summary>
/// Defensive PE/COFF parser. All reads are bounds-checked and every malformed field is reported
/// instead of throwing, so a damaged game executable can never crash the diagnostic engine.
/// </summary>
public static class PeBinaryParser
{
    private const ushort DosMagic = 0x5A4D;
    private const uint PeSignature = 0x00004550;
    private const ushort OptionalMagic32 = 0x010B;
    private const ushort OptionalMagic64 = 0x020B;
    private const int MaxSections = 96;
    private const int MaxDescriptors = 1024;
    private const int MaxDelayDescriptors = 4096;
    private const int MaxThunks = 65536;
    private const int MaxNameLength = 512;
    private const int MaxDelayNameLength = 260;

    private readonly record struct Section(
        uint VirtualAddress,
        uint VirtualSize,
        uint PointerToRawData,
        uint SizeOfRawData);

    public static PeImageInfo Parse(string path)
    {
        var info = new PeImageInfo { FilePath = path };

        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                info.Error = "File not found.";
                return info;
            }

            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096,
                FileOptions.RandomAccess);

            long length = stream.Length;
            info.FileSize = length;

            if (length < 64)
            {
                info.Error = "File is too small to contain a DOS header.";
                return info;
            }

            var reader = new PeReader(stream, length);

            byte[]? dos = reader.Read(0, 64);
            if (dos is null || BinaryPrimitives.ReadUInt16LittleEndian(dos) != DosMagic)
            {
                info.Error = "Missing MZ signature (the file is not a valid executable image).";
                return info;
            }

            int e_lfanew = BinaryPrimitives.ReadInt32LittleEndian(dos.AsSpan(0x3C, 4));
            if (e_lfanew < 64 || e_lfanew > length - 24)
            {
                info.Error = "The PE header offset (e_lfanew) is outside the file.";
                return info;
            }

            byte[]? nt = reader.Read(e_lfanew, 24);
            if (nt is null || BinaryPrimitives.ReadUInt32LittleEndian(nt) != PeSignature)
            {
                info.Error = "Missing PE\\0\\0 signature.";
                return info;
            }

            info.TimeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(nt.AsSpan(8, 4));
            info.Machine = BinaryPrimitives.ReadUInt16LittleEndian(nt.AsSpan(4, 2));
            ushort sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(nt.AsSpan(6, 2));
            ushort optionalHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(nt.AsSpan(20, 2));

            info.Architecture = info.Machine switch
            {
                0x014C => PeArchitecture.X86,
                0x8664 => PeArchitecture.X64,
                0xAA64 => PeArchitecture.Arm64,
                _ => PeArchitecture.Unknown
            };

            if (optionalHeaderSize < 96 || optionalHeaderSize > 4096)
            {
                info.Error = "The optional header size is invalid.";
                return info;
            }

            int optionalStart = e_lfanew + 24;
            byte[]? optional = reader.Read(optionalStart, optionalHeaderSize);
            if (optional is null)
            {
                info.Error = "The optional header lies outside the file.";
                return info;
            }

            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(optional);
            info.OptionalMagic = magic;

            bool is64;
            int dataDirectoryOffset;

            if (magic == OptionalMagic32)
            {
                is64 = false;
                info.ImageBase = BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(28, 4));
                dataDirectoryOffset = 96;
            }
            else if (magic == OptionalMagic64)
            {
                is64 = true;
                info.ImageBase = BinaryPrimitives.ReadUInt64LittleEndian(optional.AsSpan(24, 8));
                dataDirectoryOffset = 112;
            }
            else
            {
                info.Error = "Unsupported optional header magic: 0x" + magic.ToString("X4");
                return info;
            }

            info.SizeOfImage = BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(56, 4));
            info.Subsystem = BinaryPrimitives.ReadUInt16LittleEndian(optional.AsSpan(68, 2));
            uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(60, 4));

            if (sizeOfHeaders > length) throw new InvalidDataException("SizeOfHeaders exceeds the file.");
            uint directoryCount = BinaryPrimitives.ReadUInt32LittleEndian(
                optional.AsSpan(is64 ? 108 : 92, 4));

            if (directoryCount > 16)
            {
                directoryCount = 16;
            }

            (uint Rva, uint Size) Directory(int index)
            {
                if (index >= directoryCount)
                {
                    return (0, 0);
                }

                int offset = dataDirectoryOffset + (index * 8);
                if (offset + 8 > optional.Length)
                    throw new InvalidDataException("A declared data-directory entry is outside the optional header.");

                return (
                    BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(offset, 4)),
                    BinaryPrimitives.ReadUInt32LittleEndian(optional.AsSpan(offset + 4, 4)));
            }

            var comDescriptor = Directory(14);
            info.IsManaged = comDescriptor.Rva != 0 && comDescriptor.Size != 0;

            int sectionTableOffset = optionalStart + optionalHeaderSize;
            if (sectionCount > MaxSections)
            {
                throw new InvalidDataException("Section count exceeds the supported parsing limit.");
            }

            var sections = new List<Section>(sectionCount);
            byte[]? sectionTable = reader.Read(sectionTableOffset, sectionCount * 40);

            if (sectionCount == 0 || sectionTable is null)
                throw new InvalidDataException("The section table is empty or truncated.");

            if (sectionTable is not null)
            {
                for (int index = 0; index < sectionCount; index++)
                {
                    ReadOnlySpan<byte> entry = sectionTable.AsSpan(index * 40, 40);

                    sections.Add(new Section(
                        BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(12, 4)),
                        BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(8, 4)),
                        BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(20, 4)),
                        BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(16, 4))));
                }
            }

            foreach (var section in sections)
                if ((ulong)section.PointerToRawData + section.SizeOfRawData > (ulong)length ||
                    (ulong)section.VirtualAddress + Math.Max(section.VirtualSize, section.SizeOfRawData) > (1UL << 32))
                    throw new InvalidDataException("A section raw-data span exceeds the file.");

            long RawBytesAvailable(uint rva)
            {
                if (rva < sizeOfHeaders) return Math.Min((long)sizeOfHeaders - rva, length - rva);
                foreach (Section section in sections)
                {
                    if (rva < section.VirtualAddress) continue;
                    ulong delta = (ulong)rva - section.VirtualAddress;
                    if (delta < section.SizeOfRawData)
                        return Math.Min((long)(section.SizeOfRawData - delta), length - ((long)section.PointerToRawData + (long)delta));
                }
                return 0;
            }

            long RvaToOffset(uint rva, int count = 1)
            {
                if (count <= 0 || RawBytesAvailable(rva) < count) return -1;
                if (rva < sizeOfHeaders && rva < length)
                {
                    return rva;
                }

                foreach (Section section in sections)
                {
                    uint span = Math.Max(section.VirtualSize, section.SizeOfRawData);
                    if (span == 0)
                    {
                        continue;
                    }

                    if (rva >= section.VirtualAddress && (ulong)rva < (ulong)section.VirtualAddress + span)
                    {
                        uint delta = rva - section.VirtualAddress;

                        // An RVA beyond SizeOfRawData lives in the section's zero-filled tail
                        // (BSS). It has no bytes on disk, so mapping it would read the raw data
                        // of whatever region follows instead of an empty area.
                        if (delta >= section.SizeOfRawData)
                        {
                            return -1;
                        }

                        long offset = (long)section.PointerToRawData + delta;
                        return offset >= 0 && offset < length ? offset : -1;
                    }
                }

                return -1;
            }

            string? ReadAsciiName(uint rva, int maxLength, bool requirePrintable)
            {
                long offset = RvaToOffset(rva);
                if (offset < 0 || offset >= length)
                {
                    return null;
                }

                int available = (int)Math.Min(maxLength, RawBytesAvailable(rva));
                byte[]? buffer = reader.Read(offset, available);

                if (buffer is null)
                {
                    return null;
                }

                int end = Array.IndexOf(buffer, (byte)0);
                if (end < 0)
                {
                    throw new InvalidDataException("An image string is not terminated within its raw-data boundary.");
                }

                if (requirePrintable)
                {
                    // Delay-load names must be printable ASCII; a malformed entry is
                    // truncated instead of being reported as a bogus module name.
                    for (int index = 0; index < end; index++)
                    {
                        byte value = buffer[index];
                        if (value < 0x20 || value > 0x7E)
                        {
                            throw new InvalidDataException("An image string contains non-ASCII bytes.");
                        }
                    }
                }

                if (end == 0)
                {
                    return null;
                }

                string name = Encoding.ASCII.GetString(buffer, 0, end).Trim();
                return string.IsNullOrWhiteSpace(name) ? null : name;
            }

            bool TryNormalizeDelayAddress(uint value, bool rvaBased, out uint rva)
            {
                rva = value;

                if (value == 0)
                {
                    return false;
                }

                // Modern descriptors (grAttrs bit 0 set) already store plain RVAs.
                if (rvaBased)
                {
                    return true;
                }

                // Legacy VC++ 6.0 descriptors store full virtual addresses. They can only be
                // converted back to an RVA when the image base fits in 32 bits and the stored
                // value actually sits inside the image address range.
                if (info.ImageBase == 0 ||
                    info.ImageBase > uint.MaxValue ||
                    value < (uint)info.ImageBase)
                {
                    return false;
                }

                rva = (uint)(value - info.ImageBase);
                return true;
            }

            int totalThunks = 0;
            void WalkThunks(uint thunkRva, string moduleName, bool isDelay)
            {
                if (thunkRva == 0)
                {
                    return;
                }

                int thunkSize = is64 ? 8 : 4;

                for (int index = 0; index < MaxThunks; index++)
                {
                    if (++totalThunks > 262144) throw new InvalidDataException("Total import work exceeds the image budget.");
                    long offset = RvaToOffset(checked(thunkRva + (uint)(index * thunkSize)), thunkSize);
                    if (offset < 0)
                    {
                        throw new InvalidDataException("An import thunk leaves its raw-data boundary.");
                    }

                    byte[]? raw = reader.Read(offset, thunkSize);
                    if (raw is null)
                    {
                        throw new InvalidDataException("An import thunk is truncated.");
                    }

                    ulong value = is64
                        ? BinaryPrimitives.ReadUInt64LittleEndian(raw)
                        : BinaryPrimitives.ReadUInt32LittleEndian(raw);

                    if (value == 0)
                    {
                        return;
                    }

                    if (is64)
                    {
                        if ((value & 0x8000000000000000UL) != 0)
                        {
                            info.Imports.Add(new PeImportReference
                            {
                                Module = moduleName,
                                Ordinal = (int)(value & 0xFFFF),
                                IsDelayLoad = isDelay
                            });
                            continue;
                        }
                    }
                    else if ((value & 0x80000000UL) != 0)
                    {
                        info.Imports.Add(new PeImportReference
                        {
                            Module = moduleName,
                            Ordinal = (int)(value & 0xFFFF),
                            IsDelayLoad = isDelay
                        });
                        continue;
                    }

                    // A 64-bit thunk is RVAs in 32 bits; a value above 4 GB cannot describe a
                    // hint/name entry inside this image, and casting it would truncate it into
                    // a plausible-looking but unrelated offset.
                    if (value > uint.MaxValue - 2)
                    {
                        throw new InvalidDataException("An import name RVA exceeds the image address range.");
                    }

                    string? symbol = ReadAsciiName((uint)value + 2, MaxNameLength, requirePrintable: false);
                    if (string.IsNullOrWhiteSpace(symbol)) throw new InvalidDataException("An import name is unreadable.");
                    if (!string.IsNullOrWhiteSpace(symbol))
                    {
                        info.Imports.Add(new PeImportReference
                        {
                            Module = moduleName,
                            Symbol = symbol,
                            IsDelayLoad = isDelay
                        });
                    }
                }
                throw new InvalidDataException("Import thunk terminator was not found within the parsing limit.");
            }

            void WalkImportDirectory(
                uint descriptorRva,
                uint directorySize,
                int descriptorLimit,
                List<string> modules,
                bool isDelay)
            {
                if (descriptorRva == 0)
                {
                    return;
                }

                int descriptorSize = isDelay ? 32 : 20;

                int limit = (int)Math.Min((uint)descriptorLimit, directorySize / (uint)descriptorSize);
                for (int index = 0; index < limit; index++)
                {
                    long offset = RvaToOffset(checked(descriptorRva + (uint)(index * descriptorSize)), descriptorSize);
                    if (offset < 0)
                    {
                        throw new InvalidDataException("The declared import descriptor is invalid or truncated.");
                    }

                    byte[]? descriptor = reader.Read(offset, descriptorSize);
                    if (descriptor is null)
                    {
                        throw new InvalidDataException("The declared import descriptor is invalid or truncated.");
                    }

                    if (descriptor.All(value => value == 0)) return;

                    uint nameRva;
                    uint nameTableRva;
                    uint firstThunkRva;

                    if (isDelay)
                    {
                        uint attributes = BinaryPrimitives.ReadUInt32LittleEndian(descriptor);
                        uint rawName = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(4, 4));
                        uint rawNameTable = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(16, 4));
                        uint rawFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(12, 4));

                        if (rawName == 0)
                        {
                            throw new InvalidDataException("The declared import descriptor is invalid or truncated.");
                        }

                        // grAttrs bit 0: 1 => RVA-based descriptor, 0 => legacy VA-based.
                        bool rvaBased = (attributes & 1) != 0;

                        if (!TryNormalizeDelayAddress(rawName, rvaBased, out nameRva))
                        {
                            // Unconvertible legacy address: stop delay-import parsing for
                            // this image instead of failing the whole PE parse.
                            throw new InvalidDataException("The declared import descriptor is invalid or truncated.");
                        }

                        uint chosenTable = rawNameTable != 0 ? rawNameTable : rawFirstThunk;
                        nameTableRva = TryNormalizeDelayAddress(chosenTable, rvaBased, out uint tableRva)
                            ? tableRva
                            : throw new InvalidDataException("The delay import thunk address is unsupported.");
                        firstThunkRva = nameTableRva;
                    }
                    else
                    {
                        uint rawNameTable = BinaryPrimitives.ReadUInt32LittleEndian(descriptor);
                        uint rawName = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(12, 4));
                        uint rawFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(16, 4));

                        if (rawName == 0)
                        {
                            throw new InvalidDataException("The declared import descriptor is invalid or truncated.");
                        }

                        nameRva = rawName;
                        nameTableRva = rawNameTable != 0 ? rawNameTable : rawFirstThunk;
                        firstThunkRva = nameTableRva;
                    }
                    if (firstThunkRva == 0) throw new InvalidDataException("The import descriptor has no readable thunk table.");

                    string? module = isDelay
                        ? ReadAsciiName(nameRva, MaxDelayNameLength, requirePrintable: true)
                        : ReadAsciiName(nameRva, MaxNameLength, requirePrintable: false);

                    if (string.IsNullOrWhiteSpace(module))
                    {
                        throw new InvalidDataException("An import module name is unreadable.");
                    }

                    module = Path.GetFileName(module.Trim());
                    if (string.IsNullOrWhiteSpace(module))
                    {
                        throw new InvalidDataException("An import module name is unreadable.");
                    }

                    if (!modules.Contains(module, StringComparer.OrdinalIgnoreCase))
                    {
                        modules.Add(module);
                    }

                    WalkThunks(firstThunkRva, module, isDelay);
                }
                throw new InvalidDataException("Import descriptor terminator was not found within the declared directory and parsing limit.");
            }

            var importDirectory = Directory(1);
            var delayDirectory = Directory(13);
            var exportDirectory = Directory(0);

            foreach (var directory in new[] { importDirectory, delayDirectory, exportDirectory })
                if ((ulong)directory.Rva + directory.Size > (1UL << 32))
                    throw new InvalidDataException("A data-directory RVA span overflows the image address range.");

            WalkImportDirectory(importDirectory.Rva, importDirectory.Size, MaxDescriptors, info.ImportModules, isDelay: false);

            // Data Directory #13 is optional: an empty entry (or one whose RVA does not map
            // into any raw section) describes a valid image without delay-load imports.
            if (delayDirectory.Rva != 0 &&
                delayDirectory.Size != 0 &&
                RvaToOffset(delayDirectory.Rva) >= 0)
            {
                WalkImportDirectory(
                    delayDirectory.Rva,
                    delayDirectory.Size,
                    MaxDelayDescriptors,
                    info.DelayLoadModules,
                    isDelay: true);
            }

            if (delayDirectory.Rva != 0 && delayDirectory.Size != 0 && RvaToOffset(delayDirectory.Rva) < 0)
            {
                info.IsPartial = true;
                info.Warnings.Add("Delay-import directory has no raw data and could not be verified.");
            }

            // ---- IMAGE_DIRECTORY_ENTRY_EXPORT (index 0, Data Directory [0]) ----
            if (exportDirectory.Rva != 0 && exportDirectory.Size != 0)
            {
                if (exportDirectory.Size < 40) throw new InvalidDataException("Export directory is smaller than its header.");
                long exportDirOffset = RvaToOffset(exportDirectory.Rva, 40);
                if (exportDirOffset < 0)
                    throw new InvalidDataException("The export directory does not map to file data.");
                if (exportDirOffset >= 0)
                {
                    const int exportHeaderSize = 40;
                    const int maxExportedNames = 65536;
                    const int maxExportedFunctions = 65536;

                    byte[]? exportHeader = reader.Read(exportDirOffset, exportHeaderSize);
                    if (exportHeader is null)
                        throw new InvalidDataException("The export header is truncated.");
                    if (exportHeader is not null)
                    {
                        uint exportBase = BinaryPrimitives.ReadUInt32LittleEndian(exportHeader.AsSpan(16, 4));
                        uint numberOfFunctions = BinaryPrimitives.ReadUInt32LittleEndian(exportHeader.AsSpan(20, 4));
                        uint numberOfNames = BinaryPrimitives.ReadUInt32LittleEndian(exportHeader.AsSpan(24, 4));
                        uint addressOfFunctionsRva = BinaryPrimitives.ReadUInt32LittleEndian(exportHeader.AsSpan(28, 4));
                        uint addressOfNamesRva = BinaryPrimitives.ReadUInt32LittleEndian(exportHeader.AsSpan(32, 4));
                        uint addressOfOrdinalsRva = BinaryPrimitives.ReadUInt32LittleEndian(exportHeader.AsSpan(36, 4));
                        if (numberOfFunctions > maxExportedFunctions || numberOfNames > maxExportedNames ||
                            (numberOfFunctions > 0 && addressOfFunctionsRva == 0) ||
                            (numberOfNames > 0 && (addressOfNamesRva == 0 || addressOfOrdinalsRva == 0)))
                            throw new InvalidDataException("The export table is invalid or exceeds the verified parsing limit.");

                        var exports = new PeExportTable
                        {
                            IsValid = true,
                            NumberOfNames = numberOfNames,
                            NumberOfFunctions = numberOfFunctions
                        };

                        uint exportDirStart = exportDirectory.Rva;
                        ulong exportDirEnd = (ulong)exportDirectory.Rva + exportDirectory.Size;

                        bool IsForwarderRva(uint functionRva)
                            => functionRva >= exportDirStart && functionRva < exportDirEnd;

                        long functionTableOffset = RvaToOffset(addressOfFunctionsRva, checked((int)numberOfFunctions * 4));
                        long namePointerTableOffset = RvaToOffset(addressOfNamesRva, checked((int)numberOfNames * 4));
                        long ordinalTableOffset = RvaToOffset(addressOfOrdinalsRva, checked((int)numberOfNames * 2));
                        if ((numberOfFunctions > 0 && functionTableOffset < 0) ||
                            (numberOfNames > 0 && (namePointerTableOffset < 0 || ordinalTableOffset < 0)))
                            throw new InvalidDataException("An export table does not map to file data.");

                        if (functionTableOffset >= 0 && numberOfFunctions > 0)
                        {
                            int boundedFunctions = (int)Math.Min(numberOfFunctions, maxExportedFunctions);
                            byte[]? functionTable = reader.Read(functionTableOffset, boundedFunctions * 4);

                            if (functionTable is null)
                                throw new InvalidDataException("The export function table is truncated.");
                            if (functionTable is not null)
                            {
                                for (int functionIndex = 0; functionIndex < boundedFunctions; functionIndex++)
                                {
                                    uint functionRva = BinaryPrimitives.ReadUInt32LittleEndian(
                                        functionTable.AsSpan(functionIndex * 4, 4));

                                    if (functionRva == 0)
                                    {
                                        continue;
                                    }

                                    int ordinal = checked((int)((ulong)exportBase + (uint)functionIndex));
                                    exports.ExportedOrdinals.Add(ordinal);

                                    if (IsForwarderRva(functionRva))
                                    {
                                        string? forwarder = ReadAsciiName(functionRva, (int)Math.Min((ulong)MaxNameLength, exportDirEnd - functionRva), requirePrintable: true);
                                        if (string.IsNullOrWhiteSpace(forwarder)) throw new InvalidDataException("An export forwarder is invalid.");
                                        if (!string.IsNullOrWhiteSpace(forwarder))
                                        {
                                            exports.ForwardedOrdinals[ordinal] = forwarder;
                                        }
                                    }
                                }
                            }
                        }

                        if (namePointerTableOffset >= 0 &&
                            ordinalTableOffset >= 0 &&
                            numberOfNames > 0)
                        {
                            int boundedNames = (int)Math.Min(numberOfNames, maxExportedNames);
                            byte[]? namePointers = reader.Read(namePointerTableOffset, boundedNames * 4);
                            byte[]? nameOrdinals = reader.Read(ordinalTableOffset, boundedNames * 2);

                            if (namePointers is null || nameOrdinals is null)
                                throw new InvalidDataException("The export name or ordinal table is truncated.");
                            if (namePointers is not null && nameOrdinals is not null)
                            {
                                for (int nameIndex = 0; nameIndex < boundedNames; nameIndex++)
                                {
                                    uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(
                                        namePointers.AsSpan(nameIndex * 4, 4));
                                    string? exportedName = ReadAsciiName(nameRva, MaxNameLength, requirePrintable: false);

                                    if (string.IsNullOrWhiteSpace(exportedName))
                                    {
                                        throw new InvalidDataException("An export name could not be read.");
                                    }

                                    ushort functionIndex = BinaryPrimitives.ReadUInt16LittleEndian(
                                        nameOrdinals.AsSpan(nameIndex * 2, 2));

                                    if (functionIndex >= numberOfFunctions || functionTableOffset < 0)
                                    {
                                        throw new InvalidDataException("An export name refers to an invalid function index.");
                                    }

                                    byte[]? functionEntry = reader.Read(
                                        functionTableOffset + (functionIndex * 4L),
                                        4);

                                    if (functionEntry is null)
                                    {
                                        throw new InvalidDataException("An export function entry is truncated.");
                                    }

                                    uint functionRva = BinaryPrimitives.ReadUInt32LittleEndian(functionEntry);
                                    if (functionRva == 0) continue;
                                    exports.ExportedNames.Add(exportedName);
                                    int ordinal = checked((int)((ulong)exportBase + functionIndex));

                                    if (IsForwarderRva(functionRva))
                                    {
                                        string? forwarder = ReadAsciiName(functionRva, (int)Math.Min((ulong)MaxNameLength, exportDirEnd - functionRva), requirePrintable: true);
                                        if (string.IsNullOrWhiteSpace(forwarder)) throw new InvalidDataException("An export forwarder is invalid.");
                                        if (!string.IsNullOrWhiteSpace(forwarder))
                                        {
                                            exports.ForwardedNames[exportedName] = forwarder;
                                            exports.ForwardedOrdinals.TryAdd(ordinal, forwarder);
                                        }
                                    }
                                }
                            }
                        }

                        info.Exports = exports;
                    }
                }
            }

            info.IsValid = true;
            return info;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            info.Error = ex.GetType().Name + ": " + ex.Message;
            return info;
        }
        catch (Exception ex)
        {
            info.Error = ex.GetType().Name + ": " + ex.Message;
            return info;
        }
    }

    /// <summary>Cheap header-only architecture probe used while resolving dependency trees.</summary>
    public static PeArchitecture ReadArchitecture(string path)
    {
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                512,
                FileOptions.RandomAccess);

            var reader = new PeReader(stream, stream.Length);

            byte[]? dos = reader.Read(0, 64);
            if (dos is null || BinaryPrimitives.ReadUInt16LittleEndian(dos) != DosMagic)
            {
                return PeArchitecture.Unknown;
            }

            int e_lfanew = BinaryPrimitives.ReadInt32LittleEndian(dos.AsSpan(0x3C, 4));
            if (e_lfanew < 64)
            {
                return PeArchitecture.Unknown;
            }

            byte[]? nt = reader.Read(e_lfanew, 6);
            if (nt is null || BinaryPrimitives.ReadUInt32LittleEndian(nt) != PeSignature)
            {
                return PeArchitecture.Unknown;
            }

            return BinaryPrimitives.ReadUInt16LittleEndian(nt.AsSpan(4, 2)) switch
            {
                0x014C => PeArchitecture.X86,
                0x8664 => PeArchitecture.X64,
                0xAA64 => PeArchitecture.Arm64,
                _ => PeArchitecture.Unknown
            };
        }
        catch
        {
            return PeArchitecture.Unknown;
        }
    }

    private sealed class PeReader
    {
        private readonly Stream _stream;
        private readonly long _length;
        private long _readBytes;
        private int _readCalls;

        public PeReader(Stream stream, long length)
        {
            _stream = stream;
            _length = length;
        }

        public byte[]? Read(long offset, int count)
        {
            if (offset < 0 || count <= 0 || offset > _length - count)
            {
                return null;
            }

            if (++_readCalls > 1000000 || (_readBytes += count) > 128L * 1024 * 1024)
                throw new InvalidDataException("PE parsing work budget exceeded.");
            var buffer = new byte[count];

            try
            {
                _stream.Position = offset;
                int read = 0;

                while (read < count)
                {
                    int chunk = _stream.Read(buffer, read, count - read);
                    if (chunk <= 0)
                    {
                        return null;
                    }

                    read += chunk;
                }

                return buffer;
            }
            catch (IOException)
            {
                return null;
            }
        }
    }
}
