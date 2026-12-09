using System.Buffers.Binary;
using System.Text;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Minimal, defensive reader for Windows minidump files (<c>.dmp</c>). Only the three streams
/// that answer "which module faulted and why" are parsed:
/// <c>ModuleListStream</c> (4), <c>ExceptionStream</c> (6) and <c>SystemInfoStream</c> (7).
/// Every offset is bounds-checked; a truncated dump is reported through
/// <see cref="MiniDumpData.Error"/> instead of throwing.
/// </summary>
public static class MiniDumpReader
{
    private const uint MiniDumpSignature = 0x504D444D; // "MDMP" little-endian
    private const int HeaderSize = 32;
    private const int DirectoryEntrySize = 12;
    private const int ExceptionRecordSize = 152;
    private const int ModuleEntrySize = 108;

    private const uint ModuleListStream = 4;
    private const uint ExceptionStream = 6;
    private const uint SystemInfoStream = 7;

    private const int MaxStreams = 4096;
    private const int MaxModules = 8192;
    private const int MaxModuleNameChars = 512;
    private const long MaxDumpFileSize = 8L * 1024L * 1024L * 1024L;

    public static bool LooksLikeMiniDump(string path)
        => path.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase) ||
           path.EndsWith(".mdmp", StringComparison.OrdinalIgnoreCase);

    public static MiniDumpData Read(string path)
    {
        var data = new MiniDumpData { FilePath = path };

        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            long length = stream.Length;
            if (length < HeaderSize)
            {
                data.Error = "The dump file is smaller than a MINIDUMP_HEADER (32 bytes).";
                return data;
            }

            if (length > MaxDumpFileSize)
            {
                data.Error = "The dump file exceeds the 8 GB safety limit.";
                return data;
            }

            var header = new byte[HeaderSize];
            if (!ReadExactly(stream, 0, header, HeaderSize))
            {
                data.Error = "The dump header could not be read.";
                return data;
            }

            uint signature = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0));
            if (signature != MiniDumpSignature)
            {
                data.Error = "Missing MDMP signature — this is not a Windows minidump.";
                return data;
            }

            data.Version = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4));
            uint streamCount = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8));
            uint directoryRva = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(12));
            data.TimeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(20));

            if (streamCount > MaxStreams) throw new InvalidDataException("Stream count exceeds the parsing limit.");
            data.StreamCount = streamCount;

            if (directoryRva == 0 || directoryRva >= length)
            {
                data.Error = "The stream directory RVA is outside the file.";
                return data;
            }

            int boundedStreamCount = (int)data.StreamCount;
            var directory = new byte[boundedStreamCount * DirectoryEntrySize];

            if (!ReadExactly(stream, directoryRva, directory, directory.Length))
            {
                data.Error = "The stream directory is truncated.";
                return data;
            }

            var selectedStreams = new HashSet<uint>();
            for (int i = 0; i < boundedStreamCount; i++)
            {
                int entryOffset = i * DirectoryEntrySize;
                uint streamType = BinaryPrimitives.ReadUInt32LittleEndian(directory.AsSpan(entryOffset));
                uint dataSize = BinaryPrimitives.ReadUInt32LittleEndian(directory.AsSpan(entryOffset + 4));
                uint dataRva = BinaryPrimitives.ReadUInt32LittleEndian(directory.AsSpan(entryOffset + 8));

                if (streamType is not (ModuleListStream or ExceptionStream or SystemInfoStream)) continue;
                if (!selectedStreams.Add(streamType))
                {
                    data.Warnings.Add("Duplicate selected stream: " + streamType);
                    continue;
                }
                if (dataRva == 0 || dataSize == 0 || (long)dataRva + dataSize > length)
                {
                    data.Warnings.Add("Selected stream is outside the dump: " + streamType);
                    continue;
                }
                try
                {
                    switch (streamType)
                    {
                        case ExceptionStream: ReadExceptionStream(stream, dataRva, dataSize, data); break;
                        case ModuleListStream: ReadModuleListStream(stream, dataRva, dataSize, data); break;
                        case SystemInfoStream: ReadSystemInfoStream(stream, dataRva, dataSize, data); break;
                    }
                }
                catch (InvalidDataException ex) { data.Warnings.Add("Stream " + streamType + ": " + ex.Message); }
            }
            foreach (uint required in new[] { ModuleListStream, ExceptionStream, SystemInfoStream })
                if (!selectedStreams.Contains(required)) data.Warnings.Add("Selected stream is absent: " + required);
            data.IsPartial = data.Warnings.Count > 0;

            data.IsValid = true;
            return data;
        }
        catch (Exception ex)
        {
            data.IsValid = false;
            data.Error = ex.GetType().Name + ": " + ex.Message;
            return data;
        }
    }

    /// <summary>
    /// <c>MINIDUMP_EXCEPTION_STREAM</c>: ThreadId (4) + pad (4) + <c>MINIDUMP_EXCEPTION</c> (152).
    /// </summary>
    private static void ReadExceptionStream(FileStream stream, uint rva, uint size, MiniDumpData data)
    {
        if (size < 8 + ExceptionRecordSize)
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        var buffer = new byte[8 + ExceptionRecordSize];
        if (!ReadExactly(stream, rva, buffer, buffer.Length))
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        uint parameters = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(8 + 24));
        if (parameters > 15) throw new InvalidDataException("Invalid exception parameter count.");
        data.ThreadId = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(0));

        ReadOnlySpan<byte> record = buffer.AsSpan(8);
        data.ExceptionCode = BinaryPrimitives.ReadUInt32LittleEndian(record);
        data.ExceptionAddress = BinaryPrimitives.ReadUInt64LittleEndian(record.Slice(16));

        uint parameterCount = BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(24));

        if (parameterCount > 0 && record.Length >= 32 + 8)
        {
            data.AccessKind = BinaryPrimitives.ReadUInt64LittleEndian(record.Slice(32));
        }

        if (parameterCount > 1 && record.Length >= 32 + 16)
        {
            data.AccessAddress = BinaryPrimitives.ReadUInt64LittleEndian(record.Slice(40));
        }
    }

    /// <summary>
    /// <c>MINIDUMP_MODULE_LIST</c>: count (4) followed by count × <c>MINIDUMP_MODULE</c> (108).
    /// </summary>
    private static void ReadModuleListStream(FileStream stream, uint rva, uint size, MiniDumpData data)
    {
        if (size < 4) throw new InvalidDataException("Module list header is truncated.");
        var countBuffer = new byte[4];
        if (!ReadExactly(stream, rva, countBuffer, countBuffer.Length))
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        uint moduleCount = BinaryPrimitives.ReadUInt32LittleEndian(countBuffer);
        if (moduleCount > MaxModules || 4L + moduleCount * (long)ModuleEntrySize > size)
            throw new InvalidDataException("Module list exceeds its declared stream or parsing limit.");
        if (moduleCount == 0) return;
        long available = (size - 4L) / ModuleEntrySize;
        int boundedCount = (int)Math.Min(Math.Min(moduleCount, (uint)MaxModules), Math.Max(available, 0));

        if (boundedCount <= 0)
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        var buffer = new byte[boundedCount * ModuleEntrySize];
        if (!ReadExactly(stream, (long)rva + 4, buffer, buffer.Length))
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        for (int i = 0; i < boundedCount; i++)
        {
            int offset = i * ModuleEntrySize;
            ReadOnlySpan<byte> entry = buffer.AsSpan(offset, ModuleEntrySize);

            ulong baseOfImage = BinaryPrimitives.ReadUInt64LittleEndian(entry);
            uint sizeOfImage = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(8));
            uint timeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(16));
            uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(20));

            string version = string.Empty;
            if (BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(24)) == 0xFEEF04BD)
            {
                uint ms = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(32));
                uint ls = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(36));
                version = $"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}";
            }
            string modulePath = ReadMiniDumpString(stream, nameRva);
            if (string.IsNullOrWhiteSpace(modulePath))
            {
                data.Warnings.Add("A module name was invalid or truncated.");
                continue;
            }

            data.Modules.Add(new MiniDumpModule
            {
                Path = modulePath,
                Name = Path.GetFileName(modulePath),
                BaseAddress = baseOfImage,
                SizeOfImage = sizeOfImage,
                TimeDateStamp = timeDateStamp,
                FileVersion = version
            });
        }
    }

    /// <summary><c>MINIDUMP_SYSTEM_INFO</c>: ProcessorArchitecture is the first <c>uint16</c>.</summary>
    private static void ReadSystemInfoStream(FileStream stream, uint rva, uint size, MiniDumpData data)
    {
        if (size < 56)
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        var buffer = new byte[2];
        if (!ReadExactly(stream, rva, buffer, buffer.Length))
        {
            throw new InvalidDataException("Selected stream is truncated or exceeds its supported bounds.");
        }

        ushort architecture = BinaryPrimitives.ReadUInt16LittleEndian(buffer);
        data.ProcessArchitecture = architecture switch
        {
            0 => PeArchitecture.X86,       // PROCESSOR_ARCHITECTURE_INTEL
            9 => PeArchitecture.X64,       // PROCESSOR_ARCHITECTURE_AMD64
            12 => PeArchitecture.Arm64,    // PROCESSOR_ARCHITECTURE_ARM64
            _ => PeArchitecture.Unknown
        };
    }

    /// <summary><c>MINIDUMP_STRING</c>: byte length (4) + UTF-16 characters (no NUL required).</summary>
    private static string ReadMiniDumpString(FileStream stream, uint rva)
    {
        if (rva == 0 || rva >= stream.Length)
        {
            return string.Empty;
        }

        var lengthBuffer = new byte[4];
        if (!ReadExactly(stream, rva, lengthBuffer, lengthBuffer.Length))
        {
            return string.Empty;
        }

        uint byteLength = BinaryPrimitives.ReadUInt32LittleEndian(lengthBuffer);
        if (byteLength == 0 || byteLength > MaxModuleNameChars * 2 || (byteLength & 1) != 0)
        {
            return string.Empty;
        }

        // Round down an odd length: partial UTF-16 units cannot be decoded.
        int characters = (int)(byteLength / 2);
        var stringBuffer = new byte[characters * 2];

        if (!ReadExactly(stream, (long)rva + 4, stringBuffer, stringBuffer.Length))
        {
            return string.Empty;
        }

        return Encoding.Unicode.GetString(stringBuffer).TrimEnd('\0');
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
