using System.Globalization;
using System.Text;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Reads Windows Error Reporting <c>Report.wer</c> files. The file is a UTF-16LE INI-like
/// text document whose <c>Sig[n]</c> block differs per event type, so every value is
/// resolved by signature <em>name</em> instead of a fixed index.
/// </summary>
public static class WerReportReader
{
    /// <summary>Maximum number of <c>Sig[n]</c> / <c>DynamicSig[n]</c> entries accepted from one file.</summary>
    private const int MaxSignatureEntries = 64;

    private const int MaxLoadedModules = 4096;

    /// <summary>Maximum number of report rows returned by <see cref="FindRecentReports"/>.</summary>
    public const int DefaultReportScanLimit = 40;

    public static bool LooksLikeWerReport(string path)
        => path.EndsWith(".wer", StringComparison.OrdinalIgnoreCase) ||
           string.Equals(Path.GetFileName(path), "Report.wer", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Parses one <c>Report.wer</c> file. Never throws: unreadable or malformed input is
    /// reported through <see cref="WerReportData.Values"/> being empty and the error message
    /// stored under the <c>ReadError</c> key by the caller.
    /// </summary>
    public static WerReportData Read(string path)
    {
        var data = new WerReportData { FilePath = path };

        string text;
        try
        {
            text = ReadAllTextAuto(path);
        }
        catch (Exception ex)
        {
            data.Values["ReadError"] = ex.GetType().Name + ": " + ex.Message;
            return data;
        }

        ParseInto(text, data);
        return data;
    }

    /// <summary>Parses already-loaded WER text. Exposed for tests and embedded reports.</summary>
    public static WerReportData Parse(string text, string filePath = "")
    {
        var data = new WerReportData { FilePath = filePath };
        ParseInto(text, data);
        return data;
    }

    /// <summary>
    /// True when the report describes a process crash (as opposed to a Windows servicing,
    /// update or driver-install record). Hang reports count as crashes but carry no exception.
    /// </summary>
    public static bool IsCrashReport(WerReportData data)
    {
        string eventType = (data.Value("EventType") ?? string.Empty).Trim();

        // Only real process-crash reporters count. "crashpad_log", servicing failures and
        // other WER record types also live in ReportArchive and must not be treated as crashes.
        if (eventType.StartsWith("APPCRASH", StringComparison.OrdinalIgnoreCase) ||
            eventType.StartsWith("MoAppCrash", StringComparison.OrdinalIgnoreCase) ||
            eventType.StartsWith("HANG", StringComparison.OrdinalIgnoreCase) ||
            eventType.StartsWith("AppHang", StringComparison.OrdinalIgnoreCase) ||
            eventType.Equals("BEX", StringComparison.OrdinalIgnoreCase) ||
            eventType.Equals("BEX64", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(data.SignatureValue("Fault Module Name"));
    }

    /// <summary>
    /// Scans the standard WER archive/queue folders and returns crash reports, newest first.
    /// Access-denied folders are skipped silently; this is a read-only inventory.
    /// </summary>
    public static List<CrashRecord> FindRecentReports(int limit = DefaultReportScanLimit)
    {
        int boundedLimit = Math.Clamp(limit, 1, 500);
        var records = new List<CrashRecord>();

        foreach (string reportFile in EnumerateReportFiles())
        {
            try
            {
                WerReportData data = Read(reportFile);
                if (!IsCrashReport(data))
                {
                    continue;
                }

                records.Add(ToRecord(data));
            }
            catch
            {
                // A single unreadable report must never abort the inventory.
            }

            // Retain the newest bounded set after each batch, rather than stopping before sorting.
            if (records.Count > boundedLimit * 2)
                records = records.OrderByDescending(record => record.EventTimeLocal ?? DateTime.MinValue)
                    .Take(boundedLimit).ToList();
        }

        return records
            .OrderByDescending(record => record.EventTimeLocal ?? DateTime.MinValue)
            .Take(boundedLimit)
            .ToList();
    }

    /// <summary>
    /// Standard WER folders that exist on this PC. Exposed so the tray sentinel can watch exactly
    /// the same roots the inventory scan reads, without duplicating the path logic.
    /// </summary>
    public static IReadOnlyList<string> GetStandardReportDirectories(bool includeMissing = false)
    {
        var existing = new List<string>();

        foreach (string root in BuildSearchRoots())
        {
            try
            {
                if (includeMissing || Directory.Exists(root))
                {
                    existing.Add(root);
                }
            }
            catch
            {
                // A protected or invalid root is simply not watched.
            }
        }

        return existing;
    }

    private static List<string> BuildSearchRoots()
    {
        var roots = new List<string>();

        void Add(params string[] parts)
        {
            try
            {
                roots.Add(Path.Combine(parts));
            }
            catch
            {
                // Invalid root: ignore.
            }
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            Add(localAppData, "Microsoft", "Windows", "WER", "ReportArchive");
            Add(localAppData, "Microsoft", "Windows", "WER", "ReportQueue");
        }

        string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(commonAppData))
        {
            Add(commonAppData, "Microsoft", "Windows", "WER", "ReportArchive");
            Add(commonAppData, "Microsoft", "Windows", "WER", "ReportQueue");
        }

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windows))
        {
            Add(windows, "SystemTemp");
        }

        return roots;
    }

    private static IEnumerable<string> EnumerateReportFiles()
    {
        foreach (string root in BuildSearchRoots())
            foreach (string file in EnumerateAccessibleFiles(root, "Report.wer"))
                yield return file;
    }

    internal static IEnumerable<string> EnumerateAccessibleFiles(string root, string pattern, int maxEntries = int.MaxValue)
    {
        // A lazy iterator is scoped to each directory. An inaccessible branch never ends other branches.
        var pending = new Stack<string>();
        pending.Push(root);
        int visited = 0;
        while (pending.Count > 0)
        {
            string current = pending.Pop();
            IEnumerator<string> enumerator;
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) continue;
                enumerator = Directory.EnumerateFileSystemEntries(current).GetEnumerator();
            }
            catch { continue; }
            using (enumerator)
            {
                while (true)
                {
                    string entry;
                    try { if (!enumerator.MoveNext()) break; entry = enumerator.Current; }
                    catch { break; }
                    if (++visited > maxEntries) yield break;
                    FileAttributes attributes;
                    try { attributes = File.GetAttributes(entry); }
                    catch { continue; }
                    if ((attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if ((attributes & FileAttributes.Directory) != 0) pending.Push(entry);
                    else if (System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(pattern, Path.GetFileName(entry), ignoreCase: true))
                        yield return entry;
                }
            }
        }
    }

    private static CrashRecord ToRecord(WerReportData data)
    {
        string exceptionCodeText = NormalizeHex(data.SignatureValue("Exception Code"));
        uint? code = TryParseHexUInt32(data.SignatureValue("Exception Code"));
        CrashCodeInfo? info = code is null ? null : CrashCodeKnowledgeBase.Resolve(code.Value);

        return new CrashRecord
        {
            SourcePath = data.FilePath,
            Source = CrashSourceKind.WerReport,
            ApplicationName = FirstNonEmpty(
                data.SignatureValue("Application Name"),
                data.Value("AppName"),
                data.Value("OriginalFilename")),
            ApplicationPath = FirstNonEmpty(
                data.SignatureValue("Application Path"),
                data.Value("AppPath")),
            EventTimeLocal = ParseEventTime(data.Value("EventTime")),
            ExceptionCodeText = string.IsNullOrWhiteSpace(exceptionCodeText) ? "no exception" : exceptionCodeText,
            ExceptionName = info?.Name ?? string.Empty,
            FaultingModule = FirstNonEmpty(data.SignatureValue("Fault Module Name")),
            Headline = info?.Headline ?? "Crash recorded",
            Severity = info?.Severity ?? "Warning"
        };
    }

    private static void ParseInto(string text, WerReportData data)
    {
        // Sig[n].Name and Sig[n].Value are adjacent lines but the numeric index is the only
        // reliable link between them: never assume the file is ordered or contiguous.
        var signaturePositions = new Dictionary<int, int>();
        var dynamicPositions = new Dictionary<int, int>();

        using var reader = new StringReader(text);
        string? line;

        while ((line = reader.ReadLine()) is not null)
        {
            int equals = line.IndexOf('=');
            if (equals <= 0)
            {
                continue;
            }

            string key = line.Substring(0, equals).Trim();
            string value = line.Substring(equals + 1).Trim();

            if (key.Length == 0)
            {
                continue;
            }

            data.Values[key] = value;

            if (key.StartsWith("Sig[", StringComparison.Ordinal))
            {
                AddIndexed(data.Signature, signaturePositions, key, value, "Sig[", MaxSignatureEntries);
            }
            else if (key.StartsWith("DynamicSig[", StringComparison.Ordinal))
            {
                AddIndexed(data.DynamicSignature, dynamicPositions, key, value, "DynamicSig[", MaxSignatureEntries);
            }
            else if (key.StartsWith("LoadedModule[", StringComparison.Ordinal) &&
                     data.LoadedModules.Count < MaxLoadedModules)
            {
                if (!string.IsNullOrWhiteSpace(value))
                {
                    data.LoadedModules.Add(value);
                }
            }
        }
    }

    /// <summary>
    /// Collects <c>Sig[n].Name</c> / <c>Sig[n].Value</c> pairs by numeric index. An orphan
    /// value line keeps its raw key so nothing is silently dropped.
    /// </summary>
    private static void AddIndexed(
        List<KeyValuePair<string, string>> target,
        Dictionary<int, int> positions,
        string key,
        string value,
        string prefix,
        int maxEntries)
    {
        bool isName = key.EndsWith(".Name", StringComparison.Ordinal);
        bool isValue = key.EndsWith(".Value", StringComparison.Ordinal);

        if (!isName && !isValue)
        {
            return;
        }

        int bracket = key.IndexOf(']', prefix.Length);
        if (bracket <= prefix.Length)
        {
            return;
        }

        if (!int.TryParse(key.AsSpan(prefix.Length, bracket - prefix.Length), out int index) || index < 0)
        {
            return;
        }

        if (isValue)
        {
            if (positions.TryGetValue(index, out int existing))
            {
                target[existing] = new KeyValuePair<string, string>(target[existing].Key, value);
                return;
            }

            if (target.Count >= maxEntries)
            {
                return;
            }

            positions[index] = target.Count;
            target.Add(new KeyValuePair<string, string>(prefix + index + ".Name", value));
            return;
        }

        if (positions.ContainsKey(index) || target.Count >= maxEntries)
        {
            return;
        }

        positions[index] = target.Count;
        target.Add(new KeyValuePair<string, string>(value, string.Empty));
    }

    /// <summary>
    /// Report.wer is normally UTF-16LE with a BOM, but tooling and copied reports use UTF-8.
    /// Detection order: BOM, strict UTF-8 validation, then UTF-16LE heuristic.
    /// </summary>
    internal static string ReadAllTextAuto(string path)
    {
        byte[] bytes;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            if (stream.Length > 32 * 1024 * 1024)
            {
                throw new InvalidDataException("Report.wer is larger than the 32 MB safety limit.");
            }

            bytes = new byte[stream.Length];
            int offset = 0;
            while (offset < bytes.Length)
            {
                int read = stream.Read(bytes, offset, bytes.Length - offset);
                if (read <= 0)
                {
                    break;
                }

                offset += read;
            }

            if (offset != bytes.Length)
            {
                Array.Resize(ref bytes, offset);
            }
        }

        return Decode(bytes);
    }

    internal static string Decode(byte[] bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (LooksLikeUtf16Le(bytes))
        {
            return Encoding.Unicode.GetString(bytes);
        }

        try
        {
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return Encoding.Latin1.GetString(bytes);
        }
    }

    /// <summary>
    /// UTF-16LE ASCII text has a NUL in every second byte; plain UTF-8 text does not.
    /// Sampling the first 512 bytes is enough to tell them apart without decoding twice.
    /// </summary>
    private static bool LooksLikeUtf16Le(byte[] bytes)
    {
        int sample = Math.Min(bytes.Length, 512);
        if (sample < 4)
        {
            return false;
        }

        int oddNuls = 0;
        int evenNuls = 0;

        for (int i = 0; i < sample; i++)
        {
            if (bytes[i] != 0)
            {
                continue;
            }

            if ((i & 1) == 1)
            {
                oddNuls++;
            }
            else
            {
                evenNuls++;
            }
        }

        return oddNuls > sample / 8 && evenNuls < oddNuls / 4;
    }

    internal static DateTime? ParseEventTime(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) ||
            !long.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long ticks) ||
            ticks <= 0)
        {
            return null;
        }

        try
        {
            return DateTime.FromFileTimeUtc(ticks).ToLocalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    internal static string NormalizeHex(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring(2);
        }

        return "0x" + trimmed.ToUpperInvariant();
    }

    internal static uint? TryParseHexUInt32(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring(2);
        }

        return uint.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint value)
            ? value
            : null;
    }

    internal static ulong? TryParseHexUInt64(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring(2);
        }

        return ulong.TryParse(trimmed, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong value)
            ? value
            : null;
    }

    internal static string FirstNonEmpty(params string?[] candidates)
    {
        foreach (string? candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate))
            {
                return candidate.Trim();
            }
        }

        return string.Empty;
    }
}
