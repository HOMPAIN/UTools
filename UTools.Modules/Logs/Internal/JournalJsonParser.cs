using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace UTools.Modules.Logs.Internal;

internal static partial class JournalJsonParser
{
    public static List<JournalLogEntryDto> ParseJournalJsonLines(string? output)
    {
        var entries = new List<JournalLogEntryDto>();
        if (string.IsNullOrWhiteSpace(output))
        {
            return entries;
        }

        string normalized = output.Replace("\r\n", "\n", StringComparison.Ordinal);
        foreach (string rawLine in normalized.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line[0] != '{')
            {
                continue;
            }

            try
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                JsonElement root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                DateTimeOffset timestampUtc = ParseRealtimeTimestamp(root);
                JournalLogLevel priority = ParsePriority(root);

                string? unitName = GetCleanString(root, "_SYSTEMD_UNIT") ?? GetCleanString(root, "UNIT");
                string? syslogId = GetCleanString(root, "SYSLOG_IDENTIFIER");
                string? comm = GetCleanString(root, "_COMM");
                string? transport = GetCleanString(root, "_TRANSPORT");
                string sourceDisplay = ResolveSourceDisplay(unitName, syslogId, comm, transport);

                int? pid = TryParseInt(root, "_PID");
                int? uid = TryParseInt(root, "_UID");
                string? exe = GetCleanString(root, "_EXE");
                string? cmdline = GetCleanString(root, "_CMDLINE");
                string? bootId = GetCleanString(root, "_BOOT_ID");
                string? cursor = GetCleanString(root, "__CURSOR");
                string message = StripAnsiCodes(ParseMessageValue(root, "MESSAGE"));

                entries.Add(new JournalLogEntryDto(
                    TimestampUtc: timestampUtc,
                    Priority: priority,
                    SourceDisplay: sourceDisplay,
                    UnitName: unitName,
                    SyslogIdentifier: syslogId,
                    Pid: pid,
                    Uid: uid,
                    ExecutablePath: exe,
                    CommandLine: cmdline,
                    BootId: bootId,
                    Cursor: cursor,
                    Message: message));
            }
            catch (JsonException)
            {
                // Skip malformed trailing/partial lines cleanly.
            }
        }

        return entries;
    }

    public static List<JournalBootEntryDto> ParseJournalBoots(string? output)
    {
        var result = new List<JournalBootEntryDto>();
        if (string.IsNullOrWhiteSpace(output))
        {
            return result;
        }

        foreach (string rawLine in output.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            Match m = BootLineRegex().Match(line);
            if (!m.Success)
            {
                continue;
            }

            if (!int.TryParse(m.Groups["idx"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int offset))
            {
                continue;
            }

            string bootId = m.Groups["id"].Value;
            string rest = m.Groups["rest"].Value.Trim();
            DateTimeOffset? firstUtc = null;
            DateTimeOffset? lastUtc = null;

            MatchCollection tsMatches = BootTimestampRegex().Matches(rest);
            if (tsMatches.Count >= 1)
            {
                firstUtc = TryParseBootTimestamp(tsMatches[0].Value);
            }

            if (tsMatches.Count >= 2)
            {
                lastUtc = TryParseBootTimestamp(tsMatches[1].Value);
            }

            result.Add(new JournalBootEntryDto(offset, bootId, firstUtc, lastUtc));
        }

        return result.OrderByDescending(b => b.Offset).ToList();
    }

    public static long ParseJournalDiskUsageBytes(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return 0;
        }

        Match m = JournalUsageRegex().Match(output);
        if (!m.Success || !double.TryParse(m.Groups["num"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double num))
        {
            return 0;
        }

        string unit = m.Groups["unit"].Value.ToUpperInvariant();
        double bytes = unit switch
        {
            "B" or "" => num,
            "K" or "KB" or "KI" or "KIB" => num * 1024d,
            "M" or "MB" or "MI" or "MIB" => num * 1024d * 1024d,
            "G" or "GB" or "GI" or "GIB" => num * 1024d * 1024d * 1024d,
            "T" or "TB" or "TI" or "TIB" => num * 1024d * 1024d * 1024d * 1024d,
            "P" or "PB" or "PI" or "PIB" => num * 1024d * 1024d * 1024d * 1024d * 1024d,
            _ => num
        };

        return Math.Max(0, (long)Math.Round(bytes));
    }

    public static List<CoredumpEntryDto> ParseCoredumpListJson(string? output)
    {
        var items = new List<CoredumpEntryDto>();
        if (string.IsNullOrWhiteSpace(output))
        {
            return items;
        }

        string trimmed = output.Trim();
        if (trimmed.Contains("No coredumps found", StringComparison.OrdinalIgnoreCase))
        {
            return items;
        }

        try
        {
            if (trimmed.StartsWith('['))
            {
                using JsonDocument doc = JsonDocument.Parse(trimmed);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement elem in doc.RootElement.EnumerateArray())
                    {
                        if (TryParseCoredumpObject(elem, out CoredumpEntryDto? entry) && entry is not null)
                        {
                            items.Add(entry);
                        }
                    }
                }
            }
            else
            {
                foreach (string rawLine in trimmed.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
                {
                    string line = rawLine.Trim();
                    if (line.Length == 0 || line[0] != '{')
                    {
                        continue;
                    }

                    using JsonDocument doc = JsonDocument.Parse(line);
                    if (TryParseCoredumpObject(doc.RootElement, out CoredumpEntryDto? entry) && entry is not null)
                    {
                        items.Add(entry);
                    }
                }
            }
        }
        catch (JsonException)
        {
            return items;
        }

        return items.OrderByDescending(i => i.TimestampUtc).ToList();
    }

    public static string StripAnsiCodes(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        return AnsiEscapeRegex().Replace(text, string.Empty);
    }

    public static string FormatSignalName(string? rawSignal)
    {
        if (string.IsNullOrWhiteSpace(rawSignal))
        {
            return "—";
        }

        string trimmed = rawSignal.Trim();
        if (!int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int sig))
        {
            return trimmed;
        }

        return sig switch
        {
            4 => "SIGILL (4)",
            5 => "SIGTRAP (5)",
            6 => "SIGABRT (6)",
            7 => "SIGBUS (7)",
            8 => "SIGFPE (8)",
            9 => "SIGKILL (9)",
            11 => "SIGSEGV (11)",
            13 => "SIGPIPE (13)",
            15 => "SIGTERM (15)",
            _ => $"SIG{sig}"
        };
    }

    public static bool IsNoCoredumpsMessage(string? stdOut, string? stdErr)
    {
        return (stdOut?.Contains("No coredumps found", StringComparison.OrdinalIgnoreCase) == true) ||
               (stdErr?.Contains("No coredumps found", StringComparison.OrdinalIgnoreCase) == true);
    }

    public static bool IsMissingBootMessage(string? stdOut, string? stdErr)
    {
        string combined = $"{stdOut}\n{stdErr}";
        return combined.Contains("Failed to look up boot", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("Specifying boot ID", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("No journal files", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("Data from the specified boot", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryParseCoredumpObject(JsonElement obj, out CoredumpEntryDto? entry)
    {
        entry = null;
        if (obj.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        int? pid = TryParseInt(obj, "pid");
        if (pid is null or <= 0)
        {
            return false;
        }

        DateTimeOffset tsUtc = DateTimeOffset.UtcNow;
        if (TryParseLong(obj, "time") is { } timeUsec && timeUsec > 0)
        {
            try
            {
                tsUtc = DateTimeOffset.FromUnixTimeMilliseconds(timeUsec / 1000L);
            }
            catch (ArgumentOutOfRangeException)
            {
            }
        }

        int? uid = TryParseInt(obj, "uid");
        int? gid = TryParseInt(obj, "gid");
        string? sigRaw = GetCleanString(obj, "sig") ?? TryParseInt(obj, "sig")?.ToString(CultureInfo.InvariantCulture);
        string exe = GetCleanString(obj, "exe") ?? "(неизвестно)";
        string? unit = GetCleanString(obj, "unit");
        string state = GetCleanString(obj, "corefile") ?? GetCleanString(obj, "coredump") ?? "unknown";
        long? sizeBytes = TryParseLong(obj, "size");

        entry = new CoredumpEntryDto(
            TimestampUtc: tsUtc,
            Pid: pid.Value,
            Uid: uid,
            Gid: gid,
            Signal: FormatSignalName(sigRaw),
            Executable: exe,
            UnitName: unit,
            CoredumpState: state,
            SizeBytes: sizeBytes);
        return true;
    }

    private static string ResolveSourceDisplay(string? unitName, string? syslogId, string? comm, string? transport)
    {
        if (!string.IsNullOrWhiteSpace(unitName))
        {
            return unitName;
        }

        if (!string.IsNullOrWhiteSpace(syslogId))
        {
            return syslogId;
        }

        if (string.Equals(transport, "kernel", StringComparison.OrdinalIgnoreCase))
        {
            return "kernel";
        }

        if (!string.IsNullOrWhiteSpace(comm))
        {
            return comm;
        }

        return "system";
    }

    private static DateTimeOffset ParseRealtimeTimestamp(JsonElement root)
    {
        if (TryParseLong(root, "__REALTIME_TIMESTAMP") is { } usec && usec > 0)
        {
            try
            {
                return DateTimeOffset.FromUnixTimeMilliseconds(usec / 1000L);
            }
            catch (ArgumentOutOfRangeException)
            {
            }
        }

        return DateTimeOffset.UtcNow;
    }

    private static JournalLogLevel ParsePriority(JsonElement root)
    {
        if (TryParseInt(root, "PRIORITY") is { } prio && prio is >= 0 and <= 7)
        {
            return (JournalLogLevel)prio;
        }

        return JournalLogLevel.Info;
    }

    private static string ParseMessageValue(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop))
        {
            return string.Empty;
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString() ?? string.Empty;
        }

        if (prop.ValueKind == JsonValueKind.Array)
        {
            var bytes = new List<byte>();
            foreach (JsonElement item in prop.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Number && item.TryGetInt32(out int b) && b is >= 0 and <= 255)
                {
                    bytes.Add((byte)b);
                }
            }

            return bytes.Count == 0
                ? string.Empty
                : Encoding.UTF8.GetString(bytes.ToArray());
        }

        if (prop.ValueKind == JsonValueKind.Null || prop.ValueKind == JsonValueKind.Undefined)
        {
            return string.Empty;
        }

        return prop.GetRawText();
    }

    private static string? GetCleanString(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            string? val = prop.GetString()?.Trim();
            return string.IsNullOrEmpty(val) ? null : val;
        }

        return null;
    }

    private static int? TryParseInt(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out int num))
        {
            return num;
        }

        if (prop.ValueKind == JsonValueKind.String &&
            int.TryParse(prop.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
        {
            return parsed;
        }

        return null;
    }

    private static long? TryParseLong(JsonElement root, string propertyName)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt64(out long num))
        {
            return num;
        }

        if (prop.ValueKind == JsonValueKind.String &&
            long.TryParse(prop.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
        {
            return parsed;
        }

        return null;
    }

    private static DateTimeOffset? TryParseBootTimestamp(string raw)
    {
        if (DateTime.TryParseExact(
                raw.Trim(),
                "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal,
                out DateTime dt))
        {
            return new DateTimeOffset(dt).ToUniversalTime();
        }

        return null;
    }

    [GeneratedRegex(@"take\s+up\s+(?<num>\d+(?:\.\d+)?)\s*(?<unit>[KMGTP]?i?B?)", RegexOptions.IgnoreCase)]
    private static partial Regex JournalUsageRegex();

    [GeneratedRegex(@"\x1B\[[0-9;?]*[A-Za-z]")]
    private static partial Regex AnsiEscapeRegex();

    [GeneratedRegex(@"^(?<idx>-?\d+)\s+(?<id>[0-9a-fA-F]{16,40})\s*(?<rest>.*)$")]
    private static partial Regex BootLineRegex();

    [GeneratedRegex(@"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}")]
    private static partial Regex BootTimestampRegex();
}
