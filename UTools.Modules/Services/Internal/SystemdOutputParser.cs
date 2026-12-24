using System.Globalization;
using System.Text.RegularExpressions;

namespace UTools.Modules.Services.Internal;

internal sealed record ParsedCgroupCpuStat(
    long? UsageUsec,
    long? UserUsec,
    long? SystemUsec,
    long? NrThrottled);

internal sealed record ParsedCgroupIoStat(
    long? ReadBytes,
    long? WriteBytes);

internal sealed record ParsedProcStat(
    int Pid,
    string Comm,
    int ParentPid,
    long UtimeTicks,
    long StimeTicks);

internal sealed record ParsedProcStatus(
    int? Uid,
    int? Threads,
    long? VmRssBytes);

internal sealed record ParsedListUnitRow(
    string UnitName,
    string LoadState,
    string ActiveState,
    string SubState,
    string Description);

internal sealed record ParsedAnalyzeTime(
    bool IsBootFinished,
    string SummaryLine,
    double? KernelSeconds,
    double? InitrdSeconds,
    double? UserspaceSeconds,
    double? TotalSeconds);

internal static partial class SystemdOutputParser
{
    private const ulong SystemdInfinity = ulong.MaxValue;

    [GeneratedRegex(@"pid=(?<pid>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex SsPidRegex();

    [GeneratedRegex(@"(?:^|\s)rbytes=(?<rb>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex IoReadBytesRegex();

    [GeneratedRegex(@"(?:^|\s)wbytes=(?<wb>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex IoWriteBytesRegex();

    [GeneratedRegex(@"(?<val>\d+(?:\.\d+)?)\s*(?<unit>h|min|ms|us|s)", RegexOptions.CultureInvariant)]
    private static partial Regex DurationTokenRegex();

    [GeneratedRegex(@"(?<num>\d+(?:\.\d+)?\s*(?:h|min|ms|us|s)(?:\s+\d+(?:\.\d+)?\s*(?:h|min|ms|us|s))*)\s*\((?<label>kernel|initrd|userspace)\)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex AnalyzeSegmentRegex();

    [GeneratedRegex(@"=\s*(?<total>\d+(?:\.\d+)?\s*(?:h|min|ms|us|s)(?:\s+\d+(?:\.\d+)?\s*(?:h|min|ms|us|s))*)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex AnalyzeTotalRegex();

    [GeneratedRegex(@"\A(?:\w{3}\s+)?(?<dt>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})(?:\s+(?<tz>[A-Za-z0-9_+-/:]+))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex SystemdTimestampRegex();

    [GeneratedRegex(@"\A(?<dur>(?:\d+(?:\.\d+)?(?:h|min|ms|us|s)\s*)+)\s+(?<unit>\S+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex BlameLineRegex();

    [GeneratedRegex(@"path=(?<path>[^;}\s]+)", RegexOptions.CultureInvariant)]
    private static partial Regex ExecStartPathRegex();

    [GeneratedRegex(@"argv\[\]=(?<argv>[^;}]+)", RegexOptions.CultureInvariant)]
    private static partial Regex ExecStartArgvRegex();

    [GeneratedRegex(@"OnCalendar=(?<cal>[^;\r\n}]+)", RegexOptions.CultureInvariant)]
    private static partial Regex TimerCalendarRegex();

    public static List<Dictionary<string, string>> ParseSystemctlShowBlocks(string? output)
    {
        var blocks = new List<Dictionary<string, string>>();
        if (string.IsNullOrWhiteSpace(output))
        {
            return blocks;
        }

        string normalized = output.Replace("\r\n", "\n", StringComparison.Ordinal);
        string[] rawBlocks = normalized.Split("\n\n", StringSplitOptions.RemoveEmptyEntries);

        foreach (string rawBlock in rawBlocks)
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string rawLine in rawBlock.Split('\n'))
            {
                string line = rawLine.TrimEnd();
                if (line.Length == 0)
                {
                    continue;
                }

                int eq = line.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                string key = line[..eq];
                string val = line[(eq + 1)..];
                dict[key] = val;
            }

            if (dict.Count > 0)
            {
                blocks.Add(dict);
            }
        }

        return blocks;
    }

    public static Dictionary<string, string> ParseListUnitFiles(string? output)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(output))
        {
            return result;
        }

        string normalized = output.Replace("\r\n", "\n", StringComparison.Ordinal);
        foreach (string rawLine in normalized.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                result[parts[0]] = parts[1];
            }
        }

        return result;
    }

    public static string? GetCleanString(IReadOnlyDictionary<string, string> props, string key)
    {
        if (!props.TryGetValue(key, out string? raw) || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed is "[not set]" or "n/a")
        {
            return null;
        }

        return trimmed;
    }

    public static IReadOnlyList<string> GetStringList(IReadOnlyDictionary<string, string> props, string key)
    {
        string? raw = GetCleanString(props, key);
        if (raw is null)
        {
            return [];
        }

        return raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    public static long? ParseNullableLong(IReadOnlyDictionary<string, string> props, string key)
    {
        string? raw = GetCleanString(props, key);
        if (raw is null || string.Equals(raw, "infinity", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!ulong.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong val))
        {
            return null;
        }

        if (val == SystemdInfinity || val > long.MaxValue)
        {
            return null;
        }

        return (long)val;
    }

    public static int? ParseNullableInt(IReadOnlyDictionary<string, string> props, string key)
    {
        long? val = ParseNullableLong(props, key);
        if (val is null || val.Value > int.MaxValue || val.Value < int.MinValue)
        {
            return null;
        }

        return (int)val.Value;
    }

    public static bool ParseBool(IReadOnlyDictionary<string, string> props, string key)
    {
        string? raw = GetCleanString(props, key);
        return string.Equals(raw, "yes", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase) ||
               raw == "1";
    }

    public static string? ExtractExecStartSummary(string? rawExecStart)
    {
        if (string.IsNullOrWhiteSpace(rawExecStart) || rawExecStart.Trim() == "[not set]")
        {
            return null;
        }

        Match argvMatch = ExecStartArgvRegex().Match(rawExecStart);
        if (argvMatch.Success)
        {
            return argvMatch.Groups["argv"].Value.Trim();
        }

        Match pathMatch = ExecStartPathRegex().Match(rawExecStart);
        if (pathMatch.Success)
        {
            return pathMatch.Groups["path"].Value.Trim();
        }

        return rawExecStart.Trim();
    }

    public static string? ExtractTimerScheduleSummary(IReadOnlyDictionary<string, string> props)
    {
        string? cal = GetCleanString(props, "TimersCalendar");
        if (cal is not null)
        {
            Match m = TimerCalendarRegex().Match(cal);
            if (m.Success)
            {
                return m.Groups["cal"].Value.Trim();
            }

            return cal;
        }

        string? mono = GetCleanString(props, "TimersMonotonic");
        if (mono is not null)
        {
            return mono.Trim('{', '}', ' ');
        }

        return null;
    }

    public static ServiceActiveCategory ParseActiveCategory(string? activeState, string? subState)
    {
        string active = activeState?.Trim().ToLowerInvariant() ?? string.Empty;
        string sub = subState?.Trim().ToLowerInvariant() ?? string.Empty;

        return active switch
        {
            "active" => sub == "exited" ? ServiceActiveCategory.ActiveExited : ServiceActiveCategory.ActiveRunning,
            "reloading" or "activating" or "deactivating" => ServiceActiveCategory.ReloadingOrTransitioning,
            "failed" => ServiceActiveCategory.Failed,
            "inactive" => ServiceActiveCategory.Inactive,
            _ => ServiceActiveCategory.Unknown
        };
    }

    public static ServiceEnablementCategory ParseEnablementCategory(string? unitFileState)
    {
        string state = unitFileState?.Trim().ToLowerInvariant() ?? string.Empty;
        return state switch
        {
            "enabled" or "enabled-runtime" or "alias" => ServiceEnablementCategory.Enabled,
            "disabled" => ServiceEnablementCategory.Disabled,
            "static" => ServiceEnablementCategory.Static,
            "masked" or "masked-runtime" => ServiceEnablementCategory.Masked,
            "indirect" => ServiceEnablementCategory.Indirect,
            "generated" or "transient" => ServiceEnablementCategory.Generated,
            _ => ServiceEnablementCategory.Other
        };
    }

    public static DateTimeOffset? ParseSystemdTimestampUtc(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string trimmed = text.Trim();
        if (trimmed is "n/a" or "[not set]" or "-")
        {
            return null;
        }

        Match m = SystemdTimestampRegex().Match(trimmed);
        if (!m.Success)
        {
            return null;
        }

        if (!DateTime.TryParseExact(
                m.Groups["dt"].Value,
                "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out DateTime parsed))
        {
            return null;
        }

        string tz = m.Groups["tz"].Value;
        if (string.Equals(tz, "UTC", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(tz, "GMT", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(tz, "Z", StringComparison.OrdinalIgnoreCase))
        {
            return new DateTimeOffset(DateTime.SpecifyKind(parsed, DateTimeKind.Utc));
        }

        if (tz.Length == 5 && (tz[0] == '+' || tz[0] == '-') &&
            int.TryParse(tz.Substring(1, 2), NumberStyles.Integer, CultureInfo.InvariantCulture, out int hh) &&
            int.TryParse(tz.Substring(3, 2), NumberStyles.Integer, CultureInfo.InvariantCulture, out int mm))
        {
            int sign = tz[0] == '-' ? -1 : 1;
            var offset = new TimeSpan(sign * hh, sign * mm, 0);
            return new DateTimeOffset(parsed, offset).ToUniversalTime();
        }

        return new DateTimeOffset(DateTime.SpecifyKind(parsed, DateTimeKind.Local)).ToUniversalTime();
    }

    public static ParsedCgroupCpuStat ParseCgroupCpuStat(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new ParsedCgroupCpuStat(null, null, null, null);
        }

        long? usage = null, user = null, system = null, throttled = null;
        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string[] parts = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long val))
            {
                continue;
            }

            switch (parts[0])
            {
                case "usage_usec": usage = val; break;
                case "user_usec": user = val; break;
                case "system_usec": system = val; break;
                case "nr_throttled": throttled = val; break;
            }
        }

        return new ParsedCgroupCpuStat(usage, user, system, throttled);
    }

    public static long? ParseCgroupMemoryEventsOomKill(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string[] parts = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 &&
                parts[0] == "oom_kill" &&
                long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long val))
            {
                return val;
            }
        }

        return null;
    }

    public static ParsedCgroupIoStat ParseCgroupIoStat(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new ParsedCgroupIoStat(null, null);
        }

        long readTotal = 0;
        long writeTotal = 0;
        bool sawAny = false;

        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            Match rb = IoReadBytesRegex().Match(rawLine);
            if (rb.Success && long.TryParse(rb.Groups["rb"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long rVal))
            {
                readTotal += rVal;
                sawAny = true;
            }

            Match wb = IoWriteBytesRegex().Match(rawLine);
            if (wb.Success && long.TryParse(wb.Groups["wb"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long wVal))
            {
                writeTotal += wVal;
                sawAny = true;
            }
        }

        return sawAny
            ? new ParsedCgroupIoStat(readTotal, writeTotal)
            : new ParsedCgroupIoStat(null, null);
    }

    public static long? ParseCgroupMaxLong(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string trimmed = text.Trim();
        if (string.Equals(trimmed, "max", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long val)
            ? val
            : null;
    }

    public static ParsedProcStat? ParseProcStat(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int openParen = text.IndexOf('(');
        int closeParen = text.LastIndexOf(')');
        if (openParen <= 0 || closeParen <= openParen)
        {
            return null;
        }

        if (!int.TryParse(text[..openParen].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
        {
            return null;
        }

        string comm = text[(openParen + 1)..closeParen];
        string rest = text[(closeParen + 1)..].Trim();
        string[] fields = rest.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        // After ')': 0=state, 1=ppid, ..., 11=utime, 12=stime
        if (fields.Length < 13)
        {
            return null;
        }

        _ = int.TryParse(fields[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int ppid);
        _ = long.TryParse(fields[11], NumberStyles.Integer, CultureInfo.InvariantCulture, out long utime);
        _ = long.TryParse(fields[12], NumberStyles.Integer, CultureInfo.InvariantCulture, out long stime);

        return new ParsedProcStat(pid, comm, ppid, utime, stime);
    }

    public static ParsedProcStatus ParseProcStatus(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new ParsedProcStatus(null, null, null);
        }

        int? uid = null;
        int? threads = null;
        long? rssBytes = null;

        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (rawLine.StartsWith("Uid:", StringComparison.Ordinal))
            {
                string[] parts = rawLine[4..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 1 && int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedUid))
                {
                    uid = parsedUid;
                }
            }
            else if (rawLine.StartsWith("Threads:", StringComparison.Ordinal))
            {
                string val = rawLine[8..].Trim();
                if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedThreads))
                {
                    threads = parsedThreads;
                }
            }
            else if (rawLine.StartsWith("VmRSS:", StringComparison.Ordinal))
            {
                string[] parts = rawLine[6..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 1 && long.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out long kb))
                {
                    rssBytes = kb * 1024L;
                }
            }
        }

        return new ParsedProcStatus(uid, threads, rssBytes);
    }

    public static long? ParseProcStatmRssBytes(string? text, int pageSize = 4096)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string[] parts = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long residentPages))
        {
            return residentPages * pageSize;
        }

        return null;
    }

    public static long ParseMemTotalBytes(string? meminfoText)
    {
        if (string.IsNullOrWhiteSpace(meminfoText))
        {
            return 0;
        }

        foreach (string rawLine in meminfoText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (rawLine.StartsWith("MemTotal:", StringComparison.Ordinal))
            {
                string[] parts = rawLine[9..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 1 && long.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out long kb))
                {
                    return kb * 1024L;
                }
            }
        }

        return 0;
    }

    public static double ParseUptimeSeconds(string? uptimeText)
    {
        if (string.IsNullOrWhiteSpace(uptimeText))
        {
            return 0;
        }

        string[] parts = uptimeText.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 1 && double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double sec))
        {
            return sec;
        }

        return 0;
    }

    public static Dictionary<int, List<string>> ParseSsListeningEndpointsByPid(string? ssOutput)
    {
        var byPid = new Dictionary<int, List<string>>();
        if (string.IsNullOrWhiteSpace(ssOutput))
        {
            return byPid;
        }

        foreach (string rawLine in ssOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("Netid", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 7)
            {
                continue;
            }

            string proto = cols[0].ToUpperInvariant();
            if (proto is not ("TCP" or "UDP"))
            {
                continue;
            }

            string localAddr = cols[4];
            string endpoint = $"{proto} {localAddr}";
            string usersCol = string.Join(' ', cols[6..]);

            foreach (Match m in SsPidRegex().Matches(usersCol))
            {
                if (!int.TryParse(m.Groups["pid"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
                {
                    continue;
                }

                if (!byPid.TryGetValue(pid, out List<string>? list))
                {
                    list = [];
                    byPid[pid] = list;
                }

                if (!list.Contains(endpoint, StringComparer.Ordinal))
                {
                    list.Add(endpoint);
                }
            }
        }

        return byPid;
    }

    public static ParsedAnalyzeTime ParseSystemdAnalyzeTime(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new ParsedAnalyzeTime(false, "Данные анализа загрузки недоступны.", null, null, null, null);
        }

        string firstLine = text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault() ?? string.Empty;

        if (firstLine.Contains("not yet finished", StringComparison.OrdinalIgnoreCase))
        {
            return new ParsedAnalyzeTime(false, firstLine, null, null, null, null);
        }

        double? kernel = null, initrd = null, userspace = null, total = null;
        foreach (Match seg in AnalyzeSegmentRegex().Matches(firstLine))
        {
            double sec = ParseDurationSeconds(seg.Groups["num"].Value);
            switch (seg.Groups["label"].Value.ToLowerInvariant())
            {
                case "kernel": kernel = sec; break;
                case "initrd": initrd = sec; break;
                case "userspace": userspace = sec; break;
            }
        }

        Match totalMatch = AnalyzeTotalRegex().Match(firstLine);
        if (totalMatch.Success)
        {
            total = ParseDurationSeconds(totalMatch.Groups["total"].Value);
        }

        return new ParsedAnalyzeTime(true, firstLine, kernel, initrd, userspace, total);
    }

    public static List<ParsedListUnitRow> ParseListUnitsPlain(string? output)
    {
        var rows = new List<ParsedListUnitRow>();
        if (string.IsNullOrWhiteSpace(output))
        {
            return rows;
        }

        string normalized = output.Replace("\r\n", "\n", StringComparison.Ordinal);
        foreach (string rawLine in normalized.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (line.StartsWith('●') || line.StartsWith('*'))
            {
                line = line[1..].TrimStart();
            }

            int pos = 0;
            string[] tokens = new string[4];
            bool ok = true;
            for (int t = 0; t < 4; t++)
            {
                while (pos < line.Length && char.IsWhiteSpace(line[pos])) pos++;
                int start = pos;
                while (pos < line.Length && !char.IsWhiteSpace(line[pos])) pos++;
                if (pos <= start)
                {
                    ok = false;
                    break;
                }

                tokens[t] = line[start..pos];
            }

            if (!ok || !tokens[0].Contains('.'))
            {
                continue;
            }

            string desc = pos < line.Length ? line[pos..].Trim() : string.Empty;
            if (desc.Length == 0)
            {
                desc = tokens[0];
            }

            rows.Add(new ParsedListUnitRow(tokens[0], tokens[1], tokens[2], tokens[3], desc));
        }

        return rows;
    }

    public static List<(string UnitName, double DurationSeconds)> ParseSystemdAnalyzeBlame(string? text)
    {
        var entries = new List<(string UnitName, double DurationSeconds)>();
        if (string.IsNullOrWhiteSpace(text))
        {
            return entries;
        }

        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int sep = line.LastIndexOfAny([' ', '\t']);
            if (sep <= 0 || sep >= line.Length - 1)
            {
                continue;
            }

            string durText = line[..sep].Trim();
            string unit = line[(sep + 1)..].Trim();
            if (!unit.Contains('.'))
            {
                continue;
            }

            double sec = ParseDurationSeconds(durText);
            if (sec <= 0 && !durText.Contains('0'))
            {
                continue;
            }

            entries.Add((unit, sec));
        }

        return entries;
    }

    public static double ParseDurationSeconds(string text)
    {
        double total = 0;
        foreach (Match m in DurationTokenRegex().Matches(text))
        {
            if (!double.TryParse(m.Groups["val"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double val))
            {
                continue;
            }

            total += m.Groups["unit"].Value switch
            {
                "h" => val * 3600.0,
                "min" => val * 60.0,
                "s" => val,
                "ms" => val / 1000.0,
                "us" => val / 1_000_000.0,
                _ => 0.0
            };
        }

        return Math.Round(total, 4);
    }
}
