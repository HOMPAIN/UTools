using System.Globalization;
using System.Text.RegularExpressions;

namespace UTools.Modules.SystemSettings.Internal;

internal sealed record ParsedTimedatectlShow(
    string Timezone,
    bool CanNtp,
    bool NtpEnabled,
    bool NtpSynchronized);

internal sealed record ParsedMemInfo(
    long MemTotalBytes,
    long MemAvailableBytes,
    long SwapTotalBytes,
    long SwapFreeBytes);

internal sealed record ParsedScheduledShutdown(
    bool HasScheduled,
    string? Mode,
    DateTimeOffset? TimeUtc);

internal static partial class SystemSettingsOutputParser
{
    public static Dictionary<string, string> ParseKeyValueLines(string? output)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(output))
        {
            return dict;
        }

        foreach (string rawLine in output.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            int eq = rawLine.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = rawLine[..eq].Trim();
            string val = rawLine[(eq + 1)..].Trim();
            dict[key] = val;
        }

        return dict;
    }

    public static ParsedTimedatectlShow ParseTimedatectlShow(string? output)
    {
        Dictionary<string, string> kv = ParseKeyValueLines(output);
        string tz = kv.TryGetValue("Timezone", out string? t) && !string.IsNullOrWhiteSpace(t) ? t : "UTC";
        bool canNtp = kv.TryGetValue("CanNTP", out string? c) && c.Equals("yes", StringComparison.OrdinalIgnoreCase);
        bool ntp = kv.TryGetValue("NTP", out string? n) && n.Equals("yes", StringComparison.OrdinalIgnoreCase);
        bool synced = kv.TryGetValue("NTPSynchronized", out string? s) && s.Equals("yes", StringComparison.OrdinalIgnoreCase);
        return new ParsedTimedatectlShow(tz, canNtp, ntp, synced);
    }

    public static IReadOnlyList<string> ParseZoneTabTimezones(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<string>();
        }

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] cols = line.Split('\t', StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 3)
            {
                continue;
            }

            string candidate = cols[2].Trim();
            if (SystemSettingsValidators.ValidateTimezone(candidate).Succeeded && seen.Add(candidate))
            {
                result.Add(candidate);
            }
        }

        if (result.Count > 0 && seen.Add("UTC"))
        {
            result.Add("UTC");
        }

        result.Sort(StringComparer.Ordinal);
        return result;
    }

    public static ParsedMemInfo ParseMemInfo(string? content)
    {
        long memTotal = 0;
        long memAvail = 0;
        long swapTotal = 0;
        long swapFree = 0;

        if (!string.IsNullOrWhiteSpace(content))
        {
            foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                int colon = rawLine.IndexOf(':');
                if (colon <= 0)
                {
                    continue;
                }

                string key = rawLine[..colon].Trim();
                string rest = rawLine[(colon + 1)..].Trim();
                string numToken = rest.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
                if (!long.TryParse(numToken, NumberStyles.Integer, CultureInfo.InvariantCulture, out long kb))
                {
                    continue;
                }

                long bytes = kb * 1024L;
                switch (key)
                {
                    case "MemTotal":
                        memTotal = bytes;
                        break;
                    case "MemAvailable":
                        memAvail = bytes;
                        break;
                    case "SwapTotal":
                        swapTotal = bytes;
                        break;
                    case "SwapFree":
                        swapFree = bytes;
                        break;
                }
            }
        }

        return new ParsedMemInfo(memTotal, memAvail, swapTotal, swapFree);
    }

    public static IReadOnlyList<ActiveSwapEntryDto> ParseProcSwaps(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<ActiveSwapEntryDto>();
        }

        var result = new List<ActiveSwapEntryDto>();
        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0)
            {
                continue;
            }

            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 5)
            {
                continue;
            }

            string path = tokens[0];
            string type = tokens[1];
            _ = long.TryParse(tokens[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long sizeKb);
            _ = long.TryParse(tokens[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out long usedKb);
            _ = int.TryParse(tokens[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out int priority);

            result.Add(new ActiveSwapEntryDto(
                Path: path,
                Type: type,
                SizeBytes: sizeKb * 1024L,
                UsedBytes: usedKb * 1024L,
                Priority: priority,
                IsManagedByUTools: SystemSettingsConfigCodec.IsManagedSwapPath(path)));
        }

        return result;
    }

    public static IReadOnlyList<SwapTargetDiskDto> ParseEligibleSwapDisks(string? dfOutput)
    {
        if (string.IsNullOrWhiteSpace(dfOutput))
        {
            return Array.Empty<SwapTargetDiskDto>();
        }

        var excludedFs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2",
            "devpts", "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore",
            "efivarfs", "configfs", "fusectl", "vfat", "msdos", "iso9660", "cifs", "nfs", "nfs4", "sshfs", "zram"
        };

        var result = new List<SwapTargetDiskDto>();
        var seenMounts = new HashSet<string>(StringComparer.Ordinal);
        string[] lines = dfOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0)
            {
                continue;
            }

            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 7)
            {
                continue;
            }

            string source = tokens[0];
            string fs = tokens[1];
            string mountPoint = string.Join(' ', tokens[6..]);

            if (excludedFs.Contains(fs) || !source.StartsWith('/'))
            {
                continue;
            }

            if (mountPoint.StartsWith("/boot", StringComparison.Ordinal) ||
                mountPoint.StartsWith("/snap", StringComparison.Ordinal) ||
                mountPoint.StartsWith("/proc", StringComparison.Ordinal) ||
                mountPoint.StartsWith("/sys", StringComparison.Ordinal) ||
                mountPoint.StartsWith("/dev", StringComparison.Ordinal) ||
                mountPoint.StartsWith("/run", StringComparison.Ordinal))
            {
                continue;
            }

            if (!long.TryParse(tokens[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long totalBytes) ||
                !long.TryParse(tokens[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out long availBytes))
            {
                continue;
            }

            if (totalBytes <= 0 || !seenMounts.Add(mountPoint))
            {
                continue;
            }

            result.Add(new SwapTargetDiskDto(mountPoint, source, fs, totalBytes, availBytes));
        }

        return result
            .OrderBy(d => d.MountPoint == "/" ? 0 : 1)
            .ThenBy(d => d.MountPoint, StringComparer.Ordinal)
            .ToList();
    }

    public static long ParseProcUptimeSeconds(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return 0;
        }

        string first = content.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "0";
        if (double.TryParse(first, NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds) && seconds >= 0)
        {
            return (long)Math.Floor(seconds);
        }

        return 0;
    }

    public static ParsedScheduledShutdown ParseScheduledShutdown(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new ParsedScheduledShutdown(false, null, null);
        }

        Dictionary<string, string> kv = ParseKeyValueLines(content);
        string? mode = kv.TryGetValue("MODE", out string? m) && !string.IsNullOrWhiteSpace(m) ? m : null;
        DateTimeOffset? timeUtc = null;
        if (kv.TryGetValue("USEC", out string? usecStr) &&
            long.TryParse(usecStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out long usec) &&
            usec > 0)
        {
            timeUtc = DateTimeOffset.FromUnixTimeMilliseconds(usec / 1000L);
        }

        return new ParsedScheduledShutdown(mode is not null || timeUtc is not null, mode, timeUtc);
    }

    public static int CountAuthorizedKeys(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return 0;
        }

        int count = 0;
        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (trimmed.Contains("ssh-", StringComparison.Ordinal) ||
                trimmed.Contains("ecdsa-sha2-", StringComparison.Ordinal) ||
                trimmed.Contains("sk-ssh-", StringComparison.Ordinal) ||
                trimmed.Contains("sk-ecdsa-", StringComparison.Ordinal))
            {
                count++;
            }
        }

        return count;
    }

    public static IReadOnlyList<string> ParseLocalIpv4Addresses(string? ipOutput)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(ipOutput))
        {
            return result;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string rawLine in ipOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            Match m = InetIpv4Regex().Match(rawLine);
            if (!m.Success)
            {
                continue;
            }

            string ip = m.Groups["ip"].Value;
            if (ip.StartsWith("127.", StringComparison.Ordinal))
            {
                continue;
            }

            if (seen.Add(ip))
            {
                result.Add(ip);
            }
        }

        return result;
    }

    [GeneratedRegex(@"\binet\s+(?<ip>\d{1,3}(?:\.\d{1,3}){3})/\d+")]
    private static partial Regex InetIpv4Regex();
}
