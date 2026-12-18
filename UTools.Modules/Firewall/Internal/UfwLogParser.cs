using System.Globalization;
using System.Text.RegularExpressions;

namespace UTools.Modules.Firewall.Internal;

internal static partial class UfwLogParser
{
    [GeneratedRegex(@"^\[UFW\s+(?<kind>[A-Z ]+?)\]", RegexOptions.Compiled)]
    private static partial Regex UfwTagRegex();

    [GeneratedRegex(@"(?<=^|\s)(?<key>[A-Z]+)=(?<val>\S*)", RegexOptions.Compiled)]
    private static partial Regex KvFieldRegex();

    [GeneratedRegex(@"^(?<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+", RegexOptions.Compiled)]
    private static partial Regex IsoTimestampRegex();

    [GeneratedRegex(@"^(?<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+", RegexOptions.Compiled)]
    private static partial Regex SyslogTimestampRegex();

    public static FirewallLogReportInfo ParseLogs(
        string? rawText,
        FirewallLoggingLevel currentLevel,
        string logSource,
        int maxEntries)
    {
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return new FirewallLogReportInfo(currentLevel, logSource, [], [], []);
        }

        var entries = new List<FirewallLogEntryInfo>();
        foreach (string rawLine in rawText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (!line.Contains("[UFW ", StringComparison.Ordinal))
            {
                continue;
            }

            if (TryParseLine(line, out FirewallLogEntryInfo? entry) && entry is not null)
            {
                entries.Add(entry);
            }
        }

        // Show newest events first.
        entries.Reverse();

        if (maxEntries > 0 && entries.Count > maxEntries)
        {
            entries = entries.Take(maxEntries).ToList();
        }

        List<FirewallBlockedIpSummary> topIps = entries
            .Where(e => e.EventKind is FirewallLogEventKind.Block or FirewallLogEventKind.LimitBlock &&
                        !string.IsNullOrWhiteSpace(e.SourceIp))
            .GroupBy(e => e.SourceIp, StringComparer.OrdinalIgnoreCase)
            .Select(g => new FirewallBlockedIpSummary(g.Key, g.Count()))
            .OrderByDescending(x => x.Count)
            .ThenBy(x => x.SourceIp, StringComparer.Ordinal)
            .Take(5)
            .ToList();

        List<FirewallTargetedPortSummary> topPorts = entries
            .Where(e => e.EventKind is FirewallLogEventKind.Block or FirewallLogEventKind.LimitBlock &&
                        e.DestinationPort.HasValue)
            .GroupBy(e => (Port: e.DestinationPort!.Value, Proto: e.Protocol))
            .Select(g => new FirewallTargetedPortSummary(g.Key.Port, g.Key.Proto, g.Count()))
            .OrderByDescending(x => x.Count)
            .ThenBy(x => x.Port)
            .Take(5)
            .ToList();

        return new FirewallLogReportInfo(currentLevel, logSource, entries, topIps, topPorts);
    }

    private static bool TryParseLine(string line, out FirewallLogEntryInfo? entry)
    {
        entry = null;

        int ufwIdx = line.IndexOf("[UFW ", StringComparison.Ordinal);
        if (ufwIdx < 0)
        {
            return false;
        }

        string prefix = line[..ufwIdx].Trim();
        string suffix = line[ufwIdx..];

        Match tagMatch = UfwTagRegex().Match(suffix);
        if (!tagMatch.Success)
        {
            return false;
        }

        string kindText = tagMatch.Groups["kind"].Value.Trim().ToUpperInvariant();
        FirewallLogEventKind kind = kindText switch
        {
            "BLOCK" => FirewallLogEventKind.Block,
            "ALLOW" => FirewallLogEventKind.Allow,
            "AUDIT" => FirewallLogEventKind.Audit,
            "LIMIT BLOCK" => FirewallLogEventKind.LimitBlock,
            _ => FirewallLogEventKind.Other
        };

        DateTimeOffset? parsedTs = null;
        string rawTs = string.Empty;

        Match isoMatch = IsoTimestampRegex().Match(prefix);
        if (isoMatch.Success)
        {
            rawTs = isoMatch.Groups["ts"].Value;
            if (DateTimeOffset.TryParse(rawTs, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out DateTimeOffset dto))
            {
                parsedTs = dto;
            }
        }
        else
        {
            Match syslogMatch = SyslogTimestampRegex().Match(prefix);
            if (syslogMatch.Success)
            {
                rawTs = syslogMatch.Groups["ts"].Value;
                if (DateTimeOffset.TryParseExact(
                        rawTs,
                        ["MMM d HH:mm:ss", "MMM  d HH:mm:ss"],
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeLocal,
                        out DateTimeOffset dto))
                {
                    parsedTs = dto;
                }
            }
        }

        string kvPart = suffix[tagMatch.Length..].Trim();
        string? inIface = null;
        string? outIface = null;
        string srcIp = string.Empty;
        string dstIp = string.Empty;
        string proto = string.Empty;
        int? spt = null;
        int? dpt = null;

        foreach (Match m in KvFieldRegex().Matches(kvPart))
        {
            string k = m.Groups["key"].Value;
            string v = m.Groups["val"].Value;

            switch (k)
            {
                case "IN":
                    if (!string.IsNullOrEmpty(v)) inIface = v;
                    break;
                case "OUT":
                    if (!string.IsNullOrEmpty(v)) outIface = v;
                    break;
                case "SRC":
                    srcIp = v;
                    break;
                case "DST":
                    dstIp = v;
                    break;
                case "PROTO":
                    proto = v;
                    break;
                case "SPT":
                    if (int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedSpt))
                    {
                        spt = parsedSpt;
                    }
                    break;
                case "DPT":
                    if (int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedDpt))
                    {
                        dpt = parsedDpt;
                    }
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(srcIp) && string.IsNullOrWhiteSpace(dstIp))
        {
            return false;
        }

        entry = new FirewallLogEntryInfo(
            Timestamp: parsedTs,
            RawTimestamp: rawTs,
            EventKind: kind,
            InInterface: inIface,
            OutInterface: outIface,
            SourceIp: srcIp,
            DestinationIp: dstIp,
            Protocol: proto,
            SourcePort: spt,
            DestinationPort: dpt);
        return true;
    }
}
