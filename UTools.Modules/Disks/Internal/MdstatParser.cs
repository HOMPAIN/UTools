using System.Globalization;
using System.Text.RegularExpressions;

namespace UTools.Modules.Disks.Internal;

internal static partial class MdstatParser
{
    [GeneratedRegex(@"^(md[A-Za-z0-9_-]+)\s*:\s*(.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex ArrayHeaderRegex();

    [GeneratedRegex(@"\A([A-Za-z0-9._-]+)\[(\d+)\](?:\(([A-Za-z,]+)\))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex MemberTokenRegex();

    [GeneratedRegex(@"(\d+)\s+blocks\b", RegexOptions.CultureInvariant)]
    private static partial Regex BlocksRegex();

    [GeneratedRegex(@"\[(\d+)/(\d+)\]", RegexOptions.CultureInvariant)]
    private static partial Regex DiskCountsRegex();

    [GeneratedRegex(@"\[([U_]+)\]", RegexOptions.CultureInvariant)]
    private static partial Regex HealthBitmapRegex();

    [GeneratedRegex(@"(recovery|resync|reshape|check)\s*=\s*(?:([0-9]+(?:\.[0-9]+)?)%|(DELAYED|PENDING))", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SyncProgressRegex();

    [GeneratedRegex(@"finish=([0-9]+(?:\.[0-9]+)?)min", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SyncEtaRegex();

    [GeneratedRegex(@"speed=([0-9]+(?:\.[0-9]+)?)K/sec", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SyncSpeedRegex();

    public static IReadOnlyList<RaidArrayDto> ParseProcMdstat(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<RaidArrayDto>();
        }

        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var arrays = new List<RaidArrayDto>();

        int idx = 0;
        while (idx < lines.Length)
        {
            Match headerMatch = ArrayHeaderRegex().Match(lines[idx].Trim());
            if (!headerMatch.Success)
            {
                idx++;
                continue;
            }

            string name = headerMatch.Groups[1].Value;
            string headerRest = headerMatch.Groups[2].Value;
            var blockLines = new List<string>();
            idx++;
            while (idx < lines.Length && !string.IsNullOrWhiteSpace(lines[idx]) && !ArrayHeaderRegex().IsMatch(lines[idx].Trim()))
            {
                string trimmed = lines[idx].Trim();
                if (!trimmed.StartsWith("unused devices", StringComparison.OrdinalIgnoreCase))
                {
                    blockLines.Add(trimmed);
                }

                idx++;
            }

            arrays.Add(ParseSingleArray(name, headerRest, blockLines));
        }

        return arrays;
    }

    public static RaidArrayDto MergeMdadmDetail(RaidArrayDto baseline, string? detailOutput)
    {
        if (string.IsNullOrWhiteSpace(detailOutput))
        {
            return baseline;
        }

        string? uuid = baseline.Uuid;
        long sizeBytes = baseline.SizeBytes;
        RaidArrayState state = baseline.State;
        int raidDevices = baseline.RaidDisksCount;
        int activeDevices = baseline.ActiveDisksCount;
        int failedDevices = 0;
        var parsedMembers = new List<RaidMemberDto>();
        bool inMemberTable = false;

        foreach (string rawLine in detailOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (inMemberTable)
            {
                // Example: "0       8       17        0      active sync   /dev/sdb1"
                // Or removed: "-       0        0        0      removed"
                string[] cols = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length >= 6 && cols[^1].StartsWith("/dev/", StringComparison.Ordinal))
                {
                    string devPath = cols[^1];
                    int.TryParse(cols[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out int slot);
                    string stateText = string.Join(' ', cols[4..^1]);
                    RaidMemberRole role = ParseMdadmMemberRole(stateText);
                    parsedMembers.Add(new RaidMemberDto(devPath, slot, role, stateText));
                }

                continue;
            }

            if (trimmed.StartsWith("Number", StringComparison.OrdinalIgnoreCase) &&
                trimmed.Contains("RaidDevice", StringComparison.OrdinalIgnoreCase))
            {
                inMemberTable = true;
                continue;
            }

            int colonIdx = trimmed.IndexOf(':');
            if (colonIdx <= 0)
            {
                continue;
            }

            string key = trimmed[..colonIdx].Trim();
            string val = trimmed[(colonIdx + 1)..].Trim();

            if (key.Equals("UUID", StringComparison.OrdinalIgnoreCase))
            {
                uuid = val;
            }
            else if (key.Equals("Array Size", StringComparison.OrdinalIgnoreCase))
            {
                // Example: "1047552 (1023.00 MiB 1072.69 MB)" -> value is in KiB
                string firstToken = val.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
                if (long.TryParse(firstToken, NumberStyles.Integer, CultureInfo.InvariantCulture, out long kib) && kib > 0)
                {
                    sizeBytes = kib * 1024L;
                }
            }
            else if (key.Equals("Raid Devices", StringComparison.OrdinalIgnoreCase) &&
                     int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int rd))
            {
                raidDevices = rd;
            }
            else if (key.Equals("Active Devices", StringComparison.OrdinalIgnoreCase) &&
                     int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ad))
            {
                activeDevices = ad;
            }
            else if (key.Equals("Failed Devices", StringComparison.OrdinalIgnoreCase) &&
                     int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int fd))
            {
                failedDevices = fd;
            }
            else if (key.Equals("State", StringComparison.OrdinalIgnoreCase))
            {
                state = ParseMdadmDetailState(val, baseline.State);
            }
        }

        int degraded = Math.Max(0, raidDevices - activeDevices);
        if (failedDevices > 0 && degraded == 0 && state == RaidArrayState.Clean)
        {
            state = RaidArrayState.Active;
        }

        return baseline with
        {
            Uuid = uuid,
            SizeBytes = sizeBytes,
            State = state,
            RaidDisksCount = raidDevices,
            ActiveDisksCount = activeDevices,
            DegradedCount = degraded,
            Members = parsedMembers.Count > 0 ? parsedMembers : baseline.Members
        };
    }

    public static string GetHumanLevelTitle(string level)
    {
        if (string.IsNullOrWhiteSpace(level))
        {
            return "RAID (Неизвестный уровень)";
        }

        return level.Trim().ToLowerInvariant() switch
        {
            "raid0" or "0" => "RAID 0 (Чередование — скорость, без избыточности)",
            "raid1" or "1" => "RAID 1 (Зеркалирование — отказоустойчивость)",
            "raid5" or "5" => "RAID 5 (Распределённая чётность — от 3 дисков)",
            "raid6" or "6" => "RAID 6 (Двойная чётность — от 4 дисков)",
            "raid10" or "10" => "RAID 10 (Зеркалирование + чередование)",
            "linear" => "Linear (Объединение без избыточности)",
            _ => level.ToUpperInvariant()
        };
    }

    private static RaidArrayDto ParseSingleArray(string name, string headerRest, List<string> blockLines)
    {
        string[] tokens = headerRest.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        bool isInactive = false;
        string level = "unknown";
        var members = new List<RaidMemberDto>();

        int i = 0;
        if (i < tokens.Length)
        {
            if (tokens[i].Equals("inactive", StringComparison.OrdinalIgnoreCase))
            {
                isInactive = true;
                i++;
            }
            else if (tokens[i].Equals("active", StringComparison.OrdinalIgnoreCase))
            {
                i++;
                while (i < tokens.Length && tokens[i].StartsWith('('))
                {
                    i++;
                }
            }
        }

        if (i < tokens.Length && !MemberTokenRegex().IsMatch(tokens[i]))
        {
            level = tokens[i].ToLowerInvariant();
            i++;
        }

        for (; i < tokens.Length; i++)
        {
            Match m = MemberTokenRegex().Match(tokens[i]);
            if (!m.Success)
            {
                continue;
            }

            string memberKname = m.Groups[1].Value;
            int.TryParse(m.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int slot);
            string flags = m.Groups[3].Success ? m.Groups[3].Value.ToUpperInvariant() : string.Empty;

            (RaidMemberRole role, string stateText) = ParseMdstatMemberFlags(flags);
            members.Add(new RaidMemberDto(
                DevicePath: memberKname.StartsWith('/') ? memberKname : "/dev/" + memberKname,
                SlotIndex: slot,
                Role: role,
                StateText: stateText));
        }

        members.Sort((a, b) => a.SlotIndex.CompareTo(b.SlotIndex));

        string blockJoined = string.Join('\n', blockLines);
        long sizeBytes = 0;
        Match blocksMatch = BlocksRegex().Match(blockJoined);
        if (blocksMatch.Success &&
            long.TryParse(blocksMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long blocks))
        {
            sizeBytes = blocks * 1024L;
        }

        int raidCount = members.Count(m => m.Role != RaidMemberRole.Spare);
        int activeCount = members.Count(m => m.Role is RaidMemberRole.InSync or RaidMemberRole.WriteMostly);

        Match countsMatch = DiskCountsRegex().Match(blockJoined);
        if (countsMatch.Success)
        {
            int.TryParse(countsMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out raidCount);
            int.TryParse(countsMatch.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out activeCount);
        }

        Match bitmapMatch = HealthBitmapRegex().Match(blockJoined);
        int degradedCount = Math.Max(0, raidCount - activeCount);
        if (degradedCount == 0 && bitmapMatch.Success)
        {
            degradedCount = bitmapMatch.Groups[1].Value.Count(c => c == '_');
        }

        string? syncAction = null;
        double? syncPct = null;
        long? syncSpeed = null;
        double? syncEta = null;

        Match syncMatch = SyncProgressRegex().Match(blockJoined);
        if (syncMatch.Success)
        {
            syncAction = syncMatch.Groups[1].Value.ToLowerInvariant();
            if (syncMatch.Groups[2].Success &&
                double.TryParse(syncMatch.Groups[2].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double pct))
            {
                syncPct = pct;
            }

            Match etaMatch = SyncEtaRegex().Match(blockJoined);
            if (etaMatch.Success &&
                double.TryParse(etaMatch.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double eta))
            {
                syncEta = eta;
            }

            Match speedMatch = SyncSpeedRegex().Match(blockJoined);
            if (speedMatch.Success &&
                double.TryParse(speedMatch.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double spd))
            {
                syncSpeed = (long)Math.Round(spd);
            }
        }

        RaidArrayState state;
        if (isInactive)
        {
            state = RaidArrayState.Inactive;
        }
        else if (syncAction is "recovery")
        {
            state = RaidArrayState.Recovering;
        }
        else if (syncAction is "resync")
        {
            state = RaidArrayState.Resyncing;
        }
        else if (syncAction is "reshape")
        {
            state = RaidArrayState.Reshaping;
        }
        else if (raidCount > 0 && activeCount == 0)
        {
            state = RaidArrayState.Faulty;
        }
        else if (degradedCount > 0)
        {
            state = RaidArrayState.Degraded;
        }
        else
        {
            state = RaidArrayState.Active;
        }

        return new RaidArrayDto(
            Name: name,
            DevicePath: "/dev/" + name,
            Level: level,
            HumanLevelTitle: GetHumanLevelTitle(level),
            State: state,
            SizeBytes: sizeBytes,
            RaidDisksCount: raidCount,
            ActiveDisksCount: activeCount,
            DegradedCount: degradedCount,
            SyncAction: syncAction,
            SyncProgressPercent: syncPct,
            SyncSpeedKbps: syncSpeed,
            SyncEtaMinutes: syncEta,
            Uuid: null,
            IsMounted: false,
            MountPoint: null,
            Members: members);
    }

    private static (RaidMemberRole Role, string StateText) ParseMdstatMemberFlags(string flags)
    {
        if (flags.Contains('F'))
        {
            return (RaidMemberRole.Faulty, "faulty");
        }

        if (flags.Contains('S'))
        {
            return (RaidMemberRole.Spare, "spare");
        }

        if (flags.Contains('W'))
        {
            return (RaidMemberRole.WriteMostly, "write-mostly");
        }

        return (RaidMemberRole.InSync, "active sync");
    }

    private static RaidMemberRole ParseMdadmMemberRole(string stateText)
    {
        string lower = stateText.ToLowerInvariant();
        if (lower.Contains("faulty", StringComparison.Ordinal))
        {
            return RaidMemberRole.Faulty;
        }

        if (lower.Contains("rebuilding", StringComparison.Ordinal) ||
            lower.Contains("recovering", StringComparison.Ordinal))
        {
            return RaidMemberRole.Rebuilding;
        }

        if (lower.Contains("spare", StringComparison.Ordinal))
        {
            return RaidMemberRole.Spare;
        }

        if (lower.Contains("writemostly", StringComparison.Ordinal) ||
            lower.Contains("write-mostly", StringComparison.Ordinal))
        {
            return RaidMemberRole.WriteMostly;
        }

        return RaidMemberRole.InSync;
    }

    private static RaidArrayState ParseMdadmDetailState(string stateVal, RaidArrayState fallback)
    {
        string lower = stateVal.ToLowerInvariant();
        if (lower.Contains("inactive", StringComparison.Ordinal))
        {
            return RaidArrayState.Inactive;
        }

        if (lower.Contains("recovering", StringComparison.Ordinal))
        {
            return RaidArrayState.Recovering;
        }

        if (lower.Contains("resyncing", StringComparison.Ordinal))
        {
            return RaidArrayState.Resyncing;
        }

        if (lower.Contains("reshaping", StringComparison.Ordinal))
        {
            return RaidArrayState.Reshaping;
        }

        if (lower.Contains("degraded", StringComparison.Ordinal))
        {
            return RaidArrayState.Degraded;
        }

        if (lower.Contains("clean", StringComparison.Ordinal))
        {
            return RaidArrayState.Clean;
        }

        if (lower.Contains("active", StringComparison.Ordinal))
        {
            return RaidArrayState.Active;
        }

        return fallback;
    }
}
