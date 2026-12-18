using System.Globalization;

namespace UTools.Modules.Firewall.Internal;

internal static class UfwAppProfileParser
{
    public static IReadOnlyList<FirewallAppProfileInfo> ParseIniFile(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return [];
        }

        var profiles = new List<FirewallAppProfileInfo>();
        string? currentName = null;
        string? title = null;
        string? description = null;
        string? rawPorts = null;

        void Flush()
        {
            if (string.IsNullOrWhiteSpace(currentName))
            {
                return;
            }

            string portsText = rawPorts?.Trim() ?? string.Empty;
            profiles.Add(new FirewallAppProfileInfo(
                Name: currentName.Trim(),
                Title: string.IsNullOrWhiteSpace(title) ? currentName.Trim() : title.Trim(),
                Description: description?.Trim() ?? string.Empty,
                RawPorts: portsText,
                PortSpecs: ExpandPortSpecs(portsText),
                RuleState: FirewallAppRuleState.NotConfigured,
                MatchingRuleIndices: []));
        }

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']') && line.Length > 2)
            {
                Flush();
                currentName = line[1..^1].Trim();
                title = null;
                description = null;
                rawPorts = null;
                continue;
            }

            if (currentName is null)
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string val = line[(eq + 1)..].Trim();

            if (key.Equals("title", StringComparison.OrdinalIgnoreCase))
            {
                title = val;
            }
            else if (key.Equals("description", StringComparison.OrdinalIgnoreCase))
            {
                description = val;
            }
            else if (key.Equals("ports", StringComparison.OrdinalIgnoreCase))
            {
                rawPorts = val;
            }
        }

        Flush();
        return profiles;
    }

    public static IReadOnlyList<string> ExpandPortSpecs(string rawPorts)
    {
        if (string.IsNullOrWhiteSpace(rawPorts))
        {
            return [];
        }

        var specs = new List<string>();
        foreach (string group in rawPorts.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int slashIdx = group.IndexOf('/');
            string portsPart = slashIdx >= 0 ? group[..slashIdx].Trim() : group;
            string? protoSuffix = slashIdx >= 0 ? group[(slashIdx + 1)..].Trim().ToLowerInvariant() : null;

            foreach (string item in portsPart.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (string.IsNullOrWhiteSpace(item))
                {
                    continue;
                }

                specs.Add(protoSuffix is "tcp" or "udp" ? $"{item}/{protoSuffix}" : item);
            }
        }

        return specs;
    }

    public static bool ProfileMatchesPort(FirewallAppProfileInfo profile, FirewallProtocol protocol, int port)
    {
        foreach (string spec in profile.PortSpecs)
        {
            if (SpecMatchesPort(spec, protocol, port))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool SpecMatchesPort(string spec, FirewallProtocol protocol, int port)
    {
        int slashIdx = spec.IndexOf('/');
        string portPart = slashIdx >= 0 ? spec[..slashIdx].Trim() : spec.Trim();
        string? protoPart = slashIdx >= 0 ? spec[(slashIdx + 1)..].Trim().ToLowerInvariant() : null;

        if (protoPart == "tcp" && protocol == FirewallProtocol.Udp)
        {
            return false;
        }

        if (protoPart == "udp" && protocol == FirewallProtocol.Tcp)
        {
            return false;
        }

        foreach (string item in portPart.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int colonIdx = item.IndexOf(':');
            if (colonIdx > 0)
            {
                if (int.TryParse(item[..colonIdx], NumberStyles.Integer, CultureInfo.InvariantCulture, out int start) &&
                    int.TryParse(item[(colonIdx + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out int end) &&
                    port >= start && port <= end)
                {
                    return true;
                }
            }
            else if (int.TryParse(item, NumberStyles.Integer, CultureInfo.InvariantCulture, out int singlePort) &&
                     singlePort == port)
            {
                return true;
            }
        }

        return false;
    }
}
