namespace UTools.Modules.Firewall.Internal;

internal sealed record ParsedDefaultUfwConfig(
    bool Ipv6Enabled,
    FirewallDefaultPolicy DefaultIncoming,
    FirewallDefaultPolicy DefaultOutgoing,
    FirewallDefaultPolicy DefaultRouted);

internal sealed record ParsedUfwConf(
    bool EnabledInConf,
    FirewallLoggingLevel LoggingLevel);

internal static class UfwConfigCodec
{
    public static ParsedDefaultUfwConfig ParseDefaultUfw(string? content)
    {
        bool ipv6 = true;
        FirewallDefaultPolicy incoming = FirewallDefaultPolicy.Deny;
        FirewallDefaultPolicy outgoing = FirewallDefaultPolicy.Allow;
        FirewallDefaultPolicy routed = FirewallDefaultPolicy.Disabled;

        if (string.IsNullOrWhiteSpace(content))
        {
            return new ParsedDefaultUfwConfig(ipv6, incoming, outgoing, routed);
        }

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string val = StripQuotes(line[(eq + 1)..].Trim());

            if (key.Equals("IPV6", StringComparison.OrdinalIgnoreCase))
            {
                ipv6 = val.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
                       val.Equals("true", StringComparison.OrdinalIgnoreCase);
            }
            else if (key.Equals("DEFAULT_INPUT_POLICY", StringComparison.OrdinalIgnoreCase))
            {
                incoming = ParsePolicyFromDefaultFile(val, incoming);
            }
            else if (key.Equals("DEFAULT_OUTPUT_POLICY", StringComparison.OrdinalIgnoreCase))
            {
                outgoing = ParsePolicyFromDefaultFile(val, outgoing);
            }
            else if (key.Equals("DEFAULT_FORWARD_POLICY", StringComparison.OrdinalIgnoreCase))
            {
                routed = ParsePolicyFromDefaultFile(val, routed);
            }
        }

        return new ParsedDefaultUfwConfig(ipv6, incoming, outgoing, routed);
    }

    public static string UpdateDefaultUfwIpv6(string? existingContent, bool ipv6Enabled)
    {
        string targetValue = ipv6Enabled ? "yes" : "no";
        if (string.IsNullOrEmpty(existingContent))
        {
            return $"IPV6={targetValue}\n";
        }

        bool endsWithNewline = existingContent.EndsWith('\n');
        string normalized = existingContent.Replace("\r\n", "\n", StringComparison.Ordinal);
        string[] lines = normalized.Split('\n');
        if (endsWithNewline && lines.Length > 0 && lines[^1].Length == 0)
        {
            lines = lines[..^1];
        }

        bool replaced = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string trimmed = lines[i].TrimStart();
            if (trimmed.StartsWith('#'))
            {
                continue;
            }

            int eq = trimmed.IndexOf('=');
            if (eq > 0 && trimmed[..eq].Trim().Equals("IPV6", StringComparison.OrdinalIgnoreCase))
            {
                lines[i] = $"IPV6={targetValue}";
                replaced = true;
                break;
            }
        }

        var output = new List<string>(lines);
        if (!replaced)
        {
            output.Add($"IPV6={targetValue}");
        }

        string joined = string.Join('\n', output);
        return endsWithNewline ? joined + "\n" : joined;
    }

    public static ParsedUfwConf ParseUfwConf(string? content)
    {
        bool enabled = false;
        FirewallLoggingLevel logging = FirewallLoggingLevel.Low;

        if (string.IsNullOrWhiteSpace(content))
        {
            return new ParsedUfwConf(enabled, logging);
        }

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string val = StripQuotes(line[(eq + 1)..].Trim());

            if (key.Equals("ENABLED", StringComparison.OrdinalIgnoreCase))
            {
                enabled = val.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
                          val.Equals("true", StringComparison.OrdinalIgnoreCase);
            }
            else if (key.Equals("LOGLEVEL", StringComparison.OrdinalIgnoreCase))
            {
                logging = ParseLoggingLevel(val, logging);
            }
        }

        return new ParsedUfwConf(enabled, logging);
    }

    public static FirewallDefaultPolicy ParsePolicyFromDefaultFile(string? value, FirewallDefaultPolicy fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        return value.Trim().ToUpperInvariant() switch
        {
            "ACCEPT" or "ALLOW" => FirewallDefaultPolicy.Allow,
            "DROP" or "DENY" => FirewallDefaultPolicy.Deny,
            "REJECT" => FirewallDefaultPolicy.Reject,
            "DISABLED" => FirewallDefaultPolicy.Disabled,
            _ => fallback
        };
    }

    public static FirewallLoggingLevel ParseLoggingLevel(string? value, FirewallLoggingLevel fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        return value.Trim().ToLowerInvariant() switch
        {
            "off" => FirewallLoggingLevel.Off,
            "low" => FirewallLoggingLevel.Low,
            "medium" => FirewallLoggingLevel.Medium,
            "high" => FirewallLoggingLevel.High,
            "full" => FirewallLoggingLevel.Full,
            _ => fallback
        };
    }

    private static string StripQuotes(string value)
    {
        if (value.Length >= 2 &&
            ((value.StartsWith('"') && value.EndsWith('"')) ||
             (value.StartsWith('\'') && value.EndsWith('\''))))
        {
            return value[1..^1];
        }

        return value;
    }
}
