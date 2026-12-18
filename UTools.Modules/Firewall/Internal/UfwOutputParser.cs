using System.Globalization;
using System.Text.RegularExpressions;

namespace UTools.Modules.Firewall.Internal;

internal sealed record ParsedUfwVerboseStatus(
    FirewallActiveState ActiveState,
    FirewallLoggingLevel LoggingLevel,
    FirewallDefaultPolicy DefaultIncoming,
    FirewallDefaultPolicy DefaultOutgoing,
    FirewallDefaultPolicy DefaultRouted,
    int RuleCount);

internal static partial class UfwOutputParser
{
    [GeneratedRegex(@"^\[\s*(?<index>\d+)\]\s+(?<rest>.+)$", RegexOptions.Compiled)]
    private static partial Regex NumberedRuleRegex();

    [GeneratedRegex(@"\s+(?<action>ALLOW|DENY|REJECT|LIMIT)\s+(?<dir>IN|OUT|FWD)\s+", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex ActionDirectionRegex();

    [GeneratedRegex(@"^(?<port>\d+(?::\d+|,\d+(?::\d+)?)*)(?:/(?<proto>tcp|udp))?$", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex PortSpecRegex();

    public static ParsedUfwVerboseStatus ParseVerboseStatus(string? stdOut, ParsedDefaultUfwConfig? fallbackDefaults = null, ParsedUfwConf? fallbackConf = null)
    {
        FirewallActiveState state = FirewallActiveState.Unknown;
        FirewallLoggingLevel logging = fallbackConf?.LoggingLevel ?? FirewallLoggingLevel.Low;
        FirewallDefaultPolicy incoming = fallbackDefaults?.DefaultIncoming ?? FirewallDefaultPolicy.Deny;
        FirewallDefaultPolicy outgoing = fallbackDefaults?.DefaultOutgoing ?? FirewallDefaultPolicy.Allow;
        FirewallDefaultPolicy routed = fallbackDefaults?.DefaultRouted ?? FirewallDefaultPolicy.Disabled;
        int ruleCount = 0;

        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return new ParsedUfwVerboseStatus(state, logging, incoming, outgoing, routed, ruleCount);
        }

        bool inRulesTable = false;
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (line.StartsWith("Status:", StringComparison.OrdinalIgnoreCase))
            {
                string val = line["Status:".Length..].Trim().ToLowerInvariant();
                if (val == "active")
                {
                    state = FirewallActiveState.Active;
                }
                else if (val == "inactive")
                {
                    state = FirewallActiveState.Inactive;
                }
                continue;
            }

            if (line.StartsWith("Logging:", StringComparison.OrdinalIgnoreCase))
            {
                string val = line["Logging:".Length..].Trim().ToLowerInvariant();
                if (val.StartsWith("off", StringComparison.Ordinal))
                {
                    logging = FirewallLoggingLevel.Off;
                }
                else
                {
                    int openParen = val.IndexOf('(');
                    int closeParen = val.IndexOf(')');
                    if (openParen >= 0 && closeParen > openParen)
                    {
                        string level = val[(openParen + 1)..closeParen].Trim();
                        logging = UfwConfigCodec.ParseLoggingLevel(level, logging);
                    }
                    else if (val.Contains("on", StringComparison.Ordinal))
                    {
                        logging = FirewallLoggingLevel.Low;
                    }
                }
                continue;
            }

            if (line.StartsWith("Default:", StringComparison.OrdinalIgnoreCase))
            {
                string val = line["Default:".Length..].Trim();
                foreach (string segment in val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (segment.Contains("(incoming)", StringComparison.OrdinalIgnoreCase))
                    {
                        string p = segment.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
                        incoming = UfwConfigCodec.ParsePolicyFromDefaultFile(p, incoming);
                    }
                    else if (segment.Contains("(outgoing)", StringComparison.OrdinalIgnoreCase))
                    {
                        string p = segment.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
                        outgoing = UfwConfigCodec.ParsePolicyFromDefaultFile(p, outgoing);
                    }
                    else if (segment.Contains("(routed)", StringComparison.OrdinalIgnoreCase))
                    {
                        string p = segment.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
                        routed = UfwConfigCodec.ParsePolicyFromDefaultFile(p, routed);
                    }
                }
                continue;
            }

            if (line.StartsWith("--", StringComparison.Ordinal))
            {
                inRulesTable = true;
                continue;
            }

            if (inRulesTable && !line.StartsWith("To ", StringComparison.OrdinalIgnoreCase))
            {
                ruleCount++;
            }
        }

        return new ParsedUfwVerboseStatus(state, logging, incoming, outgoing, routed, ruleCount);
    }

    public static IReadOnlyList<FirewallRuleInfo> ParseNumberedRules(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return [];
        }

        var rules = new List<FirewallRuleInfo>();
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || !trimmed.StartsWith('['))
            {
                continue;
            }

            Match match = NumberedRuleRegex().Match(trimmed);
            if (!match.Success)
            {
                continue;
            }

            if (!int.TryParse(match.Groups["index"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int index))
            {
                continue;
            }

            string rest = match.Groups["rest"].Value;
            Match actionMatch = ActionDirectionRegex().Match(rest);
            if (!actionMatch.Success)
            {
                continue;
            }

            string toPart = rest[..actionMatch.Index].Trim();
            string afterAction = rest[(actionMatch.Index + actionMatch.Length)..].Trim();

            FirewallRuleAction action = actionMatch.Groups["action"].Value.ToUpperInvariant() switch
            {
                "ALLOW" => FirewallRuleAction.Allow,
                "DENY" => FirewallRuleAction.Deny,
                "REJECT" => FirewallRuleAction.Reject,
                "LIMIT" => FirewallRuleAction.Limit,
                _ => FirewallRuleAction.Allow
            };

            FirewallDirection direction = actionMatch.Groups["dir"].Value.ToUpperInvariant() switch
            {
                "OUT" => FirewallDirection.Outgoing,
                "FWD" => FirewallDirection.Routed,
                _ => FirewallDirection.Incoming
            };

            string? comment = null;
            string fromRaw = afterAction;
            int commentMarker = afterAction.IndexOf(" # ", StringComparison.Ordinal);
            if (commentMarker < 0)
            {
                commentMarker = afterAction.IndexOf("\t#", StringComparison.Ordinal);
            }

            if (commentMarker >= 0)
            {
                fromRaw = afterAction[..commentMarker].Trim();
                comment = afterAction[(commentMarker + 2)..].TrimStart('#', ' ').Trim();
                if (comment.Length == 0)
                {
                    comment = null;
                }
            }

            bool isIpv6 = toPart.Contains("(v6)", StringComparison.OrdinalIgnoreCase) ||
                          fromRaw.Contains("(v6)", StringComparison.OrdinalIgnoreCase);

            string cleanFrom = StripTokens(fromRaw, out _);
            string cleanTo = StripInterfaceAndV6(toPart, out string? iface);

            if (cleanFrom.EndsWith("(out)", StringComparison.OrdinalIgnoreCase))
            {
                cleanFrom = cleanFrom[..^"(out)".Length].Trim();
            }

            if (cleanTo.EndsWith("(out)", StringComparison.OrdinalIgnoreCase))
            {
                cleanTo = cleanTo[..^"(out)".Length].Trim();
            }

            if (string.IsNullOrWhiteSpace(cleanFrom))
            {
                cleanFrom = isIpv6 ? "Anywhere (v6)" : "Anywhere";
            }

            string? sourceAddr = IsAnywhere(cleanFrom) ? null : cleanFrom;
            ParseToTarget(cleanTo, out string? portOrApp, out bool isAppProfile, out FirewallProtocol proto);

            string fromDisplay = isIpv6 && !cleanFrom.Contains("(v6)", StringComparison.OrdinalIgnoreCase) && IsAnywhere(cleanFrom)
                ? "Anywhere (v6)"
                : cleanFrom;

            string toDisplay = string.IsNullOrWhiteSpace(cleanTo) ? "Anywhere" : cleanTo;

            rules.Add(new FirewallRuleInfo(
                Index: index,
                IsIpv6: isIpv6,
                Action: action,
                Direction: direction,
                ToDisplay: toDisplay,
                PortOrApp: portOrApp,
                IsAppProfile: isAppProfile,
                Protocol: proto,
                InterfaceName: iface,
                FromDisplay: fromDisplay,
                SourceAddress: sourceAddr,
                Comment: comment,
                RawLine: trimmed,
                IsSessionCritical: false,
                SessionCriticalLabel: null));
        }

        return rules;
    }

    internal static void ParseToTarget(
        string cleanTo,
        out string? portOrApp,
        out bool isAppProfile,
        out FirewallProtocol protocol)
    {
        portOrApp = null;
        isAppProfile = false;
        protocol = FirewallProtocol.Any;

        if (string.IsNullOrWhiteSpace(cleanTo) || IsAnywhere(cleanTo))
        {
            return;
        }

        string candidate = cleanTo.Trim();

        // Check if UFW formatted "<dstIp> <port/proto>"
        int spaceIdx = candidate.LastIndexOf(' ');
        if (spaceIdx > 0)
        {
            string right = candidate[(spaceIdx + 1)..].Trim();
            Match rightMatch = PortSpecRegex().Match(right);
            if (rightMatch.Success)
            {
                portOrApp = rightMatch.Groups["port"].Value;
                protocol = ParseProto(rightMatch.Groups["proto"].Value);
                return;
            }
        }

        Match portMatch = PortSpecRegex().Match(candidate);
        if (portMatch.Success)
        {
            portOrApp = portMatch.Groups["port"].Value;
            protocol = ParseProto(portMatch.Groups["proto"].Value);
            return;
        }

        // Could be a destination IP/CIDR (no port) vs an application profile name.
        if (FirewallValidators.TryParseAddressOrCidr(candidate, out _, out _, out _))
        {
            return;
        }

        // Otherwise treat as UFW application profile name (e.g., OpenSSH, Nginx Full, CUPS).
        portOrApp = candidate;
        isAppProfile = true;
    }

    private static FirewallProtocol ParseProto(string? proto)
    {
        if (string.IsNullOrWhiteSpace(proto))
        {
            return FirewallProtocol.Any;
        }

        return proto.Trim().ToLowerInvariant() switch
        {
            "tcp" => FirewallProtocol.Tcp,
            "udp" => FirewallProtocol.Udp,
            _ => FirewallProtocol.Any
        };
    }

    private static bool IsAnywhere(string text)
    {
        return text.Equals("Anywhere", StringComparison.OrdinalIgnoreCase) ||
               text.Equals("Anywhere (v6)", StringComparison.OrdinalIgnoreCase);
    }

    private static string StripTokens(string raw, out bool hadV6)
    {
        string result = raw.Trim();
        hadV6 = result.Contains("(v6)", StringComparison.OrdinalIgnoreCase);
        if (hadV6)
        {
            result = result.Replace("(v6)", string.Empty, StringComparison.OrdinalIgnoreCase).Trim();
        }

        if (result.EndsWith("(log)", StringComparison.OrdinalIgnoreCase))
        {
            result = result[..^"(log)".Length].Trim();
        }
        else if (result.EndsWith("(log-all)", StringComparison.OrdinalIgnoreCase))
        {
            result = result[..^"(log-all)".Length].Trim();
        }

        return result;
    }

    private static string StripInterfaceAndV6(string raw, out string? interfaceName)
    {
        interfaceName = null;
        string s = StripTokens(raw, out _);

        int onIdx = s.LastIndexOf(" on ", StringComparison.OrdinalIgnoreCase);
        if (onIdx >= 0)
        {
            string potentialIface = s[(onIdx + 4)..].Trim();
            if (!potentialIface.Contains(' '))
            {
                interfaceName = potentialIface;
                s = s[..onIdx].Trim();
            }
        }
        else if (s.StartsWith("on ", StringComparison.OrdinalIgnoreCase))
        {
            string potentialIface = s[3..].Trim();
            if (!potentialIface.Contains(' '))
            {
                interfaceName = potentialIface;
                s = "Anywhere";
            }
        }

        return s;
    }
}
