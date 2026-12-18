using System.Text;

namespace UTools.Modules.Firewall.Internal;

internal static class UfwUserRulesCodec
{
    private const string TuplePrefix = "### tuple ### ";
    private const string RulesStartMarker = "### RULES ###";
    private const string RulesEndMarker = "### END RULES ###";

    public static IReadOnlyList<FirewallRuleInfo> ParseUserRulesFiles(
        string? ipv4RulesContent,
        string? ipv6RulesContent,
        bool ipv6Enabled = true)
    {
        var result = new List<FirewallRuleInfo>();
        int nextIndex = 1;

        if (!string.IsNullOrWhiteSpace(ipv4RulesContent))
        {
            foreach (FirewallRuleInfo r in ParseSingleFile(ipv4RulesContent, isIpv6: false, ref nextIndex))
            {
                result.Add(r);
            }
        }

        if (ipv6Enabled && !string.IsNullOrWhiteSpace(ipv6RulesContent))
        {
            foreach (FirewallRuleInfo r in ParseSingleFile(ipv6RulesContent, isIpv6: true, ref nextIndex))
            {
                result.Add(r);
            }
        }

        return result;
    }

    public static int CountTupleRules(string? rulesContent)
    {
        if (string.IsNullOrWhiteSpace(rulesContent))
        {
            return 0;
        }

        int dummy = 1;
        return ParseSingleFile(rulesContent, isIpv6: false, ref dummy).Count;
    }

    public static bool TrySwapAdjacentRuleBlock(
        string rulesContent,
        int zeroBasedTupleIndex,
        bool moveUp,
        out string updatedContent,
        out string? errorMessage)
    {
        updatedContent = rulesContent;
        errorMessage = null;

        if (string.IsNullOrWhiteSpace(rulesContent))
        {
            errorMessage = "Файл правил UFW пуст.";
            return false;
        }

        bool endsWithNewline = rulesContent.EndsWith('\n');
        string normalized = rulesContent.Replace("\r\n", "\n", StringComparison.Ordinal);
        string[] rawLines = normalized.Split('\n');
        if (endsWithNewline && rawLines.Length > 0 && rawLines[^1].Length == 0)
        {
            rawLines = rawLines[..^1];
        }

        int rulesStartLine = -1;
        int rulesEndLine = -1;
        for (int i = 0; i < rawLines.Length; i++)
        {
            string trimmed = rawLines[i].Trim();
            if (rulesStartLine < 0 && trimmed == RulesStartMarker)
            {
                rulesStartLine = i;
            }
            else if (rulesStartLine >= 0 && trimmed == RulesEndMarker)
            {
                rulesEndLine = i;
                break;
            }
        }

        if (rulesStartLine < 0 || rulesEndLine <= rulesStartLine)
        {
            errorMessage = "В файле правил UFW не найдены маркеры ### RULES ### / ### END RULES ###.";
            return false;
        }

        var tupleLineIndices = new List<int>();
        for (int i = rulesStartLine + 1; i < rulesEndLine; i++)
        {
            if (rawLines[i].TrimStart().StartsWith(TuplePrefix, StringComparison.Ordinal))
            {
                tupleLineIndices.Add(i);
            }
        }

        if (tupleLineIndices.Count == 0)
        {
            errorMessage = "Указанный номер правила не найден в файле правил.";
            return false;
        }

        int firstTupleIdx = tupleLineIndices[0];
        var headerLines = rawLines[..firstTupleIdx];
        var footerLines = rawLines[rulesEndLine..];

        var rawBlocks = new List<(string? AppKey, List<string> Lines)>(tupleLineIndices.Count);
        for (int b = 0; b < tupleLineIndices.Count; b++)
        {
            int start = tupleLineIndices[b];
            int endExclusive = b + 1 < tupleLineIndices.Count ? tupleLineIndices[b + 1] : rulesEndLine;
            var block = new List<string>(endExclusive - start);
            for (int l = start; l < endExclusive; l++)
            {
                block.Add(rawLines[l]);
            }

            string? appKey = TryExtractAppTupleKey(rawLines[start].Trim());
            rawBlocks.Add((appKey, block));
        }

        // Group consecutive multi-protocol app-profile tuple blocks into one logical rule unit.
        var blocks = new List<List<string>>(rawBlocks.Count);
        string? prevAppKey = null;
        foreach ((string? appKey, List<string> lines) in rawBlocks)
        {
            if (appKey is not null && string.Equals(appKey, prevAppKey, StringComparison.Ordinal))
            {
                blocks[^1].AddRange(lines);
            }
            else
            {
                blocks.Add(new List<string>(lines));
                prevAppKey = appKey;
            }
        }

        if (zeroBasedTupleIndex < 0 || zeroBasedTupleIndex >= blocks.Count)
        {
            errorMessage = "Указанный номер правила не найден в файле правил.";
            return false;
        }

        int targetIndex = moveUp ? zeroBasedTupleIndex - 1 : zeroBasedTupleIndex + 1;
        if (targetIndex < 0 || targetIndex >= blocks.Count)
        {
            errorMessage = moveUp
                ? "Правило уже находится первым в своём списке (IPv4/IPv6)."
                : "Правило уже находится последним в своём списке (IPv4/IPv6).";
            return false;
        }

        (blocks[zeroBasedTupleIndex], blocks[targetIndex]) = (blocks[targetIndex], blocks[zeroBasedTupleIndex]);

        var resultLines = new List<string>(rawLines.Length);
        resultLines.AddRange(headerLines);
        foreach (List<string> block in blocks)
        {
            resultLines.AddRange(block);
        }

        resultLines.AddRange(footerLines);

        string joined = string.Join('\n', resultLines);
        updatedContent = endsWithNewline ? joined + "\n" : joined;
        return true;
    }

    private static IReadOnlyList<FirewallRuleInfo> ParseSingleFile(string content, bool isIpv6, ref int nextIndex)
    {
        var list = new List<FirewallRuleInfo>();
        var seenAppTuples = new HashSet<string>(StringComparer.Ordinal);
        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (!trimmed.StartsWith(TuplePrefix, StringComparison.Ordinal))
            {
                continue;
            }

            string? appTupleKey = TryExtractAppTupleKey(trimmed);
            if (appTupleKey is not null && !seenAppTuples.Add(appTupleKey))
            {
                continue;
            }

            if (TryParseTupleLine(trimmed, nextIndex, isIpv6, out FirewallRuleInfo? rule) && rule is not null)
            {
                list.Add(rule);
                nextIndex++;
            }
        }

        return list;
    }

    private static string? TryExtractAppTupleKey(string tupleLine)
    {
        if (!tupleLine.StartsWith(TuplePrefix, StringComparison.Ordinal))
        {
            return null;
        }

        string[] tokens = tupleLine[TuplePrefix.Length..].Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 8)
        {
            return null;
        }

        string? appToken = null;
        for (int i = 7; i < tokens.Length; i++)
        {
            if (tokens[i].StartsWith("app_", StringComparison.Ordinal))
            {
                appToken = tokens[i];
                break;
            }
        }

        if (appToken is null)
        {
            return null;
        }

        // UFW get_app_tuple key: action, dst, src, dir/iface, appName
        return string.Join('|', tokens[0], tokens[3], tokens[5], tokens[6], appToken);
    }

    private static bool TryParseTupleLine(string line, int index, bool isIpv6, out FirewallRuleInfo? rule)
    {
        rule = null;
        string body = line[TuplePrefix.Length..].Trim();
        string[] tokens = body.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 7)
        {
            return false;
        }

        string actionToken = tokens[0].ToLowerInvariant();
        if (actionToken.EndsWith("_log-all", StringComparison.Ordinal))
        {
            actionToken = actionToken[..^"_log-all".Length];
        }
        else if (actionToken.EndsWith("_log", StringComparison.Ordinal))
        {
            actionToken = actionToken[..^"_log".Length];
        }

        FirewallRuleAction action = actionToken switch
        {
            "allow" => FirewallRuleAction.Allow,
            "deny" => FirewallRuleAction.Deny,
            "reject" => FirewallRuleAction.Reject,
            "limit" => FirewallRuleAction.Limit,
            _ => FirewallRuleAction.Allow
        };

        FirewallProtocol proto = tokens[1].ToLowerInvariant() switch
        {
            "tcp" => FirewallProtocol.Tcp,
            "udp" => FirewallProtocol.Udp,
            _ => FirewallProtocol.Any
        };

        string dport = tokens[2];
        string dst = tokens[3];
        string src = tokens[5];
        string dirToken = tokens[6];

        FirewallDirection direction = FirewallDirection.Incoming;
        string? iface = null;
        if (dirToken.StartsWith("out", StringComparison.OrdinalIgnoreCase))
        {
            direction = FirewallDirection.Outgoing;
            if (dirToken.StartsWith("out_", StringComparison.OrdinalIgnoreCase) && dirToken.Length > 4)
            {
                iface = dirToken[4..];
            }
        }
        else if (dirToken.StartsWith("route", StringComparison.OrdinalIgnoreCase))
        {
            direction = FirewallDirection.Routed;
            if (dirToken.StartsWith("route_", StringComparison.OrdinalIgnoreCase) && dirToken.Length > 6)
            {
                iface = dirToken[6..];
            }
        }
        else if (dirToken.StartsWith("in_", StringComparison.OrdinalIgnoreCase) && dirToken.Length > 3)
        {
            iface = dirToken[3..];
        }

        string? appName = null;
        string? comment = null;
        for (int i = 7; i < tokens.Length; i++)
        {
            string tok = tokens[i];
            if (tok.StartsWith("app_", StringComparison.Ordinal))
            {
                appName = Uri.UnescapeDataString(tok[4..]).Replace("\\ ", " ", StringComparison.Ordinal);
            }
            else if (tok.StartsWith("comment=", StringComparison.Ordinal))
            {
                comment = DecodeHexUtf8(tok["comment=".Length..]);
            }
        }

        bool isAppProfile = !string.IsNullOrWhiteSpace(appName);
        string? portOrApp = isAppProfile
            ? appName
            : (dport.Equals("any", StringComparison.OrdinalIgnoreCase) ? null : dport);

        bool dstIsAny = IsAnyAddress(dst);
        bool srcIsAny = IsAnyAddress(src);

        string toDisplay;
        if (isAppProfile)
        {
            toDisplay = appName!;
        }
        else if (portOrApp is not null)
        {
            string portWithProto = proto switch
            {
                FirewallProtocol.Tcp => $"{portOrApp}/tcp",
                FirewallProtocol.Udp => $"{portOrApp}/udp",
                _ => portOrApp
            };
            toDisplay = dstIsAny ? portWithProto : $"{dst} {portWithProto}";
        }
        else
        {
            toDisplay = dstIsAny ? "Anywhere" : dst;
        }

        string fromDisplay = srcIsAny
            ? (isIpv6 ? "Anywhere (v6)" : "Anywhere")
            : src;

        string? sourceAddr = srcIsAny ? null : src;

        rule = new FirewallRuleInfo(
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
            RawLine: line,
            IsSessionCritical: false,
            SessionCriticalLabel: null);
        return true;
    }

    private static bool IsAnyAddress(string value)
    {
        return value.Equals("any", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("0.0.0.0/0", StringComparison.OrdinalIgnoreCase) ||
               value.Equals("::/0", StringComparison.OrdinalIgnoreCase);
    }

    internal static string? DecodeHexUtf8(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex) || hex.Length % 2 != 0)
        {
            return null;
        }

        try
        {
            byte[] bytes = Convert.FromHexString(hex.Trim());
            string decoded = Encoding.UTF8.GetString(bytes).Trim();
            return decoded.Length == 0 ? null : decoded;
        }
        catch
        {
            return null;
        }
    }
}
