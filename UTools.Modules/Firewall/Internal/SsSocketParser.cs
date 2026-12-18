using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace UTools.Modules.Firewall.Internal;

internal sealed record ParsedRawSocket(
    FirewallProtocol Protocol,
    int Port,
    string BindAddress,
    PortBindScope BindScope,
    string? ProcessName,
    int? Pid);

internal static partial class SsSocketParser
{
    [GeneratedRegex(@"\(\""(?<name>[^\""]+)\"",pid=(?<pid>\d+)", RegexOptions.Compiled)]
    private static partial Regex ProcessOwnerRegex();

    public static IReadOnlyList<ParsedRawSocket> ParseSsOutput(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return [];
        }

        var sockets = new List<ParsedRawSocket>();
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("Netid", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 5)
            {
                continue;
            }

            string netid = cols[0].ToLowerInvariant();
            FirewallProtocol? protocol = netid switch
            {
                "tcp" => FirewallProtocol.Tcp,
                "udp" => FirewallProtocol.Udp,
                _ => null
            };
            if (protocol is null)
            {
                continue;
            }

            string localEndpoint = cols[4];
            if (!TrySplitHostPort(localEndpoint, out string bindHost, out int port))
            {
                continue;
            }

            PortBindScope scope = IsLocalOnlyAddress(bindHost)
                ? PortBindScope.LocalOnly
                : PortBindScope.ExternalNetwork;

            string? processName = null;
            int? pid = null;
            if (cols.Length >= 7)
            {
                string usersCol = string.Join(' ', cols[6..]);
                ExtractPreferredProcess(usersCol, out processName, out pid);
            }

            sockets.Add(new ParsedRawSocket(
                Protocol: protocol.Value,
                Port: port,
                BindAddress: localEndpoint,
                BindScope: scope,
                ProcessName: processName,
                Pid: pid));
        }

        return sockets;
    }

    public static FirewallSessionProtectionInfo ComputeSessionProtection(
        IReadOnlyList<ParsedRawSocket> rawSockets,
        IReadOnlyList<FirewallRuleInfo> rules,
        FirewallDefaultPolicy defaultIncoming,
        IReadOnlyList<FirewallAppProfileInfo>? appProfiles,
        int currentProcessId)
    {
        var webPorts = new SortedSet<int>();
        var sshPorts = new SortedSet<int>();

        foreach (ParsedRawSocket s in rawSockets)
        {
            if (s.Protocol != FirewallProtocol.Tcp || s.BindScope != PortBindScope.ExternalNetwork)
            {
                continue;
            }

            if (s.Pid == currentProcessId ||
                string.Equals(s.ProcessName, "UTools.Web", StringComparison.OrdinalIgnoreCase))
            {
                webPorts.Add(s.Port);
            }
            else if (string.Equals(s.ProcessName, "sshd", StringComparison.OrdinalIgnoreCase))
            {
                sshPorts.Add(s.Port);
            }
        }

        // Fallbacks when non-sudo ss hides process names (Pid/ProcessName are null).
        if (webPorts.Count == 0 &&
            rawSockets.Any(s => s.Protocol == FirewallProtocol.Tcp &&
                                s.Port == 5080 &&
                                s.BindScope == PortBindScope.ExternalNetwork))
        {
            webPorts.Add(5080);
        }

        if (sshPorts.Count == 0 &&
            rawSockets.Any(s => s.Protocol == FirewallProtocol.Tcp &&
                                s.Port == 22 &&
                                s.BindScope == PortBindScope.ExternalNetwork))
        {
            sshPorts.Add(22);
        }

        bool webAllowed = webPorts.Count == 0 ||
                          webPorts.All(p => IsPortAllowedWhenActive(p, FirewallProtocol.Tcp, rules, defaultIncoming, appProfiles));
        bool sshAllowed = sshPorts.Count == 0 ||
                          sshPorts.All(p => IsPortAllowedWhenActive(p, FirewallProtocol.Tcp, rules, defaultIncoming, appProfiles));

        var missing = new SortedSet<int>();
        foreach (int p in webPorts)
        {
            if (!IsPortAllowedWhenActive(p, FirewallProtocol.Tcp, rules, defaultIncoming, appProfiles))
            {
                missing.Add(p);
            }
        }

        foreach (int p in sshPorts)
        {
            if (!IsPortAllowedWhenActive(p, FirewallProtocol.Tcp, rules, defaultIncoming, appProfiles))
            {
                missing.Add(p);
            }
        }

        return new FirewallSessionProtectionInfo(
            WebPorts: webPorts.ToList(),
            SshPorts: sshPorts.ToList(),
            AreWebPortsAllowed: webAllowed,
            AreSshPortsAllowed: sshAllowed,
            IsSafeToEnable: missing.Count == 0,
            MissingCriticalPorts: missing.ToList());
    }

    public static IReadOnlyList<FirewallRuleInfo> AnnotateCriticalRules(
        IReadOnlyList<FirewallRuleInfo> rules,
        FirewallSessionProtectionInfo sessionProtection,
        IReadOnlyList<FirewallAppProfileInfo>? appProfiles)
    {
        if (rules.Count == 0)
        {
            return rules;
        }

        var webSet = sessionProtection.WebPorts.ToHashSet();
        var sshSet = sessionProtection.SshPorts.ToHashSet();
        if (webSet.Count == 0 && sshSet.Count == 0)
        {
            return rules;
        }

        var annotated = new List<FirewallRuleInfo>(rules.Count);
        foreach (FirewallRuleInfo rule in rules)
        {
            if (rule.Direction != FirewallDirection.Incoming ||
                rule.Action is not (FirewallRuleAction.Allow or FirewallRuleAction.Limit))
            {
                annotated.Add(rule);
                continue;
            }

            bool matchesWeb = webSet.Any(p => RuleMatchesPort(rule, FirewallProtocol.Tcp, p, appProfiles));
            bool matchesSsh = sshSet.Any(p => RuleMatchesPort(rule, FirewallProtocol.Tcp, p, appProfiles));

            string? label = (matchesWeb, matchesSsh) switch
            {
                (true, true) => "Доступ к UTools.Web и SSH",
                (true, false) => "Доступ к UTools.Web",
                (false, true) => "Доступ по SSH",
                _ => null
            };

            annotated.Add(label is not null
                ? rule with { IsSessionCritical = true, SessionCriticalLabel = label }
                : rule);
        }

        return annotated;
    }

    public static IReadOnlyList<FirewallListeningPortInfo> CorrelateListeningPorts(
        IReadOnlyList<ParsedRawSocket> rawSockets,
        FirewallActiveState activeState,
        bool canInspectRules,
        FirewallDefaultPolicy defaultIncoming,
        IReadOnlyList<FirewallRuleInfo> rules,
        IReadOnlyList<FirewallAppProfileInfo>? appProfiles,
        FirewallSessionProtectionInfo sessionProtection)
    {
        var webSet = sessionProtection.WebPorts.ToHashSet();
        var sshSet = sessionProtection.SshPorts.ToHashSet();

        var grouped = rawSockets
            .GroupBy(s => (s.Protocol, s.Port))
            .Select(g =>
            {
                List<ParsedRawSocket> items = g.ToList();
                bool hasExternal = items.Any(x => x.BindScope == PortBindScope.ExternalNetwork);
                PortBindScope scope = hasExternal ? PortBindScope.ExternalNetwork : PortBindScope.LocalOnly;

                ParsedRawSocket? owner = items.FirstOrDefault(x => !string.IsNullOrWhiteSpace(x.ProcessName));
                string? processName = owner?.ProcessName;
                int? pid = owner?.Pid;

                List<string> addresses = items
                    .Select(x => x.BindAddress)
                    .Distinct(StringComparer.Ordinal)
                    .ToList();

                List<int> matchingIndices = [];
                PortFirewallState fwState;
                if (scope == PortBindScope.LocalOnly)
                {
                    fwState = PortFirewallState.LocalOnly;
                }
                else if (!canInspectRules)
                {
                    fwState = PortFirewallState.UnknownNoSudo;
                }
                else
                {
                    fwState = EvaluatePortFirewallState(
                        g.Key.Port,
                        g.Key.Protocol,
                        activeState,
                        defaultIncoming,
                        rules,
                        appProfiles,
                        matchingIndices);
                }

                string? criticalLabel = null;
                bool isCritical = false;
                if (g.Key.Protocol == FirewallProtocol.Tcp)
                {
                    if (webSet.Contains(g.Key.Port))
                    {
                        isCritical = true;
                        criticalLabel = "Текущий порт UTools.Web";
                    }
                    else if (sshSet.Contains(g.Key.Port))
                    {
                        isCritical = true;
                        criticalLabel = "Текущий порт SSH";
                    }
                }

                return new FirewallListeningPortInfo(
                    Protocol: g.Key.Protocol,
                    Port: g.Key.Port,
                    ProcessName: processName,
                    Pid: pid,
                    BindScope: scope,
                    BindAddresses: addresses,
                    FirewallState: fwState,
                    MatchingRuleIndices: matchingIndices,
                    IsSessionCritical: isCritical,
                    SessionCriticalLabel: criticalLabel);
            })
            .OrderBy(p => p.BindScope == PortBindScope.ExternalNetwork ? 0 : 1)
            .ThenBy(p => p.Port)
            .ThenBy(p => p.Protocol)
            .ToList();

        return grouped;
    }

    public static bool RuleMatchesPort(
        FirewallRuleInfo rule,
        FirewallProtocol protocol,
        int port,
        IReadOnlyList<FirewallAppProfileInfo>? appProfiles)
    {
        if (rule.Direction != FirewallDirection.Incoming)
        {
            return false;
        }

        if (rule.IsAppProfile)
        {
            if (appProfiles is null || string.IsNullOrWhiteSpace(rule.PortOrApp))
            {
                return false;
            }

            FirewallAppProfileInfo? profile = appProfiles.FirstOrDefault(p =>
                p.Name.Equals(rule.PortOrApp, StringComparison.OrdinalIgnoreCase));
            return profile is not null && UfwAppProfileParser.ProfileMatchesPort(profile, protocol, port);
        }

        if (rule.Protocol != FirewallProtocol.Any && rule.Protocol != protocol)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(rule.PortOrApp))
        {
            // Broad rule matching all ports (only if source is Anywhere).
            return rule.SourceAddress is null;
        }

        return UfwAppProfileParser.SpecMatchesPort(rule.PortOrApp, protocol, port);
    }

    private static bool IsPortAllowedWhenActive(
        int port,
        FirewallProtocol protocol,
        IReadOnlyList<FirewallRuleInfo> rules,
        FirewallDefaultPolicy defaultIncoming,
        IReadOnlyList<FirewallAppProfileInfo>? appProfiles)
    {
        foreach (FirewallRuleInfo rule in rules)
        {
            if (rule.Direction != FirewallDirection.Incoming)
            {
                continue;
            }

            if (!RuleMatchesPort(rule, protocol, port, appProfiles))
            {
                continue;
            }

            if (rule.SourceAddress is null && rule.InterfaceName is null)
            {
                return rule.Action is FirewallRuleAction.Allow or FirewallRuleAction.Limit;
            }
        }

        return defaultIncoming == FirewallDefaultPolicy.Allow;
    }

    private static PortFirewallState EvaluatePortFirewallState(
        int port,
        FirewallProtocol protocol,
        FirewallActiveState activeState,
        FirewallDefaultPolicy defaultIncoming,
        IReadOnlyList<FirewallRuleInfo> rules,
        IReadOnlyList<FirewallAppProfileInfo>? appProfiles,
        List<int> matchingIndices)
    {
        FirewallRuleAction? firstBroadAction = null;

        foreach (FirewallRuleInfo rule in rules)
        {
            if (!RuleMatchesPort(rule, protocol, port, appProfiles))
            {
                continue;
            }

            matchingIndices.Add(rule.Index);
            if (firstBroadAction is null && rule.SourceAddress is null && rule.InterfaceName is null)
            {
                firstBroadAction = rule.Action;
            }
        }

        if (activeState != FirewallActiveState.Active)
        {
            return PortFirewallState.FirewallInactive;
        }

        if (firstBroadAction is FirewallRuleAction.Allow)
        {
            return PortFirewallState.Allowed;
        }

        if (firstBroadAction is FirewallRuleAction.Limit)
        {
            return PortFirewallState.RateLimited;
        }

        if (firstBroadAction is FirewallRuleAction.Deny or FirewallRuleAction.Reject)
        {
            return PortFirewallState.Blocked;
        }

        // If no broad Anywhere rule matched, check if any scoped allow/limit rule matched.
        foreach (int idx in matchingIndices)
        {
            FirewallRuleInfo? rule = rules.FirstOrDefault(r => r.Index == idx);
            if (rule?.Action == FirewallRuleAction.Allow)
            {
                return PortFirewallState.Allowed;
            }

            if (rule?.Action == FirewallRuleAction.Limit)
            {
                return PortFirewallState.RateLimited;
            }
        }

        return defaultIncoming == FirewallDefaultPolicy.Allow
            ? PortFirewallState.Allowed
            : PortFirewallState.Blocked;
    }

    internal static bool TrySplitHostPort(string endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;

        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        int lastColon = endpoint.LastIndexOf(':');
        if (lastColon <= 0 || lastColon == endpoint.Length - 1)
        {
            return false;
        }

        string portPart = endpoint[(lastColon + 1)..];
        if (!int.TryParse(portPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) ||
            port < 1 || port > 65535)
        {
            return false;
        }

        host = endpoint[..lastColon];
        if (host.StartsWith('[') && host.EndsWith(']') && host.Length >= 2)
        {
            host = host[1..^1];
        }

        int pctIdx = host.IndexOf('%');
        if (pctIdx >= 0)
        {
            host = host[..pctIdx];
        }

        return true;
    }

    private static bool IsLocalOnlyAddress(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || host is "*" or "0.0.0.0" or "::")
        {
            return false;
        }

        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            if (IPAddress.IsLoopback(ip))
            {
                return true;
            }

            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                ip.GetAddressBytes()[0] == 127)
            {
                return true;
            }
        }

        return false;
    }

    private static void ExtractPreferredProcess(string usersCol, out string? processName, out int? pid)
    {
        processName = null;
        pid = null;

        MatchCollection matches = ProcessOwnerRegex().Matches(usersCol);
        foreach (Match m in matches)
        {
            string name = m.Groups["name"].Value;
            if (!int.TryParse(m.Groups["pid"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPid))
            {
                continue;
            }

            if (processName is null)
            {
                processName = name;
                pid = parsedPid;
            }

            // Prefer actual service process over socket-activating systemd (pid=1).
            if (!string.Equals(name, "systemd", StringComparison.OrdinalIgnoreCase))
            {
                processName = name;
                pid = parsedPid;
                return;
            }
        }
    }
}
