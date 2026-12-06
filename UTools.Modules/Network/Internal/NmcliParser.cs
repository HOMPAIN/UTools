using System.Globalization;
using System.Text;

namespace UTools.Modules.Network.Internal;

internal sealed record NmConnectionSummary(
    string Uuid,
    string Name,
    string Type,
    string? Device,
    bool IsActive,
    string? Filename);

internal sealed record NmDeviceStatus(
    string Device,
    string Type,
    string State,
    string? ConnectionName);

internal sealed record NmDeviceRuntimeDetails(
    string Device,
    string? Ipv4Gateway,
    IReadOnlyList<string> Ipv4Dns,
    string? Ipv6Gateway,
    IReadOnlyList<string> Ipv6Dns);

internal sealed record NmConnectionDetails(
    string Uuid,
    string Name,
    string Type,
    string? InterfaceName,
    bool AutoConnect,
    string? MasterInterface,
    string? SlaveType,
    Ipv4Method Ipv4Method,
    IReadOnlyList<string> Ipv4Addresses,
    string? Ipv4Gateway,
    IReadOnlyList<string> Ipv4Dns,
    IReadOnlyList<string> SearchDomains,
    Ipv6Method Ipv6Method,
    IReadOnlyList<string> Ipv6Addresses,
    string? Ipv6Gateway,
    IReadOnlyList<string> Ipv6Dns,
    IReadOnlyList<NetworkStaticRouteConfig> StaticRoutes,
    int? Mtu,
    string? ClonedMacAddress,
    bool? WakeOnLan,
    bool? BridgeStp,
    int? BridgeForwardDelaySeconds,
    string? VlanParent,
    int? VlanId,
    BondMode? BondMode,
    string? RawBondMode,
    int? BondMiiMonitorMs,
    string? BondPrimary);

internal static class NmcliParser
{
    public static IReadOnlyList<string> SplitTerseLine(string line)
    {
        if (line is null)
        {
            return Array.Empty<string>();
        }

        var fields = new List<string>();
        var current = new StringBuilder(line.Length);

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '\\' && i + 1 < line.Length)
            {
                char next = line[i + 1];
                if (next is ':' or '\\')
                {
                    current.Append(next);
                    i++;
                    continue;
                }
            }

            if (c == ':')
            {
                fields.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(c);
        }

        fields.Add(current.ToString());
        return fields;
    }

    public static bool TrySplitTerseKeyValue(string line, out string key, out string value)
    {
        key = string.Empty;
        value = string.Empty;
        if (string.IsNullOrEmpty(line))
        {
            return false;
        }

        var keyBuilder = new StringBuilder();
        int splitIndex = -1;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '\\' && i + 1 < line.Length)
            {
                char next = line[i + 1];
                if (next is ':' or '\\')
                {
                    keyBuilder.Append(next);
                    i++;
                    continue;
                }
            }

            if (c == ':')
            {
                splitIndex = i;
                break;
            }

            keyBuilder.Append(c);
        }

        if (splitIndex < 0 || keyBuilder.Length == 0)
        {
            return false;
        }

        key = keyBuilder.ToString().Trim();
        value = UnescapeTerseValue(line[(splitIndex + 1)..]);
        return key.Length > 0;
    }

    public static string UnescapeTerseValue(string raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (c == '\\' && i + 1 < raw.Length)
            {
                char next = raw[i + 1];
                if (next is ':' or '\\')
                {
                    sb.Append(next);
                    i++;
                    continue;
                }
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    public static IReadOnlyList<NmConnectionSummary> ParseConnectionList(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return Array.Empty<NmConnectionSummary>();
        }

        var result = new List<NmConnectionSummary>();
        foreach (string rawLine in EnumerateLines(stdOut))
        {
            IReadOnlyList<string> cols = SplitTerseLine(rawLine);
            if (cols.Count < 4)
            {
                continue;
            }

            string uuid = cols[0].Trim();
            string name = cols[1].Trim();
            string type = cols[2].Trim();
            string devRaw = cols[3].Trim();
            string? device = string.IsNullOrEmpty(devRaw) || devRaw == "--" ? null : devRaw;
            bool isActive = cols.Count > 4 && string.Equals(cols[4].Trim(), "yes", StringComparison.OrdinalIgnoreCase);
            string? filename = cols.Count > 5 && !string.IsNullOrWhiteSpace(cols[5]) && cols[5].Trim() != "--"
                ? cols[5].Trim()
                : null;

            if (uuid.Length == 0 || name.Length == 0)
            {
                continue;
            }

            result.Add(new NmConnectionSummary(uuid, name, type, device, isActive, filename));
        }

        return result;
    }

    public static IReadOnlyDictionary<string, NmDeviceStatus> ParseDeviceStatus(string? stdOut)
    {
        var map = new Dictionary<string, NmDeviceStatus>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return map;
        }

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            IReadOnlyList<string> cols = SplitTerseLine(rawLine);
            if (cols.Count < 3)
            {
                continue;
            }

            string device = cols[0].Trim();
            string type = cols[1].Trim();
            string state = cols[2].Trim();
            string? conn = cols.Count > 3 && !string.IsNullOrWhiteSpace(cols[3]) && cols[3].Trim() != "--"
                ? cols[3].Trim()
                : null;

            if (device.Length > 0)
            {
                map[device] = new NmDeviceStatus(device, type, state, conn);
            }
        }

        return map;
    }

    public static IReadOnlyDictionary<string, NmDeviceRuntimeDetails> ParseDeviceShow(string? stdOut)
    {
        var map = new Dictionary<string, NmDeviceRuntimeDetails>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return map;
        }

        string? currentDevice = null;
        string? gw4 = null;
        string? gw6 = null;
        var dns4 = new List<string>();
        var dns6 = new List<string>();

        void Flush()
        {
            if (!string.IsNullOrWhiteSpace(currentDevice))
            {
                map[currentDevice] = new NmDeviceRuntimeDetails(
                    currentDevice,
                    gw4,
                    dns4.Distinct(StringComparer.Ordinal).ToArray(),
                    gw6,
                    dns6.Distinct(StringComparer.Ordinal).ToArray());
            }

            currentDevice = null;
            gw4 = null;
            gw6 = null;
            dns4.Clear();
            dns6.Clear();
        }

        foreach (string rawLine in EnumerateLines(stdOut, keepEmptyLines: true))
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                Flush();
                continue;
            }

            if (!TrySplitTerseKeyValue(rawLine, out string key, out string val))
            {
                continue;
            }

            if (key.Equals("GENERAL.DEVICE", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("DEVICE", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(currentDevice) &&
                    !string.Equals(currentDevice, val.Trim(), StringComparison.Ordinal))
                {
                    Flush();
                }

                currentDevice = val.Trim();
            }
            else if (key.Equals("IP4.GATEWAY", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(val) && val.Trim() != "--")
                {
                    gw4 = val.Trim();
                }
            }
            else if (key.StartsWith("IP4.DNS", StringComparison.OrdinalIgnoreCase))
            {
                AddSplitValues(dns4, val);
            }
            else if (key.Equals("IP6.GATEWAY", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(val) && val.Trim() != "--")
                {
                    gw6 = val.Trim();
                }
            }
            else if (key.StartsWith("IP6.DNS", StringComparison.OrdinalIgnoreCase))
            {
                AddSplitValues(dns6, val);
            }
        }

        Flush();
        return map;
    }

    public static NmConnectionDetails? ParseConnectionDetails(
        string? stdOut,
        IReadOnlyDictionary<string, string>? uuidToInterfaceMap = null)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return null;
        }

        string uuid = string.Empty;
        string name = string.Empty;
        string type = string.Empty;
        string? interfaceName = null;
        bool autoConnect = true;
        string? master = null;
        string? slaveType = null;

        var ipv4Method = Ipv4Method.Auto;
        var ipv4Addresses = new List<string>();
        string? ipv4Gateway = null;
        var ipv4Dns = new List<string>();
        var searchDomains = new List<string>();

        var ipv6Method = Ipv6Method.Auto;
        var ipv6Addresses = new List<string>();
        string? ipv6Gateway = null;
        var ipv6Dns = new List<string>();

        var staticRoutes = new List<NetworkStaticRouteConfig>();
        int? mtu = null;
        string? clonedMac = null;
        bool? wol = null;

        bool? bridgeStp = null;
        int? bridgeForwardDelay = null;
        string? vlanParent = null;
        int? vlanId = null;
        BondMode? bondMode = null;
        string? rawBondMode = null;
        int? bondMiimon = null;
        string? bondPrimary = null;

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            if (!TrySplitTerseKeyValue(rawLine, out string key, out string rawVal))
            {
                continue;
            }

            string val = rawVal.Trim();
            if (val == "--")
            {
                val = string.Empty;
            }

            string baseKey = StripIndexSuffix(key).ToLowerInvariant();
            switch (baseKey)
            {
                case "connection.uuid":
                    uuid = val;
                    break;
                case "connection.id":
                    name = val;
                    break;
                case "connection.type":
                    type = val;
                    break;
                case "connection.interface-name":
                    interfaceName = EmptyToNull(val);
                    break;
                case "connection.autoconnect":
                    autoConnect = !string.Equals(val, "no", StringComparison.OrdinalIgnoreCase) &&
                                  !string.Equals(val, "false", StringComparison.OrdinalIgnoreCase);
                    break;
                case "connection.master":
                    master = EmptyToNull(val);
                    break;
                case "connection.slave-type":
                    slaveType = EmptyToNull(val);
                    break;
                case "ipv4.method":
                    ipv4Method = ParseIpv4Method(val);
                    break;
                case "ipv4.addresses":
                    AddSplitValues(ipv4Addresses, val);
                    break;
                case "ipv4.gateway":
                    ipv4Gateway = EmptyToNull(val);
                    break;
                case "ipv4.dns":
                    AddSplitValues(ipv4Dns, val);
                    break;
                case "ipv4.dns-search":
                case "ipv6.dns-search":
                    AddSplitValues(searchDomains, val);
                    break;
                case "ipv4.routes":
                    ParseNmRoutes(val, isIpv6: false, staticRoutes);
                    break;
                case "ipv6.method":
                    ipv6Method = ParseIpv6Method(val);
                    break;
                case "ipv6.addresses":
                    AddSplitValues(ipv6Addresses, val);
                    break;
                case "ipv6.gateway":
                    ipv6Gateway = EmptyToNull(val);
                    break;
                case "ipv6.dns":
                    AddSplitValues(ipv6Dns, val);
                    break;
                case "ipv6.routes":
                    ParseNmRoutes(val, isIpv6: true, staticRoutes);
                    break;
                case "802-3-ethernet.mtu":
                case "802-11-wireless.mtu":
                    if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedMtu) &&
                        parsedMtu > 0)
                    {
                        mtu = parsedMtu;
                    }
                    break;
                case "802-3-ethernet.cloned-mac-address":
                case "802-11-wireless.cloned-mac-address":
                    clonedMac = EmptyToNull(val);
                    break;
                case "802-3-ethernet.wake-on-lan":
                    wol = ParseWakeOnLan(val);
                    break;
                case "bridge.stp":
                    if (val.Length > 0)
                    {
                        bridgeStp = string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(val, "true", StringComparison.OrdinalIgnoreCase);
                    }
                    break;
                case "bridge.forward-delay":
                    if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int fwd))
                    {
                        bridgeForwardDelay = fwd;
                    }
                    break;
                case "vlan.parent":
                    vlanParent = EmptyToNull(val);
                    break;
                case "vlan.id":
                    if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int vid))
                    {
                        vlanId = vid;
                    }
                    break;
                case "bond.options":
                    ParseBondOptions(val, out bondMode, out rawBondMode, out bondMiimon, out bondPrimary);
                    break;
            }
        }

        if (string.IsNullOrEmpty(uuid) && string.IsNullOrEmpty(name))
        {
            return null;
        }

        if (!string.IsNullOrEmpty(master) &&
            uuidToInterfaceMap is not null &&
            uuidToInterfaceMap.TryGetValue(master, out string? resolvedMaster))
        {
            master = resolvedMaster;
        }

        return new NmConnectionDetails(
            Uuid: uuid,
            Name: name,
            Type: type,
            InterfaceName: interfaceName,
            AutoConnect: autoConnect,
            MasterInterface: master,
            SlaveType: slaveType,
            Ipv4Method: ipv4Method,
            Ipv4Addresses: ipv4Addresses.Distinct(StringComparer.Ordinal).ToArray(),
            Ipv4Gateway: ipv4Gateway,
            Ipv4Dns: ipv4Dns.Distinct(StringComparer.Ordinal).ToArray(),
            SearchDomains: searchDomains.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Ipv6Method: ipv6Method,
            Ipv6Addresses: ipv6Addresses.Distinct(StringComparer.Ordinal).ToArray(),
            Ipv6Gateway: ipv6Gateway,
            Ipv6Dns: ipv6Dns.Distinct(StringComparer.Ordinal).ToArray(),
            StaticRoutes: staticRoutes,
            Mtu: mtu,
            ClonedMacAddress: clonedMac,
            WakeOnLan: wol,
            BridgeStp: bridgeStp,
            BridgeForwardDelaySeconds: bridgeForwardDelay,
            VlanParent: vlanParent,
            VlanId: vlanId,
            BondMode: bondMode,
            RawBondMode: rawBondMode,
            BondMiiMonitorMs: bondMiimon,
            BondPrimary: bondPrimary);
    }

    internal static void ParseNmRoutes(string val, bool isIpv6, List<NetworkStaticRouteConfig> target)
    {
        if (string.IsNullOrWhiteSpace(val))
        {
            return;
        }

        if (val.Contains('{', StringComparison.Ordinal))
        {
            foreach (string segment in val.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string trimmed = segment.Trim();
                int open = trimmed.IndexOf('{');
                int close = trimmed.LastIndexOf('}');
                string inner = (open >= 0 && close > open) ? trimmed[(open + 1)..close] : trimmed;

                string? dst = null;
                string? nh = null;
                int? mt = null;

                foreach (string pair in inner.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    int eq = pair.IndexOf('=');
                    if (eq <= 0)
                    {
                        continue;
                    }

                    string k = pair[..eq].Trim().ToLowerInvariant();
                    string v = pair[(eq + 1)..].Trim();
                    switch (k)
                    {
                        case "ip":
                            dst = v;
                            break;
                        case "nh":
                            nh = v;
                            break;
                        case "mt":
                            if (int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out int m))
                            {
                                mt = m;
                            }
                            break;
                    }
                }

                if (!string.IsNullOrWhiteSpace(dst) && !string.IsNullOrWhiteSpace(nh))
                {
                    target.Add(new NetworkStaticRouteConfig(dst, nh, mt, isIpv6));
                }
            }

            return;
        }

        foreach (string entry in val.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] tokens = entry.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2)
            {
                continue;
            }

            int? metric = tokens.Length >= 3 && int.TryParse(tokens[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int m)
                ? m
                : null;
            target.Add(new NetworkStaticRouteConfig(tokens[0], tokens[1], metric, isIpv6));
        }
    }

    private static void ParseBondOptions(
        string val,
        out BondMode? mode,
        out string? rawMode,
        out int? miimon,
        out string? primary)
    {
        mode = null;
        rawMode = null;
        miimon = null;
        primary = null;

        if (string.IsNullOrWhiteSpace(val))
        {
            return;
        }

        foreach (string pair in val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int eq = pair.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string k = pair[..eq].Trim().ToLowerInvariant();
            string v = pair[(eq + 1)..].Trim();
            switch (k)
            {
                case "mode":
                    rawMode = v;
                    if (NetworkValidators.TryParseBondMode(v, out BondMode parsed))
                    {
                        mode = parsed;
                    }
                    break;
                case "miimon":
                    if (int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ms))
                    {
                        miimon = ms;
                    }
                    break;
                case "primary":
                    primary = EmptyToNull(v);
                    break;
            }
        }
    }

    private static Ipv4Method ParseIpv4Method(string val)
    {
        return val.ToLowerInvariant() switch
        {
            "manual" => Ipv4Method.Manual,
            "disabled" => Ipv4Method.Disabled,
            "link-local" => Ipv4Method.LinkLocal,
            _ => Ipv4Method.Auto
        };
    }

    private static Ipv6Method ParseIpv6Method(string val)
    {
        return val.ToLowerInvariant() switch
        {
            "dhcp" => Ipv6Method.Dhcp,
            "manual" => Ipv6Method.Manual,
            "link-local" => Ipv6Method.LinkLocal,
            "disabled" or "ignore" => Ipv6Method.Disabled,
            _ => Ipv6Method.Auto
        };
    }

    private static bool? ParseWakeOnLan(string val)
    {
        if (string.IsNullOrWhiteSpace(val))
        {
            return null;
        }

        if (val.Contains("magic", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (val.Contains("ignore", StringComparison.OrdinalIgnoreCase) ||
            val.Equals("1", StringComparison.Ordinal))
        {
            return false;
        }

        return null;
    }

    private static string StripIndexSuffix(string key)
    {
        int bracket = key.IndexOf('[');
        return bracket > 0 ? key[..bracket] : key;
    }

    private static string? EmptyToNull(string val) => string.IsNullOrWhiteSpace(val) ? null : val;

    private static void AddSplitValues(List<string> target, string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return;
        }

        foreach (string part in raw.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string cleaned = part.Trim();
            if (cleaned.Length > 0 && cleaned != "--")
            {
                target.Add(cleaned);
            }
        }
    }

    private static IEnumerable<string> EnumerateLines(string content, bool keepEmptyLines = false)
    {
        string normalized = content.Replace("\r\n", "\n", StringComparison.Ordinal);
        StringSplitOptions options = keepEmptyLines ? StringSplitOptions.None : StringSplitOptions.RemoveEmptyEntries;
        return normalized.Split('\n', options);
    }
}
