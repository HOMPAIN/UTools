using System.Globalization;
using System.Text.Json;

namespace UTools.Modules.Network.Internal;

internal sealed record ParsedIpLink(
    int IfIndex,
    string Name,
    NetworkInterfaceKind Kind,
    OperationalState State,
    bool IsAdminUp,
    bool HasCarrier,
    int Mtu,
    string? MacAddress,
    string? PermanentMacAddress,
    string? MasterInterface,
    string? ParentInterface,
    int? VlanId,
    bool? BridgeStpEnabled,
    int? BridgeForwardDelaySeconds,
    BondMode? BondMode,
    string? RawBondMode,
    int? BondMiiMonitorMs,
    string? BondPrimarySlave,
    NetworkInterfaceStatsInfo Stats);

internal sealed record ParsedIpRoute(
    bool IsIpv6,
    string Destination,
    string? Gateway,
    string? InterfaceName,
    int? Metric,
    string? Protocol,
    string? Scope,
    string? PreferredSource,
    string? Table,
    bool IsDefault);

internal sealed record ParsedIpNeighbor(
    bool IsIpv6,
    string IpAddress,
    string InterfaceName,
    string? MacAddress,
    string State);

internal static class IpRouteJsonParser
{
    private static readonly NetworkInterfaceStatsInfo EmptyStats = new(0, 0, 0, 0, 0, 0, 0, 0);

    public static IReadOnlyList<ParsedIpLink> ParseLinks(string? json)
    {
        if (!TryParseArrayRoot(json, out JsonElement array))
        {
            return Array.Empty<ParsedIpLink>();
        }

        var result = new List<ParsedIpLink>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? ifName = GetString(item, "ifname");
            if (string.IsNullOrWhiteSpace(ifName))
            {
                continue;
            }

            int ifIndex = GetInt(item, "ifindex") ?? 0;
            int mtu = GetInt(item, "mtu") ?? 1500;
            string? linkType = GetString(item, "link_type");
            string? operRaw = GetString(item, "operstate");
            OperationalState state = ParseOperState(operRaw);

            HashSet<string> flags = ReadStringArraySet(item, "flags");
            bool isAdminUp = flags.Contains("UP");
            bool hasCarrier = flags.Contains("LOWER_UP") || state == OperationalState.Up;
            bool isLoopback = flags.Contains("LOOPBACK") ||
                              string.Equals(linkType, "loopback", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(ifName, "lo", StringComparison.Ordinal);

            string? macAddress = NormalizeMac(GetString(item, "address"));
            string? permMac = NormalizeMac(GetString(item, "permaddr"));
            string? master = GetString(item, "master");
            string? parentLink = GetString(item, "link");

            string? infoKind = null;
            int? vlanId = null;
            bool? bridgeStp = null;
            int? bridgeForwardDelaySec = null;
            BondMode? bondMode = null;
            string? rawBondMode = null;
            int? bondMiiMon = null;
            string? bondPrimary = null;

            if (item.TryGetProperty("linkinfo", out JsonElement linkInfo) && linkInfo.ValueKind == JsonValueKind.Object)
            {
                infoKind = GetString(linkInfo, "info_kind");
                if (linkInfo.TryGetProperty("info_data", out JsonElement infoData) && infoData.ValueKind == JsonValueKind.Object)
                {
                    if (string.Equals(infoKind, "vlan", StringComparison.OrdinalIgnoreCase))
                    {
                        vlanId = GetInt(infoData, "id");
                    }
                    else if (string.Equals(infoKind, "bridge", StringComparison.OrdinalIgnoreCase))
                    {
                        int? stpRaw = GetInt(infoData, "stp_state");
                        if (stpRaw.HasValue)
                        {
                            bridgeStp = stpRaw.Value != 0;
                        }

                        int? fwdRaw = GetInt(infoData, "forward_delay");
                        if (fwdRaw.HasValue)
                        {
                            bridgeForwardDelaySec = fwdRaw.Value >= 100 ? fwdRaw.Value / 100 : fwdRaw.Value;
                        }
                    }
                    else if (string.Equals(infoKind, "bond", StringComparison.OrdinalIgnoreCase))
                    {
                        rawBondMode = GetString(infoData, "mode");
                        if (NetworkValidators.TryParseBondMode(rawBondMode, out BondMode parsedMode))
                        {
                            bondMode = parsedMode;
                        }

                        bondMiiMon = GetInt(infoData, "miimon");
                        bondPrimary = GetString(infoData, "primary");
                    }
                }
            }

            NetworkInterfaceKind kind = ClassifyKind(ifName, isLoopback, infoKind, linkType);
            if (kind == NetworkInterfaceKind.Loopback)
            {
                macAddress = null;
                permMac = null;
            }

            NetworkInterfaceStatsInfo stats = ParseStats(item);

            result.Add(new ParsedIpLink(
                IfIndex: ifIndex,
                Name: ifName,
                Kind: kind,
                State: state,
                IsAdminUp: isAdminUp,
                HasCarrier: hasCarrier,
                Mtu: mtu,
                MacAddress: macAddress,
                PermanentMacAddress: permMac,
                MasterInterface: master,
                ParentInterface: parentLink,
                VlanId: vlanId,
                BridgeStpEnabled: bridgeStp,
                BridgeForwardDelaySeconds: bridgeForwardDelaySec,
                BondMode: bondMode,
                RawBondMode: rawBondMode,
                BondMiiMonitorMs: bondMiiMon,
                BondPrimarySlave: bondPrimary,
                Stats: stats));
        }

        return result;
    }

    public static IReadOnlyDictionary<string, IReadOnlyList<NetworkAddressInfo>> ParseAddresses(string? json)
    {
        var map = new Dictionary<string, IReadOnlyList<NetworkAddressInfo>>(StringComparer.Ordinal);
        if (!TryParseArrayRoot(json, out JsonElement array))
        {
            return map;
        }

        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? ifName = GetString(item, "ifname");
            if (string.IsNullOrWhiteSpace(ifName))
            {
                continue;
            }

            var list = new List<NetworkAddressInfo>();
            if (item.TryGetProperty("addr_info", out JsonElement addrInfo) && addrInfo.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement addrEl in addrInfo.EnumerateArray())
                {
                    if (addrEl.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    string? family = GetString(addrEl, "family");
                    string? local = GetString(addrEl, "local");
                    int? prefixLen = GetInt(addrEl, "prefixlen");
                    if (string.IsNullOrWhiteSpace(family) ||
                        string.IsNullOrWhiteSpace(local) ||
                        !prefixLen.HasValue)
                    {
                        continue;
                    }

                    string? scope = GetString(addrEl, "scope");
                    string? label = GetString(addrEl, "label");
                    bool isDynamic = GetBool(addrEl, "dynamic") ?? false;
                    string cidr = $"{local}/{prefixLen.Value.ToString(CultureInfo.InvariantCulture)}";

                    list.Add(new NetworkAddressInfo(
                        Family: family,
                        Address: local,
                        PrefixLength: prefixLen.Value,
                        Cidr: cidr,
                        Scope: scope,
                        Label: label,
                        IsDynamic: isDynamic));
                }
            }

            map[ifName] = list;
        }

        return map;
    }

    public static IReadOnlyList<ParsedIpRoute> ParseRoutes(string? json, bool isIpv6)
    {
        if (!TryParseArrayRoot(json, out JsonElement array))
        {
            return Array.Empty<ParsedIpRoute>();
        }

        var result = new List<ParsedIpRoute>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? dst = GetString(item, "dst");
            if (string.IsNullOrWhiteSpace(dst))
            {
                continue;
            }

            string? gateway = GetString(item, "gateway");
            string? dev = GetString(item, "dev");
            int? metric = GetInt(item, "metric");
            string? protocol = GetString(item, "protocol");
            string? scope = GetString(item, "scope");
            string? prefSrc = GetString(item, "prefsrc");
            string? table = GetString(item, "table") ?? "main";
            bool isDefault = string.Equals(dst, "default", StringComparison.OrdinalIgnoreCase) ||
                             dst is "0.0.0.0/0" or "::/0";

            result.Add(new ParsedIpRoute(
                IsIpv6: isIpv6,
                Destination: dst,
                Gateway: gateway,
                InterfaceName: dev,
                Metric: metric,
                Protocol: protocol,
                Scope: scope,
                PreferredSource: prefSrc,
                Table: table,
                IsDefault: isDefault));
        }

        return result;
    }

    public static IReadOnlyList<ParsedIpNeighbor> ParseNeighbors(string? json)
    {
        if (!TryParseArrayRoot(json, out JsonElement array))
        {
            return Array.Empty<ParsedIpNeighbor>();
        }

        var result = new List<ParsedIpNeighbor>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string? dst = GetString(item, "dst");
            string? dev = GetString(item, "dev");
            if (string.IsNullOrWhiteSpace(dst) || string.IsNullOrWhiteSpace(dev))
            {
                continue;
            }

            string? mac = NormalizeMac(GetString(item, "lladdr"));
            string state = ParseNeighborState(item);
            bool isIpv6 = dst.Contains(':');

            result.Add(new ParsedIpNeighbor(
                IsIpv6: isIpv6,
                IpAddress: dst,
                InterfaceName: dev,
                MacAddress: mac,
                State: state));
        }

        return result;
    }

    private static NetworkInterfaceStatsInfo ParseStats(JsonElement item)
    {
        JsonElement statsObj;
        if (item.TryGetProperty("stats64", out JsonElement stats64) && stats64.ValueKind == JsonValueKind.Object)
        {
            statsObj = stats64;
        }
        else if (item.TryGetProperty("stats", out JsonElement stats32) && stats32.ValueKind == JsonValueKind.Object)
        {
            statsObj = stats32;
        }
        else
        {
            return EmptyStats;
        }

        long rxBytes = 0, rxPackets = 0, rxErrors = 0, rxDropped = 0;
        long txBytes = 0, txPackets = 0, txErrors = 0, txDropped = 0;

        if (statsObj.TryGetProperty("rx", out JsonElement rx) && rx.ValueKind == JsonValueKind.Object)
        {
            rxBytes = GetLong(rx, "bytes") ?? 0;
            rxPackets = GetLong(rx, "packets") ?? 0;
            rxErrors = GetLong(rx, "errors") ?? 0;
            rxDropped = GetLong(rx, "dropped") ?? 0;
        }

        if (statsObj.TryGetProperty("tx", out JsonElement tx) && tx.ValueKind == JsonValueKind.Object)
        {
            txBytes = GetLong(tx, "bytes") ?? 0;
            txPackets = GetLong(tx, "packets") ?? 0;
            txErrors = GetLong(tx, "errors") ?? 0;
            txDropped = GetLong(tx, "dropped") ?? 0;
        }

        return new NetworkInterfaceStatsInfo(
            rxBytes, txBytes,
            rxPackets, txPackets,
            rxErrors, txErrors,
            rxDropped, txDropped);
    }

    private static NetworkInterfaceKind ClassifyKind(
        string ifName,
        bool isLoopback,
        string? infoKind,
        string? linkType)
    {
        if (isLoopback)
        {
            return NetworkInterfaceKind.Loopback;
        }

        if (!string.IsNullOrWhiteSpace(infoKind))
        {
            return infoKind.ToLowerInvariant() switch
            {
                "bridge" => NetworkInterfaceKind.Bridge,
                "vlan" => NetworkInterfaceKind.Vlan,
                "bond" => NetworkInterfaceKind.Bond,
                "veth" or "tun" or "tap" or "wireguard" or "dummy" or "macvlan" or "ipvlan" or "vxlan" or "gre" or "sit" or "ipip" or "ifb" => NetworkInterfaceKind.Virtual,
                _ => NetworkInterfaceKind.Virtual
            };
        }

        if (ifName.StartsWith("wl", StringComparison.OrdinalIgnoreCase))
        {
            return NetworkInterfaceKind.Wireless;
        }

        if (ifName.StartsWith("en", StringComparison.OrdinalIgnoreCase) ||
            ifName.StartsWith("eth", StringComparison.OrdinalIgnoreCase))
        {
            return NetworkInterfaceKind.Ethernet;
        }

        if (string.Equals(linkType, "ether", StringComparison.OrdinalIgnoreCase))
        {
            return NetworkInterfaceKind.Ethernet;
        }

        return NetworkInterfaceKind.Unknown;
    }

    private static OperationalState ParseOperState(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return OperationalState.Unknown;
        }

        return raw.Trim().ToUpperInvariant() switch
        {
            "UP" => OperationalState.Up,
            "DOWN" => OperationalState.Down,
            "LOWERLAYERDOWN" => OperationalState.LowerLayerDown,
            "DORMANT" => OperationalState.Dormant,
            "TESTING" => OperationalState.Testing,
            "NOTPRESENT" => OperationalState.NotPresent,
            _ => OperationalState.Unknown
        };
    }

    private static string ParseNeighborState(JsonElement item)
    {
        if (!item.TryGetProperty("state", out JsonElement stateEl))
        {
            return "UNKNOWN";
        }

        if (stateEl.ValueKind == JsonValueKind.Array)
        {
            var states = new List<string>();
            foreach (JsonElement entry in stateEl.EnumerateArray())
            {
                if (entry.ValueKind == JsonValueKind.String)
                {
                    string? text = entry.GetString();
                    if (!string.IsNullOrWhiteSpace(text))
                    {
                        states.Add(text);
                    }
                }
            }

            return states.Count > 0 ? string.Join(",", states) : "UNKNOWN";
        }

        if (stateEl.ValueKind == JsonValueKind.String)
        {
            return stateEl.GetString() ?? "UNKNOWN";
        }

        return "UNKNOWN";
    }

    private static bool TryParseArrayRoot(string? json, out JsonElement array)
    {
        array = default;
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        string trimmed = json.Trim();
        if (!trimmed.StartsWith('['))
        {
            return false;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            array = doc.RootElement.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static HashSet<string> ReadStringArraySet(JsonElement obj, string propertyName)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!obj.TryGetProperty(propertyName, out JsonElement prop) || prop.ValueKind != JsonValueKind.Array)
        {
            return set;
        }

        foreach (JsonElement el in prop.EnumerateArray())
        {
            if (el.ValueKind == JsonValueKind.String)
            {
                string? val = el.GetString();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    set.Add(val);
                }
            }
        }

        return set;
    }

    private static string? GetString(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out JsonElement prop) && prop.ValueKind == JsonValueKind.String)
        {
            string? val = prop.GetString();
            return string.IsNullOrWhiteSpace(val) ? null : val;
        }

        return null;
    }

    private static int? GetInt(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out JsonElement prop))
        {
            if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out int num))
            {
                return num;
            }

            if (prop.ValueKind == JsonValueKind.String &&
                int.TryParse(prop.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return parsed;
            }
        }

        return null;
    }

    private static long? GetLong(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out JsonElement prop))
        {
            if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt64(out long num))
            {
                return num;
            }

            if (prop.ValueKind == JsonValueKind.String &&
                long.TryParse(prop.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
            {
                return parsed;
            }
        }

        return null;
    }

    private static bool? GetBool(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out JsonElement prop))
        {
            if (prop.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                return prop.GetBoolean();
            }
        }

        return null;
    }

    private static string? NormalizeMac(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        return trimmed == "00:00:00:00:00:00" ? null : trimmed.ToLowerInvariant();
    }
}
