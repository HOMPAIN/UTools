using System.Globalization;
using System.Text;

namespace UTools.Modules.Network.Internal;

internal sealed record NetplanRouteConfig(
    string To,
    string Via,
    int? Metric = null,
    int? Table = null,
    string? Scope = null,
    bool? OnLink = null);

internal sealed record NetplanInterfaceConfig(
    bool? Dhcp4 = null,
    bool? Dhcp6 = null,
    IReadOnlyList<string>? Addresses = null,
    string? Gateway4 = null,
    string? Gateway6 = null,
    IReadOnlyList<NetplanRouteConfig>? Routes = null,
    IReadOnlyList<string>? NameserversAddresses = null,
    IReadOnlyList<string>? NameserversSearch = null,
    IReadOnlyList<string>? LinkLocal = null,
    int? Mtu = null,
    string? MacAddress = null,
    bool? WakeOnLan = null,
    bool? Optional = null,
    bool? AcceptRa = null,
    IReadOnlyList<string>? Interfaces = null,
    string? Link = null,
    int? Id = null,
    IReadOnlyDictionary<string, string>? Parameters = null);

internal sealed class NetplanYamlDocument
{
    internal abstract class YamlNode;

    internal sealed class YamlScalarNode : YamlNode
    {
        public YamlScalarNode(string value, bool preferQuoted = false)
        {
            Value = value;
            PreferQuoted = preferQuoted;
        }

        public string Value { get; set; }
        public bool PreferQuoted { get; set; }
    }

    internal sealed class YamlSequenceNode : YamlNode
    {
        public List<YamlNode> Items { get; } = new();
    }

    internal sealed class YamlMappingNode : YamlNode
    {
        private readonly List<(string Key, YamlNode Value, bool PreferQuotedKey)> _entries = new();

        public IReadOnlyList<(string Key, YamlNode Value, bool PreferQuotedKey)> Entries => _entries;

        public bool ContainsKey(string key) => FindIndex(key) >= 0;

        public bool TryGetValue(string key, out YamlNode? value)
        {
            int idx = FindIndex(key);
            if (idx >= 0)
            {
                value = _entries[idx].Value;
                return true;
            }

            value = null;
            return false;
        }

        public void Set(string key, YamlNode value, bool? preferQuotedKey = null)
        {
            int idx = FindIndex(key);
            if (idx >= 0)
            {
                bool quoted = preferQuotedKey ?? _entries[idx].PreferQuotedKey;
                _entries[idx] = (key, value, quoted);
            }
            else
            {
                _entries.Add((key, value, preferQuotedKey ?? false));
            }
        }

        public bool Remove(string key)
        {
            int idx = FindIndex(key);
            if (idx >= 0)
            {
                _entries.RemoveAt(idx);
                return true;
            }

            return false;
        }

        private int FindIndex(string key)
        {
            for (int i = 0; i < _entries.Count; i++)
            {
                if (string.Equals(_entries[i].Key, key, StringComparison.Ordinal))
                {
                    return i;
                }
            }

            return -1;
        }
    }

    private readonly List<string> _leadingComments;
    private readonly YamlMappingNode _root;

    private NetplanYamlDocument(List<string> leadingComments, YamlMappingNode root)
    {
        _leadingComments = leadingComments;
        _root = root;
    }

    public static NetplanYamlDocument CreateEmpty(string? renderer = null)
    {
        var root = new YamlMappingNode();
        var network = new YamlMappingNode();
        network.Set("version", new YamlScalarNode("2"));
        if (!string.IsNullOrWhiteSpace(renderer))
        {
            network.Set("renderer", new YamlScalarNode(renderer.Trim()));
        }

        root.Set("network", network);
        return new NetplanYamlDocument(new List<string>(), root);
    }

    public static NetplanYamlDocument Parse(string? yamlContent)
    {
        if (string.IsNullOrWhiteSpace(yamlContent))
        {
            return new NetplanYamlDocument(new List<string>(), new YamlMappingNode());
        }

        List<string> leadingComments = new();
        List<(int Indent, string Content)> logicalLines = TokenizeLogicalLines(yamlContent, leadingComments);
        if (logicalLines.Count == 0)
        {
            return new NetplanYamlDocument(leadingComments, new YamlMappingNode());
        }

        int index = 0;
        YamlNode parsed = ParseBlockNode(logicalLines, ref index);
        if (parsed is YamlMappingNode rootMap)
        {
            return new NetplanYamlDocument(leadingComments, rootMap);
        }

        throw new FormatException("Netplan YAML root must be a mapping.");
    }

    public int? NetworkVersion
    {
        get
        {
            if (TryGetNetworkMapping(out YamlMappingNode? net) &&
                net!.TryGetValue("version", out YamlNode? verNode) &&
                verNode is YamlScalarNode scalar &&
                int.TryParse(scalar.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ver))
            {
                return ver;
            }

            return null;
        }
        set
        {
            YamlMappingNode net = EnsureNetworkMapping();
            if (value.HasValue)
            {
                net.Set("version", new YamlScalarNode(value.Value.ToString(CultureInfo.InvariantCulture)));
            }
            else
            {
                net.Remove("version");
            }
        }
    }

    public string? Renderer
    {
        get
        {
            if (TryGetNetworkMapping(out YamlMappingNode? net) &&
                net!.TryGetValue("renderer", out YamlNode? node) &&
                node is YamlScalarNode scalar &&
                !string.IsNullOrWhiteSpace(scalar.Value))
            {
                return scalar.Value.Trim();
            }

            return null;
        }
        set
        {
            YamlMappingNode net = EnsureNetworkMapping();
            if (!string.IsNullOrWhiteSpace(value))
            {
                net.Set("renderer", new YamlScalarNode(value.Trim()));
            }
            else
            {
                net.Remove("renderer");
            }
        }
    }

    public IReadOnlyList<string> GetSectionInterfaces(string sectionName)
    {
        if (!TryGetSectionMapping(sectionName, out YamlMappingNode? section))
        {
            return Array.Empty<string>();
        }

        return section!.Entries.Select(e => e.Key).ToArray();
    }

    public bool HasInterface(string sectionName, string interfaceName)
    {
        return TryGetSectionMapping(sectionName, out YamlMappingNode? section) &&
               section!.ContainsKey(interfaceName);
    }

    public bool HasAnyInterfaceDefinitions()
    {
        foreach (string sec in new[] { "ethernets", "bridges", "vlans", "bonds", "wifis", "tunnels", "vrfs", "modems", "dummy-devices" })
        {
            if (GetSectionInterfaces(sec).Count > 0)
            {
                return true;
            }
        }

        return false;
    }

    public NetplanInterfaceConfig? GetInterfaceConfig(string sectionName, string interfaceName)
    {
        if (!TryGetSectionMapping(sectionName, out YamlMappingNode? section) ||
            !section!.TryGetValue(interfaceName, out YamlNode? ifaceNode) ||
            ifaceNode is not YamlMappingNode map)
        {
            return null;
        }

        bool? dhcp4 = GetBool(map, "dhcp4");
        bool? dhcp6 = GetBool(map, "dhcp6");
        bool? acceptRa = GetBool(map, "accept-ra");
        bool? optional = GetBool(map, "optional");
        int? mtu = GetInt(map, "mtu");
        string? mac = GetScalar(map, "macaddress");
        bool? wol = GetBool(map, "wakeonlan");
        string? gw4 = GetScalar(map, "gateway4");
        string? gw6 = GetScalar(map, "gateway6");
        string? link = GetScalar(map, "link");
        int? id = GetInt(map, "id");

        IReadOnlyList<string>? addresses = GetStringList(map, "addresses");
        IReadOnlyList<string>? linkLocal = map.TryGetValue("link-local", out YamlNode? llNode)
            ? ExtractStringList(llNode)
            : null;
        IReadOnlyList<string>? interfaces = GetStringList(map, "interfaces");

        List<NetplanRouteConfig>? routes = null;
        if (map.TryGetValue("routes", out YamlNode? routesNode) && routesNode is YamlSequenceNode routeSeq)
        {
            routes = new List<NetplanRouteConfig>();
            foreach (YamlNode item in routeSeq.Items)
            {
                if (item is not YamlMappingNode rMap)
                {
                    continue;
                }

                string? to = GetScalar(rMap, "to");
                string? via = GetScalar(rMap, "via");
                if (string.IsNullOrWhiteSpace(to) || string.IsNullOrWhiteSpace(via))
                {
                    continue;
                }

                routes.Add(new NetplanRouteConfig(
                    To: to.Trim(),
                    Via: via.Trim(),
                    Metric: GetInt(rMap, "metric"),
                    Table: GetInt(rMap, "table"),
                    Scope: GetScalar(rMap, "scope"),
                    OnLink: GetBool(rMap, "on-link")));
            }
        }

        IReadOnlyList<string>? dnsAddresses = null;
        IReadOnlyList<string>? dnsSearch = null;
        if (map.TryGetValue("nameservers", out YamlNode? nsNode) && nsNode is YamlMappingNode nsMap)
        {
            dnsAddresses = GetStringList(nsMap, "addresses");
            dnsSearch = GetStringList(nsMap, "search");
        }

        Dictionary<string, string>? parameters = null;
        if (map.TryGetValue("parameters", out YamlNode? paramNode) && paramNode is YamlMappingNode paramMap)
        {
            parameters = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach ((string pKey, YamlNode pVal, _) in paramMap.Entries)
            {
                if (pVal is YamlScalarNode sc)
                {
                    parameters[pKey] = sc.Value;
                }
            }
        }

        return new NetplanInterfaceConfig(
            Dhcp4: dhcp4,
            Dhcp6: dhcp6,
            Addresses: addresses,
            Gateway4: gw4,
            Gateway6: gw6,
            Routes: routes,
            NameserversAddresses: dnsAddresses,
            NameserversSearch: dnsSearch,
            LinkLocal: linkLocal,
            Mtu: mtu,
            MacAddress: mac,
            WakeOnLan: wol,
            Optional: optional,
            AcceptRa: acceptRa,
            Interfaces: interfaces,
            Link: link,
            Id: id,
            Parameters: parameters);
    }

    public void SetInterfaceConfig(string sectionName, string interfaceName, NetplanInterfaceConfig config)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);
        ArgumentException.ThrowIfNullOrWhiteSpace(interfaceName);
        ArgumentNullException.ThrowIfNull(config);

        YamlMappingNode net = EnsureNetworkMapping();
        if (!net.ContainsKey("version"))
        {
            net.Set("version", new YamlScalarNode("2"));
        }

        YamlMappingNode section;
        if (net.TryGetValue(sectionName, out YamlNode? secNode) && secNode is YamlMappingNode existingSec)
        {
            section = existingSec;
        }
        else
        {
            section = new YamlMappingNode();
            net.Set(sectionName, section);
        }

        YamlMappingNode ifaceMap;
        if (section.TryGetValue(interfaceName, out YamlNode? ifaceNode) && ifaceNode is YamlMappingNode existingIface)
        {
            ifaceMap = existingIface;
        }
        else
        {
            ifaceMap = new YamlMappingNode();
            section.Set(interfaceName, ifaceMap);
        }

        if (config.Dhcp4.HasValue)
        {
            ifaceMap.Set("dhcp4", new YamlScalarNode(config.Dhcp4.Value ? "true" : "false"));
        }
        else
        {
            ifaceMap.Remove("dhcp4");
        }

        if (config.Dhcp6.HasValue)
        {
            ifaceMap.Set("dhcp6", new YamlScalarNode(config.Dhcp6.Value ? "true" : "false"));
        }
        else
        {
            ifaceMap.Remove("dhcp6");
        }

        if (config.AcceptRa.HasValue)
        {
            ifaceMap.Set("accept-ra", new YamlScalarNode(config.AcceptRa.Value ? "true" : "false"));
        }
        else
        {
            ifaceMap.Remove("accept-ra");
        }

        if (config.LinkLocal is not null)
        {
            var seq = new YamlSequenceNode();
            foreach (string item in config.LinkLocal)
            {
                seq.Items.Add(new YamlScalarNode(item));
            }

            ifaceMap.Set("link-local", seq);
        }
        else
        {
            ifaceMap.Remove("link-local");
        }

        if (config.Addresses is { Count: > 0 })
        {
            var seq = new YamlSequenceNode();
            foreach (string addr in config.Addresses)
            {
                bool quote = addr.Contains(':');
                seq.Items.Add(new YamlScalarNode(addr, quote));
            }

            ifaceMap.Set("addresses", seq);
        }
        else
        {
            ifaceMap.Remove("addresses");
        }

        // Migrate deprecated gateway4/gateway6 cleanly into routes.
        ifaceMap.Remove("gateway4");
        ifaceMap.Remove("gateway6");

        var combinedRoutes = new List<NetplanRouteConfig>();
        if (config.Routes is not null)
        {
            combinedRoutes.AddRange(config.Routes);
        }

        if (!string.IsNullOrWhiteSpace(config.Gateway4))
        {
            combinedRoutes.Add(new NetplanRouteConfig("default", config.Gateway4.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(config.Gateway6))
        {
            combinedRoutes.Add(new NetplanRouteConfig("default", config.Gateway6.Trim()));
        }

        if (combinedRoutes.Count > 0)
        {
            var seq = new YamlSequenceNode();
            foreach (NetplanRouteConfig r in combinedRoutes)
            {
                var rMap = new YamlMappingNode();
                rMap.Set("to", new YamlScalarNode(r.To, r.To.Contains(':')));
                rMap.Set("via", new YamlScalarNode(r.Via, r.Via.Contains(':')));
                if (r.Metric.HasValue)
                {
                    rMap.Set("metric", new YamlScalarNode(r.Metric.Value.ToString(CultureInfo.InvariantCulture)));
                }

                if (r.Table.HasValue)
                {
                    rMap.Set("table", new YamlScalarNode(r.Table.Value.ToString(CultureInfo.InvariantCulture)));
                }

                if (!string.IsNullOrWhiteSpace(r.Scope))
                {
                    rMap.Set("scope", new YamlScalarNode(r.Scope));
                }

                if (r.OnLink.HasValue)
                {
                    rMap.Set("on-link", new YamlScalarNode(r.OnLink.Value ? "true" : "false"));
                }

                seq.Items.Add(rMap);
            }

            ifaceMap.Set("routes", seq);
        }
        else
        {
            ifaceMap.Remove("routes");
        }

        bool hasDnsAddr = config.NameserversAddresses is { Count: > 0 };
        bool hasDnsSearch = config.NameserversSearch is { Count: > 0 };
        if (hasDnsAddr || hasDnsSearch)
        {
            var nsMap = new YamlMappingNode();
            if (hasDnsAddr)
            {
                var addrSeq = new YamlSequenceNode();
                foreach (string dns in config.NameserversAddresses!)
                {
                    addrSeq.Items.Add(new YamlScalarNode(dns, dns.Contains(':')));
                }

                nsMap.Set("addresses", addrSeq);
            }

            if (hasDnsSearch)
            {
                var searchSeq = new YamlSequenceNode();
                foreach (string dom in config.NameserversSearch!)
                {
                    searchSeq.Items.Add(new YamlScalarNode(dom));
                }

                nsMap.Set("search", searchSeq);
            }

            ifaceMap.Set("nameservers", nsMap);
        }
        else
        {
            ifaceMap.Remove("nameservers");
        }

        if (config.Mtu.HasValue)
        {
            ifaceMap.Set("mtu", new YamlScalarNode(config.Mtu.Value.ToString(CultureInfo.InvariantCulture)));
        }
        else
        {
            ifaceMap.Remove("mtu");
        }

        if (!string.IsNullOrWhiteSpace(config.MacAddress))
        {
            ifaceMap.Set("macaddress", new YamlScalarNode(config.MacAddress.Trim(), preferQuoted: true));
        }
        else
        {
            ifaceMap.Remove("macaddress");
        }

        if (config.WakeOnLan.HasValue)
        {
            ifaceMap.Set("wakeonlan", new YamlScalarNode(config.WakeOnLan.Value ? "true" : "false"));
        }
        else
        {
            ifaceMap.Remove("wakeonlan");
        }

        if (config.Optional.HasValue)
        {
            ifaceMap.Set("optional", new YamlScalarNode(config.Optional.Value ? "true" : "false"));
        }

        if (config.Interfaces is { Count: > 0 })
        {
            var ifSeq = new YamlSequenceNode();
            foreach (string member in config.Interfaces)
            {
                ifSeq.Items.Add(new YamlScalarNode(member));
            }

            ifaceMap.Set("interfaces", ifSeq);
        }
        else if (sectionName is "bridges" or "bonds")
        {
            ifaceMap.Remove("interfaces");
        }

        if (!string.IsNullOrWhiteSpace(config.Link))
        {
            ifaceMap.Set("link", new YamlScalarNode(config.Link.Trim()));
        }

        if (config.Id.HasValue)
        {
            ifaceMap.Set("id", new YamlScalarNode(config.Id.Value.ToString(CultureInfo.InvariantCulture)));
        }

        if (config.Parameters is { Count: > 0 })
        {
            var paramMap = new YamlMappingNode();
            foreach (KeyValuePair<string, string> kv in config.Parameters)
            {
                paramMap.Set(kv.Key, new YamlScalarNode(kv.Value));
            }

            ifaceMap.Set("parameters", paramMap);
        }
        else if (sectionName is "bridges" or "bonds")
        {
            ifaceMap.Remove("parameters");
        }
    }

    public bool RemoveInterface(string sectionName, string interfaceName)
    {
        if (!TryGetNetworkMapping(out YamlMappingNode? net) ||
            !net!.TryGetValue(sectionName, out YamlNode? secNode) ||
            secNode is not YamlMappingNode section)
        {
            return false;
        }

        bool removed = section.Remove(interfaceName);
        if (removed && section.Entries.Count == 0)
        {
            net.Remove(sectionName);
        }

        return removed;
    }

    public string Render()
    {
        var sb = new StringBuilder();
        foreach (string comment in _leadingComments)
        {
            sb.Append(comment).Append('\n');
        }

        RenderMapping(_root, indent: 0, sb);
        return sb.ToString();
    }

    private bool TryGetNetworkMapping(out YamlMappingNode? networkMap)
    {
        if (_root.TryGetValue("network", out YamlNode? node) && node is YamlMappingNode map)
        {
            networkMap = map;
            return true;
        }

        networkMap = null;
        return false;
    }

    private YamlMappingNode EnsureNetworkMapping()
    {
        if (_root.TryGetValue("network", out YamlNode? node) && node is YamlMappingNode map)
        {
            return map;
        }

        var created = new YamlMappingNode();
        _root.Set("network", created);
        return created;
    }

    private bool TryGetSectionMapping(string sectionName, out YamlMappingNode? sectionMap)
    {
        if (TryGetNetworkMapping(out YamlMappingNode? net) &&
            net!.TryGetValue(sectionName, out YamlNode? secNode) &&
            secNode is YamlMappingNode map)
        {
            sectionMap = map;
            return true;
        }

        sectionMap = null;
        return false;
    }

    private static string? GetScalar(YamlMappingNode map, string key)
    {
        if (map.TryGetValue(key, out YamlNode? node) && node is YamlScalarNode scalar)
        {
            return scalar.Value;
        }

        return null;
    }

    private static bool? GetBool(YamlMappingNode map, string key)
    {
        string? raw = GetScalar(map, key);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return raw.Trim().ToLowerInvariant() switch
        {
            "true" or "yes" or "on" => true,
            "false" or "no" or "off" => false,
            _ => null
        };
    }

    private static int? GetInt(YamlMappingNode map, string key)
    {
        string? raw = GetScalar(map, key);
        if (raw is not null && int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int val))
        {
            return val;
        }

        return null;
    }

    private static IReadOnlyList<string>? GetStringList(YamlMappingNode map, string key)
    {
        if (!map.TryGetValue(key, out YamlNode? node))
        {
            return null;
        }

        return ExtractStringList(node);
    }

    private static IReadOnlyList<string>? ExtractStringList(YamlNode? node)
    {
        if (node is YamlSequenceNode seq)
        {
            var list = new List<string>(seq.Items.Count);
            foreach (YamlNode item in seq.Items)
            {
                if (item is YamlScalarNode sc && !string.IsNullOrWhiteSpace(sc.Value))
                {
                    list.Add(sc.Value.Trim());
                }
            }

            return list;
        }

        if (node is YamlScalarNode single && !string.IsNullOrWhiteSpace(single.Value))
        {
            return new[] { single.Value.Trim() };
        }

        return null;
    }

    private static List<(int Indent, string Content)> TokenizeLogicalLines(string yamlContent, List<string> leadingComments)
    {
        string normalized = yamlContent.Replace("\r\n", "\n", StringComparison.Ordinal);
        string[] rawLines = normalized.Split('\n');

        var result = new List<(int Indent, string Content)>();
        bool seenContent = false;
        StringBuilder? flowBuffer = null;
        int flowIndent = 0;
        int bracketDepth = 0;
        int braceDepth = 0;

        foreach (string raw in rawLines)
        {
            if (flowBuffer is not null)
            {
                string strippedContinuation = StripYamlComment(raw).Trim();
                if (strippedContinuation.Length > 0)
                {
                    flowBuffer.Append(' ').Append(strippedContinuation);
                    UpdateBracketDepth(strippedContinuation, ref bracketDepth, ref braceDepth);
                }

                if (bracketDepth <= 0 && braceDepth <= 0)
                {
                    result.Add((flowIndent, flowBuffer.ToString().TrimEnd()));
                    flowBuffer = null;
                    bracketDepth = 0;
                    braceDepth = 0;
                }

                continue;
            }

            string trimmedStart = raw.TrimStart(' ');
            if (!seenContent && (trimmedStart.Length == 0 || trimmedStart.StartsWith('#')))
            {
                if (trimmedStart.StartsWith('#'))
                {
                    leadingComments.Add(raw.TrimEnd());
                }

                continue;
            }

            if (trimmedStart == "---" || trimmedStart == "...")
            {
                continue;
            }

            int indent = 0;
            while (indent < raw.Length && raw[indent] == ' ')
            {
                indent++;
            }

            if (indent < raw.Length && raw[indent] == '\t')
            {
                throw new FormatException("Tabs are not allowed for indentation in Netplan YAML.");
            }

            string withoutComment = StripYamlComment(raw[indent..]).TrimEnd();
            if (string.IsNullOrWhiteSpace(withoutComment))
            {
                continue;
            }

            seenContent = true;
            UpdateBracketDepth(withoutComment, ref bracketDepth, ref braceDepth);
            if (bracketDepth > 0 || braceDepth > 0)
            {
                flowBuffer = new StringBuilder(withoutComment);
                flowIndent = indent;
            }
            else
            {
                result.Add((indent, withoutComment));
            }
        }

        if (flowBuffer is not null)
        {
            result.Add((flowIndent, flowBuffer.ToString().TrimEnd()));
        }

        return result;
    }

    private static string StripYamlComment(string line)
    {
        bool inSingle = false;
        bool inDouble = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '\'' && !inDouble)
            {
                if (inSingle && i + 1 < line.Length && line[i + 1] == '\'')
                {
                    i++;
                    continue;
                }

                inSingle = !inSingle;
            }
            else if (c == '"' && !inSingle)
            {
                if (!IsEscaped(line, i))
                {
                    inDouble = !inDouble;
                }
            }
            else if (c == '#' && !inSingle && !inDouble)
            {
                if (i == 0 || char.IsWhiteSpace(line[i - 1]))
                {
                    return line[..i];
                }
            }
        }

        return line;
    }

    private static void UpdateBracketDepth(string text, ref int bracketDepth, ref int braceDepth)
    {
        bool inSingle = false;
        bool inDouble = false;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '\'' && !inDouble)
            {
                inSingle = !inSingle;
                continue;
            }

            if (c == '"' && !inSingle)
            {
                if (!IsEscaped(text, i))
                {
                    inDouble = !inDouble;
                }

                continue;
            }

            if (inSingle || inDouble)
            {
                continue;
            }

            switch (c)
            {
                case '[':
                    bracketDepth++;
                    break;
                case ']':
                    bracketDepth = Math.Max(0, bracketDepth - 1);
                    break;
                case '{':
                    braceDepth++;
                    break;
                case '}':
                    braceDepth = Math.Max(0, braceDepth - 1);
                    break;
            }
        }
    }

    private static YamlNode ParseBlockNode(List<(int Indent, string Content)> lines, ref int index)
    {
        (int indent, string content) = lines[index];
        if (IsSequenceDash(content))
        {
            return ParseSequence(lines, ref index, indent);
        }

        if (TrySplitMapping(content, out _, out _, out _))
        {
            return ParseMapping(lines, ref index, indent);
        }

        index++;
        return ParseFlowOrScalar(content);
    }

    private static YamlMappingNode ParseMapping(List<(int Indent, string Content)> lines, ref int index, int mapIndent)
    {
        var map = new YamlMappingNode();
        while (index < lines.Count)
        {
            (int indent, string content) = lines[index];
            if (indent != mapIndent || IsSequenceDash(content))
            {
                break;
            }

            if (!TrySplitMapping(content, out string key, out string valRaw, out bool keyQuoted))
            {
                break;
            }

            index++;
            if (valRaw.Length > 0)
            {
                map.Set(key, ParseFlowOrScalar(valRaw), keyQuoted);
            }
            else if (index < lines.Count &&
                     (lines[index].Indent > mapIndent ||
                      (lines[index].Indent == mapIndent && IsSequenceDash(lines[index].Content))))
            {
                map.Set(key, ParseBlockNode(lines, ref index), keyQuoted);
            }
            else
            {
                map.Set(key, new YamlMappingNode(), keyQuoted);
            }
        }

        return map;
    }

    private static YamlSequenceNode ParseSequence(List<(int Indent, string Content)> lines, ref int index, int seqIndent)
    {
        var seq = new YamlSequenceNode();
        while (index < lines.Count)
        {
            (int indent, string content) = lines[index];
            if (indent != seqIndent || !IsSequenceDash(content))
            {
                break;
            }

            string afterDashRaw = content.Length > 1 ? content[1..] : string.Empty;
            int spacesAfterDash = 0;
            while (spacesAfterDash < afterDashRaw.Length && afterDashRaw[spacesAfterDash] == ' ')
            {
                spacesAfterDash++;
            }

            string afterDash = afterDashRaw[spacesAfterDash..];
            index++;

            if (afterDash.Length == 0)
            {
                if (index < lines.Count && lines[index].Indent > seqIndent)
                {
                    seq.Items.Add(ParseBlockNode(lines, ref index));
                }
                else
                {
                    seq.Items.Add(new YamlScalarNode(string.Empty));
                }
            }
            else if (afterDash[0] is '[' or '{')
            {
                seq.Items.Add(ParseFlowOrScalar(afterDash));
            }
            else if (TrySplitMapping(afterDash, out string firstKey, out string firstValRaw, out bool firstKeyQuoted))
            {
                int entryIndent = seqIndent + 1 + spacesAfterDash;
                var itemMap = new YamlMappingNode();

                if (firstValRaw.Length > 0)
                {
                    itemMap.Set(firstKey, ParseFlowOrScalar(firstValRaw), firstKeyQuoted);
                }
                else if (index < lines.Count &&
                         (lines[index].Indent > entryIndent ||
                          (lines[index].Indent == entryIndent && IsSequenceDash(lines[index].Content))))
                {
                    itemMap.Set(firstKey, ParseBlockNode(lines, ref index), firstKeyQuoted);
                }
                else
                {
                    itemMap.Set(firstKey, new YamlMappingNode(), firstKeyQuoted);
                }

                while (index < lines.Count && lines[index].Indent == entryIndent && !IsSequenceDash(lines[index].Content))
                {
                    if (!TrySplitMapping(lines[index].Content, out string sibKey, out string sibValRaw, out bool sibKeyQuoted))
                    {
                        break;
                    }

                    index++;
                    if (sibValRaw.Length > 0)
                    {
                        itemMap.Set(sibKey, ParseFlowOrScalar(sibValRaw), sibKeyQuoted);
                    }
                    else if (index < lines.Count &&
                             (lines[index].Indent > entryIndent ||
                              (lines[index].Indent == entryIndent && IsSequenceDash(lines[index].Content))))
                    {
                        itemMap.Set(sibKey, ParseBlockNode(lines, ref index), sibKeyQuoted);
                    }
                    else
                    {
                        itemMap.Set(sibKey, new YamlMappingNode(), sibKeyQuoted);
                    }
                }

                seq.Items.Add(itemMap);
            }
            else
            {
                seq.Items.Add(ParseFlowOrScalar(afterDash));
            }
        }

        return seq;
    }

    private static bool IsSequenceDash(string content)
    {
        return content == "-" || (content.Length >= 2 && content[0] == '-' && content[1] == ' ');
    }

    private static bool TrySplitMapping(string content, out string key, out string valRaw, out bool keyQuoted)
    {
        key = string.Empty;
        valRaw = string.Empty;
        keyQuoted = false;
        if (string.IsNullOrEmpty(content) || content[0] is '[' or '{')
        {
            return false;
        }

        int pos = 0;
        string parsedKey;
        if (content[0] is '"' or '\'')
        {
            keyQuoted = true;
            parsedKey = ReadQuotedToken(content, ref pos);
            while (pos < content.Length && content[pos] == ' ')
            {
                pos++;
            }

            if (pos >= content.Length || content[pos] != ':')
            {
                return false;
            }
        }
        else
        {
            int colonIdx = -1;
            for (int i = 0; i < content.Length; i++)
            {
                if (content[i] == ':' && (i + 1 == content.Length || char.IsWhiteSpace(content[i + 1])))
                {
                    colonIdx = i;
                    break;
                }
            }

            if (colonIdx <= 0)
            {
                return false;
            }

            string rawKey = content[..colonIdx].TrimEnd();
            if (rawKey.Contains(':'))
            {
                return false;
            }

            parsedKey = rawKey;
            pos = colonIdx;
        }

        if (pos + 1 < content.Length && !char.IsWhiteSpace(content[pos + 1]))
        {
            return false;
        }

        key = parsedKey;
        valRaw = pos + 1 < content.Length ? content[(pos + 1)..].Trim() : string.Empty;
        return key.Length > 0;
    }

    private static YamlNode ParseFlowOrScalar(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.Length == 0)
        {
            return new YamlScalarNode(string.Empty);
        }

        if (trimmed.StartsWith('['))
        {
            int idx = 0;
            return ParseFlowSequence(trimmed, ref idx);
        }

        if (trimmed.StartsWith('{'))
        {
            int idx = 0;
            return ParseFlowMapping(trimmed, ref idx);
        }

        return ParseScalarToken(trimmed);
    }

    private static YamlSequenceNode ParseFlowSequence(string text, ref int idx)
    {
        var seq = new YamlSequenceNode();
        idx++; // skip '['
        SkipWhitespace(text, ref idx);
        if (idx < text.Length && text[idx] == ']')
        {
            idx++;
            return seq;
        }

        while (idx < text.Length)
        {
            SkipWhitespace(text, ref idx);
            if (idx >= text.Length || text[idx] == ']')
            {
                if (idx < text.Length) idx++;
                break;
            }

            seq.Items.Add(ParseFlowElement(text, ref idx, stopChars: [',', ']']));
            SkipWhitespace(text, ref idx);
            if (idx < text.Length && text[idx] == ',')
            {
                idx++;
                continue;
            }

            if (idx < text.Length && text[idx] == ']')
            {
                idx++;
                break;
            }
        }

        return seq;
    }

    private static YamlMappingNode ParseFlowMapping(string text, ref int idx)
    {
        var map = new YamlMappingNode();
        idx++; // skip '{'
        SkipWhitespace(text, ref idx);
        if (idx < text.Length && text[idx] == '}')
        {
            idx++;
            return map;
        }

        while (idx < text.Length)
        {
            SkipWhitespace(text, ref idx);
            if (idx >= text.Length || text[idx] == '}')
            {
                if (idx < text.Length) idx++;
                break;
            }

            bool keyQuoted = false;
            string key;
            if (text[idx] is '"' or '\'')
            {
                keyQuoted = true;
                key = ReadQuotedToken(text, ref idx);
            }
            else
            {
                int start = idx;
                while (idx < text.Length && text[idx] != ':' && text[idx] != '}')
                {
                    idx++;
                }

                key = text[start..idx].Trim();
            }

            SkipWhitespace(text, ref idx);
            if (idx < text.Length && text[idx] == ':')
            {
                idx++;
            }

            SkipWhitespace(text, ref idx);
            YamlNode val = ParseFlowElement(text, ref idx, stopChars: [',', '}']);
            if (key.Length > 0)
            {
                map.Set(key, val, keyQuoted);
            }

            SkipWhitespace(text, ref idx);
            if (idx < text.Length && text[idx] == ',')
            {
                idx++;
                continue;
            }

            if (idx < text.Length && text[idx] == '}')
            {
                idx++;
                break;
            }
        }

        return map;
    }

    private static YamlNode ParseFlowElement(string text, ref int idx, char[] stopChars)
    {
        SkipWhitespace(text, ref idx);
        if (idx >= text.Length)
        {
            return new YamlScalarNode(string.Empty);
        }

        if (text[idx] == '[')
        {
            return ParseFlowSequence(text, ref idx);
        }

        if (text[idx] == '{')
        {
            return ParseFlowMapping(text, ref idx);
        }

        if (text[idx] is '"' or '\'')
        {
            string val = ReadQuotedToken(text, ref idx);
            return new YamlScalarNode(val, preferQuoted: true);
        }

        int start = idx;
        while (idx < text.Length && Array.IndexOf(stopChars, text[idx]) < 0)
        {
            idx++;
        }

        string raw = text[start..idx].Trim();
        return new YamlScalarNode(raw);
    }

    private static YamlScalarNode ParseScalarToken(string raw)
    {
        if (raw.Length >= 2 && raw[0] is '"' or '\'')
        {
            int pos = 0;
            string unquoted = ReadQuotedToken(raw, ref pos);
            return new YamlScalarNode(unquoted, preferQuoted: true);
        }

        return new YamlScalarNode(raw, preferQuoted: false);
    }

    private static string ReadQuotedToken(string text, ref int idx)
    {
        char quote = text[idx++];
        var sb = new StringBuilder();
        while (idx < text.Length)
        {
            char c = text[idx++];
            if (quote == '\'' && c == '\'')
            {
                if (idx < text.Length && text[idx] == '\'')
                {
                    sb.Append('\'');
                    idx++;
                    continue;
                }

                break;
            }

            if (quote == '"' && c == '\\' && idx < text.Length)
            {
                char esc = text[idx++];
                sb.Append(esc switch
                {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '\\' => '\\',
                    '"' => '"',
                    _ => esc
                });
                continue;
            }

            if (c == quote)
            {
                break;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static void SkipWhitespace(string text, ref int idx)
    {
        while (idx < text.Length && char.IsWhiteSpace(text[idx]))
        {
            idx++;
        }
    }

    private static bool IsEscaped(string text, int index)
    {
        int backslashes = 0;
        for (int i = index - 1; i >= 0 && text[i] == '\\'; i--)
        {
            backslashes++;
        }

        return (backslashes % 2) == 1;
    }

    private static void RenderMapping(YamlMappingNode map, int indent, StringBuilder sb)
    {
        string prefix = new(' ', indent);
        foreach ((string key, YamlNode value, bool preferQuotedKey) in map.Entries)
        {
            string renderedKey = FormatScalar(key, preferQuoted: preferQuotedKey, isKey: true);
            if (value is YamlScalarNode sc)
            {
                sb.Append(prefix).Append(renderedKey).Append(": ").Append(FormatScalar(sc.Value, sc.PreferQuoted, isKey: false)).Append('\n');
            }
            else if (value is YamlSequenceNode seq)
            {
                if (seq.Items.Count == 0)
                {
                    sb.Append(prefix).Append(renderedKey).Append(": []\n");
                }
                else
                {
                    sb.Append(prefix).Append(renderedKey).Append(":\n");
                    RenderSequence(seq, indent + 2, sb);
                }
            }
            else if (value is YamlMappingNode childMap)
            {
                if (childMap.Entries.Count == 0)
                {
                    sb.Append(prefix).Append(renderedKey).Append(": {}\n");
                }
                else
                {
                    sb.Append(prefix).Append(renderedKey).Append(":\n");
                    RenderMapping(childMap, indent + 2, sb);
                }
            }
        }
    }

    private static void RenderSequence(YamlSequenceNode seq, int indent, StringBuilder sb)
    {
        string prefix = new(' ', indent);
        foreach (YamlNode item in seq.Items)
        {
            if (item is YamlScalarNode sc)
            {
                sb.Append(prefix).Append("- ").Append(FormatScalar(sc.Value, sc.PreferQuoted, isKey: false)).Append('\n');
            }
            else if (item is YamlMappingNode itemMap)
            {
                if (itemMap.Entries.Count == 0)
                {
                    sb.Append(prefix).Append("- {}\n");
                    continue;
                }

                for (int i = 0; i < itemMap.Entries.Count; i++)
                {
                    (string k, YamlNode v, bool kQuoted) = itemMap.Entries[i];
                    string renderedKey = FormatScalar(k, preferQuoted: kQuoted, isKey: true);
                    string linePrefix = i == 0 ? prefix + "- " : new string(' ', indent + 2);
                    if (v is YamlScalarNode vSc)
                    {
                        sb.Append(linePrefix).Append(renderedKey).Append(": ").Append(FormatScalar(vSc.Value, vSc.PreferQuoted, isKey: false)).Append('\n');
                    }
                    else if (v is YamlSequenceNode vSeq)
                    {
                        if (vSeq.Items.Count == 0)
                        {
                            sb.Append(linePrefix).Append(renderedKey).Append(": []\n");
                        }
                        else
                        {
                            sb.Append(linePrefix).Append(renderedKey).Append(":\n");
                            RenderSequence(vSeq, indent + 4, sb);
                        }
                    }
                    else if (v is YamlMappingNode vMap)
                    {
                        if (vMap.Entries.Count == 0)
                        {
                            sb.Append(linePrefix).Append(renderedKey).Append(": {}\n");
                        }
                        else
                        {
                            sb.Append(linePrefix).Append(renderedKey).Append(":\n");
                            RenderMapping(vMap, indent + 4, sb);
                        }
                    }
                }
            }
            else if (item is YamlSequenceNode nestedSeq)
            {
                if (nestedSeq.Items.Count == 0)
                {
                    sb.Append(prefix).Append("- []\n");
                }
                else
                {
                    sb.Append(prefix).Append("-\n");
                    RenderSequence(nestedSeq, indent + 2, sb);
                }
            }
        }
    }

    private static string FormatScalar(string value, bool preferQuoted, bool isKey)
    {
        if (value.Length == 0)
        {
            return "\"\"";
        }

        bool needsQuotes = preferQuoted ||
                           char.IsWhiteSpace(value[0]) ||
                           char.IsWhiteSpace(value[^1]) ||
                           value[^1] == ':' ||
                           value.Contains('#', StringComparison.Ordinal) ||
                           value.Contains(": ", StringComparison.Ordinal) ||
                           value.Contains('\n', StringComparison.Ordinal) ||
                           value.Contains('\r', StringComparison.Ordinal) ||
                           value.Contains('\t', StringComparison.Ordinal) ||
                           value[0] is '-' or '[' or ']' or '{' or '}' or '*' or '&' or '!' or '?' or '|' or '>' or '@' or '`' or '"' or '\'';

        if (isKey && value.Contains(':'))
        {
            needsQuotes = true;
        }

        if (!needsQuotes)
        {
            return value;
        }

        string escaped = value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal)
            .Replace("\r", "\\r", StringComparison.Ordinal)
            .Replace("\t", "\\t", StringComparison.Ordinal);
        return $"\"{escaped}\"";
    }
}
