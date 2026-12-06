using System.Globalization;
using System.Net;

namespace UTools.Modules.Network.Internal;

internal sealed record ParsedEthtoolInfo(
    int? SpeedMbps,
    string? Duplex,
    bool? AutoNegotiation,
    bool? WakeOnLanEnabled,
    bool? WakeOnLanSupported);

internal sealed record ParsedHostnameInfo(
    string StaticHostname,
    string? TransientHostname,
    string? PrettyHostname);

internal sealed record ParsedDnsState(
    IReadOnlyList<string> DnsServers,
    IReadOnlyList<string> SearchDomains);

internal static class NetworkSystemParsers
{
    public static string ResolveSystemBinary(string fallbackName, params string[] candidatePaths)
    {
        if (OperatingSystem.IsLinux())
        {
            foreach (string path in candidatePaths)
            {
                if (File.Exists(path))
                {
                    return path;
                }
            }
        }

        return fallbackName;
    }

    public static string? FindExistingLinuxBinary(params string[] candidatePaths)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        foreach (string path in candidatePaths)
        {
            if (File.Exists(path))
            {
                return path;
            }
        }

        return null;
    }

    public static ParsedEthtoolInfo ParseEthtoolOutput(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return new ParsedEthtoolInfo(null, null, null, null, null);
        }

        int? speedMbps = null;
        string? duplex = null;
        bool? autoNeg = null;
        bool? wolEnabled = null;
        bool? wolSupported = null;

        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = rawLine.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string key = rawLine[..colon].Trim();
            string val = rawLine[(colon + 1)..].Trim();

            if (key.Equals("Speed", StringComparison.OrdinalIgnoreCase))
            {
                if (TryParseEthtoolSpeed(val, out int speed))
                {
                    speedMbps = speed;
                }
            }
            else if (key.Equals("Duplex", StringComparison.OrdinalIgnoreCase))
            {
                if (!val.Contains("unknown", StringComparison.OrdinalIgnoreCase))
                {
                    duplex = val.ToLowerInvariant();
                }
            }
            else if (key.Equals("Auto-negotiation", StringComparison.OrdinalIgnoreCase))
            {
                if (val.Equals("on", StringComparison.OrdinalIgnoreCase))
                {
                    autoNeg = true;
                }
                else if (val.Equals("off", StringComparison.OrdinalIgnoreCase))
                {
                    autoNeg = false;
                }
            }
            else if (key.Equals("Supports Wake-on", StringComparison.OrdinalIgnoreCase))
            {
                wolSupported = val.Contains('g') && !val.Equals("d", StringComparison.OrdinalIgnoreCase);
            }
            else if (key.Equals("Wake-on", StringComparison.OrdinalIgnoreCase))
            {
                if (val.Contains('g'))
                {
                    wolEnabled = true;
                }
                else if (val.Contains('d'))
                {
                    wolEnabled = false;
                }
            }
        }

        return new ParsedEthtoolInfo(speedMbps, duplex, autoNeg, wolEnabled, wolSupported);
    }

    public static string? ParseEthtoolDriver(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return null;
        }

        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = rawLine.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string key = rawLine[..colon].Trim();
            if (key.Equals("driver", StringComparison.OrdinalIgnoreCase))
            {
                string val = rawLine[(colon + 1)..].Trim();
                return val.Length > 0 ? val : null;
            }
        }

        return null;
    }

    public static ParsedHostnameInfo ParseHostnamectlStatus(string? stdOut, string? fallbackHostname = null)
    {
        string? staticHost = null;
        string? transientHost = null;
        string? prettyHost = null;

        if (!string.IsNullOrWhiteSpace(stdOut))
        {
            foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                int colon = rawLine.IndexOf(':');
                if (colon <= 0)
                {
                    continue;
                }

                string key = rawLine[..colon].Trim();
                string val = rawLine[(colon + 1)..].Trim();
                if (val.Length == 0 || val is "(unset)" or "n/a")
                {
                    continue;
                }

                if (key.Equals("Static hostname", StringComparison.OrdinalIgnoreCase))
                {
                    staticHost = val;
                }
                else if (key.Equals("Transient hostname", StringComparison.OrdinalIgnoreCase))
                {
                    transientHost = val;
                }
                else if (key.Equals("Pretty hostname", StringComparison.OrdinalIgnoreCase))
                {
                    prettyHost = val;
                }
            }
        }

        string effectiveStatic = staticHost
                                 ?? transientHost
                                 ?? (!string.IsNullOrWhiteSpace(fallbackHostname) ? fallbackHostname.Trim() : "localhost");
        return new ParsedHostnameInfo(effectiveStatic, transientHost, prettyHost);
    }

    public static ParsedDnsState ParseResolvConf(string? content)
    {
        var servers = new List<string>();
        var search = new List<string>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return new ParsedDnsState(servers, search);
        }

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            int hashIdx = line.IndexOf('#');
            if (hashIdx >= 0)
            {
                line = line[..hashIdx].Trim();
            }

            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2)
            {
                continue;
            }

            if (tokens[0].Equals("nameserver", StringComparison.OrdinalIgnoreCase))
            {
                string ipCandidate = tokens[1];
                int pctIdx = ipCandidate.IndexOf('%');
                if (pctIdx > 0)
                {
                    ipCandidate = ipCandidate[..pctIdx];
                }

                if (IPAddress.TryParse(ipCandidate, out IPAddress? parsed) &&
                    !servers.Contains(parsed.ToString(), StringComparer.Ordinal))
                {
                    servers.Add(parsed.ToString());
                }
            }
            else if (tokens[0].Equals("search", StringComparison.OrdinalIgnoreCase) ||
                     tokens[0].Equals("domain", StringComparison.OrdinalIgnoreCase))
            {
                for (int i = 1; i < tokens.Length; i++)
                {
                    if (!search.Contains(tokens[i], StringComparer.OrdinalIgnoreCase))
                    {
                        search.Add(tokens[i]);
                    }
                }
            }
        }

        return new ParsedDnsState(servers, search);
    }

    public static ParsedDnsState ParseResolvectlStatus(string? stdOut)
    {
        var servers = new List<string>();
        var search = new List<string>();
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return new ParsedDnsState(servers, search);
        }

        string currentSection = string.Empty;
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = rawLine.IndexOf(':');
            string body;
            if (colon > 0)
            {
                string key = rawLine[..colon].Trim();
                body = rawLine[(colon + 1)..].Trim();
                currentSection = key;
            }
            else
            {
                body = rawLine.Trim();
            }

            if (currentSection.Contains("DNS Servers", StringComparison.OrdinalIgnoreCase) ||
                currentSection.Equals("Current DNS Server", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string tok in body.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                {
                    int hash = tok.IndexOf('#');
                    string clean = hash > 0 ? tok[..hash] : tok;
                    int pct = clean.IndexOf('%');
                    if (pct > 0) clean = clean[..pct];
                    if (IPAddress.TryParse(clean, out IPAddress? ip) &&
                        !servers.Contains(ip.ToString(), StringComparer.Ordinal))
                    {
                        servers.Add(ip.ToString());
                    }
                }
            }
            else if (currentSection.Contains("DNS Domain", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string tok in body.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                {
                    string clean = tok.TrimStart('~');
                    if (clean.Length > 0 && !clean.Equals(".", StringComparison.Ordinal) &&
                        !search.Contains(clean, StringComparer.OrdinalIgnoreCase))
                    {
                        search.Add(clean);
                    }
                }
            }
        }

        return new ParsedDnsState(servers, search);
    }

    public static IReadOnlyList<DnsRecordEntry> ParseDigOutput(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return Array.Empty<DnsRecordEntry>();
        }

        var records = new List<DnsRecordEntry>();
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            string[] tokens = line.Split((char[]?)null, 5, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 5)
            {
                continue;
            }

            string name = tokens[0].TrimEnd('.');
            if (!int.TryParse(tokens[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int ttl))
            {
                continue;
            }

            // tokens[2] is usually CLASS ("IN")
            string recType = tokens[3].ToUpperInvariant();
            string value = tokens[4].Trim();
            records.Add(new DnsRecordEntry(name, recType, ttl, value));
        }

        return records;
    }

    public static IReadOnlyList<DnsRecordEntry> ParseNslookupOutput(string? stdOut, string query, string requestedType)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return Array.Empty<DnsRecordEntry>();
        }

        var records = new List<DnsRecordEntry>();
        bool pastHeader = false;
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.StartsWith("Non-authoritative answer", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("Authoritative answer", StringComparison.OrdinalIgnoreCase))
            {
                pastHeader = true;
                continue;
            }

            if (!pastHeader)
            {
                if (line.StartsWith("Name:", StringComparison.OrdinalIgnoreCase))
                {
                    pastHeader = true;
                }

                continue;
            }

            if (line.StartsWith("Address:", StringComparison.OrdinalIgnoreCase))
            {
                string val = line["Address:".Length..].Trim();
                if (val.Length > 0)
                {
                    string rType = val.Contains(':') ? "AAAA" : "A";
                    records.Add(new DnsRecordEntry(query, rType, null, val));
                }
            }
            else if (line.Contains('=', StringComparison.Ordinal))
            {
                int eq = line.IndexOf('=');
                string val = line[(eq + 1)..].Trim();
                if (val.Length > 0)
                {
                    records.Add(new DnsRecordEntry(query, requestedType, null, val));
                }
            }
        }

        return records;
    }

    public static IReadOnlyList<DnsRecordEntry> ParseResolvectlQueryOutput(string? stdOut, string query, string requestedType)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return Array.Empty<DnsRecordEntry>();
        }

        var records = new List<DnsRecordEntry>();
        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.StartsWith("--", StringComparison.Ordinal))
            {
                continue;
            }

            int colon = line.IndexOf(':');
            if (colon > 0)
            {
                string rhs = line[(colon + 1)..].Trim();
                if (rhs.Length == 0)
                {
                    continue;
                }

                // Example: "example.com: 93.184.216.34" or "example.com IN MX 10 mail.example.com"
                string[] parts = rhs.Split(" -- ", StringSplitOptions.None);
                string mainPart = parts[0].Trim();
                foreach (string tok in mainPart.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (IPAddress.TryParse(tok, out IPAddress? ip))
                    {
                        string t = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "AAAA" : "A";
                        records.Add(new DnsRecordEntry(query, t, null, ip.ToString()));
                    }
                }

                if (records.Count == 0)
                {
                    records.Add(new DnsRecordEntry(query, requestedType, null, mainPart));
                }
            }
        }

        return records;
    }

    private static bool TryParseEthtoolSpeed(string val, out int speedMbps)
    {
        speedMbps = 0;
        if (string.IsNullOrWhiteSpace(val) || val.Contains("unknown", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        int digitsEnd = 0;
        while (digitsEnd < val.Length && char.IsAsciiDigit(val[digitsEnd]))
        {
            digitsEnd++;
        }

        if (digitsEnd == 0 || !int.TryParse(val[..digitsEnd], NumberStyles.Integer, CultureInfo.InvariantCulture, out int num))
        {
            return false;
        }

        string unit = val[digitsEnd..].Trim().ToLowerInvariant();
        if (unit.StartsWith("gb/s", StringComparison.Ordinal))
        {
            speedMbps = num * 1000;
            return true;
        }

        speedMbps = num;
        return true;
    }
}
