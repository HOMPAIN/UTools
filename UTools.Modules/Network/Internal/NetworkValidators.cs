using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text.RegularExpressions;

namespace UTools.Modules.Network.Internal;

internal static partial class NetworkValidators
{
    [GeneratedRegex(@"\A[A-Za-z0-9_][A-Za-z0-9._-]{0,14}\z", RegexOptions.CultureInvariant)]
    private static partial Regex InterfaceNameRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostLabelRegex();

    [GeneratedRegex(@"\A[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}\z", RegexOptions.CultureInvariant)]
    private static partial Regex MacAddressRegex();

    private static readonly HashSet<string> AllowedDnsRecordTypes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "SRV", "CAA", "ANY"
        };

    public static bool ValidateInterfaceName(
        string? name,
        out string normalized,
        out string? error,
        bool forbidLoopback = false)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(name))
        {
            error = "Имя сетевого интерфейса не может быть пустым.";
            return false;
        }

        string trimmed = name.Trim();
        if (ContainsControlOrWhitespace(trimmed))
        {
            error = "Имя сетевого интерфейса содержит недопустимые пробелы или управляющие символы.";
            return false;
        }

        if (trimmed is "." or ".." or "all" or "default" ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            !InterfaceNameRegex().IsMatch(trimmed))
        {
            error = $"Недопустимое имя сетевого интерфейса '{name}'. Ожидается до 15 символов [A-Za-z0-9._-], начинающихся с буквы, цифры или '_'.";
            return false;
        }

        if (forbidLoopback && string.Equals(trimmed, "lo", StringComparison.OrdinalIgnoreCase))
        {
            error = "Операция запрещена для системного loopback-интерфейса 'lo'.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateIpv4Address(string? value, out IPAddress parsed, out string? error)
    {
        parsed = IPAddress.None;
        if (string.IsNullOrWhiteSpace(value))
        {
            error = "IPv4-адрес не может быть пустым.";
            return false;
        }

        string trimmed = value.Trim();
        if (ContainsControlOrWhitespace(trimmed) || trimmed.Contains('/') || trimmed.Contains(':'))
        {
            error = $"Некорректный IPv4-адрес '{value}'.";
            return false;
        }

        if (trimmed.Split('.').Length != 4 ||
            !IPAddress.TryParse(trimmed, out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork)
        {
            error = $"Некорректный IPv4-адрес '{value}'.";
            return false;
        }

        parsed = ip;
        error = null;
        return true;
    }

    public static bool ValidateIpv6Address(string? value, out IPAddress parsed, out string? error)
    {
        parsed = IPAddress.IPv6None;
        if (string.IsNullOrWhiteSpace(value))
        {
            error = "IPv6-адрес не может быть пустым.";
            return false;
        }

        string trimmed = value.Trim();
        if (ContainsControlOrWhitespace(trimmed) ||
            trimmed.Contains('/') ||
            trimmed.Contains('%') ||
            !trimmed.Contains(':') ||
            !IPAddress.TryParse(trimmed, out IPAddress? ip) ||
            ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            error = $"Некорректный IPv6-адрес '{value}'.";
            return false;
        }

        parsed = ip;
        error = null;
        return true;
    }

    public static bool ValidateIpAddress(string? value, out IPAddress parsed, out bool isIpv6, out string? error)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            parsed = IPAddress.None;
            isIpv6 = false;
            error = "IP-адрес не может быть пустым.";
            return false;
        }

        string trimmed = value.Trim();
        if (trimmed.Contains(':'))
        {
            isIpv6 = true;
            return ValidateIpv6Address(trimmed, out parsed, out error);
        }

        isIpv6 = false;
        return ValidateIpv4Address(trimmed, out parsed, out error);
    }

    public static bool ValidateCidr(
        string? cidr,
        bool? expectIpv6,
        out string normalized,
        out IPAddress address,
        out int prefixLength,
        out bool isIpv6,
        out string? error,
        bool allowZeroPrefix = false)
    {
        normalized = string.Empty;
        address = IPAddress.None;
        prefixLength = 0;
        isIpv6 = false;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            error = "CIDR-адрес не может быть пустым.";
            return false;
        }

        string trimmed = cidr.Trim();
        if (ContainsControlOrWhitespace(trimmed))
        {
            error = $"Некорректный CIDR-адрес '{cidr}'.";
            return false;
        }

        string[] parts = trimmed.Split('/');
        if (parts.Length != 2)
        {
            error = $"CIDR-адрес '{cidr}' должен иметь формат <IP>/<префикс>.";
            return false;
        }

        if (!ValidateIpAddress(parts[0], out address, out isIpv6, out error))
        {
            return false;
        }

        if (expectIpv6.HasValue && isIpv6 != expectIpv6.Value)
        {
            error = expectIpv6.Value
                ? $"Ожидался IPv6 CIDR-адрес, получено '{cidr}'."
                : $"Ожидался IPv4 CIDR-адрес, получено '{cidr}'.";
            return false;
        }

        int minPrefix = allowZeroPrefix ? 0 : 1;
        int maxPrefix = isIpv6 ? 128 : 32;
        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength) ||
            prefixLength < minPrefix ||
            prefixLength > maxPrefix)
        {
            error = $"Недопустимая длина префикса в '{cidr}' (допустимо {minPrefix}..{maxPrefix}).";
            return false;
        }

        normalized = $"{address}/{prefixLength.ToString(CultureInfo.InvariantCulture)}";
        error = null;
        return true;
    }

    public static bool TryParseIpv4MaskOrPrefix(string? input, out int prefixLength, out string? error)
    {
        prefixLength = 0;
        if (string.IsNullOrWhiteSpace(input))
        {
            error = "Маска подсети или префикс IPv4 не может быть пустой.";
            return false;
        }

        string trimmed = input.Trim();
        if (ContainsControlOrWhitespace(trimmed))
        {
            error = $"Некорректная маска подсети или префикс '{input}'.";
            return false;
        }

        if (trimmed.Contains('.'))
        {
            if (!ValidateIpv4Address(trimmed, out IPAddress maskIp, out _))
            {
                error = $"Некорректная маска подсети IPv4 '{input}'. Ожидается, например, 255.255.255.0 или /24.";
                return false;
            }

            byte[] bytes = maskIp.GetAddressBytes();
            uint maskVal = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
            uint inverted = ~maskVal;
            if (maskVal == 0 || (inverted & (inverted + 1u)) != 0)
            {
                error = $"Маска подсети '{input}' не является непрерывной (примеры корректных масок: 255.255.255.0, 255.255.0.0).";
                return false;
            }

            prefixLength = BitOperations.LeadingZeroCount(inverted);
            error = null;
            return true;
        }

        string prefixText = trimmed.StartsWith('/') ? trimmed[1..] : trimmed;
        if (prefixText.Length == 0 ||
            !int.TryParse(prefixText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPrefix) ||
            parsedPrefix is < 1 or > 32)
        {
            error = $"Длина префикса IPv4 должна быть в диапазоне 1..32 (получено '{input}').";
            return false;
        }

        prefixLength = parsedPrefix;
        error = null;
        return true;
    }

    public static string PrefixLengthToIpv4Mask(int prefixLength)
    {
        if (prefixLength is < 0 or > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "IPv4 prefix length must be between 0 and 32.");
        }

        uint mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        Span<byte> bytes =
        [
            (byte)(mask >> 24),
            (byte)(mask >> 16),
            (byte)(mask >> 8),
            (byte)mask
        ];
        return new IPAddress(bytes).ToString();
    }

    public static bool ValidateVlanId(int vlanId, out string? error)
    {
        if (vlanId is < 1 or > 4094)
        {
            error = $"Недопустимый VLAN ID {vlanId}. Допустимый диапазон: 1..4094.";
            return false;
        }

        error = null;
        return true;
    }

    public static bool ValidateMtu(int mtu, out string? error)
    {
        if (mtu is < 68 or > 65535)
        {
            error = $"Недопустимое значение MTU {mtu}. Допустимый диапазон: 68..65535.";
            return false;
        }

        error = null;
        return true;
    }

    public static bool ValidateMacAddress(string? mac, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(mac))
        {
            error = "MAC-адрес не может быть пустым.";
            return false;
        }

        string trimmed = mac.Trim();
        if (!MacAddressRegex().IsMatch(trimmed))
        {
            error = $"Некорректный MAC-адрес '{mac}'. Ожидается формат AA:BB:CC:DD:EE:FF.";
            return false;
        }

        string candidate = trimmed.Replace('-', ':').ToLowerInvariant();
        if (candidate is "00:00:00:00:00:00" or "ff:ff:ff:ff:ff:ff")
        {
            error = $"MAC-адрес '{candidate}' не может быть нулевым или широковещательным.";
            return false;
        }

        normalized = candidate;
        error = null;
        return true;
    }

    public static string ToLinuxBondMode(BondMode mode)
    {
        return mode switch
        {
            BondMode.BalanceRr => "balance-rr",
            BondMode.ActiveBackup => "active-backup",
            BondMode.BalanceXor => "balance-xor",
            BondMode.Broadcast => "broadcast",
            BondMode.Ieee8023ad => "802.3ad",
            BondMode.BalanceTlb => "balance-tlb",
            BondMode.BalanceAlb => "balance-alb",
            _ => "active-backup"
        };
    }

    public static bool TryParseBondMode(string? raw, out BondMode mode)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            mode = BondMode.ActiveBackup;
            return false;
        }

        string trimmed = raw.Trim().ToLowerInvariant();
        switch (trimmed)
        {
            case "balance-rr":
            case "0":
                mode = BondMode.BalanceRr;
                return true;
            case "active-backup":
            case "1":
                mode = BondMode.ActiveBackup;
                return true;
            case "balance-xor":
            case "2":
                mode = BondMode.BalanceXor;
                return true;
            case "broadcast":
            case "3":
                mode = BondMode.Broadcast;
                return true;
            case "802.3ad":
            case "4":
                mode = BondMode.Ieee8023ad;
                return true;
            case "balance-tlb":
            case "5":
                mode = BondMode.BalanceTlb;
                return true;
            case "balance-alb":
            case "6":
                mode = BondMode.BalanceAlb;
                return true;
            default:
                mode = BondMode.ActiveBackup;
                return false;
        }
    }

    public static bool ValidateHostname(string? hostname, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(hostname))
        {
            error = "Имя хоста не может быть пустым.";
            return false;
        }

        string trimmed = hostname.Trim();
        if (trimmed.Length > 253 || ContainsControlOrWhitespace(trimmed))
        {
            error = $"Недопустимое имя хоста '{hostname}'.";
            return false;
        }

        if (trimmed.StartsWith('.') || trimmed.EndsWith('.'))
        {
            error = $"Имя хоста '{hostname}' не может начинаться или заканчиваться точкой.";
            return false;
        }

        string[] labels = trimmed.Split('.');
        foreach (string label in labels)
        {
            if (label.Length is < 1 or > 63 || !HostLabelRegex().IsMatch(label))
            {
                error = $"Недопустимый RFC 1123 сегмент '{label}' в имени хоста '{hostname}'.";
                return false;
            }
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateTcpPort(int port, out string? error)
    {
        if (port is < 1 or > 65535)
        {
            error = $"Недопустимый TCP-порт {port}. Допустимый диапазон: 1..65535.";
            return false;
        }

        error = null;
        return true;
    }

    public static bool ValidateDiagnosticTarget(string? target, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(target))
        {
            error = "Целевой хост или IP-адрес не может быть пустым.";
            return false;
        }

        string trimmed = target.Trim();
        if (trimmed.StartsWith('-') || ContainsControlOrWhitespace(trimmed))
        {
            error = $"Недопустимый целевой адрес '{target}'.";
            return false;
        }

        if (ValidateIpAddress(trimmed, out IPAddress parsedIp, out _, out _))
        {
            normalized = parsedIp.ToString();
            error = null;
            return true;
        }

        if (ValidateHostname(trimmed, out string validHost, out _))
        {
            normalized = validHost;
            error = null;
            return true;
        }

        error = $"Цель '{target}' должна быть корректным IPv4/IPv6 адресом или доменным именем (RFC 1123).";
        return false;
    }

    public static bool ValidateDnsRecordType(string? recordType, out string normalized, out string? error)
    {
        normalized = "A";
        if (string.IsNullOrWhiteSpace(recordType))
        {
            error = null;
            return true;
        }

        string trimmed = recordType.Trim().ToUpperInvariant();
        if (!AllowedDnsRecordTypes.Contains(trimmed))
        {
            error = $"Неподдерживаемый тип DNS-записи '{recordType}'. Допустимые: A, AAAA, MX, TXT, NS, CNAME, SOA, PTR, SRV, CAA, ANY.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateIpConfiguration(
        Ipv4Method ipv4Method,
        IReadOnlyList<string>? staticIpv4Addresses,
        string? ipv4Gateway,
        Ipv6Method ipv6Method,
        IReadOnlyList<string>? staticIpv6Addresses,
        string? ipv6Gateway,
        IReadOnlyList<string>? dnsServers,
        IReadOnlyList<string>? searchDomains,
        int? mtu,
        string? clonedMacAddress,
        out ValidatedIpConfig validated,
        out string? error)
    {
        validated = default;

        var ipv4List = new List<string>();
        if (ipv4Method == Ipv4Method.Manual)
        {
            if (staticIpv4Addresses is null || staticIpv4Addresses.Count == 0)
            {
                error = "Для ручной настройки IPv4 необходимо указать хотя бы один адрес с префиксом (например, 192.168.1.10/24).";
                return false;
            }

            foreach (string raw in staticIpv4Addresses)
            {
                if (!ValidateCidr(raw, expectIpv6: false, out string norm, out _, out _, out _, out error))
                {
                    return false;
                }

                if (!ipv4List.Contains(norm, StringComparer.Ordinal))
                {
                    ipv4List.Add(norm);
                }
            }
        }

        string? normIpv4Gateway = null;
        if (ipv4Method == Ipv4Method.Manual && !string.IsNullOrWhiteSpace(ipv4Gateway))
        {
            if (!ValidateIpv4Address(ipv4Gateway, out IPAddress gw4, out error))
            {
                return false;
            }

            normIpv4Gateway = gw4.ToString();
        }

        var ipv6List = new List<string>();
        if (ipv6Method == Ipv6Method.Manual)
        {
            if (staticIpv6Addresses is null || staticIpv6Addresses.Count == 0)
            {
                error = "Для ручной настройки IPv6 необходимо указать хотя бы один IPv6-адрес с префиксом.";
                return false;
            }

            foreach (string raw in staticIpv6Addresses)
            {
                if (!ValidateCidr(raw, expectIpv6: true, out string norm, out _, out _, out _, out error))
                {
                    return false;
                }

                if (!ipv6List.Contains(norm, StringComparer.Ordinal))
                {
                    ipv6List.Add(norm);
                }
            }
        }

        string? normIpv6Gateway = null;
        if (ipv6Method == Ipv6Method.Manual && !string.IsNullOrWhiteSpace(ipv6Gateway))
        {
            if (!ValidateIpv6Address(ipv6Gateway, out IPAddress gw6, out error))
            {
                return false;
            }

            normIpv6Gateway = gw6.ToString();
        }

        var dnsList = new List<string>();
        if (dnsServers is not null)
        {
            foreach (string rawDns in dnsServers)
            {
                if (string.IsNullOrWhiteSpace(rawDns))
                {
                    continue;
                }

                if (!ValidateIpAddress(rawDns, out IPAddress dnsIp, out _, out error))
                {
                    return false;
                }

                string norm = dnsIp.ToString();
                if (!dnsList.Contains(norm, StringComparer.Ordinal))
                {
                    dnsList.Add(norm);
                }
            }
        }

        var searchList = new List<string>();
        if (searchDomains is not null)
        {
            foreach (string rawDomain in searchDomains)
            {
                if (string.IsNullOrWhiteSpace(rawDomain))
                {
                    continue;
                }

                if (!ValidateHostname(rawDomain, out string normDomain, out error))
                {
                    return false;
                }

                if (!searchList.Contains(normDomain, StringComparer.OrdinalIgnoreCase))
                {
                    searchList.Add(normDomain);
                }
            }
        }

        if (mtu.HasValue && !ValidateMtu(mtu.Value, out error))
        {
            return false;
        }

        string? normMac = null;
        if (!string.IsNullOrWhiteSpace(clonedMacAddress))
        {
            if (!ValidateMacAddress(clonedMacAddress, out normMac, out error))
            {
                return false;
            }
        }

        validated = new ValidatedIpConfig(
            ipv4List,
            normIpv4Gateway,
            ipv6List,
            normIpv6Gateway,
            dnsList,
            searchList,
            mtu,
            normMac);
        error = null;
        return true;
    }

    internal static bool ContainsControlOrWhitespace(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool ContainsControl(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }
}

internal readonly record struct ValidatedIpConfig(
    IReadOnlyList<string> StaticIpv4Addresses,
    string? Ipv4Gateway,
    IReadOnlyList<string> StaticIpv6Addresses,
    string? Ipv6Gateway,
    IReadOnlyList<string> DnsServers,
    IReadOnlyList<string> SearchDomains,
    int? Mtu,
    string? ClonedMacAddress);
