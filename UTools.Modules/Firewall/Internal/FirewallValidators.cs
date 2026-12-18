using System.Globalization;
using System.Net;
using System.Net.Sockets;
using UTools.Modules.Common;

namespace UTools.Modules.Firewall.Internal;

internal static class FirewallValidators
{
    public static ModuleResult ValidateCreateRequest(FirewallRuleCreateRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.Direction == FirewallDirection.Routed)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Маршрутизируемые правила (Routed) не поддерживаются в конструкторе v1.");
        }

        if (request.InsertPosition is int pos && (pos < 1 || pos > 10000))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Позиция вставки правила должна быть в диапазоне от 1 до 10000.");
        }

        if (!ValidateOptionalComment(request.Comment, out string? commentError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, commentError!);
        }

        if (!ValidateOptionalInterfaceName(request.InterfaceName, out string? ifaceError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, ifaceError!);
        }

        if (!ValidateOptionalAddressOrCidr(request.SourceAddress, "источника", out string? srcError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, srcError!);
        }

        if (!ValidateOptionalAddressOrCidr(request.DestinationAddress, "назначения", out string? dstError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, dstError!);
        }

        bool srcV4 = IsIpv4AddressOrCidr(request.SourceAddress);
        bool srcV6 = IsIpv6AddressOrCidr(request.SourceAddress);
        bool dstV4 = IsIpv4AddressOrCidr(request.DestinationAddress);
        bool dstV6 = IsIpv6AddressOrCidr(request.DestinationAddress);

        if ((srcV4 && dstV6) || (srcV6 && dstV4))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Адрес источника и адрес назначения должны быть одной версии IP (IPv4 или IPv6).");
        }

        if (request.AddressFamily == FirewallAddressFamily.Ipv4Only && (srcV6 || dstV6))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Выбран режим «Только IPv4», но указан IPv6-адрес.");
        }

        if (request.AddressFamily == FirewallAddressFamily.Ipv6Only && (srcV4 || dstV4))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Выбран режим «Только IPv6», но указан IPv4-адрес.");
        }

        if (request.IsAppProfile)
        {
            if (!ValidateAppProfileName(request.PortOrApp, out string? appError))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, appError!);
            }

            if (request.Protocol != FirewallProtocol.Any)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    "Для профиля приложения протокол определяется самим профилем (выберите «Любой»).");
            }

            return ModuleResult.Ok();
        }

        string? portSpec = string.IsNullOrWhiteSpace(request.PortOrApp) ? null : request.PortOrApp.Trim();
        if (portSpec is null)
        {
            if (string.IsNullOrWhiteSpace(request.SourceAddress) &&
                string.IsNullOrWhiteSpace(request.DestinationAddress) &&
                string.IsNullOrWhiteSpace(request.InterfaceName))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    "Укажите порт, IP-адрес/подсеть или сетевой интерфейс.");
            }

            return ModuleResult.Ok();
        }

        if (!TryValidatePortSpec(portSpec, request.Protocol, out string? portError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, portError!);
        }

        return ModuleResult.Ok();
    }

    public static bool TryValidatePortSpec(string portSpec, FirewallProtocol protocol, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(portSpec))
        {
            errorMessage = "Укажите номер порта или диапазон портов.";
            return false;
        }

        string trimmed = portSpec.Trim();
        if (trimmed.Length > 128 || trimmed.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            errorMessage = "Спецификация портов не должна содержать пробелы или управляющие символы (пример: 80, 443 или 8000:8010).";
            return false;
        }

        bool isMultiOrRange = trimmed.Contains(',') || trimmed.Contains(':');
        if (isMultiOrRange && protocol == FirewallProtocol.Any)
        {
            errorMessage = "Для диапазона или списка портов UFW требует явно выбрать протокол TCP или UDP.";
            return false;
        }

        string[] parts = trimmed.Split(',', StringSplitOptions.None);
        if (parts.Length > 15)
        {
            errorMessage = "Слишком много элементов в списке портов (максимум 15).";
            return false;
        }

        foreach (string part in parts)
        {
            if (string.IsNullOrEmpty(part))
            {
                errorMessage = $"Некорректный формат списка портов: '{trimmed}'.";
                return false;
            }

            int colonIdx = part.IndexOf(':');
            if (colonIdx >= 0)
            {
                if (part.IndexOf(':', colonIdx + 1) >= 0)
                {
                    errorMessage = $"Некорректный диапазон портов: '{part}'. Используйте формат 8000:8010.";
                    return false;
                }

                if (!TryParsePortNumber(part[..colonIdx], out int startPort) ||
                    !TryParsePortNumber(part[(colonIdx + 1)..], out int endPort) ||
                    startPort >= endPort)
                {
                    errorMessage = $"Диапазон портов '{part}' должен содержать два числа от 1 до 65535, где начало меньше конца.";
                    return false;
                }
            }
            else if (!TryParsePortNumber(part, out _))
            {
                errorMessage = $"Некорректный номер порта '{part}'. Допустимы числа от 1 до 65535.";
                return false;
            }
        }

        return true;
    }

    public static bool TryParsePortNumber(string? text, out int port)
    {
        if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) &&
            port >= 1 && port <= 65535)
        {
            return true;
        }

        port = 0;
        return false;
    }

    public static bool ValidateOptionalAddressOrCidr(string? value, string roleLabel, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        string trimmed = value.Trim();
        if (trimmed.Equals("any", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Anywhere", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!TryParseAddressOrCidr(trimmed, out _, out _, out _))
        {
            errorMessage = $"Некорректный IP-адрес или подсеть CIDR для {roleLabel}: '{trimmed}'.";
            return false;
        }

        return true;
    }

    public static bool TryParseAddressOrCidr(
        string value,
        out IPAddress address,
        out int? prefixLength,
        out bool isIpv6)
    {
        address = IPAddress.None;
        prefixLength = null;
        isIpv6 = false;

        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string trimmed = value.Trim();
        int slashIdx = trimmed.IndexOf('/');
        string ipPart = slashIdx >= 0 ? trimmed[..slashIdx] : trimmed;
        string? prefixPart = slashIdx >= 0 ? trimmed[(slashIdx + 1)..] : null;

        if (trimmed.IndexOf('/', slashIdx + 1) >= 0)
        {
            return false;
        }

        if (!IPAddress.TryParse(ipPart, out IPAddress? parsedIp))
        {
            return false;
        }

        address = parsedIp;
        isIpv6 = parsedIp.AddressFamily == AddressFamily.InterNetworkV6;

        if (prefixPart is not null)
        {
            int maxPrefix = isIpv6 ? 128 : 32;
            if (!int.TryParse(prefixPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int prefix) ||
                prefix < 0 || prefix > maxPrefix)
            {
                return false;
            }

            prefixLength = prefix;
        }

        return true;
    }

    public static bool IsIpv6AddressOrCidr(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return TryParseAddressOrCidr(value, out _, out _, out bool isIpv6) && isIpv6;
    }

    public static bool IsIpv4AddressOrCidr(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return TryParseAddressOrCidr(value, out _, out _, out bool isIpv6) && !isIpv6;
    }

    public static ModuleResult ValidateBlockIpAddress(string? ipOrCidr, out string normalized, out bool isIpv6)
    {
        normalized = string.Empty;
        isIpv6 = false;

        if (string.IsNullOrWhiteSpace(ipOrCidr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Укажите IP-адрес или подсеть CIDR для блокировки.");
        }

        string trimmed = ipOrCidr.Trim();
        if (trimmed.Equals("any", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Anywhere", StringComparison.OrdinalIgnoreCase))
        {
            return ModuleResult.Fail(ModuleErrorCode.SelfLockoutPrevented, "Нельзя заблокировать весь входящий трафик ('any') через быструю блокировку.");
        }

        if (!TryParseAddressOrCidr(trimmed, out IPAddress ip, out int? prefix, out isIpv6))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Некорректный IP-адрес или подсеть CIDR: '{trimmed}'.");
        }

        if (IPAddress.IsLoopback(ip) || (ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] == 127))
        {
            return ModuleResult.Fail(ModuleErrorCode.SelfLockoutPrevented, $"Блокировка локального loopback-адреса '{trimmed}' запрещена.");
        }

        if ((ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) && (prefix is null or 0))
        {
            return ModuleResult.Fail(ModuleErrorCode.SelfLockoutPrevented, $"Блокировка всех адресов '{trimmed}' запрещена для защиты от самоблокировки.");
        }

        normalized = prefix.HasValue ? $"{ip}/{prefix.Value}" : ip.ToString();
        return ModuleResult.Ok();
    }

    public static bool ValidateOptionalInterfaceName(string? interfaceName, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(interfaceName))
        {
            return true;
        }

        string trimmed = interfaceName.Trim();
        if (trimmed is "." or ".." || trimmed.Length > 15)
        {
            errorMessage = $"Некорректное имя сетевого интерфейса: '{trimmed}'.";
            return false;
        }

        foreach (char c in trimmed)
        {
            bool valid = (c >= 'a' && c <= 'z') ||
                         (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') ||
                         c is '_' or '.' or ':' or '-';
            if (!valid)
            {
                errorMessage = $"Недопустимый символ '{c}' в имени сетевого интерфейса '{trimmed}'.";
                return false;
            }
        }

        return true;
    }

    public static bool ValidateAppProfileName(string? profileName, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(profileName))
        {
            errorMessage = "Выберите профиль приложения UFW.";
            return false;
        }

        string trimmed = profileName.Trim();
        if (trimmed.Length > 64 || trimmed.Any(char.IsControl))
        {
            errorMessage = $"Некорректное имя профиля приложения: '{trimmed}'.";
            return false;
        }

        return true;
    }

    public static bool ValidateOptionalComment(string? comment, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(comment))
        {
            return true;
        }

        string trimmed = comment.Trim();
        if (trimmed.Length > 96)
        {
            errorMessage = "Комментарий к правилу не должен превышать 96 символов.";
            return false;
        }

        if (trimmed.Any(char.IsControl))
        {
            errorMessage = "Комментарий к правилу не должен содержать управляющие символы или переводы строк.";
            return false;
        }

        return true;
    }
}
