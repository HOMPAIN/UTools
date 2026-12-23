using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using UTools.Modules.Common;

namespace UTools.Modules.SystemSettings.Internal;

internal static partial class SystemSettingsValidators
{
    public const int MinUToolsPort = 1024;
    public const int MaxPort = 65535;
    public const int MinSwapMegabytes = 64;
    public const int MaxSwapMegabytes = 131072; // 128 GiB
    public const long SwapFreeSpaceReserveBytes = 256L * 1024L * 1024L;

    public static ModuleResult ValidateSshPort(int port)
    {
        if (port is < 1 or > MaxPort)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Порт SSH должен быть в диапазоне 1–{MaxPort}.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateUToolsPort(int port)
    {
        if (port is < MinUToolsPort or > MaxPort)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Порт панели UTools должен быть в диапазоне {MinUToolsPort}–{MaxPort} (непривилегированный порт).");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult<string> ValidateBindAddress(string? bindAddress)
    {
        if (string.IsNullOrWhiteSpace(bindAddress))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Адрес прослушивания не может быть пустым.");
        }

        string trimmed = bindAddress.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
        {
            trimmed = trimmed[1..^1];
        }

        if (ContainsControlOrWhitespace(trimmed) || !IPAddress.TryParse(trimmed, out IPAddress? parsed))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректный IP-адрес прослушивания '{bindAddress}'. Укажите 0.0.0.0, 127.0.0.1, :: или IP интерфейса.");
        }

        return ModuleResult<string>.Ok(parsed.ToString());
    }

    public static ModuleResult<string> ValidateLocaleName(string? locale)
    {
        if (string.IsNullOrWhiteSpace(locale))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя локали не может быть пустым.");
        }

        string trimmed = locale.Trim();
        if (trimmed is "C" or "POSIX" or "C.UTF-8" or "C.utf8")
        {
            return ModuleResult<string>.Ok(trimmed == "C.utf8" ? "C.UTF-8" : trimmed);
        }

        if (!LocaleRegex().IsMatch(trimmed))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя локали '{locale}'. Ожидается формат вроде ru_RU.UTF-8 или en_US.UTF-8.");
        }

        return ModuleResult<string>.Ok(trimmed);
    }

    public static ModuleResult<string> ValidateTimezone(string? timezone)
    {
        if (string.IsNullOrWhiteSpace(timezone))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Часовой пояс не может быть пустым.");
        }

        string trimmed = timezone.Trim();
        if (trimmed.Contains("..", StringComparison.Ordinal) || !TimezoneRegex().IsMatch(trimmed))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя часового пояса '{timezone}'.");
        }

        return ModuleResult<string>.Ok(trimmed);
    }

    public static ModuleResult<IReadOnlyList<string>> ValidateNtpServers(IReadOnlyList<string>? servers)
    {
        if (servers is null || servers.Count == 0)
        {
            return ModuleResult<IReadOnlyList<string>>.Ok(Array.Empty<string>());
        }

        var normalized = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string raw in servers)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            foreach (string token in raw.Split([' ', ',', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                string candidate = token.Trim();
                if (candidate.Length == 0)
                {
                    continue;
                }

                if (candidate.Length > 253 ||
                    ContainsControlOrWhitespace(candidate) ||
                    !(IPAddress.TryParse(candidate, out _) || HostnameRegex().IsMatch(candidate)))
                {
                    return ModuleResult<IReadOnlyList<string>>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Некорректный адрес NTP-сервера '{candidate}'.");
                }

                if (seen.Add(candidate))
                {
                    normalized.Add(candidate);
                }
            }
        }

        if (normalized.Count > 16)
        {
            return ModuleResult<IReadOnlyList<string>>.Fail(
                ModuleErrorCode.ValidationError,
                "Можно указать не более 16 NTP-серверов.");
        }

        return ModuleResult<IReadOnlyList<string>>.Ok(normalized);
    }

    public static ModuleResult<string> ValidateManualDateTime(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Укажите дату и время.");
        }

        string trimmed = text.Trim().Replace('T', ' ');
        string[] formats = ["yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm"];
        if (!DateTime.TryParseExact(
                trimmed,
                formats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out DateTime parsed))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                "Некорректный формат даты и времени. Используйте ГГГГ-ММ-ДД ЧЧ:ММ:СС или ГГГГ-ММ-ДД ЧЧ:ММ.");
        }

        if (parsed.Year is < 2000 or > 2100)
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                "Год должен быть в диапазоне 2000–2100.");
        }

        return ModuleResult<string>.Ok(parsed.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
    }

    public static ModuleResult<string> ValidateSwapMountPoint(string? mountPoint)
    {
        if (string.IsNullOrWhiteSpace(mountPoint))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Не выбрана точка монтирования для swap-файла.");
        }

        string trimmed = mountPoint.Trim();
        if (!trimmed.StartsWith('/') || ContainsControlOrWhitespace(trimmed) || trimmed.Contains('\0'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, $"Некорректная точка монтирования '{mountPoint}'.");
        }

        if (trimmed.Length > 1)
        {
            trimmed = trimmed.TrimEnd('/');
        }

        if (trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries).Any(seg => seg is "." or ".."))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, $"Точка монтирования '{mountPoint}' не должна содержать '..' или '.'.");
        }

        return ModuleResult<string>.Ok(trimmed);
    }

    public static ModuleResult ValidateSwapSizeMegabytes(int sizeMegabytes)
    {
        if (sizeMegabytes == 0)
        {
            return ModuleResult.Ok();
        }

        if (sizeMegabytes is < MinSwapMegabytes or > MaxSwapMegabytes)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Размер swap должен быть 0 (отключить) либо в диапазоне {MinSwapMegabytes}–{MaxSwapMegabytes} МБ.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateSwappiness(int swappiness)
    {
        if (swappiness is < 0 or > 100)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Параметр vm.swappiness должен быть в диапазоне 0–100.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateJournaldLimits(int? systemMaxUseMb, int? runtimeMaxUseMb, int? maxRetentionDays)
    {
        if (systemMaxUseMb is { } sysMb && sysMb is < 16 or > 102400)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Лимит журнала на диске (SystemMaxUse) должен быть в диапазоне 16–102400 МБ.");
        }

        if (runtimeMaxUseMb is { } rtMb && rtMb is < 8 or > 16384)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Лимит журнала в ОЗУ (RuntimeMaxUse) должен быть в диапазоне 8–16384 МБ.");
        }

        if (maxRetentionDays is { } days && days is < 1 or > 3650)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Срок хранения журнала должен быть в диапазоне 1–3650 дней.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateCoredumpMaxUse(int? maxUseMb)
    {
        if (maxUseMb is { } mb && mb is < 16 or > 65536)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Лимит дампов падений (MaxUse) должен быть в диапазоне 16–65536 МБ.");
        }

        return ModuleResult.Ok();
    }

    public static string BuildManagedSwapFilePath(string mountPoint)
    {
        string norm = mountPoint == "/" ? "/" : mountPoint.TrimEnd('/');
        return norm == "/"
            ? $"/{SystemSettingsStoragePaths.ManagedSwapFileName}"
            : $"{norm}/{SystemSettingsStoragePaths.ManagedSwapFileName}";
    }

    public static string FormatUToolsUrl(string bindAddress, int port, bool useHttps)
    {
        string scheme = useHttps ? "https" : "http";
        string host = bindAddress.Contains(':') && !bindAddress.StartsWith('[')
            ? $"[{bindAddress}]"
            : bindAddress;
        return $"{scheme}://{host}:{port}";
    }

    public static bool ContainsControlOrWhitespace(string value)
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

    [GeneratedRegex(@"^[a-zA-Z]{2,3}(_[a-zA-Z]{2,4})?(\.[a-zA-Z0-9\-]+)?(@[a-zA-Z0-9_]+)?$")]
    private static partial Regex LocaleRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)*$")]
    private static partial Regex TimezoneRegex();

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$")]
    private static partial Regex HostnameRegex();
}
