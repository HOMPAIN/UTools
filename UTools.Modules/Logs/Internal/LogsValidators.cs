using System.Text.RegularExpressions;
using UTools.Modules.Common;

namespace UTools.Modules.Logs.Internal;

internal static partial class LogsValidators
{
    public const int MinQueryLimit = 20;
    public const int MaxQueryLimit = 5000;
    public const int MinSurroundingLines = 5;
    public const int MaxSurroundingLines = 100;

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

    public static ModuleResult ValidateVacuumTargetMegabytes(int? targetMaxMegabytes)
    {
        if (targetMaxMegabytes is { } mb && mb is < 1 or > 102400)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Целевой размер журнала для очистки должен быть в диапазоне 1–102400 МБ.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateUnitOrSource(string? unitOrSource)
    {
        if (string.IsNullOrWhiteSpace(unitOrSource))
        {
            return ModuleResult.Ok();
        }

        string trimmed = unitOrSource.Trim();
        if (trimmed.Length > 200 || !SafeUnitOrIdentifierRegex().IsMatch(trimmed))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Некорректное имя службы или источника '{unitOrSource}'.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateBootId(string? bootId)
    {
        if (string.IsNullOrWhiteSpace(bootId))
        {
            return ModuleResult.Ok();
        }

        string trimmed = bootId.Trim();
        if (!BootIdRegex().IsMatch(trimmed))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Некорректный идентификатор загрузки '{bootId}'.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateQueryRequest(LogQueryRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Limit is < MinQueryLimit or > MaxQueryLimit)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Количество строк должно быть в диапазоне {MinQueryLimit}–{MaxQueryLimit}.");
        }

        if (!Enum.IsDefined(request.MaxPriority))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Некорректный уровень важности журнала.");
        }

        if (!Enum.IsDefined(request.Preset))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Некорректный быстрый фильтр.");
        }

        if (!Enum.IsDefined(request.TimeScope))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Некорректный период выборки.");
        }

        ModuleResult unitRes = ValidateUnitOrSource(request.UnitOrSource);
        if (!unitRes.Succeeded)
        {
            return unitRes;
        }

        if (request.SearchText is { Length: > 256 })
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Строка поиска не должна превышать 256 символов.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateContextRequest(LogContextRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.SurroundingLines is < MinSurroundingLines or > MaxSurroundingLines)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Количество соседних строк должно быть в диапазоне {MinSurroundingLines}–{MaxSurroundingLines}.");
        }

        return ValidateBootId(request.BootId);
    }

    public static bool IsSafeUnitName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Length <= 200 && SafeUnitOrIdentifierRegex().IsMatch(name);

    public static string SanitizeFileNameToken(string? raw, string fallback = "linux")
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return fallback;
        }

        var chars = new List<char>(Math.Min(raw.Length, 48));
        foreach (char c in raw.Trim())
        {
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            {
                chars.Add(char.ToLowerInvariant(c));
            }
            else if (c == '.' && chars.Count > 0 && chars[^1] != '.')
            {
                chars.Add('-');
            }

            if (chars.Count >= 48)
            {
                break;
            }
        }

        string cleaned = new string(chars.ToArray()).Trim('-', '_');
        return cleaned.Length == 0 ? fallback : cleaned;
    }

    [GeneratedRegex(@"^[A-Za-z0-9@._:\-+\\]+$")]
    private static partial Regex SafeUnitOrIdentifierRegex();

    [GeneratedRegex(@"^[0-9a-fA-F\-]{16,40}$")]
    private static partial Regex BootIdRegex();
}
