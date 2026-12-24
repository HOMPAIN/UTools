using System.Text.RegularExpressions;
using UTools.Modules.Common;

namespace UTools.Modules.Services.Internal;

internal static partial class ServiceValidators
{
    private static readonly Dictionary<string, string> ProtectedCriticalUnits = new(StringComparer.OrdinalIgnoreCase)
    {
        ["utools.service"] = "Веб-панель управления UTools — остановка или блокировка прервёт текущую сессию.",
        ["ssh.service"] = "Служба SSH — остановка или отключение может лишить удалённого доступа к системе.",
        ["sshd.service"] = "Служба SSH — остановка или отключение может лишить удалённого доступа к системе.",
        ["NetworkManager.service"] = "Менеджер сети — остановка может разорвать все сетевые подключения.",
        ["systemd-networkd.service"] = "Служба сети systemd — остановка может разорвать сетевые подключения.",
        ["systemd-resolved.service"] = "Служба DNS systemd — остановка нарушит разрешение доменных имён.",
        ["wpa_supplicant.service"] = "Служба Wi-Fi — остановка оборвёт беспроводное подключение.",
        ["dbus.service"] = "Системная шина D-Bus — критична для работы systemd и большинства служб.",
        ["dbus-broker.service"] = "Системная шина D-Bus — критична для работы systemd и большинства служб.",
        ["systemd-journald.service"] = "Системный журнал — остановка отключит запись логов ОС.",
        ["systemd-logind.service"] = "Управление пользовательскими сессиями и входом в систему.",
        ["systemd-udevd.service"] = "Управление устройствами ядра — критично для корректной работы оборудования.",
        ["ufw.service"] = "Межсетевой экран UFW — отключение изменяет политику безопасности сети."
    };

    [GeneratedRegex(@"\A[A-Za-z0-9_.@-]{1,128}\.(service|timer|socket|path)\z", RegexOptions.CultureInvariant)]
    private static partial Regex UnitNameRegex();

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9_-]{1,48}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ServiceSlugRegex();

    [GeneratedRegex(@"\A[a-z_][a-z0-9_-]{0,31}\$?\z", RegexOptions.CultureInvariant)]
    private static partial Regex UnixNameRegex();

    [GeneratedRegex(@"\A[A-Za-z_][A-Za-z0-9_]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex EnvKeyRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9*:,./_~ -]{1,80}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CalendarRegex();

    public static ModuleResult ValidateUnitName(string? unitName, bool serviceOnly = false)
    {
        if (string.IsNullOrWhiteSpace(unitName))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Имя юнита не должно быть пустым.");
        }

        string trimmed = unitName.Trim();
        if (trimmed.Contains("..", StringComparison.Ordinal) ||
            trimmed.Contains('/', StringComparison.Ordinal) ||
            trimmed.Contains('\\', StringComparison.Ordinal) ||
            !UnitNameRegex().IsMatch(trimmed))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Недопустимое имя юнита: '{trimmed}'.");
        }

        if (serviceOnly && !trimmed.EndsWith(".service", StringComparison.Ordinal))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Ожидается имя службы с расширением .service: '{trimmed}'.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateServiceSlug(string? slug)
    {
        if (string.IsNullOrWhiteSpace(slug))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Укажите имя службы.");
        }

        string trimmed = slug.Trim();
        if (trimmed.EndsWith(".service", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[..^".service".Length];
        }

        if (!ServiceSlugRegex().IsMatch(trimmed))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Имя службы должно состоять из строчных латинских букв, цифр, '-' или '_' (2–49 символов) и начинаться с буквы или цифры.");
        }

        if (string.Equals(trimmed, "utools", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("utools-backup-", StringComparison.OrdinalIgnoreCase))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Имя '{trimmed}' зарезервировано системой UTools.");
        }

        return ModuleResult.Ok();
    }

    public static string NormalizeSlug(string slug)
    {
        string trimmed = slug.Trim();
        if (trimmed.EndsWith(".service", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[..^".service".Length];
        }

        return trimmed;
    }

    public static ModuleResult ValidateExecStart(string? execStart)
    {
        if (string.IsNullOrWhiteSpace(execStart))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Укажите команду запуска (ExecStart).");
        }

        string trimmed = execStart.Trim();
        if (!trimmed.StartsWith('/'))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Команда запуска (ExecStart) должна начинаться с абсолютного пути (/).");
        }

        if (ContainsControlChars(trimmed))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Команда запуска содержит недопустимые управляющие символы.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateWorkingDirectory(string? workingDirectory)
    {
        if (string.IsNullOrWhiteSpace(workingDirectory))
        {
            return ModuleResult.Ok();
        }

        string trimmed = workingDirectory.Trim();
        if (!trimmed.StartsWith('/') || ContainsControlChars(trimmed))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Рабочая папка должна быть корректным абсолютным путём Linux.");
        }

        string[] segments = trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Any(s => s == ".."))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Рабочая папка не должна содержать сегмент '..'.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateUnixName(string? name, string fieldLabel)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return ModuleResult.Ok();
        }

        string trimmed = name.Trim();
        if (!UnixNameRegex().IsMatch(trimmed))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Недопустимое значение поля '{fieldLabel}': '{trimmed}'.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateEnvironmentVariables(IReadOnlyList<ServiceEnvVarDto>? envVars)
    {
        if (envVars is null || envVars.Count == 0)
        {
            return ModuleResult.Ok();
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (ServiceEnvVarDto env in envVars)
        {
            string key = env.Key?.Trim() ?? string.Empty;
            if (!EnvKeyRegex().IsMatch(key))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Недопустимое имя переменной окружения: '{key}'. Разрешены латинские буквы, цифры и '_' (не начиная с цифры).");
            }

            if (!seen.Add(key))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Дублирующаяся переменная окружения: '{key}'.");
            }

            if (env.Value is not null && ContainsControlChars(env.Value))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Значение переменной '{key}' содержит недопустимые управляющие символы.");
            }
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateLimits(
        int? restartSec,
        int? memoryMaxMegabytes,
        int? cpuQuotaPercent,
        int? tasksMax,
        int? nice)
    {
        if (restartSec is { } rs && (rs < 1 || rs > 3600))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Интервал перезапуска (RestartSec) должен быть в диапазоне 1–3600 сек.");
        }

        if (memoryMaxMegabytes is { } mem && (mem < 16 || mem > 1_048_576))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Лимит памяти (MemoryMax) должен быть в диапазоне 16–1048576 МБ.");
        }

        if (cpuQuotaPercent is { } cpu && (cpu < 5 || cpu > 1600))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Квота CPU (CPUQuota) должна быть в диапазоне 5–1600 %.");
        }

        if (tasksMax is { } tasks && (tasks < 4 || tasks > 65535))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Лимит потоков/задач (TasksMax) должен быть в диапазоне 4–65535.");
        }

        if (nice is { } n && (n < -20 || n > 19))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Приоритет (Nice) должен быть в диапазоне от -20 до 19.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateCalendarExpression(string? calendar)
    {
        if (string.IsNullOrWhiteSpace(calendar))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Укажите выражение расписания systemd OnCalendar.");
        }

        string trimmed = calendar.Trim();
        if (!CalendarRegex().IsMatch(trimmed))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Выражение OnCalendar содержит недопустимые символы или превышает 80 символов.");
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult ValidateOverrideRequest(SaveServiceOverrideRequest request)
    {
        ModuleResult unitCheck = ValidateUnitName(request.UnitName, serviceOnly: true);
        if (!unitCheck.Succeeded)
        {
            return unitCheck;
        }

        ServiceOverrideConfigDto cfg = request.Config;
        ModuleResult limitsCheck = ValidateLimits(cfg.RestartSec, cfg.MemoryMaxMegabytes, cfg.CpuQuotaPercent, cfg.TasksMax, cfg.Nice);
        if (!limitsCheck.Succeeded)
        {
            return limitsCheck;
        }

        return ValidateEnvironmentVariables(cfg.EnvironmentVariables);
    }

    public static ModuleResult ValidateCustomServiceSpec(CustomServiceSpecDto spec)
    {
        ModuleResult slugCheck = ValidateServiceSlug(spec.ServiceSlug);
        if (!slugCheck.Succeeded)
        {
            return slugCheck;
        }

        if (ContainsControlChars(spec.Description ?? string.Empty))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Описание содержит недопустимые управляющие символы.");
        }

        ModuleResult execCheck = ValidateExecStart(spec.ExecStart);
        if (!execCheck.Succeeded)
        {
            return execCheck;
        }

        ModuleResult wdCheck = ValidateWorkingDirectory(spec.WorkingDirectory);
        if (!wdCheck.Succeeded)
        {
            return wdCheck;
        }

        ModuleResult userCheck = ValidateUnixName(spec.RunAsUser, "Пользователь");
        if (!userCheck.Succeeded)
        {
            return userCheck;
        }

        ModuleResult groupCheck = ValidateUnixName(spec.RunAsGroup, "Группа");
        if (!groupCheck.Succeeded)
        {
            return groupCheck;
        }

        ModuleResult limitsCheck = ValidateLimits(spec.RestartSec, spec.MemoryMaxMegabytes, spec.CpuQuotaPercent, null, null);
        if (!limitsCheck.Succeeded)
        {
            return limitsCheck;
        }

        ModuleResult envCheck = ValidateEnvironmentVariables(spec.EnvironmentVariables);
        if (!envCheck.Succeeded)
        {
            return envCheck;
        }

        if (spec.AttachTimer)
        {
            ModuleResult calCheck = ValidateCalendarExpression(spec.TimerOnCalendar);
            if (!calCheck.Succeeded)
            {
                return calCheck;
            }
        }

        return ModuleResult.Ok();
    }

    public static (bool IsProtected, string? Reason) CheckProtectedCriticalUnit(string unitName)
    {
        if (ProtectedCriticalUnits.TryGetValue(unitName.Trim(), out string? reason))
        {
            return (true, reason);
        }

        return (false, null);
    }

    public static bool IsTemplateUnitDefinition(string unitName) =>
        unitName.EndsWith("@.service", StringComparison.Ordinal) ||
        unitName.EndsWith("@.timer", StringComparison.Ordinal) ||
        unitName.EndsWith("@.socket", StringComparison.Ordinal) ||
        unitName.EndsWith("@.path", StringComparison.Ordinal);

    private static bool ContainsControlChars(string value)
    {
        foreach (char ch in value)
        {
            if (ch == '\r' || ch == '\n' || ch == '\0')
            {
                return true;
            }
        }

        return false;
    }
}
