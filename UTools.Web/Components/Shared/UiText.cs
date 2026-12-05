using MudBlazor;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Users;

namespace UTools.Web.Components.Shared;

/// <summary>
/// Filter presets for the Linux groups table.
/// </summary>
public enum GroupFilterPreset
{
    Default,
    Privilege,
    Hardware,
    System,
    All
}

/// <summary>
/// Russian UI labels and formatting helpers for module enums and values.
/// </summary>
public static class UiText
{
    public static bool CanSudo(SessionCapabilities? caps) => caps is { IsRoot: true } or { CanSudo: true };

    public static readonly IReadOnlyList<UserFilterPreset> PresetOrder =
    [
        UserFilterPreset.Regular,
        UserFilterPreset.Online,
        UserFilterPreset.Administrators,
        UserFilterPreset.SshAllowed,
        UserFilterPreset.Locked,
        UserFilterPreset.System,
        UserFilterPreset.All
    ];

    public static readonly IReadOnlyList<GroupFilterPreset> GroupPresetOrder =
    [
        GroupFilterPreset.Default,
        GroupFilterPreset.Privilege,
        GroupFilterPreset.Hardware,
        GroupFilterPreset.System,
        GroupFilterPreset.All
    ];

    public static string GroupPreset(GroupFilterPreset preset) => preset switch
    {
        GroupFilterPreset.Default => "Основные и активные",
        GroupFilterPreset.Privilege => "Привилегии",
        GroupFilterPreset.Hardware => "Оборудование",
        GroupFilterPreset.System => "Системные",
        GroupFilterPreset.All => "Все",
        _ => preset.ToString()
    };

    public static string Preset(UserFilterPreset preset) => preset switch
    {
        UserFilterPreset.Regular => "Обычные",
        UserFilterPreset.SshAllowed => "Вход по SSH",
        UserFilterPreset.Administrators => "Администраторы",
        UserFilterPreset.System => "Системные",
        UserFilterPreset.Locked => "Заблокированные",
        UserFilterPreset.Online => "Онлайн",
        UserFilterPreset.All => "Все",
        _ => preset.ToString()
    };

    public static string Sudo(SudoAccessMode mode) => mode switch
    {
        SudoAccessMode.None => "Нет",
        SudoAccessMode.RequirePassword => "sudo с паролем",
        SudoAccessMode.NoPassword => "sudo без пароля",
        _ => mode.ToString()
    };

    public static Color SudoColor(SudoAccessMode mode) => mode switch
    {
        SudoAccessMode.RequirePassword => Color.Warning,
        SudoAccessMode.NoPassword => Color.Error,
        _ => Color.Default
    };

    public static string Password(PasswordStatus status) => status switch
    {
        PasswordStatus.HasPassword => "Пароль задан",
        PasswordStatus.LockedByPasswd => "Пароль заблокирован (passwd -l)",
        PasswordStatus.EmptyPassword => "Пустой пароль",
        PasswordStatus.Unknown => "Неизвестно (нужен sudo)",
        _ => status.ToString()
    };

    public static Color PasswordColor(PasswordStatus status) => status switch
    {
        PasswordStatus.HasPassword => Color.Success,
        PasswordStatus.LockedByPasswd => Color.Warning,
        PasswordStatus.EmptyPassword => Color.Error,
        _ => Color.Default
    };

    public static string GroupCategoryName(GroupCategory category) => category switch
    {
        GroupCategory.Privilege => "Привилегии",
        GroupCategory.HardwareAndDevices => "Оборудование и устройства",
        GroupCategory.SystemAndOther => "Системные и прочие",
        _ => category.ToString()
    };

    public static string ErrorCode(ModuleErrorCode code) => code switch
    {
        ModuleErrorCode.ValidationError => "Некорректные данные",
        ModuleErrorCode.NotFound => "Не найдено",
        ModuleErrorCode.AlreadyExists => "Уже существует",
        ModuleErrorCode.PermissionDenied => "Недостаточно прав",
        ModuleErrorCode.AuthenticationFailed => "Ошибка аутентификации",
        ModuleErrorCode.SelfLockoutPrevented => "Защита от самоблокировки",
        ModuleErrorCode.ProtectedResource => "Защищённый ресурс",
        ModuleErrorCode.DependencyConflict => "Конфликт зависимостей",
        ModuleErrorCode.CommandFailed => "Ошибка системной команды",
        ModuleErrorCode.TimedOut => "Превышено время ожидания",
        ModuleErrorCode.Cancelled => "Операция отменена",
        _ => code.ToString()
    };

    public static string Capability(SessionCapabilities? caps)
    {
        if (caps is null)
        {
            return "права неизвестны";
        }

        if (caps.IsRoot)
        {
            return "root";
        }

        if (caps.CanSudoNoPassword)
        {
            return "sudo без пароля";
        }

        return caps.CanSudoWithPassword ? "sudo" : "без sudo";
    }

    public static Color CapabilityColor(SessionCapabilities? caps)
    {
        if (caps is null)
        {
            return Color.Default;
        }

        if (caps.IsRoot)
        {
            return Color.Error;
        }

        return caps.CanSudo ? Color.Warning : Color.Info;
    }

    public static string DateTime(DateTimeOffset? value) =>
        value is null ? "—" : value.Value.ToLocalTime().ToString("dd.MM.yyyy HH:mm");

    public static string Duration(TimeSpan value)
    {
        if (value.TotalDays >= 1)
        {
            return $"{(int)value.TotalDays} д {value.Hours:D2}:{value.Minutes:D2}";
        }

        return $"{(int)value.TotalHours:D2}:{value.Minutes:D2}:{value.Seconds:D2}";
    }

    public static string OrDash(string? value) => string.IsNullOrWhiteSpace(value) ? "—" : value;
}
