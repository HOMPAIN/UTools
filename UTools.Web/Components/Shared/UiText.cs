using System.Globalization;
using MudBlazor;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Network;
using UTools.Modules.Packages;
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

    public static readonly IReadOnlyList<UpgradableFilter> UpgradableFilterOrder =
    [
        UpgradableFilter.All,
        UpgradableFilter.Security,
        UpgradableFilter.SystemAndKernel,
        UpgradableFilter.Held
    ];

    public static string UpgradableFilterName(UpgradableFilter filter) => filter switch
    {
        UpgradableFilter.All => "Все",
        UpgradableFilter.Security => "Безопасность",
        UpgradableFilter.SystemAndKernel => "Ядро и система",
        UpgradableFilter.Held => "Замороженные",
        _ => filter.ToString()
    };

    public static readonly IReadOnlyList<PackageQueryMode> PackageQueryModeOrder =
    [
        PackageQueryMode.ManualInstalled,
        PackageQueryMode.Held,
        PackageQueryMode.AllInstalled,
        PackageQueryMode.RepositorySearch
    ];

    public static string PackageQueryModeName(PackageQueryMode mode) => mode switch
    {
        PackageQueryMode.ManualInstalled => "Установленные вручную",
        PackageQueryMode.Held => "Замороженные",
        PackageQueryMode.AllInstalled => "Все установленные",
        PackageQueryMode.RepositorySearch => "Поиск в репозиториях",
        _ => mode.ToString()
    };

    public static string InstallStateName(PackageInstallState state) => state switch
    {
        PackageInstallState.NotInstalled => "Не установлен",
        PackageInstallState.Installed => "Установлен",
        PackageInstallState.HalfConfigured => "Требует настройки",
        PackageInstallState.ResidualConfig => "Остаточные конфиги (rc)",
        _ => state.ToString()
    };

    public static Color InstallStateColor(PackageInstallState state) => state switch
    {
        PackageInstallState.Installed => Color.Success,
        PackageInstallState.HalfConfigured => Color.Error,
        PackageInstallState.ResidualConfig => Color.Warning,
        _ => Color.Default
    };

    public static string FileCategoryName(PackageFileCategory category) => category switch
    {
        PackageFileCategory.Config => "Конфиги (/etc)",
        PackageFileCategory.SystemdUnit => "Systemd",
        PackageFileCategory.Executable => "Исполняемые",
        PackageFileCategory.Other => "Прочие",
        _ => category.ToString()
    };

    public static Color FileCategoryColor(PackageFileCategory category) => category switch
    {
        PackageFileCategory.Config => Color.Warning,
        PackageFileCategory.SystemdUnit => Color.Info,
        PackageFileCategory.Executable => Color.Primary,
        _ => Color.Default
    };

    public static string RepoFormatName(AptRepositoryFormat format) => format switch
    {
        AptRepositoryFormat.Deb822Sources => "DEB822",
        AptRepositoryFormat.OneLineList => ".list",
        _ => format.ToString()
    };

    public static string AutoUpdateModeName(AutoUpdateMode mode) => mode switch
    {
        AutoUpdateMode.SecurityOnly => "Только обновления безопасности",
        AutoUpdateMode.AllUpdates => "Все обновления (включая -updates)",
        _ => mode.ToString()
    };

    public static string HistoryOperationName(AptHistoryOperation op) => op switch
    {
        AptHistoryOperation.Install => "Установка",
        AptHistoryOperation.Upgrade => "Обновление",
        AptHistoryOperation.Remove => "Удаление",
        AptHistoryOperation.Purge => "Полное удаление",
        AptHistoryOperation.Reinstall => "Переустановка",
        AptHistoryOperation.Other => "Прочее",
        _ => op.ToString()
    };

    public static Color HistoryOperationColor(AptHistoryOperation op) => op switch
    {
        AptHistoryOperation.Install => Color.Success,
        AptHistoryOperation.Upgrade => Color.Info,
        AptHistoryOperation.Remove => Color.Warning,
        AptHistoryOperation.Purge => Color.Error,
        AptHistoryOperation.Reinstall => Color.Secondary,
        _ => Color.Default
    };

    public static string PackageJobStateName(PackageJobState state) => state switch
    {
        PackageJobState.Pending => "В очереди",
        PackageJobState.Running => "Выполняется",
        PackageJobState.Succeeded => "Завершено",
        PackageJobState.Failed => "Ошибка",
        PackageJobState.Cancelled => "Отменено",
        _ => state.ToString()
    };

    public static Color PackageJobStateColor(PackageJobState state) => state switch
    {
        PackageJobState.Pending => Color.Info,
        PackageJobState.Running => Color.Primary,
        PackageJobState.Succeeded => Color.Success,
        PackageJobState.Failed => Color.Error,
        PackageJobState.Cancelled => Color.Warning,
        _ => Color.Default
    };

    public static string PackageJobKindName(PackageJobKind kind) => kind switch
    {
        PackageJobKind.UpdateLists => "Обновление списков пакетов",
        PackageJobKind.UpgradeAll => "Обновление всех пакетов",
        PackageJobKind.UpgradeSelected => "Обновление выбранных пакетов",
        PackageJobKind.InstallPackages => "Установка пакетов",
        PackageJobKind.InstallDebFile => "Установка .deb файла",
        PackageJobKind.RemovePackages => "Удаление пакетов",
        PackageJobKind.Autoremove => "Удаление неиспользуемых зависимостей",
        PackageJobKind.CleanCache => "Очистка кэша пакетов",
        PackageJobKind.PurgeResidualConfigs => "Удаление остаточных конфигов",
        PackageJobKind.RepairBrokenPackages => "Исправление прерванной установки",
        PackageJobKind.DryRunSimulation => "Тестовая симуляция",
        _ => kind.ToString()
    };

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0)
        {
            return "-" + FormatBytes(-bytes);
        }

        if (bytes < 1024)
        {
            return $"{bytes} Б";
        }

        double kb = bytes / 1024d;
        if (kb < 1024)
        {
            return $"{kb.ToString("0.#", CultureInfo.InvariantCulture)} КБ";
        }

        double mb = kb / 1024d;
        if (mb < 1024)
        {
            return $"{mb.ToString("0.#", CultureInfo.InvariantCulture)} МБ";
        }

        double gb = mb / 1024d;
        return $"{gb.ToString("0.##", CultureInfo.InvariantCulture)} ГБ";
    }

    public static string FormatSizeKb(long kb)
    {
        if (kb <= 0)
        {
            return "—";
        }

        return FormatBytes(kb * 1024L);
    }

    // ---------- Network Management ----------

    public static string NetworkBackendName(NetworkBackendKind backend) => backend switch
    {
        NetworkBackendKind.NetworkManager => "NetworkManager (nmcli)",
        NetworkBackendKind.Netplan => "Netplan",
        NetworkBackendKind.ReadOnlyFallback => "Только чтение (Read-Only)",
        _ => backend.ToString()
    };

    public static Color NetworkBackendColor(NetworkBackendKind backend) => backend switch
    {
        NetworkBackendKind.NetworkManager => Color.Success,
        NetworkBackendKind.Netplan => Color.Info,
        NetworkBackendKind.ReadOnlyFallback => Color.Warning,
        _ => Color.Default
    };

    public static string InterfaceKindName(NetworkInterfaceKind kind) => kind switch
    {
        NetworkInterfaceKind.Loopback => "Loopback",
        NetworkInterfaceKind.Ethernet => "Ethernet",
        NetworkInterfaceKind.Bridge => "Мост (Bridge)",
        NetworkInterfaceKind.Vlan => "VLAN",
        NetworkInterfaceKind.Bond => "Bond",
        NetworkInterfaceKind.Wireless => "Wi-Fi",
        NetworkInterfaceKind.Virtual => "Виртуальный",
        _ => "Неизвестно"
    };

    public static string OperationalStateName(OperationalState state) => state switch
    {
        OperationalState.Up => "Активен (UP)",
        OperationalState.Down => "Отключён (DOWN)",
        OperationalState.LowerLayerDown => "Нет несущей",
        OperationalState.Dormant => "Ожидание",
        OperationalState.Testing => "Тестирование",
        OperationalState.NotPresent => "Отсутствует",
        _ => "Неизвестно"
    };

    public static Color OperationalStateColor(OperationalState state) => state switch
    {
        OperationalState.Up => Color.Success,
        OperationalState.Down => Color.Default,
        OperationalState.LowerLayerDown => Color.Warning,
        OperationalState.NotPresent => Color.Error,
        _ => Color.Info
    };

    public static readonly IReadOnlyList<Ipv4Method> Ipv4MethodOrder =
    [
        Ipv4Method.Auto,
        Ipv4Method.Manual,
        Ipv4Method.LinkLocal,
        Ipv4Method.Disabled
    ];

    public static string Ipv4MethodName(Ipv4Method method) => method switch
    {
        Ipv4Method.Auto => "Автоматически (DHCP)",
        Ipv4Method.Manual => "Вручную (Статический IP)",
        Ipv4Method.LinkLocal => "Только локальный (Link-Local)",
        Ipv4Method.Disabled => "Отключён",
        _ => method.ToString()
    };

    public static readonly IReadOnlyList<Ipv6Method> Ipv6MethodOrder =
    [
        Ipv6Method.Auto,
        Ipv6Method.Dhcp,
        Ipv6Method.Manual,
        Ipv6Method.LinkLocal,
        Ipv6Method.Disabled
    ];

    public static string Ipv6MethodName(Ipv6Method method) => method switch
    {
        Ipv6Method.Auto => "Автоматически (SLAAC / RA)",
        Ipv6Method.Dhcp => "DHCPv6",
        Ipv6Method.Manual => "Вручную (Статический IP)",
        Ipv6Method.LinkLocal => "Только локальный (Link-Local)",
        Ipv6Method.Disabled => "Отключён",
        _ => method.ToString()
    };

    public static readonly IReadOnlyList<BondMode> BondModeOrder =
    [
        BondMode.ActiveBackup,
        BondMode.Ieee8023ad,
        BondMode.BalanceRr,
        BondMode.BalanceXor,
        BondMode.Broadcast,
        BondMode.BalanceTlb,
        BondMode.BalanceAlb
    ];

    public static string BondModeName(BondMode mode) => mode switch
    {
        BondMode.BalanceRr => "Round-Robin (balance-rr / 0)",
        BondMode.ActiveBackup => "Active-Backup (резервирование / 1)",
        BondMode.BalanceXor => "XOR (balance-xor / 2)",
        BondMode.Broadcast => "Broadcast (3)",
        BondMode.Ieee8023ad => "LACP 802.3ad (динамический / 4)",
        BondMode.BalanceTlb => "Adaptive Transmit (balance-tlb / 5)",
        BondMode.BalanceAlb => "Adaptive Load Balancing (balance-alb / 6)",
        _ => mode.ToString()
    };

    public static string PendingChangeStatusName(PendingChangeStatus status) => status switch
    {
        PendingChangeStatus.Idle => "Ожидание",
        PendingChangeStatus.PendingConfirmation => "Ожидает подтверждения",
        PendingChangeStatus.Confirming => "Подтверждение…",
        PendingChangeStatus.Confirmed => "Подтверждено",
        PendingChangeStatus.RollingBack => "Выполняется откат…",
        PendingChangeStatus.RolledBack => "Откат выполнен",
        PendingChangeStatus.RollbackFailed => "Ошибка отката",
        _ => status.ToString()
    };

    public static Color PendingChangeStatusColor(PendingChangeStatus status) => status switch
    {
        PendingChangeStatus.PendingConfirmation => Color.Warning,
        PendingChangeStatus.Confirming => Color.Info,
        PendingChangeStatus.Confirmed => Color.Success,
        PendingChangeStatus.RollingBack => Color.Warning,
        PendingChangeStatus.RolledBack => Color.Info,
        PendingChangeStatus.RollbackFailed => Color.Error,
        _ => Color.Default
    };

    public static string DiagnosticToolName(DiagnosticToolKind tool) => tool switch
    {
        DiagnosticToolKind.Ping => "Ping",
        DiagnosticToolKind.Traceroute => "Traceroute",
        DiagnosticToolKind.Tracepath => "Tracepath",
        DiagnosticToolKind.IcmpTraceroute => "ICMP Traceroute",
        DiagnosticToolKind.DnsLookup => "DNS-запрос",
        DiagnosticToolKind.TcpPortCheck => "Проверка TCP-порта",
        _ => tool.ToString()
    };

    public static string FormatLinkSpeed(int? speedMbps)
    {
        if (speedMbps is null or <= 0)
        {
            return "—";
        }

        if (speedMbps.Value >= 1000 && speedMbps.Value % 1000 == 0)
        {
            return $"{speedMbps.Value / 1000} Гбит/с";
        }

        return $"{speedMbps.Value} Мбит/с";
    }
}
