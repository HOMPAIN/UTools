using System.Globalization;
using MudBlazor;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups;
using UTools.Modules.Common;
using UTools.Modules.Disks;
using UTools.Modules.Firewall;
using UTools.Modules.Logs;
using UTools.Modules.Network;
using UTools.Modules.Packages;
using UTools.Modules.Services;
using UTools.Modules.Shares;
using UTools.Modules.SystemSettings;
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
        if (gb < 1024)
        {
            return $"{gb.ToString("0.##", CultureInfo.InvariantCulture)} ГБ";
        }

        double tb = gb / 1024d;
        return $"{tb.ToString("0.##", CultureInfo.InvariantCulture)} ТБ";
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

    // ---------- Disk Management ----------

    public static string DiskBusKindName(DiskBusKind kind) => kind switch
    {
        DiskBusKind.Nvme => "NVMe",
        DiskBusKind.Sata => "SATA",
        DiskBusKind.Usb => "USB",
        DiskBusKind.Mmc => "MMC / SD",
        DiskBusKind.Raid => "RAID",
        DiskBusKind.Loop => "Loop (образ)",
        DiskBusKind.Virtual => "Виртуальный",
        _ => "Неизвестно"
    };

    public static string DiskMediaKindName(DiskMediaKind kind) => kind switch
    {
        DiskMediaKind.Nvme => "NVMe SSD",
        DiskMediaKind.Ssd => "SSD",
        DiskMediaKind.Hdd => "HDD",
        DiskMediaKind.Emmc => "eMMC",
        DiskMediaKind.SdCard => "SD-карта",
        DiskMediaKind.UsbFlash => "USB-накопитель",
        DiskMediaKind.RaidArray => "RAID-массив",
        DiskMediaKind.LoopImage => "Образ диска (Loop)",
        _ => "Накопитель"
    };

    public static string DiskMediaKindIcon(DiskMediaKind kind) => kind switch
    {
        DiskMediaKind.Nvme or DiskMediaKind.Ssd => Icons.Material.Filled.Memory,
        DiskMediaKind.Hdd => Icons.Material.Filled.Storage,
        DiskMediaKind.Emmc or DiskMediaKind.SdCard => Icons.Material.Filled.SdStorage,
        DiskMediaKind.UsbFlash => Icons.Material.Filled.Usb,
        DiskMediaKind.RaidArray => Icons.Material.Filled.ViewModule,
        DiskMediaKind.LoopImage => Icons.Material.Filled.Album,
        _ => Icons.Material.Filled.Dns
    };

    public static string PartitionTableKindName(PartitionTableKind kind) => kind switch
    {
        PartitionTableKind.Gpt => "GPT",
        PartitionTableKind.Mbr => "MBR (DOS)",
        PartitionTableKind.None => "Нет таблицы разделов",
        PartitionTableKind.Other => "Другая",
        _ => kind.ToString()
    };

    public static string DiskPartitionRoleName(DiskPartitionRole role) => role switch
    {
        DiskPartitionRole.Normal => "Обычный раздел",
        DiskPartitionRole.SystemProtected => "Системный (защищён)",
        DiskPartitionRole.Swap => "Раздел подкачки (Swap)",
        DiskPartitionRole.RaidMember => "Участник RAID",
        DiskPartitionRole.LvmMember => "Том LVM",
        DiskPartitionRole.LuksEncrypted => "Шифрованный том (LUKS)",
        DiskPartitionRole.ExtendedContainer => "Расширенный контейнер",
        _ => role.ToString()
    };

    public static Color DiskPartitionRoleColor(DiskPartitionRole role) => role switch
    {
        DiskPartitionRole.SystemProtected => Color.Warning,
        DiskPartitionRole.RaidMember => Color.Info,
        DiskPartitionRole.LvmMember => Color.Secondary,
        DiskPartitionRole.LuksEncrypted => Color.Tertiary,
        DiskPartitionRole.Swap => Color.Default,
        DiskPartitionRole.ExtendedContainer => Color.Default,
        _ => Color.Primary
    };

    public static string DiskHealthStateName(DiskHealthState state) => state switch
    {
        DiskHealthState.Healthy => "Исправен",
        DiskHealthState.Warning => "Предупреждение",
        DiskHealthState.Critical => "Критично",
        DiskHealthState.NotSupported => "Не поддерживается",
        _ => "Неизвестно"
    };

    public static Color DiskHealthStateColor(DiskHealthState state) => state switch
    {
        DiskHealthState.Healthy => Color.Success,
        DiskHealthState.Warning => Color.Warning,
        DiskHealthState.Critical => Color.Error,
        DiskHealthState.NotSupported => Color.Default,
        _ => Color.Info
    };

    public static string DiskHealthStateIcon(DiskHealthState state) => state switch
    {
        DiskHealthState.Healthy => Icons.Material.Filled.CheckCircle,
        DiskHealthState.Warning => Icons.Material.Filled.Warning,
        DiskHealthState.Critical => Icons.Material.Filled.Error,
        DiskHealthState.NotSupported => Icons.Material.Filled.HelpOutline,
        _ => Icons.Material.Filled.Info
    };

    public static Color DiskTemperatureColor(int? tempC) => tempC switch
    {
        null => Color.Default,
        >= 60 => Color.Error,
        >= 48 => Color.Warning,
        _ => Color.Success
    };

    public static string RaidArrayStateName(RaidArrayState state) => state switch
    {
        RaidArrayState.Clean => "Исправен (Clean)",
        RaidArrayState.Active => "Активен (Active)",
        RaidArrayState.Degraded => "Деградирован",
        RaidArrayState.Recovering => "Восстановление",
        RaidArrayState.Resyncing => "Синхронизация",
        RaidArrayState.Reshaping => "Перестройка",
        RaidArrayState.Inactive => "Неактивен",
        RaidArrayState.Faulty => "Сбой",
        _ => state.ToString()
    };

    public static Color RaidArrayStateColor(RaidArrayState state) => state switch
    {
        RaidArrayState.Clean or RaidArrayState.Active => Color.Success,
        RaidArrayState.Recovering or RaidArrayState.Resyncing or RaidArrayState.Reshaping => Color.Info,
        RaidArrayState.Degraded => Color.Warning,
        RaidArrayState.Faulty => Color.Error,
        _ => Color.Default
    };

    public static string RaidMemberRoleName(RaidMemberRole role) => role switch
    {
        RaidMemberRole.InSync => "В синхронизации",
        RaidMemberRole.Spare => "Горячий резерв (Spare)",
        RaidMemberRole.Faulty => "Сбойный (Faulty)",
        RaidMemberRole.Rebuilding => "Восстанавливается",
        RaidMemberRole.WriteMostly => "Write-Mostly",
        _ => role.ToString()
    };

    public static Color RaidMemberRoleColor(RaidMemberRole role) => role switch
    {
        RaidMemberRole.InSync => Color.Success,
        RaidMemberRole.Spare => Color.Info,
        RaidMemberRole.Rebuilding => Color.Primary,
        RaidMemberRole.Faulty => Color.Error,
        _ => Color.Default
    };

    public static string DiskJobStateName(DiskJobState state) => state switch
    {
        DiskJobState.Pending => "В очереди",
        DiskJobState.Running => "Выполняется",
        DiskJobState.Succeeded => "Завершено",
        DiskJobState.Failed => "Ошибка",
        DiskJobState.Cancelled => "Отменено",
        _ => state.ToString()
    };

    public static Color DiskJobStateColor(DiskJobState state) => state switch
    {
        DiskJobState.Pending => Color.Info,
        DiskJobState.Running => Color.Primary,
        DiskJobState.Succeeded => Color.Success,
        DiskJobState.Failed => Color.Error,
        DiskJobState.Cancelled => Color.Warning,
        _ => Color.Default
    };

    public static string DiskSpeedTierName(DiskSpeedTier tier) => tier switch
    {
        DiskSpeedTier.Usb2OrBasicSd => "USB 2.0 / базовая SD-карта (< 45 МБ/с)",
        DiskSpeedTier.Usb3OrHdd => "USB 3.0 / HDD / быстрый eMMC (45–250 МБ/с)",
        DiskSpeedTier.SataSsd => "SATA SSD (250–600 МБ/с)",
        DiskSpeedTier.NvmeSsd => "NVMe SSD (> 600 МБ/с)",
        _ => "Не определено"
    };

    public static Color DiskSpeedTierColor(DiskSpeedTier tier) => tier switch
    {
        DiskSpeedTier.NvmeSsd => Color.Success,
        DiskSpeedTier.SataSsd => Color.Info,
        DiskSpeedTier.Usb3OrHdd => Color.Primary,
        DiskSpeedTier.Usb2OrBasicSd => Color.Warning,
        _ => Color.Default
    };

    // ---------- Firewall (UFW) ----------

    public static string FirewallActiveStateName(FirewallActiveState state) => state switch
    {
        FirewallActiveState.Active => "Фаервол включён",
        FirewallActiveState.Inactive => "Фаервол выключен",
        FirewallActiveState.NotInstalled => "Пакет UFW не установлен",
        _ => "Состояние неизвестно"
    };

    public static Color FirewallActiveStateColor(FirewallActiveState state) => state switch
    {
        FirewallActiveState.Active => Color.Success,
        FirewallActiveState.Inactive => Color.Warning,
        FirewallActiveState.NotInstalled => Color.Error,
        _ => Color.Default
    };

    public static string FirewallRuleActionName(FirewallRuleAction action) => action switch
    {
        FirewallRuleAction.Allow => "Разрешено",
        FirewallRuleAction.Deny => "Заблокировано",
        FirewallRuleAction.Reject => "Отклонено",
        FirewallRuleAction.Limit => "Защита от перебора",
        _ => action.ToString()
    };

    public static Color FirewallRuleActionColor(FirewallRuleAction action) => action switch
    {
        FirewallRuleAction.Allow => Color.Success,
        FirewallRuleAction.Limit => Color.Info,
        FirewallRuleAction.Deny => Color.Error,
        FirewallRuleAction.Reject => Color.Warning,
        _ => Color.Default
    };

    public static string FirewallDirectionName(FirewallDirection dir) => dir switch
    {
        FirewallDirection.Incoming => "Входящий",
        FirewallDirection.Outgoing => "Исходящий",
        FirewallDirection.Routed => "Маршрутизация",
        _ => dir.ToString()
    };

    public static string FirewallDefaultPolicyName(FirewallDefaultPolicy policy) => policy switch
    {
        FirewallDefaultPolicy.Deny => "Блокируются",
        FirewallDefaultPolicy.Reject => "Отклоняются",
        FirewallDefaultPolicy.Allow => "Разрешены",
        FirewallDefaultPolicy.Disabled => "Отключено",
        _ => policy.ToString()
    };

    public static string FirewallLoggingLevelName(FirewallLoggingLevel level) => level switch
    {
        FirewallLoggingLevel.Off => "Выключен",
        FirewallLoggingLevel.Low => "Обычный (Low)",
        FirewallLoggingLevel.Medium => "Средний (Medium)",
        FirewallLoggingLevel.High => "Подробный (High)",
        FirewallLoggingLevel.Full => "Полный (Full)",
        _ => level.ToString()
    };

    public static string PortFirewallStateName(PortFirewallState state) => state switch
    {
        PortFirewallState.LocalOnly => "Только внутри сервера",
        PortFirewallState.Allowed => "Открыт для сети",
        PortFirewallState.RateLimited => "Открыт с защитой LIMIT",
        PortFirewallState.Blocked => "Закрыт фаерволом",
        PortFirewallState.FirewallInactive => "Фаервол выключен (порт открыт)",
        PortFirewallState.UnknownNoSudo => "Нужны права sudo для проверки",
        _ => state.ToString()
    };

    public static Color PortFirewallStateColor(PortFirewallState state) => state switch
    {
        PortFirewallState.LocalOnly => Color.Default,
        PortFirewallState.Allowed => Color.Success,
        PortFirewallState.RateLimited => Color.Info,
        PortFirewallState.Blocked => Color.Error,
        PortFirewallState.FirewallInactive => Color.Warning,
        PortFirewallState.UnknownNoSudo => Color.Default,
        _ => Color.Default
    };

    public static string FirewallAppStateName(FirewallAppRuleState state) => state switch
    {
        FirewallAppRuleState.NotConfigured => "Не настроено",
        FirewallAppRuleState.Allowed => "Разрешено",
        FirewallAppRuleState.RateLimited => "Ограничено (LIMIT)",
        FirewallAppRuleState.Blocked => "Заблокировано",
        FirewallAppRuleState.Mixed => "Смешанные правила",
        _ => state.ToString()
    };

    public static Color FirewallAppStateColor(FirewallAppRuleState state) => state switch
    {
        FirewallAppRuleState.Allowed => Color.Success,
        FirewallAppRuleState.RateLimited => Color.Info,
        FirewallAppRuleState.Blocked => Color.Error,
        FirewallAppRuleState.Mixed => Color.Warning,
        _ => Color.Default
    };

    public static string FirewallLogKindName(FirewallLogEventKind kind) => kind switch
    {
        FirewallLogEventKind.Block => "Заблокировано",
        FirewallLogEventKind.LimitBlock => "Лимит (блок)",
        FirewallLogEventKind.Allow => "Пропущено",
        FirewallLogEventKind.Audit => "Аудит",
        _ => "Событие"
    };

    public static Color FirewallLogKindColor(FirewallLogEventKind kind) => kind switch
    {
        FirewallLogEventKind.Block or FirewallLogEventKind.LimitBlock => Color.Error,
        FirewallLogEventKind.Allow => Color.Success,
        FirewallLogEventKind.Audit => Color.Info,
        _ => Color.Default
    };

    public static string FirewallPendingStatusName(FirewallPendingChangeStatus status) => status switch
    {
        FirewallPendingChangeStatus.Idle => "Готово",
        FirewallPendingChangeStatus.PendingConfirmation => "Ожидает подтверждения",
        FirewallPendingChangeStatus.Confirming => "Подтверждение...",
        FirewallPendingChangeStatus.Confirmed => "Подтверждено",
        FirewallPendingChangeStatus.RollingBack => "Откат правил...",
        FirewallPendingChangeStatus.RolledBack => "Выполнен откат",
        FirewallPendingChangeStatus.RollbackFailed => "Ошибка отката",
        _ => status.ToString()
    };

    public static Color FirewallPendingStatusColor(FirewallPendingChangeStatus status) => status switch
    {
        FirewallPendingChangeStatus.PendingConfirmation => Color.Warning,
        FirewallPendingChangeStatus.Confirming or FirewallPendingChangeStatus.RollingBack => Color.Info,
        FirewallPendingChangeStatus.Confirmed => Color.Success,
        FirewallPendingChangeStatus.RolledBack => Color.Default,
        FirewallPendingChangeStatus.RollbackFailed => Color.Error,
        _ => Color.Default
    };

    public static string FirewallAddressFamilyName(FirewallAddressFamily family) => family switch
    {
        FirewallAddressFamily.Any => "IPv4 и IPv6 (обе версии)",
        FirewallAddressFamily.Ipv4Only => "Только IPv4",
        FirewallAddressFamily.Ipv6Only => "Только IPv6",
        _ => family.ToString()
    };

    // ---------- Backups ----------

    public static string BackupKindName(BackupKind kind) => kind switch
    {
        BackupKind.FolderRsync => "Папка (rsync)",
        BackupKind.FolderArchive => "Архив (.tar)",
        BackupKind.SystemSnapshot => "Снимок системы",
        BackupKind.SystemDiskImage => "Образ диска (.img)",
        _ => kind.ToString()
    };

    public static Color BackupKindColor(BackupKind kind) => kind switch
    {
        BackupKind.FolderRsync => Color.Primary,
        BackupKind.FolderArchive => Color.Info,
        BackupKind.SystemSnapshot => Color.Warning,
        BackupKind.SystemDiskImage => Color.Secondary,
        _ => Color.Default
    };

    public static string BackupKindIcon(BackupKind kind) => kind switch
    {
        BackupKind.FolderRsync => Icons.Material.Filled.FolderCopy,
        BackupKind.FolderArchive => Icons.Material.Filled.FolderZip,
        BackupKind.SystemSnapshot => Icons.Material.Filled.SettingsBackupRestore,
        BackupKind.SystemDiskImage => Icons.Material.Filled.Album,
        _ => Icons.Material.Filled.Backup
    };

    public static string BackupCompressionName(BackupCompressionKind compression) => compression switch
    {
        BackupCompressionKind.None => "Без сжатия",
        BackupCompressionKind.Gzip => "Gzip (.gz)",
        BackupCompressionKind.Zstd => "Zstandard (.zst)",
        _ => compression.ToString()
    };

    public static string BackupOriginName(BackupOriginKind origin) => origin switch
    {
        BackupOriginKind.Manual => "Разовый",
        BackupOriginKind.Scheduled => "Расписание",
        BackupOriginKind.Imported => "Импортирован",
        _ => origin.ToString()
    };

    public static Color BackupOriginColor(BackupOriginKind origin) => origin switch
    {
        BackupOriginKind.Manual => Color.Default,
        BackupOriginKind.Scheduled => Color.Info,
        BackupOriginKind.Imported => Color.Secondary,
        _ => Color.Default
    };

    public static string BackupFrequencyName(BackupScheduleFrequency frequency) => frequency switch
    {
        BackupScheduleFrequency.Daily => "Ежедневно",
        BackupScheduleFrequency.Weekly => "Еженедельно",
        BackupScheduleFrequency.Monthly => "Ежемесячно",
        BackupScheduleFrequency.CustomOnCalendar => "Своё (OnCalendar)",
        _ => frequency.ToString()
    };

    public static string BackupRunOutcomeName(BackupRunOutcome outcome) => outcome switch
    {
        BackupRunOutcome.NeverRun => "Не запускалось",
        BackupRunOutcome.Succeeded => "Успешно",
        BackupRunOutcome.SkippedNoChanges => "Без изменений (диск не тронут)",
        BackupRunOutcome.Failed => "Ошибка",
        _ => outcome.ToString()
    };

    public static Color BackupRunOutcomeColor(BackupRunOutcome outcome) => outcome switch
    {
        BackupRunOutcome.NeverRun => Color.Default,
        BackupRunOutcome.Succeeded => Color.Success,
        BackupRunOutcome.SkippedNoChanges => Color.Info,
        BackupRunOutcome.Failed => Color.Error,
        _ => Color.Default
    };

    public static string BackupJobStateName(BackupJobState state) => state switch
    {
        BackupJobState.Pending => "В очереди",
        BackupJobState.Running => "Выполняется",
        BackupJobState.Succeeded => "Завершено",
        BackupJobState.Failed => "Ошибка",
        BackupJobState.Cancelled => "Отменено",
        _ => state.ToString()
    };

    public static Color BackupJobStateColor(BackupJobState state) => state switch
    {
        BackupJobState.Pending => Color.Info,
        BackupJobState.Running => Color.Primary,
        BackupJobState.Succeeded => Color.Success,
        BackupJobState.Failed => Color.Error,
        BackupJobState.Cancelled => Color.Warning,
        _ => Color.Default
    };

    public static readonly IReadOnlyList<DayOfWeek> DayOfWeekOrder =
    [
        DayOfWeek.Monday,
        DayOfWeek.Tuesday,
        DayOfWeek.Wednesday,
        DayOfWeek.Thursday,
        DayOfWeek.Friday,
        DayOfWeek.Saturday,
        DayOfWeek.Sunday
    ];

    public static string DayOfWeekShortRu(DayOfWeek day) => day switch
    {
        DayOfWeek.Monday => "Пн",
        DayOfWeek.Tuesday => "Вт",
        DayOfWeek.Wednesday => "Ср",
        DayOfWeek.Thursday => "Чт",
        DayOfWeek.Friday => "Пт",
        DayOfWeek.Saturday => "Сб",
        DayOfWeek.Sunday => "Вс",
        _ => day.ToString()
    };

    public static string FormatSchedulePeriodRu(BackupScheduleDto schedule)
    {
        string shortPeriod = schedule.Frequency switch
        {
            BackupScheduleFrequency.Daily => $"ежедневно в {schedule.TimeOfDay}",
            BackupScheduleFrequency.Weekly => FormatWeeklySchedulePeriodRu(schedule),
            BackupScheduleFrequency.Monthly => $"ежемесячно ({schedule.DayOfMonth ?? 1}-го, {schedule.TimeOfDay})",
            BackupScheduleFrequency.CustomOnCalendar => $"{schedule.ResolvedOnCalendar}",
            _ => schedule.ResolvedOnCalendar
        };

        return schedule.Enabled
            ? $"По расписанию: {shortPeriod}"
            : $"Расписание выкл. ({shortPeriod})";
    }

    private static string FormatWeeklySchedulePeriodRu(BackupScheduleDto schedule)
    {
        HashSet<DayOfWeek> selected = schedule.DaysOfWeek.ToHashSet();
        string[] ordered = DayOfWeekOrder
            .Where(selected.Contains)
            .Select(DayOfWeekShortRu)
            .ToArray();

        string daysRu = ordered.Length > 0 ? string.Join(", ", ordered) : "—";
        return $"еженедельно ({daysRu}, {schedule.TimeOfDay})";
    }

    public static Color FormatScheduleChipColor(BackupScheduleDto? schedule) => schedule switch
    {
        null => Color.Default,
        { Enabled: true } => Color.Info,
        _ => Color.Warning
    };

    public static string BackupArtifactLeafName(string? artifactPath)
    {
        if (string.IsNullOrWhiteSpace(artifactPath))
        {
            return "—";
        }

        string trimmed = artifactPath.Trim().TrimEnd('/');
        int idx = trimmed.LastIndexOf('/');
        return idx >= 0 && idx + 1 < trimmed.Length ? trimmed[(idx + 1)..] : trimmed;
    }

    public static string SambaDaemonStateName(SambaDaemonState state) => state switch
    {
        SambaDaemonState.NotInstalled => "Не установлена",
        SambaDaemonState.Running => "Работает",
        SambaDaemonState.Stopped => "Остановлена",
        SambaDaemonState.Failed => "Сбой",
        _ => state.ToString()
    };

    public static Color SambaDaemonStateColor(SambaDaemonState state) => state switch
    {
        SambaDaemonState.Running => Color.Success,
        SambaDaemonState.Failed => Color.Error,
        SambaDaemonState.Stopped => Color.Warning,
        _ => Color.Default
    };

    public static string ShareSourceName(ShareSourceKind source) => source switch
    {
        ShareSourceKind.UToolsManaged => "UTools",
        ShareSourceKind.SystemSmbConf => "smb.conf",
        ShareSourceKind.UserShare => "Проводник (usershare)",
        _ => source.ToString()
    };

    public static Color ShareSourceColor(ShareSourceKind source) => source switch
    {
        ShareSourceKind.UToolsManaged => Color.Primary,
        ShareSourceKind.SystemSmbConf => Color.Info,
        ShareSourceKind.UserShare => Color.Secondary,
        _ => Color.Default
    };

    public static string ShareHealthName(ShareHealthState health) => health switch
    {
        ShareHealthState.Healthy => "Готова",
        ShareHealthState.Disabled => "Отключена",
        ShareHealthState.MissingDirectory => "Нет папки",
        ShareHealthState.TraverseBlocked => "Закрыт проход",
        ShareHealthState.NoUsersAssigned => "Нет пользователей",
        ShareHealthState.UsersMissingSmbPassword => "Нужен SMB-пароль",
        _ => health.ToString()
    };

    public static Color ShareHealthColor(ShareHealthState health) => health switch
    {
        ShareHealthState.Healthy => Color.Success,
        ShareHealthState.Disabled => Color.Default,
        ShareHealthState.MissingDirectory => Color.Error,
        ShareHealthState.TraverseBlocked => Color.Warning,
        ShareHealthState.NoUsersAssigned => Color.Warning,
        ShareHealthState.UsersMissingSmbPassword => Color.Warning,
        _ => Color.Default
    };

    public static string ShareFirewallStateName(ShareFirewallState state) => state switch
    {
        ShareFirewallState.UfwNotInstalled => "UFW не установлен",
        ShareFirewallState.UfwInactive => "UFW выключен",
        ShareFirewallState.Allowed => "Разрешено в UFW",
        ShareFirewallState.Blocked => "Блокируется UFW",
        _ => state.ToString()
    };

    public static Color ShareFirewallStateColor(ShareFirewallState state) => state switch
    {
        ShareFirewallState.Allowed => Color.Success,
        ShareFirewallState.Blocked => Color.Warning,
        _ => Color.Default
    };

    public static string ShareAccessLevelName(ShareUserAccessLevel level) => level switch
    {
        ShareUserAccessLevel.None => "Нет доступа",
        ShareUserAccessLevel.ReadOnly => "Только чтение",
        ShareUserAccessLevel.ReadWrite => "Чтение и запись",
        _ => level.ToString()
    };

    // ---------- System Settings ----------

    public static string SshAuthModeName(SshAuthMode mode) => mode switch
    {
        SshAuthMode.PasswordAndKey => "Пароль и SSH-ключ",
        SshAuthMode.KeyOnly => "Только по SSH-ключу",
        _ => mode.ToString()
    };

    public static string SshRootLoginPolicyName(SshRootLoginPolicy policy) => policy switch
    {
        SshRootLoginPolicy.Disabled => "Запрещён",
        SshRootLoginPolicy.KeyOnly => "Только по ключу",
        SshRootLoginPolicy.Allowed => "Разрешён (пароль и ключ)",
        _ => policy.ToString()
    };

    public static string JournalStorageModeName(JournalStorageMode mode) => mode switch
    {
        JournalStorageMode.Auto => "Авто (как в системе)",
        JournalStorageMode.Persistent => "На диске (persistent)",
        JournalStorageMode.Volatile => "Только в ОЗУ (volatile)",
        JournalStorageMode.None => "Отключено (none)",
        _ => mode.ToString()
    };

    // ---------- Logs & Diagnostics ----------

    public static string JournalLogLevelName(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Emergency => "Авария (emerg)",
        JournalLogLevel.Alert => "Тревога (alert)",
        JournalLogLevel.Critical => "Критическая (crit)",
        JournalLogLevel.Error => "Ошибка (err)",
        JournalLogLevel.Warning => "Внимание (warn)",
        JournalLogLevel.Notice => "Уведомление (notice)",
        JournalLogLevel.Info => "Инфо (info)",
        JournalLogLevel.Debug => "Отладка (debug)",
        _ => level.ToString()
    };

    public static string JournalLogLevelShortName(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Emergency => "АВАРИЯ",
        JournalLogLevel.Alert => "ТРЕВОГА",
        JournalLogLevel.Critical => "КРИТ",
        JournalLogLevel.Error => "ОШИБКА",
        JournalLogLevel.Warning => "ВНИМ.",
        JournalLogLevel.Notice => "УВЕД.",
        JournalLogLevel.Info => "ИНФО",
        JournalLogLevel.Debug => "ОТЛ.",
        _ => level.ToString()
    };

    public static Color JournalLogLevelColor(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Emergency or JournalLogLevel.Alert or JournalLogLevel.Critical => Color.Error,
        JournalLogLevel.Error => Color.Error,
        JournalLogLevel.Warning => Color.Warning,
        JournalLogLevel.Notice => Color.Info,
        JournalLogLevel.Info => Color.Default,
        _ => Color.Default
    };

    public static string JournalStoreLevelDescription(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Debug => "Подробный (debug) — записывать всё (по умолчанию)",
        JournalLogLevel.Info => "Обычный (info) — без отладочного шума, рекомендуется",
        JournalLogLevel.Notice => "Сдержанный (notice) — важные события и выше",
        JournalLogLevel.Warning => "Экономный (warning) — только предупреждения и ошибки",
        JournalLogLevel.Error => "Минимальный (err) — только ошибки и сбои",
        JournalLogLevel.Critical => "Только критические аварии (crit)",
        _ => JournalLogLevelName(level)
    };

    public static string LogFilterPresetName(LogFilterPreset preset) => preset switch
    {
        LogFilterPreset.All => "Все события",
        LogFilterPreset.ErrorsOnly => "Только ошибки",
        LogFilterPreset.KernelAndHardware => "Оборудование и ядро",
        LogFilterPreset.SecurityAndAuth => "Входы и безопасность",
        LogFilterPreset.PreviousBoot => "Прошлый запуск",
        _ => preset.ToString()
    };

    public static string LogTimeScopeName(LogTimeScope scope) => scope switch
    {
        LogTimeScope.CurrentBoot => "Текущий запуск",
        LogTimeScope.PreviousBoot => "Прошлый запуск",
        LogTimeScope.Last15Minutes => "За 15 минут",
        LogTimeScope.Last1Hour => "За 1 час",
        LogTimeScope.Last24Hours => "За 24 часа",
        LogTimeScope.Last7Days => "За 7 дней",
        LogTimeScope.AllTime => "Всё время",
        _ => scope.ToString()
    };

    public static string UToolsOperatingModeName(UToolsOperatingMode mode) => mode switch
    {
        UToolsOperatingMode.Service => "Служба (автозапуск)",
        UToolsOperatingMode.Manual => "Обычное приложение",
        UToolsOperatingMode.OneShot => "Разовый запуск",
        _ => mode.ToString()
    };

    public static Color UToolsOperatingModeColor(UToolsOperatingMode mode) => mode switch
    {
        UToolsOperatingMode.Service => Color.Success,
        UToolsOperatingMode.Manual => Color.Info,
        UToolsOperatingMode.OneShot => Color.Warning,
        _ => Color.Default
    };

    public static string FormatUptime(long uptimeSeconds)
    {
        if (uptimeSeconds < 0)
        {
            uptimeSeconds = 0;
        }

        TimeSpan ts = TimeSpan.FromSeconds(uptimeSeconds);
        if (ts.TotalDays >= 1)
        {
            return $"{(int)ts.TotalDays} д {ts.Hours} ч {ts.Minutes} м";
        }

        if (ts.TotalHours >= 1)
        {
            return $"{ts.Hours} ч {ts.Minutes} м";
        }

        return $"{ts.Minutes} м {ts.Seconds} с";
    }

    // ---------- System Info (About) ----------

    public static string FormatFrequencyMhz(int? mhz)
    {
        if (mhz is null or <= 0)
        {
            return "—";
        }

        if (mhz.Value >= 1000)
        {
            return $"{(mhz.Value / 1000.0).ToString("0.00", CultureInfo.InvariantCulture)} ГГц";
        }

        return $"{mhz.Value} МГц";
    }

    public static Color UsagePercentColor(double percent) => percent switch
    {
        >= 90 => Color.Error,
        >= 70 => Color.Warning,
        _ => Color.Success
    };

    public static Color CpuTemperatureColor(double tempC) => tempC switch
    {
        >= 80 => Color.Error,
        >= 65 => Color.Warning,
        _ => Color.Success
    };

    // ---------- Services (systemd) ----------

    public static string ServiceActiveName(ServiceActiveCategory cat) => cat switch
    {
        ServiceActiveCategory.ActiveRunning => "Работает",
        ServiceActiveCategory.ActiveExited => "Завершена (exited)",
        ServiceActiveCategory.ReloadingOrTransitioning => "Переход",
        ServiceActiveCategory.Failed => "Ошибка",
        ServiceActiveCategory.Inactive => "Остановлена",
        _ => "Неизвестно"
    };

    public static Color ServiceActiveColor(ServiceActiveCategory cat) => cat switch
    {
        ServiceActiveCategory.ActiveRunning => Color.Success,
        ServiceActiveCategory.ActiveExited => Color.Info,
        ServiceActiveCategory.ReloadingOrTransitioning => Color.Warning,
        ServiceActiveCategory.Failed => Color.Error,
        _ => Color.Default
    };

    public static string ServiceEnablementName(ServiceEnablementCategory cat) => cat switch
    {
        ServiceEnablementCategory.Enabled => "Включён",
        ServiceEnablementCategory.Disabled => "Отключён",
        ServiceEnablementCategory.Static => "Статическая",
        ServiceEnablementCategory.Masked => "Заблокирована",
        ServiceEnablementCategory.Indirect => "Косвенный",
        ServiceEnablementCategory.Generated => "Сгенерирована",
        _ => "Другое"
    };

    public static Color ServiceEnablementColor(ServiceEnablementCategory cat) => cat switch
    {
        ServiceEnablementCategory.Enabled => Color.Success,
        ServiceEnablementCategory.Masked => Color.Error,
        ServiceEnablementCategory.Disabled => Color.Default,
        _ => Color.Info
    };

    public static string ServiceRestartPolicyName(ServiceRestartPolicy policy) => policy switch
    {
        ServiceRestartPolicy.Unspecified => "Не задано (по умолчанию)",
        ServiceRestartPolicy.No => "Не перезапускать (no)",
        ServiceRestartPolicy.OnFailure => "При ошибке (on-failure)",
        ServiceRestartPolicy.Always => "Всегда (always)",
        ServiceRestartPolicy.OnAbnormal => "При сбое (on-abnormal)",
        _ => policy.ToString()
    };

    public static string CustomServiceTypeName(CustomServiceType type) => type switch
    {
        CustomServiceType.Simple => "simple (обычный процесс)",
        CustomServiceType.Oneshot => "oneshot (разовая задача)",
        CustomServiceType.Forking => "forking (демон с fork)",
        CustomServiceType.Notify => "notify (с sd_notify)",
        _ => type.ToString()
    };

    public static string TimerOriginName(TimerOriginKind origin) => origin switch
    {
        TimerOriginKind.UToolsService => "UTools",
        TimerOriginKind.UToolsBackup => "Бэкап UTools",
        _ => "Системный"
    };

    public static Color TimerOriginColor(TimerOriginKind origin) => origin switch
    {
        TimerOriginKind.UToolsService => Color.Primary,
        TimerOriginKind.UToolsBackup => Color.Secondary,
        _ => Color.Default
    };

    public static string FormatBytesCompact(long? bytes)
    {
        if (bytes is null or < 0)
        {
            return "—";
        }

        double val = bytes.Value;
        if (val < 1024) return $"{val:0} Б";
        if (val < 1024 * 1024) return $"{(val / 1024.0).ToString("0.0", CultureInfo.InvariantCulture)} КиБ";
        if (val < 1024L * 1024L * 1024L) return $"{(val / (1024.0 * 1024.0)).ToString("0.0", CultureInfo.InvariantCulture)} МиБ";
        return $"{(val / (1024.0 * 1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture)} ГиБ";
    }

    public static string BuildServiceGoogleSearchUrl(string unitName) =>
        "https://www.google.com/search?q=" + Uri.EscapeDataString($"linux systemd {unitName} что за служба");
}
