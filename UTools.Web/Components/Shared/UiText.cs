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
using UTools.Web.Services;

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
/// Localized (EN/RU) UI labels and formatting helpers for module enums and values.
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
        GroupFilterPreset.Default => UiLang.T("Primary & active", "Основные и активные"),
        GroupFilterPreset.Privilege => UiLang.T("Privileges", "Привилегии"),
        GroupFilterPreset.Hardware => UiLang.T("Hardware", "Оборудование"),
        GroupFilterPreset.System => UiLang.T("System", "Системные"),
        GroupFilterPreset.All => UiLang.T("All", "Все"),
        _ => preset.ToString()
    };

    public static string Preset(UserFilterPreset preset) => preset switch
    {
        UserFilterPreset.Regular => UiLang.T("Regular", "Обычные"),
        UserFilterPreset.SshAllowed => UiLang.T("SSH access", "Вход по SSH"),
        UserFilterPreset.Administrators => UiLang.T("Administrators", "Администраторы"),
        UserFilterPreset.System => UiLang.T("System", "Системные"),
        UserFilterPreset.Locked => UiLang.T("Locked", "Заблокированные"),
        UserFilterPreset.Online => UiLang.T("Online", "Онлайн"),
        UserFilterPreset.All => UiLang.T("All", "Все"),
        _ => preset.ToString()
    };

    public static string Sudo(SudoAccessMode mode) => mode switch
    {
        SudoAccessMode.None => UiLang.T("None", "Нет"),
        SudoAccessMode.RequirePassword => UiLang.T("sudo with password", "sudo с паролем"),
        SudoAccessMode.NoPassword => UiLang.T("sudo without password", "sudo без пароля"),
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
        PasswordStatus.HasPassword => UiLang.T("Password set", "Пароль задан"),
        PasswordStatus.LockedByPasswd => UiLang.T("Password locked (passwd -l)", "Пароль заблокирован (passwd -l)"),
        PasswordStatus.EmptyPassword => UiLang.T("Empty password", "Пустой пароль"),
        PasswordStatus.Unknown => UiLang.T("Unknown (requires sudo)", "Неизвестно (нужен sudo)"),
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
        GroupCategory.Privilege => UiLang.T("Privileges", "Привилегии"),
        GroupCategory.HardwareAndDevices => UiLang.T("Hardware and devices", "Оборудование и устройства"),
        GroupCategory.SystemAndOther => UiLang.T("System and other", "Системные и прочие"),
        _ => category.ToString()
    };

    public static string? GroupDescription(string groupName, string? fallback)
    {
        if (UiLang.IsRu)
        {
            return fallback;
        }

        return groupName switch
        {
            "sudo" => "Administrative privileges (run commands via sudo)",
            "wheel" => "Administrative privileges (sudo group on some distributions)",
            "root" => "Superuser (root) system group",
            "adm" => "Read system logs (/var/log)",
            "systemd-journal" => "Read systemd journals (journalctl)",
            "shadow" => "Read password hash file (/etc/shadow)",
            "docker" => "Manage Docker containers (equivalent to root privileges)",
            "lxd" => "Manage LXD containers and VMs",
            "incus-admin" => "Manage Incus containers and VMs",
            "libvirt" => "Manage libvirt/QEMU virtual machines",
            "staff" => "Write access to /usr/local without full root privileges",

            "dialout" => "Access serial ports (UART, USB-Serial, modems)",
            "gpio" => "Access GPIO pins",
            "i2c" => "Access I2C bus (/dev/i2c-*)",
            "spi" => "Access SPI bus (/dev/spidev*)",
            "video" => "Access video devices, cameras, and GPUs",
            "audio" => "Access audio devices",
            "plugdev" => "Access removable USB and external devices",
            "render" => "Access GPU hardware rendering (/dev/dri/render*)",
            "input" => "Access input devices (/dev/input)",
            "kvm" => "Access KVM hardware virtualization (/dev/kvm)",
            "netdev" => "Manage network interfaces and NetworkManager",
            "bluetooth" => "Manage Bluetooth adapters and devices",
            "tty" => "Access terminal devices",
            "lp" => "Access printing devices",
            "lpadmin" => "Manage CUPS printers and print queues",
            "disk" => "Direct access to block devices (high risk)",
            "cdrom" => "Access optical drives",
            "floppy" => "Access floppy drives",
            "tape" => "Access tape drives",

            "users" => "Standard shared group for regular users",
            "www-data" => "Web server group (Nginx/Apache)",
            "nogroup" => "Unprivileged isolated system group",
            "nobody" => "Unprivileged isolated system group",
            "_ssh" => "SSH client/daemon system group",
            "ssh" => "SSH client/daemon system group",
            _ => fallback
        };
    }

    public static string ErrorCode(ModuleErrorCode code) => code switch
    {
        ModuleErrorCode.ValidationError => UiLang.T("Invalid input", "Некорректные данные"),
        ModuleErrorCode.NotFound => UiLang.T("Not found", "Не найдено"),
        ModuleErrorCode.AlreadyExists => UiLang.T("Already exists", "Уже существует"),
        ModuleErrorCode.PermissionDenied => UiLang.T("Permission denied", "Недостаточно прав"),
        ModuleErrorCode.AuthenticationFailed => UiLang.T("Authentication failed", "Ошибка аутентификации"),
        ModuleErrorCode.SelfLockoutPrevented => UiLang.T("Self-lockout prevented", "Защита от самоблокировки"),
        ModuleErrorCode.ProtectedResource => UiLang.T("Protected resource", "Защищённый ресурс"),
        ModuleErrorCode.DependencyConflict => UiLang.T("Dependency conflict", "Конфликт зависимостей"),
        ModuleErrorCode.CommandFailed => UiLang.T("System command failed", "Ошибка системной команды"),
        ModuleErrorCode.TimedOut => UiLang.T("Timed out", "Превышено время ожидания"),
        ModuleErrorCode.Cancelled => UiLang.T("Operation cancelled", "Операция отменена"),
        _ => code.ToString()
    };

    public static string Capability(SessionCapabilities? caps)
    {
        if (caps is null)
        {
            return UiLang.T("unknown privileges", "права неизвестны");
        }

        if (caps.IsRoot)
        {
            return "root";
        }

        if (caps.CanSudoNoPassword)
        {
            return UiLang.T("passwordless sudo", "sudo без пароля");
        }

        return caps.CanSudoWithPassword ? "sudo" : UiLang.T("no sudo", "без sudo");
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
            return UiLang.IsRu
                ? $"{(int)value.TotalDays} д {value.Hours:D2}:{value.Minutes:D2}"
                : $"{(int)value.TotalDays}d {value.Hours:D2}:{value.Minutes:D2}";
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
        UpgradableFilter.All => UiLang.T("All", "Все"),
        UpgradableFilter.Security => UiLang.T("Security", "Безопасность"),
        UpgradableFilter.SystemAndKernel => UiLang.T("Kernel & system", "Ядро и система"),
        UpgradableFilter.Held => UiLang.T("Held", "Замороженные"),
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
        PackageQueryMode.ManualInstalled => UiLang.T("Manually installed", "Установленные вручную"),
        PackageQueryMode.Held => UiLang.T("Held", "Замороженные"),
        PackageQueryMode.AllInstalled => UiLang.T("All installed", "Все установленные"),
        PackageQueryMode.RepositorySearch => UiLang.T("Search repositories", "Поиск в репозиториях"),
        _ => mode.ToString()
    };

    public static string InstallStateName(PackageInstallState state) => state switch
    {
        PackageInstallState.NotInstalled => UiLang.T("Not installed", "Не установлен"),
        PackageInstallState.Installed => UiLang.T("Installed", "Установлен"),
        PackageInstallState.HalfConfigured => UiLang.T("Needs configuration", "Требует настройки"),
        PackageInstallState.ResidualConfig => UiLang.T("Residual config (rc)", "Остаточные конфиги (rc)"),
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
        PackageFileCategory.Config => UiLang.T("Config (/etc)", "Конфиги (/etc)"),
        PackageFileCategory.SystemdUnit => "Systemd",
        PackageFileCategory.Executable => UiLang.T("Executables", "Исполняемые"),
        PackageFileCategory.Other => UiLang.T("Other", "Прочие"),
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
        AutoUpdateMode.SecurityOnly => UiLang.T("Security updates only", "Только обновления безопасности"),
        AutoUpdateMode.AllUpdates => UiLang.T("All updates (including -updates)", "Все обновления (включая -updates)"),
        _ => mode.ToString()
    };

    public static string HistoryOperationName(AptHistoryOperation op) => op switch
    {
        AptHistoryOperation.Install => UiLang.T("Install", "Установка"),
        AptHistoryOperation.Upgrade => UiLang.T("Upgrade", "Обновление"),
        AptHistoryOperation.Remove => UiLang.T("Remove", "Удаление"),
        AptHistoryOperation.Purge => UiLang.T("Purge", "Полное удаление"),
        AptHistoryOperation.Reinstall => UiLang.T("Reinstall", "Переустановка"),
        AptHistoryOperation.Other => UiLang.T("Other", "Прочее"),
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
        PackageJobState.Pending => UiLang.T("Queued", "В очереди"),
        PackageJobState.Running => UiLang.T("Running", "Выполняется"),
        PackageJobState.Succeeded => UiLang.T("Completed", "Завершено"),
        PackageJobState.Failed => UiLang.T("Failed", "Ошибка"),
        PackageJobState.Cancelled => UiLang.T("Cancelled", "Отменено"),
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
        PackageJobKind.UpdateLists => UiLang.T("Update package lists", "Обновление списков пакетов"),
        PackageJobKind.UpgradeAll => UiLang.T("Upgrade all packages", "Обновление всех пакетов"),
        PackageJobKind.FullUpgrade => UiLang.T("Full package upgrade (dist-upgrade)", "Полное обновление пакетов (dist-upgrade)"),
        PackageJobKind.UpgradeSelected => UiLang.T("Upgrade selected packages", "Обновление выбранных пакетов"),
        PackageJobKind.InstallPackages => UiLang.T("Install packages", "Установка пакетов"),
        PackageJobKind.InstallDebFile => UiLang.T("Install .deb file", "Установка .deb файла"),
        PackageJobKind.RemovePackages => UiLang.T("Remove packages", "Удаление пакетов"),
        PackageJobKind.Autoremove => UiLang.T("Remove unused dependencies", "Удаление неиспользуемых зависимостей"),
        PackageJobKind.CleanCache => UiLang.T("Clean package cache", "Очистка кэша пакетов"),
        PackageJobKind.PurgeResidualConfigs => UiLang.T("Purge residual configs", "Удаление остаточных конфигов"),
        PackageJobKind.RepairBrokenPackages => UiLang.T("Repair interrupted install", "Исправление прерванной установки"),
        PackageJobKind.DryRunSimulation => UiLang.T("Dry-run simulation", "Тестовая симуляция"),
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
            return UiLang.IsRu ? $"{bytes} Б" : $"{bytes} B";
        }

        double kb = bytes / 1024d;
        if (kb < 1024)
        {
            return UiLang.IsRu
                ? $"{kb.ToString("0.#", CultureInfo.InvariantCulture)} КБ"
                : $"{kb.ToString("0.#", CultureInfo.InvariantCulture)} KB";
        }

        double mb = kb / 1024d;
        if (mb < 1024)
        {
            return UiLang.IsRu
                ? $"{mb.ToString("0.#", CultureInfo.InvariantCulture)} МБ"
                : $"{mb.ToString("0.#", CultureInfo.InvariantCulture)} MB";
        }

        double gb = mb / 1024d;
        if (gb < 1024)
        {
            return UiLang.IsRu
                ? $"{gb.ToString("0.##", CultureInfo.InvariantCulture)} ГБ"
                : $"{gb.ToString("0.##", CultureInfo.InvariantCulture)} GB";
        }

        double tb = gb / 1024d;
        return UiLang.IsRu
            ? $"{tb.ToString("0.##", CultureInfo.InvariantCulture)} ТБ"
            : $"{tb.ToString("0.##", CultureInfo.InvariantCulture)} TB";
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
        NetworkBackendKind.ReadOnlyFallback => UiLang.T("Read-only", "Только чтение (Read-Only)"),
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
        NetworkInterfaceKind.Bridge => UiLang.T("Bridge", "Мост (Bridge)"),
        NetworkInterfaceKind.Vlan => "VLAN",
        NetworkInterfaceKind.Bond => "Bond",
        NetworkInterfaceKind.Wireless => "Wi-Fi",
        NetworkInterfaceKind.Virtual => UiLang.T("Virtual", "Виртуальный"),
        _ => UiLang.T("Unknown", "Неизвестно")
    };

    public static string OperationalStateName(OperationalState state) => state switch
    {
        OperationalState.Up => UiLang.T("Up", "Активен (UP)"),
        OperationalState.Down => UiLang.T("Down", "Отключён (DOWN)"),
        OperationalState.LowerLayerDown => UiLang.T("No carrier", "Нет несущей"),
        OperationalState.Dormant => UiLang.T("Dormant", "Ожидание"),
        OperationalState.Testing => UiLang.T("Testing", "Тестирование"),
        OperationalState.NotPresent => UiLang.T("Not present", "Отсутствует"),
        _ => UiLang.T("Unknown", "Неизвестно")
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
        Ipv4Method.Auto => UiLang.T("Automatic (DHCP)", "Автоматически (DHCP)"),
        Ipv4Method.Manual => UiLang.T("Manual (Static IP)", "Вручную (Статический IP)"),
        Ipv4Method.LinkLocal => UiLang.T("Link-local only", "Только локальный (Link-Local)"),
        Ipv4Method.Disabled => UiLang.T("Disabled", "Отключён"),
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
        Ipv6Method.Auto => UiLang.T("Automatic (SLAAC / RA)", "Автоматически (SLAAC / RA)"),
        Ipv6Method.Dhcp => "DHCPv6",
        Ipv6Method.Manual => UiLang.T("Manual (Static IP)", "Вручную (Статический IP)"),
        Ipv6Method.LinkLocal => UiLang.T("Link-local only", "Только локальный (Link-Local)"),
        Ipv6Method.Disabled => UiLang.T("Disabled", "Отключён"),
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
        BondMode.ActiveBackup => UiLang.T("Active-Backup (failover / 1)", "Active-Backup (резервирование / 1)"),
        BondMode.BalanceXor => "XOR (balance-xor / 2)",
        BondMode.Broadcast => "Broadcast (3)",
        BondMode.Ieee8023ad => UiLang.T("LACP 802.3ad (dynamic / 4)", "LACP 802.3ad (динамический / 4)"),
        BondMode.BalanceTlb => "Adaptive Transmit (balance-tlb / 5)",
        BondMode.BalanceAlb => "Adaptive Load Balancing (balance-alb / 6)",
        _ => mode.ToString()
    };

    public static string PendingChangeStatusName(PendingChangeStatus status) => status switch
    {
        PendingChangeStatus.Idle => UiLang.T("Idle", "Ожидание"),
        PendingChangeStatus.PendingConfirmation => UiLang.T("Awaiting confirmation", "Ожидает подтверждения"),
        PendingChangeStatus.Confirming => UiLang.T("Confirming…", "Подтверждение…"),
        PendingChangeStatus.Confirmed => UiLang.T("Confirmed", "Подтверждено"),
        PendingChangeStatus.RollingBack => UiLang.T("Rolling back…", "Выполняется откат…"),
        PendingChangeStatus.RolledBack => UiLang.T("Rolled back", "Откат выполнен"),
        PendingChangeStatus.RollbackFailed => UiLang.T("Rollback failed", "Ошибка отката"),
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
        DiagnosticToolKind.DnsLookup => UiLang.T("DNS lookup", "DNS-запрос"),
        DiagnosticToolKind.TcpPortCheck => UiLang.T("TCP port check", "Проверка TCP-порта"),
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
            return UiLang.IsRu
                ? $"{speedMbps.Value / 1000} Гбит/с"
                : $"{speedMbps.Value / 1000} Gbps";
        }

        return UiLang.IsRu
            ? $"{speedMbps.Value} Мбит/с"
            : $"{speedMbps.Value} Mbps";
    }

    // ---------- Disk Management ----------

    public static string DiskBusKindName(DiskBusKind kind) => kind switch
    {
        DiskBusKind.Nvme => "NVMe",
        DiskBusKind.Sata => "SATA",
        DiskBusKind.Usb => "USB",
        DiskBusKind.Mmc => "MMC / SD",
        DiskBusKind.Raid => "RAID",
        DiskBusKind.Loop => UiLang.T("Loop (image)", "Loop (образ)"),
        DiskBusKind.Virtual => UiLang.T("Virtual", "Виртуальный"),
        _ => UiLang.T("Unknown", "Неизвестно")
    };

    public static string DiskMediaKindName(DiskMediaKind kind) => kind switch
    {
        DiskMediaKind.Nvme => "NVMe SSD",
        DiskMediaKind.Ssd => "SSD",
        DiskMediaKind.Hdd => "HDD",
        DiskMediaKind.Emmc => "eMMC",
        DiskMediaKind.SdCard => UiLang.T("SD card", "SD-карта"),
        DiskMediaKind.UsbFlash => UiLang.T("USB drive", "USB-накопитель"),
        DiskMediaKind.RaidArray => UiLang.T("RAID array", "RAID-массив"),
        DiskMediaKind.LoopImage => UiLang.T("Disk image (Loop)", "Образ диска (Loop)"),
        _ => UiLang.T("Drive", "Накопитель")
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
        PartitionTableKind.None => UiLang.T("No partition table", "Нет таблицы разделов"),
        PartitionTableKind.Other => UiLang.T("Other", "Другая"),
        _ => kind.ToString()
    };

    public static string DiskPartitionRoleName(DiskPartitionRole role) => role switch
    {
        DiskPartitionRole.Normal => UiLang.T("Standard partition", "Обычный раздел"),
        DiskPartitionRole.SystemProtected => UiLang.T("System (protected)", "Системный (защищён)"),
        DiskPartitionRole.Swap => UiLang.T("Swap partition", "Раздел подкачки (Swap)"),
        DiskPartitionRole.RaidMember => UiLang.T("RAID member", "Участник RAID"),
        DiskPartitionRole.LvmMember => UiLang.T("LVM volume", "Том LVM"),
        DiskPartitionRole.LuksEncrypted => UiLang.T("Encrypted volume (LUKS)", "Шифрованный том (LUKS)"),
        DiskPartitionRole.ExtendedContainer => UiLang.T("Extended container", "Расширенный контейнер"),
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
        DiskHealthState.Healthy => UiLang.T("Healthy", "Исправен"),
        DiskHealthState.Warning => UiLang.T("Warning", "Предупреждение"),
        DiskHealthState.Critical => UiLang.T("Critical", "Критично"),
        DiskHealthState.NotSupported => UiLang.T("Not supported", "Не поддерживается"),
        _ => UiLang.T("Unknown", "Неизвестно")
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

    public static string SmartAttributeName(int id, string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return $"#{id}";
        }

        if (UiLang.IsRu)
        {
            return rawName;
        }

        // Known NVMe labels from SmartctlJsonParser
        switch (rawName)
        {
            case "Критические предупреждения контроллера": return "Controller critical warnings";
            case "Температура (°C)": return "Temperature (°C)";
            case "Доступный резерв (%)": return "Available spare (%)";
            case "Износ ресурса (%)": return "Percentage used (%)";
            case "Прочитано блоков (×512 КБ)": return "Data units read (×512 KB)";
            case "Записано блоков (×512 КБ)": return "Data units written (×512 KB)";
            case "Циклы питания": return "Power cycles";
            case "Время наработки (ч)": return "Power-on hours";
            case "Некорректные отключения": return "Unsafe shutdowns";
            case "Ошибки носителя и ECC": return "Media and ECC errors";
        }

        // Extract English label from "Русское описание (English Name)"
        int openParen = rawName.LastIndexOf('(');
        int closeParen = rawName.LastIndexOf(')');
        if (openParen >= 0 && closeParen > openParen + 1 && closeParen == rawName.Length - 1)
        {
            string inner = rawName[(openParen + 1)..closeParen].Trim();
            if (inner.Length > 0 && inner.All(c => c < 128))
            {
                return inner;
            }
        }

        return rawName;
    }

    public static string DiskDisplayName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || UiLang.IsRu)
        {
            return name ?? string.Empty;
        }

        if (name.StartsWith("SD-карта", StringComparison.Ordinal))
        {
            return "SD card" + name["SD-карта".Length..];
        }

        if (name.StartsWith("Образ диска", StringComparison.Ordinal))
        {
            return "Disk image" + name["Образ диска".Length..];
        }

        if (name.StartsWith("RAID-массив", StringComparison.Ordinal))
        {
            return "RAID array" + name["RAID-массив".Length..];
        }

        return name;
    }

    public static string DiskProtectionReason(string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason) || UiLang.IsRu)
        {
            return reason ?? string.Empty;
        }

        return reason
            .Replace("Активный раздел подкачки ([SWAP]) защищён от изменения.", "Active swap partition ([SWAP]) is protected from modification.", StringComparison.Ordinal)
            .Replace("Содержит защищённый системный раздел (", "Contains protected system partition (", StringComparison.Ordinal)
            .Replace("Содержит системную точку монтирования (", "Contains system mount point (", StringComparison.Ordinal)
            .Replace("Содержит системный том (", "Contains system volume (", StringComparison.Ordinal)
            .Replace(") через RAID/LVM/LUKS.", ") via RAID/LVM/LUKS.", StringComparison.Ordinal)
            .Replace(": система)", ": system)", StringComparison.Ordinal);
    }

    public static string EmmcStatusText(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || UiLang.IsRu)
        {
            return raw ?? string.Empty;
        }

        return raw
            .Replace("Норма (", "Normal (", StringComparison.Ordinal)
            .Replace("Предупреждение: израсходовано ≥80% резервных блоков (", "Warning: ≥80% of reserved blocks consumed (", StringComparison.Ordinal)
            .Replace("Критично: резервные блоки почти исчерпаны (", "Critical: reserved blocks nearly exhausted (", StringComparison.Ordinal)
            .Replace("SLC/кэш (A): ", "SLC/cache (A): ", StringComparison.Ordinal)
            .Replace(", основной массив (B): ", ", main array (B): ", StringComparison.Ordinal)
            .Replace("нет данных", "no data", StringComparison.Ordinal)
            .Replace("превышен лимит (100%+)", "limit exceeded (100%+)", StringComparison.Ordinal);
    }

    public static string SmartSummaryText(string? summary)
    {
        if (string.IsNullOrWhiteSpace(summary) || UiLang.IsRu)
        {
            return summary ?? string.Empty;
        }

        return summary switch
        {
            "Состояние eMMC по регистрам EXT_CSD в норме." => "eMMC health is normal according to EXT_CSD registers.",
            "Повышенный износ флеш-памяти eMMC по данным EXT_CSD." => "Elevated eMMC flash wear according to EXT_CSD data.",
            "Критический износ eMMC: рекомендуется перенос данных." => "Critical eMMC wear: data migration is recommended.",
            "SD-карты обычно не передают внутренние счётчики износа; доступны базовые сведения из sysfs." => "SD cards typically do not report internal wear counters; basic sysfs information is available.",
            "Доступны базовые сведения из sysfs." => "Basic sysfs information is available.",
            "Оценка получена по данным S.M.A.R.T." => "Status determined from S.M.A.R.T. data.",
            "Критический износ ячеек флеш-памяти (>90% ресурса или резерв исчерпан)." => "Critical flash wear (>90% lifetime used or spare exhausted).",
            "Повышенный износ ячеек флеш-памяти (>80% расчётного ресурса)." => "Elevated flash wear (>80% estimated lifetime used).",
            "Показатели износа eMMC/MMC в пределах нормы." => "eMMC/MMC wear indicators are within normal limits.",
            "SD-карта не поддерживает S.M.A.R.T. и не передаёт показатели износа." => "SD card does not support S.M.A.R.T. and does not report wear metrics.",
            "Контроллер eMMC не передал показатели износа в sysfs." => "eMMC controller did not report wear metrics via sysfs.",
            "Виртуальный образ или программный RAID-массив не имеет собственного S.M.A.R.T." => "Virtual image or software RAID array does not have its own S.M.A.R.T.",
            "Статус неизвестен: для чтения S.M.A.R.T. требуются права sudo." => "Status unknown: reading S.M.A.R.T. requires sudo privileges.",
            "Статус неизвестен: утилита smartctl (пакет smartmontools) не установлена." => "Status unknown: smartctl (smartmontools package) is not installed.",
            "Контроллер накопителя не передаёт данные S.M.A.R.T." => "Drive controller does not report S.M.A.R.T. data.",
            "Накопитель или контроллер не вернул данные S.M.A.R.T." => "Drive or controller did not return S.M.A.R.T. data.",
            "Ошибка разбора данных S.M.A.R.T." => "Failed to parse S.M.A.R.T. data.",
            "Устройство не поддерживает стандартный S.M.A.R.T.-мониторинг." => "Device does not support standard S.M.A.R.T. monitoring.",
            "Устройство не вернуло структурированные данные S.M.A.R.T." => "Device did not return structured S.M.A.R.T. data.",
            "Ошибка разбора JSON-ответа smartctl." => "Failed to parse smartctl JSON output.",
            "Критическое состояние: зафиксированы критические ошибки или исчерпан ресурс носителя." => "Critical condition: critical errors detected or media wear limit reached.",
            "Обнаружены предупреждения (нестабильные/переназначенные секторы, износ или повышенная температура)." => "Warnings detected (pending/reallocated sectors, wear, or elevated temperature).",
            "S.M.A.R.T. в норме, отклонений не обнаружено." => "S.M.A.R.T. healthy; no issues detected.",
            "Данные S.M.A.R.T. получены частично, общий статус не определён." => "Partial S.M.A.R.T. data received; overall status could not be determined.",
            _ => summary
                .Replace("Критично: ", "Critical: ", StringComparison.Ordinal)
                .Replace("Предупреждение: ", "Warning: ", StringComparison.Ordinal)
                .Replace("самопроверка S.M.A.R.T. не пройдена (FAILED)", "S.M.A.R.T. self-assessment failed (FAILED)", StringComparison.Ordinal)
                .Replace("критический флаг контроллера NVMe", "NVMe controller critical warning flag", StringComparison.Ordinal)
                .Replace("исчерпан расчётный ресурс SSD (остаток 0%)", "estimated SSD endurance exhausted (0% remaining)", StringComparison.Ordinal)
                .Replace("низкий остаточный ресурс SSD", "low remaining SSD life", StringComparison.Ordinal)
                .Replace("неисправимые ошибки секторов", "uncorrectable sector errors", StringComparison.Ordinal)
                .Replace("переназначенные секторы", "reallocated sectors", StringComparison.Ordinal)
                .Replace("нестабильные секторы", "pending sectors", StringComparison.Ordinal)
                .Replace("повышенная температура", "elevated temperature", StringComparison.Ordinal)
                .Replace("атрибут #", "attribute #", StringComparison.Ordinal)
                .Replace("значение ", "value ", StringComparison.Ordinal)
                .Replace("порога ", "threshold ", StringComparison.Ordinal)
                .Replace("достиг порога", "reached threshold", StringComparison.Ordinal)
                .Replace("превышал порог в прошлом", "previously exceeded threshold", StringComparison.Ordinal)
                .Replace("последний тест S.M.A.R.T.", "last S.M.A.R.T. test", StringComparison.Ordinal)
                .Replace("завершился с ошибкой", "failed", StringComparison.Ordinal)
        };
    }

    public static string RaidArrayStateName(RaidArrayState state) => state switch
    {
        RaidArrayState.Clean => UiLang.T("Clean", "Исправен (Clean)"),
        RaidArrayState.Active => UiLang.T("Active", "Активен (Active)"),
        RaidArrayState.Degraded => UiLang.T("Degraded", "Деградирован"),
        RaidArrayState.Recovering => UiLang.T("Recovering", "Восстановление"),
        RaidArrayState.Resyncing => UiLang.T("Resyncing", "Синхронизация"),
        RaidArrayState.Reshaping => UiLang.T("Reshaping", "Перестройка"),
        RaidArrayState.Inactive => UiLang.T("Inactive", "Неактивен"),
        RaidArrayState.Faulty => UiLang.T("Faulty", "Сбой"),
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
        RaidMemberRole.InSync => UiLang.T("In sync", "В синхронизации"),
        RaidMemberRole.Spare => UiLang.T("Hot spare", "Горячий резерв (Spare)"),
        RaidMemberRole.Faulty => UiLang.T("Faulty", "Сбойный (Faulty)"),
        RaidMemberRole.Rebuilding => UiLang.T("Rebuilding", "Восстанавливается"),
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
        DiskJobState.Pending => UiLang.T("Queued", "В очереди"),
        DiskJobState.Running => UiLang.T("Running", "Выполняется"),
        DiskJobState.Succeeded => UiLang.T("Completed", "Завершено"),
        DiskJobState.Failed => UiLang.T("Failed", "Ошибка"),
        DiskJobState.Cancelled => UiLang.T("Cancelled", "Отменено"),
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
        DiskSpeedTier.Usb2OrBasicSd => UiLang.T("USB 2.0 / basic SD card (< 45 MB/s)", "USB 2.0 / базовая SD-карта (< 45 МБ/с)"),
        DiskSpeedTier.Usb3OrHdd => UiLang.T("USB 3.0 / HDD / fast eMMC (45–250 MB/s)", "USB 3.0 / HDD / быстрый eMMC (45–250 МБ/с)"),
        DiskSpeedTier.SataSsd => UiLang.T("SATA SSD (250–600 MB/s)", "SATA SSD (250–600 МБ/с)"),
        DiskSpeedTier.NvmeSsd => UiLang.T("NVMe SSD (> 600 MB/s)", "NVMe SSD (> 600 МБ/с)"),
        _ => UiLang.T("Not determined", "Не определено")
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
        FirewallActiveState.Active => UiLang.T("Firewall enabled", "Фаервол включён"),
        FirewallActiveState.Inactive => UiLang.T("Firewall disabled", "Фаервол выключен"),
        FirewallActiveState.NotInstalled => UiLang.T("UFW package not installed", "Пакет UFW не установлен"),
        _ => UiLang.T("Status unknown", "Состояние неизвестно")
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
        FirewallRuleAction.Allow => UiLang.T("Allow", "Разрешено"),
        FirewallRuleAction.Deny => UiLang.T("Deny", "Заблокировано"),
        FirewallRuleAction.Reject => UiLang.T("Reject", "Отклонено"),
        FirewallRuleAction.Limit => UiLang.T("Rate limit", "Защита от перебора"),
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
        FirewallDirection.Incoming => UiLang.T("Incoming", "Входящий"),
        FirewallDirection.Outgoing => UiLang.T("Outgoing", "Исходящий"),
        FirewallDirection.Routed => UiLang.T("Routed", "Маршрутизация"),
        _ => dir.ToString()
    };

    public static string FirewallDefaultPolicyName(FirewallDefaultPolicy policy) => policy switch
    {
        FirewallDefaultPolicy.Deny => UiLang.T("Deny", "Блокируются"),
        FirewallDefaultPolicy.Reject => UiLang.T("Reject", "Отклоняются"),
        FirewallDefaultPolicy.Allow => UiLang.T("Allow", "Разрешены"),
        FirewallDefaultPolicy.Disabled => UiLang.T("Disabled", "Отключено"),
        _ => policy.ToString()
    };

    public static string FirewallLoggingLevelName(FirewallLoggingLevel level) => level switch
    {
        FirewallLoggingLevel.Off => UiLang.T("Off", "Выключен"),
        FirewallLoggingLevel.Low => UiLang.T("Low", "Обычный (Low)"),
        FirewallLoggingLevel.Medium => UiLang.T("Medium", "Средний (Medium)"),
        FirewallLoggingLevel.High => UiLang.T("High", "Подробный (High)"),
        FirewallLoggingLevel.Full => UiLang.T("Full", "Полный (Full)"),
        _ => level.ToString()
    };

    public static string PortFirewallStateName(PortFirewallState state) => state switch
    {
        PortFirewallState.LocalOnly => UiLang.T("Localhost only", "Только внутри сервера"),
        PortFirewallState.Allowed => UiLang.T("Open to network", "Открыт для сети"),
        PortFirewallState.RateLimited => UiLang.T("Open with LIMIT", "Открыт с защитой LIMIT"),
        PortFirewallState.Blocked => UiLang.T("Blocked by firewall", "Закрыт фаерволом"),
        PortFirewallState.FirewallInactive => UiLang.T("Firewall off (port open)", "Фаервол выключен (порт открыт)"),
        PortFirewallState.UnknownNoSudo => UiLang.T("Requires sudo to check", "Нужны права sudo для проверки"),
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
        FirewallAppRuleState.NotConfigured => UiLang.T("Not configured", "Не настроено"),
        FirewallAppRuleState.Allowed => UiLang.T("Allowed", "Разрешено"),
        FirewallAppRuleState.RateLimited => UiLang.T("Rate limited (LIMIT)", "Ограничено (LIMIT)"),
        FirewallAppRuleState.Blocked => UiLang.T("Blocked", "Заблокировано"),
        FirewallAppRuleState.Mixed => UiLang.T("Mixed rules", "Смешанные правила"),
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
        FirewallLogEventKind.Block => UiLang.T("Blocked", "Заблокировано"),
        FirewallLogEventKind.LimitBlock => UiLang.T("Limit (block)", "Лимит (блок)"),
        FirewallLogEventKind.Allow => UiLang.T("Allowed", "Пропущено"),
        FirewallLogEventKind.Audit => UiLang.T("Audit", "Аудит"),
        _ => UiLang.T("Event", "Событие")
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
        FirewallPendingChangeStatus.Idle => UiLang.T("Ready", "Готово"),
        FirewallPendingChangeStatus.PendingConfirmation => UiLang.T("Awaiting confirmation", "Ожидает подтверждения"),
        FirewallPendingChangeStatus.Confirming => UiLang.T("Confirming...", "Подтверждение..."),
        FirewallPendingChangeStatus.Confirmed => UiLang.T("Confirmed", "Подтверждено"),
        FirewallPendingChangeStatus.RollingBack => UiLang.T("Rolling back rules...", "Откат правил..."),
        FirewallPendingChangeStatus.RolledBack => UiLang.T("Rolled back", "Выполнен откат"),
        FirewallPendingChangeStatus.RollbackFailed => UiLang.T("Rollback failed", "Ошибка отката"),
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
        FirewallAddressFamily.Any => UiLang.T("IPv4 and IPv6 (both)", "IPv4 и IPv6 (обе версии)"),
        FirewallAddressFamily.Ipv4Only => UiLang.T("IPv4 only", "Только IPv4"),
        FirewallAddressFamily.Ipv6Only => UiLang.T("IPv6 only", "Только IPv6"),
        _ => family.ToString()
    };

    // ---------- Backups ----------

    public static string BackupKindName(BackupKind kind) => kind switch
    {
        BackupKind.FolderRsync => UiLang.T("Folder (rsync)", "Папка (rsync)"),
        BackupKind.FolderArchive => UiLang.T("Archive (.tar)", "Архив (.tar)"),
        BackupKind.SystemSnapshot => UiLang.T("System snapshot", "Снимок системы"),
        BackupKind.SystemDiskImage => UiLang.T("Disk image (.img)", "Образ диска (.img)"),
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
        BackupCompressionKind.None => UiLang.T("No compression", "Без сжатия"),
        BackupCompressionKind.Gzip => "Gzip (.gz)",
        BackupCompressionKind.Zstd => "Zstandard (.zst)",
        _ => compression.ToString()
    };

    public static string BackupOriginName(BackupOriginKind origin) => origin switch
    {
        BackupOriginKind.Manual => UiLang.T("Manual", "Разовый"),
        BackupOriginKind.Scheduled => UiLang.T("Scheduled", "Расписание"),
        BackupOriginKind.Imported => UiLang.T("Imported", "Импортирован"),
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
        BackupScheduleFrequency.Daily => UiLang.T("Daily", "Ежедневно"),
        BackupScheduleFrequency.Weekly => UiLang.T("Weekly", "Еженедельно"),
        BackupScheduleFrequency.Monthly => UiLang.T("Monthly", "Ежемесячно"),
        BackupScheduleFrequency.CustomOnCalendar => UiLang.T("Custom (OnCalendar)", "Своё (OnCalendar)"),
        _ => frequency.ToString()
    };

    public static string BackupRunOutcomeName(BackupRunOutcome outcome) => outcome switch
    {
        BackupRunOutcome.NeverRun => UiLang.T("Never run", "Не запускалось"),
        BackupRunOutcome.Succeeded => UiLang.T("Succeeded", "Успешно"),
        BackupRunOutcome.SkippedNoChanges => UiLang.T("No changes (disk untouched)", "Без изменений (диск не тронут)"),
        BackupRunOutcome.Failed => UiLang.T("Failed", "Ошибка"),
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
        BackupJobState.Pending => UiLang.T("Queued", "В очереди"),
        BackupJobState.Running => UiLang.T("Running", "Выполняется"),
        BackupJobState.Succeeded => UiLang.T("Completed", "Завершено"),
        BackupJobState.Failed => UiLang.T("Failed", "Ошибка"),
        BackupJobState.Cancelled => UiLang.T("Cancelled", "Отменено"),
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
        DayOfWeek.Monday => UiLang.T("Mon", "Пн"),
        DayOfWeek.Tuesday => UiLang.T("Tue", "Вт"),
        DayOfWeek.Wednesday => UiLang.T("Wed", "Ср"),
        DayOfWeek.Thursday => UiLang.T("Thu", "Чт"),
        DayOfWeek.Friday => UiLang.T("Fri", "Пт"),
        DayOfWeek.Saturday => UiLang.T("Sat", "Сб"),
        DayOfWeek.Sunday => UiLang.T("Sun", "Вс"),
        _ => day.ToString()
    };

    public static string FormatSchedulePeriodRu(BackupScheduleDto schedule)
    {
        string shortPeriod = schedule.Frequency switch
        {
            BackupScheduleFrequency.Daily => UiLang.IsRu
                ? $"ежедневно в {schedule.TimeOfDay}"
                : $"daily at {schedule.TimeOfDay}",
            BackupScheduleFrequency.Weekly => FormatWeeklySchedulePeriod(schedule),
            BackupScheduleFrequency.Monthly => UiLang.IsRu
                ? $"ежемесячно ({schedule.DayOfMonth ?? 1}-го, {schedule.TimeOfDay})"
                : $"monthly (day {schedule.DayOfMonth ?? 1}, {schedule.TimeOfDay})",
            BackupScheduleFrequency.CustomOnCalendar => $"{schedule.ResolvedOnCalendar}",
            _ => schedule.ResolvedOnCalendar
        };

        return schedule.Enabled
            ? UiLang.IsRu ? $"По расписанию: {shortPeriod}" : $"Scheduled: {shortPeriod}"
            : UiLang.IsRu ? $"Расписание выкл. ({shortPeriod})" : $"Schedule off ({shortPeriod})";
    }

    private static string FormatWeeklySchedulePeriod(BackupScheduleDto schedule)
    {
        HashSet<DayOfWeek> selected = schedule.DaysOfWeek.ToHashSet();
        string[] ordered = DayOfWeekOrder
            .Where(selected.Contains)
            .Select(DayOfWeekShortRu)
            .ToArray();

        string days = ordered.Length > 0 ? string.Join(", ", ordered) : "—";
        return UiLang.IsRu
            ? $"еженедельно ({days}, {schedule.TimeOfDay})"
            : $"weekly ({days}, {schedule.TimeOfDay})";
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
        SambaDaemonState.NotInstalled => UiLang.T("Not installed", "Не установлена"),
        SambaDaemonState.Running => UiLang.T("Running", "Работает"),
        SambaDaemonState.Stopped => UiLang.T("Stopped", "Остановлена"),
        SambaDaemonState.Failed => UiLang.T("Failed", "Сбой"),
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
        ShareSourceKind.UserShare => UiLang.T("File manager (usershare)", "Проводник (usershare)"),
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
        ShareHealthState.Healthy => UiLang.T("Ready", "Готова"),
        ShareHealthState.Disabled => UiLang.T("Disabled", "Отключена"),
        ShareHealthState.MissingDirectory => UiLang.T("Missing folder", "Нет папки"),
        ShareHealthState.TraverseBlocked => UiLang.T("Traverse blocked", "Закрыт проход"),
        ShareHealthState.NoUsersAssigned => UiLang.T("No users", "Нет пользователей"),
        ShareHealthState.UsersMissingSmbPassword => UiLang.T("SMB password needed", "Нужен SMB-пароль"),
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
        ShareFirewallState.UfwNotInstalled => UiLang.T("UFW not installed", "UFW не установлен"),
        ShareFirewallState.UfwInactive => UiLang.T("UFW disabled", "UFW выключен"),
        ShareFirewallState.Allowed => UiLang.T("Allowed in UFW", "Разрешено в UFW"),
        ShareFirewallState.Blocked => UiLang.T("Blocked by UFW", "Блокируется UFW"),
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
        ShareUserAccessLevel.None => UiLang.T("No access", "Нет доступа"),
        ShareUserAccessLevel.ReadOnly => UiLang.T("Read-only", "Только чтение"),
        ShareUserAccessLevel.ReadWrite => UiLang.T("Read & write", "Чтение и запись"),
        _ => level.ToString()
    };

    // ---------- System Settings ----------

    public static string SshAuthModeName(SshAuthMode mode) => mode switch
    {
        SshAuthMode.PasswordAndKey => UiLang.T("Password and SSH key", "Пароль и SSH-ключ"),
        SshAuthMode.KeyOnly => UiLang.T("SSH key only", "Только по SSH-ключу"),
        _ => mode.ToString()
    };

    public static string SshRootLoginPolicyName(SshRootLoginPolicy policy) => policy switch
    {
        SshRootLoginPolicy.Disabled => UiLang.T("Disabled", "Запрещён"),
        SshRootLoginPolicy.KeyOnly => UiLang.T("Key only", "Только по ключу"),
        SshRootLoginPolicy.Allowed => UiLang.T("Allowed (password & key)", "Разрешён (пароль и ключ)"),
        _ => policy.ToString()
    };

    public static string JournalStorageModeName(JournalStorageMode mode) => mode switch
    {
        JournalStorageMode.Auto => UiLang.T("Auto (system default)", "Авто (как в системе)"),
        JournalStorageMode.Persistent => UiLang.T("Persistent (disk)", "На диске (persistent)"),
        JournalStorageMode.Volatile => UiLang.T("Volatile (RAM only)", "Только в ОЗУ (volatile)"),
        JournalStorageMode.None => UiLang.T("Disabled (none)", "Отключено (none)"),
        _ => mode.ToString()
    };

    // ---------- Logs & Diagnostics ----------

    public static string JournalLogLevelName(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Emergency => UiLang.T("Emergency (emerg)", "Авария (emerg)"),
        JournalLogLevel.Alert => UiLang.T("Alert (alert)", "Тревога (alert)"),
        JournalLogLevel.Critical => UiLang.T("Critical (crit)", "Критическая (crit)"),
        JournalLogLevel.Error => UiLang.T("Error (err)", "Ошибка (err)"),
        JournalLogLevel.Warning => UiLang.T("Warning (warn)", "Внимание (warn)"),
        JournalLogLevel.Notice => UiLang.T("Notice (notice)", "Уведомление (notice)"),
        JournalLogLevel.Info => UiLang.T("Info (info)", "Инфо (info)"),
        JournalLogLevel.Debug => UiLang.T("Debug (debug)", "Отладка (debug)"),
        _ => level.ToString()
    };

    public static string JournalLogLevelShortName(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Emergency => UiLang.T("EMERG", "АВАРИЯ"),
        JournalLogLevel.Alert => UiLang.T("ALERT", "ТРЕВОГА"),
        JournalLogLevel.Critical => UiLang.T("CRIT", "КРИТ"),
        JournalLogLevel.Error => UiLang.T("ERROR", "ОШИБКА"),
        JournalLogLevel.Warning => UiLang.T("WARN", "ВНИМ."),
        JournalLogLevel.Notice => UiLang.T("NOTICE", "УВЕД."),
        JournalLogLevel.Info => UiLang.T("INFO", "ИНФО"),
        JournalLogLevel.Debug => UiLang.T("DEBUG", "ОТЛ."),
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
        JournalLogLevel.Debug => UiLang.T("Verbose (debug) — store everything (default)", "Подробный (debug) — записывать всё (по умолчанию)"),
        JournalLogLevel.Info => UiLang.T("Normal (info) — skip debug noise (recommended)", "Обычный (info) — без отладочного шума, рекомендуется"),
        JournalLogLevel.Notice => UiLang.T("Quiet (notice) — important events and above", "Сдержанный (notice) — важные события и выше"),
        JournalLogLevel.Warning => UiLang.T("Compact (warning) — warnings and errors only", "Экономный (warning) — только предупреждения и ошибки"),
        JournalLogLevel.Error => UiLang.T("Minimal (err) — errors and failures only", "Минимальный (err) — только ошибки и сбои"),
        JournalLogLevel.Critical => UiLang.T("Critical failures only (crit)", "Только критические аварии (crit)"),
        _ => JournalLogLevelName(level)
    };

    public static string LogFilterPresetName(LogFilterPreset preset) => preset switch
    {
        LogFilterPreset.All => UiLang.T("All events", "Все события"),
        LogFilterPreset.ErrorsOnly => UiLang.T("Errors only", "Только ошибки"),
        LogFilterPreset.KernelAndHardware => UiLang.T("Kernel & hardware", "Оборудование и ядро"),
        LogFilterPreset.SecurityAndAuth => UiLang.T("Logins & security", "Входы и безопасность"),
        LogFilterPreset.PreviousBoot => UiLang.T("Previous boot", "Прошлый запуск"),
        _ => preset.ToString()
    };

    public static string LogTimeScopeName(LogTimeScope scope) => scope switch
    {
        LogTimeScope.CurrentBoot => UiLang.T("Current boot", "Текущий запуск"),
        LogTimeScope.PreviousBoot => UiLang.T("Previous boot", "Прошлый запуск"),
        LogTimeScope.Last15Minutes => UiLang.T("Last 15 minutes", "За 15 минут"),
        LogTimeScope.Last1Hour => UiLang.T("Last 1 hour", "За 1 час"),
        LogTimeScope.Last24Hours => UiLang.T("Last 24 hours", "За 24 часа"),
        LogTimeScope.Last7Days => UiLang.T("Last 7 days", "За 7 дней"),
        LogTimeScope.AllTime => UiLang.T("All time", "Всё время"),
        _ => scope.ToString()
    };

    public static string UToolsOperatingModeName(UToolsOperatingMode mode) => mode switch
    {
        UToolsOperatingMode.Service => UiLang.T("Service (auto-start)", "Служба (автозапуск)"),
        UToolsOperatingMode.Manual => UiLang.T("Manual application", "Обычное приложение"),
        UToolsOperatingMode.OneShot => UiLang.T("One-shot launch", "Разовый запуск"),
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
            return UiLang.IsRu
                ? $"{(int)ts.TotalDays} д {ts.Hours} ч {ts.Minutes} м"
                : $"{(int)ts.TotalDays}d {ts.Hours}h {ts.Minutes}m";
        }

        if (ts.TotalHours >= 1)
        {
            return UiLang.IsRu
                ? $"{ts.Hours} ч {ts.Minutes} м"
                : $"{ts.Hours}h {ts.Minutes}m";
        }

        return UiLang.IsRu
            ? $"{ts.Minutes} м {ts.Seconds} с"
            : $"{ts.Minutes}m {ts.Seconds}s";
    }

    // ---------- System Info (About) ----------

    public static string VirtualizationLabel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || UiLang.IsRu)
        {
            return raw ?? string.Empty;
        }

        return raw switch
        {
            "Контейнер LXC" => "LXC container",
            "Контейнер Docker" => "Docker container",
            "Контейнер Podman" => "Podman container",
            "Контейнер" => "Container",
            "Виртуальная машина" => "Virtual machine",
            _ => raw
        };
    }

    public static string CpuModelName(string? modelName)
    {
        if (string.IsNullOrWhiteSpace(modelName))
        {
            return UiLang.T("Unknown CPU", "Неизвестный процессор");
        }

        if (!UiLang.IsRu && modelName == "Неизвестный процессор")
        {
            return "Unknown CPU";
        }

        return modelName;
    }

    public static string? CpuClustersSummary(string? summary)
    {
        if (string.IsNullOrWhiteSpace(summary) || UiLang.IsRu)
        {
            return summary;
        }

        return summary.Replace(" ГГц", " GHz", StringComparison.Ordinal);
    }

    public static string? SwapSourcesSummary(string? summary)
    {
        if (string.IsNullOrWhiteSpace(summary) || UiLang.IsRu)
        {
            return summary;
        }

        return summary
            .Replace("Раздел подкачки", "Swap partition", StringComparison.Ordinal)
            .Replace("Файл подкачки", "Swap file", StringComparison.Ordinal)
            .Replace("раздел", "partition", StringComparison.Ordinal)
            .Replace("файл", "file", StringComparison.Ordinal);
    }

    public static string GpuName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return UiLang.T("Graphics adapter", "Графический адаптер");
        }

        if (!UiLang.IsRu && name == "Графический адаптер")
        {
            return "Graphics adapter";
        }

        return name;
    }

    public static string ThermalSensorLabel(string? label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return "—";
        }

        if (!UiLang.IsRu && label == "Память (DDR)")
        {
            return "Memory (DDR)";
        }

        return label;
    }

    public static string FormatFrequencyMhz(int? mhz)
    {
        if (mhz is null or <= 0)
        {
            return "—";
        }

        if (mhz.Value >= 1000)
        {
            return UiLang.IsRu
                ? $"{(mhz.Value / 1000.0).ToString("0.00", CultureInfo.InvariantCulture)} ГГц"
                : $"{(mhz.Value / 1000.0).ToString("0.00", CultureInfo.InvariantCulture)} GHz";
        }

        return UiLang.IsRu
            ? $"{mhz.Value} МГц"
            : $"{mhz.Value} MHz";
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
        ServiceActiveCategory.ActiveRunning => UiLang.T("Running", "Работает"),
        ServiceActiveCategory.ActiveExited => UiLang.T("Exited (active)", "Завершена (exited)"),
        ServiceActiveCategory.ReloadingOrTransitioning => UiLang.T("Transitioning", "Переход"),
        ServiceActiveCategory.Failed => UiLang.T("Failed", "Ошибка"),
        ServiceActiveCategory.Inactive => UiLang.T("Stopped", "Остановлена"),
        _ => UiLang.T("Unknown", "Неизвестно")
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
        ServiceEnablementCategory.Enabled => UiLang.T("Enabled", "Включён"),
        ServiceEnablementCategory.Disabled => UiLang.T("Disabled", "Отключён"),
        ServiceEnablementCategory.Static => UiLang.T("Static", "Статическая"),
        ServiceEnablementCategory.Masked => UiLang.T("Masked", "Заблокирована"),
        ServiceEnablementCategory.Indirect => UiLang.T("Indirect", "Косвенный"),
        ServiceEnablementCategory.Generated => UiLang.T("Generated", "Сгенерирована"),
        _ => UiLang.T("Other", "Другое")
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
        ServiceRestartPolicy.Unspecified => UiLang.T("Unspecified (default)", "Не задано (по умолчанию)"),
        ServiceRestartPolicy.No => UiLang.T("Do not restart (no)", "Не перезапускать (no)"),
        ServiceRestartPolicy.OnFailure => UiLang.T("On failure (on-failure)", "При ошибке (on-failure)"),
        ServiceRestartPolicy.Always => UiLang.T("Always (always)", "Всегда (always)"),
        ServiceRestartPolicy.OnAbnormal => UiLang.T("On abnormal exit (on-abnormal)", "При сбое (on-abnormal)"),
        _ => policy.ToString()
    };

    public static string CustomServiceTypeName(CustomServiceType type) => type switch
    {
        CustomServiceType.Simple => UiLang.T("simple (standard process)", "simple (обычный процесс)"),
        CustomServiceType.Oneshot => UiLang.T("oneshot (one-time task)", "oneshot (разовая задача)"),
        CustomServiceType.Forking => UiLang.T("forking (forking daemon)", "forking (демон с fork)"),
        CustomServiceType.Notify => UiLang.T("notify (with sd_notify)", "notify (с sd_notify)"),
        _ => type.ToString()
    };

    public static string TimerOriginName(TimerOriginKind origin) => origin switch
    {
        TimerOriginKind.UToolsService => "UTools",
        TimerOriginKind.UToolsBackup => UiLang.T("UTools backup", "Бэкап UTools"),
        _ => UiLang.T("System", "Системный")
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
        if (val < 1024) return UiLang.IsRu ? $"{val:0} Б" : $"{val:0} B";
        if (val < 1024 * 1024) return UiLang.IsRu
            ? $"{(val / 1024.0).ToString("0.0", CultureInfo.InvariantCulture)} КиБ"
            : $"{(val / 1024.0).ToString("0.0", CultureInfo.InvariantCulture)} KiB";
        if (val < 1024L * 1024L * 1024L) return UiLang.IsRu
            ? $"{(val / (1024.0 * 1024.0)).ToString("0.0", CultureInfo.InvariantCulture)} МиБ"
            : $"{(val / (1024.0 * 1024.0)).ToString("0.0", CultureInfo.InvariantCulture)} MiB";
        return UiLang.IsRu
            ? $"{(val / (1024.0 * 1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture)} ГиБ"
            : $"{(val / (1024.0 * 1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture)} GiB";
    }

    public static string BuildServiceGoogleSearchUrl(string unitName)
    {
        string query = UiLang.IsRu
            ? $"linux systemd {unitName} что за служба"
            : $"linux systemd {unitName} what is this service";
        return "https://www.google.com/search?q=" + Uri.EscapeDataString(query);
    }
}
