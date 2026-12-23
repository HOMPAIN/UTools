namespace UTools.Modules.SystemSettings;

/// <summary>
/// Defines configurable system file and directory paths used by the system settings module.
/// Overridable in self-tests so mutations stay inside an isolated temporary directory.
/// </summary>
public sealed record SystemSettingsStoragePaths(
    string SshdConfigPath = "/etc/ssh/sshd_config",
    string SshdDropInPath = "/etc/ssh/sshd_config.d/99-utools.conf",
    string LocaleGenPath = "/etc/locale.gen",
    string DefaultLocalePath = "/etc/default/locale",
    string LocaleConfPath = "/etc/locale.conf",
    string TimesyncdDropInPath = "/etc/systemd/timesyncd.conf.d/99-utools.conf",
    string FstabPath = "/etc/fstab",
    string SwapSysctlPath = "/etc/sysctl.d/99-utools-swap.conf",
    string JournaldDropInPath = "/etc/systemd/journald.conf.d/99-utools.conf",
    string CoredumpDropInPath = "/etc/systemd/coredump.conf.d/99-utools.conf",
    string CoredumpDirectory = "/var/lib/systemd/coredump",
    string RebootRequiredFlagPath = "/var/run/reboot-required",
    string RebootRequiredPackagesPath = "/var/run/reboot-required.pkgs",
    string UToolsDefaultConfigPath = "/etc/default/utools",
    string UToolsStateDirectory = "/var/lib/utools")
{
    public const string ManagedSwapFileName = "utools.swap";
}

/// <summary>
/// Full point-in-time snapshot for the System Settings screen.
/// </summary>
public sealed record SystemSettingsSnapshotDto(
    SshSettingsDto Ssh,
    LocaleSettingsDto Locale,
    DateTimeSettingsDto DateTime,
    SwapSettingsDto Swap,
    LogsAndDumpsSettingsDto LogsAndDumps,
    SystemPowerStatusDto Power,
    UToolsPanelSettingsDto UToolsPanel,
    IReadOnlyList<string> Warnings);

/// <summary>
/// SSH daemon status and effective authentication settings.
/// </summary>
public sealed record SshSettingsDto(
    bool IsInstalled,
    string ServiceUnitName,
    string? SocketUnitName,
    bool IsActive,
    bool IsEnabledOnBoot,
    int Port,
    SshAuthMode AuthMode,
    SshRootLoginPolicy RootLoginPolicy,
    string CurrentUser,
    int CurrentUserAuthorizedKeysCount,
    bool IsUfwActive,
    bool IsPortAllowedInUfw);

/// <summary>
/// Entry from /etc/locale.gen catalog.
/// </summary>
public sealed record LocaleCatalogEntryDto(
    string Locale,
    bool IsEnabledInLocaleGen,
    bool IsGenerated);

/// <summary>
/// Console locale status and available UTF-8 locales.
/// </summary>
public sealed record LocaleSettingsDto(
    string CurrentLang,
    IReadOnlyList<string> GeneratedLocales,
    IReadOnlyList<LocaleCatalogEntryDto> AvailableUtf8Locales,
    bool HasLocaleGenTool);

/// <summary>
/// System clock, timezone, and NTP configuration.
/// </summary>
public sealed record DateTimeSettingsDto(
    string LocalTimeIso,
    string UtcTimeIso,
    string Timezone,
    IReadOnlyList<string> AvailableTimezones,
    bool CanNtp,
    bool NtpEnabled,
    bool NtpSynchronized,
    bool HasTimesyncd,
    IReadOnlyList<string> CustomNtpServers);

/// <summary>
/// Active swap device or file reported by /proc/swaps.
/// </summary>
public sealed record ActiveSwapEntryDto(
    string Path,
    string Type,
    long SizeBytes,
    long UsedBytes,
    int Priority,
    bool IsManagedByUTools);

/// <summary>
/// Eligible mounted filesystem where a managed swap file can be created.
/// </summary>
public sealed record SwapTargetDiskDto(
    string MountPoint,
    string DeviceSource,
    string Filesystem,
    long TotalBytes,
    long AvailableBytes);

/// <summary>
/// Memory, swap, swappiness, and managed swap file status.
/// </summary>
public sealed record SwapSettingsDto(
    long MemTotalBytes,
    long MemAvailableBytes,
    long SwapTotalBytes,
    long SwapFreeBytes,
    int Swappiness,
    int? ConfiguredSwappiness,
    IReadOnlyList<ActiveSwapEntryDto> ActiveSwaps,
    string? ManagedSwapFilePath,
    string? ManagedSwapMountPoint,
    int ManagedSwapSizeMegabytes,
    IReadOnlyList<SwapTargetDiskDto> EligibleDisks);

/// <summary>
/// Combined settings and usage metrics for systemd-journald logs and systemd-coredump dumps.
/// </summary>
public sealed record LogsAndDumpsSettingsDto(
    long CurrentJournalUsageBytes,
    JournalStorageMode StorageMode,
    int? SystemMaxUseMegabytes,
    int? RuntimeMaxUseMegabytes,
    int? MaxRetentionDays,
    bool IsCoredumpInstalled,
    bool CoredumpEnabled,
    int? CoredumpMaxUseMegabytes,
    int CurrentCoredumpCount,
    long CurrentCoredumpBytes);

/// <summary>
/// System uptime, reboot-required state, and scheduled shutdown status.
/// Intentionally excludes OS and kernel version strings.
/// </summary>
public sealed record SystemPowerStatusDto(
    long UptimeSeconds,
    DateTimeOffset BootTimeUtc,
    bool RebootRequired,
    IReadOnlyList<string> RebootRequiredPackages,
    bool HasScheduledShutdown,
    string? ScheduledShutdownMode,
    DateTimeOffset? ScheduledShutdownTimeUtc);

/// <summary>
/// UTools panel runtime, listening endpoint, HTTPS, and operating mode settings.
/// </summary>
public sealed record UToolsPanelSettingsDto(
    string Version,
    string BindAddress,
    int Port,
    bool UseHttps,
    UToolsOperatingMode ConfiguredMode,
    bool IsServiceUnitInstalled,
    bool IsServiceActive,
    bool IsServiceEnabledOnBoot,
    IReadOnlyList<string> AvailableBindAddresses,
    string ConfigFilePath,
    string ComputedUrl);

public sealed record SshConfigUpdateRequest(
    SshAuthMode AuthMode,
    SshRootLoginPolicy RootLoginPolicy,
    int Port,
    bool ForceWithoutAuthorizedKeys = false,
    bool OpenPortInUfwIfActive = false);

public sealed record LocaleUpdateRequest(
    string DefaultLocale,
    IReadOnlyList<string>? AdditionalLocalesToGenerate = null);

public sealed record TimeNtpUpdateRequest(
    bool Enabled,
    IReadOnlyList<string>? CustomNtpServers = null);

public sealed record ManualDateTimeUpdateRequest(
    string LocalDateTimeText,
    bool DisableNtpIfActive = true);

public sealed record SwapConfigureRequest(
    string TargetMountPoint,
    int SizeMegabytes,
    int? Swappiness = null);

public sealed record JournaldUpdateRequest(
    JournalStorageMode StorageMode,
    int? SystemMaxUseMegabytes,
    int? RuntimeMaxUseMegabytes,
    int? MaxRetentionDays,
    bool VacuumImmediately = true);

public sealed record CoredumpUpdateRequest(
    bool Enabled,
    int? MaxUseMegabytes);

public sealed record UToolsPanelUpdateRequest(
    string BindAddress,
    int Port,
    bool UseHttps,
    UToolsOperatingMode Mode,
    bool ApplyImmediately = false);

public sealed record UToolsPanelUpdateResultDto(
    UToolsPanelSettingsDto Settings,
    bool RestartScheduled,
    string TargetUrl,
    IReadOnlyList<string> Warnings);
