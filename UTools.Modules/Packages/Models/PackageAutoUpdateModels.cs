namespace UTools.Modules.Packages;

/// <summary>
/// Automatic unattended-upgrades scope.
/// </summary>
public enum AutoUpdateMode
{
    SecurityOnly,
    AllUpdates
}

/// <summary>
/// Current configuration and systemd timer status of unattended-upgrades.
/// </summary>
public sealed record AutoUpdateSettingsDto(
    bool IsUnattendedUpgradesInstalled,
    bool Enabled,
    AutoUpdateMode Mode,
    bool RemoveUnusedDependencies,
    bool AutomaticReboot,
    string AutomaticRebootTime,
    int UpdatePackageListsDays,
    int DownloadUpgradeableDays,
    bool TimersActive);

/// <summary>
/// Request to update unattended-upgrades and APT::Periodic configuration files.
/// </summary>
public sealed record UpdateAutoUpdateSettingsRequest(
    bool Enabled,
    AutoUpdateMode Mode,
    bool RemoveUnusedDependencies,
    bool AutomaticReboot,
    string AutomaticRebootTime = "02:00",
    int UpdatePackageListsDays = 1,
    int DownloadUpgradeableDays = 1);
