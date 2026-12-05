namespace UTools.Modules.Packages;

/// <summary>
/// Filter presets for inspecting upgradable packages.
/// </summary>
public enum UpgradableFilter
{
    All,
    Security,
    SystemAndKernel,
    Held
}

/// <summary>
/// High-level system health and APT/dpkg summary.
/// </summary>
public sealed record PackageSystemStatusDto(
    bool RebootRequired,
    IReadOnlyList<string> RebootRequiredPackages,
    bool IsAptLocked,
    string? LockHolderProcess,
    bool NeedsDpkgRepair,
    string? BrokenStateReason,
    DateTimeOffset? LastUpdateListAt,
    int UpgradableCount,
    int SecurityUpgradableCount,
    int HeldCount);

/// <summary>
/// Summary of a package with an available upgrade candidate.
/// </summary>
public sealed record UpgradablePackageDto(
    string Name,
    string InstalledVersion,
    string CandidateVersion,
    string? Architecture,
    string? Origin,
    bool IsSecurityUpdate,
    bool IsKernelOrSystem,
    bool IsHeld,
    bool IsPhased,
    string? Summary);
