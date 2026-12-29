namespace UTools.Modules.Packages;

/// <summary>
/// Action kind for non-destructive apt-get simulation previews.
/// </summary>
public enum PackageOperationPreviewAction
{
    Install,
    Upgrade,
    UpgradeAll,
    FullUpgrade,
    Remove,
    Purge,
    Autoremove,
    InstallDeb
}

/// <summary>
/// Request describing an apt-get simulation preview.
/// </summary>
public sealed record PackageOperationPreviewRequest(
    PackageOperationPreviewAction Action,
    IReadOnlyList<string>? Packages = null,
    string? DebFilePath = null);

/// <summary>
/// Parsed dry-run preview showing impacted packages, download size, and disk space delta.
/// </summary>
public sealed record PackageOperationPreviewDto(
    bool Succeeded,
    IReadOnlyList<string> ToInstall,
    IReadOnlyList<string> ToUpgrade,
    IReadOnlyList<string> ToRemove,
    IReadOnlyList<string> ToPurge,
    IReadOnlyList<string> KeptBack,
    long? DownloadBytes,
    long? DiskDeltaBytes,
    string SummaryLine,
    string RawSimulationOutput);

/// <summary>
/// Metadata extracted from a local .deb package archive and optional dependency simulation.
/// </summary>
public sealed record DebPackageInfoDto(
    string FilePath,
    string PackageName,
    string? Version,
    string? Architecture,
    string? Maintainer,
    string? Description,
    string? Depends,
    long? InstalledSizeKb,
    PackageOperationPreviewDto? InstallPreview);

/// <summary>
/// Reclaimable disk space and leftover package state summary.
/// </summary>
public sealed record PackageCleanupSummaryDto(
    IReadOnlyList<string> AutoremovePackages,
    long CacheBytes,
    int CacheDebCount,
    IReadOnlyList<string> ResidualConfigPackages);
