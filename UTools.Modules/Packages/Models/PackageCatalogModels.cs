namespace UTools.Modules.Packages;

/// <summary>
/// Query presets for searching installed or repository packages.
/// </summary>
public enum PackageQueryMode
{
    ManualInstalled,
    Held,
    AllInstalled,
    RepositorySearch
}

/// <summary>
/// Installation state derived from dpkg status flags.
/// </summary>
public enum PackageInstallState
{
    NotInstalled,
    Installed,
    HalfConfigured,
    ResidualConfig
}

/// <summary>
/// Categorization of files belonging to an installed package.
/// </summary>
public enum PackageFileCategory
{
    Config,
    SystemdUnit,
    Executable,
    Other
}

/// <summary>
/// Query criteria for package listing and search.
/// </summary>
public sealed record PackageQuery(
    PackageQueryMode Mode,
    string? SearchText = null);

/// <summary>
/// Compact package row for catalog and installed package tables.
/// </summary>
public sealed record PackageSummaryDto(
    string Name,
    string Version,
    string? Architecture,
    long InstalledSizeKb,
    PackageInstallState InstallState,
    bool IsManual,
    bool IsHeld,
    string? Summary,
    string? CandidateVersion);

/// <summary>
/// Detailed package metadata and policy information.
/// </summary>
public sealed record PackageDetailsDto(
    string Name,
    string? InstalledVersion,
    string? CandidateVersion,
    string? Architecture,
    long InstalledSizeKb,
    PackageInstallState InstallState,
    bool IsManual,
    bool IsHeld,
    string? Section,
    string? Priority,
    string? Maintainer,
    string? Homepage,
    string? OriginRepository,
    string? Summary,
    string? Description,
    IReadOnlyList<string> Depends,
    string? PolicyText);

/// <summary>
/// Represents a file installed by a package and its semantic category.
/// </summary>
public sealed record PackageFileEntryDto(
    string Path,
    PackageFileCategory Category);
