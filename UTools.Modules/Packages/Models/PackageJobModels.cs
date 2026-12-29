namespace UTools.Modules.Packages;

/// <summary>
/// Operation type executed by IPackageJobCoordinator.
/// </summary>
public enum PackageJobKind
{
    UpdateLists,
    UpgradeAll,
    FullUpgrade,
    UpgradeSelected,
    InstallPackages,
    InstallDebFile,
    RemovePackages,
    Autoremove,
    CleanCache,
    PurgeResidualConfigs,
    RepairBrokenPackages,
    DryRunSimulation
}

/// <summary>
/// Lifecycle state of an asynchronous package management job.
/// </summary>
public enum PackageJobState
{
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled
}

/// <summary>
/// Request describing an asynchronous package management job.
/// </summary>
public sealed record PackageJobRequest(
    PackageJobKind Kind,
    IReadOnlyList<string>? Packages = null,
    bool Purge = false,
    bool AutocleanOnly = false,
    string? LocalDebFilePath = null,
    string? Description = null);

/// <summary>
/// Immutable point-in-time snapshot of a package management job.
/// </summary>
public sealed record PackageJobSnapshot(
    Guid JobId,
    PackageJobKind Kind,
    string Title,
    string InitiatedBy,
    PackageJobState State,
    int ProgressPercent,
    string StatusMessage,
    bool CanCancel,
    DateTimeOffset StartedAt,
    DateTimeOffset? FinishedAt,
    string? ErrorMessage,
    IReadOnlyList<string> LogLines);
