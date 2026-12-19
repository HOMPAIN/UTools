using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Packages;

/// <summary>
/// Coordinates single-flight asynchronous APT/dpkg background operations with real-time progress and logs.
/// </summary>
public interface IPackageJobCoordinator : IDisposable
{
    event Action<PackageJobSnapshot>? JobChanged;

    PackageJobSnapshot? CurrentJob { get; }

    IReadOnlyList<PackageJobSnapshot> RecentJobs { get; }

    Task<ModuleResult<PackageJobSnapshot>> StartJobAsync(
        PackageJobRequest request,
        UserExecutionSession callerSession,
        CancellationToken ct = default);

    ModuleResult CancelCurrentJob();

    bool IsJobDismissed(Guid jobId);

    void DismissJob(Guid jobId);
}
