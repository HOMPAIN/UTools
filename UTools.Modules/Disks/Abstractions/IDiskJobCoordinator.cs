using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Disks;

/// <summary>
/// Coordinates single-flight asynchronous disk operations (formatting, fsck, read benchmark, RAID creation, dry-run) with live logs and progress.
/// </summary>
public interface IDiskJobCoordinator : IDisposable
{
    event Action<DiskJobSnapshot>? JobChanged;

    DiskJobSnapshot? CurrentJob { get; }

    IReadOnlyList<DiskJobSnapshot> RecentJobs { get; }

    Task<ModuleResult<DiskJobSnapshot>> StartJobAsync(
        DiskJobRequest request,
        UserExecutionSession callerSession,
        CancellationToken ct = default);

    ModuleResult CancelCurrentJob();

    bool IsJobDismissed(Guid jobId);

    void DismissJob(Guid jobId);
}
