using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Backups;

/// <summary>
/// Coordinates single-flight background backup, restore, disk-image, and scheduled execution jobs with live progress and logs.
/// </summary>
public interface IBackupJobCoordinator : IDisposable
{
    event Action<BackupJobSnapshot>? JobChanged;

    BackupJobSnapshot? CurrentJob { get; }

    IReadOnlyList<BackupJobSnapshot> RecentJobs { get; }

    Task<ModuleResult<BackupJobSnapshot>> StartJobAsync(
        BackupJobRequest request,
        UserExecutionSession callerSession,
        CancellationToken ct = default);

    ModuleResult CancelCurrentJob();

    void DismissJob(Guid jobId);

    bool IsJobDismissed(Guid jobId);
}
