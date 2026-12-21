using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Backups;

/// <summary>
/// Manages backup capabilities, system-disk catalog state, systemd schedules, storage scanning, and FIFO artifact downloads.
/// </summary>
public interface IBackupManagementService
{
    BackupStoragePaths StoragePaths { get; }

    Task<ModuleResult<BackupCapabilitiesDto>> GetCapabilitiesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<BackupWorkspaceSnapshotDto>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<BackupItemDto>>> ScanStorageDirectoryAsync(
        string targetDirectory,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteBackupItemAsync(
        string backupId,
        bool deleteFilesFromDisk,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<BackupItemUpdateResultDto>> UpdateBackupItemAsync(
        BackupItemUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<BackupScheduleDto>> UpsertScheduleAsync(
        BackupScheduleUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<BackupScheduleDto>> SetScheduleEnabledAsync(
        string scheduleId,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteScheduleAsync(
        string scheduleId,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<BackupDownloadMetadataDto>> GetDownloadMetadataAsync(
        string backupId,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> StreamBackupDownloadAsync(
        string backupId,
        Stream destination,
        UserExecutionSession session,
        CancellationToken ct = default);
}
