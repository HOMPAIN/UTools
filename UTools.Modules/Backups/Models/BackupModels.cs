namespace UTools.Modules.Backups;

/// <summary>
/// Defines system-disk configuration and state paths used by the backup module and systemd runners.
/// </summary>
public sealed record BackupStoragePaths(
    string ConfigRoot = "/etc/utools/backups",
    string StateRoot = "/var/lib/utools/backups",
    string SystemdUnitDir = "/etc/systemd/system")
{
    private string NormalizedConfigRoot => ConfigRoot.TrimEnd('/');
    private string NormalizedStateRoot => StateRoot.TrimEnd('/');
    private string NormalizedSystemdUnitDir => SystemdUnitDir.TrimEnd('/');

    public string SchedulesDir => $"{NormalizedConfigRoot}/schedules";
    public string RunnersDir => $"{NormalizedConfigRoot}/runners";
    public string ItemsDir => $"{NormalizedStateRoot}/items";
    public string StatusDir => $"{NormalizedStateRoot}/status";
    public string FingerprintDir => $"{NormalizedStateRoot}/state";

    public string GetScheduleJsonPath(string id) => $"{SchedulesDir}/{id}.json";
    public string GetRunnerScriptPath(string id) => $"{RunnersDir}/{id}.sh";
    public string GetSystemdServiceName(string id) => $"utools-backup-{id}.service";
    public string GetSystemdTimerName(string id) => $"utools-backup-{id}.timer";
    public string GetSystemdServicePath(string id) => $"{NormalizedSystemdUnitDir}/{GetSystemdServiceName(id)}";
    public string GetSystemdTimerPath(string id) => $"{NormalizedSystemdUnitDir}/{GetSystemdTimerName(id)}";
    public string GetItemJsonPath(string id) => $"{ItemsDir}/{id}.json";
    public string GetStatusJsonPath(string id) => $"{StatusDir}/{id}.json";
    public string GetFingerprintPath(string key) => $"{FingerprintDir}/{key}.sha256";
    internal string GetLastDirPath(string id) => $"{FingerprintDir}/sched-{id}.lastdir";
}

/// <summary>
/// Reports availability of Linux utilities required by backup, schedule, and streaming operations.
/// </summary>
public sealed record BackupCapabilitiesDto(
    bool HasRsync,
    bool HasTar,
    bool HasZstd,
    bool HasGzip,
    bool HasDd,
    bool HasSfdisk,
    bool HasFind,
    bool HasSha256Sum,
    bool HasSystemctl,
    bool HasSystemdAnalyze,
    bool HasMkfifo,
    bool HasFlock);

/// <summary>
/// Describes the current root filesystem mount and its underlying physical disk device.
/// </summary>
public sealed record SystemDiskTargetInfoDto(
    string RootMountSource,
    string RootFilesystem,
    string PhysicalDiskPath,
    string PhysicalDiskName,
    long PhysicalDiskSizeBytes,
    long RootTotalBytes,
    long RootUsedBytes,
    long RootAvailableBytes);

/// <summary>
/// Represents a cataloged backup artifact stored on disk.
/// </summary>
public sealed record BackupItemDto(
    string BackupId,
    string Title,
    BackupKind Kind,
    BackupOriginKind Origin,
    string? ScheduleId,
    DateTimeOffset CreatedAtUtc,
    string SourcePath,
    string? SourceDiskDevice,
    string TargetDirectory,
    string ArtifactPath,
    string DownloadFileName,
    BackupCompressionKind Compression,
    long SizeBytes,
    string? UsedHardlinkBase,
    IReadOnlyList<string> ExcludePatterns,
    string? Notes);

/// <summary>
/// Persists the outcome of the latest execution for a scheduled backup.
/// </summary>
public sealed record BackupScheduleStatusDto(
    string ScheduleId,
    DateTimeOffset? LastRunAtUtc,
    BackupRunOutcome LastOutcome,
    string? LastMessage,
    string? LastCreatedBackupId);

/// <summary>
/// Represents a configured backup schedule combined with live systemd timer and last-run status.
/// </summary>
public sealed record BackupScheduleDto(
    string ScheduleId,
    string Title,
    bool Enabled,
    BackupKind Kind,
    string SourcePath,
    string TargetDirectory,
    BackupCompressionKind Compression,
    IReadOnlyList<string> ExcludePatterns,
    bool SkipIfUnchanged,
    BackupScheduleFrequency Frequency,
    string TimeOfDay,
    IReadOnlyList<DayOfWeek> DaysOfWeek,
    int? DayOfMonth,
    string? CustomCalendarSpec,
    string ResolvedOnCalendar,
    DateTimeOffset? NextRunAtUtc,
    DateTimeOffset? LastRunAtUtc,
    BackupRunOutcome LastOutcome,
    string? LastMessage,
    string? LastCreatedBackupId,
    bool IsTimerActive,
    string? SourceDiskDevice = null);

/// <summary>
/// Provides the complete system-disk-only workspace state for the backup module.
/// </summary>
public sealed record BackupWorkspaceSnapshotDto(
    BackupCapabilitiesDto Capabilities,
    SystemDiskTargetInfoDto? SystemDisk,
    IReadOnlyList<BackupItemDto> Items,
    IReadOnlyList<BackupScheduleDto> Schedules);

/// <summary>
/// Request payload to create or update a systemd-backed backup schedule.
/// </summary>
public sealed record BackupScheduleUpsertRequest(
    string? ScheduleId,
    string Title,
    bool Enabled,
    BackupKind Kind,
    string SourcePath,
    string TargetDirectory,
    BackupCompressionKind Compression = BackupCompressionKind.Zstd,
    IReadOnlyList<string>? ExcludePatterns = null,
    bool SkipIfUnchanged = true,
    BackupScheduleFrequency Frequency = BackupScheduleFrequency.Weekly,
    string TimeOfDay = "03:00",
    IReadOnlyList<DayOfWeek>? DaysOfWeek = null,
    int? DayOfMonth = 1,
    string? CustomCalendarSpec = null,
    string? SourceDiskDevice = null,
    string? LinkBackupId = null);

/// <summary>
/// Request payload to update editable metadata/settings of an existing cataloged backup item.
/// </summary>
public sealed record BackupItemUpdateRequest(
    string BackupId,
    string Title,
    string? SourcePath = null,
    string? TargetDirectory = null,
    BackupCompressionKind? Compression = null,
    IReadOnlyList<string>? ExcludePatterns = null,
    bool? SkipIfUnchanged = null,
    string? LinkedScheduleId = null);

/// <summary>
/// Result of updating a backup item, including the synchronized schedule when one is linked.
/// </summary>
public sealed record BackupItemUpdateResultDto(
    BackupItemDto Item,
    BackupScheduleDto? UpdatedSchedule);

/// <summary>
/// Request payload to start a background backup, restore, or scheduled run job.
/// </summary>
public sealed record BackupJobRequest(
    BackupJobKind Kind,
    string? Title = null,
    BackupKind BackupKind = BackupKind.FolderRsync,
    string? SourcePath = null,
    string? SourceDiskDevice = null,
    string? TargetDirectory = null,
    BackupCompressionKind Compression = BackupCompressionKind.Zstd,
    IReadOnlyList<string>? ExcludePatterns = null,
    bool SkipIfUnchanged = false,
    string? BackupId = null,
    string? RestoreTargetDirectory = null,
    bool DeleteExtraneousFiles = false,
    bool RebootAfterRestore = false,
    string? ScheduleId = null);

/// <summary>
/// Immutable point-in-time snapshot of a background backup job.
/// </summary>
public sealed record BackupJobSnapshot(
    Guid JobId,
    BackupJobKind Kind,
    string Title,
    string TargetSummary,
    string InitiatedBy,
    BackupJobState State,
    int ProgressPercent,
    string StatusMessage,
    bool CanCancel,
    DateTimeOffset StartedAt,
    DateTimeOffset? FinishedAt,
    string? ErrorMessage,
    BackupItemDto? ResultItem,
    bool SkippedNoChanges,
    IReadOnlyList<string> LogLines);

/// <summary>
/// Describes HTTP download metadata for a backup artifact or streamed directory archive.
/// </summary>
public sealed record BackupDownloadMetadataDto(
    string FileName,
    long? ContentLength,
    bool IsDirectoryStream);
