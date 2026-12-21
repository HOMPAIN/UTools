namespace UTools.Modules.Backups;

/// <summary>
/// Defines the supported backup artifact formats and scopes.
/// </summary>
public enum BackupKind
{
    FolderRsync,
    FolderArchive,
    SystemSnapshot,
    SystemDiskImage
}

/// <summary>
/// Defines compression algorithms used for archive and disk-image backups.
/// </summary>
public enum BackupCompressionKind
{
    None,
    Gzip,
    Zstd
}

/// <summary>
/// Identifies how a backup item was created or added to the catalog.
/// </summary>
public enum BackupOriginKind
{
    Manual,
    Scheduled,
    Imported
}

/// <summary>
/// Defines supported systemd timer schedule frequencies.
/// </summary>
public enum BackupScheduleFrequency
{
    Daily,
    Weekly,
    Monthly,
    CustomOnCalendar
}

/// <summary>
/// Represents the outcome of the most recent scheduled backup execution.
/// </summary>
public enum BackupRunOutcome
{
    NeverRun,
    Succeeded,
    SkippedNoChanges,
    Failed
}

/// <summary>
/// Identifies the kind of long-running backup or restore background job.
/// </summary>
public enum BackupJobKind
{
    CreateFolderBackup,
    RestoreFolderBackup,
    CreateSystemSnapshot,
    RestoreSystemSnapshot,
    CreateSystemDiskImage,
    RunScheduleNow,
    DryRunSimulation,
    RepeatBackup,
    OverwriteBackup
}

/// <summary>
/// Represents the lifecycle state of a background backup job.
/// </summary>
public enum BackupJobState
{
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled
}
