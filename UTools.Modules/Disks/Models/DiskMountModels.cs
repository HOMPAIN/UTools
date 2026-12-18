namespace UTools.Modules.Disks;

/// <summary>
/// Represents an active or mountable block device entry combined with df usage and /etc/fstab state.
/// </summary>
public sealed record DiskMountEntryDto(
    string SourceDevice,
    string? ResolvedDevicePath,
    string? Uuid,
    string? Label,
    string? Filesystem,
    string? MountPoint,
    bool IsMounted,
    bool IsReadOnly,
    string? Options,
    long? TotalBytes,
    long? UsedBytes,
    long? AvailableBytes,
    int? UsePercent,
    long? InodesTotal,
    long? InodesUsed,
    int? InodesUsePercent,
    bool HasFstabEntry,
    string? FstabSpec,
    string? FstabOptions,
    bool IsLoopMount,
    string? LoopBackingFile,
    bool IsSystemProtected,
    string? ProtectionReason,
    bool IsNetworkMount = false,
    NetworkShareProtocol? NetworkProtocol = null);

/// <summary>
/// Parsed record from /etc/fstab preserving line position and protection status.
/// </summary>
public sealed record FstabRecordDto(
    int LineNumber,
    string Spec,
    string MountPoint,
    string Filesystem,
    string Options,
    int Dump,
    int Pass,
    bool IsEnabled,
    bool IsSystemProtected);

/// <summary>
/// Combined overview of mounted/mountable storage entries and /etc/fstab records.
/// </summary>
public sealed record DiskMountsOverviewDto(
    IReadOnlyList<DiskMountEntryDto> Entries,
    IReadOnlyList<FstabRecordDto> FstabRecords);

/// <summary>
/// Request to mount a block device or partition at a specified mount point.
/// </summary>
public sealed record DiskMountRequest(
    string DevicePath,
    string MountPoint,
    bool ReadOnly = false,
    bool AllowRegularUserWrite = true,
    bool NoAtime = true,
    bool PersistInFstab = false);

/// <summary>
/// Request to unmount a device path or mount point.
/// </summary>
public sealed record DiskUnmountRequest(
    string TargetOrDevicePath,
    bool Lazy = false);

/// <summary>
/// Request to insert or update a non-system /etc/fstab entry.
/// </summary>
public sealed record FstabUpsertRequest(
    string DevicePathOrUuid,
    string MountPoint,
    string? Filesystem = null,
    bool ReadOnly = false,
    bool AllowRegularUserWrite = true,
    bool NoAtime = true);

/// <summary>
/// Request to attach a disk image file as a loop device and optionally mount it.
/// </summary>
public sealed record DiskLoopAttachRequest(
    string ImageFilePath,
    bool MountAutomatically = true,
    string? PreferredMountPoint = null);

/// <summary>
/// Request to mount an SMB/CIFS or NFS network share onto a validated mount point.
/// </summary>
public sealed record DiskNetworkMountRequest(
    NetworkShareProtocol Protocol,
    string Server,
    string RemotePath,
    string MountPoint,
    string? Username = null,
    string? Password = null,
    string? Domain = null,
    bool Guest = false,
    string? ProtocolVersion = null,
    bool ReadOnly = false,
    bool AllowRegularUserWrite = true,
    bool PersistInFstab = false);

/// <summary>
/// Describes a Linux process currently holding a mount point or block device busy.
/// </summary>
public sealed record DiskBusyProcessDto(
    int Pid,
    string User,
    string ProcessName,
    string AccessKind);
