namespace UTools.Modules.Disks;

/// <summary>
/// Describes Linux tool support and limits for a specific filesystem.
/// </summary>
public sealed record DiskFilesystemSupportDto(
    string Filesystem,
    string DisplayName,
    string Description,
    bool CanFormat,
    bool CanLabel,
    bool CanCheck,
    bool CanGrowOnline,
    bool CanGrowOffline,
    int MaxLabelLength);

/// <summary>
/// Reports installed disk partitioning, diagnostics, RAID, loop, and filesystem utilities on the host.
/// </summary>
public sealed record DiskToolCapabilitiesDto(
    bool HasParted,
    bool HasSfdisk,
    bool HasSmartctl,
    bool HasMdadm,
    bool HasLosetup,
    bool HasFuser,
    bool HasLsof,
    bool HasUdisksctl,
    bool HasMountCifs,
    bool HasMountNfs,
    IReadOnlyList<DiskFilesystemSupportDto> Filesystems);

/// <summary>
/// Detailed metadata, usage, mount state, protection status, and growth capacity for a disk partition.
/// </summary>
public sealed record DiskPartitionDto(
    string Name,
    string DevicePath,
    string ParentDiskPath,
    int PartitionNumber,
    long StartBytes,
    long SizeBytes,
    string? Filesystem,
    string? Label,
    string? PartLabel,
    string? Uuid,
    string? PartUuid,
    string? PartType,
    DiskPartitionRole Role,
    bool IsMounted,
    string? PrimaryMountPoint,
    IReadOnlyList<string> MountPoints,
    long? FsUsedBytes,
    long? FsAvailableBytes,
    int? FsUsePercent,
    bool HasFstabEntry,
    string? FstabMountPoint,
    bool IsSystemProtected,
    string? ProtectionReason,
    bool CanGrow,
    long MaxGrowableAdditionalBytes);

/// <summary>
/// Represents a contiguous visual segment (allocated partition or unallocated gap) on a disk.
/// </summary>
public sealed record DiskLayoutSegmentDto(
    string SegmentId,
    DiskSegmentKind Kind,
    long StartBytes,
    long SizeBytes,
    double DisplayWidthPercent,
    DiskPartitionDto? Partition);

/// <summary>
/// Comprehensive summary of a block disk device, its hardware identity, health, partitions, and visual segments.
/// </summary>
public sealed record DiskSummaryDto(
    string Name,
    string DevicePath,
    string DisplayName,
    string? Vendor,
    string? Model,
    string? Serial,
    DiskBusKind BusKind,
    DiskMediaKind MediaKind,
    long SizeBytes,
    int LogicalSectorSize,
    int PhysicalSectorSize,
    PartitionTableKind PartitionTable,
    bool IsRemovable,
    bool IsReadOnly,
    bool IsUsb,
    string? LoopBackingFile,
    int? TemperatureCelsius,
    DiskHealthState HealthState,
    string? HealthReason,
    bool IsSystemProtected,
    string? ProtectionReason,
    bool CanInitializeTable,
    bool CanEject,
    bool CanDetachLoop,
    IReadOnlyList<DiskPartitionDto> Partitions,
    IReadOnlyList<DiskLayoutSegmentDto> Segments);

/// <summary>
/// Request to initialize or replace a disk's partition table.
/// </summary>
public sealed record DiskInitializeTableRequest(
    string DiskDevicePath,
    PartitionTableKind TableKind);

/// <summary>
/// Request to create a partition within an unallocated segment and optionally format it.
/// </summary>
public sealed record DiskCreatePartitionRequest(
    string DiskDevicePath,
    long UnallocatedStartBytes,
    long SizeBytes,
    string? FormatFilesystem = "ext4",
    string? Label = null);

/// <summary>
/// Request to update the filesystem label of an existing partition.
/// </summary>
public sealed record DiskSetLabelRequest(
    string PartitionDevicePath,
    string NewLabel);

/// <summary>
/// Request to expand an existing partition and its filesystem into trailing unallocated space.
/// </summary>
public sealed record DiskGrowPartitionRequest(
    string PartitionDevicePath,
    long? TargetAdditionalBytes = null);
