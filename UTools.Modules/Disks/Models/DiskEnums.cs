namespace UTools.Modules.Disks;

/// <summary>
/// Physical transport or bus kind for a Linux block device.
/// </summary>
public enum DiskBusKind
{
    Unknown,
    Nvme,
    Sata,
    Usb,
    Mmc,
    Raid,
    Loop,
    Virtual
}

/// <summary>
/// Storage media classification combining bus, rotational flags, sysfs metadata, and SMART data.
/// </summary>
public enum DiskMediaKind
{
    Unknown,
    Nvme,
    Ssd,
    Hdd,
    Emmc,
    SdCard,
    UsbFlash,
    RaidArray,
    LoopImage
}

/// <summary>
/// Partition table format on a disk device.
/// </summary>
public enum PartitionTableKind
{
    None,
    Gpt,
    Mbr,
    Other
}

/// <summary>
/// Kind of visual segment on a disk layout bar.
/// </summary>
public enum DiskSegmentKind
{
    Partition,
    Unallocated
}

/// <summary>
/// Functional role of a partition on a Linux disk.
/// </summary>
public enum DiskPartitionRole
{
    Normal,
    SystemProtected,
    Swap,
    RaidMember,
    LvmMember,
    LuksEncrypted,
    ExtendedContainer
}

/// <summary>
/// Overall health status derived from SMART, NVMe, or sysfs eMMC/SD indicators.
/// </summary>
public enum DiskHealthState
{
    Unknown,
    Healthy,
    Warning,
    Critical,
    NotSupported
}

/// <summary>
/// Operational state of a Linux mdadm RAID array.
/// </summary>
public enum RaidArrayState
{
    Clean,
    Active,
    Degraded,
    Recovering,
    Resyncing,
    Reshaping,
    Inactive,
    Faulty
}

/// <summary>
/// Role of a member device inside an mdadm RAID array.
/// </summary>
public enum RaidMemberRole
{
    InSync,
    Spare,
    Faulty,
    Rebuilding,
    WriteMostly
}

/// <summary>
/// Operation kind executed asynchronously by <see cref="IDiskJobCoordinator"/>.
/// </summary>
public enum DiskJobKind
{
    FormatPartition,
    CheckFilesystem,
    ReadSpeedBenchmark,
    CreateRaidArray,
    DryRunSimulation
}

/// <summary>
/// Lifecycle state of a background disk management job.
/// </summary>
public enum DiskJobState
{
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled
}

/// <summary>
/// Network filesystem protocol supported for remote share mounting.
/// </summary>
public enum NetworkShareProtocol
{
    Smb,
    Nfs
}
