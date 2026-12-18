using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Disks;

/// <summary>
/// Provides high-level Linux storage management across partitioning, mounting, /etc/fstab, loop images, mdadm RAID, and S.M.A.R.T. health.
/// </summary>
public interface IDiskManagementService
{
    /// <summary>
    /// Probes installed disk, RAID, diagnostic, and filesystem utilities.
    /// </summary>
    Task<ModuleResult<DiskToolCapabilitiesDto>> GetCapabilitiesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Enumerates physical, USB, MMC/SD, loop-image, and RAID block disks with partition layout segments.
    /// </summary>
    Task<ModuleResult<IReadOnlyList<DiskSummaryDto>>> GetDisksAsync(
        UserExecutionSession session,
        bool forceRefresh = false,
        CancellationToken ct = default);

    /// <summary>
    /// Returns detailed summary information for a specific disk device path.
    /// </summary>
    Task<ModuleResult<DiskSummaryDto>> GetDiskDetailsAsync(
        string diskDevicePath,
        UserExecutionSession session,
        bool forceRefresh = false,
        CancellationToken ct = default);

    /// <summary>
    /// Initializes a new GPT or MBR partition table on an unprotected, unmounted disk.
    /// </summary>
    Task<ModuleResult> InitializePartitionTableAsync(
        DiskInitializeTableRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Creates a new partition in an unallocated disk region and optionally formats it.
    /// </summary>
    Task<ModuleResult<DiskPartitionDto>> CreatePartitionAsync(
        DiskCreatePartitionRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Deletes an unprotected, unmounted partition from its parent disk.
    /// </summary>
    Task<ModuleResult> DeletePartitionAsync(
        string partitionDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Sets or updates the filesystem volume label on a partition.
    /// </summary>
    Task<ModuleResult> SetPartitionLabelAsync(
        DiskSetLabelRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Expands an existing partition and its underlying filesystem into trailing unallocated space.
    /// </summary>
    Task<ModuleResult<DiskPartitionDto>> GrowPartitionAsync(
        DiskGrowPartitionRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Safely flushes buffers and powers off or ejects a removable/USB disk.
    /// </summary>
    Task<ModuleResult> EjectDiskAsync(
        string diskDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Returns active/mountable storage entries combined with parsed /etc/fstab records.
    /// </summary>
    Task<ModuleResult<DiskMountsOverviewDto>> GetMountsOverviewAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Mounts a block device or partition onto a validated mount point and optionally persists it in /etc/fstab.
    /// </summary>
    Task<ModuleResult> MountPartitionAsync(
        DiskMountRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Mounts an SMB/CIFS or NFS network share onto a validated mount point and optionally persists it in /etc/fstab.
    /// </summary>
    Task<ModuleResult> MountNetworkShareAsync(
        DiskNetworkMountRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Mounts an enabled /etc/fstab entry by its validated mount point.
    /// </summary>
    Task<ModuleResult> MountFromFstabAsync(
        string mountPoint,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Unmounts an unprotected device or mount point, optionally using lazy unmount.
    /// </summary>
    Task<ModuleResult> UnmountAsync(
        DiskUnmountRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Inserts or updates a non-system /etc/fstab entry.
    /// </summary>
    Task<ModuleResult> UpsertFstabEntryAsync(
        FstabUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Enables or comments out an existing non-system /etc/fstab entry by line number.
    /// </summary>
    Task<ModuleResult> SetFstabEntryEnabledAsync(
        int lineNumber,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Removes a non-system /etc/fstab entry by line number.
    /// </summary>
    Task<ModuleResult> RemoveFstabEntryAsync(
        int lineNumber,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Attaches an image file as a loop block device and optionally mounts its filesystem.
    /// </summary>
    Task<ModuleResult<string>> AttachLoopImageAsync(
        DiskLoopAttachRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Detaches an unmounted loop block device.
    /// </summary>
    Task<ModuleResult> DetachLoopDeviceAsync(
        string loopDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Inspects processes currently holding a device or mount point open via fuser/lsof.
    /// </summary>
    Task<ModuleResult<IReadOnlyList<DiskBusyProcessDto>>> GetBusyProcessesAsync(
        string targetOrDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Reads mdadm RAID arrays and lists eligible candidate devices for RAID operations.
    /// </summary>
    Task<ModuleResult<DiskRaidOverviewDto>> GetRaidOverviewAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Adds a spare, marks a member faulty, or removes a member from an mdadm RAID array.
    /// </summary>
    Task<ModuleResult> ManageRaidMemberAsync(
        RaidManageMemberRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Stops an unmounted, unprotected mdadm RAID array.
    /// </summary>
    Task<ModuleResult> StopRaidArrayAsync(
        string arrayDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Scans and assembles inactive mdadm RAID arrays.
    /// </summary>
    Task<ModuleResult> AssembleRaidArraysAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Retrieves detailed SMART, NVMe, or eMMC/SD health telemetry for a disk.
    /// </summary>
    Task<ModuleResult<DiskHealthDetailsDto>> GetDiskHealthAsync(
        string diskDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    /// <summary>
    /// Triggers a short or extended SMART self-test on a supported disk.
    /// </summary>
    Task<ModuleResult> StartSmartSelfTestAsync(
        string diskDevicePath,
        bool longTest,
        UserExecutionSession session,
        CancellationToken ct = default);
}
