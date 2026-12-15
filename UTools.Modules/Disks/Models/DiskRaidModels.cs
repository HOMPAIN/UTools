namespace UTools.Modules.Disks;

/// <summary>
/// Represents a member device inside a Linux mdadm RAID array.
/// </summary>
public sealed record RaidMemberDto(
    string DevicePath,
    int SlotIndex,
    RaidMemberRole Role,
    string StateText);

/// <summary>
/// Detailed state, synchronization progress, and member list of an mdadm RAID array.
/// </summary>
public sealed record RaidArrayDto(
    string Name,
    string DevicePath,
    string Level,
    string HumanLevelTitle,
    RaidArrayState State,
    long SizeBytes,
    int RaidDisksCount,
    int ActiveDisksCount,
    int DegradedCount,
    string? SyncAction,
    double? SyncProgressPercent,
    long? SyncSpeedKbps,
    double? SyncEtaMinutes,
    string? Uuid,
    bool IsMounted,
    string? MountPoint,
    IReadOnlyList<RaidMemberDto> Members);

/// <summary>
/// Describes an eligible unmounted block device or partition available for RAID creation or spare assignment.
/// </summary>
public sealed record RaidCandidateDeviceDto(
    string DevicePath,
    string DisplayName,
    long SizeBytes,
    string? CurrentFilesystem);

/// <summary>
/// Overview of mdadm availability, active RAID arrays, and candidate member devices.
/// </summary>
public sealed record DiskRaidOverviewDto(
    bool IsMdadmInstalled,
    IReadOnlyList<RaidArrayDto> Arrays,
    IReadOnlyList<RaidCandidateDeviceDto> CandidateDevices);

/// <summary>
/// Member management action supported on an existing RAID array.
/// </summary>
public enum RaidMemberAction
{
    AddSpare,
    MarkFaulty,
    Remove
}

/// <summary>
/// Request to add, fail, or remove a member device in an mdadm RAID array.
/// </summary>
public sealed record RaidManageMemberRequest(
    string ArrayDevicePath,
    string MemberDevicePath,
    RaidMemberAction Action);
