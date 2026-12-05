namespace UTools.Modules.Users;

/// <summary>
/// Detailed view of a Linux group including primary and secondary members.
/// </summary>
public sealed record GroupDetailsDto(
    string Name,
    int Gid,
    GroupCategory Category,
    string? Description,
    bool IsSystemGroup,
    IReadOnlyList<string> PrimaryUsers,
    IReadOnlyList<string> SecondaryMembers,
    bool CanDelete,
    string? DeleteBlockedReason);

/// <summary>
/// Request payload for creating a new Linux group.
/// </summary>
public sealed record CreateGroupRequest(
    string Name,
    int? Gid = null,
    bool IsSystemGroup = false);
