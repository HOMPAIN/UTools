namespace UTools.Modules.Users;

/// <summary>
/// Request payload for creating a new Linux user account.
/// </summary>
public sealed record CreateUserRequest(
    string Username,
    string? Password = null,
    string? DisplayName = null,
    string? HomePath = null,
    string? Shell = null,
    int? Uid = null,
    IReadOnlyList<string>? SecondaryGroups = null,
    SudoAccessMode SudoMode = SudoAccessMode.None,
    string? SshPublicKey = null,
    bool CreateHome = true);

/// <summary>
/// Request payload for updating a user's profile, shell, and home directory.
/// Null properties leave the corresponding fields unchanged.
/// </summary>
public sealed record UpdateUserProfileRequest(
    string Username,
    string? DisplayName = null,
    string? Shell = null,
    string? HomePath = null,
    bool MoveHomeIfChanged = true,
    bool CreateHomeIfMissing = true);

/// <summary>
/// Request payload for updating a user's supplementary groups and sudo access mode.
/// </summary>
public sealed record UpdateUserGroupsRequest(
    string Username,
    IReadOnlyList<string> SecondaryGroups,
    SudoAccessMode SudoMode);

/// <summary>
/// Request payload for deleting a Linux user account.
/// </summary>
public sealed record DeleteUserRequest(
    string Username,
    bool RemoveHomeAndMailSpool = false,
    bool ForceKillProcesses = false);
