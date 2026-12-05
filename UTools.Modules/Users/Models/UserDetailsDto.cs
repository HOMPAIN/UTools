namespace UTools.Modules.Users;

/// <summary>
/// Health and permissions diagnostic for a user's home directory.
/// </summary>
public sealed record HomeHealthDto(
    bool Exists,
    string? OctalPermissions,
    int? OwnerUid,
    int? OwnerGid,
    bool IsHealthy,
    string? IssueDescription);

/// <summary>
/// Tab 1: Basic user profile, home directory, shell, and full account lock state.
/// </summary>
public sealed record UserProfileAndHomeDto(
    string Username,
    int Uid,
    string PrimaryGroupName,
    string? DisplayName,
    string HomePath,
    HomeHealthDto HomeHealth,
    string Shell,
    bool IsInteractiveShell,
    IReadOnlyList<string> AvailableShells,
    bool IsAccountLocked);

/// <summary>
/// Computed effective SSH login capability and reasoning.
/// </summary>
public sealed record EffectiveSshStatusDto(
    bool CanLogin,
    string SummaryReason,
    bool AllowedBySshdConfig);

/// <summary>
/// Parsed entry from a user's authorized_keys file.
/// </summary>
public sealed record SshPublicKeyDto(
    int Index,
    string KeyType,
    string FingerprintOrPreview,
    string? Comment,
    string RawLine);

/// <summary>
/// Health and permissions diagnostic for ~/.ssh and ~/.ssh/authorized_keys.
/// </summary>
public sealed record SshPermissionsHealthDto(
    bool SshDirExists,
    string? SshDirPermissions,
    bool AuthorizedKeysExists,
    string? AuthorizedKeysPermissions,
    bool OwnerMatchesUser,
    bool IsHealthy,
    string? WarningMessage);

/// <summary>
/// Tab 2: Password state and SSH keys/permissions.
/// </summary>
public sealed record UserAuthAndSshDto(
    PasswordStatus PasswordStatus,
    bool IsPasswordLoginAllowed,
    EffectiveSshStatusDto EffectiveSshStatus,
    IReadOnlyList<SshPublicKeyDto> AuthorizedKeys,
    SshPermissionsHealthDto SshPermissionsHealth);

/// <summary>
/// Group item enriched with category, description, and user membership flags.
/// </summary>
public sealed record CategorizedGroupItemDto(
    string Name,
    int Gid,
    GroupCategory Category,
    string? Description,
    bool IsSystemGroup,
    bool IsPrimary,
    bool IsMember);

/// <summary>
/// Tab 3: Sudo mode and categorized group memberships.
/// </summary>
public sealed record UserGroupsAndSudoDto(
    SudoAccessMode SudoMode,
    bool HasCustomSudoersFile,
    IReadOnlyList<CategorizedGroupItemDto> Groups);

/// <summary>
/// Active interactive login session reported by the system.
/// </summary>
public sealed record ActiveLoginSessionDto(
    string Terminal,
    string? RemoteHost,
    DateTimeOffset? StartedAt);

/// <summary>
/// Running process owned by the user.
/// </summary>
public sealed record UserProcessDto(
    int Pid,
    string CommandName,
    TimeSpan Elapsed,
    string State);

/// <summary>
/// Tab 4: Active sessions, last login, running processes, and safety protections.
/// </summary>
public sealed record UserActivityAndMaintenanceDto(
    IReadOnlyList<ActiveLoginSessionDto> ActiveSessions,
    DateTimeOffset? LastLoginAt,
    bool IsLastLoginSupported,
    IReadOnlyList<UserProcessDto> ActiveProcesses,
    bool CanDelete,
    bool CanLockOrRevokeSudo,
    string? ProtectionReason);

/// <summary>
/// Complete 4-tab user details DTO.
/// </summary>
public sealed record UserDetailsDto(
    UserProfileAndHomeDto Profile,
    UserAuthAndSshDto AuthAndSsh,
    UserGroupsAndSudoDto GroupsAndSudo,
    UserActivityAndMaintenanceDto ActivityAndMaintenance,
    bool HasPrivilegedDetails);
