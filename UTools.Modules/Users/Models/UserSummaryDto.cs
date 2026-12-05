namespace UTools.Modules.Users;

/// <summary>
/// Compact SSH status summary for a user row.
/// </summary>
public sealed record SshAccessSummary(
    bool CanLoginViaSsh,
    int AuthorizedKeysCount,
    bool HasPermissionWarning);

/// <summary>
/// Compact home directory status summary for a user row.
/// </summary>
public sealed record HomeDirectorySummary(
    string Path,
    bool Exists,
    bool HasPermissionWarning);

/// <summary>
/// Summary DTO for a user entry in the user list table.
/// </summary>
public sealed record UserSummaryDto(
    string Username,
    int Uid,
    int PrimaryGid,
    string? DisplayName,
    bool IsSystemUser,
    bool IsOnline,
    bool IsAccountLocked,
    bool IsPasswordLocked,
    SudoAccessMode SudoMode,
    SshAccessSummary SshAccess,
    HomeDirectorySummary Home,
    IReadOnlyList<string> SecondaryGroups,
    DateTimeOffset? LastLoginAt,
    bool HasPrivilegedDetails);
