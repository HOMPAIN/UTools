using UTools.CommandRunner.Abstractions;

namespace UTools.Modules.Shares;

/// <summary>
/// Represents overall Samba daemon, package, firewall, and configuration readiness.
/// </summary>
public sealed record SambaServiceStatusInfo(
    bool IsSambaInstalled,
    string? SambaVersion,
    bool IsAclInstalled,
    SambaDaemonState DaemonState,
    bool IsBootEnabled,
    string Workgroup,
    string? ServerString,
    bool IsUToolsIncludeConfigured,
    ShareFirewallState FirewallState,
    IReadOnlyList<string> LocalIpv4Addresses,
    bool CanManage,
    string? DiagnosticNote);

/// <summary>
/// Describes an explicit access permission assigned to a Linux user on a share.
/// </summary>
public sealed record ShareUserPermissionEntry(
    string Username,
    ShareUserAccessLevel AccessLevel);

/// <summary>
/// Represents a discovered SMB network share along with filesystem health and effective users.
/// </summary>
public sealed record ShareFolderInfo(
    string Name,
    string Path,
    string? Comment,
    ShareSourceKind Source,
    string SourceLocation,
    bool IsEnabled,
    bool IsBrowseable,
    bool DirectoryExists,
    string? DirectoryOctalPermissions,
    string? DirectoryOwner,
    bool HasPosixAcl,
    IReadOnlyList<string> ReadOnlyUsers,
    IReadOnlyList<string> ReadWriteUsers,
    bool GuestAllowed,
    ShareHealthState Health,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Request to create, update, or adopt a Samba share under UTools management.
/// </summary>
public sealed record ShareUpsertRequest(
    string Name,
    string? OriginalName,
    string Path,
    string? Comment,
    bool IsEnabled,
    bool IsBrowseable,
    IReadOnlyList<ShareUserPermissionEntry> UserPermissions,
    bool CreateDirectoryIfMissing = false,
    bool SyncFilesystemPermissions = true,
    bool ApplyPermissionsRecursively = false,
    bool GrantParentTraverseAcl = false,
    bool AdoptExternal = false);

/// <summary>
/// Result of creating, updating, or adopting a share, including non-fatal warnings.
/// </summary>
public sealed record ShareMutationResult(
    ShareFolderInfo Share,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Represents an ancestor directory blocking traverse (--x) access for one or more users.
/// </summary>
public sealed record ShareBlockedAncestorInfo(
    string AncestorPath,
    string? OctalPermissions,
    IReadOnlyList<string> BlockedUsers);

/// <summary>
/// Result of inspecting a candidate share folder path and its ancestor traverse permissions.
/// </summary>
public sealed record SharePathInspectionInfo(
    string NormalizedPath,
    bool Exists,
    LinuxPathKind Kind,
    string? OctalPermissions,
    string? Owner,
    IReadOnlyList<ShareBlockedAncestorInfo> BlockedAncestors);

/// <summary>
/// Single subdirectory entry returned by the server directory browser.
/// </summary>
public sealed record ShareDirectoryEntryInfo(
    string Name,
    string FullPath,
    string? OctalPermissions,
    string? Owner);

/// <summary>
/// Directory listing for the server folder browser dialog.
/// </summary>
public sealed record ShareBrowserListingInfo(
    string CurrentPath,
    string? ParentPath,
    IReadOnlyList<ShareDirectoryEntryInfo> Directories);

/// <summary>
/// Represents a Linux user paired with Samba account status and assigned shares.
/// Password hashes are never stored or exposed in this DTO.
/// </summary>
public sealed record SmbUserInfo(
    string Username,
    int Uid,
    string PrimaryGroup,
    string HomePath,
    string Shell,
    bool IsSystemUser,
    bool HasSmbAccount,
    bool HasSmbPassword,
    bool IsSmbEnabled,
    DateTimeOffset? PasswordLastChangedUtc,
    IReadOnlyList<string> ReadWriteShares,
    IReadOnlyList<string> ReadOnlyShares);

/// <summary>
/// Active Samba client session reported by smbstatus.
/// </summary>
public sealed record SmbActiveSessionInfo(
    string Pid,
    string Username,
    string Group,
    string ClientMachine,
    string ClientAddress,
    string? ProtocolVersion,
    string? Encryption);

/// <summary>
/// Active share connection reported by smbstatus.
/// </summary>
public sealed record SmbOpenShareConnectionInfo(
    string ShareName,
    string Pid,
    string? Username,
    string ClientMachine,
    string? ConnectedAt);

/// <summary>
/// Currently locked/open file reported by smbstatus.
/// </summary>
public sealed record SmbLockedFileInfo(
    string SharePath,
    string FilePath,
    string? Pid,
    string? Uid,
    string? AccessMode,
    string? OpenedAt);

/// <summary>
/// Aggregated snapshot of Samba service status, shares, users, and live connections.
/// </summary>
public sealed record ShareWorkspaceSnapshot(
    SambaServiceStatusInfo Status,
    IReadOnlyList<ShareFolderInfo> Shares,
    IReadOnlyList<SmbUserInfo> Users,
    IReadOnlyList<SmbActiveSessionInfo> ActiveSessions,
    IReadOnlyList<SmbOpenShareConnectionInfo> ActiveConnections,
    IReadOnlyList<SmbLockedFileInfo> LockedFiles);
