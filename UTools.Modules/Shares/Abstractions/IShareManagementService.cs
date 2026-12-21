using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Shares;

/// <summary>
/// Provides Samba (SMB/CIFS) network folder sharing, POSIX ACL synchronization,
/// SMB user management, and active connection inspection.
/// </summary>
public interface IShareManagementService
{
    Task<ModuleResult<ShareWorkspaceSnapshot>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<SambaServiceStatusInfo>> GetStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<ShareFolderInfo>>> GetSharesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<SharePathInspectionInfo>> InspectPathAsync(
        string path,
        IReadOnlyList<string>? usernames,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<ShareBrowserListingInfo>> BrowseDirectoriesAsync(
        string path,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<ShareDirectoryEntryInfo>> CreateDirectoryAsync(
        string parentPath,
        string directoryName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<ShareMutationResult>> UpsertShareAsync(
        ShareUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetShareEnabledAsync(
        string shareName,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteShareAsync(
        string shareName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<SmbUserInfo>>> GetSmbUsersAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetSmbUserPasswordAsync(
        string username,
        ReadOnlyMemory<char> password,
        bool enableAccount,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetSmbUserEnabledAsync(
        string username,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> RemoveSmbUserAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ControlServiceAsync(
        SambaServiceAction action,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetWorkgroupAsync(
        string workgroup,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> AllowSambaInFirewallAsync(
        UserExecutionSession session,
        CancellationToken ct = default);
}
