using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Users;

/// <summary>
/// Provides user-space and privileged management operations for Linux user accounts.
/// </summary>
public interface IUserManagementService
{
    Task<ModuleResult<IReadOnlyList<UserSummaryDto>>> GetUsersAsync(
        UserFilterQuery query,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<UserDetailsDto>> GetUserDetailsAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<UserDetailsDto>> CreateUserAsync(
        CreateUserRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<UserDetailsDto>> UpdateProfileAsync(
        UpdateUserProfileRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetAccountLockedAsync(
        string username,
        bool locked,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetPasswordAsync(
        string username,
        ReadOnlyMemory<char> password,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetPasswordLoginAllowedAsync(
        string username,
        bool allowed,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateGroupsAndSudoAsync(
        UpdateUserGroupsRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<SshPublicKeyDto>>> AddSshKeyAsync(
        string username,
        string publicKeyLine,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<SshPublicKeyDto>>> RemoveSshKeyAsync(
        string username,
        int keyIndex,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> RepairSshPermissionsAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> RepairHomeDirectoryAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> TerminateUserProcessesAsync(
        string username,
        bool force,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteUserAsync(
        DeleteUserRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);
}
