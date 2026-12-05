using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Users;

/// <summary>
/// Provides management operations for Linux groups.
/// </summary>
public interface IGroupManagementService
{
    Task<ModuleResult<IReadOnlyList<GroupDetailsDto>>> GetGroupsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<GroupDetailsDto>> CreateGroupAsync(
        CreateGroupRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetGroupMembersAsync(
        string groupName,
        IReadOnlyList<string> members,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteGroupAsync(
        string groupName,
        UserExecutionSession session,
        CancellationToken ct = default);
}
