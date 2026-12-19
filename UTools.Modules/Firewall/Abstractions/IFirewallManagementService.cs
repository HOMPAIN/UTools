using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Firewall;

/// <summary>
/// Provides high-level Linux UFW firewall management, listening port correlation, app profiles, and log inspection.
/// </summary>
public interface IFirewallManagementService
{
    Task<ModuleResult<FirewallStatusInfo>> GetStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<FirewallWorkspaceSnapshot>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<FirewallRuleInfo>>> GetRulesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> AddRuleAsync(
        FirewallRuleCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteRulesByIndicesAsync(
        IReadOnlyList<int> indices,
        bool allowCriticalDeletion,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ReplaceRulesAsync(
        IReadOnlyList<int> existingIndices,
        FirewallRuleCreateRequest newRule,
        bool allowCriticalModification,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> MoveRuleAsync(
        int ruleIndex,
        bool moveUp,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> EnsureSessionCriticalRulesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetEnabledAsync(
        bool enabled,
        bool autoAllowCriticalPorts,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ReloadAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ResetAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetDefaultPoliciesAsync(
        FirewallDefaultPolicy incoming,
        FirewallDefaultPolicy outgoing,
        FirewallDefaultPolicy? routed,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetIpv6EnabledAsync(
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetServiceBootEnabledAsync(
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetLoggingLevelAsync(
        FirewallLoggingLevel level,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<FirewallListeningPortInfo>>> GetListeningPortsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<FirewallAppProfileInfo>>> GetAppProfilesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetAppProfileAccessAsync(
        string profileName,
        FirewallRuleAction? action,
        string? comment,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<FirewallLogReportInfo>> GetLogsAsync(
        int maxEntries,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> BlockIpAddressAsync(
        string ipOrCidr,
        string? comment,
        UserExecutionSession session,
        CancellationToken ct = default);
}
