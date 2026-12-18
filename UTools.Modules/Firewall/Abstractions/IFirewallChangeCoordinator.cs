using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Firewall;

/// <summary>
/// Coordinates single-flight safe firewall mutations with pre-change configuration snapshots and timed automatic rollback.
/// </summary>
public interface IFirewallChangeCoordinator : IDisposable
{
    event Action<PendingFirewallChangeInfo>? StateChanged;

    PendingFirewallChangeInfo? CurrentChange { get; }

    bool HasPendingChange { get; }

    Task<ModuleResult<PendingFirewallChangeInfo>> ApplyProtectedAsync(
        string operationTitle,
        Func<UserExecutionSession, CancellationToken, Task<ModuleResult>> applyMutation,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        CancellationToken ct = default);

    Task<ModuleResult<PendingFirewallChangeInfo>> RunSimulatedProtectedChangeAsync(
        string operationTitle,
        Func<CancellationToken, Task<ModuleResult>> applyAction,
        Func<CancellationToken, Task<ModuleResult>> rollbackAction,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        CancellationToken ct = default);

    Task<ModuleResult<PendingFirewallChangeInfo>> ConfirmAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default);

    Task<ModuleResult<PendingFirewallChangeInfo>> RollbackNowAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default);
}
