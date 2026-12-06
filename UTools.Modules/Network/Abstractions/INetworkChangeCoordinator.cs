using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Network;

/// <summary>
/// Coordinates single-flight safe network mutations with pre-change configuration snapshots and timed automatic rollback.
/// </summary>
public interface INetworkChangeCoordinator : IDisposable
{
    event Action<PendingNetworkChangeInfo>? StateChanged;

    PendingNetworkChangeInfo? CurrentChange { get; }

    bool HasPendingChange { get; }

    Task<ModuleResult<PendingNetworkChangeInfo>> ApplyProtectedAsync(
        string operationTitle,
        string? targetInterface,
        Func<UserExecutionSession, CancellationToken, Task<ModuleResult>> applyMutation,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        CancellationToken ct = default);

    Task<ModuleResult<PendingNetworkChangeInfo>> RunSimulatedProtectedChangeAsync(
        string operationTitle,
        Func<CancellationToken, Task<ModuleResult>> applyAction,
        Func<CancellationToken, Task<ModuleResult>> rollbackAction,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        string? targetInterface = null,
        CancellationToken ct = default);

    Task<ModuleResult<PendingNetworkChangeInfo>> ConfirmAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default);

    Task<ModuleResult<PendingNetworkChangeInfo>> RollbackNowAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default);
}
