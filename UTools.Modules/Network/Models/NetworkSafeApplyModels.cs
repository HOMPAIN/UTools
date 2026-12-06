namespace UTools.Modules.Network;

/// <summary>
/// Represents the status and countdown of a protected network change awaiting confirmation or auto-rollback.
/// </summary>
public sealed record PendingNetworkChangeInfo(
    Guid ChangeId,
    PendingChangeStatus Status,
    string OperationTitle,
    string? TargetInterface,
    NetworkBackendKind Backend,
    string InitiatedBy,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? DeadlineUtc,
    int TimeoutSeconds,
    int AutoRollbackRemainingSeconds,
    string? StatusMessage,
    string? ErrorMessage,
    bool IsSimulated);
