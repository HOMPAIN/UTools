namespace UTools.Modules.Firewall;

/// <summary>
/// Represents the status of an ongoing or recently completed protected firewall mutation.
/// </summary>
public sealed record PendingFirewallChangeInfo(
    Guid ChangeId,
    string OperationTitle,
    FirewallPendingChangeStatus Status,
    string InitiatedBy,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    int TimeoutSeconds,
    int AutoRollbackRemainingSeconds,
    string? StatusMessage,
    string? ErrorMessage);
