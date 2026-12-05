namespace UTools.Modules.Packages;

/// <summary>
/// High-level operation type inferred from /var/log/apt/history.log.
/// </summary>
public enum AptHistoryOperation
{
    Install,
    Upgrade,
    Remove,
    Purge,
    Reinstall,
    Other
}

/// <summary>
/// Parsed transaction stanza from /var/log/apt/history.log.
/// </summary>
public sealed record AptHistoryEntryDto(
    DateTimeOffset? StartDate,
    DateTimeOffset? EndDate,
    AptHistoryOperation Operation,
    string? CommandLine,
    string? RequestedBy,
    IReadOnlyList<string> Installed,
    IReadOnlyList<string> Upgraded,
    IReadOnlyList<string> Removed,
    IReadOnlyList<string> Purged);
