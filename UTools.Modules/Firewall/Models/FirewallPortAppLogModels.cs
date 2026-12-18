namespace UTools.Modules.Firewall;

/// <summary>
/// Represents an active listening socket correlated with UFW rules.
/// </summary>
public sealed record FirewallListeningPortInfo(
    FirewallProtocol Protocol,
    int Port,
    string? ProcessName,
    int? Pid,
    PortBindScope BindScope,
    IReadOnlyList<string> BindAddresses,
    PortFirewallState FirewallState,
    IReadOnlyList<int> MatchingRuleIndices,
    bool IsSessionCritical,
    string? SessionCriticalLabel);

/// <summary>
/// Represents a UFW application profile from /etc/ufw/applications.d correlated with current rules.
/// </summary>
public sealed record FirewallAppProfileInfo(
    string Name,
    string Title,
    string Description,
    string RawPorts,
    IReadOnlyList<string> PortSpecs,
    FirewallAppRuleState RuleState,
    IReadOnlyList<int> MatchingRuleIndices);

/// <summary>
/// Represents a single parsed UFW log event.
/// </summary>
public sealed record FirewallLogEntryInfo(
    DateTimeOffset? Timestamp,
    string RawTimestamp,
    FirewallLogEventKind EventKind,
    string? InInterface,
    string? OutInterface,
    string SourceIp,
    string DestinationIp,
    string Protocol,
    int? SourcePort,
    int? DestinationPort);

/// <summary>
/// Aggregated count of blocked attempts from a source IP address.
/// </summary>
public sealed record FirewallBlockedIpSummary(
    string SourceIp,
    int Count);

/// <summary>
/// Aggregated count of blocked attempts targeting a specific port/protocol.
/// </summary>
public sealed record FirewallTargetedPortSummary(
    int Port,
    string Protocol,
    int Count);

/// <summary>
/// Contains parsed firewall log entries and summary statistics.
/// </summary>
public sealed record FirewallLogReportInfo(
    FirewallLoggingLevel CurrentLevel,
    string LogSource,
    IReadOnlyList<FirewallLogEntryInfo> Entries,
    IReadOnlyList<FirewallBlockedIpSummary> TopBlockedIps,
    IReadOnlyList<FirewallTargetedPortSummary> TopTargetedPorts);
