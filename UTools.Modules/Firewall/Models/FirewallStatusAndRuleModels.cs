namespace UTools.Modules.Firewall;

/// <summary>
/// Summarizes detected active Web UI and SSH ports and whether UFW currently allows them.
/// </summary>
public sealed record FirewallSessionProtectionInfo(
    IReadOnlyList<int> WebPorts,
    IReadOnlyList<int> SshPorts,
    bool AreWebPortsAllowed,
    bool AreSshPortsAllowed,
    bool IsSafeToEnable,
    IReadOnlyList<int> MissingCriticalPorts);

/// <summary>
/// Represents overall UFW status, policies, system settings, and anti-lockout readiness.
/// </summary>
public sealed record FirewallStatusInfo(
    bool IsInstalled,
    string? PackageVersion,
    FirewallActiveState State,
    bool IsServiceEnabledOnBoot,
    bool CanInspectRules,
    bool CanManage,
    FirewallDefaultPolicy DefaultIncoming,
    FirewallDefaultPolicy DefaultOutgoing,
    FirewallDefaultPolicy DefaultRouted,
    FirewallLoggingLevel LoggingLevel,
    bool Ipv6Enabled,
    int TotalRuleCount,
    FirewallSessionProtectionInfo SessionProtection,
    string? DiagnosticNote);

/// <summary>
/// Represents a single numbered UFW rule (either IPv4 or IPv6).
/// </summary>
public sealed record FirewallRuleInfo(
    int Index,
    bool IsIpv6,
    FirewallRuleAction Action,
    FirewallDirection Direction,
    string ToDisplay,
    string? PortOrApp,
    bool IsAppProfile,
    FirewallProtocol Protocol,
    string? InterfaceName,
    string FromDisplay,
    string? SourceAddress,
    string? Comment,
    string RawLine,
    bool IsSessionCritical,
    string? SessionCriticalLabel);

/// <summary>
/// Describes a request to create a new UFW rule.
/// </summary>
public sealed record FirewallRuleCreateRequest(
    FirewallRuleAction Action,
    FirewallDirection Direction = FirewallDirection.Incoming,
    string? PortOrApp = null,
    bool IsAppProfile = false,
    FirewallProtocol Protocol = FirewallProtocol.Any,
    string? SourceAddress = null,
    string? DestinationAddress = null,
    string? InterfaceName = null,
    string? Comment = null,
    int? InsertPosition = null,
    FirewallAddressFamily AddressFamily = FirewallAddressFamily.Any);

/// <summary>
/// Aggregated snapshot of UFW status, rules, listening ports, and application profiles loaded in one pass.
/// </summary>
public sealed record FirewallWorkspaceSnapshot(
    FirewallStatusInfo Status,
    IReadOnlyList<FirewallRuleInfo> Rules,
    IReadOnlyList<FirewallListeningPortInfo> ListeningPorts,
    IReadOnlyList<FirewallAppProfileInfo> AppProfiles);
