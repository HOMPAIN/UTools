namespace UTools.Modules.Firewall;

/// <summary>
/// Represents the operational state of UFW on the host.
/// </summary>
public enum FirewallActiveState
{
    Unknown,
    NotInstalled,
    Inactive,
    Active
}

/// <summary>
/// Represents the action applied by a UFW rule.
/// </summary>
public enum FirewallRuleAction
{
    Allow,
    Deny,
    Reject,
    Limit
}

/// <summary>
/// Represents the traffic direction of a UFW rule.
/// </summary>
public enum FirewallDirection
{
    Incoming,
    Outgoing,
    Routed
}

/// <summary>
/// Represents the default policy for a traffic direction in UFW.
/// </summary>
public enum FirewallDefaultPolicy
{
    Deny,
    Reject,
    Allow,
    Disabled
}

/// <summary>
/// Represents UFW kernel logging verbosity.
/// </summary>
public enum FirewallLoggingLevel
{
    Off,
    Low,
    Medium,
    High,
    Full
}

/// <summary>
/// Represents the transport protocol of a firewall rule or listening socket.
/// </summary>
public enum FirewallProtocol
{
    Any,
    Tcp,
    Udp
}

/// <summary>
/// Represents the IP address family scope when creating a UFW rule.
/// </summary>
public enum FirewallAddressFamily
{
    Any,
    Ipv4Only,
    Ipv6Only
}

/// <summary>
/// Indicates whether a listening socket is bound only to loopback or exposed to external interfaces.
/// </summary>
public enum PortBindScope
{
    LocalOnly,
    ExternalNetwork
}

/// <summary>
/// Summarizes effective firewall accessibility of a listening port.
/// </summary>
public enum PortFirewallState
{
    LocalOnly,
    Allowed,
    RateLimited,
    Blocked,
    FirewallInactive,
    UnknownNoSudo
}

/// <summary>
/// Summarizes how a UFW application profile is currently configured in rules.
/// </summary>
public enum FirewallAppRuleState
{
    NotConfigured,
    Allowed,
    RateLimited,
    Blocked,
    Mixed
}

/// <summary>
/// Represents the event type parsed from UFW kernel logs.
/// </summary>
public enum FirewallLogEventKind
{
    Block,
    Allow,
    Audit,
    LimitBlock,
    Other
}

/// <summary>
/// Represents the lifecycle state of a protected firewall change with auto-rollback.
/// </summary>
public enum FirewallPendingChangeStatus
{
    Idle,
    PendingConfirmation,
    Confirming,
    Confirmed,
    RollingBack,
    RolledBack,
    RollbackFailed
}
