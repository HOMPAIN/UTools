namespace UTools.Modules.Network;

/// <summary>
/// Identifies the active persistent network configuration backend detected on the Linux host.
/// </summary>
public enum NetworkBackendKind
{
    NetworkManager,
    Netplan,
    ReadOnlyFallback
}

/// <summary>
/// Categorizes a Linux network interface by its link/driver kind.
/// </summary>
public enum NetworkInterfaceKind
{
    Unknown,
    Loopback,
    Ethernet,
    Bridge,
    Vlan,
    Bond,
    Wireless,
    Virtual
}

/// <summary>
/// Represents the operational state reported by the Linux kernel for a network link.
/// </summary>
public enum OperationalState
{
    Unknown,
    Up,
    Down,
    LowerLayerDown,
    Dormant,
    Testing,
    NotPresent
}

/// <summary>
/// Specifies the IPv4 addressing configuration mode.
/// </summary>
public enum Ipv4Method
{
    Auto,
    Manual,
    Disabled,
    LinkLocal
}

/// <summary>
/// Specifies the IPv6 addressing configuration mode.
/// </summary>
public enum Ipv6Method
{
    Auto,
    Dhcp,
    Manual,
    LinkLocal,
    Disabled
}

/// <summary>
/// Specifies the Linux kernel bonding mode.
/// </summary>
public enum BondMode
{
    BalanceRr,
    ActiveBackup,
    BalanceXor,
    Broadcast,
    Ieee8023ad,
    BalanceTlb,
    BalanceAlb
}

/// <summary>
/// Represents the lifecycle state of a protected network change supervised by the auto-rollback coordinator.
/// </summary>
public enum PendingChangeStatus
{
    Idle,
    PendingConfirmation,
    Confirming,
    Confirmed,
    RollingBack,
    RolledBack,
    RollbackFailed
}

/// <summary>
/// Identifies the diagnostic utility or mechanism used by the network diagnostic service.
/// </summary>
public enum DiagnosticToolKind
{
    Ping,
    Traceroute,
    Tracepath,
    IcmpTraceroute,
    DnsLookup,
    TcpPortCheck
}
