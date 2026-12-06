namespace UTools.Modules.Network;

/// <summary>
/// Describes the detected network management backend capabilities on the host.
/// </summary>
public sealed record NetworkBackendStatusInfo(
    NetworkBackendKind Backend,
    string? NetplanRenderer,
    bool IsNetworkManagerRunning,
    bool HasNetplan,
    IReadOnlyList<string> NetplanConfigFiles,
    bool CanPersistChanges,
    string? DiagnosticNote);

/// <summary>
/// Represents a single IPv4 or IPv6 address assigned to an interface.
/// </summary>
public sealed record NetworkAddressInfo(
    string Family,
    string Address,
    int PrefixLength,
    string Cidr,
    string? Scope,
    string? Label,
    bool IsDynamic);

/// <summary>
/// Represents kernel RX/TX byte, packet, error, and drop counters for a network interface.
/// </summary>
public sealed record NetworkInterfaceStatsInfo(
    long RxBytes,
    long TxBytes,
    long RxPackets,
    long TxPackets,
    long RxErrors,
    long TxErrors,
    long RxDropped,
    long TxDropped);

/// <summary>
/// Represents a persistent static route attached to a NetworkManager profile or Netplan interface block.
/// </summary>
public sealed record NetworkStaticRouteConfig(
    string DestinationCidr,
    string Gateway,
    int? Metric,
    bool IsIpv6);

/// <summary>
/// Represents the persistent configuration stored for an interface in NetworkManager or Netplan.
/// </summary>
public sealed record NetworkPersistentConfigInfo(
    string? ProfileName,
    string? ProfileId,
    bool HasPersistentConfig,
    Ipv4Method Ipv4Method,
    IReadOnlyList<string> StaticIpv4Addresses,
    string? Ipv4Gateway,
    Ipv6Method Ipv6Method,
    IReadOnlyList<string> StaticIpv6Addresses,
    string? Ipv6Gateway,
    IReadOnlyList<string> DnsServers,
    IReadOnlyList<string> SearchDomains,
    IReadOnlyList<NetworkStaticRouteConfig> StaticRoutes,
    int? ConfiguredMtu,
    string? ClonedMacAddress,
    bool? WakeOnLan,
    bool AutoConnect,
    string? ControllerInterface);

/// <summary>
/// Combines live kernel state, hardware link metadata, traffic statistics, and persistent configuration for an interface.
/// </summary>
public sealed record NetworkInterfaceInfo(
    string Name,
    int IfIndex,
    NetworkInterfaceKind Kind,
    OperationalState State,
    bool IsAdminUp,
    bool HasCarrier,
    int Mtu,
    string? MacAddress,
    string? PermanentMacAddress,
    string? MasterInterface,
    string? Driver,
    int? SpeedMbps,
    string? Duplex,
    bool? AutoNegotiation,
    bool? WakeOnLanEnabled,
    bool? WakeOnLanSupported,
    bool IsDefaultRouteInterface,
    bool IsLoopback,
    int? VlanId,
    string? ParentInterface,
    IReadOnlyList<NetworkAddressInfo> Addresses,
    string? ActiveIpv4Gateway,
    string? ActiveIpv6Gateway,
    IReadOnlyList<string> ActiveDnsServers,
    NetworkInterfaceStatsInfo Stats,
    NetworkPersistentConfigInfo? PersistentConfig,
    bool CanManage,
    string? ManageBlockedReason);
