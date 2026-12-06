namespace UTools.Modules.Network;

/// <summary>
/// Describes a Linux bridge interface, its member ports, STP state, addresses, and persistent config.
/// </summary>
public sealed record NetworkBridgeInfo(
    string Name,
    OperationalState State,
    bool IsAdminUp,
    string? MacAddress,
    int Mtu,
    IReadOnlyList<string> MemberInterfaces,
    bool? StpEnabled,
    int? ForwardDelaySeconds,
    IReadOnlyList<NetworkAddressInfo> Addresses,
    NetworkPersistentConfigInfo? PersistentConfig);

/// <summary>
/// Describes an 802.1Q VLAN interface, its parent link, VLAN ID, addresses, and persistent config.
/// </summary>
public sealed record NetworkVlanInfo(
    string Name,
    string ParentInterface,
    int VlanId,
    OperationalState State,
    bool IsAdminUp,
    int Mtu,
    IReadOnlyList<NetworkAddressInfo> Addresses,
    NetworkPersistentConfigInfo? PersistentConfig);

/// <summary>
/// Describes a Linux bonding interface, its bonding mode, slave ports, MII monitor interval, and persistent config.
/// </summary>
public sealed record NetworkBondInfo(
    string Name,
    BondMode Mode,
    string RawMode,
    OperationalState State,
    bool IsAdminUp,
    int Mtu,
    int? MiiMonitorMs,
    string? PrimarySlave,
    IReadOnlyList<string> MemberInterfaces,
    IReadOnlyList<NetworkAddressInfo> Addresses,
    NetworkPersistentConfigInfo? PersistentConfig);

/// <summary>
/// Represents an active or persistent IPv4/IPv6 route entry.
/// </summary>
public sealed record NetworkRouteInfo(
    bool IsIpv6,
    string Destination,
    string? Gateway,
    string? InterfaceName,
    int? Metric,
    string? Protocol,
    string? Scope,
    string? PreferredSource,
    string? Table,
    bool IsDefault,
    bool IsPersistent,
    string? PersistentProfileOrFile);

/// <summary>
/// Represents a single entry in the kernel ARP/NDP neighbor cache.
/// </summary>
public sealed record NetworkNeighborInfo(
    bool IsIpv6,
    string IpAddress,
    string InterfaceName,
    string? MacAddress,
    string State);
