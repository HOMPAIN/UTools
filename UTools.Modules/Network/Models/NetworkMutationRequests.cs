namespace UTools.Modules.Network;

/// <summary>
/// Request to update persistent IPv4/IPv6, DNS, MTU, MAC, Wake-on-LAN, and autoconnect settings for an interface.
/// </summary>
public sealed record NetworkAdapterEditRequest(
    string InterfaceName,
    Ipv4Method Ipv4Method,
    IReadOnlyList<string>? StaticIpv4Addresses = null,
    string? Ipv4Gateway = null,
    Ipv6Method Ipv6Method = Ipv6Method.Auto,
    IReadOnlyList<string>? StaticIpv6Addresses = null,
    string? Ipv6Gateway = null,
    IReadOnlyList<string>? DnsServers = null,
    IReadOnlyList<string>? SearchDomains = null,
    int? Mtu = null,
    string? ClonedMacAddress = null,
    bool? WakeOnLan = null,
    bool AutoConnect = true,
    bool ReplaceDnsServers = true);

/// <summary>
/// Request to create a persistent Linux bridge interface and optionally enslave member ports.
/// </summary>
public sealed record NetworkBridgeCreateRequest(
    string BridgeName,
    IReadOnlyList<string> MemberInterfaces,
    bool EnableStp = false,
    int? ForwardDelaySeconds = null,
    Ipv4Method Ipv4Method = Ipv4Method.Auto,
    IReadOnlyList<string>? StaticIpv4Addresses = null,
    string? Ipv4Gateway = null,
    Ipv6Method Ipv6Method = Ipv6Method.Auto,
    IReadOnlyList<string>? StaticIpv6Addresses = null,
    string? Ipv6Gateway = null,
    IReadOnlyList<string>? DnsServers = null,
    IReadOnlyList<string>? SearchDomains = null,
    int? Mtu = null);

/// <summary>
/// Request to atomically create a bridge, transfer L3 IP/gateway/DNS/route configuration from a source interface onto it, and enslave the source port.
/// </summary>
public sealed record NetworkMigrateToBridgeRequest(
    string SourceInterface,
    string BridgeName,
    bool EnableStp = false,
    int? ForwardDelaySeconds = null,
    IReadOnlyList<string>? AdditionalMemberInterfaces = null,
    bool PreserveMacAddress = true);

/// <summary>
/// Request to create a persistent 802.1Q VLAN interface.
/// </summary>
public sealed record NetworkVlanCreateRequest(
    string ParentInterface,
    int VlanId,
    string? VlanInterfaceName = null,
    Ipv4Method Ipv4Method = Ipv4Method.Auto,
    IReadOnlyList<string>? StaticIpv4Addresses = null,
    string? Ipv4Gateway = null,
    Ipv6Method Ipv6Method = Ipv6Method.Auto,
    IReadOnlyList<string>? StaticIpv6Addresses = null,
    string? Ipv6Gateway = null,
    IReadOnlyList<string>? DnsServers = null,
    int? Mtu = null);

/// <summary>
/// Request to create a persistent Linux bonding interface with member ports.
/// </summary>
public sealed record NetworkBondCreateRequest(
    string BondName,
    BondMode Mode,
    IReadOnlyList<string> MemberInterfaces,
    int MiiMonitorMs = 100,
    string? PrimaryInterface = null,
    Ipv4Method Ipv4Method = Ipv4Method.Auto,
    IReadOnlyList<string>? StaticIpv4Addresses = null,
    string? Ipv4Gateway = null,
    Ipv6Method Ipv6Method = Ipv6Method.Auto,
    IReadOnlyList<string>? StaticIpv6Addresses = null,
    string? Ipv6Gateway = null,
    IReadOnlyList<string>? DnsServers = null,
    int? Mtu = null);

/// <summary>
/// Request to add a persistent static IPv4 or IPv6 route to an interface.
/// </summary>
public sealed record NetworkRouteCreateRequest(
    string InterfaceName,
    string DestinationCidr,
    string Gateway,
    int? Metric = null);

/// <summary>
/// Request to remove a persistent static IPv4 or IPv6 route from an interface.
/// </summary>
public sealed record NetworkRouteDeleteRequest(
    string InterfaceName,
    string DestinationCidr,
    string? Gateway = null,
    int? Metric = null);
