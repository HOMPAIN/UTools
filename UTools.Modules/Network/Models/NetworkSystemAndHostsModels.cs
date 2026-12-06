namespace UTools.Modules.Network;

/// <summary>
/// Describes the system hostname and effective DNS resolver state.
/// </summary>
public sealed record NetworkHostnameDnsInfo(
    string StaticHostname,
    string? TransientHostname,
    string? PrettyHostname,
    IReadOnlyList<string> EffectiveDnsServers,
    IReadOnlyList<string> SearchDomains,
    string DnsResolverSource,
    bool IsResolvConfSymlink);

/// <summary>
/// Represents an active or disabled host mapping line in /etc/hosts.
/// </summary>
public sealed record HostEntryRecord(
    int LineNumber,
    string IpAddress,
    IReadOnlyList<string> Hostnames,
    string? Comment,
    bool IsEnabled,
    bool IsMandatoryLoopback);

/// <summary>
/// Request to add a new host mapping or update an existing line in /etc/hosts.
/// </summary>
public sealed record HostEntryUpsertRequest(
    int? LineNumber,
    string IpAddress,
    IReadOnlyList<string> Hostnames,
    string? Comment = null,
    bool IsEnabled = true);
