using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Network;

/// <summary>
/// Provides live Linux network inspection and persistent configuration management across NetworkManager and Netplan.
/// </summary>
public interface INetworkManagementService
{
    Task<ModuleResult<NetworkBackendStatusInfo>> GetBackendStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<NetworkInterfaceInfo>>> GetInterfacesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<NetworkInterfaceInfo>> GetInterfaceDetailsAsync(
        string interfaceName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<NetworkBridgeInfo>>> GetBridgesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<NetworkVlanInfo>>> GetVlansAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<NetworkBondInfo>>> GetBondsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<NetworkRouteInfo>>> GetRoutesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<NetworkNeighborInfo>>> GetNeighborsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<NetworkHostnameDnsInfo>> GetHostnameAndDnsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> GetHostsEntriesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetInterfaceAdminStateAsync(
        string interfaceName,
        bool up,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ApplyAdapterConfigAsync(
        NetworkAdapterEditRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> CreateBridgeAsync(
        NetworkBridgeCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteBridgeAsync(
        string bridgeName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> MigrateAdapterToBridgeAsync(
        NetworkMigrateToBridgeRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> CreateVlanAsync(
        NetworkVlanCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteVlanAsync(
        string vlanInterfaceName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> CreateBondAsync(
        NetworkBondCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteBondAsync(
        string bondName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> AddStaticRouteAsync(
        NetworkRouteCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> RemoveStaticRouteAsync(
        NetworkRouteDeleteRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> FlushNeighborsAsync(
        string? interfaceName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetHostnameAsync(
        string hostname,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> UpsertHostEntryAsync(
        HostEntryUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> SetHostEntryEnabledAsync(
        int lineNumber,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> RemoveHostEntryAsync(
        int lineNumber,
        UserExecutionSession session,
        CancellationToken ct = default);
}
