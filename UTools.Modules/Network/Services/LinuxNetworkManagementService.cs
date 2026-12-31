using System.Globalization;
using System.Net;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Network.Internal;

namespace UTools.Modules.Network;

/// <summary>
/// Manages Linux network interfaces, bridges, atomic port-to-bridge migration, VLANs, bonds, routes, neighbors, hostname, and /etc/hosts across NetworkManager and Netplan.
/// </summary>
public sealed class LinuxNetworkManagementService : INetworkManagementService
{
    private const string DefaultUtoolsNetplanFile = "/etc/netplan/99-utools-network.yaml";
    private const string HostsFilePath = "/etc/hosts";

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;

    public LinuxNetworkManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public async Task<ModuleResult<NetworkBackendStatusInfo>> GetBackendStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        DetectedBackendContext ctx = await NetworkBackendHelpers
            .DetectBackendAsync(_commandRunner, _fileAccessor, session, ct)
            .ConfigureAwait(false);
        return ModuleResult<NetworkBackendStatusInfo>.Ok(ctx.Status);
    }

    public async Task<ModuleResult<IReadOnlyList<NetworkInterfaceInfo>>> GetInterfacesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<NetworkSnapshotData> dataResult = await LoadNetworkSnapshotAsync(includeHardwareDetails: true, session, ct).ConfigureAwait(false);
        if (!dataResult.Succeeded)
        {
            return ModuleResult<IReadOnlyList<NetworkInterfaceInfo>>.Fail(dataResult.ErrorCode, dataResult.ErrorMessage!);
        }

        return ModuleResult<IReadOnlyList<NetworkInterfaceInfo>>.Ok(dataResult.Value!.Interfaces);
    }

    public async Task<ModuleResult<NetworkInterfaceInfo>> GetInterfaceDetailsAsync(
        string interfaceName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(interfaceName, out string normName, out string? error))
        {
            return ModuleResult<NetworkInterfaceInfo>.Fail(ModuleErrorCode.ValidationError, error!);
        }

        ModuleResult<IReadOnlyList<NetworkInterfaceInfo>> listResult = await GetInterfacesAsync(session, ct).ConfigureAwait(false);
        if (!listResult.Succeeded)
        {
            return ModuleResult<NetworkInterfaceInfo>.Fail(listResult.ErrorCode, listResult.ErrorMessage!);
        }

        NetworkInterfaceInfo? match = listResult.Value!.FirstOrDefault(i => string.Equals(i.Name, normName, StringComparison.Ordinal));
        if (match is null)
        {
            return ModuleResult<NetworkInterfaceInfo>.Fail(
                ModuleErrorCode.NotFound,
                $"Сетевой интерфейс '{normName}' не найден.");
        }

        return ModuleResult<NetworkInterfaceInfo>.Ok(match);
    }

    public async Task<ModuleResult<IReadOnlyList<NetworkBridgeInfo>>> GetBridgesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<NetworkSnapshotData> dataResult = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!dataResult.Succeeded)
        {
            return ModuleResult<IReadOnlyList<NetworkBridgeInfo>>.Fail(dataResult.ErrorCode, dataResult.ErrorMessage!);
        }

        NetworkSnapshotData snap = dataResult.Value!;
        var bridges = new List<NetworkBridgeInfo>();

        foreach (ParsedIpLink link in snap.Links.Where(l => l.Kind == NetworkInterfaceKind.Bridge))
        {
            NetworkInterfaceInfo? iface = snap.Interfaces.FirstOrDefault(i => i.Name == link.Name);
            var members = new HashSet<string>(StringComparer.Ordinal);
            foreach (NetworkInterfaceInfo other in snap.Interfaces)
            {
                if (string.Equals(other.MasterInterface, link.Name, StringComparison.Ordinal) ||
                    string.Equals(other.PersistentConfig?.ControllerInterface, link.Name, StringComparison.Ordinal))
                {
                    members.Add(other.Name);
                }
            }

            if (snap.MergedNetplanConfigs.TryGetValue(("bridges", link.Name), out NetplanMergedEntry? npBridge) &&
                npBridge.Config.Interfaces is not null)
            {
                foreach (string m in npBridge.Config.Interfaces)
                {
                    members.Add(m);
                }
            }

            bool? stp = link.BridgeStpEnabled;
            int? fwdDelay = link.BridgeForwardDelaySeconds;
            if (snap.NmDetailsByInterface.TryGetValue(link.Name, out NmConnectionDetails? nmBr))
            {
                stp ??= nmBr.BridgeStp;
                fwdDelay ??= nmBr.BridgeForwardDelaySeconds;
            }

            bridges.Add(new NetworkBridgeInfo(
                Name: link.Name,
                State: link.State,
                IsAdminUp: link.IsAdminUp,
                MacAddress: link.MacAddress,
                Mtu: link.Mtu,
                MemberInterfaces: members.OrderBy(m => m, StringComparer.Ordinal).ToArray(),
                StpEnabled: stp,
                ForwardDelaySeconds: fwdDelay,
                Addresses: iface?.Addresses ?? Array.Empty<NetworkAddressInfo>(),
                PersistentConfig: iface?.PersistentConfig));
        }

        return ModuleResult<IReadOnlyList<NetworkBridgeInfo>>.Ok(bridges);
    }

    public async Task<ModuleResult<IReadOnlyList<NetworkVlanInfo>>> GetVlansAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<NetworkSnapshotData> dataResult = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!dataResult.Succeeded)
        {
            return ModuleResult<IReadOnlyList<NetworkVlanInfo>>.Fail(dataResult.ErrorCode, dataResult.ErrorMessage!);
        }

        NetworkSnapshotData snap = dataResult.Value!;
        var vlans = new List<NetworkVlanInfo>();

        foreach (ParsedIpLink link in snap.Links.Where(l => l.Kind == NetworkInterfaceKind.Vlan))
        {
            NetworkInterfaceInfo? iface = snap.Interfaces.FirstOrDefault(i => i.Name == link.Name);
            string parent = link.ParentInterface ?? iface?.ParentInterface ?? string.Empty;
            int vlanId = link.VlanId ?? iface?.VlanId ?? 0;

            vlans.Add(new NetworkVlanInfo(
                Name: link.Name,
                ParentInterface: parent,
                VlanId: vlanId,
                State: link.State,
                IsAdminUp: link.IsAdminUp,
                Mtu: link.Mtu,
                Addresses: iface?.Addresses ?? Array.Empty<NetworkAddressInfo>(),
                PersistentConfig: iface?.PersistentConfig));
        }

        return ModuleResult<IReadOnlyList<NetworkVlanInfo>>.Ok(vlans);
    }

    public async Task<ModuleResult<IReadOnlyList<NetworkBondInfo>>> GetBondsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<NetworkSnapshotData> dataResult = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!dataResult.Succeeded)
        {
            return ModuleResult<IReadOnlyList<NetworkBondInfo>>.Fail(dataResult.ErrorCode, dataResult.ErrorMessage!);
        }

        NetworkSnapshotData snap = dataResult.Value!;
        var bonds = new List<NetworkBondInfo>();

        foreach (ParsedIpLink link in snap.Links.Where(l => l.Kind == NetworkInterfaceKind.Bond))
        {
            NetworkInterfaceInfo? iface = snap.Interfaces.FirstOrDefault(i => i.Name == link.Name);
            var members = new HashSet<string>(StringComparer.Ordinal);
            foreach (NetworkInterfaceInfo other in snap.Interfaces)
            {
                if (string.Equals(other.MasterInterface, link.Name, StringComparison.Ordinal) ||
                    string.Equals(other.PersistentConfig?.ControllerInterface, link.Name, StringComparison.Ordinal))
                {
                    members.Add(other.Name);
                }
            }

            if (snap.MergedNetplanConfigs.TryGetValue(("bonds", link.Name), out NetplanMergedEntry? npBond) &&
                npBond.Config.Interfaces is not null)
            {
                foreach (string m in npBond.Config.Interfaces)
                {
                    members.Add(m);
                }
            }

            BondMode mode = link.BondMode ?? BondMode.ActiveBackup;
            string rawMode = link.RawBondMode ?? NetworkValidators.ToLinuxBondMode(mode);
            int? miimon = link.BondMiiMonitorMs;
            string? primary = link.BondPrimarySlave;

            if (snap.NmDetailsByInterface.TryGetValue(link.Name, out NmConnectionDetails? nmBond))
            {
                mode = nmBond.BondMode ?? mode;
                rawMode = nmBond.RawBondMode ?? rawMode;
                miimon ??= nmBond.BondMiiMonitorMs;
                primary ??= nmBond.BondPrimary;
            }

            bonds.Add(new NetworkBondInfo(
                Name: link.Name,
                Mode: mode,
                RawMode: rawMode,
                State: link.State,
                IsAdminUp: link.IsAdminUp,
                Mtu: link.Mtu,
                MiiMonitorMs: miimon,
                PrimarySlave: primary,
                MemberInterfaces: members.OrderBy(m => m, StringComparer.Ordinal).ToArray(),
                Addresses: iface?.Addresses ?? Array.Empty<NetworkAddressInfo>(),
                PersistentConfig: iface?.PersistentConfig));
        }

        return ModuleResult<IReadOnlyList<NetworkBondInfo>>.Ok(bonds);
    }

    public async Task<ModuleResult<IReadOnlyList<NetworkRouteInfo>>> GetRoutesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<NetworkSnapshotData> dataResult = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!dataResult.Succeeded)
        {
            return ModuleResult<IReadOnlyList<NetworkRouteInfo>>.Fail(dataResult.ErrorCode, dataResult.ErrorMessage!);
        }

        NetworkSnapshotData snap = dataResult.Value!;
        var routes = new List<NetworkRouteInfo>(snap.Routes.Count);

        // Index persistent static routes so we can tag live routes and surface unapplied persistent ones.
        var persistentIndex = new Dictionary<(bool IsIpv6, string InterfaceName, string Destination, string? Gateway), string>();
        foreach (NetworkInterfaceInfo iface in snap.Interfaces)
        {
            if (iface.PersistentConfig is null)
            {
                continue;
            }

            string sourceLabel = iface.PersistentConfig.ProfileId ?? iface.PersistentConfig.ProfileName ?? iface.Name;
            foreach (NetworkStaticRouteConfig sr in iface.PersistentConfig.StaticRoutes)
            {
                persistentIndex[(sr.IsIpv6, iface.Name, sr.DestinationCidr, sr.Gateway)] = sourceLabel;
            }

            if (!string.IsNullOrWhiteSpace(iface.PersistentConfig.Ipv4Gateway))
            {
                persistentIndex[(false, iface.Name, "default", iface.PersistentConfig.Ipv4Gateway)] = sourceLabel;
                persistentIndex[(false, iface.Name, "0.0.0.0/0", iface.PersistentConfig.Ipv4Gateway)] = sourceLabel;
            }

            if (!string.IsNullOrWhiteSpace(iface.PersistentConfig.Ipv6Gateway))
            {
                persistentIndex[(true, iface.Name, "default", iface.PersistentConfig.Ipv6Gateway)] = sourceLabel;
                persistentIndex[(true, iface.Name, "::/0", iface.PersistentConfig.Ipv6Gateway)] = sourceLabel;
            }
        }

        var matchedPersistent = new HashSet<(bool, string, string, string?)>();

        foreach (ParsedIpRoute r in snap.Routes)
        {
            string? persistedIn = null;
            if (!string.IsNullOrWhiteSpace(r.InterfaceName))
            {
                if (persistentIndex.TryGetValue((r.IsIpv6, r.InterfaceName, r.Destination, r.Gateway), out string? found))
                {
                    persistedIn = found;
                    matchedPersistent.Add((r.IsIpv6, r.InterfaceName, r.Destination, r.Gateway));
                }
                else if (r.IsDefault &&
                         persistentIndex.TryGetValue((r.IsIpv6, r.InterfaceName, "default", r.Gateway), out string? foundDef))
                {
                    persistedIn = foundDef;
                    matchedPersistent.Add((r.IsIpv6, r.InterfaceName, "default", r.Gateway));
                }
            }

            routes.Add(new NetworkRouteInfo(
                IsIpv6: r.IsIpv6,
                Destination: r.Destination,
                Gateway: r.Gateway,
                InterfaceName: r.InterfaceName,
                Metric: r.Metric,
                Protocol: r.Protocol,
                Scope: r.Scope,
                PreferredSource: r.PreferredSource,
                Table: r.Table,
                IsDefault: r.IsDefault,
                IsPersistent: persistedIn is not null,
                PersistentProfileOrFile: persistedIn));
        }

        foreach (NetworkInterfaceInfo iface in snap.Interfaces)
        {
            if (iface.PersistentConfig is null)
            {
                continue;
            }

            string sourceLabel = iface.PersistentConfig.ProfileId ?? iface.PersistentConfig.ProfileName ?? iface.Name;
            foreach (NetworkStaticRouteConfig sr in iface.PersistentConfig.StaticRoutes)
            {
                if (!matchedPersistent.Contains((sr.IsIpv6, iface.Name, sr.DestinationCidr, sr.Gateway)))
                {
                    bool isDef = sr.DestinationCidr is "default" or "0.0.0.0/0" or "::/0";
                    routes.Add(new NetworkRouteInfo(
                        IsIpv6: sr.IsIpv6,
                        Destination: sr.DestinationCidr,
                        Gateway: sr.Gateway,
                        InterfaceName: iface.Name,
                        Metric: sr.Metric,
                        Protocol: "static-configured",
                        Scope: "global",
                        PreferredSource: null,
                        Table: "main",
                        IsDefault: isDef,
                        IsPersistent: true,
                        PersistentProfileOrFile: sourceLabel));
                }
            }
        }

        return ModuleResult<IReadOnlyList<NetworkRouteInfo>>.Ok(routes);
    }

    public async Task<ModuleResult<IReadOnlyList<NetworkNeighborInfo>>> GetNeighborsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        CommandResult res = await NetworkBackendHelpers
            .RunReadCommandAsync(_commandRunner, NetworkBackendHelpers.IpExecutable, ["-j", "neigh", "show"], session, ct)
            .ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            return ModuleResult<IReadOnlyList<NetworkNeighborInfo>>.FromCommandResult(
                res,
                "Не удалось получить таблицу соседей ARP/NDP (ip neigh).");
        }

        IReadOnlyList<ParsedIpNeighbor> parsed = IpRouteJsonParser.ParseNeighbors(res.StdOut);
        var result = parsed
            .Select(n => new NetworkNeighborInfo(n.IsIpv6, n.IpAddress, n.InterfaceName, n.MacAddress, n.State))
            .ToArray();
        return ModuleResult<IReadOnlyList<NetworkNeighborInfo>>.Ok(result);
    }

    public async Task<ModuleResult<NetworkHostnameDnsInfo>> GetHostnameAndDnsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        Task<CommandResult> hostnamectlTask = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, NetworkBackendHelpers.HostnamectlExecutable, ["status"], session, ct, TimeSpan.FromSeconds(8));
        Task<CommandResult> hostnameFallbackTask = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, "hostname", Array.Empty<string>(), session, ct, TimeSpan.FromSeconds(5));
        Task<CommandResult> resolvectlTask = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, NetworkBackendHelpers.ResolvectlExecutable, ["status"], session, ct, TimeSpan.FromSeconds(8));
        Task<(string? Content, bool Denied)> resolvConfTask = NetworkBackendHelpers.ReadTextFileWithOptionalSudoAsync(
            _fileAccessor, "/etc/resolv.conf", session, ct);
        Task<LinuxPathMetadata?> resolvMetaTask = GetPathMetadataSafeAsync("/etc/resolv.conf", session, ct);

        await Task.WhenAll(hostnamectlTask, hostnameFallbackTask, resolvectlTask, resolvConfTask, resolvMetaTask).ConfigureAwait(false);

        CommandResult hctlRes = await hostnamectlTask.ConfigureAwait(false);
        CommandResult hostRes = await hostnameFallbackTask.ConfigureAwait(false);
        ParsedHostnameInfo hostInfo = NetworkSystemParsers.ParseHostnamectlStatus(
            hctlRes.IsSuccess ? hctlRes.StdOut : null,
            hostRes.IsSuccess ? hostRes.StdOut : null);

        CommandResult rctlRes = await resolvectlTask.ConfigureAwait(false);
        (string? resolvConfRaw, _) = await resolvConfTask.ConfigureAwait(false);
        LinuxPathMetadata? resolvMeta = await resolvMetaTask.ConfigureAwait(false);

        ParsedDnsState rctlDns = rctlRes.IsSuccess
            ? NetworkSystemParsers.ParseResolvectlStatus(rctlRes.StdOut)
            : new ParsedDnsState(Array.Empty<string>(), Array.Empty<string>());
        ParsedDnsState confDns = NetworkSystemParsers.ParseResolvConf(resolvConfRaw);

        string source;
        IReadOnlyList<string> servers;
        IReadOnlyList<string> search;
        if (rctlRes.IsSuccess && (rctlDns.DnsServers.Count > 0 || rctlDns.SearchDomains.Count > 0))
        {
            source = "systemd-resolved";
            servers = rctlDns.DnsServers;
            search = rctlDns.SearchDomains;
        }
        else
        {
            source = "/etc/resolv.conf";
            servers = confDns.DnsServers;
            search = confDns.SearchDomains;
        }

        bool isSymlink = resolvMeta is { Exists: true, Kind: LinuxPathKind.Symlink };

        return ModuleResult<NetworkHostnameDnsInfo>.Ok(new NetworkHostnameDnsInfo(
            StaticHostname: hostInfo.StaticHostname,
            TransientHostname: hostInfo.TransientHostname,
            PrettyHostname: hostInfo.PrettyHostname,
            EffectiveDnsServers: servers,
            SearchDomains: search,
            DnsResolverSource: source,
            IsResolvConfSymlink: isSymlink));
    }

    public async Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> GetHostsEntriesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        (string? content, bool denied) = await NetworkBackendHelpers
            .ReadTextFileWithOptionalSudoAsync(_fileAccessor, HostsFilePath, session, ct)
            .ConfigureAwait(false);

        if (denied)
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.Fail(
                ModuleErrorCode.PermissionDenied,
                "Отказано в доступе при чтении /etc/hosts.");
        }

        return ModuleResult<IReadOnlyList<HostEntryRecord>>.Ok(HostsFileCodec.Parse(content));
    }

    public async Task<ModuleResult> SetInterfaceAdminStateAsync(
        string interfaceName,
        bool up,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(interfaceName, out string normName, out string? error, forbidLoopback: true))
        {
            ModuleErrorCode code = string.Equals(interfaceName?.Trim(), "lo", StringComparison.OrdinalIgnoreCase)
                ? ModuleErrorCode.ProtectedResource
                : ModuleErrorCode.ValidationError;
            return ModuleResult.Fail(code, error!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для управления интерфейсами.");
        }

        ModuleResult<NetworkInterfaceInfo> detailsRes = await GetInterfaceDetailsAsync(normName, session, ct).ConfigureAwait(false);
        if (!detailsRes.Succeeded)
        {
            return ModuleResult.Fail(detailsRes.ErrorCode, detailsRes.ErrorMessage!);
        }

        CommandResult cmdRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.IpExecutable,
            ["link", "set", "dev", normName, up ? "up" : "down"],
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(
            cmdRes,
            $"Не удалось перевести интерфейс '{normName}' в состояние {(up ? "UP" : "DOWN")}.");
    }

    public async Task<ModuleResult> ApplyAdapterConfigAsync(
        NetworkAdapterEditRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.InterfaceName, out string normIf, out string? ifErr, forbidLoopback: true))
        {
            ModuleErrorCode code = string.Equals(request.InterfaceName?.Trim(), "lo", StringComparison.OrdinalIgnoreCase)
                ? ModuleErrorCode.ProtectedResource
                : ModuleErrorCode.ValidationError;
            return ModuleResult.Fail(code, ifErr!);
        }

        if (!NetworkValidators.ValidateIpConfiguration(
                request.Ipv4Method,
                request.StaticIpv4Addresses,
                request.Ipv4Gateway,
                request.Ipv6Method,
                request.StaticIpv6Addresses,
                request.Ipv6Gateway,
                request.DnsServers,
                request.SearchDomains,
                request.Mtu,
                request.ClonedMacAddress,
                out ValidatedIpConfig validIp,
                out string? valErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, valErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для изменения сетевой конфигурации.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                snap.BackendCtx.Status.DiagnosticNote ?? "Активный сетевой бэкенд работает в режиме только чтение.");
        }

        NetworkInterfaceInfo? target = snap.Interfaces.FirstOrDefault(i => string.Equals(i.Name, normIf, StringComparison.Ordinal));
        if (target is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Сетевой интерфейс '{normIf}' не найден.");
        }

        if (target.Kind is NetworkInterfaceKind.Virtual or NetworkInterfaceKind.Loopback)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Редактирование интерфейса '{normIf}' типа '{target.Kind}' не поддерживается в v1.");
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await ApplyAdapterConfigNmAsync(normIf, target, request, validIp, snap, session, ct).ConfigureAwait(false);
        }

        return await ApplyAdapterConfigNetplanAsync(normIf, target, request, validIp, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> CreateBridgeAsync(
        NetworkBridgeCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.BridgeName, out string bridgeName, out string? brErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, brErr!);
        }

        if (request.ForwardDelaySeconds.HasValue && request.ForwardDelaySeconds.Value is < 0 or > 30)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "ForwardDelaySeconds должен быть в диапазоне 0..30.");
        }

        if (!NetworkValidators.ValidateIpConfiguration(
                request.Ipv4Method,
                request.StaticIpv4Addresses,
                request.Ipv4Gateway,
                request.Ipv6Method,
                request.StaticIpv6Addresses,
                request.Ipv6Gateway,
                request.DnsServers,
                request.SearchDomains,
                request.Mtu,
                clonedMacAddress: null,
                out ValidatedIpConfig validIp,
                out string? ipErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, ipErr!);
        }

        if (!ValidateDistinctMemberInterfaces(request.MemberInterfaces, bridgeName, out List<string> members, out string? memErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, memErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        if (snap.Interfaces.Any(i => string.Equals(i.Name, bridgeName, StringComparison.Ordinal)))
        {
            return ModuleResult.Fail(ModuleErrorCode.AlreadyExists, $"Интерфейс '{bridgeName}' уже существует.");
        }

        foreach (string member in members)
        {
            NetworkInterfaceInfo? memberInfo = snap.Interfaces.FirstOrDefault(i => i.Name == member);
            if (memberInfo is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Порт-участник '{member}' не найден.");
            }

            if (memberInfo.Kind is NetworkInterfaceKind.Bridge or NetworkInterfaceKind.Wireless or NetworkInterfaceKind.Loopback)
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Интерфейс '{member}' типа '{memberInfo.Kind}' нельзя добавить в мост.");
            }

            if (!string.IsNullOrWhiteSpace(memberInfo.MasterInterface))
            {
                return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, $"Интерфейс '{member}' уже входит в состав '{memberInfo.MasterInterface}'.");
            }
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await CreateBridgeNmAsync(bridgeName, members, request.EnableStp, request.ForwardDelaySeconds, request.Ipv4Method, request.Ipv6Method, validIp, preservedMac: null, snap, session, ct).ConfigureAwait(false);
        }

        return await CreateBridgeNetplanAsync(bridgeName, members, request.EnableStp, request.ForwardDelaySeconds, request.Ipv4Method, request.Ipv6Method, validIp, preservedMac: null, staticRoutes: null, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> DeleteBridgeAsync(
        string bridgeName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(bridgeName, out string normBridge, out string? brErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, brErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        NetworkInterfaceInfo? existing = snap.Interfaces.FirstOrDefault(i => i.Name == normBridge);
        bool existsInNetplan = snap.MergedNetplanConfigs.ContainsKey(("bridges", normBridge));
        bool existsInNm = snap.NmConnections.Any(c => c.Type == "bridge" && string.Equals(GetConnectionDeviceOrName(c, snap), normBridge, StringComparison.Ordinal));

        if (existing is null && !existsInNetplan && !existsInNm)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Мост '{normBridge}' не найден.");
        }

        if (existing is not null && existing.Kind != NetworkInterfaceKind.Bridge)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Интерфейс '{normBridge}' не является мостом (тип '{existing.Kind}').");
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await DeleteControllerNmAsync(normBridge, "bridge", snap, session, ct).ConfigureAwait(false);
        }

        return await DeleteSectionInterfaceNetplanAsync("bridges", normBridge, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> MigrateAdapterToBridgeAsync(
        NetworkMigrateToBridgeRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.SourceInterface, out string sourceIf, out string? srcErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, srcErr!);
        }

        if (!NetworkValidators.ValidateInterfaceName(request.BridgeName, out string bridgeName, out string? brErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, brErr!);
        }

        if (string.Equals(sourceIf, bridgeName, StringComparison.Ordinal))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Имя моста должно отличаться от имени исходного интерфейса.");
        }

        if (request.ForwardDelaySeconds.HasValue && request.ForwardDelaySeconds.Value is < 0 or > 30)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "ForwardDelaySeconds должен быть в диапазоне 0..30.");
        }

        var rawMembers = new List<string> { sourceIf };
        if (request.AdditionalMemberInterfaces is not null)
        {
            rawMembers.AddRange(request.AdditionalMemberInterfaces);
        }

        if (!ValidateDistinctMemberInterfaces(rawMembers, bridgeName, out List<string> members, out string? memErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, memErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        if (snap.Interfaces.Any(i => i.Name == bridgeName))
        {
            return ModuleResult.Fail(ModuleErrorCode.AlreadyExists, $"Интерфейс '{bridgeName}' уже существует.");
        }

        NetworkInterfaceInfo? srcInfo = snap.Interfaces.FirstOrDefault(i => i.Name == sourceIf);
        if (srcInfo is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Исходный интерфейс '{sourceIf}' не найден.");
        }

        if (srcInfo.Kind is NetworkInterfaceKind.Bridge or NetworkInterfaceKind.Wireless or NetworkInterfaceKind.Loopback)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Интерфейс '{sourceIf}' типа '{srcInfo.Kind}' нельзя мигрировать в мост.");
        }

        foreach (string member in members)
        {
            NetworkInterfaceInfo? mInfo = snap.Interfaces.FirstOrDefault(i => i.Name == member);
            if (mInfo is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Интерфейс '{member}' не найден.");
            }

            if (!string.IsNullOrWhiteSpace(mInfo.MasterInterface))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Интерфейс '{member}' уже привязан к '{mInfo.MasterInterface}'.");
            }
        }

        // Extract L3 configuration from persistent config or synthesize from live state.
        ExtractedL3Config l3 = ExtractL3ForMigration(srcInfo);
        string? preservedMac = request.PreserveMacAddress
            ? (srcInfo.PermanentMacAddress ?? srcInfo.MacAddress)
            : null;

        var validIp = new ValidatedIpConfig(
            l3.StaticIpv4Addresses,
            l3.Ipv4Gateway,
            l3.StaticIpv6Addresses,
            l3.Ipv6Gateway,
            l3.DnsServers,
            l3.SearchDomains,
            l3.Mtu,
            preservedMac);

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await MigrateAdapterToBridgeNmAsync(
                sourceIf,
                bridgeName,
                members,
                request.EnableStp,
                request.ForwardDelaySeconds,
                l3,
                validIp,
                snap,
                session,
                ct).ConfigureAwait(false);
        }

        return await MigrateAdapterToBridgeNetplanAsync(
            sourceIf,
            bridgeName,
            members,
            request.EnableStp,
            request.ForwardDelaySeconds,
            l3,
            validIp,
            snap,
            session,
            ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> CreateVlanAsync(
        NetworkVlanCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.ParentInterface, out string parentIf, out string? parErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, parErr!);
        }

        if (!NetworkValidators.ValidateVlanId(request.VlanId, out string? vidErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, vidErr!);
        }

        string candidateName = string.IsNullOrWhiteSpace(request.VlanInterfaceName)
            ? $"{parentIf}.{request.VlanId.ToString(CultureInfo.InvariantCulture)}"
            : request.VlanInterfaceName;

        if (!NetworkValidators.ValidateInterfaceName(candidateName, out string vlanName, out string? vlanErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, vlanErr!);
        }

        if (!NetworkValidators.ValidateIpConfiguration(
                request.Ipv4Method,
                request.StaticIpv4Addresses,
                request.Ipv4Gateway,
                request.Ipv6Method,
                request.StaticIpv6Addresses,
                request.Ipv6Gateway,
                request.DnsServers,
                searchDomains: null,
                request.Mtu,
                clonedMacAddress: null,
                out ValidatedIpConfig validIp,
                out string? ipErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, ipErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        if (snap.Interfaces.All(i => i.Name != parentIf))
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Родительский интерфейс '{parentIf}' не найден.");
        }

        if (snap.Interfaces.Any(i => i.Name == vlanName))
        {
            return ModuleResult.Fail(ModuleErrorCode.AlreadyExists, $"VLAN-интерфейс '{vlanName}' уже существует.");
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await CreateVlanNmAsync(parentIf, request.VlanId, vlanName, request.Ipv4Method, request.Ipv6Method, validIp, session, ct).ConfigureAwait(false);
        }

        return await CreateVlanNetplanAsync(parentIf, request.VlanId, vlanName, request.Ipv4Method, request.Ipv6Method, validIp, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> DeleteVlanAsync(
        string vlanInterfaceName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(vlanInterfaceName, out string vlanName, out string? err, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        NetworkInterfaceInfo? existing = snap.Interfaces.FirstOrDefault(i => i.Name == vlanName);
        bool existsInNetplan = snap.MergedNetplanConfigs.ContainsKey(("vlans", vlanName));
        bool existsInNm = snap.NmConnections.Any(c => c.Type == "vlan" && string.Equals(GetConnectionDeviceOrName(c, snap), vlanName, StringComparison.Ordinal));

        if (existing is null && !existsInNetplan && !existsInNm)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"VLAN-интерфейс '{vlanName}' не найден.");
        }

        if (existing is not null && existing.Kind != NetworkInterfaceKind.Vlan)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Интерфейс '{vlanName}' не является VLAN (тип '{existing.Kind}').");
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await DeleteControllerNmAsync(vlanName, "vlan", snap, session, ct).ConfigureAwait(false);
        }

        return await DeleteSectionInterfaceNetplanAsync("vlans", vlanName, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> CreateBondAsync(
        NetworkBondCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.BondName, out string bondName, out string? bondErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, bondErr!);
        }

        if (request.MiiMonitorMs is < 0 or > 60000)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Параметр MiiMonitorMs должен быть в диапазоне 0..60000.");
        }

        if (!ValidateDistinctMemberInterfaces(request.MemberInterfaces, bondName, out List<string> members, out string? memErr) ||
            members.Count == 0)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                memErr ?? "Для создания bond необходимо указать хотя бы один порт-участник.");
        }

        string? primaryIf = null;
        if (!string.IsNullOrWhiteSpace(request.PrimaryInterface))
        {
            if (!NetworkValidators.ValidateInterfaceName(request.PrimaryInterface, out primaryIf, out string? primErr, forbidLoopback: true))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, primErr!);
            }

            if (!members.Contains(primaryIf, StringComparer.Ordinal))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Основной интерфейс '{primaryIf}' должен входить в список портов-участников bond.");
            }
        }

        if (!NetworkValidators.ValidateIpConfiguration(
                request.Ipv4Method,
                request.StaticIpv4Addresses,
                request.Ipv4Gateway,
                request.Ipv6Method,
                request.StaticIpv6Addresses,
                request.Ipv6Gateway,
                request.DnsServers,
                searchDomains: null,
                request.Mtu,
                clonedMacAddress: null,
                out ValidatedIpConfig validIp,
                out string? ipErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, ipErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        if (snap.Interfaces.Any(i => i.Name == bondName))
        {
            return ModuleResult.Fail(ModuleErrorCode.AlreadyExists, $"Интерфейс '{bondName}' уже существует.");
        }

        foreach (string member in members)
        {
            NetworkInterfaceInfo? mInfo = snap.Interfaces.FirstOrDefault(i => i.Name == member);
            if (mInfo is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Порт-участник '{member}' не найден.");
            }

            if (mInfo.Kind is NetworkInterfaceKind.Bond or NetworkInterfaceKind.Bridge or NetworkInterfaceKind.Wireless or NetworkInterfaceKind.Loopback)
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Интерфейс '{member}' типа '{mInfo.Kind}' нельзя добавить в bond.");
            }

            if (!string.IsNullOrWhiteSpace(mInfo.MasterInterface))
            {
                return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, $"Интерфейс '{member}' уже привязан к '{mInfo.MasterInterface}'.");
            }
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await CreateBondNmAsync(bondName, request.Mode, members, request.MiiMonitorMs, primaryIf, request.Ipv4Method, request.Ipv6Method, validIp, session, ct).ConfigureAwait(false);
        }

        return await CreateBondNetplanAsync(bondName, request.Mode, members, request.MiiMonitorMs, primaryIf, request.Ipv4Method, request.Ipv6Method, validIp, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> DeleteBondAsync(
        string bondName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(bondName, out string normBond, out string? err, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        NetworkInterfaceInfo? existing = snap.Interfaces.FirstOrDefault(i => i.Name == normBond);
        bool existsInNetplan = snap.MergedNetplanConfigs.ContainsKey(("bonds", normBond));
        bool existsInNm = snap.NmConnections.Any(c => c.Type == "bond" && string.Equals(GetConnectionDeviceOrName(c, snap), normBond, StringComparison.Ordinal));

        if (existing is null && !existsInNetplan && !existsInNm)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Bond-интерфейс '{normBond}' не найден.");
        }

        if (existing is not null && existing.Kind != NetworkInterfaceKind.Bond)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Интерфейс '{normBond}' не является bond (тип '{existing.Kind}').");
        }

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await DeleteControllerNmAsync(normBond, "bond", snap, session, ct).ConfigureAwait(false);
        }

        return await DeleteSectionInterfaceNetplanAsync("bonds", normBond, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> AddStaticRouteAsync(
        NetworkRouteCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.InterfaceName, out string ifName, out string? ifErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, ifErr!);
        }

        if (!NetworkValidators.ValidateCidr(
                request.DestinationCidr,
                expectIpv6: null,
                out string normDst,
                out _,
                out _,
                out bool isIpv6,
                out string? dstErr,
                allowZeroPrefix: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, dstErr!);
        }

        if (!NetworkValidators.ValidateIpAddress(request.Gateway, out IPAddress gwIp, out bool gwIsV6, out string? gwErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, gwErr!);
        }

        if (gwIsV6 != isIpv6)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Семейство адресов назначения и шлюза должно совпадать (IPv4 с IPv4 или IPv6 с IPv6).");
        }

        if (request.Metric.HasValue && request.Metric.Value < 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Метрика маршрута не может быть отрицательной.");
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        if (snap.Interfaces.All(i => i.Name != ifName))
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Интерфейс '{ifName}' не найден.");
        }

        string normGw = gwIp.ToString();
        var newRoute = new NetworkStaticRouteConfig(normDst, normGw, request.Metric, isIpv6);

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await ModifyStaticRouteNmAsync(ifName, newRoute, add: true, snap, session, ct).ConfigureAwait(false);
        }

        return await ModifyStaticRouteNetplanAsync(ifName, newRoute, add: true, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> RemoveStaticRouteAsync(
        NetworkRouteDeleteRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateInterfaceName(request.InterfaceName, out string ifName, out string? ifErr, forbidLoopback: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, ifErr!);
        }

        string rawDst = request.DestinationCidr?.Trim() ?? string.Empty;
        string normDst;
        bool isIpv6;
        if (rawDst.Equals("default", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(request.Gateway))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Для маршрута default укажите корректный шлюз.");
            }

            if (!NetworkValidators.ValidateIpAddress(request.Gateway, out _, out isIpv6, out string? defaultGwErr))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, defaultGwErr!);
            }

            normDst = "default";
        }
        else if (!NetworkValidators.ValidateCidr(rawDst, expectIpv6: null, out normDst, out _, out _, out isIpv6, out string? dstErr, allowZeroPrefix: true))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, dstErr!);
        }

        string? normGw = null;
        if (!string.IsNullOrWhiteSpace(request.Gateway))
        {
            if (!NetworkValidators.ValidateIpAddress(request.Gateway, out IPAddress gwIp, out bool gwV6, out string? gwErr))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, gwErr!);
            }

            if (gwV6 != isIpv6)
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Семейство адресов назначения и шлюза не совпадает.");
            }

            normGw = gwIp.ToString();
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        ModuleResult<NetworkSnapshotData> snapRes = await LoadNetworkSnapshotAsync(includeHardwareDetails: false, session, ct).ConfigureAwait(false);
        if (!snapRes.Succeeded)
        {
            return ModuleResult.Fail(snapRes.ErrorCode, snapRes.ErrorMessage!);
        }

        NetworkSnapshotData snap = snapRes.Value!;
        if (!snap.BackendCtx.Status.CanPersistChanges)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, snap.BackendCtx.Status.DiagnosticNote ?? "Режим только чтение.");
        }

        var targetRoute = new NetworkStaticRouteConfig(normDst, normGw ?? string.Empty, request.Metric, isIpv6);

        if (snap.BackendCtx.Status.Backend == NetworkBackendKind.NetworkManager)
        {
            return await ModifyStaticRouteNmAsync(ifName, targetRoute, add: false, snap, session, ct).ConfigureAwait(false);
        }

        return await ModifyStaticRouteNetplanAsync(ifName, targetRoute, add: false, snap, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> FlushNeighborsAsync(
        string? interfaceName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        string[] args;
        if (!string.IsNullOrWhiteSpace(interfaceName))
        {
            if (!NetworkValidators.ValidateInterfaceName(interfaceName, out string normIf, out string? ifErr, forbidLoopback: true))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, ifErr!);
            }

            args = ["neigh", "flush", "dev", normIf];
        }
        else
        {
            args = ["neigh", "flush", "all"];
        }

        CommandResult res = await NetworkBackendHelpers
            .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.IpExecutable, args, session, ct)
            .ConfigureAwait(false);

        return ModuleResult.FromCommandResult(res, "Не удалось очистить таблицу ARP/NDP (ip neigh flush).");
    }

    public async Task<ModuleResult> SetHostnameAsync(
        string hostname,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateHostname(hostname, out string normHost, out string? hostErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, hostErr!);
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, $"У пользователя '{session.Username}' отсутствуют права sudo.");
        }

        CommandResult res = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.HostnamectlExecutable,
            ["set-hostname", "--", normHost],
            session,
            ct).ConfigureAwait(false);

        if (res.IsSuccess)
        {
            return ModuleResult.Ok();
        }

        if (res.FailureKind == CommandFailureKind.CommandNotFound)
        {
            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: "/etc/hostname",
                    Content: normHost + "\n",
                    OctalPermissions: "0644",
                    OwnerUser: "root",
                    OwnerGroup: "root",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);

            if (!writeRes.Success)
            {
                return ModuleResult.FromFileWriteResult(writeRes, "Не удалось обновить /etc/hostname.");
            }

            CommandResult fallbackCmd = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                "hostname",
                ["--", normHost],
                session,
                ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(fallbackCmd, "Не удалось установить имя хоста.");
        }

        return ModuleResult.FromCommandResult(res, "Не удалось изменить имя хоста (hostnamectl set-hostname).");
    }

    public async Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> UpsertHostEntryAsync(
        HostEntryUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        return await MutateHostsFileAsync(
            content => HostsFileCodec.Upsert(content, request),
            session,
            ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> SetHostEntryEnabledAsync(
        int lineNumber,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (lineNumber <= 0)
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.Fail(
                ModuleErrorCode.ValidationError,
                "Номер строки в /etc/hosts должен быть положительным.");
        }

        return await MutateHostsFileAsync(
            content => HostsFileCodec.SetEnabled(content, lineNumber, enabled),
            session,
            ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> RemoveHostEntryAsync(
        int lineNumber,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (lineNumber <= 0)
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.Fail(
                ModuleErrorCode.ValidationError,
                "Номер строки в /etc/hosts должен быть положительным.");
        }

        return await MutateHostsFileAsync(
            content => HostsFileCodec.Remove(content, lineNumber),
            session,
            ct).ConfigureAwait(false);
    }

    // -------------------------------------------------------------------------
    // Snapshot & Aggregation Helpers
    // -------------------------------------------------------------------------

    private async Task<ModuleResult<NetworkSnapshotData>> LoadNetworkSnapshotAsync(
        bool includeHardwareDetails,
        UserExecutionSession session,
        CancellationToken ct)
    {
        Task<CommandResult> linkTask = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, NetworkBackendHelpers.IpExecutable, ["-s", "-d", "-j", "link", "show"], session, ct);
        Task<CommandResult> addrTask = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, NetworkBackendHelpers.IpExecutable, ["-j", "addr", "show"], session, ct);
        Task<CommandResult> route4Task = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, NetworkBackendHelpers.IpExecutable, ["-j", "-4", "route", "show"], session, ct);
        Task<CommandResult> route6Task = NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner, NetworkBackendHelpers.IpExecutable, ["-j", "-6", "route", "show"], session, ct);
        Task<DetectedBackendContext> backendTask = NetworkBackendHelpers.DetectBackendAsync(
            _commandRunner, _fileAccessor, session, ct);

        await Task.WhenAll(linkTask, addrTask, route4Task, route6Task, backendTask).ConfigureAwait(false);

        CommandResult linkRes = await linkTask.ConfigureAwait(false);
        if (!linkRes.IsSuccess)
        {
            return ModuleResult<NetworkSnapshotData>.FromCommandResult(linkRes, "Не удалось получить список интерфейсов (ip -j link).");
        }

        CommandResult addrRes = await addrTask.ConfigureAwait(false);
        CommandResult route4Res = await route4Task.ConfigureAwait(false);
        CommandResult route6Res = await route6Task.ConfigureAwait(false);
        DetectedBackendContext backendCtx = await backendTask.ConfigureAwait(false);

        IReadOnlyList<ParsedIpLink> links = IpRouteJsonParser.ParseLinks(linkRes.StdOut);
        IReadOnlyDictionary<string, IReadOnlyList<NetworkAddressInfo>> addrsByIf = addrRes.IsSuccess
            ? IpRouteJsonParser.ParseAddresses(addrRes.StdOut)
            : new Dictionary<string, IReadOnlyList<NetworkAddressInfo>>(StringComparer.Ordinal);

        var routes = new List<ParsedIpRoute>();
        if (route4Res.IsSuccess)
        {
            routes.AddRange(IpRouteJsonParser.ParseRoutes(route4Res.StdOut, isIpv6: false));
        }

        if (route6Res.IsSuccess)
        {
            routes.AddRange(IpRouteJsonParser.ParseRoutes(route6Res.StdOut, isIpv6: true));
        }

        // Load NM details if NetworkManager is active
        IReadOnlyList<NmConnectionSummary> nmConnections = Array.Empty<NmConnectionSummary>();
        IReadOnlyDictionary<string, NmDeviceStatus> nmDevices = new Dictionary<string, NmDeviceStatus>(StringComparer.Ordinal);
        IReadOnlyDictionary<string, NmDeviceRuntimeDetails> nmDeviceRuntime = new Dictionary<string, NmDeviceRuntimeDetails>(StringComparer.Ordinal);
        var nmDetailsByUuid = new Dictionary<string, NmConnectionDetails>(StringComparer.OrdinalIgnoreCase);
        var nmDetailsByInterface = new Dictionary<string, NmConnectionDetails>(StringComparer.Ordinal);

        if (backendCtx.Status.IsNetworkManagerRunning)
        {
            Task<CommandResult> nmConnTask = NetworkBackendHelpers.RunReadCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["-t", "-f", "UUID,NAME,TYPE,DEVICE,ACTIVE,FILENAME", "connection", "show"],
                session,
                ct);
            Task<CommandResult> nmDevTask = NetworkBackendHelpers.RunReadCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"],
                session,
                ct);
            Task<CommandResult> nmDevShowTask = NetworkBackendHelpers.RunReadCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["-t", "-f", "GENERAL.DEVICE,IP4.GATEWAY,IP4.DNS,IP6.GATEWAY,IP6.DNS", "device", "show"],
                session,
                ct);

            await Task.WhenAll(nmConnTask, nmDevTask, nmDevShowTask).ConfigureAwait(false);

            CommandResult nmConnRes = await nmConnTask.ConfigureAwait(false);
            if (nmConnRes.IsSuccess)
            {
                nmConnections = NmcliParser.ParseConnectionList(nmConnRes.StdOut);
            }

            CommandResult nmDevRes = await nmDevTask.ConfigureAwait(false);
            if (nmDevRes.IsSuccess)
            {
                nmDevices = NmcliParser.ParseDeviceStatus(nmDevRes.StdOut);
            }

            CommandResult nmDevShowRes = await nmDevShowTask.ConfigureAwait(false);
            if (nmDevShowRes.IsSuccess)
            {
                nmDeviceRuntime = NmcliParser.ParseDeviceShow(nmDevShowRes.StdOut);
            }

            var uuidToIfName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (NmConnectionSummary c in nmConnections)
            {
                if (!string.IsNullOrWhiteSpace(c.Device))
                {
                    uuidToIfName[c.Uuid] = c.Device;
                }
            }

            NmConnectionSummary[] relevantConns = nmConnections
                .Where(c => !string.Equals(c.Type, "loopback", StringComparison.OrdinalIgnoreCase))
                .ToArray();

            var detailTasks = relevantConns
                .Select(async c =>
                {
                    CommandResult dRes = await NetworkBackendHelpers.RunReadCommandAsync(
                        _commandRunner,
                        NetworkBackendHelpers.NmcliExecutable,
                        ["-t", "connection", "show", "uuid", c.Uuid],
                        session,
                        ct).ConfigureAwait(false);

                    return (Summary: c, Details: dRes.IsSuccess ? NmcliParser.ParseConnectionDetails(dRes.StdOut, uuidToIfName) : null);
                })
                .ToArray();

            var loadedDetails = await Task.WhenAll(detailTasks).ConfigureAwait(false);
            foreach (var (summary, details) in loadedDetails)
            {
                if (details is null)
                {
                    continue;
                }

                string? mappedIf = summary.Device ?? details.InterfaceName;
                if (!string.IsNullOrWhiteSpace(mappedIf) && !uuidToIfName.ContainsKey(summary.Uuid))
                {
                    uuidToIfName[summary.Uuid] = mappedIf;
                }
            }

            foreach (var (summary, details) in loadedDetails)
            {
                if (details is null)
                {
                    continue;
                }

                NmConnectionDetails resolvedDetails = details;
                if (!string.IsNullOrWhiteSpace(details.MasterInterface) &&
                    uuidToIfName.TryGetValue(details.MasterInterface, out string? masterIf))
                {
                    resolvedDetails = details with { MasterInterface = masterIf };
                }

                nmDetailsByUuid[summary.Uuid] = resolvedDetails;

                string? targetIf = summary.Device ?? resolvedDetails.InterfaceName;
                if (!string.IsNullOrWhiteSpace(targetIf))
                {
                    if (!nmDetailsByInterface.TryGetValue(targetIf, out _) || summary.IsActive)
                    {
                        nmDetailsByInterface[targetIf] = resolvedDetails;
                    }
                }
            }
        }

        // Merge Netplan configurations across files in lexicographical order
        var mergedNetplan = MergeNetplanConfigurations(backendCtx);

        // Optional hardware inspection (ethtool / sysfs)
        var hardwareByIf = new Dictionary<string, HardwareLinkExtras>(StringComparer.Ordinal);
        if (includeHardwareDetails)
        {
            string? ethtoolPath = NetworkSystemParsers.FindExistingLinuxBinary(
                "/usr/sbin/ethtool", "/sbin/ethtool", "/usr/bin/ethtool", "/bin/ethtool");

            ParsedIpLink[] hwTargets = links
                .Where(l => l.Kind is NetworkInterfaceKind.Ethernet or NetworkInterfaceKind.Wireless or NetworkInterfaceKind.Unknown)
                .ToArray();

            var hwTasks = hwTargets.Select(async link =>
            {
                HardwareLinkExtras extras = await ReadHardwareExtrasAsync(link.Name, ethtoolPath, session, ct).ConfigureAwait(false);
                return (link.Name, extras);
            }).ToArray();

            foreach ((string name, HardwareLinkExtras extras) in await Task.WhenAll(hwTasks).ConfigureAwait(false))
            {
                hardwareByIf[name] = extras;
            }
        }

        // Build per-interface default gateway & default route interface sets
        var defaultRouteIfaces = new HashSet<string>(StringComparer.Ordinal);
        var activeGw4 = new Dictionary<string, string>(StringComparer.Ordinal);
        var activeGw6 = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (ParsedIpRoute r in routes.OrderBy(r => r.Metric ?? int.MaxValue))
        {
            if (r.IsDefault && !string.IsNullOrWhiteSpace(r.InterfaceName))
            {
                defaultRouteIfaces.Add(r.InterfaceName);
                if (!string.IsNullOrWhiteSpace(r.Gateway))
                {
                    if (r.IsIpv6)
                    {
                        activeGw6.TryAdd(r.InterfaceName, r.Gateway);
                    }
                    else
                    {
                        activeGw4.TryAdd(r.InterfaceName, r.Gateway);
                    }
                }
            }
        }

        var interfaces = new List<NetworkInterfaceInfo>(links.Count);
        foreach (ParsedIpLink link in links)
        {
            NetworkInterfaceKind effectiveKind = link.Kind;
            if (effectiveKind == NetworkInterfaceKind.Ethernet &&
                ((OperatingSystem.IsLinux() && Directory.Exists($"/sys/class/net/{link.Name}/wireless")) ||
                 (nmDevices.TryGetValue(link.Name, out NmDeviceStatus? nmDev) &&
                  string.Equals(nmDev.Type, "wifi", StringComparison.OrdinalIgnoreCase))))
            {
                effectiveKind = NetworkInterfaceKind.Wireless;
            }

            IReadOnlyList<NetworkAddressInfo> addrs = addrsByIf.TryGetValue(link.Name, out IReadOnlyList<NetworkAddressInfo>? aList)
                ? aList
                : Array.Empty<NetworkAddressInfo>();

            nmDeviceRuntime.TryGetValue(link.Name, out NmDeviceRuntimeDetails? runtime);
            string? gw4 = activeGw4.GetValueOrDefault(link.Name) ?? runtime?.Ipv4Gateway;
            string? gw6 = activeGw6.GetValueOrDefault(link.Name) ?? runtime?.Ipv6Gateway;

            var activeDns = new List<string>();
            if (runtime is not null)
            {
                activeDns.AddRange(runtime.Ipv4Dns);
                activeDns.AddRange(runtime.Ipv6Dns);
            }

            NetworkPersistentConfigInfo? persistent = BuildPersistentConfigForInterface(
                link.Name,
                effectiveKind,
                backendCtx.Status.Backend,
                nmDetailsByInterface,
                mergedNetplan);

            hardwareByIf.TryGetValue(link.Name, out HardwareLinkExtras? hw);

            bool hasPersistentProfile = nmDetailsByInterface.ContainsKey(link.Name) ||
                                        mergedNetplan.ContainsKey(("wifis", link.Name));

            (bool canManage, string? blockedReason) = EvaluateManageability(
                link.Name,
                effectiveKind,
                backendCtx.Status,
                hasPersistentProfile);

            interfaces.Add(new NetworkInterfaceInfo(
                Name: link.Name,
                IfIndex: link.IfIndex,
                Kind: effectiveKind,
                State: link.State,
                IsAdminUp: link.IsAdminUp,
                HasCarrier: link.HasCarrier,
                Mtu: link.Mtu,
                MacAddress: link.MacAddress,
                PermanentMacAddress: link.PermanentMacAddress,
                MasterInterface: link.MasterInterface,
                Driver: hw?.Driver,
                SpeedMbps: hw?.SpeedMbps,
                Duplex: hw?.Duplex,
                AutoNegotiation: hw?.AutoNegotiation,
                WakeOnLanEnabled: hw?.WakeOnLanEnabled,
                WakeOnLanSupported: hw?.WakeOnLanSupported,
                IsDefaultRouteInterface: defaultRouteIfaces.Contains(link.Name),
                IsLoopback: effectiveKind == NetworkInterfaceKind.Loopback,
                VlanId: link.VlanId,
                ParentInterface: link.ParentInterface,
                Addresses: addrs,
                ActiveIpv4Gateway: gw4,
                ActiveIpv6Gateway: gw6,
                ActiveDnsServers: activeDns.Distinct(StringComparer.Ordinal).ToArray(),
                Stats: link.Stats,
                PersistentConfig: persistent,
                CanManage: canManage,
                ManageBlockedReason: blockedReason));
        }

        return ModuleResult<NetworkSnapshotData>.Ok(new NetworkSnapshotData(
            backendCtx,
            links,
            routes,
            interfaces,
            nmConnections,
            nmDetailsByUuid,
            nmDetailsByInterface,
            mergedNetplan));
    }

    private async Task<HardwareLinkExtras> ReadHardwareExtrasAsync(
        string ifName,
        string? ethtoolPath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        int? speed = null;
        string? duplex = null;
        bool? autoNeg = null;
        bool? wolEnabled = null;
        bool? wolSupported = null;
        string? driver = null;

        if (!string.IsNullOrWhiteSpace(ethtoolPath) || !OperatingSystem.IsLinux())
        {
            string exe = ethtoolPath ?? "ethtool";
            Task<CommandResult> linkInfoTask = NetworkBackendHelpers.RunReadCommandAsync(
                _commandRunner, exe, [ifName], session, ct, TimeSpan.FromSeconds(5));
            Task<CommandResult> drvInfoTask = NetworkBackendHelpers.RunReadCommandAsync(
                _commandRunner, exe, ["-i", ifName], session, ct, TimeSpan.FromSeconds(5));

            await Task.WhenAll(linkInfoTask, drvInfoTask).ConfigureAwait(false);
            CommandResult etRes = await linkInfoTask.ConfigureAwait(false);
            if (etRes.IsSuccess)
            {
                ParsedEthtoolInfo parsed = NetworkSystemParsers.ParseEthtoolOutput(etRes.StdOut);
                speed = parsed.SpeedMbps;
                duplex = parsed.Duplex;
                autoNeg = parsed.AutoNegotiation;
                wolEnabled = parsed.WakeOnLanEnabled;
                wolSupported = parsed.WakeOnLanSupported;
            }

            CommandResult drvRes = await drvInfoTask.ConfigureAwait(false);
            if (drvRes.IsSuccess)
            {
                driver = NetworkSystemParsers.ParseEthtoolDriver(drvRes.StdOut);
            }
        }

        if (OperatingSystem.IsLinux())
        {
            if (!speed.HasValue)
            {
                string? rawSpeed = TryReadSysfsSingleLine($"/sys/class/net/{ifName}/speed");
                if (int.TryParse(rawSpeed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int s) && s > 0)
                {
                    speed = s;
                }
            }

            if (duplex is null)
            {
                string? rawDuplex = TryReadSysfsSingleLine($"/sys/class/net/{ifName}/duplex");
                if (!string.IsNullOrWhiteSpace(rawDuplex) && !rawDuplex.Equals("unknown", StringComparison.OrdinalIgnoreCase))
                {
                    duplex = rawDuplex.ToLowerInvariant();
                }
            }

            if (driver is null)
            {
                driver = TryReadSysfsDriverName(ifName);
            }
        }

        return new HardwareLinkExtras(driver, speed, duplex, autoNeg, wolEnabled, wolSupported);
    }

    private static string? TryReadSysfsSingleLine(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path).Trim() : null;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryReadSysfsDriverName(string ifName)
    {
        try
        {
            string driverPath = $"/sys/class/net/{ifName}/device/driver";
            FileInfo linkInfo = new(driverPath);
            string? target = linkInfo.LinkTarget;
            if (string.IsNullOrWhiteSpace(target))
            {
                return null;
            }

            return Path.GetFileName(target.TrimEnd('/'));
        }
        catch
        {
            return null;
        }
    }

    private static Dictionary<(string Section, string IfName), NetplanMergedEntry> MergeNetplanConfigurations(DetectedBackendContext backendCtx)
    {
        var merged = new Dictionary<(string Section, string IfName), NetplanMergedEntry>();
        var netplanControllerByMember = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (string filePath in backendCtx.NetplanFiles)
        {
            if (!backendCtx.NetplanDocuments.TryGetValue(filePath, out NetplanYamlDocument? doc))
            {
                continue;
            }

            foreach (string section in new[] { "ethernets", "wifis", "bridges", "vlans", "bonds" })
            {
                foreach (string ifName in doc.GetSectionInterfaces(section))
                {
                    NetplanInterfaceConfig? cfg = doc.GetInterfaceConfig(section, ifName);
                    if (cfg is null)
                    {
                        continue;
                    }

                    merged[(section, ifName)] = new NetplanMergedEntry(filePath, section, cfg);
                    if (section is "bridges" or "bonds" && cfg.Interfaces is not null)
                    {
                        foreach (string member in cfg.Interfaces)
                        {
                            netplanControllerByMember[member] = ifName;
                        }
                    }
                }
            }
        }

        // Attach synthesized controller reference if needed
        foreach ((string member, string controller) in netplanControllerByMember)
        {
            if (!merged.ContainsKey(("ethernets", member)))
            {
                merged[("ethernets", member)] = new NetplanMergedEntry(
                    backendCtx.NetplanFiles.LastOrDefault() ?? DefaultUtoolsNetplanFile,
                    "ethernets",
                    new NetplanInterfaceConfig(Dhcp4: false, Dhcp6: false),
                    controller);
            }
            else
            {
                NetplanMergedEntry existing = merged[("ethernets", member)];
                merged[("ethernets", member)] = existing with { ControllerInterface = controller };
            }
        }

        return merged;
    }

    private static NetworkPersistentConfigInfo? BuildPersistentConfigForInterface(
        string ifName,
        NetworkInterfaceKind kind,
        NetworkBackendKind activeBackend,
        IReadOnlyDictionary<string, NmConnectionDetails> nmByIf,
        IReadOnlyDictionary<(string Section, string IfName), NetplanMergedEntry> netplanMerged)
    {
        if (activeBackend == NetworkBackendKind.Netplan)
        {
            NetplanMergedEntry? entry = FindNetplanEntry(ifName, kind, netplanMerged);
            if (entry is not null)
            {
                return ConvertNetplanToPersistentConfig(ifName, entry);
            }
        }

        if (nmByIf.TryGetValue(ifName, out NmConnectionDetails? nm))
        {
            return new NetworkPersistentConfigInfo(
                ProfileName: nm.Name,
                ProfileId: nm.Uuid,
                HasPersistentConfig: true,
                Ipv4Method: nm.Ipv4Method,
                StaticIpv4Addresses: nm.Ipv4Addresses,
                Ipv4Gateway: nm.Ipv4Gateway,
                Ipv6Method: nm.Ipv6Method,
                StaticIpv6Addresses: nm.Ipv6Addresses,
                Ipv6Gateway: nm.Ipv6Gateway,
                DnsServers: nm.Ipv4Dns.Concat(nm.Ipv6Dns).Distinct(StringComparer.Ordinal).ToArray(),
                SearchDomains: nm.SearchDomains,
                StaticRoutes: nm.StaticRoutes,
                ConfiguredMtu: nm.Mtu,
                ClonedMacAddress: nm.ClonedMacAddress,
                WakeOnLan: nm.WakeOnLan,
                AutoConnect: nm.AutoConnect,
                ControllerInterface: nm.MasterInterface);
        }

        NetplanMergedEntry? fallbackNp = FindNetplanEntry(ifName, kind, netplanMerged);
        return fallbackNp is not null ? ConvertNetplanToPersistentConfig(ifName, fallbackNp) : null;
    }

    private static NetplanMergedEntry? FindNetplanEntry(
        string ifName,
        NetworkInterfaceKind kind,
        IReadOnlyDictionary<(string Section, string IfName), NetplanMergedEntry> netplanMerged)
    {
        string preferredSection = kind switch
        {
            NetworkInterfaceKind.Wireless => "wifis",
            NetworkInterfaceKind.Bridge => "bridges",
            NetworkInterfaceKind.Vlan => "vlans",
            NetworkInterfaceKind.Bond => "bonds",
            _ => "ethernets"
        };

        if (netplanMerged.TryGetValue((preferredSection, ifName), out NetplanMergedEntry? primary))
        {
            return primary;
        }

        foreach (string sec in new[] { "ethernets", "wifis", "bridges", "vlans", "bonds" })
        {
            if (netplanMerged.TryGetValue((sec, ifName), out NetplanMergedEntry? match))
            {
                return match;
            }
        }

        return null;
    }

    private static NetworkPersistentConfigInfo ConvertNetplanToPersistentConfig(string ifName, NetplanMergedEntry entry)
    {
        NetplanInterfaceConfig cfg = entry.Config;

        var v4Addrs = new List<string>();
        var v6Addrs = new List<string>();
        if (cfg.Addresses is not null)
        {
            foreach (string addr in cfg.Addresses)
            {
                if (addr.Contains(':'))
                {
                    v6Addrs.Add(addr);
                }
                else
                {
                    v4Addrs.Add(addr);
                }
            }
        }

        string? gw4 = cfg.Gateway4;
        string? gw6 = cfg.Gateway6;
        var staticRoutes = new List<NetworkStaticRouteConfig>();
        if (cfg.Routes is not null)
        {
            foreach (NetplanRouteConfig r in cfg.Routes)
            {
                bool routeV6 = r.To.Contains(':') || r.Via.Contains(':');
                bool isDefault = r.To is "default" or "0.0.0.0/0" or "::/0";
                if (isDefault)
                {
                    if (routeV6)
                    {
                        gw6 ??= r.Via;
                    }
                    else
                    {
                        gw4 ??= r.Via;
                    }
                }
                else
                {
                    staticRoutes.Add(new NetworkStaticRouteConfig(r.To, r.Via, r.Metric, routeV6));
                }
            }
        }

        Ipv4Method v4Method;
        if (cfg.Dhcp4 == true)
        {
            v4Method = Ipv4Method.Auto;
        }
        else if (v4Addrs.Count > 0)
        {
            v4Method = Ipv4Method.Manual;
        }
        else if (cfg.LinkLocal is not null && cfg.LinkLocal.Contains("ipv4", StringComparer.OrdinalIgnoreCase))
        {
            v4Method = Ipv4Method.LinkLocal;
        }
        else
        {
            v4Method = Ipv4Method.Disabled;
        }

        Ipv6Method v6Method;
        if (cfg.Dhcp6 == true)
        {
            v6Method = Ipv6Method.Dhcp;
        }
        else if (v6Addrs.Count > 0)
        {
            v6Method = Ipv6Method.Manual;
        }
        else if (cfg.AcceptRa == false && (cfg.LinkLocal is null || !cfg.LinkLocal.Contains("ipv6", StringComparer.OrdinalIgnoreCase)))
        {
            v6Method = Ipv6Method.Disabled;
        }
        else if (cfg.LinkLocal is not null && cfg.LinkLocal.Contains("ipv6", StringComparer.OrdinalIgnoreCase) && cfg.AcceptRa == false)
        {
            v6Method = Ipv6Method.LinkLocal;
        }
        else
        {
            v6Method = Ipv6Method.Auto;
        }

        return new NetworkPersistentConfigInfo(
            ProfileName: ifName,
            ProfileId: entry.FilePath,
            HasPersistentConfig: true,
            Ipv4Method: v4Method,
            StaticIpv4Addresses: v4Addrs,
            Ipv4Gateway: gw4,
            Ipv6Method: v6Method,
            StaticIpv6Addresses: v6Addrs,
            Ipv6Gateway: gw6,
            DnsServers: cfg.NameserversAddresses ?? Array.Empty<string>(),
            SearchDomains: cfg.NameserversSearch ?? Array.Empty<string>(),
            StaticRoutes: staticRoutes,
            ConfiguredMtu: cfg.Mtu,
            ClonedMacAddress: cfg.MacAddress,
            WakeOnLan: cfg.WakeOnLan,
            AutoConnect: true,
            ControllerInterface: entry.ControllerInterface);
    }

    private static (bool CanManage, string? Reason) EvaluateManageability(
        string ifName,
        NetworkInterfaceKind kind,
        NetworkBackendStatusInfo backend,
        bool hasPersistentProfile)
    {
        if (kind == NetworkInterfaceKind.Loopback || string.Equals(ifName, "lo", StringComparison.Ordinal))
        {
            return (false, "Системный интерфейс loopback (lo) защищён от изменения.");
        }

        if (!backend.CanPersistChanges)
        {
            return (false, backend.DiagnosticNote ?? "Режим только чтение (нет NetworkManager/Netplan).");
        }

        if (kind == NetworkInterfaceKind.Wireless)
        {
            return hasPersistentProfile
                ? (true, null)
                : (false, "Беспроводной адаптер не подключён к Wi-Fi сети (выбор SSID и пароля будет в отдельной утилите Wi-Fi).");
        }

        if (kind == NetworkInterfaceKind.Virtual)
        {
            return (false, "Виртуальный интерфейс управляется внешним сервисом или контейнером.");
        }

        return (true, null);
    }

    // -------------------------------------------------------------------------
    // NetworkManager Mutations
    // -------------------------------------------------------------------------

    private async Task<ModuleResult> ApplyAdapterConfigNmAsync(
        string ifName,
        NetworkInterfaceInfo target,
        NetworkAdapterEditRequest request,
        ValidatedIpConfig validIp,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        NmConnectionSummary? existingConn = FindPrimaryNmConnectionForInterface(ifName, snap);
        string uuid;
        string connType;

        if (existingConn is null)
        {
            if (target.Kind != NetworkInterfaceKind.Ethernet)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.NotFound,
                    $"Не найден профиль NetworkManager для интерфейса '{ifName}' типа '{target.Kind}'.");
            }

            CommandResult addRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "add", "type", "ethernet", "ifname", ifName, "con-name", ifName],
                session,
                ct).ConfigureAwait(false);

            if (!addRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(addRes, $"Не удалось создать профиль NetworkManager для '{ifName}'.");
            }

            NmConnectionSummary? created = await FindCreatedNmConnectionAsync(ifName, session, ct).ConfigureAwait(false);
            if (created is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.CommandFailed, $"Профиль NetworkManager для '{ifName}' создан, но не найден.");
            }

            uuid = created.Uuid;
            connType = created.Type;
        }
        else
        {
            uuid = existingConn.Uuid;
            connType = existingConn.Type;
        }

        List<string> modArgs = new() { "connection", "modify", "uuid", uuid };
        modArgs.Add("connection.autoconnect");
        modArgs.Add(request.AutoConnect ? "yes" : "no");

        AppendNmIpModifyArgs(
            modArgs,
            request.Ipv4Method,
            request.Ipv6Method,
            validIp,
            replaceDns: request.ReplaceDnsServers);

        if (string.Equals(connType, "802-3-ethernet", StringComparison.OrdinalIgnoreCase))
        {
            modArgs.Add("802-3-ethernet.mtu");
            modArgs.Add(validIp.Mtu.HasValue ? validIp.Mtu.Value.ToString(CultureInfo.InvariantCulture) : "0");

            modArgs.Add("802-3-ethernet.cloned-mac-address");
            modArgs.Add(validIp.ClonedMacAddress ?? string.Empty);

            if (request.WakeOnLan.HasValue)
            {
                modArgs.Add("802-3-ethernet.wake-on-lan");
                modArgs.Add(request.WakeOnLan.Value ? "magic" : "ignore");
            }
        }
        else if (string.Equals(connType, "802-11-wireless", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(connType, "wifi", StringComparison.OrdinalIgnoreCase))
        {
            if (validIp.Mtu.HasValue)
            {
                modArgs.Add("802-11-wireless.mtu");
                modArgs.Add(validIp.Mtu.Value.ToString(CultureInfo.InvariantCulture));
            }

            if (!string.IsNullOrWhiteSpace(validIp.ClonedMacAddress))
            {
                modArgs.Add("802-11-wireless.cloned-mac-address");
                modArgs.Add(validIp.ClonedMacAddress);
            }
        }
        else if (validIp.Mtu.HasValue && string.Equals(connType, "vlan", StringComparison.OrdinalIgnoreCase))
        {
            modArgs.Add("802-3-ethernet.mtu");
            modArgs.Add(validIp.Mtu.Value.ToString(CultureInfo.InvariantCulture));
        }

        CommandResult modRes = await NetworkBackendHelpers
            .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.NmcliExecutable, modArgs, session, ct)
            .ConfigureAwait(false);

        if (!modRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(modRes, $"Не удалось обновить профиль NetworkManager для '{ifName}'.");
        }

        if (request.AutoConnect || existingConn?.IsActive == true)
        {
            CommandResult upRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "up", "uuid", uuid],
                session,
                ct,
                TimeSpan.FromSeconds(30)).ConfigureAwait(false);

            if (!upRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(upRes, $"Параметры сохранены, но не удалось активировать '{ifName}'.");
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> CreateBridgeNmAsync(
        string bridgeName,
        List<string> members,
        bool enableStp,
        int? forwardDelaySeconds,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        string? preservedMac,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var createdUuids = new List<string>();
        try
        {
            var brAddArgs = new List<string>
            {
                "connection", "add",
                "type", "bridge",
                "ifname", bridgeName,
                "con-name", bridgeName,
                "bridge.stp", enableStp ? "yes" : "no"
            };

            if (forwardDelaySeconds.HasValue)
            {
                brAddArgs.Add("bridge.forward-delay");
                brAddArgs.Add(forwardDelaySeconds.Value.ToString(CultureInfo.InvariantCulture));
            }

            CommandResult brAddRes = await NetworkBackendHelpers
                .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.NmcliExecutable, brAddArgs, session, ct)
                .ConfigureAwait(false);
            if (!brAddRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(brAddRes, $"Не удалось создать мост '{bridgeName}'.");
            }

            NmConnectionSummary? brSummary = await FindCreatedNmConnectionAsync(bridgeName, session, ct).ConfigureAwait(false);
            if (brSummary is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.CommandFailed, $"Профиль моста '{bridgeName}' создан, но не найден.");
            }

            createdUuids.Add(brSummary.Uuid);

            var modArgs = new List<string> { "connection", "modify", "uuid", brSummary.Uuid };
            AppendNmIpModifyArgs(modArgs, ipv4Method, ipv6Method, validIp, replaceDns: true);
            if (!string.IsNullOrWhiteSpace(preservedMac))
            {
                modArgs.Add("802-3-ethernet.cloned-mac-address");
                modArgs.Add(preservedMac);
            }

            if (validIp.Mtu.HasValue)
            {
                modArgs.Add("802-3-ethernet.mtu");
                modArgs.Add(validIp.Mtu.Value.ToString(CultureInfo.InvariantCulture));
            }

            CommandResult modRes = await NetworkBackendHelpers
                .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.NmcliExecutable, modArgs, session, ct)
                .ConfigureAwait(false);

            if (!modRes.IsSuccess && !string.IsNullOrWhiteSpace(preservedMac))
            {
                // Fallback without 802-3-ethernet setting if NM version rejects cloned-mac on bridge.
                var fallbackArgs = new List<string> { "connection", "modify", "uuid", brSummary.Uuid };
                AppendNmIpModifyArgs(fallbackArgs, ipv4Method, ipv6Method, validIp, replaceDns: true);
                modRes = await NetworkBackendHelpers
                    .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.NmcliExecutable, fallbackArgs, session, ct)
                    .ConfigureAwait(false);
            }

            if (!modRes.IsSuccess)
            {
                await CleanupCreatedNmConnectionsAsync(createdUuids, session).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(modRes, $"Не удалось настроить IP-параметры моста '{bridgeName}'.");
            }

            foreach (string member in members)
            {
                string slaveName = $"{bridgeName}-port-{member}";
                CommandResult slaveRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    NetworkBackendHelpers.NmcliExecutable,
                    ["connection", "add", "type", "bridge-slave", "ifname", member, "master", bridgeName, "con-name", slaveName],
                    session,
                    ct).ConfigureAwait(false);

                if (!slaveRes.IsSuccess)
                {
                    await CleanupCreatedNmConnectionsAsync(createdUuids, session).ConfigureAwait(false);
                    return ModuleResult.FromCommandResult(slaveRes, $"Не удалось добавить порт '{member}' в мост '{bridgeName}'.");
                }

                NmConnectionSummary? slaveSummary = await FindCreatedNmConnectionAsync(member, session, ct, expectedMasterOrName: slaveName).ConfigureAwait(false);
                if (slaveSummary is not null)
                {
                    createdUuids.Add(slaveSummary.Uuid);
                }
            }

            CommandResult upRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "up", "uuid", brSummary.Uuid],
                session,
                ct,
                TimeSpan.FromSeconds(30)).ConfigureAwait(false);

            if (!upRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(upRes, $"Мост '{bridgeName}' создан, но не удалось его активировать.");
            }

            foreach (string slaveUuid in createdUuids.Skip(1))
            {
                await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    NetworkBackendHelpers.NmcliExecutable,
                    ["connection", "up", "uuid", slaveUuid],
                    session,
                    ct,
                    TimeSpan.FromSeconds(20)).ConfigureAwait(false);
            }

            return ModuleResult.Ok();
        }
        catch (Exception ex)
        {
            await CleanupCreatedNmConnectionsAsync(createdUuids, session).ConfigureAwait(false);
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }
    }

    private async Task<ModuleResult> MigrateAdapterToBridgeNmAsync(
        string sourceIf,
        string bridgeName,
        List<string> members,
        bool enableStp,
        int? forwardDelaySeconds,
        ExtractedL3Config l3,
        ValidatedIpConfig validIp,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        // Deactivate and remove existing standalone L3 profiles for member ports so they do not conflict with bridge-slave.
        var oldStandaloneUuids = snap.NmConnections
            .Where(c => !string.Equals(c.Type, "bridge-slave", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(c.Type, "bond-slave", StringComparison.OrdinalIgnoreCase) &&
                        members.Contains(GetConnectionDeviceOrName(c, snap) ?? string.Empty, StringComparer.Ordinal))
            .Select(c => c.Uuid)
            .ToArray();

        ModuleResult bridgeResult = await CreateBridgeNmAsync(
            bridgeName,
            members,
            enableStp,
            forwardDelaySeconds,
            l3.Ipv4Method,
            l3.Ipv6Method,
            validIp,
            validIp.ClonedMacAddress,
            snap,
            session,
            ct).ConfigureAwait(false);

        if (!bridgeResult.Succeeded)
        {
            return bridgeResult;
        }

        // Remove old standalone connections on member ports now that bridge + slaves exist, then ensure slave ports are up.
        foreach (string oldUuid in oldStandaloneUuids)
        {
            await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "delete", "uuid", oldUuid],
                session,
                ct).ConfigureAwait(false);
        }

        // Apply static routes if source interface had non-default routes
        if (l3.StaticRoutes.Count > 0)
        {
            NmConnectionSummary? brConn = await FindCreatedNmConnectionAsync(bridgeName, session, ct).ConfigureAwait(false);
            if (brConn is not null)
            {
                var routeArgs = new List<string> { "connection", "modify", "uuid", brConn.Uuid };
                string[] v4Routes = l3.StaticRoutes.Where(r => !r.IsIpv6).Select(FormatNmRouteArg).ToArray();
                string[] v6Routes = l3.StaticRoutes.Where(r => r.IsIpv6).Select(FormatNmRouteArg).ToArray();
                if (v4Routes.Length > 0)
                {
                    routeArgs.Add("ipv4.routes");
                    routeArgs.Add(string.Join(", ", v4Routes));
                }

                if (v6Routes.Length > 0)
                {
                    routeArgs.Add("ipv6.routes");
                    routeArgs.Add(string.Join(", ", v6Routes));
                }

                await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                    _commandRunner, NetworkBackendHelpers.NmcliExecutable, routeArgs, session, ct).ConfigureAwait(false);
            }
        }

        // Re-up bridge and all slave ports cleanly after deleting old profiles.
        CommandResult listRes = await NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            ["-t", "-f", "UUID,NAME,TYPE,DEVICE,ACTIVE,FILENAME", "connection", "show"],
            session,
            ct).ConfigureAwait(false);

        foreach (NmConnectionSummary c in NmcliParser.ParseConnectionList(listRes.StdOut))
        {
            if (c.Name == bridgeName || c.Name.StartsWith($"{bridgeName}-port-", StringComparison.Ordinal))
            {
                await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    NetworkBackendHelpers.NmcliExecutable,
                    ["connection", "up", "uuid", c.Uuid],
                    session,
                    ct,
                    TimeSpan.FromSeconds(25)).ConfigureAwait(false);
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> CreateVlanNmAsync(
        string parentIf,
        int vlanId,
        string vlanName,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult addRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            [
                "connection", "add",
                "type", "vlan",
                "ifname", vlanName,
                "dev", parentIf,
                "id", vlanId.ToString(CultureInfo.InvariantCulture),
                "con-name", vlanName
            ],
            session,
            ct).ConfigureAwait(false);

        if (!addRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(addRes, $"Не удалось создать VLAN '{vlanName}'.");
        }

        NmConnectionSummary? created = await FindCreatedNmConnectionAsync(vlanName, session, ct).ConfigureAwait(false);
        if (created is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, $"Профиль VLAN '{vlanName}' создан, но не найден.");
        }

        var modArgs = new List<string> { "connection", "modify", "uuid", created.Uuid };
        AppendNmIpModifyArgs(modArgs, ipv4Method, ipv6Method, validIp, replaceDns: true);
        if (validIp.Mtu.HasValue)
        {
            modArgs.Add("802-3-ethernet.mtu");
            modArgs.Add(validIp.Mtu.Value.ToString(CultureInfo.InvariantCulture));
        }

        CommandResult modRes = await NetworkBackendHelpers
            .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.NmcliExecutable, modArgs, session, ct)
            .ConfigureAwait(false);
        if (!modRes.IsSuccess)
        {
            await CleanupCreatedNmConnectionsAsync([created.Uuid], session).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(modRes, $"Не удалось настроить VLAN '{vlanName}'.");
        }

        CommandResult upRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            ["connection", "up", "uuid", created.Uuid],
            session,
            ct,
            TimeSpan.FromSeconds(25)).ConfigureAwait(false);

        return upRes.IsSuccess
            ? ModuleResult.Ok()
            : ModuleResult.FromCommandResult(upRes, $"VLAN '{vlanName}' создан, но не удалось активировать.");
    }

    private async Task<ModuleResult> CreateBondNmAsync(
        string bondName,
        BondMode mode,
        List<string> members,
        int miimonMs,
        string? primaryIf,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string options = $"mode={NetworkValidators.ToLinuxBondMode(mode)},miimon={miimonMs.ToString(CultureInfo.InvariantCulture)}";
        if (!string.IsNullOrWhiteSpace(primaryIf))
        {
            options += $",primary={primaryIf}";
        }

        var createdUuids = new List<string>();
        CommandResult addRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            ["connection", "add", "type", "bond", "ifname", bondName, "con-name", bondName, "bond.options", options],
            session,
            ct).ConfigureAwait(false);

        if (!addRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(addRes, $"Не удалось создать bond '{bondName}'.");
        }

        NmConnectionSummary? bondSummary = await FindCreatedNmConnectionAsync(bondName, session, ct).ConfigureAwait(false);
        if (bondSummary is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, $"Профиль bond '{bondName}' создан, но не найден.");
        }

        createdUuids.Add(bondSummary.Uuid);

        var modArgs = new List<string> { "connection", "modify", "uuid", bondSummary.Uuid };
        AppendNmIpModifyArgs(modArgs, ipv4Method, ipv6Method, validIp, replaceDns: true);
        CommandResult modRes = await NetworkBackendHelpers
            .RunPrivilegedCommandAsync(_commandRunner, NetworkBackendHelpers.NmcliExecutable, modArgs, session, ct)
            .ConfigureAwait(false);

        if (!modRes.IsSuccess)
        {
            await CleanupCreatedNmConnectionsAsync(createdUuids, session).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(modRes, $"Не удалось настроить IP-параметры bond '{bondName}'.");
        }

        foreach (string member in members)
        {
            string slaveName = $"{bondName}-port-{member}";
            CommandResult slaveRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "add", "type", "bond-slave", "ifname", member, "master", bondName, "con-name", slaveName],
                session,
                ct).ConfigureAwait(false);

            if (!slaveRes.IsSuccess)
            {
                await CleanupCreatedNmConnectionsAsync(createdUuids, session).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(slaveRes, $"Не удалось добавить порт '{member}' в bond '{bondName}'.");
            }

            NmConnectionSummary? slaveSummary = await FindCreatedNmConnectionAsync(member, session, ct, expectedMasterOrName: slaveName).ConfigureAwait(false);
            if (slaveSummary is not null)
            {
                createdUuids.Add(slaveSummary.Uuid);
            }
        }

        CommandResult upRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            ["connection", "up", "uuid", bondSummary.Uuid],
            session,
            ct,
            TimeSpan.FromSeconds(30)).ConfigureAwait(false);

        if (!upRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(upRes, $"Bond '{bondName}' создан, но не удалось активировать.");
        }

        foreach (string slaveUuid in createdUuids.Skip(1))
        {
            await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "up", "uuid", slaveUuid],
                session,
                ct,
                TimeSpan.FromSeconds(20)).ConfigureAwait(false);
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> DeleteControllerNmAsync(
        string targetName,
        string expectedType,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var uuidsToDelete = new List<string>();
        foreach (NmConnectionSummary c in snap.NmConnections)
        {
            if (string.Equals(c.Type, expectedType, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(GetConnectionDeviceOrName(c, snap), targetName, StringComparison.Ordinal))
            {
                uuidsToDelete.Add(c.Uuid);
            }
            else if (snap.NmDetailsByUuid.TryGetValue(c.Uuid, out NmConnectionDetails? det) &&
                     string.Equals(det.MasterInterface, targetName, StringComparison.Ordinal))
            {
                uuidsToDelete.Add(c.Uuid);
            }
        }

        foreach (string uuid in uuidsToDelete)
        {
            await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner, NetworkBackendHelpers.NmcliExecutable, ["connection", "down", "uuid", uuid], session, ct).ConfigureAwait(false);

            CommandResult delRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner, NetworkBackendHelpers.NmcliExecutable, ["connection", "delete", "uuid", uuid], session, ct).ConfigureAwait(false);
            if (!delRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(delRes, $"Не удалось удалить профиль NetworkManager '{uuid}'.");
            }
        }

        // Ensure kernel link is removed if it lingered after profile deletion
        await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner, NetworkBackendHelpers.IpExecutable, ["link", "delete", "dev", targetName], session, ct).ConfigureAwait(false);

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> ModifyStaticRouteNmAsync(
        string ifName,
        NetworkStaticRouteConfig route,
        bool add,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        NmConnectionSummary? conn = FindPrimaryNmConnectionForInterface(ifName, snap);
        if (conn is null || !snap.NmDetailsByUuid.TryGetValue(conn.Uuid, out NmConnectionDetails? details))
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Не найден постоянный профиль NetworkManager для '{ifName}'.");
        }

        List<NetworkStaticRouteConfig> currentFamilyRoutes = details.StaticRoutes
            .Where(r => r.IsIpv6 == route.IsIpv6)
            .ToList();

        if (add)
        {
            bool duplicate = currentFamilyRoutes.Any(r =>
                string.Equals(r.DestinationCidr, route.DestinationCidr, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(r.Gateway, route.Gateway, StringComparison.OrdinalIgnoreCase) &&
                r.Metric == route.Metric);
            if (duplicate)
            {
                return ModuleResult.Fail(ModuleErrorCode.AlreadyExists, $"Маршрут {route.DestinationCidr} -> {route.Gateway} уже существует.");
            }

            currentFamilyRoutes.Add(route);
        }
        else
        {
            int removed = currentFamilyRoutes.RemoveAll(r =>
                string.Equals(r.DestinationCidr, route.DestinationCidr, StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrEmpty(route.Gateway) || string.Equals(r.Gateway, route.Gateway, StringComparison.OrdinalIgnoreCase)) &&
                (!route.Metric.HasValue || r.Metric == route.Metric));

            if (removed == 0)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Постоянный маршрут {route.DestinationCidr} на '{ifName}' не найден.");
            }
        }

        string propName = route.IsIpv6 ? "ipv6.routes" : "ipv4.routes";
        string propValue = currentFamilyRoutes.Count == 0
            ? string.Empty
            : string.Join(", ", currentFamilyRoutes.Select(FormatNmRouteArg));

        CommandResult modRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            ["connection", "modify", "uuid", conn.Uuid, propName, propValue],
            session,
            ct).ConfigureAwait(false);

        if (!modRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(modRes, $"Не удалось обновить маршруты NetworkManager для '{ifName}'.");
        }

        if (conn.IsActive)
        {
            CommandResult upRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "up", "uuid", conn.Uuid],
                session,
                ct,
                TimeSpan.FromSeconds(25)).ConfigureAwait(false);
            if (!upRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(upRes, $"Маршрут сохранён, но не удалось переприменить '{ifName}'.");
            }
        }

        return ModuleResult.Ok();
    }

    // -------------------------------------------------------------------------
    // Netplan Mutations
    // -------------------------------------------------------------------------

    private async Task<ModuleResult> ApplyAdapterConfigNetplanAsync(
        string ifName,
        NetworkInterfaceInfo target,
        NetworkAdapterEditRequest request,
        ValidatedIpConfig validIp,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (target.Kind == NetworkInterfaceKind.Wireless && !snap.MergedNetplanConfigs.ContainsKey(("wifis", ifName)))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.NotFound,
                $"Беспроводной интерфейс '{ifName}' не настроен в разделе wifis конфигурации Netplan.");
        }

        (string targetFile, string section, NetplanYamlDocument doc) = ResolveOrCreateNetplanTarget(ifName, target.Kind, snap);
        NetplanInterfaceConfig? existing = doc.GetInterfaceConfig(section, ifName);

        IReadOnlyList<NetplanRouteConfig> preservedRoutes = FilterNonDefaultRoutes(existing?.Routes);
        List<NetplanRouteConfig> updatedRoutes = BuildNetplanRoutesWithDefaults(
            preservedRoutes,
            validIp.Ipv4Gateway,
            validIp.Ipv6Gateway);

        IReadOnlyList<string>? dnsAddresses = request.ReplaceDnsServers
            ? (validIp.DnsServers.Count > 0 ? validIp.DnsServers : null)
            : existing?.NameserversAddresses;
        IReadOnlyList<string>? dnsSearch = request.ReplaceDnsServers
            ? (validIp.SearchDomains.Count > 0 ? validIp.SearchDomains : null)
            : existing?.NameserversSearch;

        var combinedAddrs = new List<string>(validIp.StaticIpv4Addresses.Count + validIp.StaticIpv6Addresses.Count);
        combinedAddrs.AddRange(validIp.StaticIpv4Addresses);
        combinedAddrs.AddRange(validIp.StaticIpv6Addresses);

        string? effectiveMac = validIp.ClonedMacAddress
            ?? (target.Kind == NetworkInterfaceKind.Wireless ? existing?.MacAddress : null);
        bool? effectiveWol = target.Kind == NetworkInterfaceKind.Wireless
            ? existing?.WakeOnLan
            : (request.WakeOnLan ?? existing?.WakeOnLan);

        var updatedConfig = new NetplanInterfaceConfig(
            Dhcp4: request.Ipv4Method == Ipv4Method.Auto,
            Dhcp6: request.Ipv6Method is Ipv6Method.Auto or Ipv6Method.Dhcp,
            Addresses: combinedAddrs,
            Gateway4: null,
            Gateway6: null,
            Routes: updatedRoutes,
            NameserversAddresses: dnsAddresses,
            NameserversSearch: dnsSearch,
            LinkLocal: BuildNetplanLinkLocal(request.Ipv4Method, request.Ipv6Method),
            Mtu: validIp.Mtu,
            MacAddress: effectiveMac,
            WakeOnLan: effectiveWol,
            Optional: existing?.Optional,
            AcceptRa: BuildNetplanAcceptRa(request.Ipv6Method),
            Interfaces: existing?.Interfaces,
            Link: existing?.Link,
            Id: existing?.Id,
            Parameters: existing?.Parameters);

        doc.SetInterfaceConfig(section, ifName, updatedConfig);
        return await WriteAndApplyNetplanAsync([(targetFile, doc)], snap, session, ct).ConfigureAwait(false);
    }

    private async Task<ModuleResult> CreateBridgeNetplanAsync(
        string bridgeName,
        List<string> members,
        bool enableStp,
        int? forwardDelaySeconds,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        string? preservedMac,
        IReadOnlyList<NetworkStaticRouteConfig>? staticRoutes,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var modifiedDocs = new Dictionary<string, NetplanYamlDocument>(StringComparer.Ordinal);
        string? primaryFile = null;

        foreach (string member in members)
        {
            NetworkInterfaceInfo? memberIf = snap.Interfaces.FirstOrDefault(i => i.Name == member);
            NetplanMergedEntry? entry = FindNetplanEntry(member, memberIf?.Kind ?? NetworkInterfaceKind.Ethernet, snap.MergedNetplanConfigs);
            if (entry is not null &&
                snap.BackendCtx.NetplanDocuments.TryGetValue(entry.FilePath, out NetplanYamlDocument? mDoc))
            {
                primaryFile ??= entry.FilePath;
                NetplanYamlDocument working = GetOrCloneDoc(modifiedDocs, entry.FilePath, mDoc);
                working.SetInterfaceConfig(entry.Section, member, CreateEnslavedPortNetplanConfig(entry.Config));
            }
        }

        string bridgeFile = primaryFile ?? GetDefaultNetplanWriteFile(snap);
        NetplanYamlDocument bridgeDoc = GetOrLoadWritableDoc(modifiedDocs, bridgeFile, snap);

        var combinedAddrs = new List<string>(validIp.StaticIpv4Addresses.Count + validIp.StaticIpv6Addresses.Count);
        combinedAddrs.AddRange(validIp.StaticIpv4Addresses);
        combinedAddrs.AddRange(validIp.StaticIpv6Addresses);

        var npRoutes = new List<NetplanRouteConfig>();
        if (staticRoutes is not null)
        {
            foreach (NetworkStaticRouteConfig sr in staticRoutes)
            {
                npRoutes.Add(new NetplanRouteConfig(sr.DestinationCidr, sr.Gateway, sr.Metric));
            }
        }

        List<NetplanRouteConfig> allRoutes = BuildNetplanRoutesWithDefaults(npRoutes, validIp.Ipv4Gateway, validIp.Ipv6Gateway);

        foreach (string member in members)
        {
            NetworkInterfaceInfo? memberIf = snap.Interfaces.FirstOrDefault(i => i.Name == member);
            if (FindNetplanEntry(member, memberIf?.Kind ?? NetworkInterfaceKind.Ethernet, snap.MergedNetplanConfigs) is null &&
                !bridgeDoc.HasInterface("ethernets", member))
            {
                bridgeDoc.SetInterfaceConfig("ethernets", member, new NetplanInterfaceConfig(Dhcp4: false, Dhcp6: false, LinkLocal: Array.Empty<string>(), AcceptRa: false));
            }
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["stp"] = enableStp ? "true" : "false"
        };
        if (forwardDelaySeconds.HasValue)
        {
            parameters["forward-delay"] = forwardDelaySeconds.Value.ToString(CultureInfo.InvariantCulture);
        }

        var bridgeCfg = new NetplanInterfaceConfig(
            Dhcp4: ipv4Method == Ipv4Method.Auto,
            Dhcp6: ipv6Method is Ipv6Method.Auto or Ipv6Method.Dhcp,
            Addresses: combinedAddrs,
            Routes: allRoutes,
            NameserversAddresses: validIp.DnsServers.Count > 0 ? validIp.DnsServers : null,
            NameserversSearch: validIp.SearchDomains.Count > 0 ? validIp.SearchDomains : null,
            LinkLocal: BuildNetplanLinkLocal(ipv4Method, ipv6Method),
            Mtu: validIp.Mtu,
            MacAddress: preservedMac,
            AcceptRa: BuildNetplanAcceptRa(ipv6Method),
            Interfaces: members,
            Parameters: parameters);

        bridgeDoc.SetInterfaceConfig("bridges", bridgeName, bridgeCfg);
        return await WriteAndApplyNetplanAsync(modifiedDocs.Select(kv => (kv.Key, kv.Value)).ToArray(), snap, session, ct).ConfigureAwait(false);
    }

    private Task<ModuleResult> MigrateAdapterToBridgeNetplanAsync(
        string sourceIf,
        string bridgeName,
        List<string> members,
        bool enableStp,
        int? forwardDelaySeconds,
        ExtractedL3Config l3,
        ValidatedIpConfig validIp,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        return CreateBridgeNetplanAsync(
            bridgeName,
            members,
            enableStp,
            forwardDelaySeconds,
            l3.Ipv4Method,
            l3.Ipv6Method,
            validIp,
            validIp.ClonedMacAddress,
            l3.StaticRoutes,
            snap,
            session,
            ct);
    }

    private async Task<ModuleResult> CreateVlanNetplanAsync(
        string parentIf,
        int vlanId,
        string vlanName,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string targetFile = GetDefaultNetplanWriteFile(snap);
        var modifiedDocs = new Dictionary<string, NetplanYamlDocument>(StringComparer.Ordinal);
        NetplanYamlDocument doc = GetOrLoadWritableDoc(modifiedDocs, targetFile, snap);

        var combinedAddrs = new List<string>(validIp.StaticIpv4Addresses.Count + validIp.StaticIpv6Addresses.Count);
        combinedAddrs.AddRange(validIp.StaticIpv4Addresses);
        combinedAddrs.AddRange(validIp.StaticIpv6Addresses);

        List<NetplanRouteConfig> routes = BuildNetplanRoutesWithDefaults(
            Array.Empty<NetplanRouteConfig>(),
            validIp.Ipv4Gateway,
            validIp.Ipv6Gateway);

        var vlanCfg = new NetplanInterfaceConfig(
            Dhcp4: ipv4Method == Ipv4Method.Auto,
            Dhcp6: ipv6Method is Ipv6Method.Auto or Ipv6Method.Dhcp,
            Addresses: combinedAddrs,
            Routes: routes,
            NameserversAddresses: validIp.DnsServers.Count > 0 ? validIp.DnsServers : null,
            LinkLocal: BuildNetplanLinkLocal(ipv4Method, ipv6Method),
            Mtu: validIp.Mtu,
            AcceptRa: BuildNetplanAcceptRa(ipv6Method),
            Link: parentIf,
            Id: vlanId);

        doc.SetInterfaceConfig("vlans", vlanName, vlanCfg);
        return await WriteAndApplyNetplanAsync([(targetFile, doc)], snap, session, ct).ConfigureAwait(false);
    }

    private async Task<ModuleResult> CreateBondNetplanAsync(
        string bondName,
        BondMode mode,
        List<string> members,
        int miimonMs,
        string? primaryIf,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var modifiedDocs = new Dictionary<string, NetplanYamlDocument>(StringComparer.Ordinal);
        string? primaryFile = null;

        foreach (string member in members)
        {
            NetworkInterfaceInfo? memberIf = snap.Interfaces.FirstOrDefault(i => i.Name == member);
            NetplanMergedEntry? entry = FindNetplanEntry(member, memberIf?.Kind ?? NetworkInterfaceKind.Ethernet, snap.MergedNetplanConfigs);
            if (entry is not null &&
                snap.BackendCtx.NetplanDocuments.TryGetValue(entry.FilePath, out NetplanYamlDocument? mDoc))
            {
                primaryFile ??= entry.FilePath;
                NetplanYamlDocument working = GetOrCloneDoc(modifiedDocs, entry.FilePath, mDoc);
                working.SetInterfaceConfig(entry.Section, member, CreateEnslavedPortNetplanConfig(entry.Config));
            }
        }

        string bondFile = primaryFile ?? GetDefaultNetplanWriteFile(snap);
        NetplanYamlDocument bondDoc = GetOrLoadWritableDoc(modifiedDocs, bondFile, snap);

        foreach (string member in members)
        {
            if (!bondDoc.HasInterface("ethernets", member) && !snap.MergedNetplanConfigs.ContainsKey(("ethernets", member)))
            {
                bondDoc.SetInterfaceConfig("ethernets", member, new NetplanInterfaceConfig(Dhcp4: false, Dhcp6: false, LinkLocal: Array.Empty<string>(), AcceptRa: false));
            }
        }

        var combinedAddrs = new List<string>(validIp.StaticIpv4Addresses.Count + validIp.StaticIpv6Addresses.Count);
        combinedAddrs.AddRange(validIp.StaticIpv4Addresses);
        combinedAddrs.AddRange(validIp.StaticIpv6Addresses);
        List<NetplanRouteConfig> routes = BuildNetplanRoutesWithDefaults(
            Array.Empty<NetplanRouteConfig>(),
            validIp.Ipv4Gateway,
            validIp.Ipv6Gateway);

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["mode"] = NetworkValidators.ToLinuxBondMode(mode),
            ["mii-monitor-interval"] = miimonMs.ToString(CultureInfo.InvariantCulture)
        };
        if (!string.IsNullOrWhiteSpace(primaryIf))
        {
            parameters["primary"] = primaryIf;
        }

        var bondCfg = new NetplanInterfaceConfig(
            Dhcp4: ipv4Method == Ipv4Method.Auto,
            Dhcp6: ipv6Method is Ipv6Method.Auto or Ipv6Method.Dhcp,
            Addresses: combinedAddrs,
            Routes: routes,
            NameserversAddresses: validIp.DnsServers.Count > 0 ? validIp.DnsServers : null,
            LinkLocal: BuildNetplanLinkLocal(ipv4Method, ipv6Method),
            Mtu: validIp.Mtu,
            AcceptRa: BuildNetplanAcceptRa(ipv6Method),
            Interfaces: members,
            Parameters: parameters);

        bondDoc.SetInterfaceConfig("bonds", bondName, bondCfg);
        return await WriteAndApplyNetplanAsync(modifiedDocs.Select(kv => (kv.Key, kv.Value)).ToArray(), snap, session, ct).ConfigureAwait(false);
    }

    private async Task<ModuleResult> DeleteSectionInterfaceNetplanAsync(
        string section,
        string ifName,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var updates = new List<(string FilePath, NetplanYamlDocument Doc)>();
        foreach (string filePath in snap.BackendCtx.NetplanFiles)
        {
            if (!snap.BackendCtx.NetplanDocuments.TryGetValue(filePath, out NetplanYamlDocument? existingDoc) ||
                !existingDoc.HasInterface(section, ifName))
            {
                continue;
            }

            NetplanYamlDocument cloned = NetplanYamlDocument.Parse(existingDoc.Render());
            if (cloned.RemoveInterface(section, ifName))
            {
                updates.Add((filePath, cloned));
            }
        }

        if (updates.Count > 0)
        {
            ModuleResult applyRes = await WriteAndApplyNetplanAsync(updates, snap, session, ct).ConfigureAwait(false);
            if (!applyRes.Succeeded)
            {
                return applyRes;
            }
        }

        await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner, NetworkBackendHelpers.IpExecutable, ["link", "delete", "dev", ifName], session, ct).ConfigureAwait(false);

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> ModifyStaticRouteNetplanAsync(
        string ifName,
        NetworkStaticRouteConfig route,
        bool add,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        NetworkInterfaceInfo? target = snap.Interfaces.FirstOrDefault(i => i.Name == ifName);
        if (target is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Интерфейс '{ifName}' не найден.");
        }

        (string targetFile, string section, NetplanYamlDocument doc) = ResolveOrCreateNetplanTarget(ifName, target.Kind, snap);
        NetplanInterfaceConfig existing = doc.GetInterfaceConfig(section, ifName) ?? new NetplanInterfaceConfig(Dhcp4: true);

        var routes = existing.Routes is not null ? existing.Routes.ToList() : new List<NetplanRouteConfig>();
        if (add)
        {
            bool duplicate = routes.Any(r =>
                string.Equals(r.To, route.DestinationCidr, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(r.Via, route.Gateway, StringComparison.OrdinalIgnoreCase) &&
                r.Metric == route.Metric);
            if (duplicate)
            {
                return ModuleResult.Fail(ModuleErrorCode.AlreadyExists, $"Маршрут {route.DestinationCidr} -> {route.Gateway} уже существует.");
            }

            routes.Add(new NetplanRouteConfig(route.DestinationCidr, route.Gateway, route.Metric));
        }
        else
        {
            int removed = routes.RemoveAll(r =>
                string.Equals(r.To, route.DestinationCidr, StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrEmpty(route.Gateway) || string.Equals(r.Via, route.Gateway, StringComparison.OrdinalIgnoreCase)) &&
                (!route.Metric.HasValue || r.Metric == route.Metric));

            if (removed == 0)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Постоянный маршрут {route.DestinationCidr} на '{ifName}' не найден.");
            }
        }

        doc.SetInterfaceConfig(section, ifName, existing with { Routes = routes });
        return await WriteAndApplyNetplanAsync([(targetFile, doc)], snap, session, ct).ConfigureAwait(false);
    }

    private async Task<ModuleResult> WriteAndApplyNetplanAsync(
        IReadOnlyList<(string FilePath, NetplanYamlDocument Doc)> filesToWrite,
        NetworkSnapshotData snap,
        UserExecutionSession session,
        CancellationToken ct)
    {
        // Backup originals for immediate rollback if netplan generate rejects the YAML
        var backups = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach ((string path, _) in filesToWrite)
        {
            if (snap.BackendCtx.NetplanDocuments.TryGetValue(path, out NetplanYamlDocument? origDoc))
            {
                backups[path] = origDoc.Render();
            }
            else
            {
                backups[path] = null;
            }
        }

        foreach ((string path, NetplanYamlDocument doc) in filesToWrite)
        {
            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: path,
                    Content: doc.Render(),
                    OctalPermissions: "0600",
                    OwnerUser: "root",
                    OwnerGroup: "root",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);

            if (!writeRes.Success)
            {
                await RestoreNetplanBackupsAsync(backups, session).ConfigureAwait(false);
                return ModuleResult.FromFileWriteResult(writeRes, $"Не удалось записать файл Netplan '{path}'.");
            }
        }

        CommandResult genRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner, NetworkBackendHelpers.NetplanExecutable, ["generate"], session, ct).ConfigureAwait(false);
        if (!genRes.IsSuccess)
        {
            await RestoreNetplanBackupsAsync(backups, session).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(genRes, "Ошибка валидации конфигурации Netplan (netplan generate).");
        }

        CommandResult applyRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NetplanExecutable,
            ["apply"],
            session,
            ct,
            TimeSpan.FromSeconds(45)).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(applyRes, "Не удалось применить конфигурацию Netplan (netplan apply).");
    }

    private async Task RestoreNetplanBackupsAsync(Dictionary<string, string?> backups, UserExecutionSession session)
    {
        foreach ((string path, string? origContent) in backups)
        {
            try
            {
                if (origContent is null)
                {
                    await _fileAccessor.DeleteFileAsync(path, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(path, origContent, "0600", "root", "root", CommandPrivilegeMode.RequireSudo),
                        session,
                        CancellationToken.None).ConfigureAwait(false);
                }
            }
            catch
            {
                // Best-effort restore.
            }
        }
    }

    // -------------------------------------------------------------------------
    // /etc/hosts Helpers
    // -------------------------------------------------------------------------

    private async Task<ModuleResult<IReadOnlyList<HostEntryRecord>>> MutateHostsFileAsync(
        Func<string?, HostsCodecMutationResult> mutator,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для редактирования /etc/hosts.");
        }

        (string? currentContent, bool denied) = await NetworkBackendHelpers
            .ReadTextFileWithOptionalSudoAsync(_fileAccessor, HostsFilePath, session, ct)
            .ConfigureAwait(false);

        if (denied)
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.Fail(
                ModuleErrorCode.PermissionDenied,
                "Отказано в доступе при чтении /etc/hosts.");
        }

        HostsCodecMutationResult mutation = mutator(currentContent);
        if (!mutation.Succeeded)
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.Fail(mutation.ErrorCode, mutation.ErrorMessage!);
        }

        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: HostsFilePath,
                Content: mutation.UpdatedContent,
                OctalPermissions: "0644",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!writeRes.Success)
        {
            return ModuleResult<IReadOnlyList<HostEntryRecord>>.FromFileWriteResult(writeRes, "Не удалось записать /etc/hosts.");
        }

        return ModuleResult<IReadOnlyList<HostEntryRecord>>.Ok(mutation.Entries);
    }

    // -------------------------------------------------------------------------
    // Internal Pure Helpers
    // -------------------------------------------------------------------------

    private static void AppendNmIpModifyArgs(
        List<string> modArgs,
        Ipv4Method ipv4Method,
        Ipv6Method ipv6Method,
        ValidatedIpConfig validIp,
        bool replaceDns)
    {
        if (ipv4Method == Ipv4Method.Manual)
        {
            modArgs.Add("ipv4.method");
            modArgs.Add("manual");
            modArgs.Add("ipv4.addresses");
            modArgs.Add(string.Join(", ", validIp.StaticIpv4Addresses));
            modArgs.Add("ipv4.gateway");
            modArgs.Add(validIp.Ipv4Gateway ?? string.Empty);
        }
        else
        {
            modArgs.Add("ipv4.gateway");
            modArgs.Add(string.Empty);
            modArgs.Add("ipv4.addresses");
            modArgs.Add(string.Empty);
            modArgs.Add("ipv4.method");
            modArgs.Add(ipv4Method switch
            {
                Ipv4Method.Disabled => "disabled",
                Ipv4Method.LinkLocal => "link-local",
                _ => "auto"
            });
        }

        if (ipv6Method == Ipv6Method.Manual)
        {
            modArgs.Add("ipv6.method");
            modArgs.Add("manual");
            modArgs.Add("ipv6.addresses");
            modArgs.Add(string.Join(", ", validIp.StaticIpv6Addresses));
            modArgs.Add("ipv6.gateway");
            modArgs.Add(validIp.Ipv6Gateway ?? string.Empty);
        }
        else
        {
            modArgs.Add("ipv6.gateway");
            modArgs.Add(string.Empty);
            modArgs.Add("ipv6.addresses");
            modArgs.Add(string.Empty);
            modArgs.Add("ipv6.method");
            modArgs.Add(ipv6Method switch
            {
                Ipv6Method.Dhcp => "dhcp",
                Ipv6Method.LinkLocal => "link-local",
                Ipv6Method.Disabled => "disabled",
                _ => "auto"
            });
        }

        if (replaceDns)
        {
            string[] dns4 = validIp.DnsServers.Where(ip => !ip.Contains(':')).ToArray();
            string[] dns6 = validIp.DnsServers.Where(ip => ip.Contains(':')).ToArray();

            modArgs.Add("ipv4.dns");
            modArgs.Add(ipv4Method != Ipv4Method.Disabled && dns4.Length > 0 ? string.Join(",", dns4) : string.Empty);

            modArgs.Add("ipv6.dns");
            modArgs.Add(ipv6Method != Ipv6Method.Disabled && dns6.Length > 0 ? string.Join(",", dns6) : string.Empty);

            string searchValue = validIp.SearchDomains.Count > 0 ? string.Join(",", validIp.SearchDomains) : string.Empty;
            if (ipv4Method != Ipv4Method.Disabled)
            {
                modArgs.Add("ipv4.dns-search");
                modArgs.Add(searchValue);
                modArgs.Add("ipv6.dns-search");
                modArgs.Add(string.Empty);
            }
            else if (ipv6Method != Ipv6Method.Disabled)
            {
                modArgs.Add("ipv4.dns-search");
                modArgs.Add(string.Empty);
                modArgs.Add("ipv6.dns-search");
                modArgs.Add(searchValue);
            }
            else
            {
                modArgs.Add("ipv4.dns-search");
                modArgs.Add(string.Empty);
                modArgs.Add("ipv6.dns-search");
                modArgs.Add(string.Empty);
            }
        }
    }

    private static string FormatNmRouteArg(NetworkStaticRouteConfig r)
    {
        return r.Metric.HasValue
            ? $"{r.DestinationCidr} {r.Gateway} {r.Metric.Value.ToString(CultureInfo.InvariantCulture)}"
            : $"{r.DestinationCidr} {r.Gateway}";
    }

    private static NmConnectionSummary? FindPrimaryNmConnectionForInterface(string ifName, NetworkSnapshotData snap)
    {
        NmConnectionSummary? activeMatch = snap.NmConnections.FirstOrDefault(c =>
            c.IsActive &&
            string.Equals(GetConnectionDeviceOrName(c, snap), ifName, StringComparison.Ordinal));
        if (activeMatch is not null)
        {
            return activeMatch;
        }

        return snap.NmConnections.FirstOrDefault(c =>
            !string.Equals(c.Type, "loopback", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(GetConnectionDeviceOrName(c, snap), ifName, StringComparison.Ordinal));
    }

    private static string? GetConnectionDeviceOrName(NmConnectionSummary c, NetworkSnapshotData snap)
    {
        if (!string.IsNullOrWhiteSpace(c.Device))
        {
            return c.Device;
        }

        if (snap.NmDetailsByUuid.TryGetValue(c.Uuid, out NmConnectionDetails? det) &&
            !string.IsNullOrWhiteSpace(det.InterfaceName))
        {
            return det.InterfaceName;
        }

        return c.Name;
    }

    private async Task<NmConnectionSummary?> FindCreatedNmConnectionAsync(
        string ifName,
        UserExecutionSession session,
        CancellationToken ct,
        string? expectedMasterOrName = null)
    {
        CommandResult listRes = await NetworkBackendHelpers.RunReadCommandAsync(
            _commandRunner,
            NetworkBackendHelpers.NmcliExecutable,
            ["-t", "-f", "UUID,NAME,TYPE,DEVICE,ACTIVE,FILENAME", "connection", "show"],
            session,
            ct).ConfigureAwait(false);

        if (!listRes.IsSuccess)
        {
            return null;
        }

        IReadOnlyList<NmConnectionSummary> list = NmcliParser.ParseConnectionList(listRes.StdOut);
        if (!string.IsNullOrWhiteSpace(expectedMasterOrName))
        {
            NmConnectionSummary? exact = list.FirstOrDefault(c => string.Equals(c.Name, expectedMasterOrName, StringComparison.Ordinal));
            if (exact is not null)
            {
                return exact;
            }
        }

        return list.LastOrDefault(c =>
            string.Equals(c.Device, ifName, StringComparison.Ordinal) ||
            string.Equals(c.Name, ifName, StringComparison.Ordinal));
    }

    private async Task CleanupCreatedNmConnectionsAsync(List<string> uuids, UserExecutionSession session)
    {
        for (int i = uuids.Count - 1; i >= 0; i--)
        {
            try
            {
                await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    NetworkBackendHelpers.NmcliExecutable,
                    ["connection", "delete", "uuid", uuids[i]],
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort cleanup.
            }
        }
    }

    private static (string TargetFile, string Section, NetplanYamlDocument Doc) ResolveOrCreateNetplanTarget(
        string ifName,
        NetworkInterfaceKind kind,
        NetworkSnapshotData snap)
    {
        NetplanMergedEntry? existing = FindNetplanEntry(ifName, kind, snap.MergedNetplanConfigs);
        if (existing is not null &&
            snap.BackendCtx.NetplanDocuments.TryGetValue(existing.FilePath, out NetplanYamlDocument? existingDoc))
        {
            return (existing.FilePath, existing.Section, NetplanYamlDocument.Parse(existingDoc.Render()));
        }

        string section = kind switch
        {
            NetworkInterfaceKind.Wireless => "wifis",
            NetworkInterfaceKind.Bridge => "bridges",
            NetworkInterfaceKind.Vlan => "vlans",
            NetworkInterfaceKind.Bond => "bonds",
            _ => "ethernets"
        };

        string writeFile = GetDefaultNetplanWriteFile(snap);
        NetplanYamlDocument doc = snap.BackendCtx.NetplanDocuments.TryGetValue(writeFile, out NetplanYamlDocument? docOnDisk)
            ? NetplanYamlDocument.Parse(docOnDisk.Render())
            : NetplanYamlDocument.CreateEmpty(snap.BackendCtx.Status.NetplanRenderer);

        return (writeFile, section, doc);
    }

    private static string GetDefaultNetplanWriteFile(NetworkSnapshotData snap)
    {
        if (snap.BackendCtx.NetplanFiles.Contains(DefaultUtoolsNetplanFile, StringComparer.Ordinal))
        {
            return DefaultUtoolsNetplanFile;
        }

        if (snap.BackendCtx.NetplanFiles.Count == 1)
        {
            return snap.BackendCtx.NetplanFiles[0];
        }

        return DefaultUtoolsNetplanFile;
    }

    private static NetplanYamlDocument GetOrCloneDoc(
        Dictionary<string, NetplanYamlDocument> cache,
        string filePath,
        NetplanYamlDocument sourceDoc)
    {
        if (!cache.TryGetValue(filePath, out NetplanYamlDocument? working))
        {
            working = NetplanYamlDocument.Parse(sourceDoc.Render());
            cache[filePath] = working;
        }

        return working;
    }

    private static NetplanYamlDocument GetOrLoadWritableDoc(
        Dictionary<string, NetplanYamlDocument> cache,
        string filePath,
        NetworkSnapshotData snap)
    {
        if (cache.TryGetValue(filePath, out NetplanYamlDocument? working))
        {
            return working;
        }

        working = snap.BackendCtx.NetplanDocuments.TryGetValue(filePath, out NetplanYamlDocument? existingDoc)
            ? NetplanYamlDocument.Parse(existingDoc.Render())
            : NetplanYamlDocument.CreateEmpty(snap.BackendCtx.Status.NetplanRenderer);
        cache[filePath] = working;
        return working;
    }

    private static NetplanInterfaceConfig CreateEnslavedPortNetplanConfig(NetplanInterfaceConfig previous)
    {
        return new NetplanInterfaceConfig(
            Dhcp4: false,
            Dhcp6: false,
            Addresses: null,
            Gateway4: null,
            Gateway6: null,
            Routes: null,
            NameserversAddresses: null,
            NameserversSearch: null,
            LinkLocal: Array.Empty<string>(),
            Mtu: previous.Mtu,
            MacAddress: previous.MacAddress,
            WakeOnLan: previous.WakeOnLan,
            Optional: previous.Optional,
            AcceptRa: false);
    }

    private static IReadOnlyList<NetplanRouteConfig> FilterNonDefaultRoutes(IReadOnlyList<NetplanRouteConfig>? routes)
    {
        if (routes is null || routes.Count == 0)
        {
            return Array.Empty<NetplanRouteConfig>();
        }

        return routes
            .Where(r => r.To is not ("default" or "0.0.0.0/0" or "::/0"))
            .ToArray();
    }

    private static List<NetplanRouteConfig> BuildNetplanRoutesWithDefaults(
        IReadOnlyList<NetplanRouteConfig> nonDefaultRoutes,
        string? ipv4Gateway,
        string? ipv6Gateway)
    {
        var list = new List<NetplanRouteConfig>(nonDefaultRoutes.Count + 2);
        list.AddRange(nonDefaultRoutes);

        if (!string.IsNullOrWhiteSpace(ipv4Gateway))
        {
            list.Add(new NetplanRouteConfig("default", ipv4Gateway));
        }

        if (!string.IsNullOrWhiteSpace(ipv6Gateway))
        {
            list.Add(new NetplanRouteConfig("default", ipv6Gateway));
        }

        return list;
    }

    internal static bool? BuildNetplanAcceptRa(Ipv6Method v6) => v6 switch
    {
        Ipv6Method.Manual or Ipv6Method.LinkLocal or Ipv6Method.Disabled => false,
        _ => null
    };

    internal static IReadOnlyList<string>? BuildNetplanLinkLocal(Ipv4Method v4, Ipv6Method v6)
    {
        var list = new List<string>(2);
        if (v4 == Ipv4Method.LinkLocal)
        {
            list.Add("ipv4");
        }

        if (v6 != Ipv6Method.Disabled)
        {
            list.Add("ipv6");
        }

        if (list.Count == 1 && list[0] == "ipv6" && v6 != Ipv6Method.LinkLocal)
        {
            return null; // Netplan default
        }

        return list;
    }

    private static ExtractedL3Config ExtractL3ForMigration(NetworkInterfaceInfo src)
    {
        if (src.PersistentConfig is not null && src.PersistentConfig.HasPersistentConfig)
        {
            return new ExtractedL3Config(
                src.PersistentConfig.Ipv4Method,
                src.PersistentConfig.StaticIpv4Addresses,
                src.PersistentConfig.Ipv4Gateway,
                src.PersistentConfig.Ipv6Method,
                src.PersistentConfig.StaticIpv6Addresses,
                src.PersistentConfig.Ipv6Gateway,
                src.PersistentConfig.DnsServers,
                src.PersistentConfig.SearchDomains,
                src.PersistentConfig.StaticRoutes,
                src.PersistentConfig.ConfiguredMtu);
        }

        // Synthesize from live state when interface has no persistent profile yet.
        var v4Dynamic = src.Addresses.Any(a => a.Family == "inet" && a.IsDynamic);
        var v4Addrs = src.Addresses.Where(a => a.Family == "inet" && a.Scope != "link").Select(a => a.Cidr).ToArray();
        var v6Dynamic = src.Addresses.Any(a => a.Family == "inet6" && a.IsDynamic);
        var v6Global = src.Addresses.Where(a => a.Family == "inet6" && a.Scope != "link").Select(a => a.Cidr).ToArray();

        Ipv4Method v4Method = v4Dynamic
            ? Ipv4Method.Auto
            : (v4Addrs.Length > 0 ? Ipv4Method.Manual : Ipv4Method.Auto);
        Ipv6Method v6Method = v6Dynamic
            ? Ipv6Method.Auto
            : (v6Global.Length > 0 ? Ipv6Method.Manual : Ipv6Method.Auto);

        return new ExtractedL3Config(
            v4Method,
            v4Method == Ipv4Method.Manual ? v4Addrs : Array.Empty<string>(),
            v4Method == Ipv4Method.Manual ? src.ActiveIpv4Gateway : null,
            v6Method,
            v6Method == Ipv6Method.Manual ? v6Global : Array.Empty<string>(),
            v6Method == Ipv6Method.Manual ? src.ActiveIpv6Gateway : null,
            src.ActiveDnsServers,
            Array.Empty<string>(),
            Array.Empty<NetworkStaticRouteConfig>(),
            src.Mtu != 1500 ? src.Mtu : null);
    }

    private static bool ValidateDistinctMemberInterfaces(
        IReadOnlyList<string>? rawMembers,
        string controllerName,
        out List<string> members,
        out string? error)
    {
        members = new List<string>();
        if (rawMembers is null)
        {
            error = null;
            return true;
        }

        foreach (string raw in rawMembers)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            if (!NetworkValidators.ValidateInterfaceName(raw, out string normMember, out error, forbidLoopback: true))
            {
                return false;
            }

            if (string.Equals(normMember, controllerName, StringComparison.Ordinal))
            {
                error = $"Интерфейс '{normMember}' не может быть участником самого себя ('{controllerName}').";
                return false;
            }

            if (!members.Contains(normMember, StringComparer.Ordinal))
            {
                members.Add(normMember);
            }
        }

        error = null;
        return true;
    }

    private async Task<LinuxPathMetadata?> GetPathMetadataSafeAsync(string path, UserExecutionSession session, CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private sealed record HardwareLinkExtras(
        string? Driver,
        int? SpeedMbps,
        string? Duplex,
        bool? AutoNegotiation,
        bool? WakeOnLanEnabled,
        bool? WakeOnLanSupported);

    private sealed record NetplanMergedEntry(
        string FilePath,
        string Section,
        NetplanInterfaceConfig Config,
        string? ControllerInterface = null);

    private sealed record ExtractedL3Config(
        Ipv4Method Ipv4Method,
        IReadOnlyList<string> StaticIpv4Addresses,
        string? Ipv4Gateway,
        Ipv6Method Ipv6Method,
        IReadOnlyList<string> StaticIpv6Addresses,
        string? Ipv6Gateway,
        IReadOnlyList<string> DnsServers,
        IReadOnlyList<string> SearchDomains,
        IReadOnlyList<NetworkStaticRouteConfig> StaticRoutes,
        int? Mtu);

    private sealed record NetworkSnapshotData(
        DetectedBackendContext BackendCtx,
        IReadOnlyList<ParsedIpLink> Links,
        IReadOnlyList<ParsedIpRoute> Routes,
        IReadOnlyList<NetworkInterfaceInfo> Interfaces,
        IReadOnlyList<NmConnectionSummary> NmConnections,
        IReadOnlyDictionary<string, NmConnectionDetails> NmDetailsByUuid,
        IReadOnlyDictionary<string, NmConnectionDetails> NmDetailsByInterface,
        IReadOnlyDictionary<(string Section, string IfName), NetplanMergedEntry> MergedNetplanConfigs);
}
