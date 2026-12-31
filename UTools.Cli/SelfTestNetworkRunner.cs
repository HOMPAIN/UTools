using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Network;
using UTools.Modules.Network.Internal;

namespace UTools.Cli;

internal sealed class SelfTestNetworkRunner
{
    private readonly INetworkManagementService _networkService;
    private readonly INetworkDiagnosticService _diagnosticService;
    private readonly INetworkChangeCoordinator _changeCoordinator;

    public SelfTestNetworkRunner(
        INetworkManagementService networkService,
        INetworkDiagnosticService diagnosticService,
        INetworkChangeCoordinator changeCoordinator)
    {
        _networkService = networkService;
        _diagnosticService = diagnosticService;
        _changeCoordinator = changeCoordinator;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: GetBackendStatusAsync
        results.Add(await RunCaseAsync(1, "GetBackendStatusAsync (backend detection)", async () =>
        {
            ModuleResult<NetworkBackendStatusInfo> res = await _networkService
                .GetBackendStatusAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetBackendStatusAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            NetworkBackendStatusInfo s = res.Value;
            bool expectedCanPersist = s.Backend != NetworkBackendKind.ReadOnlyFallback;
            if (s.CanPersistChanges != expectedCanPersist)
            {
                return (false, $"Inconsistent CanPersistChanges={s.CanPersistChanges} for Backend={s.Backend}.");
            }

            if (s.NetplanConfigFiles is null)
            {
                return (false, "NetplanConfigFiles was null.");
            }

            return (true, $"Backend={s.Backend}, Renderer={s.NetplanRenderer ?? "-"}, NM={s.IsNetworkManagerRunning}, Netplan={s.HasNetplan} ({s.NetplanConfigFiles.Count} files), CanPersist={s.CanPersistChanges}.");
        }).ConfigureAwait(false));

        // Case 2: GetInterfacesAsync & GetInterfaceDetailsAsync("lo")
        results.Add(await RunCaseAsync(2, "GetInterfacesAsync & GetInterfaceDetailsAsync('lo')", async () =>
        {
            ModuleResult<IReadOnlyList<NetworkInterfaceInfo>> res = await _networkService
                .GetInterfacesAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null || res.Value.Count == 0)
            {
                return (false, $"GetInterfacesAsync failed or returned empty: {res.ErrorCode} {res.ErrorMessage}");
            }

            NetworkInterfaceInfo? lo = res.Value.FirstOrDefault(i =>
                string.Equals(i.Name, "lo", StringComparison.Ordinal) || i.IsLoopback);
            if (lo is null)
            {
                return (false, $"Loopback interface 'lo' not found among {res.Value.Count} interfaces.");
            }

            ModuleResult<NetworkInterfaceInfo> detailsRes = await _networkService
                .GetInterfaceDetailsAsync(lo.Name, session, ct)
                .ConfigureAwait(false);

            if (!detailsRes.Succeeded || detailsRes.Value is null || !string.Equals(detailsRes.Value.Name, lo.Name, StringComparison.Ordinal))
            {
                return (false, $"GetInterfaceDetailsAsync('{lo.Name}') failed: {detailsRes.ErrorCode} {detailsRes.ErrorMessage}");
            }

            return (true, $"Interfaces={res.Value.Count}, lo Mtu={lo.Mtu}, Addresses={lo.Addresses.Count}, State={lo.State}.");
        }).ConfigureAwait(false));

        // Case 3: GetBridgesAsync / GetVlansAsync / GetBondsAsync
        results.Add(await RunCaseAsync(3, "GetBridgesAsync / GetVlansAsync / GetBondsAsync", async () =>
        {
            ModuleResult<IReadOnlyList<NetworkBridgeInfo>> bridgesRes = await _networkService.GetBridgesAsync(session, ct).ConfigureAwait(false);
            if (!bridgesRes.Succeeded || bridgesRes.Value is null)
            {
                return (false, $"GetBridgesAsync failed: {bridgesRes.ErrorCode} {bridgesRes.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<NetworkVlanInfo>> vlansRes = await _networkService.GetVlansAsync(session, ct).ConfigureAwait(false);
            if (!vlansRes.Succeeded || vlansRes.Value is null)
            {
                return (false, $"GetVlansAsync failed: {vlansRes.ErrorCode} {vlansRes.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<NetworkBondInfo>> bondsRes = await _networkService.GetBondsAsync(session, ct).ConfigureAwait(false);
            if (!bondsRes.Succeeded || bondsRes.Value is null)
            {
                return (false, $"GetBondsAsync failed: {bondsRes.ErrorCode} {bondsRes.ErrorMessage}");
            }

            if (bridgesRes.Value.Any(b => string.IsNullOrWhiteSpace(b.Name)) ||
                vlansRes.Value.Any(v => string.IsNullOrWhiteSpace(v.Name) || v.VlanId is < 1 or > 4094) ||
                bondsRes.Value.Any(b => string.IsNullOrWhiteSpace(b.Name)))
            {
                return (false, "Detected invalid virtual interface entry with empty name or out-of-range VLAN ID.");
            }

            return (true, $"Bridges={bridgesRes.Value.Count}, VLANs={vlansRes.Value.Count}, Bonds={bondsRes.Value.Count}.");
        }).ConfigureAwait(false));

        // Case 4: GetRoutesAsync / GetNeighborsAsync
        results.Add(await RunCaseAsync(4, "GetRoutesAsync / GetNeighborsAsync", async () =>
        {
            ModuleResult<IReadOnlyList<NetworkRouteInfo>> routesRes = await _networkService.GetRoutesAsync(session, ct).ConfigureAwait(false);
            if (!routesRes.Succeeded || routesRes.Value is null)
            {
                return (false, $"GetRoutesAsync failed: {routesRes.ErrorCode} {routesRes.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<NetworkNeighborInfo>> neighRes = await _networkService.GetNeighborsAsync(session, ct).ConfigureAwait(false);
            if (!neighRes.Succeeded || neighRes.Value is null)
            {
                return (false, $"GetNeighborsAsync failed: {neighRes.ErrorCode} {neighRes.ErrorMessage}");
            }

            return (true, $"Routes={routesRes.Value.Count}, Neighbors={neighRes.Value.Count}.");
        }).ConfigureAwait(false));

        // Case 5: GetHostnameAndDnsAsync / GetHostsEntriesAsync
        results.Add(await RunCaseAsync(5, "GetHostnameAndDnsAsync / GetHostsEntriesAsync", async () =>
        {
            ModuleResult<NetworkHostnameDnsInfo> hostRes = await _networkService.GetHostnameAndDnsAsync(session, ct).ConfigureAwait(false);
            if (!hostRes.Succeeded || hostRes.Value is null)
            {
                return (false, $"GetHostnameAndDnsAsync failed: {hostRes.ErrorCode} {hostRes.ErrorMessage}");
            }

            if (string.IsNullOrWhiteSpace(hostRes.Value.StaticHostname) &&
                string.IsNullOrWhiteSpace(hostRes.Value.TransientHostname))
            {
                return (false, "Both StaticHostname and TransientHostname were empty.");
            }

            ModuleResult<IReadOnlyList<HostEntryRecord>> hostsRes = await _networkService.GetHostsEntriesAsync(session, ct).ConfigureAwait(false);
            if (!hostsRes.Succeeded || hostsRes.Value is null)
            {
                return (false, $"GetHostsEntriesAsync failed: {hostsRes.ErrorCode} {hostsRes.ErrorMessage}");
            }

            bool hasLocalhost = hostsRes.Value.Any(e =>
                e.IsEnabled &&
                e.Hostnames.Any(h => h.Equals("localhost", StringComparison.OrdinalIgnoreCase)));

            if (!hasLocalhost)
            {
                return (false, $"Expected enabled 'localhost' entry in /etc/hosts (entries={hostsRes.Value.Count}).");
            }

            return (true, $"Hostname='{hostRes.Value.StaticHostname}', DNS=[{string.Join(',', hostRes.Value.EffectiveDnsServers)}], HostsEntries={hostsRes.Value.Count}.");
        }).ConfigureAwait(false));

        // Case 6: Loopback PingAsync("127.0.0.1", Count=2)
        results.Add(await RunCaseAsync(6, "PingAsync('127.0.0.1', Count=2)", async () =>
        {
            var chunks = new List<DiagnosticStreamChunk>();
            var chunkLock = new object();

            ModuleResult<DiagnosticCommandSummary> res = await _diagnosticService.PingAsync(
                new PingRequest("127.0.0.1", Count: 2, TimeoutSeconds: 2),
                session,
                chunk =>
                {
                    lock (chunkLock)
                    {
                        chunks.Add(chunk);
                    }
                },
                ct).ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null || !res.Value.Succeeded)
            {
                return (false, $"PingAsync failed: {res.ErrorCode} {res.ErrorMessage} | Summary={res.Value}");
            }

            if (chunks.Count == 0)
            {
                return (false, "PingAsync succeeded but emitted 0 stream chunks.");
            }

            return (true, $"ExitCode={res.Value.ExitCode}, Elapsed={res.Value.ElapsedMs:F1}ms, Chunks={chunks.Count}.");
        }).ConfigureAwait(false));

        // Case 7: DnsLookupAsync("localhost")
        results.Add(await RunCaseAsync(7, "DnsLookupAsync('localhost')", async () =>
        {
            ModuleResult<DnsLookupResult> res = await _diagnosticService
                .DnsLookupAsync(new DnsLookupRequest("localhost"), session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null || res.Value.Records.Count == 0)
            {
                return (false, $"DnsLookupAsync('localhost') failed or returned 0 records: {res.ErrorCode} {res.ErrorMessage}");
            }

            string values = string.Join(", ", res.Value.Records.Select(r => $"{r.RecordType}:{r.Value}"));
            return (true, $"Tool={res.Value.ToolUsed}, Elapsed={res.Value.ElapsedMs:F1}ms, Records=[{values}].");
        }).ConfigureAwait(false));

        // Case 8: CheckTcpPortAsync against ephemeral local TcpListener
        results.Add(await RunCaseAsync(8, "CheckTcpPortAsync (ephemeral 127.0.0.1 listener)", async () =>
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(backlog: 4);
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            using var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task acceptTask = Task.Run(async () =>
            {
                try
                {
                    using TcpClient accepted = await listener.AcceptTcpClientAsync(acceptCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // Ignore cancellation on cleanup.
                }
            }, CancellationToken.None);

            ModuleResult<TcpCheckResult> openRes = await _diagnosticService
                .CheckTcpPortAsync(new TcpCheckRequest("127.0.0.1", port, TimeoutMs: 3000), ct)
                .ConfigureAwait(false);

            await acceptCts.CancelAsync().ConfigureAwait(false);
            listener.Stop();
            try { await acceptTask.ConfigureAwait(false); } catch { /* ignore */ }

            if (!openRes.Succeeded || openRes.Value is null || !openRes.Value.Reachable)
            {
                return (false, $"Expected reachable ephemeral port {port}, got Succeeded={openRes.Succeeded}, Reachable={openRes.Value?.Reachable}, Err={openRes.ErrorMessage ?? openRes.Value?.ErrorMessage}.");
            }

            return (true, $"127.0.0.1:{port} Reachable=true, Latency={openRes.Value.LatencyMs:F2}ms.");
        }).ConfigureAwait(false));

        // Case 9: NmcliParser escaped \: / \\ & NetworkValidators rejection tests
        results.Add(await RunCaseAsync(9, "NmcliParser escaping & NetworkValidators rejection tests", () =>
        {
            IReadOnlyList<string> cols = NmcliParser.SplitTerseLine(@"uuid-1:eth\:0\\test:802-3-ethernet:eth0:yes:/etc/NM/foo\:bar");
            if (cols.Count != 6 ||
                cols[0] != "uuid-1" ||
                cols[1] != @"eth:0\test" ||
                cols[5] != "/etc/NM/foo:bar")
            {
                return Task.FromResult((false, $"NmcliParser.SplitTerseLine mismatch: [{string.Join('|', cols)}]"));
            }

            if (!NmcliParser.TrySplitTerseKeyValue(@"IP4.DNS[1]\:test:1.1.1.1\:53\\x", out string key, out string val) ||
                key != "IP4.DNS[1]:test" ||
                val != @"1.1.1.1:53\x")
            {
                return Task.FromResult((false, $"NmcliParser.TrySplitTerseKeyValue mismatch: key='{key}', val='{val}'"));
            }

            if (NetworkValidators.ValidateInterfaceName("eth0;rm -rf /", out _, out _) ||
                NetworkValidators.ValidateInterfaceName("../eth0", out _, out _) ||
                NetworkValidators.ValidateInterfaceName("lo", out _, out _, forbidLoopback: true) ||
                !NetworkValidators.ValidateInterfaceName("enp0s3.100", out _, out _))
            {
                return Task.FromResult((false, "NetworkValidators.ValidateInterfaceName failed injection/loopback check."));
            }

            if (NetworkValidators.ValidateVlanId(0, out _) ||
                NetworkValidators.ValidateVlanId(4095, out _) ||
                !NetworkValidators.ValidateVlanId(100, out _))
            {
                return Task.FromResult((false, "NetworkValidators.ValidateVlanId failed range check."));
            }

            if (NetworkValidators.ValidateMtu(67, out _) ||
                NetworkValidators.ValidateMtu(65536, out _) ||
                !NetworkValidators.ValidateMtu(1500, out _))
            {
                return Task.FromResult((false, "NetworkValidators.ValidateMtu failed range check."));
            }

            if (NetworkValidators.ValidateDiagnosticTarget("-c 1 127.0.0.1", out _, out _) ||
                NetworkValidators.ValidateDiagnosticTarget("127.0.0.1;id", out _, out _) ||
                !NetworkValidators.ValidateDiagnosticTarget("127.0.0.1", out _, out _))
            {
                return Task.FromResult((false, "NetworkValidators.ValidateDiagnosticTarget failed injection check."));
            }

            if (NetworkValidators.ValidateCidr("192.168.1.1/33", false, out _, out _, out _, out _, out _) ||
                !NetworkValidators.ValidateCidr("192.168.1.10/24", false, out _, out _, out _, out _, out _) ||
                NetworkValidators.ValidateTcpPort(0, out _) ||
                NetworkValidators.ValidateTcpPort(65536, out _) ||
                !NetworkValidators.ValidateTcpPort(443, out _))
            {
                return Task.FromResult((false, "NetworkValidators CIDR or TCP port validation failed."));
            }

            return Task.FromResult((true, "Verified NmcliParser \\:/\\\\ unescaping and NetworkValidators injection/range checks."));
        }).ConfigureAwait(false));

        // Case 10: NetplanYamlDocument & HostsFileCodec round-trips and protection
        results.Add(await RunCaseAsync(10, "NetplanYamlDocument & HostsFileCodec round-trips & loopback protection", () =>
        {
            const string sampleYaml = """
                # Managed header comment
                network:
                  version: 2
                  renderer: networkd
                  ethernets:
                    eth0:
                      dhcp4: true
                """;

            NetplanYamlDocument doc = NetplanYamlDocument.Parse(sampleYaml);
            if (doc.NetworkVersion != 2 || doc.Renderer != "networkd" || !doc.HasInterface("ethernets", "eth0"))
            {
                return Task.FromResult((false, "NetplanYamlDocument initial parse failed."));
            }

            doc.SetInterfaceConfig("ethernets", "eth0", new NetplanInterfaceConfig(
                Dhcp4: false,
                Dhcp6: false,
                Addresses: ["192.168.10.20/24", "fd00::20/64"],
                Gateway4: "192.168.10.1",
                Gateway6: "fd00::1",
                NameserversAddresses: ["1.1.1.1", "8.8.8.8"],
                NameserversSearch: ["lab.local"],
                Mtu: 1450,
                MacAddress: "02:11:22:33:44:55",
                WakeOnLan: true,
                AcceptRa: LinuxNetworkManagementService.BuildNetplanAcceptRa(Ipv6Method.Manual)));

            string rendered = doc.Render();
            NetplanYamlDocument reparsed = NetplanYamlDocument.Parse(rendered);
            NetplanInterfaceConfig? eth0 = reparsed.GetInterfaceConfig("ethernets", "eth0");
            if (!rendered.StartsWith("# Managed header comment", StringComparison.Ordinal) ||
                eth0 is null ||
                eth0.Dhcp4 != false ||
                eth0.Dhcp6 != false ||
                eth0.AcceptRa != false ||
                eth0.Mtu != 1450 ||
                eth0.WakeOnLan != true ||
                eth0.MacAddress != "02:11:22:33:44:55" ||
                eth0.Addresses is null || eth0.Addresses.Count != 2 ||
                eth0.Routes is null || eth0.Routes.Count != 2 ||
                eth0.Routes[0].Via != "192.168.10.1" || eth0.Routes[1].Via != "fd00::1" ||
                eth0.NameserversAddresses is null || eth0.NameserversAddresses.Count != 2)
            {
                return Task.FromResult((false, "NetplanYamlDocument edit/render/reparse mismatch."));
            }

            if (LinuxNetworkManagementService.BuildNetplanAcceptRa(Ipv6Method.Manual) != false ||
                LinuxNetworkManagementService.BuildNetplanAcceptRa(Ipv6Method.LinkLocal) != false ||
                LinuxNetworkManagementService.BuildNetplanAcceptRa(Ipv6Method.Disabled) != false ||
                LinuxNetworkManagementService.BuildNetplanAcceptRa(Ipv6Method.Auto) is not null ||
                LinuxNetworkManagementService.BuildNetplanAcceptRa(Ipv6Method.Dhcp) is not null)
            {
                return Task.FromResult((false, "BuildNetplanAcceptRa returned unexpected value."));
            }

            IReadOnlyList<string>? llManual = LinuxNetworkManagementService.BuildNetplanLinkLocal(Ipv4Method.Auto, Ipv6Method.Manual);
            IReadOnlyList<string>? llLinkLocal = LinuxNetworkManagementService.BuildNetplanLinkLocal(Ipv4Method.Auto, Ipv6Method.LinkLocal);
            IReadOnlyList<string>? llDisabled = LinuxNetworkManagementService.BuildNetplanLinkLocal(Ipv4Method.Auto, Ipv6Method.Disabled);
            if (llManual is not null ||
                llLinkLocal is null || llLinkLocal.Count != 1 || llLinkLocal[0] != "ipv6" ||
                llDisabled is null || llDisabled.Count != 0)
            {
                return Task.FromResult((false, "BuildNetplanLinkLocal returned unexpected value."));
            }

            const string sampleHosts = "# System hosts\n\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n10.0.0.5\tnas.local nas # lab storage\n";
            IReadOnlyList<HostEntryRecord> parsedHosts = HostsFileCodec.Parse(sampleHosts);
            if (parsedHosts.Count != 3 || !parsedHosts[0].IsMandatoryLoopback || !parsedHosts[1].IsMandatoryLoopback || parsedHosts[2].IsMandatoryLoopback)
            {
                return Task.FromResult((false, $"HostsFileCodec initial parse mismatch (count={parsedHosts.Count})."));
            }

            int mandatoryLineNumber = parsedHosts[0].LineNumber;
            HostsCodecMutationResult disableLoopback = HostsFileCodec.SetEnabled(sampleHosts, mandatoryLineNumber, false);
            HostsCodecMutationResult removeLoopback = HostsFileCodec.Remove(sampleHosts, mandatoryLineNumber);
            HostsCodecMutationResult badEditLoopback = HostsFileCodec.Upsert(
                sampleHosts,
                new HostEntryUpsertRequest(mandatoryLineNumber, "10.0.0.99", ["not-localhost"]));

            if (disableLoopback.Succeeded || disableLoopback.ErrorCode != ModuleErrorCode.ProtectedResource ||
                removeLoopback.Succeeded || removeLoopback.ErrorCode != ModuleErrorCode.ProtectedResource ||
                badEditLoopback.Succeeded || badEditLoopback.ErrorCode != ModuleErrorCode.ProtectedResource)
            {
                return Task.FromResult((false, "HostsFileCodec failed mandatory loopback protection check."));
            }

            HostsCodecMutationResult added = HostsFileCodec.Upsert(
                sampleHosts,
                new HostEntryUpsertRequest(null, "10.0.0.6", ["db.local"], "postgres", true));
            if (!added.Succeeded || added.Entries.Count != 4 || !added.UpdatedContent.StartsWith("# System hosts\n\n127.0.0.1\tlocalhost\n", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "HostsFileCodec Upsert failed to preserve existing comments/lines."));
            }

            int addedLineNumber = added.Entries[3].LineNumber;
            HostsCodecMutationResult disabled = HostsFileCodec.SetEnabled(added.UpdatedContent, addedLineNumber, false);
            HostsCodecMutationResult reenabled = HostsFileCodec.SetEnabled(disabled.UpdatedContent, addedLineNumber, true);
            HostsCodecMutationResult removed = HostsFileCodec.Remove(reenabled.UpdatedContent, addedLineNumber);
            if (!disabled.Succeeded || disabled.Entries[3].IsEnabled ||
                !reenabled.Succeeded || !reenabled.Entries[3].IsEnabled ||
                !removed.Succeeded || removed.UpdatedContent != sampleHosts)
            {
                return Task.FromResult((false, "HostsFileCodec toggle/remove lossless round-trip mismatch."));
            }

            return Task.FromResult((true, "Verified NetplanYamlDocument round-trip and HostsFileCodec lossless round-trip + loopback protection."));
        }).ConfigureAwait(false));

        // Case 11: NetworkChangeCoordinator.RunSimulatedProtectedChangeAsync (auto-rollback + manual confirm)
        results.Add(await RunCaseAsync(11, "NetworkChangeCoordinator (simulated auto-rollback & manual ConfirmAsync)", async () =>
        {
            // Part A: Auto-rollback on ~1s timeout
            int applyCountA = 0;
            int rollbackCountA = 0;
            var rolledBackTcs = new TaskCompletionSource<PendingNetworkChangeInfo>(TaskCreationOptions.RunContinuationsAsynchronously);
            Guid? changeIdA = null;
            var syncA = new object();

            void OnStateChangedA(PendingNetworkChangeInfo info)
            {
                lock (syncA)
                {
                    if (changeIdA.HasValue &&
                        info.ChangeId == changeIdA.Value &&
                        info.Status is PendingChangeStatus.RolledBack or PendingChangeStatus.RollbackFailed)
                    {
                        rolledBackTcs.TrySetResult(info);
                    }
                }
            }

            _changeCoordinator.StateChanged += OnStateChangedA;
            try
            {
                ModuleResult<PendingNetworkChangeInfo> simA = await _changeCoordinator.RunSimulatedProtectedChangeAsync(
                    "Self-test simulated auto-rollback",
                    _ =>
                    {
                        Interlocked.Increment(ref applyCountA);
                        return Task.FromResult(ModuleResult.Ok());
                    },
                    _ =>
                    {
                        Interlocked.Increment(ref rollbackCountA);
                        return Task.FromResult(ModuleResult.Ok());
                    },
                    session,
                    timeout: TimeSpan.FromSeconds(1),
                    targetInterface: "lo",
                    ct: ct).ConfigureAwait(false);

                if (!simA.Succeeded || simA.Value is null || simA.Value.Status != PendingChangeStatus.PendingConfirmation)
                {
                    return (false, $"Simulated change A failed to enter PendingConfirmation: {simA.ErrorCode} {simA.ErrorMessage}");
                }

                lock (syncA)
                {
                    changeIdA = simA.Value.ChangeId;
                    PendingNetworkChangeInfo? cur = _changeCoordinator.CurrentChange;
                    if (cur is not null && cur.ChangeId == changeIdA.Value &&
                        cur.Status is PendingChangeStatus.RolledBack or PendingChangeStatus.RollbackFailed)
                    {
                        rolledBackTcs.TrySetResult(cur);
                    }
                }

                using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                waitCts.CancelAfter(TimeSpan.FromSeconds(8));
                PendingNetworkChangeInfo finalA = await rolledBackTcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);

                if (finalA.Status != PendingChangeStatus.RolledBack || applyCountA != 1 || rollbackCountA != 1 || _changeCoordinator.HasPendingChange)
                {
                    return (false, $"Auto-rollback mismatch: Status={finalA.Status}, Apply={applyCountA}, Rollback={rollbackCountA}, HasPending={_changeCoordinator.HasPendingChange}.");
                }
            }
            finally
            {
                _changeCoordinator.StateChanged -= OnStateChangedA;
            }

            // Part B: Manual ConfirmAsync
            int applyCountB = 0;
            int rollbackCountB = 0;
            ModuleResult<PendingNetworkChangeInfo> simB = await _changeCoordinator.RunSimulatedProtectedChangeAsync(
                "Self-test simulated confirm",
                _ =>
                {
                    Interlocked.Increment(ref applyCountB);
                    return Task.FromResult(ModuleResult.Ok());
                },
                _ =>
                {
                    Interlocked.Increment(ref rollbackCountB);
                    return Task.FromResult(ModuleResult.Ok());
                },
                session,
                timeout: TimeSpan.FromSeconds(30),
                targetInterface: "lo",
                ct: ct).ConfigureAwait(false);

            if (!simB.Succeeded || simB.Value is null || !_changeCoordinator.HasPendingChange)
            {
                return (false, $"Simulated change B failed to start: {simB.ErrorCode} {simB.ErrorMessage}");
            }

            ModuleResult<PendingNetworkChangeInfo> confirmRes = await _changeCoordinator
                .ConfirmAsync(simB.Value.ChangeId, ct)
                .ConfigureAwait(false);

            if (!confirmRes.Succeeded || confirmRes.Value is null ||
                confirmRes.Value.Status != PendingChangeStatus.Confirmed ||
                applyCountB != 1 || rollbackCountB != 0 ||
                _changeCoordinator.HasPendingChange)
            {
                return (false, $"Manual ConfirmAsync mismatch: Succeeded={confirmRes.Succeeded}, Status={confirmRes.Value?.Status}, Rollback={rollbackCountB}, HasPending={_changeCoordinator.HasPendingChange}.");
            }

            return (true, "Verified 1s auto-rollback (RolledBack, rollback=1) and manual ConfirmAsync (Confirmed, rollback=0).");
        }).ConfigureAwait(false));

        // Case 12: TracerouteAsync("127.0.0.1", MaxHops=4, WaitSeconds=1)
        results.Add(await RunCaseAsync(12, "TracerouteAsync('127.0.0.1', MaxHops=4, WaitSeconds=1)", async () =>
        {
            var chunks = new List<DiagnosticStreamChunk>();
            var chunkLock = new object();

            ModuleResult<DiagnosticCommandSummary> res = await _diagnosticService.TracerouteAsync(
                new TracerouteRequest("127.0.0.1", MaxHops: 4, WaitSeconds: 1),
                session,
                chunk =>
                {
                    lock (chunkLock)
                    {
                        chunks.Add(chunk);
                    }
                },
                ct).ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null || !res.Value.Succeeded || res.Value.ExitCode != 0)
            {
                return (false, $"TracerouteAsync failed: {res.ErrorCode} {res.ErrorMessage} | Summary={res.Value}");
            }

            if (chunks.Count == 0)
            {
                return (false, "TracerouteAsync succeeded but emitted 0 stream chunks.");
            }

            return (true, $"Tool={res.Value.ToolUsed}, ExitCode={res.Value.ExitCode}, Elapsed={res.Value.ElapsedMs:F1}ms, Chunks={chunks.Count}.");
        }).ConfigureAwait(false));

        // Case 13: NetplanYamlDocument wifis round-trip preserving quoted SSID and auth
        results.Add(await RunCaseAsync(13, "NetplanYamlDocument wifis round-trip (quoted SSID & auth preserved)", () =>
        {
            const string sampleWifiYaml = """
                network:
                  version: 2
                  renderer: NetworkManager
                  wifis:
                    wlan0:
                      dhcp4: true
                      macaddress: "c0:f5:35:c3:d8:03"
                      regulatory-domain: "US"
                      access-points:
                        "Top":
                          auth:
                            key-management: "psk"
                            password: "my#secret:password"
                """;

            NetplanYamlDocument doc = NetplanYamlDocument.Parse(sampleWifiYaml);
            NetplanInterfaceConfig? before = doc.GetInterfaceConfig("wifis", "wlan0");
            if (before is null || before.Dhcp4 != true || before.MacAddress != "c0:f5:35:c3:d8:03")
            {
                return Task.FromResult((false, "Failed to parse initial wifis YAML for wlan0."));
            }

            doc.SetInterfaceConfig("wifis", "wlan0", new NetplanInterfaceConfig(
                Dhcp4: false,
                Dhcp6: false,
                Addresses: ["192.168.0.88/24"],
                Routes: [new NetplanRouteConfig("default", "192.168.0.1")],
                NameserversAddresses: ["1.1.1.1", "8.8.8.8"],
                MacAddress: before.MacAddress));

            string rendered = doc.Render();
            if (!rendered.Contains("\"Top\":", StringComparison.Ordinal) ||
                !rendered.Contains("key-management: \"psk\"", StringComparison.Ordinal) ||
                !rendered.Contains("password: \"my#secret:password\"", StringComparison.Ordinal) ||
                !rendered.Contains("regulatory-domain: \"US\"", StringComparison.Ordinal) ||
                !rendered.Contains("macaddress: \"c0:f5:35:c3:d8:03\"", StringComparison.Ordinal))
            {
                return Task.FromResult((false, $"Rendered wifis YAML lost quoted SSID, auth, or hardware metadata:\n{rendered}"));
            }

            NetplanYamlDocument reparsed = NetplanYamlDocument.Parse(rendered);
            NetplanInterfaceConfig? after = reparsed.GetInterfaceConfig("wifis", "wlan0");
            if (after is null ||
                after.Dhcp4 != false ||
                after.MacAddress != "c0:f5:35:c3:d8:03" ||
                after.Addresses is null || after.Addresses.Count != 1 || after.Addresses[0] != "192.168.0.88/24" ||
                after.Routes is null || after.Routes.Count != 1 || after.Routes[0].Via != "192.168.0.1" ||
                after.NameserversAddresses is null || after.NameserversAddresses.Count != 2)
            {
                return Task.FromResult((false, "Reparsed wifis YAML mismatch after L3 edit."));
            }

            return Task.FromResult((true, "Verified wifis round-trip: L3 fields updated while \"Top\", auth, macaddress, and regulatory-domain preserved verbatim."));
        }).ConfigureAwait(false));

        // Case 14: NetworkValidators.TryParseIpv4MaskOrPrefix & PrefixLengthToIpv4Mask
        results.Add(await RunCaseAsync(14, "NetworkValidators IPv4 subnet mask / prefix helpers", () =>
        {
            if (!NetworkValidators.TryParseIpv4MaskOrPrefix("255.255.255.0", out int p1, out _) || p1 != 24 ||
                !NetworkValidators.TryParseIpv4MaskOrPrefix("/24", out int p2, out _) || p2 != 24 ||
                !NetworkValidators.TryParseIpv4MaskOrPrefix("24", out int p3, out _) || p3 != 24 ||
                !NetworkValidators.TryParseIpv4MaskOrPrefix("255.255.0.0", out int p4, out _) || p4 != 16 ||
                !NetworkValidators.TryParseIpv4MaskOrPrefix("255.255.255.255", out int p5, out _) || p5 != 32)
            {
                return Task.FromResult((false, "TryParseIpv4MaskOrPrefix failed valid mask/prefix cases."));
            }

            if (NetworkValidators.TryParseIpv4MaskOrPrefix("255.0.255.0", out _, out _) ||
                NetworkValidators.TryParseIpv4MaskOrPrefix("0.0.0.0", out _, out _) ||
                NetworkValidators.TryParseIpv4MaskOrPrefix("/0", out _, out _) ||
                NetworkValidators.TryParseIpv4MaskOrPrefix("/33", out _, out _) ||
                NetworkValidators.TryParseIpv4MaskOrPrefix("255.255", out _, out _))
            {
                return Task.FromResult((false, "TryParseIpv4MaskOrPrefix accepted an invalid subnet mask or prefix."));
            }

            if (NetworkValidators.PrefixLengthToIpv4Mask(24) != "255.255.255.0" ||
                NetworkValidators.PrefixLengthToIpv4Mask(16) != "255.255.0.0" ||
                NetworkValidators.PrefixLengthToIpv4Mask(32) != "255.255.255.255")
            {
                return Task.FromResult((false, "PrefixLengthToIpv4Mask returned unexpected dotted mask."));
            }

            return Task.FromResult((true, "Verified TryParseIpv4MaskOrPrefix (255.255.255.0 -> 24, /24 -> 24, invalid 255.0.255.0 -> false) and PrefixLengthToIpv4Mask(24) == 255.255.255.0."));
        }).ConfigureAwait(false));

        int passed = results.Count(r => r.Passed);
        int failed = results.Count - passed;
        return new SelfTestOutput(
            AllPassed: failed == 0,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: failed,
            Cases: results);
    }

    private static async Task<SelfTestCaseOutput> RunCaseAsync(
        int id,
        string name,
        Func<Task<(bool Passed, string Details)>> action)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            (bool passed, string details) = await action().ConfigureAwait(false);
            sw.Stop();
            return new SelfTestCaseOutput(id, name, passed, Math.Round(sw.Elapsed.TotalMilliseconds, 2), details);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new SelfTestCaseOutput(
                id,
                name,
                false,
                Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Unhandled exception: {ex.GetType().Name}: {ex.Message}");
        }
    }
}
