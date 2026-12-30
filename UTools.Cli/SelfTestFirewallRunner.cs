using System.Diagnostics;
using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Firewall;
using UTools.Modules.Firewall.Internal;

namespace UTools.Cli;

internal sealed class SelfTestFirewallRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IFirewallManagementService _firewallService;
    private readonly IFirewallChangeCoordinator _changeCoordinator;

    public SelfTestFirewallRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IFirewallManagementService firewallService,
        IFirewallChangeCoordinator changeCoordinator)
    {
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _firewallService = firewallService;
        _changeCoordinator = changeCoordinator;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: UfwOutputParser
        results.Add(await RunCaseAsync(1, "UfwOutputParser (status verbose & numbered)", () =>
        {
            const string verboseSample = """
                Status: active
                Logging: on (medium)
                Default: deny (incoming), allow (outgoing), disabled (routed)
                New profiles: skip

                To                         Action      From
                --                         ------      ----
                22/tcp                     LIMIT IN    Anywhere                   # SSH access
                Nginx Full (v6)            ALLOW IN    Anywhere (v6)
                """;

            ParsedUfwVerboseStatus st = UfwOutputParser.ParseVerboseStatus(verboseSample);
            if (st.ActiveState != FirewallActiveState.Active ||
                st.LoggingLevel != FirewallLoggingLevel.Medium ||
                st.DefaultIncoming != FirewallDefaultPolicy.Deny ||
                st.DefaultOutgoing != FirewallDefaultPolicy.Allow ||
                st.DefaultRouted != FirewallDefaultPolicy.Disabled ||
                st.RuleCount != 2)
            {
                return Task.FromResult((false, $"Unexpected parsed verbose status: {st}"));
            }

            const string numberedSample = """
                Status: active

                     To                         Action      From
                     --                         ------      ----
                [ 1] 22/tcp                     LIMIT IN    Anywhere                   # SSH доступ
                [ 2] 80,443/tcp on eth0         ALLOW IN    192.168.1.0/24             # Web LAN
                [ 3] Nginx Full                 ALLOW IN    Anywhere
                [ 4] 53/udp                     ALLOW OUT   1.1.1.1                    (out)
                [ 5] 22/tcp (v6)                LIMIT IN    Anywhere (v6)              # SSH v6
                """;

            IReadOnlyList<FirewallRuleInfo> rules = UfwOutputParser.ParseNumberedRules(numberedSample);
            if (rules.Count != 5)
            {
                return Task.FromResult((false, $"Expected 5 numbered rules, got {rules.Count}."));
            }

            if (rules[0].Action != FirewallRuleAction.Limit || rules[0].PortOrApp != "22" || rules[0].Protocol != FirewallProtocol.Tcp || rules[0].Comment != "SSH доступ")
            {
                return Task.FromResult((false, $"Rule #1 mismatch: {rules[0]}"));
            }

            if (rules[1].InterfaceName != "eth0" || rules[1].PortOrApp != "80,443" || rules[1].SourceAddress != "192.168.1.0/24")
            {
                return Task.FromResult((false, $"Rule #2 mismatch: {rules[1]}"));
            }

            if (!rules[2].IsAppProfile || rules[2].PortOrApp != "Nginx Full")
            {
                return Task.FromResult((false, $"Rule #3 app profile mismatch: {rules[2]}"));
            }

            if (rules[3].Direction != FirewallDirection.Outgoing || rules[3].SourceAddress != "1.1.1.1")
            {
                return Task.FromResult((false, $"Rule #4 outgoing mismatch: {rules[3]}"));
            }

            if (!rules[4].IsIpv6 || rules[4].PortOrApp != "22")
            {
                return Task.FromResult((false, $"Rule #5 IPv6 mismatch: {rules[4]}"));
            }

            return Task.FromResult((true, $"Parsed 5 rules and verbose state={st.ActiveState}, logging={st.LoggingLevel}."));
        }).ConfigureAwait(false));

        // Case 2: UfwUserRulesCodec (### tuple ### parsing & lossless block swap)
        results.Add(await RunCaseAsync(2, "UfwUserRulesCodec (tuple parse & block swap)", () =>
        {
            const string sampleRules = """
                *filter
                :ufw-user-input - [0:0]
                ### RULES ###
                ### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=535348
                -A ufw-user-input -p tcp --dport 22 -m state --state NEW -m recent --set

                ### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 in_eth0 app_Nginx%20Full comment=d0a2d0b5d181d182
                -A ufw-user-input -i eth0 -p tcp -m multiport --dports 80,443 -j ACCEPT

                ### END RULES ###
                COMMIT
                """;

            IReadOnlyList<FirewallRuleInfo> parsed = UfwUserRulesCodec.ParseUserRulesFiles(sampleRules, null);
            if (parsed.Count != 2)
            {
                return Task.FromResult((false, $"Expected 2 tuple rules, got {parsed.Count}."));
            }

            if (parsed[0].Action != FirewallRuleAction.Limit || parsed[0].Comment != "SSH")
            {
                return Task.FromResult((false, $"Tuple #1 mismatch: {parsed[0]}"));
            }

            if (!parsed[1].IsAppProfile || parsed[1].PortOrApp != "Nginx Full" || parsed[1].InterfaceName != "eth0" || parsed[1].Comment != "Тест")
            {
                return Task.FromResult((false, $"Tuple #2 mismatch: {parsed[1]}"));
            }

            if (!UfwUserRulesCodec.TrySwapAdjacentRuleBlock(sampleRules, 0, moveUp: false, out string swapped, out string? swapErr))
            {
                return Task.FromResult((false, $"TrySwapAdjacentRuleBlock failed: {swapErr}"));
            }

            IReadOnlyList<FirewallRuleInfo> afterSwap = UfwUserRulesCodec.ParseUserRulesFiles(swapped, null);
            if (afterSwap.Count != 2 || afterSwap[0].PortOrApp != "Nginx Full" || afterSwap[1].PortOrApp != "22")
            {
                return Task.FromResult((false, "Rule order after swap did not match expected order."));
            }

            return Task.FromResult((true, "Parsed UTF-8 hex comments, app_Nginx%20Full, and verified lossless block swap."));
        }).ConfigureAwait(false));

        // Case 3: UfwConfigCodec & UfwAppProfileParser
        results.Add(await RunCaseAsync(3, "UfwConfigCodec & UfwAppProfileParser", () =>
        {
            const string defaultUfw = """
                # /etc/default/ufw
                IPV6=yes
                DEFAULT_INPUT_POLICY="DROP"
                DEFAULT_OUTPUT_POLICY="ACCEPT"
                DEFAULT_FORWARD_POLICY="DROP"
                """;

            ParsedDefaultUfwConfig parsedCfg = UfwConfigCodec.ParseDefaultUfw(defaultUfw);
            if (!parsedCfg.Ipv6Enabled || parsedCfg.DefaultIncoming != FirewallDefaultPolicy.Deny || parsedCfg.DefaultOutgoing != FirewallDefaultPolicy.Allow)
            {
                return Task.FromResult((false, $"Unexpected /etc/default/ufw parse: {parsedCfg}"));
            }

            string toggled = UfwConfigCodec.UpdateDefaultUfwIpv6(defaultUfw, false);
            if (!toggled.Contains("IPV6=no", StringComparison.Ordinal) || !toggled.Contains("# /etc/default/ufw", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "UpdateDefaultUfwIpv6 did not preserve comments or toggle IPV6=no."));
            }

            const string sambaIni = """
                [Samba]
                title=LanManager-like file and printer server for Unix
                description=Samba file sharing
                ports=137,138/udp|139,445/tcp
                """;

            IReadOnlyList<FirewallAppProfileInfo> apps = UfwAppProfileParser.ParseIniFile(sambaIni);
            if (apps.Count != 1 || apps[0].PortSpecs.Count != 4 ||
                !UfwAppProfileParser.ProfileMatchesPort(apps[0], FirewallProtocol.Tcp, 445) ||
                UfwAppProfileParser.ProfileMatchesPort(apps[0], FirewallProtocol.Udp, 445))
            {
                return Task.FromResult((false, "Samba INI parsing or protocol matching failed."));
            }

            return Task.FromResult((true, "Config lossless toggle and Samba INI multi-spec matching passed."));
        }).ConfigureAwait(false));

        // Case 4: SsSocketParser & Rule Correlation
        results.Add(await RunCaseAsync(4, "SsSocketParser & UFW rule correlation", () =>
        {
            const string ssSample = """
                udp   UNCONN 0      0                          127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=1286,fd=16))
                tcp   LISTEN 0      4096                             0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=3023,fd=3),("systemd",pid=1,fd=291))
                tcp   LISTEN 0      4096                                [::]:22            [::]:*    users:(("sshd",pid=3023,fd=4),("systemd",pid=1,fd=292))
                tcp   LISTEN 0      512                              0.0.0.0:6060       0.0.0.0:*    users:(("UTools.Web",pid=28482,fd=136))
                tcp   LISTEN 0      4096                                   *:9090             *:*    users:(("systemd",pid=1,fd=297))
                """;

            IReadOnlyList<ParsedRawSocket> sockets = SsSocketParser.ParseSsOutput(ssSample);
            if (sockets.Count != 5)
            {
                return Task.FromResult((false, $"Expected 5 raw sockets, got {sockets.Count}."));
            }

            IReadOnlyList<FirewallRuleInfo> rules =
            [
                new(1, false, FirewallRuleAction.Limit, FirewallDirection.Incoming, "22/tcp", "22", false, FirewallProtocol.Tcp, null, "Anywhere", null, null, "", false, null),
                new(2, false, FirewallRuleAction.Allow, FirewallDirection.Incoming, "6060/tcp", "6060", false, FirewallProtocol.Tcp, null, "Anywhere", null, null, "", false, null)
            ];

            FirewallSessionProtectionInfo prot = SsSocketParser.ComputeSessionProtection(
                sockets, rules, FirewallDefaultPolicy.Deny, null, currentProcessId: 28482);

            if (!prot.IsSafeToEnable || !prot.WebPorts.Contains(6060) || !prot.SshPorts.Contains(22))
            {
                return Task.FromResult((false, $"SessionProtection failed: {prot}"));
            }

            IReadOnlyList<FirewallListeningPortInfo> correlated = SsSocketParser.CorrelateListeningPorts(
                sockets, FirewallActiveState.Active, canInspectRules: true, FirewallDefaultPolicy.Deny, rules, null, prot);

            FirewallListeningPortInfo? sshPort = correlated.FirstOrDefault(p => p.Port == 22 && p.Protocol == FirewallProtocol.Tcp);
            FirewallListeningPortInfo? webPort = correlated.FirstOrDefault(p => p.Port == 6060 && p.Protocol == FirewallProtocol.Tcp);
            FirewallListeningPortInfo? dnsPort = correlated.FirstOrDefault(p => p.Port == 53 && p.Protocol == FirewallProtocol.Udp);
            FirewallListeningPortInfo? blockedPort = correlated.FirstOrDefault(p => p.Port == 9090 && p.Protocol == FirewallProtocol.Tcp);

            if (sshPort?.FirewallState != PortFirewallState.RateLimited || sshPort.ProcessName != "sshd" ||
                webPort?.FirewallState != PortFirewallState.Allowed ||
                dnsPort?.FirewallState != PortFirewallState.LocalOnly ||
                blockedPort?.FirewallState != PortFirewallState.Blocked)
            {
                return Task.FromResult((false, "Correlated port states mismatch."));
            }

            return Task.FromResult((true, $"Grouped {correlated.Count} unique listening ports; ssh=RateLimited, web=Allowed, dns=LocalOnly, 9090=Blocked."));
        }).ConfigureAwait(false));

        // Case 5: UfwLogParser
        results.Add(await RunCaseAsync(5, "UfwLogParser (ISO/syslog & top attackers)", () =>
        {
            const string logSample = """
                2026-12-18T16:10:01+03:00 host kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.10 DST=192.168.0.88 LEN=40 PROTO=TCP SPT=51234 DPT=23 WINDOW=1024
                2026-12-18T16:10:02+03:00 host kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.10 DST=192.168.0.88 LEN=40 PROTO=TCP SPT=51235 DPT=23 WINDOW=1024
                Dec 18 16:11:05 host kernel: [UFW ALLOW] IN=eth0 OUT= MAC=00 SRC=192.168.0.10 DST=192.168.0.88 LEN=60 PROTO=TCP SPT=55555 DPT=22 SYN
                """;

            FirewallLogReportInfo report = UfwLogParser.ParseLogs(logSample, FirewallLoggingLevel.Low, "unit-test", 50);
            if (report.Entries.Count != 3 ||
                report.Entries[0].EventKind != FirewallLogEventKind.Allow ||
                report.TopBlockedIps.Count != 1 ||
                report.TopBlockedIps[0].SourceIp != "203.0.113.10" ||
                report.TopBlockedIps[0].Count != 2 ||
                report.TopTargetedPorts.Count != 1 ||
                report.TopTargetedPorts[0].Port != 23)
            {
                return Task.FromResult((false, $"Unexpected UfwLogParser output: entries={report.Entries.Count}"));
            }

            return Task.FromResult((true, "Parsed ISO & syslog lines, newest-first order, top blocked IP and targeted port."));
        }).ConfigureAwait(false));

        // Case 6: FirewallValidators
        results.Add(await RunCaseAsync(6, "FirewallValidators (ports, ranges, CIDR, loopback guard)", () =>
        {
            ModuleResult okPort = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "80,443", false, FirewallProtocol.Tcp, "192.168.1.0/24", Comment: "Web"));
            ModuleResult okRangeAnyProto = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "8000:8010", false, FirewallProtocol.Any));
            ModuleResult badRangeInverted = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "8010:8000", false, FirewallProtocol.Any));
            ModuleResult badLoopbackBlock = FirewallValidators.ValidateBlockIpAddress("127.0.0.1", out _, out _);
            ModuleResult badAnyBlock = FirewallValidators.ValidateBlockIpAddress("0.0.0.0/0", out _, out _);
            ModuleResult badV4Mismatch = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "80", false, FirewallProtocol.Tcp, "fd00::1/64", AddressFamily: FirewallAddressFamily.Ipv4Only));
            ModuleResult badV6Mismatch = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "80", false, FirewallProtocol.Tcp, "192.168.1.0/24", AddressFamily: FirewallAddressFamily.Ipv6Only));
            ModuleResult okV4Only = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "80", false, FirewallProtocol.Tcp, AddressFamily: FirewallAddressFamily.Ipv4Only));
            ModuleResult okV6Only = FirewallValidators.ValidateCreateRequest(new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow, FirewallDirection.Incoming, "80", false, FirewallProtocol.Tcp, AddressFamily: FirewallAddressFamily.Ipv6Only));

            if (!okPort.Succeeded ||
                !okRangeAnyProto.Succeeded ||
                !okV4Only.Succeeded ||
                !okV6Only.Succeeded ||
                badRangeInverted.Succeeded || badRangeInverted.ErrorCode != ModuleErrorCode.ValidationError ||
                badV4Mismatch.Succeeded || badV4Mismatch.ErrorCode != ModuleErrorCode.ValidationError ||
                badV6Mismatch.Succeeded || badV6Mismatch.ErrorCode != ModuleErrorCode.ValidationError ||
                badLoopbackBlock.Succeeded || badLoopbackBlock.ErrorCode != ModuleErrorCode.SelfLockoutPrevented ||
                badAnyBlock.Succeeded || badAnyBlock.ErrorCode != ModuleErrorCode.SelfLockoutPrevented)
            {
                return Task.FromResult((false, "Validator assertions failed."));
            }

            return Task.FromResult((true, "Port ranges (including Any protocol), CIDR, IPv4/IPv6 mismatch checks, and loopback guard passed."));
        }).ConfigureAwait(false));

        // Case 7: Live GetStatusAsync
        FirewallStatusInfo? liveStatus = null;
        results.Add(await RunCaseAsync(7, "Live GetStatusAsync", async () =>
        {
            ModuleResult<FirewallStatusInfo> res = await _firewallService.GetStatusAsync(session, ct).ConfigureAwait(false);
            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetStatusAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            liveStatus = res.Value;
            return (true, $"Installed={liveStatus.IsInstalled}, Version={liveStatus.PackageVersion ?? "-"}, State={liveStatus.State}, CanInspect={liveStatus.CanInspectRules}, CanManage={liveStatus.CanManage}, Ipv6={liveStatus.Ipv6Enabled}, Boot={liveStatus.IsServiceEnabledOnBoot}, WebPorts=[{string.Join(',', liveStatus.SessionProtection.WebPorts)}], SshPorts=[{string.Join(',', liveStatus.SessionProtection.SshPorts)}].");
        }).ConfigureAwait(false));

        // Case 8: Live GetListeningPortsAsync
        results.Add(await RunCaseAsync(8, "Live GetListeningPortsAsync (detects SSH :22)", async () =>
        {
            ModuleResult<IReadOnlyList<FirewallListeningPortInfo>> res = await _firewallService.GetListeningPortsAsync(session, ct).ConfigureAwait(false);
            if (!res.Succeeded || res.Value is null || res.Value.Count == 0)
            {
                return (false, $"GetListeningPortsAsync failed or empty: {res.ErrorCode} {res.ErrorMessage}");
            }

            bool has22 = res.Value.Any(p => p.Port == 22 && p.Protocol == FirewallProtocol.Tcp);
            if (!has22)
            {
                return (false, $"Expected TCP port 22 among {res.Value.Count} listening ports.");
            }

            return (true, $"Detected {res.Value.Count} listening port(s) including TCP/22.");
        }).ConfigureAwait(false));

        // Case 9: Live GetAppProfilesAsync
        results.Add(await RunCaseAsync(9, "Live GetAppProfilesAsync (/etc/ufw/applications.d)", async () =>
        {
            ModuleResult<IReadOnlyList<FirewallAppProfileInfo>> res = await _firewallService.GetAppProfilesAsync(session, ct).ConfigureAwait(false);
            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetAppProfilesAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            string names = string.Join(", ", res.Value.Take(6).Select(a => a.Name));
            return (true, $"Loaded {res.Value.Count} app profile(s): {names}");
        }).ConfigureAwait(false));

        // Case 10: Simulated Safe Apply (Confirm & Auto-Rollback)
        results.Add(await RunCaseAsync(10, "IFirewallChangeCoordinator simulated Confirm & Auto-Rollback", async () =>
        {
            int state = 0;
            ModuleResult<PendingFirewallChangeInfo> confirmStart = await _changeCoordinator.RunSimulatedProtectedChangeAsync(
                "Sim Confirm Test",
                _ => { state = 1; return Task.FromResult(ModuleResult.Ok()); },
                _ => { state = 0; return Task.FromResult(ModuleResult.Ok()); },
                session,
                TimeSpan.FromSeconds(10),
                ct).ConfigureAwait(false);

            if (!confirmStart.Succeeded || confirmStart.Value is null || state != 1)
            {
                return (false, $"Simulated apply failed: {confirmStart.ErrorMessage}");
            }

            ModuleResult<PendingFirewallChangeInfo> confirmed = await _changeCoordinator.ConfirmAsync(confirmStart.Value.ChangeId, ct).ConfigureAwait(false);
            if (!confirmed.Succeeded || confirmed.Value?.Status != FirewallPendingChangeStatus.Confirmed || state != 1)
            {
                return (false, $"ConfirmAsync failed: {confirmed.ErrorMessage}");
            }

            ModuleResult<PendingFirewallChangeInfo> rbStart = await _changeCoordinator.RunSimulatedProtectedChangeAsync(
                "Sim Auto-Rollback Test",
                _ => { state = 2; return Task.FromResult(ModuleResult.Ok()); },
                _ => { state = 99; return Task.FromResult(ModuleResult.Ok()); },
                session,
                TimeSpan.FromSeconds(1),
                ct).ConfigureAwait(false);

            if (!rbStart.Succeeded || rbStart.Value is null || state != 2)
            {
                return (false, $"Simulated rollback start failed: {rbStart.ErrorMessage}");
            }

            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline && _changeCoordinator.HasPendingChange)
            {
                await Task.Delay(100, ct).ConfigureAwait(false);
            }

            if (_changeCoordinator.HasPendingChange ||
                _changeCoordinator.CurrentChange?.Status != FirewallPendingChangeStatus.RolledBack ||
                state != 99)
            {
                return (false, $"Simulated auto-rollback did not complete: status={_changeCoordinator.CurrentChange?.Status}, state={state}");
            }

            return (true, "Confirmed simulation and 1s auto-rollback simulation both passed.");
        }).ConfigureAwait(false));

        // Case 11: Live E2E UFW mutation + reorder + descending delete + real snapshot rollback (only when sudo & installed)
        if (liveStatus is { IsInstalled: true, CanManage: true } && FirewallSystemHelpers.CanAttemptSudoForRead(session))
        {
            results.Add(await RunCaseAsync(11, "Live UFW E2E rules, UTF-8 comments, reorder, delete & real auto-rollback", async () =>
            {
                return await RunLiveMutationE2EAsync(session, ct).ConfigureAwait(false);
            }).ConfigureAwait(false));
        }

        int passed = results.Count(r => r.Passed);
        return new SelfTestOutput(
            AllPassed: passed == results.Count,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: results.Count - passed,
            Cases: results);
    }

    private async Task<(bool Passed, string Details)> RunLiveMutationE2EAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        const int testPort1 = 59421;
        const int testPort2 = 59422;
        const int testPort3 = 59423;

        // Capture initial state & user.rules/user6.rules so finally ALWAYS restores cleanly.
        ModuleResult<FirewallStatusInfo> initialStatusRes = await _firewallService.GetStatusAsync(session, ct).ConfigureAwait(false);
        if (!initialStatusRes.Succeeded || initialStatusRes.Value is null)
        {
            return (false, $"Failed to read initial UFW status: {initialStatusRes.ErrorMessage}");
        }

        bool wasActive = initialStatusRes.Value.State == FirewallActiveState.Active;
        string? initialRules = await FirewallSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, "/etc/ufw/user.rules", session, true, ct).ConfigureAwait(false);
        string? initialRules6 = await FirewallSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, "/etc/ufw/user6.rules", session, true, ct).ConfigureAwait(false);

        try
        {
            // 1. Add test rule 59421/tcp with Russian UTF-8 comment
            ModuleResult add1 = await _firewallService.AddRuleAsync(
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Allow,
                    FirewallDirection.Incoming,
                    testPort1.ToString(CultureInfo.InvariantCulture),
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Tcp,
                    Comment: "Тест UTools"),
                session,
                ct).ConfigureAwait(false);

            if (!add1.Succeeded)
            {
                return (false, $"AddRuleAsync({testPort1}) failed: {add1.ErrorCode} {add1.ErrorMessage}");
            }

            // 2. Add test rule 59422/tcp
            ModuleResult add2 = await _firewallService.AddRuleAsync(
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Allow,
                    FirewallDirection.Incoming,
                    testPort2.ToString(CultureInfo.InvariantCulture),
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Tcp,
                    Comment: "Тест порядок"),
                session,
                ct).ConfigureAwait(false);

            if (!add2.Succeeded)
            {
                return (false, $"AddRuleAsync({testPort2}) failed: {add2.ErrorCode} {add2.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<FirewallRuleInfo>> rulesRes = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!rulesRes.Succeeded || rulesRes.Value is null)
            {
                return (false, $"GetRulesAsync failed: {rulesRes.ErrorMessage}");
            }

            List<FirewallRuleInfo> p1Rules = rulesRes.Value.Where(r => r.PortOrApp == testPort1.ToString(CultureInfo.InvariantCulture)).ToList();
            List<FirewallRuleInfo> p2Rules = rulesRes.Value.Where(r => r.PortOrApp == testPort2.ToString(CultureInfo.InvariantCulture)).ToList();
            if (p1Rules.Count == 0 || p2Rules.Count == 0 || p1Rules[0].Comment != "Тест UTools")
            {
                return (false, $"Added test rules or UTF-8 comment not found (p1={p1Rules.Count}, p2={p2Rules.Count}, comment='{p1Rules.FirstOrDefault()?.Comment}').");
            }

            // 3. Move IPv4 rule for 59422 up by 1 position
            FirewallRuleInfo? p2Ipv4 = p2Rules.FirstOrDefault(r => !r.IsIpv6);
            FirewallRuleInfo? p1Ipv4 = p1Rules.FirstOrDefault(r => !r.IsIpv6);
            if (p2Ipv4 is not null && p1Ipv4 is not null && p2Ipv4.Index == p1Ipv4.Index + 1)
            {
                ModuleResult moveRes = await _firewallService.MoveRuleAsync(p2Ipv4.Index, moveUp: true, session, ct).ConfigureAwait(false);
                if (!moveRes.Succeeded)
                {
                    return (false, $"MoveRuleAsync failed: {moveRes.ErrorCode} {moveRes.ErrorMessage}");
                }

                ModuleResult<IReadOnlyList<FirewallRuleInfo>> afterMoveRes = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
                if (!afterMoveRes.Succeeded || afterMoveRes.Value is null)
                {
                    return (false, $"GetRulesAsync after move failed: {afterMoveRes.ErrorMessage}");
                }

                int newP2Idx = afterMoveRes.Value.First(r => !r.IsIpv6 && r.PortOrApp == testPort2.ToString(CultureInfo.InvariantCulture)).Index;
                int newP1Idx = afterMoveRes.Value.First(r => !r.IsIpv6 && r.PortOrApp == testPort1.ToString(CultureInfo.InvariantCulture)).Index;
                if (newP2Idx >= newP1Idx)
                {
                    return (false, $"MoveRuleAsync did not reorder rules: p2={newP2Idx}, p1={newP1Idx}.");
                }
            }

            // 4. Delete all test rules (both IPv4 & IPv6) in a single descending call
            ModuleResult<IReadOnlyList<FirewallRuleInfo>> preDelRes = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!preDelRes.Succeeded || preDelRes.Value is null)
            {
                return (false, $"GetRulesAsync before delete failed: {preDelRes.ErrorMessage}");
            }

            List<int> toDelete = preDelRes.Value
                .Where(r => r.PortOrApp == testPort1.ToString(CultureInfo.InvariantCulture) ||
                            r.PortOrApp == testPort2.ToString(CultureInfo.InvariantCulture))
                .Select(r => r.Index)
                .ToList();

            ModuleResult delRes = await _firewallService.DeleteRulesByIndicesAsync(toDelete, allowCriticalDeletion: false, session, ct).ConfigureAwait(false);
            if (!delRes.Succeeded)
            {
                return (false, $"DeleteRulesByIndicesAsync failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
            }

            // 5. Real IFirewallChangeCoordinator.ApplyProtectedAsync with 2s auto-rollback on temporary rule 59423/tcp
            ModuleResult<PendingFirewallChangeInfo> protRes = await _changeCoordinator.ApplyProtectedAsync(
                $"E2E Rollback {testPort3}",
                (s, token) => _firewallService.AddRuleAsync(
                    new FirewallRuleCreateRequest(
                        FirewallRuleAction.Allow,
                        FirewallDirection.Incoming,
                        testPort3.ToString(CultureInfo.InvariantCulture),
                        IsAppProfile: false,
                        Protocol: FirewallProtocol.Tcp,
                        Comment: "TempRollback"),
                    s,
                    token),
                session,
                TimeSpan.FromSeconds(2),
                ct).ConfigureAwait(false);

            if (!protRes.Succeeded)
            {
                return (false, $"ApplyProtectedAsync failed: {protRes.ErrorCode} {protRes.ErrorMessage}");
            }

            DateTime rbDeadline = DateTime.UtcNow.AddSeconds(15);
            while (DateTime.UtcNow < rbDeadline && _changeCoordinator.HasPendingChange)
            {
                await Task.Delay(150, ct).ConfigureAwait(false);
            }

            if (_changeCoordinator.HasPendingChange ||
                _changeCoordinator.CurrentChange?.Status != FirewallPendingChangeStatus.RolledBack)
            {
                return (false, $"Real snapshot auto-rollback failed: status={_changeCoordinator.CurrentChange?.Status}, err={_changeCoordinator.CurrentChange?.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<FirewallRuleInfo>> postRollbackRules = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!postRollbackRules.Succeeded || postRollbackRules.Value is null ||
                postRollbackRules.Value.Any(r => r.PortOrApp == testPort3.ToString(CultureInfo.InvariantCulture)))
            {
                return (false, $"Rule for {testPort3} still present after auto-rollback!");
            }

            // 6. Test IPv4-only and IPv6-only rule creation & GetWorkspaceSnapshotAsync
            const int testPortV4 = 59424;
            const int testPortV6 = 59425;

            ModuleResult addV4 = await _firewallService.AddRuleAsync(
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Allow,
                    FirewallDirection.Incoming,
                    testPortV4.ToString(CultureInfo.InvariantCulture),
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Tcp,
                    Comment: "OnlyV4",
                    AddressFamily: FirewallAddressFamily.Ipv4Only),
                session,
                ct).ConfigureAwait(false);
            if (!addV4.Succeeded)
            {
                return (false, $"AddRuleAsync(Ipv4Only) failed: {addV4.ErrorMessage}");
            }

            ModuleResult addV6 = await _firewallService.AddRuleAsync(
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Allow,
                    FirewallDirection.Incoming,
                    testPortV6.ToString(CultureInfo.InvariantCulture),
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Tcp,
                    Comment: "OnlyV6",
                    AddressFamily: FirewallAddressFamily.Ipv6Only),
                session,
                ct).ConfigureAwait(false);
            if (!addV6.Succeeded)
            {
                return (false, $"AddRuleAsync(Ipv6Only) failed: {addV6.ErrorMessage}");
            }

            ModuleResult<FirewallWorkspaceSnapshot> snapRes = await _firewallService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
            if (!snapRes.Succeeded || snapRes.Value is null)
            {
                return (false, $"GetWorkspaceSnapshotAsync failed: {snapRes.ErrorMessage}");
            }

            List<FirewallRuleInfo> v4Matches = snapRes.Value.Rules.Where(r => r.PortOrApp == testPortV4.ToString(CultureInfo.InvariantCulture)).ToList();
            List<FirewallRuleInfo> v6Matches = snapRes.Value.Rules.Where(r => r.PortOrApp == testPortV6.ToString(CultureInfo.InvariantCulture)).ToList();
            if (v4Matches.Count != 1 || v4Matches[0].IsIpv6)
            {
                return (false, $"Expected strictly 1 IPv4 rule for {testPortV4}, got {v4Matches.Count} (IsIpv6={v4Matches.FirstOrDefault()?.IsIpv6}).");
            }

            if (v6Matches.Count != 1 || !v6Matches[0].IsIpv6)
            {
                return (false, $"Expected strictly 1 IPv6 rule for {testPortV6}, got {v6Matches.Count} (IsIpv6={v6Matches.FirstOrDefault()?.IsIpv6}).");
            }

            // 7. Test ReplaceRulesAsync (invalid edit must preserve rule; valid edit updates it in place)
            ModuleResult invalidReplace = await _firewallService.ReplaceRulesAsync(
                [v4Matches[0].Index],
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Limit,
                    FirewallDirection.Incoming,
                    testPortV4.ToString(CultureInfo.InvariantCulture),
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Tcp,
                    SourceAddress: "192.0.2.1",
                    Comment: "ShouldFail",
                    AddressFamily: FirewallAddressFamily.Ipv6Only),
                allowCriticalModification: false,
                session,
                ct).ConfigureAwait(false);
            if (invalidReplace.Succeeded)
            {
                return (false, "ReplaceRulesAsync unexpectedly succeeded for incompatible IPv4 address with Ipv6Only.");
            }

            ModuleResult<IReadOnlyList<FirewallRuleInfo>> afterInvalidReplace = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!afterInvalidReplace.Succeeded || afterInvalidReplace.Value is null ||
                !afterInvalidReplace.Value.Any(r => r.PortOrApp == testPortV4.ToString(CultureInfo.InvariantCulture) && r.Comment == "OnlyV4"))
            {
                return (false, $"Rule for {testPortV4} was lost or altered after rejected ReplaceRulesAsync!");
            }

            ModuleResult validReplace = await _firewallService.ReplaceRulesAsync(
                [v4Matches[0].Index],
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Limit,
                    FirewallDirection.Incoming,
                    testPortV4.ToString(CultureInfo.InvariantCulture),
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Tcp,
                    Comment: "EditedV4",
                    AddressFamily: FirewallAddressFamily.Ipv4Only),
                allowCriticalModification: false,
                session,
                ct).ConfigureAwait(false);
            if (!validReplace.Succeeded)
            {
                return (false, $"ReplaceRulesAsync(valid) failed: {validReplace.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<FirewallRuleInfo>> afterValidReplace = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!afterValidReplace.Succeeded || afterValidReplace.Value is null)
            {
                return (false, $"GetRulesAsync after ReplaceRulesAsync failed: {afterValidReplace.ErrorMessage}");
            }

            List<FirewallRuleInfo> editedV4Matches = afterValidReplace.Value
                .Where(r => r.PortOrApp == testPortV4.ToString(CultureInfo.InvariantCulture)).ToList();
            List<FirewallRuleInfo> remainingV6Matches = afterValidReplace.Value
                .Where(r => r.PortOrApp == testPortV6.ToString(CultureInfo.InvariantCulture)).ToList();
            if (editedV4Matches.Count != 1 || editedV4Matches[0].IsIpv6 ||
                editedV4Matches[0].Action != FirewallRuleAction.Limit ||
                editedV4Matches[0].Comment != "EditedV4")
            {
                return (false, $"Edited rule for {testPortV4} mismatch: count={editedV4Matches.Count}, first={editedV4Matches.FirstOrDefault()}.");
            }

            if (remainingV6Matches.Count != 1 || !remainingV6Matches[0].IsIpv6)
            {
                return (false, $"IPv6 rule for {testPortV6} mismatch after editing {testPortV4}: count={remainingV6Matches.Count}.");
            }

            ModuleResult cleanupV4V6 = await _firewallService.DeleteRulesByIndicesAsync(
                [editedV4Matches[0].Index, remainingV6Matches[0].Index],
                allowCriticalDeletion: false,
                session,
                ct).ConfigureAwait(false);
            if (!cleanupV4V6.Succeeded)
            {
                return (false, $"Failed to delete IPv4/IPv6 test rules: {cleanupV4V6.ErrorMessage}");
            }

            // 8. Test port range with FirewallProtocol.Any creates both TCP and UDP rules (append & insert)
            const string testRange = "59430:59435";
            ModuleResult addRangeAny = await _firewallService.AddRuleAsync(
                new FirewallRuleCreateRequest(
                    FirewallRuleAction.Allow,
                    FirewallDirection.Incoming,
                    testRange,
                    IsAppProfile: false,
                    Protocol: FirewallProtocol.Any,
                    Comment: "RangeTcpUdp",
                    InsertPosition: 1),
                session,
                ct).ConfigureAwait(false);
            if (!addRangeAny.Succeeded)
            {
                return (false, $"AddRuleAsync(range {testRange} Any) failed: {addRangeAny.ErrorCode} {addRangeAny.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<FirewallRuleInfo>> rangeRulesRes = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!rangeRulesRes.Succeeded || rangeRulesRes.Value is null)
            {
                return (false, $"GetRulesAsync after range add failed: {rangeRulesRes.ErrorMessage}");
            }

            List<FirewallRuleInfo> rangeMatches = rangeRulesRes.Value
                .Where(r => r.PortOrApp == testRange)
                .ToList();
            bool hasRangeTcpV4 = rangeMatches.Any(r => !r.IsIpv6 && r.Protocol == FirewallProtocol.Tcp);
            bool hasRangeUdpV4 = rangeMatches.Any(r => !r.IsIpv6 && r.Protocol == FirewallProtocol.Udp);
            if (!hasRangeTcpV4 || !hasRangeUdpV4)
            {
                return (false, $"Expected both TCP and UDP IPv4 rules for range {testRange}, found: [{string.Join(", ", rangeMatches.Select(r => $"{r.Index}:{r.ToDisplay}(v6={r.IsIpv6})"))}].");
            }

            FirewallRuleInfo rangeTcpV4 = rangeMatches.First(r => !r.IsIpv6 && r.Protocol == FirewallProtocol.Tcp);
            FirewallRuleInfo rangeUdpV4 = rangeMatches.First(r => !r.IsIpv6 && r.Protocol == FirewallProtocol.Udp);
            if (rangeTcpV4.Index != 1 || rangeUdpV4.Index != 2)
            {
                return (false, $"Expected inserted range rules at positions 1 (TCP) and 2 (UDP), got TCP=#{rangeTcpV4.Index}, UDP=#{rangeUdpV4.Index}.");
            }

            ModuleResult cleanupRange = await _firewallService.DeleteRulesByIndicesAsync(
                rangeMatches.Select(r => r.Index).ToList(),
                allowCriticalDeletion: false,
                session,
                ct).ConfigureAwait(false);
            if (!cleanupRange.Succeeded)
            {
                return (false, $"Failed to delete range test rules: {cleanupRange.ErrorMessage}");
            }

            return (true, "Live add with UTF-8 comment, move, multi-index descending delete, 2s real snapshot auto-rollback, IPv4/IPv6-only rules, ReplaceRulesAsync, and TCP+UDP port range passed.");
        }
        finally
        {
            if (initialRules is not null)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest("/etc/ufw/user.rules", initialRules, "0640", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }

            if (initialRules6 is not null)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest("/etc/ufw/user6.rules", initialRules6, "0640", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }

            await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                wasActive ? ["--force", "enable"] : ["--force", "disable"],
                session,
                CancellationToken.None,
                TimeSpan.FromSeconds(20)).ConfigureAwait(false);

            if (wasActive)
            {
                await _firewallService.ReloadAsync(session, CancellationToken.None).ConfigureAwait(false);
            }
        }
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
