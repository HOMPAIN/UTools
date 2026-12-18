using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Firewall;

namespace UTools.Cli;

internal static class FirewallCliCommands
{
    public static async Task<int> HandleFirewallAsync(
        string[] subArgs,
        IFirewallManagementService firewallService,
        ILinuxAuthService authService,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError,
        Func<ModuleErrorCode, string, bool, int> writeModuleFailure,
        Action printUsage)
    {
        bool jsonRequested = subArgs.Contains("--json");
        if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
        {
            printUsage();
            return subArgs.Length == 0 ? 2 : 0;
        }

        string action = subArgs[0];
        string[] actionArgs = subArgs[1..];

        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;

        string? ruleActionStr = null;
        string? portOrApp = null;
        bool isApp = false;
        string? protoStr = null;
        string? dirStr = null;
        string? src = null;
        string? iface = null;
        string? comment = null;
        int? insertPos = null;
        int? deleteIndex = null;
        bool allowCritical = false;
        bool autoAllow = false;
        bool ipv4Only = false;
        bool ipv6Only = false;
        int logLimit = 50;

        for (int i = 0; i < actionArgs.Length; i++)
        {
            string arg = actionArgs[i];
            switch (arg)
            {
                case "--json":
                    json = true;
                    break;
                case "--user":
                    if (!TryNext(actionArgs, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested);
                    break;
                case "--pass-env":
                    if (!TryNext(actionArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested);
                    break;
                case "--pass-stdin":
                    passStdin = true;
                    break;
                case "--action":
                    if (!TryNext(actionArgs, ref i, out ruleActionStr)) return writeUsageError("Missing value for --action.", jsonRequested);
                    break;
                case "--port":
                    if (!TryNext(actionArgs, ref i, out portOrApp)) return writeUsageError("Missing value for --port.", jsonRequested);
                    break;
                case "--app":
                    if (!TryNext(actionArgs, ref i, out portOrApp)) return writeUsageError("Missing value for --app.", jsonRequested);
                    isApp = true;
                    break;
                case "--proto":
                    if (!TryNext(actionArgs, ref i, out protoStr)) return writeUsageError("Missing value for --proto.", jsonRequested);
                    break;
                case "--dir":
                    if (!TryNext(actionArgs, ref i, out dirStr)) return writeUsageError("Missing value for --dir.", jsonRequested);
                    break;
                case "--from":
                    if (!TryNext(actionArgs, ref i, out src)) return writeUsageError("Missing value for --from.", jsonRequested);
                    break;
                case "--iface":
                    if (!TryNext(actionArgs, ref i, out iface)) return writeUsageError("Missing value for --iface.", jsonRequested);
                    break;
                case "--comment":
                    if (!TryNext(actionArgs, ref i, out comment)) return writeUsageError("Missing value for --comment.", jsonRequested);
                    break;
                case "--insert":
                    if (!TryNext(actionArgs, ref i, out string? insStr) ||
                        !int.TryParse(insStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedIns))
                    {
                        return writeUsageError("Invalid value for --insert.", jsonRequested);
                    }
                    insertPos = parsedIns;
                    break;
                case "--index":
                    if (!TryNext(actionArgs, ref i, out string? idxStr) ||
                        !int.TryParse(idxStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedIdx))
                    {
                        return writeUsageError("Invalid value for --index.", jsonRequested);
                    }
                    deleteIndex = parsedIdx;
                    break;
                case "--limit":
                    if (!TryNext(actionArgs, ref i, out string? limStr) ||
                        !int.TryParse(limStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out logLimit))
                    {
                        return writeUsageError("Invalid value for --limit.", jsonRequested);
                    }
                    break;
                case "--allow-critical":
                    allowCritical = true;
                    break;
                case "--auto-allow":
                    autoAllow = true;
                    break;
                case "--ipv4":
                    ipv4Only = true;
                    break;
                case "--ipv6":
                    ipv6Only = true;
                    break;
                case "-h":
                case "--help":
                    printUsage();
                    return 0;
                default:
                    return writeUsageError($"Unknown option '{arg}' for firewall {action}.", jsonRequested);
            }
        }

        (UserExecutionSession? session, string? sessionErr, _) =
            await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(sessionErr ?? "Failed to establish session.", json);
        }

        using (session)
        {
            switch (action)
            {
                case "status":
                {
                    ModuleResult<FirewallStatusInfo> res = await firewallService.GetStatusAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to get firewall status.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        FirewallStatusInfo s = res.Value;
                        Console.WriteLine($"Installed={s.IsInstalled} ({s.PackageVersion ?? "-"}) | State={s.State} | Boot={s.IsServiceEnabledOnBoot} | In={s.DefaultIncoming} Out={s.DefaultOutgoing} | IPv6={s.Ipv6Enabled} | Rules={s.TotalRuleCount} | SafeToEnable={s.SessionProtection.IsSafeToEnable}");
                    }
                    return 0;
                }

                case "rules":
                {
                    ModuleResult<IReadOnlyList<FirewallRuleInfo>> res = await firewallService.GetRulesAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list firewall rules.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        foreach (FirewallRuleInfo r in res.Value)
                        {
                            string crit = r.IsSessionCritical ? $" [CRITICAL:{r.SessionCriticalLabel}]" : string.Empty;
                            string cmt = r.Comment is null ? string.Empty : $" # {r.Comment}";
                            Console.WriteLine($"[{r.Index}] {r.ToDisplay} | {r.Action} {r.Direction} | From={r.FromDisplay}{crit}{cmt}");
                        }
                    }
                    return 0;
                }

                case "ports":
                {
                    ModuleResult<IReadOnlyList<FirewallListeningPortInfo>> res = await firewallService.GetListeningPortsAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to inspect listening ports.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        foreach (FirewallListeningPortInfo p in res.Value)
                        {
                            Console.WriteLine($"{p.Protocol}/{p.Port} | {p.ProcessName ?? "-"} (pid={p.Pid?.ToString(CultureInfo.InvariantCulture) ?? "-"}) | {p.BindScope} | {p.FirewallState}");
                        }
                    }
                    return 0;
                }

                case "apps":
                {
                    ModuleResult<IReadOnlyList<FirewallAppProfileInfo>> res = await firewallService.GetAppProfilesAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read app profiles.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        foreach (FirewallAppProfileInfo a in res.Value)
                        {
                            Console.WriteLine($"{a.Name} | ports={a.RawPorts} | {a.RuleState}");
                        }
                    }
                    return 0;
                }

                case "logs":
                {
                    ModuleResult<FirewallLogReportInfo> res = await firewallService.GetLogsAsync(logLimit, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read firewall logs.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        Console.WriteLine($"Level={res.Value.CurrentLevel} | Source={res.Value.LogSource} | Entries={res.Value.Entries.Count}");
                        foreach (FirewallLogEntryInfo e in res.Value.Entries.Take(20))
                        {
                            Console.WriteLine($"{e.RawTimestamp} | {e.EventKind} | {e.SourceIp} -> {e.DestinationIp}:{e.DestinationPort} ({e.Protocol})");
                        }
                    }
                    return 0;
                }

                case "add-rule":
                {
                    if (ipv4Only && ipv6Only)
                    {
                        return writeUsageError("Cannot combine --ipv4 and --ipv6.", json);
                    }

                    FirewallAddressFamily parsedFamily = ipv4Only
                        ? FirewallAddressFamily.Ipv4Only
                        : ipv6Only
                            ? FirewallAddressFamily.Ipv6Only
                            : FirewallAddressFamily.Any;

                    FirewallRuleAction parsedAction = (ruleActionStr?.ToLowerInvariant()) switch
                    {
                        null or "allow" => FirewallRuleAction.Allow,
                        "deny" => FirewallRuleAction.Deny,
                        "reject" => FirewallRuleAction.Reject,
                        "limit" => FirewallRuleAction.Limit,
                        _ => FirewallRuleAction.Allow
                    };
                    FirewallProtocol parsedProto = (protoStr?.ToLowerInvariant()) switch
                    {
                        "tcp" => FirewallProtocol.Tcp,
                        "udp" => FirewallProtocol.Udp,
                        _ => FirewallProtocol.Any
                    };
                    FirewallDirection parsedDir = (dirStr?.ToLowerInvariant()) switch
                    {
                        "out" or "outgoing" => FirewallDirection.Outgoing,
                        _ => FirewallDirection.Incoming
                    };

                    var req = new FirewallRuleCreateRequest(
                        Action: parsedAction,
                        Direction: parsedDir,
                        PortOrApp: portOrApp,
                        IsAppProfile: isApp,
                        Protocol: parsedProto,
                        SourceAddress: src,
                        InterfaceName: iface,
                        Comment: comment,
                        InsertPosition: insertPos,
                        AddressFamily: parsedFamily);

                    ModuleResult res = await firewallService.AddRuleAsync(req, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to add rule.", json);
                    }

                    if (json) CliJson.Write(new { ok = true });
                    else Console.WriteLine("Rule added.");
                    return 0;
                }

                case "delete-rule":
                {
                    if (!deleteIndex.HasValue)
                    {
                        return writeUsageError("--index <N> is required for firewall delete-rule.", json);
                    }

                    ModuleResult res = await firewallService.DeleteRulesByIndicesAsync([deleteIndex.Value], allowCritical, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to delete rule.", json);
                    }

                    if (json) CliJson.Write(new { ok = true });
                    else Console.WriteLine($"Rule #{deleteIndex.Value} deleted.");
                    return 0;
                }

                case "enable":
                {
                    ModuleResult res = await firewallService.SetEnabledAsync(true, autoAllow, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to enable firewall.", json);
                    }

                    if (json) CliJson.Write(new { ok = true });
                    else Console.WriteLine("UFW enabled.");
                    return 0;
                }

                case "disable":
                {
                    ModuleResult res = await firewallService.SetEnabledAsync(false, false, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to disable firewall.", json);
                    }

                    if (json) CliJson.Write(new { ok = true });
                    else Console.WriteLine("UFW disabled.");
                    return 0;
                }

                case "reload":
                {
                    ModuleResult res = await firewallService.ReloadAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to reload firewall.", json);
                    }

                    if (json) CliJson.Write(new { ok = true });
                    else Console.WriteLine("UFW reloaded.");
                    return 0;
                }

                default:
                    return writeUsageError($"Unknown firewall subcommand '{action}'.", jsonRequested);
            }
        }
    }

    public static async Task<int> HandleSelfTestFirewallAsync(
        string[] subArgs,
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        ILinuxAuthService authService,
        IFirewallManagementService firewallService,
        IFirewallChangeCoordinator changeCoordinator,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError)
    {
        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;

        for (int i = 0; i < subArgs.Length; i++)
        {
            switch (subArgs[i])
            {
                case "--json":
                    json = true;
                    break;
                case "--user":
                    if (!TryNext(subArgs, ref i, out user)) return writeUsageError("Missing value for --user.", json);
                    break;
                case "--pass-env":
                    if (!TryNext(subArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", json);
                    break;
                case "--pass-stdin":
                    passStdin = true;
                    break;
                default:
                    return writeUsageError($"Unknown option '{subArgs[i]}' for self-test-firewall.", json);
            }
        }

        (UserExecutionSession? session, string? sessionErr, _) =
            await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(sessionErr ?? "Failed to establish session.", json);
        }

        using (session)
        {
            var runner = new SelfTestFirewallRunner(commandRunner, fileAccessor, firewallService, changeCoordinator);
            SelfTestOutput output = await runner.RunAsync(session).ConfigureAwait(false);

            if (json)
            {
                CliJson.Write(output);
            }
            else
            {
                foreach (SelfTestCaseOutput c in output.Cases)
                {
                    string status = c.Passed ? "PASS" : "FAIL";
                    Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
                }

                Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
            }

            return output.AllPassed ? 0 : 1;
        }
    }

    private static bool TryNext(string[] args, ref int index, out string value)
    {
        if (index + 1 >= args.Length)
        {
            value = string.Empty;
            return false;
        }

        index++;
        value = args[index];
        return true;
    }
}
