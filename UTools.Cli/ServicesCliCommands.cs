using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Services;

namespace UTools.Cli;

internal static class ServicesCliCommands
{
    public static async Task<int> HandleServicesAsync(
        string[] subArgs,
        IServiceManagementService serviceManager,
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
            return subArgs.Length == 0 ? 1 : 0;
        }

        string action = subArgs[0].ToLowerInvariant();
        string[] args = subArgs[1..];

        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;
        bool includeTemplates = false;
        bool sampleCpu = false;
        bool allBoots = false;
        bool confirmCritical = false;
        bool restartAfter = false;
        int lines = 100;
        ServiceLogPriority priority = ServiceLogPriority.All;
        string? search = null;
        var positional = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--json": json = true; break;
                case "--all-templates": includeTemplates = true; break;
                case "--sample-cpu": sampleCpu = true; break;
                case "--all-boots": allBoots = true; break;
                case "--confirm-critical": confirmCritical = true; break;
                case "--restart": restartAfter = true; break;
                case "--user": if (!TryNext(args, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested); break;
                case "--pass-env": if (!TryNext(args, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested); break;
                case "--pass-stdin": passStdin = true; break;
                case "--search": if (!TryNext(args, ref i, out search)) return writeUsageError("Missing value for --search.", jsonRequested); break;
                case "--lines":
                    if (!TryNext(args, ref i, out string? linesStr) || !int.TryParse(linesStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out lines))
                        return writeUsageError("Invalid integer for --lines.", jsonRequested);
                    break;
                case "--priority":
                    if (!TryNext(args, ref i, out string? priStr) || !TryParsePriority(priStr, out priority))
                        return writeUsageError("Invalid value for --priority (all|info|warning|error).", jsonRequested);
                    break;
                case "-h":
                case "--help":
                    printUsage();
                    return 0;
                default:
                    if (arg.StartsWith('-'))
                    {
                        return writeUsageError($"Unknown option '{arg}' for services {action}.", jsonRequested);
                    }
                    positional.Add(arg);
                    break;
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
                case "list":
                {
                    if (sampleCpu)
                    {
                        _ = await serviceManager.GetWorkspaceSnapshotAsync(session, includeTemplates).ConfigureAwait(false);
                        await Task.Delay(250).ConfigureAwait(false);
                    }

                    ModuleResult<ServicesWorkspaceSnapshotDto> res =
                        await serviceManager.GetWorkspaceSnapshotAsync(session, includeTemplates).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list services.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        ServicesWorkspaceSnapshotDto s = res.Value;
                        Console.WriteLine($"Systemd: {s.HasSystemd} | Total: {s.TotalCount} | Active: {s.ActiveCount} | Failed: {s.FailedCount} | Timers: {s.TimerCount} | UTools: {s.ManagedCustomCount}");
                        foreach (ServiceSummaryDto svc in s.Services)
                        {
                            string mem = svc.MemoryCurrentBytes.HasValue ? $"{svc.MemoryCurrentBytes.Value / (1024.0 * 1024.0):0.0} MiB" : "-";
                            Console.WriteLine($"  {svc.UnitName,-40} {svc.ActiveState,-10} {svc.UnitFileState,-10} CPU={svc.CpuUsagePercent:0.0}% MEM={mem} PROCS={svc.ProcessCount?.ToString(CultureInfo.InvariantCulture) ?? "-"}");
                        }
                    }

                    return 0;
                }

                case "details":
                {
                    if (positional.Count < 1) return writeUsageError("Usage: utools-cli services details <unit> [--json]", json);
                    ModuleResult<ServiceDetailsDto> res = await serviceManager.GetServiceDetailsAsync(positional[0], session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read service details.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        ServiceDetailsDto d = res.Value;
                        Console.WriteLine($"{d.Summary.UnitName} | {d.Summary.ActiveState}/{d.Summary.SubState} | {d.Summary.UnitFileState} | MainPID={d.Summary.MainPid?.ToString(CultureInfo.InvariantCulture) ?? "-"}");
                        Console.WriteLine($"CPU: {d.Telemetry.CpuUsagePercent:0.0}% (total={d.Telemetry.CpuTotalSeconds?.ToString("0.0", CultureInfo.InvariantCulture) ?? "-"}s) | MEM: {d.Telemetry.MemoryCurrentBytes / (1024.0 * 1024.0):0.0} MiB | Procs: {d.Telemetry.ProcessCount} (Threads/Tasks: {d.Telemetry.TasksCurrent?.ToString(CultureInfo.InvariantCulture) ?? "-"})");
                        Console.WriteLine($"Processes ({d.Processes.Count}):");
                        foreach (ServiceProcessDto p in d.Processes)
                        {
                            string indent = new string(' ', p.Depth * 2);
                            string ports = p.ListeningEndpoints.Count > 0 ? $" [{string.Join(", ", p.ListeningEndpoints)}]" : string.Empty;
                            Console.WriteLine($"  {indent}PID={p.Pid}{(p.IsMainPid ? "*" : "")} {p.Name} ({p.User}) CPU={p.CpuUsagePercent:0.0}% RSS={p.RssBytes / (1024.0 * 1024.0):0.0} MiB{ports}");
                        }
                    }

                    return 0;
                }

                case "logs":
                {
                    if (positional.Count < 1) return writeUsageError("Usage: utools-cli services logs <unit> [--lines N] [--priority all|info|warning|error] [--all-boots] [--search TEXT] [--json]", json);
                    ModuleResult<ServiceLogsDto> res = await serviceManager.GetServiceLogsAsync(
                        new ServiceLogQueryRequest(positional[0], lines, !allBoots, priority, search),
                        session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read service logs.", json);
                    }

                    if (json) CliJson.Write(res.Value);
                    else Console.WriteLine(res.Value.RawText);
                    return 0;
                }

                case "timers":
                {
                    ModuleResult<IReadOnlyList<TimerSummaryDto>> res = await serviceManager.GetTimersAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list timers.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        foreach (TimerSummaryDto t in res.Value)
                        {
                            Console.WriteLine($"  {t.TimerUnitName,-40} -> {t.TargetServiceUnit,-36} {t.ActiveState,-10} {t.ScheduleExpression} ({t.OriginKind})");
                        }
                    }

                    return 0;
                }

                case "boot":
                {
                    ModuleResult<BootAnalysisDto> res = await serviceManager.GetBootAnalysisAsync(session, includeCriticalChain: true).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to analyze boot.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        BootAnalysisDto b = res.Value;
                        Console.WriteLine($"Finished: {b.IsBootFinished} | {b.SummaryLine}");
                        foreach (BootBlameEntryDto e in b.BlameEntries.Take(15))
                        {
                            Console.WriteLine($"  {e.DurationSeconds,7:0.000}s  {e.UnitName}");
                        }
                    }

                    return 0;
                }

                case "control":
                {
                    if (positional.Count < 2 || !TryParseControlAction(positional[1], out ServiceControlAction ctrlAction))
                    {
                        return writeUsageError("Usage: utools-cli services control <unit> <start|stop|restart|reload|enable|enable-now|disable|disable-now|mask|unmask|reset-failed|daemon-reload> [--confirm-critical] [--json]", json);
                    }

                    ModuleResult res = await serviceManager.ControlServiceAsync(
                        new ServiceControlRequest(positional[0], ctrlAction, confirmCritical),
                        session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to control service.", json);
                    }

                    if (json) CliJson.Write(new { ok = true, unit = positional[0], action = ctrlAction });
                    else Console.WriteLine($"OK: {ctrlAction} {positional[0]}");
                    return 0;
                }

                case "override-get":
                {
                    if (positional.Count < 1) return writeUsageError("Usage: utools-cli services override-get <unit> [--json]", json);
                    ModuleResult<ServiceOverrideConfigDto> res = await serviceManager.GetServiceOverrideAsync(positional[0], session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read service override.", json);
                    }

                    if (json) CliJson.Write(res.Value);
                    else Console.WriteLine($"Exists={res.Value.Exists}, Restart={res.Value.RestartPolicy}, RestartSec={res.Value.RestartSec}, MemMB={res.Value.MemoryMaxMegabytes}, CpuPct={res.Value.CpuQuotaPercent}");
                    return 0;
                }

                case "override-clear":
                {
                    if (positional.Count < 1) return writeUsageError("Usage: utools-cli services override-clear <unit> [--restart] [--json]", json);
                    ModuleResult res = await serviceManager.RemoveServiceOverrideAsync(positional[0], restartAfter, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to clear service override.", json);
                    }

                    if (json) CliJson.Write(new { ok = true, unit = positional[0] });
                    else Console.WriteLine($"OK: cleared override for {positional[0]}");
                    return 0;
                }

                case "delete-custom":
                {
                    if (positional.Count < 1) return writeUsageError("Usage: utools-cli services delete-custom <unit> [--json]", json);
                    ModuleResult res = await serviceManager.DeleteCustomServiceAsync(positional[0], session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to delete custom service.", json);
                    }

                    if (json) CliJson.Write(new { ok = true, unit = positional[0] });
                    else Console.WriteLine($"OK: deleted custom service {positional[0]}");
                    return 0;
                }

                default:
                    return writeUsageError($"Unknown services subcommand '{action}'.", json);
            }
        }
    }

    public static async Task<int> HandleSelfTestServicesAsync(
        string[] subArgs,
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        ILinuxAuthService authService,
        IServiceManagementService serviceManager,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError)
    {
        bool json = false;
        string? user = null;
        string? passEnv = null;
        bool passStdin = false;

        for (int i = 0; i < subArgs.Length; i++)
        {
            string arg = subArgs[i];
            switch (arg)
            {
                case "--json": json = true; break;
                case "--user": if (!TryNext(subArgs, ref i, out user)) return writeUsageError("Missing value for --user.", json); break;
                case "--pass-env": if (!TryNext(subArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", json); break;
                case "--pass-stdin": passStdin = true; break;
                default: return writeUsageError($"Unknown option '{arg}' for self-test-services.", json);
            }
        }

        (UserExecutionSession? session, string? err, _) = await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(err ?? "Failed to establish session.", json);
        }

        using (session)
        {
            var runner = new SelfTestServicesRunner(commandRunner, fileAccessor, serviceManager);
            SelfTestOutput result = await runner.RunAsync(session).ConfigureAwait(false);
            if (json)
            {
                CliJson.Write(result);
            }
            else
            {
                foreach (SelfTestCaseOutput c in result.Cases)
                {
                    Console.WriteLine($"[{(c.Passed ? "PASS" : "FAIL")}] #{c.Id} {c.Name} ({c.DurationMs:0.0} ms): {c.Details}");
                }

                Console.WriteLine($"Summary: {result.PassedCases}/{result.TotalCases} passed.");
            }

            return result.AllPassed ? 0 : 1;
        }
    }

    private static bool TryParsePriority(string? raw, out ServiceLogPriority priority)
    {
        priority = ServiceLogPriority.All;
        switch (raw?.Trim().ToLowerInvariant())
        {
            case "all": priority = ServiceLogPriority.All; return true;
            case "info": priority = ServiceLogPriority.Info; return true;
            case "warning": priority = ServiceLogPriority.Warning; return true;
            case "error": priority = ServiceLogPriority.Error; return true;
            default: return false;
        }
    }

    private static bool TryParseControlAction(string? raw, out ServiceControlAction action)
    {
        action = ServiceControlAction.Start;
        switch (raw?.Trim().ToLowerInvariant())
        {
            case "start": action = ServiceControlAction.Start; return true;
            case "stop": action = ServiceControlAction.Stop; return true;
            case "restart": action = ServiceControlAction.Restart; return true;
            case "reload": action = ServiceControlAction.Reload; return true;
            case "enable": action = ServiceControlAction.Enable; return true;
            case "enable-now": action = ServiceControlAction.EnableNow; return true;
            case "disable": action = ServiceControlAction.Disable; return true;
            case "disable-now": action = ServiceControlAction.DisableNow; return true;
            case "mask": action = ServiceControlAction.Mask; return true;
            case "unmask": action = ServiceControlAction.Unmask; return true;
            case "reset-failed": action = ServiceControlAction.ResetFailed; return true;
            case "daemon-reload": action = ServiceControlAction.DaemonReload; return true;
            default: return false;
        }
    }

    private static bool TryNext(string[] args, ref int index, out string? value)
    {
        if (index + 1 >= args.Length)
        {
            value = null;
            return false;
        }

        index++;
        value = args[index];
        return true;
    }
}
