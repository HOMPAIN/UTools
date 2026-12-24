using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Logs;

namespace UTools.Cli;

internal static class LogsCliCommands
{
    public static async Task<int> HandleLogsAsync(
        string[] subArgs,
        ILogManagementService logService,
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

        string? presetStr = null;
        string? priorityStr = null;
        string? unit = null;
        string? scopeStr = null;
        string? search = null;
        int limit = 200;
        string? outputPath = null;
        string? modeStr = null;
        string? storageStr = null;
        string? levelStr = null;
        int? maxMb = null;
        int? runtimeMaxMb = null;
        int? retentionDays = null;
        bool vacuum = false;
        bool? enabled = null;
        bool clear = false;

        for (int i = 0; i < actionArgs.Length; i++)
        {
            string arg = actionArgs[i];
            switch (arg)
            {
                case "--json": json = true; break;
                case "--user": if (!TryNext(actionArgs, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested); break;
                case "--pass-env": if (!TryNext(actionArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested); break;
                case "--pass-stdin": passStdin = true; break;
                case "--preset": if (!TryNext(actionArgs, ref i, out presetStr)) return writeUsageError("Missing value for --preset.", jsonRequested); break;
                case "--priority": if (!TryNext(actionArgs, ref i, out priorityStr)) return writeUsageError("Missing value for --priority.", jsonRequested); break;
                case "--unit": if (!TryNext(actionArgs, ref i, out unit)) return writeUsageError("Missing value for --unit.", jsonRequested); break;
                case "--scope": if (!TryNext(actionArgs, ref i, out scopeStr)) return writeUsageError("Missing value for --scope.", jsonRequested); break;
                case "--search": if (!TryNext(actionArgs, ref i, out search)) return writeUsageError("Missing value for --search.", jsonRequested); break;
                case "--limit":
                    if (!TryNext(actionArgs, ref i, out string? limitStr) || !int.TryParse(limitStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int l))
                        return writeUsageError("Invalid --limit integer.", jsonRequested);
                    limit = l;
                    break;
                case "--output": if (!TryNext(actionArgs, ref i, out outputPath)) return writeUsageError("Missing value for --output.", jsonRequested); break;
                case "--mode": if (!TryNext(actionArgs, ref i, out modeStr)) return writeUsageError("Missing value for --mode.", jsonRequested); break;
                case "--storage": if (!TryNext(actionArgs, ref i, out storageStr)) return writeUsageError("Missing value for --storage.", jsonRequested); break;
                case "--level": if (!TryNext(actionArgs, ref i, out levelStr)) return writeUsageError("Missing value for --level.", jsonRequested); break;
                case "--max-mb":
                    if (!TryNext(actionArgs, ref i, out string? maxStr) || !int.TryParse(maxStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int mx))
                        return writeUsageError("Invalid --max-mb integer.", jsonRequested);
                    maxMb = mx;
                    break;
                case "--runtime-max-mb":
                    if (!TryNext(actionArgs, ref i, out string? rtStr) || !int.TryParse(rtStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int rt))
                        return writeUsageError("Invalid --runtime-max-mb integer.", jsonRequested);
                    runtimeMaxMb = rt;
                    break;
                case "--retention-days":
                    if (!TryNext(actionArgs, ref i, out string? daysStr) || !int.TryParse(daysStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int d))
                        return writeUsageError("Invalid --retention-days integer.", jsonRequested);
                    retentionDays = d;
                    break;
                case "--vacuum": vacuum = true; break;
                case "--enable": enabled = true; break;
                case "--disable": enabled = false; break;
                case "--clear": clear = true; break;
                default:
                    return writeUsageError($"Unknown option '{arg}' for logs {action}.", jsonRequested);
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
                    ModuleResult<LogsWorkspaceDto> res = await logService.GetWorkspaceAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read logs workspace.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        LogsAndDumpsSettingsDto s = res.Value.Settings;
                        Console.WriteLine($"Journal: usage={s.CurrentJournalUsageBytes}B, storage={s.StorageMode}, maxLevel={s.MaxLevelStore}, maxMb={s.SystemMaxUseMegabytes?.ToString() ?? "default"}, runtimeMaxMb={s.RuntimeMaxUseMegabytes?.ToString() ?? "default"}, retentionDays={s.MaxRetentionDays?.ToString() ?? "default"}");
                        Console.WriteLine($"Coredumps: installed={s.IsCoredumpInstalled}, enabled={s.CoredumpEnabled}, count={s.CurrentCoredumpCount}, bytes={s.CurrentCoredumpBytes}, maxMb={s.CoredumpMaxUseMegabytes?.ToString() ?? "default"}");
                        Console.WriteLine($"Units={res.Value.AvailableUnits.Count}, Boots={res.Value.Boots.Count}, RequiresSudo={res.Value.RequiresSudoForFullLogs}");
                    }
                    return 0;
                }

                case "query":
                {
                    LogQueryRequest req = BuildQueryRequest(presetStr, priorityStr, unit, scopeStr, search, limit);
                    ModuleResult<LogQueryResultDto> res = await logService.QueryLogsAsync(req, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to query logs.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        if (!string.IsNullOrWhiteSpace(res.Value.InfoNotice))
                            Console.WriteLine($"Note: {res.Value.InfoNotice}");
                        foreach (JournalLogEntryDto e in res.Value.Entries)
                        {
                            Console.WriteLine($"{e.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} [{e.Priority}] {e.SourceDisplay}: {e.Message}");
                        }
                        Console.WriteLine($"Returned={res.Value.ReturnedCount}, LimitReached={res.Value.LimitReached}");
                    }
                    return 0;
                }

                case "coredumps":
                {
                    ModuleResult<IReadOnlyList<CoredumpEntryDto>> res = await logService.GetCoredumpsAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read coredumps.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        foreach (CoredumpEntryDto d in res.Value)
                        {
                            Console.WriteLine($"{d.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} | PID={d.Pid} | {d.Signal} | {d.Executable} | State={d.CoredumpState}");
                        }
                        Console.WriteLine($"Total={res.Value.Count}");
                    }
                    return 0;
                }

                case "export":
                {
                    if (string.IsNullOrWhiteSpace(outputPath))
                        return writeUsageError("--output <path.zip> is required for logs export.", json);

                    LogExportMode mode = (modeStr ?? "list").Trim().ToLowerInvariant() switch
                    {
                        "ai-bundle" or "ai" or "bundle" => LogExportMode.AiDiagnosticBundle,
                        _ => LogExportMode.FilteredList
                    };
                    LogQueryRequest query = BuildQueryRequest(presetStr, priorityStr, unit, scopeStr, search, limit);
                    var exportReq = new LogArchiveExportRequest(mode, FilterQuery: query);

                    string? dir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
                    if (!string.IsNullOrEmpty(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }

                    await using FileStream fs = File.Create(outputPath);
                    ModuleResult<LogArchiveMetaDto> res = await logService.BuildExportArchiveAsync(exportReq, fs, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to export logs archive.", json);
                    if (json) CliJson.Write(res.Value);
                    else Console.WriteLine($"Exported {res.Value.FileName} -> {outputPath} ({res.Value.SizeBytes} bytes, {res.Value.IncludedFilesCount} files, {res.Value.TotalLogLines} log lines)");
                    return 0;
                }

                case "settings":
                {
                    if (vacuum && storageStr is null && levelStr is null && !maxMb.HasValue && !runtimeMaxMb.HasValue && !retentionDays.HasValue)
                    {
                        ModuleResult vacRes = await logService.VacuumJournalAsync(maxMb, session).ConfigureAwait(false);
                        if (!vacRes.Succeeded) return writeModuleFailure(vacRes.ErrorCode, vacRes.ErrorMessage ?? "Failed to vacuum journal.", json);
                    }
                    else
                    {
                        JournalStorageMode storage = (storageStr ?? "auto").Trim().ToLowerInvariant() switch
                        {
                            "persistent" => JournalStorageMode.Persistent,
                            "volatile" => JournalStorageMode.Volatile,
                            "none" => JournalStorageMode.None,
                            _ => JournalStorageMode.Auto
                        };
                        JournalLogLevel level = ParseLevel(levelStr, JournalLogLevel.Debug);
                        ModuleResult res = await logService.UpdateJournaldSettingsAsync(
                            new JournaldSettingsUpdateRequest(storage, level, maxMb, runtimeMaxMb, retentionDays, vacuum),
                            session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update journald settings.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Journal settings updated.");
                    return 0;
                }

                case "coredump-settings":
                {
                    if (clear && !enabled.HasValue && !maxMb.HasValue)
                    {
                        ModuleResult clr = await logService.ClearCoredumpsAsync(session).ConfigureAwait(false);
                        if (!clr.Succeeded) return writeModuleFailure(clr.ErrorCode, clr.ErrorMessage ?? "Failed to clear coredumps.", json);
                    }
                    else
                    {
                        ModuleResult res = await logService.UpdateCoredumpSettingsAsync(
                            new CoredumpSettingsUpdateRequest(enabled ?? true, maxMb),
                            session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update coredump settings.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Coredump settings updated.");
                    return 0;
                }

                default:
                    return writeUsageError($"Unknown logs subcommand '{action}'.", json);
            }
        }
    }

    public static async Task<int> HandleSelfTestLogsAsync(
        string[] subArgs,
        ILinuxCommandRunner runner,
        ILinuxFileAccessor fileAccessor,
        ILinuxAuthService authService,
        ILogManagementService logService,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError)
    {
        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;

        for (int i = 0; i < subArgs.Length; i++)
        {
            string arg = subArgs[i];
            switch (arg)
            {
                case "--json": json = true; break;
                case "--user": if (!TryNext(subArgs, ref i, out user)) return writeUsageError("Missing value for --user.", json); break;
                case "--pass-env": if (!TryNext(subArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", json); break;
                case "--pass-stdin": passStdin = true; break;
                default: return writeUsageError($"Unknown option '{arg}' for self-test-logs.", json);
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
            var tester = new SelfTestLogsRunner(runner, fileAccessor, logService);
            SelfTestOutput output = await tester.RunAsync(session).ConfigureAwait(false);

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

    private static LogQueryRequest BuildQueryRequest(
        string? presetStr,
        string? priorityStr,
        string? unit,
        string? scopeStr,
        string? search,
        int limit)
    {
        LogFilterPreset preset = (presetStr ?? "all").Trim().ToLowerInvariant() switch
        {
            "errors" or "errorsonly" or "err" => LogFilterPreset.ErrorsOnly,
            "kernel" or "hardware" or "dmesg" => LogFilterPreset.KernelAndHardware,
            "auth" or "security" => LogFilterPreset.SecurityAndAuth,
            "prev-boot" or "previous" or "previousboot" => LogFilterPreset.PreviousBoot,
            _ => LogFilterPreset.All
        };

        JournalLogLevel priority = ParseLevel(priorityStr, JournalLogLevel.Debug);

        LogTimeScope scope = (scopeStr ?? "boot").Trim().ToLowerInvariant() switch
        {
            "prev-boot" or "previous" => LogTimeScope.PreviousBoot,
            "15m" => LogTimeScope.Last15Minutes,
            "1h" => LogTimeScope.Last1Hour,
            "24h" or "1d" => LogTimeScope.Last24Hours,
            "7d" => LogTimeScope.Last7Days,
            "all" => LogTimeScope.AllTime,
            _ => LogTimeScope.CurrentBoot
        };

        return new LogQueryRequest(preset, priority, unit, scope, search, Math.Clamp(limit, 20, 5000));
    }

    private static JournalLogLevel ParseLevel(string? raw, JournalLogLevel fallback) => (raw ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "emerg" or "0" => JournalLogLevel.Emergency,
        "alert" or "1" => JournalLogLevel.Alert,
        "crit" or "critical" or "2" => JournalLogLevel.Critical,
        "err" or "error" or "3" => JournalLogLevel.Error,
        "warn" or "warning" or "4" => JournalLogLevel.Warning,
        "notice" or "5" => JournalLogLevel.Notice,
        "info" or "6" => JournalLogLevel.Info,
        "debug" or "7" => JournalLogLevel.Debug,
        _ => fallback
    };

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
