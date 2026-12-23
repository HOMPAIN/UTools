using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.SystemSettings;

namespace UTools.Cli;

internal static class SystemCliCommands
{
    public static async Task<int> HandleSystemAsync(
        string[] subArgs,
        ISystemSettingsService systemService,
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

        bool? enabled = null;
        string? authModeStr = null;
        string? rootPolicyStr = null;
        int? port = null;
        bool forceNoKeys = false;
        bool openUfw = false;
        string? lang = null;
        var extraLocales = new List<string>();
        string? timezone = null;
        string? ntpServersCsv = null;
        string? dateTimeText = null;
        string? mountPoint = null;
        int? sizeMb = null;
        int? swappiness = null;
        string? storageStr = null;
        int? sysMaxMb = null;
        int? rtMaxMb = null;
        int? retentionDays = null;
        bool vacuum = false;
        string? bindAddress = null;
        bool? useHttps = null;
        string? modeStr = null;
        bool applyNow = false;
        string? powerActionStr = null;

        for (int i = 0; i < actionArgs.Length; i++)
        {
            string arg = actionArgs[i];
            switch (arg)
            {
                case "--json": json = true; break;
                case "--user": if (!TryNext(actionArgs, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested); break;
                case "--pass-env": if (!TryNext(actionArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested); break;
                case "--pass-stdin": passStdin = true; break;
                case "--enable": enabled = true; break;
                case "--disable": enabled = false; break;
                case "--auth-mode": if (!TryNext(actionArgs, ref i, out authModeStr)) return writeUsageError("Missing value for --auth-mode.", jsonRequested); break;
                case "--root-login": if (!TryNext(actionArgs, ref i, out rootPolicyStr)) return writeUsageError("Missing value for --root-login.", jsonRequested); break;
                case "--port":
                    if (!TryNext(actionArgs, ref i, out string? portStr) || !int.TryParse(portStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p))
                        return writeUsageError("Invalid --port integer.", jsonRequested);
                    port = p;
                    break;
                case "--force-no-keys": forceNoKeys = true; break;
                case "--open-ufw": openUfw = true; break;
                case "--lang": if (!TryNext(actionArgs, ref i, out lang)) return writeUsageError("Missing value for --lang.", jsonRequested); break;
                case "--generate":
                    if (!TryNext(actionArgs, ref i, out string? genCsv)) return writeUsageError("Missing value for --generate.", jsonRequested);
                    extraLocales.AddRange(genCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--timezone": if (!TryNext(actionArgs, ref i, out timezone)) return writeUsageError("Missing value for --timezone.", jsonRequested); break;
                case "--servers": if (!TryNext(actionArgs, ref i, out ntpServersCsv)) return writeUsageError("Missing value for --servers.", jsonRequested); break;
                case "--datetime": if (!TryNext(actionArgs, ref i, out dateTimeText)) return writeUsageError("Missing value for --datetime.", jsonRequested); break;
                case "--mount": if (!TryNext(actionArgs, ref i, out mountPoint)) return writeUsageError("Missing value for --mount.", jsonRequested); break;
                case "--size-mb":
                    if (!TryNext(actionArgs, ref i, out string? szStr) || !int.TryParse(szStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int sz))
                        return writeUsageError("Invalid --size-mb integer.", jsonRequested);
                    sizeMb = sz;
                    break;
                case "--swappiness":
                    if (!TryNext(actionArgs, ref i, out string? swStr) || !int.TryParse(swStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int sw))
                        return writeUsageError("Invalid --swappiness integer.", jsonRequested);
                    swappiness = sw;
                    break;
                case "--storage": if (!TryNext(actionArgs, ref i, out storageStr)) return writeUsageError("Missing value for --storage.", jsonRequested); break;
                case "--max-mb":
                    if (!TryNext(actionArgs, ref i, out string? maxStr) || !int.TryParse(maxStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int mx))
                        return writeUsageError("Invalid --max-mb integer.", jsonRequested);
                    sysMaxMb = mx;
                    break;
                case "--runtime-max-mb":
                    if (!TryNext(actionArgs, ref i, out string? rtStr) || !int.TryParse(rtStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int rt))
                        return writeUsageError("Invalid --runtime-max-mb integer.", jsonRequested);
                    rtMaxMb = rt;
                    break;
                case "--retention-days":
                    if (!TryNext(actionArgs, ref i, out string? daysStr) || !int.TryParse(daysStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int d))
                        return writeUsageError("Invalid --retention-days integer.", jsonRequested);
                    retentionDays = d;
                    break;
                case "--vacuum": vacuum = true; break;
                case "--bind": if (!TryNext(actionArgs, ref i, out bindAddress)) return writeUsageError("Missing value for --bind.", jsonRequested); break;
                case "--https": useHttps = true; break;
                case "--http": useHttps = false; break;
                case "--mode": if (!TryNext(actionArgs, ref i, out modeStr)) return writeUsageError("Missing value for --mode.", jsonRequested); break;
                case "--apply": applyNow = true; break;
                case "--action": if (!TryNext(actionArgs, ref i, out powerActionStr)) return writeUsageError("Missing value for --action.", jsonRequested); break;
                default:
                    return writeUsageError($"Unknown option '{arg}' for system {action}.", jsonRequested);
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
                    ModuleResult<SystemSettingsSnapshotDto> res = await systemService.GetWorkspaceSnapshotAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read system settings.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        SystemSettingsSnapshotDto s = res.Value;
                        Console.WriteLine($"SSH: installed={s.Ssh.IsInstalled}, active={s.Ssh.IsActive}, enabled={s.Ssh.IsEnabledOnBoot}, port={s.Ssh.Port}, auth={s.Ssh.AuthMode}, root={s.Ssh.RootLoginPolicy}, keys={s.Ssh.CurrentUserAuthorizedKeysCount}");
                        Console.WriteLine($"Locale: lang={s.Locale.CurrentLang}, generated={s.Locale.GeneratedLocales.Count}, catalog={s.Locale.AvailableUtf8Locales.Count}");
                        Console.WriteLine($"Time: local='{s.DateTime.LocalTimeIso}', tz={s.DateTime.Timezone}, ntp={s.DateTime.NtpEnabled}, synced={s.DateTime.NtpSynchronized}");
                        Console.WriteLine($"Swap: total={s.Swap.SwapTotalBytes}B, free={s.Swap.SwapFreeBytes}B, swappiness={s.Swap.Swappiness}, managed={s.Swap.ManagedSwapFilePath ?? "none"}");
                        Console.WriteLine($"Logs: usage={s.LogsAndDumps.CurrentJournalUsageBytes}B, storage={s.LogsAndDumps.StorageMode}, maxMb={s.LogsAndDumps.SystemMaxUseMegabytes?.ToString() ?? "default"} | Coredumps: enabled={s.LogsAndDumps.CoredumpEnabled}, count={s.LogsAndDumps.CurrentCoredumpCount}, bytes={s.LogsAndDumps.CurrentCoredumpBytes}");
                        Console.WriteLine($"Power: uptime={s.Power.UptimeSeconds}s, rebootRequired={s.Power.RebootRequired}, scheduled={s.Power.HasScheduledShutdown}");
                        Console.WriteLine($"UTools: v{s.UToolsPanel.Version}, url={s.UToolsPanel.ComputedUrl}, mode={s.UToolsPanel.ConfiguredMode}, unitInstalled={s.UToolsPanel.IsServiceUnitInstalled}, active={s.UToolsPanel.IsServiceActive}");
                    }
                    return 0;
                }

                case "ssh":
                {
                    if (enabled.HasValue)
                    {
                        ModuleResult res = await systemService.SetSshServiceEnabledAsync(enabled.Value, session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to toggle SSH.", json);
                    }

                    if (authModeStr is not null || rootPolicyStr is not null || port.HasValue)
                    {
                        SshAuthMode authMode = (authModeStr ?? "password").Trim().ToLowerInvariant() switch
                        {
                            "key" or "key-only" or "keyonly" => SshAuthMode.KeyOnly,
                            _ => SshAuthMode.PasswordAndKey
                        };
                        SshRootLoginPolicy rootPolicy = (rootPolicyStr ?? "key-only").Trim().ToLowerInvariant() switch
                        {
                            "no" or "disabled" => SshRootLoginPolicy.Disabled,
                            "yes" or "allowed" => SshRootLoginPolicy.Allowed,
                            _ => SshRootLoginPolicy.KeyOnly
                        };
                        ModuleResult res = await systemService.UpdateSshConfigAsync(
                            new SshConfigUpdateRequest(authMode, rootPolicy, port ?? 22, forceNoKeys, openUfw),
                            session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to configure SSH.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("SSH settings updated.");
                    return 0;
                }

                case "locale":
                {
                    if (string.IsNullOrWhiteSpace(lang)) return writeUsageError("--lang is required.", json);
                    ModuleResult res = await systemService.UpdateLocaleAsync(new LocaleUpdateRequest(lang, extraLocales), session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update locale.", json);
                    if (json) CliJson.Write(new { Ok = true, Lang = lang });
                    else Console.WriteLine($"Locale updated to '{lang}'.");
                    return 0;
                }

                case "time":
                {
                    if (!string.IsNullOrWhiteSpace(timezone))
                    {
                        ModuleResult res = await systemService.SetTimezoneAsync(timezone, session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to set timezone.", json);
                    }

                    if (enabled.HasValue || ntpServersCsv is not null)
                    {
                        string[] servers = string.IsNullOrWhiteSpace(ntpServersCsv)
                            ? []
                            : ntpServersCsv.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                        ModuleResult res = await systemService.SetNtpSettingsAsync(new TimeNtpUpdateRequest(enabled ?? true, servers), session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update NTP settings.", json);
                    }

                    if (!string.IsNullOrWhiteSpace(dateTimeText))
                    {
                        ModuleResult res = await systemService.SetManualDateTimeAsync(new ManualDateTimeUpdateRequest(dateTimeText, DisableNtpIfActive: true), session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to set manual datetime.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Time settings updated.");
                    return 0;
                }

                case "swap":
                {
                    if (sizeMb.HasValue)
                    {
                        ModuleResult res = await systemService.ConfigureSwapAsync(new SwapConfigureRequest(mountPoint ?? "/", sizeMb.Value, swappiness), session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to configure swap.", json);
                    }
                    else if (swappiness.HasValue)
                    {
                        ModuleResult res = await systemService.SetSwappinessAsync(swappiness.Value, session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to set swappiness.", json);
                    }
                    else
                    {
                        return writeUsageError("Specify --size-mb and/or --swappiness.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Swap settings updated.");
                    return 0;
                }

                case "logs":
                {
                    if (vacuum && storageStr is null && !sysMaxMb.HasValue && !rtMaxMb.HasValue && !retentionDays.HasValue)
                    {
                        ModuleResult vacRes = await systemService.VacuumJournalAsync(sysMaxMb, session).ConfigureAwait(false);
                        if (!vacRes.Succeeded) return writeModuleFailure(vacRes.ErrorCode, vacRes.ErrorMessage ?? "Failed to vacuum journal.", json);
                    }
                    else
                    {
                        JournalStorageMode storage = (storageStr ?? "auto").Trim().ToLowerInvariant() switch
                        {
                            "persistent" => JournalStorageMode.Persistent,
                            "volatile" => JournalStorageMode.Volatile,
                            _ => JournalStorageMode.Auto
                        };
                        ModuleResult res = await systemService.UpdateJournaldSettingsAsync(
                            new JournaldUpdateRequest(storage, sysMaxMb, rtMaxMb, retentionDays, vacuum),
                            session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update journald limits.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Journal settings updated.");
                    return 0;
                }

                case "coredump":
                {
                    if (vacuum && !enabled.HasValue && !sysMaxMb.HasValue)
                    {
                        ModuleResult clr = await systemService.ClearCoredumpsAsync(session).ConfigureAwait(false);
                        if (!clr.Succeeded) return writeModuleFailure(clr.ErrorCode, clr.ErrorMessage ?? "Failed to clear coredumps.", json);
                    }
                    else
                    {
                        ModuleResult res = await systemService.UpdateCoredumpSettingsAsync(
                            new CoredumpUpdateRequest(enabled ?? true, sysMaxMb),
                            session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update coredump settings.", json);
                    }

                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Coredump settings updated.");
                    return 0;
                }

                case "utools-config":
                {
                    UToolsOperatingMode mode = (modeStr ?? "service").Trim().ToLowerInvariant() switch
                    {
                        "manual" => UToolsOperatingMode.Manual,
                        "oneshot" or "one-shot" => UToolsOperatingMode.OneShot,
                        _ => UToolsOperatingMode.Service
                    };
                    ModuleResult<UToolsPanelUpdateResultDto> res = await systemService.UpdateUToolsPanelSettingsAsync(
                        new UToolsPanelUpdateRequest(bindAddress ?? "0.0.0.0", port ?? 5080, useHttps ?? false, mode, applyNow),
                        session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to update UTools panel config.", json);
                    if (json) CliJson.Write(res.Value);
                    else Console.WriteLine($"UTools config saved: {res.Value.TargetUrl} (restartScheduled={res.Value.RestartScheduled})");
                    return 0;
                }

                case "power":
                {
                    if (string.IsNullOrWhiteSpace(powerActionStr)) return writeUsageError("--action reboot|poweroff|cancel is required.", json);
                    SystemPowerAction powerAction = powerActionStr.Trim().ToLowerInvariant() switch
                    {
                        "reboot" => SystemPowerAction.RebootNow,
                        "poweroff" or "shutdown" => SystemPowerAction.PowerOffNow,
                        "cancel" => SystemPowerAction.CancelScheduled,
                        _ => (SystemPowerAction)(-1)
                    };
                    if ((int)powerAction < 0) return writeUsageError("--action must be reboot|poweroff|cancel.", json);
                    ModuleResult res = await systemService.ExecutePowerActionAsync(powerAction, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Power action failed.", json);
                    if (json) CliJson.Write(new { Ok = true, Action = powerAction });
                    else Console.WriteLine($"Power action '{powerAction}' executed.");
                    return 0;
                }

                default:
                    return writeUsageError($"Unknown system subcommand '{action}'.", json);
            }
        }
    }

    public static async Task<int> HandleSelfTestSystemAsync(
        string[] subArgs,
        ILinuxCommandRunner runner,
        ILinuxFileAccessor fileAccessor,
        ILinuxAuthService authService,
        ISystemSettingsService systemService,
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
                default: return writeUsageError($"Unknown option '{arg}' for self-test-system.", json);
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
            var tester = new SelfTestSystemRunner(runner, fileAccessor, systemService);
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
