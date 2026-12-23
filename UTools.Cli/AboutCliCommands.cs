using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.SystemInfo;

namespace UTools.Cli;

internal static class AboutCliCommands
{
    public static async Task<int> HandleAboutAsync(
        string[] subArgs,
        ISystemInfoService systemInfoService,
        ILinuxAuthService authService,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError,
        Func<ModuleErrorCode, string, bool, int> writeModuleFailure,
        Action printUsage)
    {
        bool jsonRequested = subArgs.Contains("--json");
        string[] args = subArgs;
        if (args.Length > 0 && args[0] is "-h" or "--help")
        {
            printUsage();
            return 0;
        }

        if (args.Length > 0 && !args[0].StartsWith('-'))
        {
            string action = args[0];
            if (!string.Equals(action, "status", StringComparison.OrdinalIgnoreCase))
            {
                return writeUsageError($"Unknown about subcommand '{action}'.", jsonRequested);
            }

            args = args[1..];
        }

        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;
        bool refresh = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--json": json = true; break;
                case "--refresh": refresh = true; break;
                case "--user": if (!TryNext(args, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested); break;
                case "--pass-env": if (!TryNext(args, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested); break;
                case "--pass-stdin": passStdin = true; break;
                default: return writeUsageError($"Unknown option '{arg}' for about.", jsonRequested);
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
            ModuleResult<SystemInfoSnapshotDto> res = await systemInfoService
                .GetSnapshotAsync(session, forceStaticRefresh: refresh)
                .ConfigureAwait(false);
            if (!res.Succeeded || res.Value is null)
            {
                return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read system info.", json);
            }

            if (json)
            {
                CliJson.Write(res.Value);
            }
            else
            {
                SystemInfoSnapshotDto s = res.Value;
                Console.WriteLine($"Host: {s.System.Hostname} (FQDN={s.System.Fqdn ?? "-"}) | Device: {s.System.DeviceModel ?? "-"} | Virt: {s.System.VirtualizationEnvironment ?? "physical"}");
                if (!string.IsNullOrWhiteSpace(s.System.BoardAndFirmware))
                {
                    Console.WriteLine($"Board/FW: {s.System.BoardAndFirmware}");
                }

                Console.WriteLine($"OS: {s.System.OsPrettyName} | Kernel: {s.System.KernelRelease} | Arch: {s.System.Architecture} ({s.System.AddressBits}-bit) | Boot: {s.System.BootMode} | Uptime: {s.System.UptimeSeconds}s | UTools: v{s.System.UToolsVersion}");
                Console.WriteLine($"CPU: {s.Cpu.ModelName} | Cores: {s.Cpu.PhysicalCores?.ToString(CultureInfo.InvariantCulture) ?? "-"}/{s.Cpu.LogicalCores} | Freq: {s.Cpu.CurrentFrequencyMhz?.ToString(CultureInfo.InvariantCulture) ?? "-"}/{s.Cpu.MaxFrequencyMhz?.ToString(CultureInfo.InvariantCulture) ?? "-"} MHz | Usage: {s.Cpu.UsagePercent.ToString("0.0", CultureInfo.InvariantCulture)}% | Load: {s.Cpu.LoadAverage1m:0.00} {s.Cpu.LoadAverage5m:0.00} {s.Cpu.LoadAverage15m:0.00}");
                if (!string.IsNullOrWhiteSpace(s.Cpu.ClustersSummary))
                {
                    Console.WriteLine($"Clusters: {s.Cpu.ClustersSummary}");
                }

                if (s.ThermalSensors.Count > 0)
                {
                    string temps = string.Join(", ", s.ThermalSensors.Select(t => $"{t.Label}={t.TemperatureCelsius.ToString("0.0", CultureInfo.InvariantCulture)}°C"));
                    Console.WriteLine($"Thermal: {temps}");
                }

                Console.WriteLine($"RAM: {s.Memory.RamUsedBytes}/{s.Memory.RamTotalBytes} B ({s.Memory.RamUsagePercent.ToString("0.0", CultureInfo.InvariantCulture)}%) | Swap: {s.Memory.SwapUsedBytes}/{s.Memory.SwapTotalBytes} B (zram={s.Memory.HasZram})");
                Console.WriteLine($"Root /: {s.RootFilesystem.DeviceSource} ({s.RootFilesystem.FilesystemType}, ro={s.RootFilesystem.IsReadOnly}) {s.RootFilesystem.UsedBytes}/{s.RootFilesystem.TotalBytes} B ({s.RootFilesystem.UsagePercent.ToString("0.0", CultureInfo.InvariantCulture)}%)");
                Console.WriteLine($"Graphics: {s.Graphics.Count} | ActiveNet: {s.Network.ActiveInterfaces.Count} | GW4: {s.Network.DefaultGatewayIpv4 ?? "-"} | DNS: {string.Join(", ", s.Network.DnsServers)}");
            }

            return 0;
        }
    }

    public static async Task<int> HandleSelfTestAboutAsync(
        string[] subArgs,
        ILinuxAuthService authService,
        ISystemInfoService systemInfoService,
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
                default: return writeUsageError($"Unknown option '{arg}' for self-test-about.", json);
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
            var tester = new SelfTestAboutRunner(systemInfoService);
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
