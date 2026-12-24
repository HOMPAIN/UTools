using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Services.Internal;

namespace UTools.Modules.Services;

internal sealed record ServicesStoragePaths(
    string EtcSystemdSystemDir,
    string LibSystemdSystemDir,
    string UsrLibSystemdSystemDir,
    string CgroupRootDir,
    bool SkipSystemctlMutations = false)
{
    public static ServicesStoragePaths Default { get; } = new(
        EtcSystemdSystemDir: "/etc/systemd/system",
        LibSystemdSystemDir: "/lib/systemd/system",
        UsrLibSystemdSystemDir: "/usr/lib/systemd/system",
        CgroupRootDir: "/sys/fs/cgroup",
        SkipSystemctlMutations: false);

    public string GetOverrideDir(string unitName) => Path.Combine(EtcSystemdSystemDir, $"{unitName}.d").Replace('\\', '/');
    public string GetOverrideFile(string unitName) => Path.Combine(GetOverrideDir(unitName), SystemdUnitCodec.ManagedOverrideFileName).Replace('\\', '/');
    public string GetEtcUnitFile(string unitName) => Path.Combine(EtcSystemdSystemDir, unitName).Replace('\\', '/');
}

/// <summary>
/// Manages systemd services, timers, boot diagnostics, drop-in overrides, and UTools-managed custom services on Linux.
/// </summary>
public sealed class LinuxServiceManagementService : IServiceManagementService
{
    private const string SnapshotProperties =
        "Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,ActiveEnterTimestampMonotonic," +
        "ExecMainStatus,CPUUsageNSec,MemoryCurrent,MemoryMax,TasksCurrent,ControlGroup,FragmentPath,DropInPaths,CanReload";

    private const string DetailProperties =
        SnapshotProperties +
        ",Type,User,Group,WorkingDirectory,ExecStart,Result,NRestarts,Documentation,Requires,Wants,After,TriggeredBy," +
        "CPUQuotaPerSecUSec,MemoryPeak,MemorySwapCurrent,TasksMax,IOReadBytes,IOWriteBytes";

    private const string TimerProperties =
        "Id,Description,LoadState,ActiveState,SubState,UnitFileState,Unit,Triggers,TimersCalendar,TimersMonotonic," +
        "Persistent,LastTriggerUSec,NextElapseUSecRealtime";

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly ServicesStoragePaths _paths;

    private readonly Lock _sampleLock = new();
    private readonly Dictionary<string, TelemetrySample> _telemetrySamples = new(StringComparer.Ordinal);
    private Dictionary<int, string>? _uidToNameCache;
    private DateTimeOffset _uidCacheExpiresUtc = DateTimeOffset.MinValue;
    private long _ramTotalBytesCache;
    private DateTimeOffset _ramCacheExpiresUtc = DateTimeOffset.MinValue;
    private Dictionary<string, string>? _serviceUnitFilesCache;
    private int _timerUnitFilesCountCache;
    private DateTimeOffset _unitFilesCacheExpiresUtc = DateTimeOffset.MinValue;

    private sealed record TelemetrySample(
        long? CpuUsageNs,
        long? IoReadBytes,
        long? IoWriteBytes,
        DateTimeOffset SampledAtUtc);

    private sealed record ProcRawSnapshot(
        int Pid,
        int ParentPid,
        string Name,
        long CpuTicks,
        int Threads,
        long RssBytes,
        int? Uid);

    public LinuxServiceManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
        : this(commandRunner, fileAccessor, ServicesStoragePaths.Default)
    {
    }

    internal LinuxServiceManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        ServicesStoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        ArgumentNullException.ThrowIfNull(paths);

        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _paths = paths;
    }

    public async Task<ModuleResult<ServicesWorkspaceSnapshotDto>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        bool includeTemplates = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<ServicesWorkspaceSnapshotDto>.Ok(new ServicesWorkspaceSnapshotDto(
                HasSystemd: false,
                TotalCount: 0,
                ActiveCount: 0,
                FailedCount: 0,
                TimerCount: 0,
                ManagedCustomCount: 0,
                RamTotalBytes: 0,
                CapturedAtUtc: DateTimeOffset.UtcNow,
                Services: []));
        }

        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        long ramTotalBytes = GetRamTotalBytes(nowUtc);
        double bootUptimeSec = SystemdOutputParser.ParseUptimeSeconds(TryReadText("/proc/uptime"));
        int cpuCount = Math.Max(1, Environment.ProcessorCount);

        Task<CommandResult> listUnitsTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);

        Task<CommandResult> showActiveTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["show", "--type=service", "--state=active,failed,activating,deactivating,reloading", "--no-pager", $"--property={SnapshotProperties}"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);

        Task<(Dictionary<string, string> ServiceStates, int TimerCount)> unitFilesTask =
            GetUnitFileStatesAsync(session, ct);

        await Task.WhenAll(listUnitsTask, showActiveTask, unitFilesTask).ConfigureAwait(false);

        CommandResult listUnitsRes = listUnitsTask.Result;
        CommandResult showRes = showActiveTask.Result;

        if ((!listUnitsRes.IsSuccess && listUnitsRes.FailureKind == CommandFailureKind.CommandNotFound) ||
            (!showRes.IsSuccess && showRes.FailureKind == CommandFailureKind.CommandNotFound))
        {
            return ModuleResult<ServicesWorkspaceSnapshotDto>.Ok(new ServicesWorkspaceSnapshotDto(
                HasSystemd: false,
                TotalCount: 0,
                ActiveCount: 0,
                FailedCount: 0,
                TimerCount: 0,
                ManagedCustomCount: 0,
                RamTotalBytes: ramTotalBytes,
                CapturedAtUtc: nowUtc,
                Services: []));
        }

        if (!listUnitsRes.IsSuccess && !showRes.IsSuccess && !Directory.Exists("/run/systemd/system"))
        {
            return ModuleResult<ServicesWorkspaceSnapshotDto>.Ok(new ServicesWorkspaceSnapshotDto(
                HasSystemd: false,
                TotalCount: 0,
                ActiveCount: 0,
                FailedCount: 0,
                TimerCount: 0,
                ManagedCustomCount: 0,
                RamTotalBytes: ramTotalBytes,
                CapturedAtUtc: nowUtc,
                Services: []));
        }

        (Dictionary<string, string> unitFileStates, int timerCount) = unitFilesTask.Result;

        var loadedByName = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        foreach (Dictionary<string, string> block in SystemdOutputParser.ParseSystemctlShowBlocks(showRes.StdOut))
        {
            string? id = SystemdOutputParser.GetCleanString(block, "Id");
            if (id is null || !id.EndsWith(".service", StringComparison.Ordinal))
            {
                continue;
            }

            loadedByName[id] = block;
        }

        foreach (ParsedListUnitRow row in SystemdOutputParser.ParseListUnitsPlain(listUnitsRes.StdOut))
        {
            if (!row.UnitName.EndsWith(".service", StringComparison.Ordinal))
            {
                continue;
            }

            if (row.LoadState == "not-found" &&
                row.ActiveState == "inactive" &&
                !unitFileStates.ContainsKey(row.UnitName) &&
                !loadedByName.ContainsKey(row.UnitName))
            {
                continue;
            }

            if (!loadedByName.ContainsKey(row.UnitName))
            {
                loadedByName[row.UnitName] = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["Id"] = row.UnitName,
                    ["Description"] = row.Description,
                    ["LoadState"] = row.LoadState,
                    ["ActiveState"] = row.ActiveState,
                    ["SubState"] = row.SubState
                };
            }
        }

        var allNames = new HashSet<string>(loadedByName.Keys, StringComparer.Ordinal);
        foreach (string name in unitFileStates.Keys)
        {
            if (name.EndsWith(".service", StringComparison.Ordinal))
            {
                allNames.Add(name);
            }
        }

        var summaries = new List<ServiceSummaryDto>(allNames.Count);
        foreach (string unitName in allNames)
        {
            bool isTemplate = ServiceValidators.IsTemplateUnitDefinition(unitName);
            if (isTemplate && !includeTemplates)
            {
                continue;
            }

            loadedByName.TryGetValue(unitName, out Dictionary<string, string>? props);
            unitFileStates.TryGetValue(unitName, out string? listFileState);

            ServiceSummaryDto summary = BuildServiceSummary(unitName, props, listFileState, bootUptimeSec, nowUtc, cpuCount);
            summaries.Add(summary);
        }

        summaries.Sort(static (a, b) => string.Compare(a.UnitName, b.UnitName, StringComparison.OrdinalIgnoreCase));

        int activeCount = summaries.Count(s => s.ActiveCategory is ServiceActiveCategory.ActiveRunning or ServiceActiveCategory.ActiveExited);
        int failedCount = summaries.Count(s => s.ActiveCategory == ServiceActiveCategory.Failed);
        int managedCustomCount = summaries.Count(s => s.IsManagedByUTools);

        return ModuleResult<ServicesWorkspaceSnapshotDto>.Ok(new ServicesWorkspaceSnapshotDto(
            HasSystemd: true,
            TotalCount: summaries.Count,
            ActiveCount: activeCount,
            FailedCount: failedCount,
            TimerCount: timerCount,
            ManagedCustomCount: managedCustomCount,
            RamTotalBytes: ramTotalBytes,
            CapturedAtUtc: nowUtc,
            Services: summaries));
    }

    public async Task<ModuleResult<ServiceDetailsDto>> GetServiceDetailsAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(unitName, serviceOnly: true);
        if (!unitCheck.Succeeded)
        {
            return ModuleResult<ServiceDetailsDto>.FromFailure(unitCheck);
        }

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<ServiceDetailsDto>.Fail(ModuleErrorCode.CommandFailed, "Управление службами systemd доступно только на Linux.");
        }

        string trimmedUnit = unitName.Trim();
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        long ramTotalBytes = GetRamTotalBytes(nowUtc);
        double bootUptimeSec = SystemdOutputParser.ParseUptimeSeconds(TryReadText("/proc/uptime"));
        int cpuCount = Math.Max(1, Environment.ProcessorCount);

        CommandResult showRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["show", trimmedUnit, "--no-pager", $"--property={DetailProperties}"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (!showRes.IsSuccess)
        {
            return ModuleResult<ServiceDetailsDto>.FromCommandResult(showRes, $"Не удалось получить сведения о службе '{trimmedUnit}'.");
        }

        Dictionary<string, string>? props = SystemdOutputParser.ParseSystemctlShowBlocks(showRes.StdOut).FirstOrDefault();
        if (props is null)
        {
            return ModuleResult<ServiceDetailsDto>.Fail(ModuleErrorCode.NotFound, $"Служба '{trimmedUnit}' не найдена.");
        }

        CommandPrivilegeMode readPriv = CanSudo(session) ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.CurrentProcess;

        Task<CommandResult> catTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["cat", trimmedUnit, "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct);

        Task<CommandResult> ssTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "ss",
                Arguments = ["-H", "-tulnp"],
                PrivilegeMode = readPriv,
                Timeout = TimeSpan.FromSeconds(8)
            },
            session,
            ct);

        Task<ModuleResult<ServiceOverrideConfigDto>> overrideTask = GetServiceOverrideAsync(trimmedUnit, session, ct);

        await Task.WhenAll(catTask, ssTask, overrideTask).ConfigureAwait(false);

        string unitFileContent = catTask.Result.IsSuccess ? catTask.Result.StdOut : string.Empty;
        string? fragmentPath = SystemdOutputParser.GetCleanString(props, "FragmentPath");
        if (string.IsNullOrWhiteSpace(unitFileContent) && !string.IsNullOrWhiteSpace(fragmentPath))
        {
            unitFileContent = TryReadText(fragmentPath) ?? string.Empty;
        }

        Dictionary<int, List<string>> endpointsByPid = ssTask.Result.IsSuccess
            ? SystemdOutputParser.ParseSsListeningEndpointsByPid(ssTask.Result.StdOut)
            : new Dictionary<int, List<string>>();

        string? controlGroup = SystemdOutputParser.GetCleanString(props, "ControlGroup");
        int? mainPid = SystemdOutputParser.ParseNullableInt(props, "MainPID");
        if (mainPid is <= 0)
        {
            mainPid = null;
        }

        string? cgroupDir = ResolveCgroupDir(controlGroup, mainPid);

        List<int> pids = ReadServicePids(cgroupDir, mainPid);

        // Take two samples 120 ms apart so opening a service immediately shows live CPU% per service and per process.
        DateTimeOffset sampleT1Utc = DateTimeOffset.UtcNow;
        ParsedCgroupCpuStat cgroupCpu1 = cgroupDir is not null
            ? SystemdOutputParser.ParseCgroupCpuStat(TryReadText(Path.Combine(cgroupDir, "cpu.stat")))
            : new ParsedCgroupCpuStat(null, null, null, null);
        ParsedCgroupIoStat cgroupIo1 = cgroupDir is not null
            ? SystemdOutputParser.ParseCgroupIoStat(TryReadText(Path.Combine(cgroupDir, "io.stat")))
            : new ParsedCgroupIoStat(null, null);
        Dictionary<int, ProcRawSnapshot> procSample1 = ReadProcSnapshots(pids);

        long? cpuUsageNs1 = cgroupCpu1.UsageUsec.HasValue
            ? cgroupCpu1.UsageUsec.Value * 1000L
            : SystemdOutputParser.ParseNullableLong(props, "CPUUsageNSec");

        double liveCpuPct = 0;
        double? ioReadPerSec = null;
        double? ioWritePerSec = null;
        Dictionary<int, ProcRawSnapshot> procSample2 = procSample1;
        ParsedCgroupCpuStat cgroupCpu2 = cgroupCpu1;
        ParsedCgroupIoStat cgroupIo2 = cgroupIo1;
        double sampleElapsedSec = 0;

        if (pids.Count > 0 || cgroupCpu1.UsageUsec.HasValue)
        {
            await Task.Delay(120, ct).ConfigureAwait(false);
            DateTimeOffset sampleT2Utc = DateTimeOffset.UtcNow;
            sampleElapsedSec = Math.Max(0.01, (sampleT2Utc - sampleT1Utc).TotalSeconds);

            if (cgroupDir is not null)
            {
                cgroupCpu2 = SystemdOutputParser.ParseCgroupCpuStat(TryReadText(Path.Combine(cgroupDir, "cpu.stat")));
                cgroupIo2 = SystemdOutputParser.ParseCgroupIoStat(TryReadText(Path.Combine(cgroupDir, "io.stat")));
            }

            procSample2 = ReadProcSnapshots(pids);

            if (cgroupCpu1.UsageUsec.HasValue && cgroupCpu2.UsageUsec.HasValue && cgroupCpu2.UsageUsec >= cgroupCpu1.UsageUsec)
            {
                double deltaSec = (cgroupCpu2.UsageUsec.Value - cgroupCpu1.UsageUsec.Value) / 1_000_000.0;
                liveCpuPct = Math.Clamp((deltaSec / (sampleElapsedSec * cpuCount)) * 100.0, 0.0, 100.0);
            }
            else if (procSample1.Count > 0 && procSample2.Count > 0)
            {
                long deltaTicks = 0;
                foreach ((int pid, ProcRawSnapshot s2) in procSample2)
                {
                    if (procSample1.TryGetValue(pid, out ProcRawSnapshot? s1) && s2.CpuTicks >= s1.CpuTicks)
                    {
                        deltaTicks += s2.CpuTicks - s1.CpuTicks;
                    }
                }

                double deltaSec = deltaTicks / 100.0; // standard Linux USER_HZ = 100
                liveCpuPct = Math.Clamp((deltaSec / (sampleElapsedSec * cpuCount)) * 100.0, 0.0, 100.0);
            }

            if (cgroupIo1.ReadBytes.HasValue && cgroupIo2.ReadBytes.HasValue && cgroupIo2.ReadBytes >= cgroupIo1.ReadBytes)
            {
                ioReadPerSec = (cgroupIo2.ReadBytes.Value - cgroupIo1.ReadBytes.Value) / sampleElapsedSec;
            }

            if (cgroupIo1.WriteBytes.HasValue && cgroupIo2.WriteBytes.HasValue && cgroupIo2.WriteBytes >= cgroupIo1.WriteBytes)
            {
                ioWritePerSec = (cgroupIo2.WriteBytes.Value - cgroupIo1.WriteBytes.Value) / sampleElapsedSec;
            }

            long? latestCpuNs = cgroupCpu2.UsageUsec.HasValue ? cgroupCpu2.UsageUsec.Value * 1000L : cpuUsageNs1;
            lock (_sampleLock)
            {
                _telemetrySamples[trimmedUnit] = new TelemetrySample(
                    latestCpuNs,
                    cgroupIo2.ReadBytes,
                    cgroupIo2.WriteBytes,
                    sampleT2Utc);
            }
        }

        IReadOnlyDictionary<int, string> uidMap = GetUidToNameMap(nowUtc);
        List<ServiceProcessDto> processes = BuildProcessTree(
            procSample1,
            procSample2,
            sampleElapsedSec,
            cpuCount,
            mainPid,
            uidMap,
            endpointsByPid);

        long memCurrent = ReadNullableLongFile(cgroupDir, "memory.current")
            ?? SystemdOutputParser.ParseNullableLong(props, "MemoryCurrent")
            ?? processes.Sum(p => p.RssBytes);
        long? memPeak = ReadNullableLongFile(cgroupDir, "memory.peak")
            ?? SystemdOutputParser.ParseNullableLong(props, "MemoryPeak");
        long? memSwap = ReadNullableLongFile(cgroupDir, "memory.swap.current")
            ?? SystemdOutputParser.ParseNullableLong(props, "MemorySwapCurrent");
        long? memMax = ReadCgroupMaxFile(cgroupDir, "memory.max")
            ?? SystemdOutputParser.ParseNullableLong(props, "MemoryMax");
        long? oomKillCount = cgroupDir is not null
            ? SystemdOutputParser.ParseCgroupMemoryEventsOomKill(TryReadText(Path.Combine(cgroupDir, "memory.events")))
            : null;

        int? tasksCurrent = ReadNullableIntFile(cgroupDir, "pids.current")
            ?? SystemdOutputParser.ParseNullableInt(props, "TasksCurrent")
            ?? (processes.Count > 0 ? processes.Sum(p => p.Threads) : null);
        int? tasksMax = ReadCgroupMaxIntFile(cgroupDir, "pids.max")
            ?? SystemdOutputParser.ParseNullableInt(props, "TasksMax");

        long? cpuQuotaUsec = SystemdOutputParser.ParseNullableLong(props, "CPUQuotaPerSecUSec");
        int? cpuQuotaPct = cpuQuotaUsec.HasValue
            ? (int)Math.Round(cpuQuotaUsec.Value / 10_000.0)
            : null;

        double? cpuTotalSec = cgroupCpu2.UsageUsec.HasValue
            ? cgroupCpu2.UsageUsec.Value / 1_000_000.0
            : (cpuUsageNs1.HasValue ? cpuUsageNs1.Value / 1_000_000_000.0 : null);
        double? cpuUserSec = cgroupCpu2.UserUsec.HasValue ? cgroupCpu2.UserUsec.Value / 1_000_000.0 : null;
        double? cpuSysSec = cgroupCpu2.SystemUsec.HasValue ? cgroupCpu2.SystemUsec.Value / 1_000_000.0 : null;

        long? ioReadTotal = cgroupIo2.ReadBytes ?? SystemdOutputParser.ParseNullableLong(props, "IOReadBytes");
        long? ioWriteTotal = cgroupIo2.WriteBytes ?? SystemdOutputParser.ParseNullableLong(props, "IOWriteBytes");

        var telemetry = new ServiceTelemetryDto(
            CpuUsagePercent: Math.Round(liveCpuPct, 2),
            CpuTotalSeconds: cpuTotalSec.HasValue ? Math.Round(cpuTotalSec.Value, 2) : null,
            CpuUserSeconds: cpuUserSec.HasValue ? Math.Round(cpuUserSec.Value, 2) : null,
            CpuSystemSeconds: cpuSysSec.HasValue ? Math.Round(cpuSysSec.Value, 2) : null,
            CpuThrottledCount: cgroupCpu2.NrThrottled,
            CpuQuotaPercent: cpuQuotaPct,
            MemoryCurrentBytes: Math.Max(0, memCurrent),
            MemoryPeakBytes: memPeak,
            MemorySwapBytes: memSwap,
            MemoryMaxBytes: memMax,
            RamTotalBytes: ramTotalBytes,
            OomKillCount: oomKillCount,
            ProcessCount: processes.Count,
            TasksCurrent: tasksCurrent,
            TasksMax: tasksMax,
            IoReadBytes: ioReadTotal,
            IoWriteBytes: ioWriteTotal,
            IoReadBytesPerSec: ioReadPerSec.HasValue ? Math.Round(ioReadPerSec.Value, 1) : null,
            IoWriteBytesPerSec: ioWritePerSec.HasValue ? Math.Round(ioWritePerSec.Value, 1) : null);

        ServiceSummaryDto summary = BuildServiceSummary(
            trimmedUnit,
            props,
            SystemdOutputParser.GetCleanString(props, "UnitFileState"),
            bootUptimeSec,
            nowUtc,
            cpuCount) with
        {
            CpuUsagePercent = Math.Round(liveCpuPct, 2),
            CpuTotalSeconds = telemetry.CpuTotalSeconds,
            MemoryCurrentBytes = telemetry.MemoryCurrentBytes,
            MemoryMaxBytes = telemetry.MemoryMaxBytes,
            ProcessCount = processes.Count
        };

        ServiceOverrideConfigDto overrideCfg = overrideTask.Result.Succeeded && overrideTask.Result.Value is not null
            ? overrideTask.Result.Value
            : new ServiceOverrideConfigDto(false, ServiceRestartPolicy.Unspecified, null, null, null, null, null, []);

        int nRestarts = SystemdOutputParser.ParseNullableInt(props, "NRestarts") ?? 0;

        var details = new ServiceDetailsDto(
            Summary: summary,
            Telemetry: telemetry,
            UnitType: SystemdOutputParser.GetCleanString(props, "Type"),
            RunAsUser: SystemdOutputParser.GetCleanString(props, "User"),
            RunAsGroup: SystemdOutputParser.GetCleanString(props, "Group"),
            WorkingDirectory: SystemdOutputParser.GetCleanString(props, "WorkingDirectory"),
            ExecStartSummary: SystemdOutputParser.ExtractExecStartSummary(SystemdOutputParser.GetCleanString(props, "ExecStart")),
            ResultText: SystemdOutputParser.GetCleanString(props, "Result"),
            NRestarts: nRestarts,
            FragmentPath: fragmentPath,
            DropInPaths: SystemdOutputParser.GetStringList(props, "DropInPaths"),
            DocumentationUrls: SystemdOutputParser.GetStringList(props, "Documentation"),
            Requires: SystemdOutputParser.GetStringList(props, "Requires"),
            Wants: SystemdOutputParser.GetStringList(props, "Wants"),
            After: SystemdOutputParser.GetStringList(props, "After"),
            TriggeredBy: SystemdOutputParser.GetStringList(props, "TriggeredBy"),
            Processes: processes,
            UnitFileContent: unitFileContent,
            CurrentOverride: overrideCfg);

        return ModuleResult<ServiceDetailsDto>.Ok(details);
    }

    public async Task<ModuleResult<ServiceLogsDto>> GetServiceLogsAsync(
        ServiceLogQueryRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(request.UnitName);
        if (!unitCheck.Succeeded)
        {
            return ModuleResult<ServiceLogsDto>.FromFailure(unitCheck);
        }

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<ServiceLogsDto>.Ok(new ServiceLogsDto(request.UnitName, string.Empty, 0, false));
        }

        int lines = Math.Clamp(request.Lines, 10, 2000);
        var args = new List<string>
        {
            "-u", request.UnitName.Trim(),
            "-n", lines.ToString(CultureInfo.InvariantCulture),
            "--no-pager",
            "-o", "short-iso"
        };

        if (request.CurrentBootOnly)
        {
            args.Add("-b");
        }

        switch (request.MaxPriority)
        {
            case ServiceLogPriority.Info:
                args.Add("-p");
                args.Add("info");
                break;
            case ServiceLogPriority.Warning:
                args.Add("-p");
                args.Add("warning");
                break;
            case ServiceLogPriority.Error:
                args.Add("-p");
                args.Add("err");
                break;
        }

        bool canSudo = CanSudo(session);
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "journalctl",
                Arguments = args,
                PrivilegeMode = canSudo ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            string combined = $"{res.StdErr}\n{res.StdOut}";
            if (!canSudo &&
                (combined.Contains("insufficient permissions", StringComparison.OrdinalIgnoreCase) ||
                 combined.Contains("No journal files were opened", StringComparison.OrdinalIgnoreCase)))
            {
                return ModuleResult<ServiceLogsDto>.Ok(new ServiceLogsDto(
                    UnitName: request.UnitName.Trim(),
                    RawText: string.Empty,
                    LineCount: 0,
                    RequiresSudoHint: true));
            }

            return ModuleResult<ServiceLogsDto>.FromCommandResult(res, $"Не удалось прочитать журнал службы '{request.UnitName}'.");
        }

        string raw = res.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal);
        string[] rawLines = raw.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        if (!string.IsNullOrWhiteSpace(request.SearchText))
        {
            string needle = request.SearchText.Trim();
            rawLines = rawLines
                .Where(l => l.Contains(needle, StringComparison.OrdinalIgnoreCase))
                .ToArray();
        }

        bool noEntries = rawLines.Length == 0 ||
            (rawLines.Length == 1 && rawLines[0].Contains("-- No entries --", StringComparison.OrdinalIgnoreCase));

        string finalText = rawLines.Length == 0 ? string.Empty : string.Join('\n', rawLines);
        return ModuleResult<ServiceLogsDto>.Ok(new ServiceLogsDto(
            UnitName: request.UnitName.Trim(),
            RawText: finalText,
            LineCount: noEntries ? 0 : rawLines.Length,
            RequiresSudoHint: !canSudo && noEntries));
    }

    public async Task<ModuleResult<IReadOnlyList<TimerSummaryDto>>> GetTimersAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<IReadOnlyList<TimerSummaryDto>>.Ok([]);
        }

        Task<CommandResult> showTimersTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["show", "*.timer", "--all", "--no-pager", $"--property={TimerProperties}"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);

        Task<CommandResult> listTimerFilesTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["list-unit-files", "--type=timer", "--no-legend", "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct);

        await Task.WhenAll(showTimersTask, listTimerFilesTask).ConfigureAwait(false);

        if (!showTimersTask.Result.IsSuccess && !Directory.Exists("/run/systemd/system"))
        {
            return ModuleResult<IReadOnlyList<TimerSummaryDto>>.Ok([]);
        }

        Dictionary<string, string> timerFileStates = SystemdOutputParser.ParseListUnitFiles(listTimerFilesTask.Result.StdOut);
        var loadedTimers = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        foreach (Dictionary<string, string> block in SystemdOutputParser.ParseSystemctlShowBlocks(showTimersTask.Result.StdOut))
        {
            string? id = SystemdOutputParser.GetCleanString(block, "Id");
            if (id is not null && id.EndsWith(".timer", StringComparison.Ordinal))
            {
                loadedTimers[id] = block;
            }
        }

        var allNames = new HashSet<string>(loadedTimers.Keys, StringComparer.Ordinal);
        foreach (string name in timerFileStates.Keys)
        {
            if (name.EndsWith(".timer", StringComparison.Ordinal) && !ServiceValidators.IsTemplateUnitDefinition(name))
            {
                allNames.Add(name);
            }
        }

        var targetServices = new HashSet<string>(StringComparer.Ordinal);
        var timerTargets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string timerName in allNames)
        {
            string target = timerName[..^".timer".Length] + ".service";
            if (loadedTimers.TryGetValue(timerName, out Dictionary<string, string>? props))
            {
                string? explicitUnit = SystemdOutputParser.GetCleanString(props, "Unit")
                    ?? SystemdOutputParser.GetCleanString(props, "Triggers");
                if (!string.IsNullOrWhiteSpace(explicitUnit))
                {
                    target = explicitUnit.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
                }
            }

            timerTargets[timerName] = target;
            if (target.EndsWith(".service", StringComparison.Ordinal))
            {
                targetServices.Add(target);
            }
        }

        var targetStates = new Dictionary<string, (string? ActiveState, int? ExitStatus)>(StringComparer.Ordinal);
        if (targetServices.Count > 0)
        {
            var args = new List<string> { "show" };
            args.AddRange(targetServices.OrderBy(x => x, StringComparer.Ordinal));
            args.Add("--no-pager");
            args.Add("--property=Id,ActiveState,ExecMainStatus");

            CommandResult targetShow = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "systemctl",
                    Arguments = args,
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (targetShow.IsSuccess)
            {
                foreach (Dictionary<string, string> block in SystemdOutputParser.ParseSystemctlShowBlocks(targetShow.StdOut))
                {
                    string? id = SystemdOutputParser.GetCleanString(block, "Id");
                    if (id is null)
                    {
                        continue;
                    }

                    targetStates[id] = (
                        SystemdOutputParser.GetCleanString(block, "ActiveState"),
                        SystemdOutputParser.ParseNullableInt(block, "ExecMainStatus"));
                }
            }
        }

        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        var timers = new List<TimerSummaryDto>(allNames.Count);
        foreach (string timerName in allNames.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            loadedTimers.TryGetValue(timerName, out Dictionary<string, string>? props);
            timerFileStates.TryGetValue(timerName, out string? listState);

            string targetService = timerTargets[timerName];
            string activeState = props is not null ? (SystemdOutputParser.GetCleanString(props, "ActiveState") ?? "inactive") : "inactive";
            string subState = props is not null ? (SystemdOutputParser.GetCleanString(props, "SubState") ?? "dead") : "dead";
            string unitFileState = listState ?? (props is not null ? (SystemdOutputParser.GetCleanString(props, "UnitFileState") ?? "static") : "static");
            string desc = props is not null ? (SystemdOutputParser.GetCleanString(props, "Description") ?? timerName) : timerName;
            string schedule = props is not null ? (SystemdOutputParser.ExtractTimerScheduleSummary(props) ?? "—") : "—";
            bool persistent = props is not null && SystemdOutputParser.ParseBool(props, "Persistent");

            DateTimeOffset? lastTriggerUtc = props is not null
                ? SystemdOutputParser.ParseSystemdTimestampUtc(SystemdOutputParser.GetCleanString(props, "LastTriggerUSec"))
                : null;
            DateTimeOffset? nextElapseUtc = props is not null
                ? SystemdOutputParser.ParseSystemdTimestampUtc(SystemdOutputParser.GetCleanString(props, "NextElapseUSecRealtime"))
                : null;
            long? nextElapseSec = nextElapseUtc.HasValue
                ? (long)Math.Max(0, (nextElapseUtc.Value - nowUtc).TotalSeconds)
                : null;

            targetStates.TryGetValue(targetService, out (string? ActiveState, int? ExitStatus) targetInfo);
            TimerOriginKind originKind = DetermineTimerOrigin(timerName);

            timers.Add(new TimerSummaryDto(
                TimerUnitName: timerName,
                Description: desc,
                TargetServiceUnit: targetService,
                ActiveState: activeState,
                SubState: subState,
                UnitFileState: unitFileState,
                EnablementCategory: SystemdOutputParser.ParseEnablementCategory(unitFileState),
                ScheduleExpression: schedule,
                IsPersistent: persistent,
                LastTriggerUtc: lastTriggerUtc,
                NextElapseUtc: nextElapseUtc,
                NextElapseSeconds: nextElapseSec,
                TargetActiveState: targetInfo.ActiveState,
                TargetLastExitStatus: targetInfo.ExitStatus,
                OriginKind: originKind));
        }

        return ModuleResult<IReadOnlyList<TimerSummaryDto>>.Ok(timers);
    }

    public async Task<ModuleResult<BootAnalysisDto>> GetBootAnalysisAsync(
        UserExecutionSession session,
        bool includeCriticalChain = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<BootAnalysisDto>.Ok(new BootAnalysisDto(
                IsBootFinished: false,
                SummaryLine: "Анализ загрузки доступен только на Linux.",
                KernelSeconds: null,
                InitrdSeconds: null,
                UserspaceSeconds: null,
                TotalSeconds: null,
                BlameEntries: [],
                CriticalChainText: string.Empty));
        }

        Task<CommandResult> timeTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemd-analyze",
                Arguments = ["time"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(20)
            },
            session,
            ct);

        Task<(Dictionary<string, string> ServiceStates, int TimerCount)> unitFilesTask =
            GetUnitFileStatesAsync(session, ct);

        await Task.WhenAll(timeTask, unitFilesTask).ConfigureAwait(false);

        string timeText = !string.IsNullOrWhiteSpace(timeTask.Result.StdOut)
            ? timeTask.Result.StdOut
            : timeTask.Result.StdErr;
        ParsedAnalyzeTime parsedTime = SystemdOutputParser.ParseSystemdAnalyzeTime(timeText);
        Dictionary<string, string> unitFileStates = unitFilesTask.Result.ServiceStates;

        // Run blame sequentially without concurrent critical-chain so single-threaded PID 1 D-Bus does not time out.
        CommandResult blameRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemd-analyze",
                Arguments = ["blame", "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(45)
            },
            session,
            ct).ConfigureAwait(false);

        if (!blameRes.IsSuccess && parsedTime.IsBootFinished)
        {
            return ModuleResult<BootAnalysisDto>.FromCommandResult(
                blameRes,
                "Не удалось получить таблицу времени запуска служб (systemd-analyze blame).");
        }

        var blameEntries = new List<BootBlameEntryDto>();
        if (blameRes.IsSuccess)
        {
            foreach ((string unitName, double durationSec) in SystemdOutputParser.ParseSystemdAnalyzeBlame(blameRes.StdOut))
            {
                bool isService = unitName.EndsWith(".service", StringComparison.Ordinal);
                ServiceEnablementCategory? enablement = null;
                if (unitFileStates.TryGetValue(unitName, out string? st))
                {
                    enablement = SystemdOutputParser.ParseEnablementCategory(st);
                }

                blameEntries.Add(new BootBlameEntryDto(
                    UnitName: unitName,
                    DurationSeconds: durationSec,
                    Description: null,
                    EnablementCategory: enablement,
                    IsServiceUnit: isService));
            }
        }

        string chainText = string.Empty;
        if (includeCriticalChain)
        {
            ModuleResult<string> chainRes = await GetBootCriticalChainAsync(session, ct).ConfigureAwait(false);
            if (chainRes.Succeeded && chainRes.Value is not null)
            {
                chainText = chainRes.Value;
            }
        }

        return ModuleResult<BootAnalysisDto>.Ok(new BootAnalysisDto(
            IsBootFinished: parsedTime.IsBootFinished,
            SummaryLine: parsedTime.SummaryLine,
            KernelSeconds: parsedTime.KernelSeconds,
            InitrdSeconds: parsedTime.InitrdSeconds,
            UserspaceSeconds: parsedTime.UserspaceSeconds,
            TotalSeconds: parsedTime.TotalSeconds,
            BlameEntries: blameEntries,
            CriticalChainText: chainText));
    }

    public async Task<ModuleResult<string>> GetBootCriticalChainAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<string>.Ok(string.Empty);
        }

        CommandResult chainRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemd-analyze",
                Arguments = ["critical-chain", "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(45)
            },
            session,
            ct).ConfigureAwait(false);

        if (!chainRes.IsSuccess)
        {
            return ModuleResult<string>.FromCommandResult(chainRes, "Не удалось получить критическую цепочку загрузки.");
        }

        return ModuleResult<string>.Ok(chainRes.StdOut.Trim());
    }

    public async Task<ModuleResult> ControlServiceAsync(
        ServiceControlRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult sudoCheck = RequireSudoOrFail(session);
        if (!sudoCheck.Succeeded)
        {
            return sudoCheck;
        }

        if (request.Action == ServiceControlAction.DaemonReload)
        {
            if (_paths.SkipSystemctlMutations)
            {
                return ModuleResult.Ok();
            }

            CommandResult reloadRes = await RunSystemctlSudoAsync(["daemon-reload"], session, ct).ConfigureAwait(false);
            if (reloadRes.IsSuccess)
            {
                InvalidateUnitFilesCache();
            }

            return ModuleResult.FromCommandResult(reloadRes, "Не удалось выполнить systemctl daemon-reload.");
        }

        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(request.UnitName);
        if (!unitCheck.Succeeded)
        {
            return unitCheck;
        }

        string unit = request.UnitName.Trim();
        (bool isProtected, string? reason) = ServiceValidators.CheckProtectedCriticalUnit(unit);
        bool destructive = request.Action is ServiceControlAction.Stop
            or ServiceControlAction.Disable
            or ServiceControlAction.DisableNow
            or ServiceControlAction.Mask;
        bool isUToolsRestart = string.Equals(unit, "utools.service", StringComparison.OrdinalIgnoreCase) &&
            request.Action == ServiceControlAction.Restart;

        if (isProtected && (destructive || isUToolsRestart) && !request.ConfirmProtectedCritical)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Служба '{unit}' является критически важной: {reason} Требуется явное подтверждение операции.");
        }

        if (_paths.SkipSystemctlMutations)
        {
            return ModuleResult.Ok();
        }

        string[] args = request.Action switch
        {
            ServiceControlAction.Start => ["start", unit],
            ServiceControlAction.Stop => ["stop", unit],
            ServiceControlAction.Restart => ["restart", unit],
            ServiceControlAction.Reload => ["reload", unit],
            ServiceControlAction.Enable => ["enable", unit],
            ServiceControlAction.EnableNow => ["enable", "--now", unit],
            ServiceControlAction.Disable => ["disable", unit],
            ServiceControlAction.DisableNow => ["disable", "--now", unit],
            ServiceControlAction.Mask => ["mask", unit],
            ServiceControlAction.Unmask => ["unmask", unit],
            ServiceControlAction.ResetFailed => ["reset-failed", unit],
            _ => throw new ArgumentOutOfRangeException(nameof(request.Action), request.Action, "Unknown service control action.")
        };

        CommandResult res = await RunSystemctlSudoAsync(args, session, ct).ConfigureAwait(false);
        if (res.IsSuccess)
        {
            InvalidateUnitFilesCache();
        }

        return ModuleResult.FromCommandResult(res, $"Не удалось выполнить действие '{request.Action}' для '{unit}'.");
    }

    public async Task<ModuleResult<ServiceOverrideConfigDto>> GetServiceOverrideAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(unitName, serviceOnly: true);
        if (!unitCheck.Succeeded)
        {
            return ModuleResult<ServiceOverrideConfigDto>.FromFailure(unitCheck);
        }

        string overridePath = _paths.GetOverrideFile(unitName.Trim());
        string? content = await ReadOptionalTextFileAsync(overridePath, session, ct).ConfigureAwait(false);
        if (content is null)
        {
            return ModuleResult<ServiceOverrideConfigDto>.Ok(
                new ServiceOverrideConfigDto(false, ServiceRestartPolicy.Unspecified, null, null, null, null, null, []));
        }

        return ModuleResult<ServiceOverrideConfigDto>.Ok(SystemdUnitCodec.ParseOverrideDropIn(content));
    }

    public async Task<ModuleResult> SaveServiceOverrideAsync(
        SaveServiceOverrideRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult sudoCheck = RequireSudoOrFail(session);
        if (!sudoCheck.Succeeded)
        {
            return sudoCheck;
        }

        ModuleResult valid = ServiceValidators.ValidateOverrideRequest(request);
        if (!valid.Succeeded)
        {
            return valid;
        }

        string unit = request.UnitName.Trim();
        if (!SystemdUnitCodec.HasEffectiveOverrideSettings(request.Config))
        {
            return await RemoveServiceOverrideAsync(unit, request.RestartAfterSave, session, ct).ConfigureAwait(false);
        }

        string overrideDir = _paths.GetOverrideDir(unit);
        string overridePath = _paths.GetOverrideFile(unit);

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            overrideDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        if (!dirRes.Success)
        {
            return ModuleResult.FromFileWriteResult(dirRes, $"Не удалось создать каталог оверрайда '{overrideDir}'.");
        }

        string rendered = SystemdUnitCodec.RenderOverrideDropIn(request.Config);
        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(overridePath, rendered, "0644", null, null, CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);
        if (!writeRes.Success)
        {
            return ModuleResult.FromFileWriteResult(writeRes, $"Не удалось записать файл оверрайда '{overridePath}'.");
        }

        if (_paths.SkipSystemctlMutations)
        {
            return ModuleResult.Ok();
        }

        CommandResult reloadRes = await RunSystemctlSudoAsync(["daemon-reload"], session, ct).ConfigureAwait(false);
        if (!reloadRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(reloadRes, "Файл оверрайда сохранён, но не удалось выполнить daemon-reload.");
        }

        InvalidateUnitFilesCache();

        if (request.RestartAfterSave)
        {
            CommandResult restartRes = await RunSystemctlSudoAsync(["restart", unit], session, ct).ConfigureAwait(false);
            if (!restartRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(restartRes, $"Оверрайд применён, но перезапуск '{unit}' завершился с ошибкой.");
            }
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> RemoveServiceOverrideAsync(
        string unitName,
        bool restartAfterRemove,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult sudoCheck = RequireSudoOrFail(session);
        if (!sudoCheck.Succeeded)
        {
            return sudoCheck;
        }

        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(unitName, serviceOnly: true);
        if (!unitCheck.Succeeded)
        {
            return unitCheck;
        }

        string unit = unitName.Trim();
        string overridePath = _paths.GetOverrideFile(unit);

        string? existing = await ReadOptionalTextFileAsync(overridePath, session, ct).ConfigureAwait(false);
        if (existing is not null && !SystemdUnitCodec.IsManagedOverrideFile(existing))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Файл '{overridePath}' не содержит метку UTools и не может быть удалён автоматически.");
        }

        if (existing is not null)
        {
            FileWriteResult delRes = await _fileAccessor.DeleteFileAsync(
                overridePath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            if (!delRes.Success)
            {
                return ModuleResult.FromFileWriteResult(delRes, $"Не удалось удалить файл оверрайда '{overridePath}'.");
            }
        }

        if (_paths.SkipSystemctlMutations)
        {
            return ModuleResult.Ok();
        }

        CommandResult reloadRes = await RunSystemctlSudoAsync(["daemon-reload"], session, ct).ConfigureAwait(false);
        if (!reloadRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(reloadRes, "Оверрайд удалён, но не удалось выполнить daemon-reload.");
        }

        InvalidateUnitFilesCache();

        if (restartAfterRemove)
        {
            CommandResult restartRes = await RunSystemctlSudoAsync(["restart", unit], session, ct).ConfigureAwait(false);
            if (!restartRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(restartRes, $"Оверрайд удалён, но перезапуск '{unit}' завершился с ошибкой.");
            }
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<CustomServiceSpecDto>> GetCustomServiceSpecAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(unitName, serviceOnly: true);
        if (!unitCheck.Succeeded)
        {
            return ModuleResult<CustomServiceSpecDto>.FromFailure(unitCheck);
        }

        string trimmedUnit = unitName.Trim();
        string slug = ServiceValidators.NormalizeSlug(trimmedUnit);
        string servicePath = _paths.GetEtcUnitFile(trimmedUnit);
        string timerPath = _paths.GetEtcUnitFile($"{slug}.timer");

        string? serviceContent = await ReadOptionalTextFileAsync(servicePath, session, ct).ConfigureAwait(false);
        if (serviceContent is null)
        {
            return ModuleResult<CustomServiceSpecDto>.Fail(ModuleErrorCode.NotFound, $"Файл службы '{servicePath}' не найден.");
        }

        if (!SystemdUnitCodec.IsManagedCustomUnit(serviceContent))
        {
            return ModuleResult<CustomServiceSpecDto>.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Служба '{trimmedUnit}' не была создана через UTools и недоступна для редактирования.");
        }

        string? timerContent = await ReadOptionalTextFileAsync(timerPath, session, ct).ConfigureAwait(false);
        CustomServiceSpecDto spec = SystemdUnitCodec.ParseCustomServiceUnits(slug, serviceContent, timerContent);
        return ModuleResult<CustomServiceSpecDto>.Ok(spec);
    }

    public async Task<ModuleResult> SaveCustomServiceAsync(
        SaveCustomServiceRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult sudoCheck = RequireSudoOrFail(session);
        if (!sudoCheck.Succeeded)
        {
            return sudoCheck;
        }

        ModuleResult valid = ServiceValidators.ValidateCustomServiceSpec(request.Spec);
        if (!valid.Succeeded)
        {
            return valid;
        }

        string slug = ServiceValidators.NormalizeSlug(request.Spec.ServiceSlug);
        string serviceUnit = $"{slug}.service";
        string timerUnit = $"{slug}.timer";
        string servicePath = _paths.GetEtcUnitFile(serviceUnit);
        string timerPath = _paths.GetEtcUnitFile(timerUnit);

        string? existingService = await ReadOptionalTextFileAsync(servicePath, session, ct).ConfigureAwait(false);
        if (request.IsUpdate)
        {
            if (existingService is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Служба '{serviceUnit}' не найдена.");
            }

            if (!SystemdUnitCodec.IsManagedCustomUnit(existingService))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Служба '{serviceUnit}' не содержит метку UTools и не может быть изменена.");
            }
        }
        else
        {
            if (existingService is not null)
            {
                return ModuleResult.Fail(
                    SystemdUnitCodec.IsManagedCustomUnit(existingService)
                        ? ModuleErrorCode.AlreadyExists
                        : ModuleErrorCode.ProtectedResource,
                    $"Служба '{serviceUnit}' уже существует в системе.");
            }

            if (File.Exists(Path.Combine(_paths.LibSystemdSystemDir, serviceUnit)) ||
                File.Exists(Path.Combine(_paths.UsrLibSystemdSystemDir, serviceUnit)))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Имя '{serviceUnit}' занято системной службой.");
            }
        }

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            _paths.EtcSystemdSystemDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        if (!dirRes.Success)
        {
            return ModuleResult.FromFileWriteResult(dirRes, $"Не удалось создать каталог '{_paths.EtcSystemdSystemDir}'.");
        }

        string serviceText = SystemdUnitCodec.RenderCustomServiceUnit(request.Spec);
        FileWriteResult svcWrite = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(servicePath, serviceText, "0644", null, null, CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);
        if (!svcWrite.Success)
        {
            return ModuleResult.FromFileWriteResult(svcWrite, $"Не удалось записать файл службы '{servicePath}'.");
        }

        string? existingTimer = await ReadOptionalTextFileAsync(timerPath, session, ct).ConfigureAwait(false);
        if (request.Spec.AttachTimer)
        {
            if (existingTimer is not null && !SystemdUnitCodec.IsManagedCustomUnit(existingTimer))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Таймер '{timerUnit}' уже существует и не управляется UTools.");
            }

            string timerText = SystemdUnitCodec.RenderCustomTimerUnit(request.Spec);
            FileWriteResult tmrWrite = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(timerPath, timerText, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!tmrWrite.Success)
            {
                return ModuleResult.FromFileWriteResult(tmrWrite, $"Не удалось записать файл таймера '{timerPath}'.");
            }
        }
        else if (existingTimer is not null && SystemdUnitCodec.IsManagedCustomUnit(existingTimer))
        {
            if (!_paths.SkipSystemctlMutations)
            {
                _ = await RunSystemctlSudoAsync(["disable", "--now", timerUnit], session, ct).ConfigureAwait(false);
            }

            _ = await _fileAccessor.DeleteFileAsync(timerPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }

        if (_paths.SkipSystemctlMutations)
        {
            return ModuleResult.Ok();
        }

        CommandResult reloadRes = await RunSystemctlSudoAsync(["daemon-reload"], session, ct).ConfigureAwait(false);
        if (!reloadRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(reloadRes, "Файлы службы сохранены, но daemon-reload завершился с ошибкой.");
        }

        InvalidateUnitFilesCache();

        if (request.EnableAndStartNow)
        {
            if (request.Spec.AttachTimer)
            {
                CommandResult tmrEnable = await RunSystemctlSudoAsync(["enable", "--now", timerUnit], session, ct).ConfigureAwait(false);
                if (!tmrEnable.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(tmrEnable, $"Не удалось включить таймер '{timerUnit}'.");
                }
            }
            else
            {
                string[] actArgs = request.IsUpdate ? ["restart", serviceUnit] : ["enable", "--now", serviceUnit];
                CommandResult svcEnable = await RunSystemctlSudoAsync(actArgs, session, ct).ConfigureAwait(false);
                if (!svcEnable.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(svcEnable, $"Не удалось запустить службу '{serviceUnit}'.");
                }
            }
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> DeleteCustomServiceAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult sudoCheck = RequireSudoOrFail(session);
        if (!sudoCheck.Succeeded)
        {
            return sudoCheck;
        }

        ModuleResult unitCheck = ServiceValidators.ValidateUnitName(unitName, serviceOnly: true);
        if (!unitCheck.Succeeded)
        {
            return unitCheck;
        }

        string serviceUnit = unitName.Trim();
        string slug = ServiceValidators.NormalizeSlug(serviceUnit);
        string timerUnit = $"{slug}.timer";
        string servicePath = _paths.GetEtcUnitFile(serviceUnit);
        string timerPath = _paths.GetEtcUnitFile(timerUnit);

        string? existingService = await ReadOptionalTextFileAsync(servicePath, session, ct).ConfigureAwait(false);
        if (existingService is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Служба '{serviceUnit}' не найдена.");
        }

        if (!SystemdUnitCodec.IsManagedCustomUnit(existingService))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Служба '{serviceUnit}' не содержит метку UTools и не может быть удалена.");
        }

        string? existingTimer = await ReadOptionalTextFileAsync(timerPath, session, ct).ConfigureAwait(false);
        bool hasManagedTimer = existingTimer is not null && SystemdUnitCodec.IsManagedCustomUnit(existingTimer);

        if (!_paths.SkipSystemctlMutations)
        {
            if (hasManagedTimer)
            {
                _ = await RunSystemctlSudoAsync(["disable", "--now", timerUnit], session, ct).ConfigureAwait(false);
            }

            _ = await RunSystemctlSudoAsync(["disable", "--now", serviceUnit], session, ct).ConfigureAwait(false);
        }

        if (hasManagedTimer)
        {
            _ = await _fileAccessor.DeleteFileAsync(timerPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }

        FileWriteResult delSvc = await _fileAccessor.DeleteFileAsync(
            servicePath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        if (!delSvc.Success)
        {
            return ModuleResult.FromFileWriteResult(delSvc, $"Не удалось удалить файл службы '{servicePath}'.");
        }

        string overridePath = _paths.GetOverrideFile(serviceUnit);
        string? existingOverride = await ReadOptionalTextFileAsync(overridePath, session, ct).ConfigureAwait(false);
        if (existingOverride is not null && SystemdUnitCodec.IsManagedOverrideFile(existingOverride))
        {
            _ = await _fileAccessor.DeleteFileAsync(overridePath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }

        if (!_paths.SkipSystemctlMutations)
        {
            _ = await RunSystemctlSudoAsync(["daemon-reload"], session, ct).ConfigureAwait(false);
            _ = await RunSystemctlSudoAsync(["reset-failed", serviceUnit], session, ct).ConfigureAwait(false);
            InvalidateUnitFilesCache();
        }

        return ModuleResult.Ok();
    }

    // ---------- Private Helpers ----------

    private void InvalidateUnitFilesCache()
    {
        lock (_sampleLock)
        {
            _unitFilesCacheExpiresUtc = DateTimeOffset.MinValue;
        }
    }

    private async Task<(Dictionary<string, string> ServiceStates, int TimerCount)> GetUnitFileStatesAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        lock (_sampleLock)
        {
            if (_serviceUnitFilesCache is not null && nowUtc < _unitFilesCacheExpiresUtc)
            {
                return (_serviceUnitFilesCache, _timerUnitFilesCountCache);
            }
        }

        Task<CommandResult> serviceFilesTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["list-unit-files", "--type=service", "--no-legend", "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);

        Task<CommandResult> timerFilesTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["list-unit-files", "--type=timer", "--no-legend", "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);

        await Task.WhenAll(serviceFilesTask, timerFilesTask).ConfigureAwait(false);

        Dictionary<string, string> serviceStates = SystemdOutputParser.ParseListUnitFiles(serviceFilesTask.Result.StdOut);
        int timerCount = SystemdOutputParser.ParseListUnitFiles(timerFilesTask.Result.StdOut).Count;

        if (serviceFilesTask.Result.IsSuccess && timerFilesTask.Result.IsSuccess)
        {
            lock (_sampleLock)
            {
                _serviceUnitFilesCache = serviceStates;
                _timerUnitFilesCountCache = timerCount;
                _unitFilesCacheExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(20);
            }
        }

        return (serviceStates, timerCount);
    }

    private ServiceSummaryDto BuildServiceSummary(
        string unitName,
        IReadOnlyDictionary<string, string>? props,
        string? listFileState,
        double bootUptimeSec,
        DateTimeOffset nowUtc,
        int cpuCount)
    {
        string description = props is not null
            ? (SystemdOutputParser.GetCleanString(props, "Description") ?? unitName)
            : unitName;
        string loadState = props is not null ? (SystemdOutputParser.GetCleanString(props, "LoadState") ?? "unloaded") : "unloaded";
        string activeState = props is not null ? (SystemdOutputParser.GetCleanString(props, "ActiveState") ?? "inactive") : "inactive";
        string subState = props is not null ? (SystemdOutputParser.GetCleanString(props, "SubState") ?? "dead") : "dead";
        string unitFileState = !string.IsNullOrWhiteSpace(listFileState)
            ? listFileState.Trim()
            : (props is not null ? (SystemdOutputParser.GetCleanString(props, "UnitFileState") ?? "static") : "static");

        ServiceActiveCategory activeCategory = SystemdOutputParser.ParseActiveCategory(activeState, subState);
        ServiceEnablementCategory enablementCategory = SystemdOutputParser.ParseEnablementCategory(unitFileState);

        int? mainPid = props is not null ? SystemdOutputParser.ParseNullableInt(props, "MainPID") : null;
        if (mainPid is <= 0)
        {
            mainPid = null;
        }

        long? uptimeSec = null;
        if (props is not null && activeCategory is ServiceActiveCategory.ActiveRunning or ServiceActiveCategory.ActiveExited)
        {
            long? enterMonoUsec = SystemdOutputParser.ParseNullableLong(props, "ActiveEnterTimestampMonotonic");
            if (enterMonoUsec is > 0 && bootUptimeSec > 0)
            {
                double diff = bootUptimeSec - (enterMonoUsec.Value / 1_000_000.0);
                if (diff >= 0)
                {
                    uptimeSec = (long)Math.Round(diff);
                }
            }
        }

        int? execMainStatus = props is not null ? SystemdOutputParser.ParseNullableInt(props, "ExecMainStatus") : null;
        bool canReload = props is not null && SystemdOutputParser.ParseBool(props, "CanReload");
        bool isTemplate = ServiceValidators.IsTemplateUnitDefinition(unitName);

        (bool isProtected, string? protectionReason) = ServiceValidators.CheckProtectedCriticalUnit(unitName);

        string etcUnitPath = _paths.GetEtcUnitFile(unitName);
        bool isManagedCustom = File.Exists(etcUnitPath) && SystemdUnitCodec.IsManagedCustomUnit(TryReadHeaderSnippet(etcUnitPath));

        string overridePath = _paths.GetOverrideFile(unitName);
        bool hasOverride = File.Exists(overridePath) && SystemdUnitCodec.IsManagedOverrideFile(TryReadHeaderSnippet(overridePath));

        double cpuPct = 0;
        double? cpuTotalSec = null;
        long? memCurrent = null;
        long? memMax = null;
        int? procCount = null;

        if (props is not null && activeCategory is ServiceActiveCategory.ActiveRunning or ServiceActiveCategory.ActiveExited or ServiceActiveCategory.ReloadingOrTransitioning)
        {
            string? cgroupDir = ResolveCgroupDir(SystemdOutputParser.GetCleanString(props, "ControlGroup"), mainPid);
            List<int> pids = ReadServicePids(cgroupDir, mainPid);
            ParsedCgroupCpuStat cgCpu = cgroupDir is not null
                ? SystemdOutputParser.ParseCgroupCpuStat(TryReadText(Path.Combine(cgroupDir, "cpu.stat")))
                : new ParsedCgroupCpuStat(null, null, null, null);
            long? cpuNs = cgCpu.UsageUsec.HasValue
                ? cgCpu.UsageUsec.Value * 1000L
                : SystemdOutputParser.ParseNullableLong(props, "CPUUsageNSec");

            if (cpuNs.HasValue)
            {
                cpuTotalSec = Math.Round(cpuNs.Value / 1_000_000_000.0, 2);
                lock (_sampleLock)
                {
                    if (_telemetrySamples.TryGetValue(unitName, out TelemetrySample? prev) &&
                        prev.CpuUsageNs.HasValue &&
                        cpuNs.Value >= prev.CpuUsageNs.Value)
                    {
                        double elapsedSec = (nowUtc - prev.SampledAtUtc).TotalSeconds;
                        if (elapsedSec is >= 0.15 and <= 20.0)
                        {
                            double deltaSec = (cpuNs.Value - prev.CpuUsageNs.Value) / 1_000_000_000.0;
                            cpuPct = Math.Round(Math.Clamp((deltaSec / (elapsedSec * cpuCount)) * 100.0, 0.0, 100.0), 2);
                        }
                    }

                    _telemetrySamples[unitName] = new TelemetrySample(cpuNs, null, null, nowUtc);
                }
            }

            memCurrent = ReadNullableLongFile(cgroupDir, "memory.current")
                ?? SystemdOutputParser.ParseNullableLong(props, "MemoryCurrent");
            if (memCurrent is null && activeCategory == ServiceActiveCategory.ActiveRunning)
            {
                long rssSum = 0;
                foreach (int pid in pids)
                {
                    long? rss = SystemdOutputParser.ParseProcStatmRssBytes(TryReadText($"/proc/{pid}/statm"));
                    if (rss.HasValue)
                    {
                        rssSum += rss.Value;
                    }
                }

                if (rssSum > 0)
                {
                    memCurrent = rssSum;
                }
            }

            memMax = ReadCgroupMaxFile(cgroupDir, "memory.max")
                ?? SystemdOutputParser.ParseNullableLong(props, "MemoryMax");
            procCount = pids.Count > 0
                ? pids.Count
                : (activeCategory == ServiceActiveCategory.ActiveExited ? 0 : null);
        }

        string shortName = unitName.EndsWith(".service", StringComparison.Ordinal)
            ? unitName[..^".service".Length]
            : unitName;

        return new ServiceSummaryDto(
            UnitName: unitName,
            ShortName: shortName,
            Description: description,
            LoadState: loadState,
            ActiveState: activeState,
            SubState: subState,
            UnitFileState: unitFileState,
            ActiveCategory: activeCategory,
            EnablementCategory: enablementCategory,
            MainPid: mainPid,
            UptimeSeconds: uptimeSec,
            ExecMainStatus: execMainStatus,
            CpuUsagePercent: cpuPct,
            CpuTotalSeconds: cpuTotalSec,
            MemoryCurrentBytes: memCurrent,
            MemoryMaxBytes: memMax,
            ProcessCount: procCount,
            IsTemplate: isTemplate,
            IsProtectedCritical: isProtected,
            ProtectionReason: protectionReason,
            IsManagedByUTools: isManagedCustom,
            HasUToolsOverride: hasOverride,
            CanReload: canReload);
    }

    private string? ResolveCgroupDir(string? controlGroup, int? mainPid = null)
    {
        if (!string.IsNullOrWhiteSpace(controlGroup))
        {
            string rel = controlGroup.Trim().TrimStart('/');
            if (rel.Length > 0 && !rel.Contains("..", StringComparison.Ordinal))
            {
                string candidate = Path.Combine(_paths.CgroupRootDir, rel);
                if (Directory.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        if (mainPid is > 0)
        {
            string? procCgroup = TryReadText($"/proc/{mainPid.Value}/cgroup");
            if (!string.IsNullOrWhiteSpace(procCgroup))
            {
                foreach (string rawLine in procCgroup.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!rawLine.StartsWith("0::", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    string procRel = rawLine[3..].Trim().TrimStart('/');
                    if (procRel.Length > 0 && !procRel.Contains("..", StringComparison.Ordinal))
                    {
                        string candidate = Path.Combine(_paths.CgroupRootDir, procRel);
                        if (Directory.Exists(candidate))
                        {
                            return candidate;
                        }
                    }

                    break;
                }
            }
        }

        return null;
    }

    private static List<int> ReadServicePids(string? cgroupDir, int? mainPid)
    {
        var pids = new HashSet<int>();
        if (cgroupDir is not null)
        {
            ReadCgroupProcsRecursive(cgroupDir, pids, maxDepth: 2);
        }

        if (mainPid is > 0)
        {
            pids.Add(mainPid.Value);
        }

        return pids.OrderBy(p => p).ToList();
    }

    private static void ReadCgroupProcsRecursive(string dir, HashSet<int> pids, int maxDepth)
    {
        string? procsText = TryReadText(Path.Combine(dir, "cgroup.procs"));
        if (!string.IsNullOrWhiteSpace(procsText))
        {
            foreach (string line in procsText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (int.TryParse(line, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid) && pid > 0)
                {
                    pids.Add(pid);
                }
            }
        }

        if (maxDepth <= 0)
        {
            return;
        }

        try
        {
            foreach (string subDir in Directory.EnumerateDirectories(dir))
            {
                ReadCgroupProcsRecursive(subDir, pids, maxDepth - 1);
            }
        }
        catch
        {
            // Ignore unreadable or vanished sub-cgroups.
        }
    }

    private static Dictionary<int, ProcRawSnapshot> ReadProcSnapshots(IEnumerable<int> pids)
    {
        var map = new Dictionary<int, ProcRawSnapshot>();
        foreach (int pid in pids)
        {
            ParsedProcStat? stat = SystemdOutputParser.ParseProcStat(TryReadText($"/proc/{pid}/stat"));
            if (stat is null)
            {
                continue;
            }

            ParsedProcStatus status = SystemdOutputParser.ParseProcStatus(TryReadText($"/proc/{pid}/status"));
            long rss = status.VmRssBytes
                ?? SystemdOutputParser.ParseProcStatmRssBytes(TryReadText($"/proc/{pid}/statm"))
                ?? 0;

            map[pid] = new ProcRawSnapshot(
                Pid: pid,
                ParentPid: stat.ParentPid,
                Name: stat.Comm,
                CpuTicks: stat.UtimeTicks + stat.StimeTicks,
                Threads: status.Threads ?? 1,
                RssBytes: rss,
                Uid: status.Uid);
        }

        return map;
    }

    private static List<ServiceProcessDto> BuildProcessTree(
        IReadOnlyDictionary<int, ProcRawSnapshot> sample1,
        IReadOnlyDictionary<int, ProcRawSnapshot> sample2,
        double elapsedSec,
        int cpuCount,
        int? mainPid,
        IReadOnlyDictionary<int, string> uidMap,
        IReadOnlyDictionary<int, List<string>> endpointsByPid)
    {
        if (sample2.Count == 0)
        {
            return [];
        }

        var children = new Dictionary<int, List<int>>();
        var roots = new List<int>();
        foreach (ProcRawSnapshot proc in sample2.Values.OrderBy(p => p.Pid))
        {
            if (proc.ParentPid != proc.Pid && sample2.ContainsKey(proc.ParentPid))
            {
                if (!children.TryGetValue(proc.ParentPid, out List<int>? list))
                {
                    list = [];
                    children[proc.ParentPid] = list;
                }

                list.Add(proc.Pid);
            }
            else
            {
                roots.Add(proc.Pid);
            }
        }

        roots.Sort((a, b) =>
        {
            bool aMain = mainPid.HasValue && a == mainPid.Value;
            bool bMain = mainPid.HasValue && b == mainPid.Value;
            if (aMain != bMain) return aMain ? -1 : 1;
            return a.CompareTo(b);
        });

        var result = new List<ServiceProcessDto>(sample2.Count);
        var visited = new HashSet<int>();

        void Dfs(int pid, int depth)
        {
            if (!visited.Add(pid) || !sample2.TryGetValue(pid, out ProcRawSnapshot? p))
            {
                return;
            }

            double cpuPct = 0;
            if (elapsedSec > 0 && sample1.TryGetValue(pid, out ProcRawSnapshot? prev) && p.CpuTicks >= prev.CpuTicks)
            {
                double deltaSec = (p.CpuTicks - prev.CpuTicks) / 100.0;
                cpuPct = Math.Round(Math.Clamp((deltaSec / (elapsedSec * cpuCount)) * 100.0, 0.0, 100.0), 2);
            }

            string cmdline = ReadProcCmdline(pid, p.Name);
            string user = p.Uid.HasValue && uidMap.TryGetValue(p.Uid.Value, out string? name)
                ? name
                : (p.Uid?.ToString(CultureInfo.InvariantCulture) ?? "—");
            IReadOnlyList<string> endpoints = endpointsByPid.TryGetValue(pid, out List<string>? ep)
                ? ep
                : [];

            result.Add(new ServiceProcessDto(
                Pid: p.Pid,
                ParentPid: p.ParentPid,
                Depth: depth,
                IsMainPid: mainPid.HasValue && p.Pid == mainPid.Value,
                Name: p.Name,
                CommandLine: cmdline,
                User: user,
                Threads: p.Threads,
                RssBytes: p.RssBytes,
                CpuUsagePercent: cpuPct,
                ListeningEndpoints: endpoints));

            if (children.TryGetValue(pid, out List<int>? kids))
            {
                foreach (int kid in kids)
                {
                    Dfs(kid, depth + 1);
                }
            }
        }

        foreach (int root in roots)
        {
            Dfs(root, 0);
        }

        return result;
    }

    private TimerOriginKind DetermineTimerOrigin(string timerUnitName)
    {
        string etcTimerPath = _paths.GetEtcUnitFile(timerUnitName);
        if (File.Exists(etcTimerPath) && SystemdUnitCodec.IsManagedCustomUnit(TryReadHeaderSnippet(etcTimerPath)))
        {
            return TimerOriginKind.UToolsService;
        }

        if (timerUnitName.StartsWith("utools-backup-", StringComparison.OrdinalIgnoreCase))
        {
            return TimerOriginKind.UToolsBackup;
        }

        return TimerOriginKind.System;
    }

    private long GetRamTotalBytes(DateTimeOffset nowUtc)
    {
        lock (_sampleLock)
        {
            if (_ramTotalBytesCache > 0 && nowUtc < _ramCacheExpiresUtc)
            {
                return _ramTotalBytesCache;
            }
        }

        long total = SystemdOutputParser.ParseMemTotalBytes(TryReadText("/proc/meminfo"));
        lock (_sampleLock)
        {
            _ramTotalBytesCache = total;
            _ramCacheExpiresUtc = nowUtc.AddMinutes(5);
        }

        return total;
    }

    private IReadOnlyDictionary<int, string> GetUidToNameMap(DateTimeOffset nowUtc)
    {
        lock (_sampleLock)
        {
            if (_uidToNameCache is not null && nowUtc < _uidCacheExpiresUtc)
            {
                return _uidToNameCache;
            }
        }

        var map = new Dictionary<int, string>();
        string? passwd = TryReadText("/etc/passwd");
        if (!string.IsNullOrWhiteSpace(passwd))
        {
            foreach (string line in passwd.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = line.Split(':');
                if (parts.Length >= 3 && int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid))
                {
                    map[uid] = parts[0];
                }
            }
        }

        lock (_sampleLock)
        {
            _uidToNameCache = map;
            _uidCacheExpiresUtc = nowUtc.AddSeconds(60);
        }

        return map;
    }

    private async Task<string?> ReadOptionalTextFileAsync(string path, UserExecutionSession session, CancellationToken ct)
    {
        string? direct = TryReadText(path);
        if (direct is not null)
        {
            return direct;
        }

        if (!CanSudo(session))
        {
            return null;
        }

        LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        if (!meta.Exists || meta.Kind != LinuxPathKind.RegularFile)
        {
            return null;
        }

        return await _fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
    }

    private async Task<CommandResult> RunSystemctlSudoAsync(IReadOnlyList<string> args, UserExecutionSession session, CancellationToken ct)
    {
        return await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = args,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Timeout = TimeSpan.FromSeconds(30)
            },
            session,
            ct).ConfigureAwait(false);
    }

    private static bool CanSudo(UserExecutionSession session) =>
        session.Capabilities is { IsRoot: true } or { CanSudo: true };

    private static ModuleResult RequireSudoOrFail(UserExecutionSession session)
    {
        if (!CanSudo(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                "Для управления службами и изменения файлов systemd требуются права sudo.");
        }

        return ModuleResult.Ok();
    }

    private static string ReadProcCmdline(int pid, string fallbackName)
    {
        try
        {
            byte[] bytes = File.ReadAllBytes($"/proc/{pid}/cmdline");
            if (bytes.Length == 0)
            {
                return $"[{fallbackName}]";
            }

            string text = System.Text.Encoding.UTF8.GetString(bytes)
                .Replace('\0', ' ')
                .Trim();
            return text.Length > 0 ? text : $"[{fallbackName}]";
        }
        catch
        {
            return fallbackName;
        }
    }

    private static string? TryReadHeaderSnippet(string path)
    {
        try
        {
            using var reader = new StreamReader(path);
            var lines = new List<string>(6);
            for (int i = 0; i < 6 && reader.ReadLine() is { } line; i++)
            {
                lines.Add(line);
            }

            return string.Join('\n', lines);
        }
        catch
        {
            return null;
        }
    }

    private static string? TryReadText(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch
        {
            return null;
        }
    }

    private static long? ReadNullableLongFile(string? dir, string fileName)
    {
        if (dir is null)
        {
            return null;
        }

        string? text = TryReadText(Path.Combine(dir, fileName));
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        return long.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long val) ? val : null;
    }

    private static int? ReadNullableIntFile(string? dir, string fileName)
    {
        long? val = ReadNullableLongFile(dir, fileName);
        return val is >= int.MinValue and <= int.MaxValue ? (int)val.Value : null;
    }

    private static long? ReadCgroupMaxFile(string? dir, string fileName) =>
        dir is null ? null : SystemdOutputParser.ParseCgroupMaxLong(TryReadText(Path.Combine(dir, fileName)));

    private static int? ReadCgroupMaxIntFile(string? dir, string fileName)
    {
        long? val = ReadCgroupMaxFile(dir, fileName);
        return val is >= int.MinValue and <= int.MaxValue ? (int)val.Value : null;
    }
}
