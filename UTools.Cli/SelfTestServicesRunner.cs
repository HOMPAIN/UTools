using System.Diagnostics;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Services;
using UTools.Modules.Services.Internal;

namespace UTools.Cli;

internal sealed class SelfTestServicesRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IServiceManagementService _serviceManager;

    public SelfTestServicesRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IServiceManagementService serviceManager)
    {
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _serviceManager = serviceManager;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: ServiceValidators
        results.Add(await RunCaseAsync(1, "ServiceValidators (unit names, slugs, collisions, ExecStart, env, limits, calendar)", () =>
        {
            if (!ServiceValidators.ValidateUnitName("ssh.service", serviceOnly: true).Succeeded)
                return Task.FromResult((false, "Valid service name rejected."));
            if (!ServiceValidators.ValidateUnitName("serial-getty@ttyS0.service", serviceOnly: true).Succeeded)
                return Task.FromResult((false, "Valid template instance rejected."));
            if (ServiceValidators.ValidateUnitName("../evil.service", serviceOnly: true).Succeeded)
                return Task.FromResult((false, "Traversal unit name accepted."));
            if (ServiceValidators.ValidateUnitName("foo.timer", serviceOnly: true).Succeeded)
                return Task.FromResult((false, "Timer accepted when serviceOnly=true."));
            if (!ServiceValidators.ValidateServiceSlug("my-worker_01").Succeeded)
                return Task.FromResult((false, "Valid slug rejected."));
            if (ServiceValidators.ValidateServiceSlug("utools").Succeeded ||
                ServiceValidators.ValidateServiceSlug("utools-backup-daily").Succeeded)
                return Task.FromResult((false, "Reserved slug accepted."));
            if (!ServiceValidators.ValidateExecStart("/usr/bin/python3 /opt/app.py").Succeeded ||
                ServiceValidators.ValidateExecStart("python3 app.py").Succeeded ||
                ServiceValidators.ValidateExecStart("/bin/echo\nrm -rf /").Succeeded)
                return Task.FromResult((false, "ExecStart validation mismatch."));
            if (!ServiceValidators.ValidateWorkingDirectory("/opt/app").Succeeded ||
                ServiceValidators.ValidateWorkingDirectory("/opt/../etc").Succeeded)
                return Task.FromResult((false, "WorkingDirectory validation mismatch."));
            if (!ServiceValidators.ValidateEnvironmentVariables([new ServiceEnvVarDto("APP_MODE", "prod")]).Succeeded ||
                ServiceValidators.ValidateEnvironmentVariables([new ServiceEnvVarDto("1BAD", "x")]).Succeeded)
                return Task.FromResult((false, "Env validation mismatch."));
            if (!ServiceValidators.ValidateLimits(5, 256, 100, 128, 0).Succeeded ||
                ServiceValidators.ValidateLimits(0, null, null, null, null).Succeeded ||
                ServiceValidators.ValidateLimits(null, 8, null, null, null).Succeeded)
                return Task.FromResult((false, "Limits validation mismatch."));
            if (!ServiceValidators.ValidateCalendarExpression("*-*-* 03:30:00").Succeeded ||
                ServiceValidators.ValidateCalendarExpression("daily;id").Succeeded)
                return Task.FromResult((false, "Calendar validation mismatch."));

            return Task.FromResult((true, "All validator checks passed."));
        }).ConfigureAwait(false));

        // Case 2: SystemdOutputParser
        results.Add(await RunCaseAsync(2, "SystemdOutputParser (show blocks, list-unit-files, cgroup, /proc/stat, ss, analyze)", () =>
        {
            const string showSample =
                "Id=ssh.service\nDescription=OpenBSD Secure Shell\nActiveState=active\nSubState=running\nMemoryCurrent=18446744073709551615\n\n" +
                "Id=cron.service\nDescription=Cron\nActiveState=failed\nSubState=failed\n";
            List<Dictionary<string, string>> blocks = SystemdOutputParser.ParseSystemctlShowBlocks(showSample);
            if (blocks.Count != 2 || SystemdOutputParser.ParseNullableLong(blocks[0], "MemoryCurrent") is not null)
                return Task.FromResult((false, "systemctl show block or infinity parsing failed."));

            Dictionary<string, string> files = SystemdOutputParser.ParseListUnitFiles("ssh.service enabled enabled\nfoo.service disabled disabled\n");
            if (files.Count != 2 || files["ssh.service"] != "enabled")
                return Task.FromResult((false, "list-unit-files parsing failed."));

            ParsedCgroupCpuStat cpu = SystemdOutputParser.ParseCgroupCpuStat("usage_usec 150000\nuser_usec 100000\nsystem_usec 50000\nnr_throttled 3\n");
            if (cpu.UsageUsec != 150000 || cpu.NrThrottled != 3)
                return Task.FromResult((false, "cpu.stat parsing failed."));

            if (SystemdOutputParser.ParseCgroupMemoryEventsOomKill("low 0\noom_kill 2\n") != 2)
                return Task.FromResult((false, "memory.events oom_kill parsing failed."));

            ParsedCgroupIoStat io = SystemdOutputParser.ParseCgroupIoStat("179:0 rbytes=1024 wbytes=2048\n8:0 rbytes=512 wbytes=256\n");
            if (io.ReadBytes != 1536 || io.WriteBytes != 2304)
                return Task.FromResult((false, "io.stat parsing failed."));

            ParsedProcStat? pStat = SystemdOutputParser.ParseProcStat("42 (my (weird) proc) S 1 42 42 0 -1 4194304 100 0 0 0 120 30 0 0 20 0 1 0 1000");
            if (pStat is null || pStat.Pid != 42 || pStat.Comm != "my (weird) proc" || pStat.ParentPid != 1 || pStat.UtimeTicks != 120 || pStat.StimeTicks != 30)
                return Task.FromResult((false, "/proc/<pid>/stat parsing failed for spaced comm."));

            const string ssSample = "tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=101,fd=6),(\"nginx\",pid=102,fd=6))";
            Dictionary<int, List<string>> eps = SystemdOutputParser.ParseSsListeningEndpointsByPid(ssSample);
            if (!eps.ContainsKey(101) || !eps.ContainsKey(102) || eps[101][0] != "TCP 0.0.0.0:80")
                return Task.FromResult((false, "Multi-PID ss socket parsing failed."));

            ParsedAnalyzeTime at = SystemdOutputParser.ParseSystemdAnalyzeTime("Startup finished in 2.500s (kernel) + 1.200s (initrd) + 8.300s (userspace) = 12.000s");
            if (!at.IsBootFinished || at.KernelSeconds != 2.5 || at.InitrdSeconds != 1.2 || at.UserspaceSeconds != 8.3 || at.TotalSeconds != 12.0)
                return Task.FromResult((false, "systemd-analyze time parsing failed."));

            List<(string UnitName, double DurationSeconds)> blame = SystemdOutputParser.ParseSystemdAnalyzeBlame("1min 77ms NetworkManager-wait-online.service\n8.052s blueman-mechanism.service\n450ms fast.service\n");
            if (blame.Count != 3 || blame[0].DurationSeconds != 60.077 || blame[1].DurationSeconds != 8.052 || blame[2].DurationSeconds != 0.45)
                return Task.FromResult((false, "systemd-analyze blame parsing failed."));

            List<ParsedListUnitRow> listRows = SystemdOutputParser.ParseListUnitsPlain("● ssh.service loaded active running OpenBSD Secure Shell\nalsa-restore.service loaded active exited Save/Restore Sound Card State\n");
            if (listRows.Count != 2 || listRows[0].UnitName != "ssh.service" || listRows[0].Description != "OpenBSD Secure Shell" || listRows[1].SubState != "exited")
                return Task.FromResult((false, "list-units --plain parsing failed."));

            return Task.FromResult((true, "All parser checks passed."));
        }).ConfigureAwait(false));

        // Case 3: SystemdUnitCodec round-trip
        results.Add(await RunCaseAsync(3, "SystemdUnitCodec (override & custom service+timer round-trip and marker check)", () =>
        {
            var ov = new ServiceOverrideConfigDto(
                Exists: true,
                RestartPolicy: ServiceRestartPolicy.Always,
                RestartSec: 10,
                MemoryMaxMegabytes: 512,
                CpuQuotaPercent: 75,
                TasksMax: 128,
                Nice: 5,
                EnvironmentVariables: [new ServiceEnvVarDto("MSG", "hello \"world\" %1 \\path")]);
            string ovText = SystemdUnitCodec.RenderOverrideDropIn(ov);
            if (!SystemdUnitCodec.IsManagedOverrideFile(ovText) || SystemdUnitCodec.IsManagedCustomUnit(ovText))
                return Task.FromResult((false, "Override header marker mismatch."));
            ServiceOverrideConfigDto ovBack = SystemdUnitCodec.ParseOverrideDropIn(ovText);
            if (ovBack.RestartPolicy != ServiceRestartPolicy.Always || ovBack.RestartSec != 10 ||
                ovBack.MemoryMaxMegabytes != 512 || ovBack.CpuQuotaPercent != 75 ||
                ovBack.TasksMax != 128 || ovBack.Nice != 5 ||
                ovBack.EnvironmentVariables.Count != 1 || ovBack.EnvironmentVariables[0].Value != "hello \"world\" %1 \\path")
                return Task.FromResult((false, "Override round-trip mismatch."));

            var spec = new CustomServiceSpecDto(
                ServiceSlug: "demo-task",
                UnitName: "demo-task.service",
                Description: "Demo task",
                ExecStart: "/usr/bin/env bash -c 'echo ok'",
                WorkingDirectory: "/opt/demo",
                RunAsUser: "nobody",
                RunAsGroup: "nogroup",
                ServiceType: CustomServiceType.Oneshot,
                RestartPolicy: ServiceRestartPolicy.OnFailure,
                RestartSec: 15,
                AfterNetworkOnline: true,
                MemoryMaxMegabytes: 256,
                CpuQuotaPercent: 50,
                EnvironmentVariables: [new ServiceEnvVarDto("FOO", "bar")],
                AttachTimer: true,
                TimerOnCalendar: "*-*-* 04:00:00",
                TimerPersistent: true);
            string svcText = SystemdUnitCodec.RenderCustomServiceUnit(spec);
            string tmrText = SystemdUnitCodec.RenderCustomTimerUnit(spec);
            if (!SystemdUnitCodec.IsManagedCustomUnit(svcText) || !SystemdUnitCodec.IsManagedCustomUnit(tmrText))
                return Task.FromResult((false, "Custom unit marker missing."));
            CustomServiceSpecDto specBack = SystemdUnitCodec.ParseCustomServiceUnits("demo-task", svcText, tmrText);
            if (specBack.ExecStart != spec.ExecStart || specBack.WorkingDirectory != "/opt/demo" ||
                specBack.ServiceType != CustomServiceType.Oneshot || !specBack.AttachTimer ||
                specBack.TimerOnCalendar != "*-*-* 04:00:00" || !specBack.AfterNetworkOnline ||
                specBack.EnvironmentVariables.Count != 1 || specBack.EnvironmentVariables[0].Value != "bar")
                return Task.FromResult((false, "Custom service+timer round-trip mismatch."));

            return Task.FromResult((true, "Codec round-trip checks passed."));
        }).ConfigureAwait(false));

        // Case 4: Critical service guardrail
        results.Add(await RunCaseAsync(4, "Critical service guardrail (ssh.service & utools.service protected)", async () =>
        {
            string tempRoot = $"/tmp/utools-debug/services-selftest-guard-{Guid.NewGuid():N}";
            var iso = new LinuxServiceManagementService(
                _commandRunner,
                _fileAccessor,
                new ServicesStoragePaths(tempRoot, tempRoot, tempRoot, "/sys/fs/cgroup", SkipSystemctlMutations: true));

            bool canSudo = session.Capabilities is { IsRoot: true } or { CanSudo: true };
            if (!canSudo)
            {
                ModuleResult denied = await iso.ControlServiceAsync(
                    new ServiceControlRequest("ssh.service", ServiceControlAction.Stop, ConfirmProtectedCritical: false),
                    session,
                    ct).ConfigureAwait(false);
                if (denied.Succeeded || denied.ErrorCode != ModuleErrorCode.PermissionDenied)
                    return (false, $"Expected PermissionDenied for non-sudo caller, got {denied.ErrorCode}.");
                return (true, "Non-sudo caller rejected with PermissionDenied before mutation.");
            }

            foreach ((string unit, ServiceControlAction action) in new[]
            {
                ("ssh.service", ServiceControlAction.Stop),
                ("ssh.service", ServiceControlAction.Disable),
                ("utools.service", ServiceControlAction.Mask),
                ("utools.service", ServiceControlAction.Restart)
            })
            {
                ModuleResult blocked = await iso.ControlServiceAsync(
                    new ServiceControlRequest(unit, action, ConfirmProtectedCritical: false),
                    session,
                    ct).ConfigureAwait(false);
                if (blocked.Succeeded || blocked.ErrorCode != ModuleErrorCode.ProtectedResource)
                    return (false, $"Expected ProtectedResource for {action} {unit}, got {blocked.ErrorCode}.");
            }

            ModuleResult allowed = await iso.ControlServiceAsync(
                new ServiceControlRequest("ssh.service", ServiceControlAction.Stop, ConfirmProtectedCritical: true),
                session,
                ct).ConfigureAwait(false);
            if (!allowed.Succeeded)
                return (false, $"Confirmed critical action failed in skip-mutation mode: {allowed.ErrorMessage}");

            return (true, "Protected critical service guardrails verified.");
        }).ConfigureAwait(false));

        // Case 5: Live workspace snapshot
        ServicesWorkspaceSnapshotDto? liveSnap = null;
        results.Add(await RunCaseAsync(5, "Live GetWorkspaceSnapshotAsync (two samples for CPU%)", async () =>
        {
            ModuleResult<ServicesWorkspaceSnapshotDto> s1 = await _serviceManager.GetWorkspaceSnapshotAsync(session, includeTemplates: false, ct).ConfigureAwait(false);
            if (!s1.Succeeded || s1.Value is null || !s1.Value.HasSystemd)
                return (false, $"Snapshot 1 failed or systemd unavailable: {s1.ErrorCode} {s1.ErrorMessage}");

            await Task.Delay(250, ct).ConfigureAwait(false);

            ModuleResult<ServicesWorkspaceSnapshotDto> s2 = await _serviceManager.GetWorkspaceSnapshotAsync(session, includeTemplates: false, ct).ConfigureAwait(false);
            if (!s2.Succeeded || s2.Value is null)
                return (false, $"Snapshot 2 failed: {s2.ErrorCode} {s2.ErrorMessage}");

            liveSnap = s2.Value;
            if (liveSnap.TotalCount <= 10)
                return (false, $"Unexpectedly few services: {liveSnap.TotalCount}");
            if (liveSnap.Services.Any(s => s.CpuUsagePercent < 0 || s.CpuUsagePercent > 100))
                return (false, "Out-of-range CpuUsagePercent detected.");

            int withMem = liveSnap.Services.Count(s => s.MemoryCurrentBytes is > 0);
            return (true, $"Total={liveSnap.TotalCount}, Active={liveSnap.ActiveCount}, Failed={liveSnap.FailedCount}, Timers={liveSnap.TimerCount}, WithMem={withMem}");
        }).ConfigureAwait(false));

        // Case 6: Live details & logs
        results.Add(await RunCaseAsync(6, "Live GetServiceDetailsAsync & GetServiceLogsAsync", async () =>
        {
            string? target = liveSnap?.Services.FirstOrDefault(s => s.UnitName == "systemd-journald.service" && s.ActiveCategory == ServiceActiveCategory.ActiveRunning)?.UnitName
                ?? liveSnap?.Services.FirstOrDefault(s => s.UnitName == "ssh.service" && s.ActiveCategory == ServiceActiveCategory.ActiveRunning)?.UnitName
                ?? liveSnap?.Services.FirstOrDefault(s => s.ActiveCategory == ServiceActiveCategory.ActiveRunning && s.MainPid is > 0)?.UnitName;
            if (target is null)
                return (false, "No active running service with MainPID found.");

            ModuleResult<ServiceDetailsDto> dRes = await _serviceManager.GetServiceDetailsAsync(target, session, ct).ConfigureAwait(false);
            if (!dRes.Succeeded || dRes.Value is null)
                return (false, $"Details failed for {target}: {dRes.ErrorCode} {dRes.ErrorMessage}");

            ServiceDetailsDto d = dRes.Value;
            if (d.Processes.Count < 1)
                return (false, $"Expected >=1 process for {target}.");
            if (d.Summary.ProcessCount != d.Processes.Count || d.Telemetry.ProcessCount != d.Processes.Count)
                return (false, $"ProcessCount mismatch for {target}: summary={d.Summary.ProcessCount}, telemetry={d.Telemetry.ProcessCount}, tree={d.Processes.Count}.");
            ServiceSummaryDto? snapTarget = liveSnap?.Services.FirstOrDefault(s => s.UnitName == target);
            if (snapTarget is not null && snapTarget.ProcessCount != d.Processes.Count)
                return (false, $"Snapshot ProcessCount mismatch for {target}: snap={snapTarget.ProcessCount}, tree={d.Processes.Count}.");
            if (d.Telemetry.TasksCurrent.HasValue && d.Telemetry.ProcessCount > d.Telemetry.TasksCurrent.Value)
                return (false, $"ProcessCount ({d.Telemetry.ProcessCount}) exceeds TasksCurrent ({d.Telemetry.TasksCurrent.Value}) for {target}.");
            if (string.IsNullOrWhiteSpace(d.UnitFileContent))
                return (false, $"Empty unit file content for {target}.");
            if (!d.Processes.Any(p => p.IsMainPid) && d.Summary.MainPid.HasValue)
                return (false, $"MainPID {d.Summary.MainPid} not flagged in process tree for {target}.");

            ModuleResult<ServiceLogsDto> lRes = await _serviceManager.GetServiceLogsAsync(
                new ServiceLogQueryRequest(target, Lines: 20, CurrentBootOnly: true, MaxPriority: ServiceLogPriority.All),
                session,
                ct).ConfigureAwait(false);
            if (!lRes.Succeeded || lRes.Value is null)
                return (false, $"Logs failed for {target}: {lRes.ErrorCode} {lRes.ErrorMessage}");

            return (true, $"Unit={target}, Procs={d.Processes.Count}, Tasks={d.Telemetry.TasksCurrent?.ToString() ?? "-"}, RSS={d.Processes.Sum(p => p.RssBytes) / (1024 * 1024)} MiB, CPU={d.Telemetry.CpuUsagePercent:0.0}%, LogLines={lRes.Value.LineCount}");
        }).ConfigureAwait(false));

        // Case 7: Live timers & boot analysis
        results.Add(await RunCaseAsync(7, "Live GetTimersAsync & GetBootAnalysisAsync", async () =>
        {
            ModuleResult<IReadOnlyList<TimerSummaryDto>> tRes = await _serviceManager.GetTimersAsync(session, ct).ConfigureAwait(false);
            if (!tRes.Succeeded || tRes.Value is null)
                return (false, $"GetTimersAsync failed: {tRes.ErrorCode} {tRes.ErrorMessage}");

            ModuleResult<BootAnalysisDto> bRes = await _serviceManager.GetBootAnalysisAsync(session, includeCriticalChain: false, ct).ConfigureAwait(false);
            if (!bRes.Succeeded || bRes.Value is null)
                return (false, $"GetBootAnalysisAsync failed: {bRes.ErrorCode} {bRes.ErrorMessage}");
            if (bRes.Value.IsBootFinished && bRes.Value.BlameEntries.Count == 0)
                return (false, "BootFinished is true but BlameEntries is empty.");

            return (true, $"Timers={tRes.Value.Count}, BootFinished={bRes.Value.IsBootFinished}, BlameEntries={bRes.Value.BlameEntries.Count}");
        }).ConfigureAwait(false));

        // Case 8: Isolated storage mutations
        results.Add(await RunCaseAsync(8, "Isolated storage mutations (custom unit, ownership guard, override)", async () =>
        {
            bool canSudo = session.Capabilities is { IsRoot: true } or { CanSudo: true };
            string tempRoot = $"/tmp/utools-debug/services-selftest-{Guid.NewGuid():N}";
            var isoPaths = new ServicesStoragePaths(
                EtcSystemdSystemDir: $"{tempRoot}/etc-systemd",
                LibSystemdSystemDir: $"{tempRoot}/lib-systemd",
                UsrLibSystemdSystemDir: $"{tempRoot}/usr-lib-systemd",
                CgroupRootDir: "/sys/fs/cgroup",
                SkipSystemctlMutations: true);
            var iso = new LinuxServiceManagementService(_commandRunner, _fileAccessor, isoPaths);

            var spec = new CustomServiceSpecDto(
                ServiceSlug: "utools-selftest-worker",
                UnitName: "utools-selftest-worker.service",
                Description: "Isolated self-test service",
                ExecStart: "/usr/bin/sleep 60",
                WorkingDirectory: "/tmp",
                RunAsUser: "nobody",
                RunAsGroup: null,
                ServiceType: CustomServiceType.Simple,
                RestartPolicy: ServiceRestartPolicy.OnFailure,
                RestartSec: 5,
                AfterNetworkOnline: false,
                MemoryMaxMegabytes: 128,
                CpuQuotaPercent: 25,
                EnvironmentVariables: [new ServiceEnvVarDto("ENV_TEST", "1")],
                AttachTimer: true,
                TimerOnCalendar: "hourly",
                TimerPersistent: true);

            if (!canSudo)
            {
                ModuleResult d1 = await iso.SaveCustomServiceAsync(new SaveCustomServiceRequest(spec, IsUpdate: false), session, ct).ConfigureAwait(false);
                ModuleResult d2 = await iso.SaveServiceOverrideAsync(
                    new SaveServiceOverrideRequest("ssh.service", new ServiceOverrideConfigDto(true, ServiceRestartPolicy.Always, 5, null, null, null, null, [])),
                    session,
                    ct).ConfigureAwait(false);
                if (d1.ErrorCode != ModuleErrorCode.PermissionDenied || d2.ErrorCode != ModuleErrorCode.PermissionDenied)
                    return (false, $"Expected PermissionDenied for non-sudo, got {d1.ErrorCode}/{d2.ErrorCode}.");
                return (true, "Non-sudo caller rejected with PermissionDenied for custom unit and override writes.");
            }

            try
            {
                ModuleResult createRes = await iso.SaveCustomServiceAsync(new SaveCustomServiceRequest(spec, IsUpdate: false), session, ct).ConfigureAwait(false);
                if (!createRes.Succeeded) return (false, $"Create custom failed: {createRes.ErrorMessage}");

                ModuleResult<CustomServiceSpecDto> readRes = await iso.GetCustomServiceSpecAsync("utools-selftest-worker.service", session, ct).ConfigureAwait(false);
                if (!readRes.Succeeded || readRes.Value is null || !readRes.Value.AttachTimer || readRes.Value.MemoryMaxMegabytes != 128)
                    return (false, $"Read custom mismatch: {readRes.ErrorMessage}");

                ModuleResult updRes = await iso.SaveCustomServiceAsync(
                    new SaveCustomServiceRequest(spec with { Description = "Updated desc", AttachTimer = false }, IsUpdate: true),
                    session,
                    ct).ConfigureAwait(false);
                if (!updRes.Succeeded) return (false, $"Update custom failed: {updRes.ErrorMessage}");

                // Unmanaged unit ownership guard
                string unmanagedPath = $"{isoPaths.EtcSystemdSystemDir}/external.service";
                _ = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(unmanagedPath, "[Unit]\nDescription=External\n[Service]\nExecStart=/bin/true\n", "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
                ModuleResult guardDel = await iso.DeleteCustomServiceAsync("external.service", session, ct).ConfigureAwait(false);
                if (guardDel.Succeeded || guardDel.ErrorCode != ModuleErrorCode.ProtectedResource)
                    return (false, $"Expected ProtectedResource when deleting unmanaged unit, got {guardDel.ErrorCode}.");

                // Override save / read / clear
                var ov = new ServiceOverrideConfigDto(true, ServiceRestartPolicy.Always, 7, 256, 80, 64, 1, [new ServiceEnvVarDto("K", "V")]);
                ModuleResult ovSave = await iso.SaveServiceOverrideAsync(new SaveServiceOverrideRequest("utools-selftest-worker.service", ov), session, ct).ConfigureAwait(false);
                if (!ovSave.Succeeded) return (false, $"Override save failed: {ovSave.ErrorMessage}");

                ModuleResult<ServiceOverrideConfigDto> ovRead = await iso.GetServiceOverrideAsync("utools-selftest-worker.service", session, ct).ConfigureAwait(false);
                if (!ovRead.Succeeded || ovRead.Value is null || !ovRead.Value.Exists || ovRead.Value.MemoryMaxMegabytes != 256)
                    return (false, $"Override read mismatch: {ovRead.ErrorMessage}");

                ModuleResult ovDel = await iso.RemoveServiceOverrideAsync("utools-selftest-worker.service", false, session, ct).ConfigureAwait(false);
                if (!ovDel.Succeeded) return (false, $"Override delete failed: {ovDel.ErrorMessage}");

                ModuleResult delRes = await iso.DeleteCustomServiceAsync("utools-selftest-worker.service", session, ct).ConfigureAwait(false);
                if (!delRes.Succeeded) return (false, $"Delete custom failed: {delRes.ErrorMessage}");

                return (true, "All isolated sudo mutations (create/read/update/guard/override/delete) passed.");
            }
            finally
            {
                _ = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "rm",
                        Arguments = ["-rf", tempRoot],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                        Timeout = TimeSpan.FromSeconds(10)
                    },
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }
        }).ConfigureAwait(false));

        int passed = results.Count(c => c.Passed);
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
            return new SelfTestCaseOutput(id, name, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), $"Exception: {ex.Message}");
        }
    }
}
