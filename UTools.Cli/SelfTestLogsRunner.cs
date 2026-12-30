using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Logs;
using UTools.Modules.Logs.Internal;

namespace UTools.Cli;

internal sealed class SelfTestLogsRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly ILogManagementService _logService;

    public SelfTestLogsRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        ILogManagementService logService)
    {
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _logService = logService;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: Validators
        results.Add(await RunCaseAsync(1, "LogsValidators (limits, units, bootId, queries)", () =>
        {
            if (!LogsValidators.ValidateJournaldLimits(256, 64, 14).Succeeded ||
                LogsValidators.ValidateJournaldLimits(4, null, null).Succeeded ||
                LogsValidators.ValidateJournaldLimits(null, 2, null).Succeeded ||
                LogsValidators.ValidateJournaldLimits(null, null, 0).Succeeded)
                return Task.FromResult((false, "Journald limit validation mismatch."));

            if (!LogsValidators.ValidateCoredumpMaxUse(128).Succeeded ||
                LogsValidators.ValidateCoredumpMaxUse(4).Succeeded)
                return Task.FromResult((false, "Coredump limit validation mismatch."));

            if (!LogsValidators.ValidateUnitOrSource("ssh.service").Succeeded ||
                !LogsValidators.ValidateUnitOrSource("utools-backup@1.timer").Succeeded ||
                LogsValidators.ValidateUnitOrSource("bad;rm -rf /").Succeeded)
                return Task.FromResult((false, "Unit name validation mismatch."));

            if (!LogsValidators.ValidateQueryRequest(new LogQueryRequest(Limit: 200)).Succeeded ||
                LogsValidators.ValidateQueryRequest(new LogQueryRequest(Limit: 5)).Succeeded ||
                LogsValidators.ValidateQueryRequest(new LogQueryRequest(Limit: 99999)).Succeeded)
                return Task.FromResult((false, "Query request validation mismatch."));

            return Task.FromResult((true, "All logs validator checks passed."));
        }).ConfigureAwait(false));

        // Case 2: Config Codec
        results.Add(await RunCaseAsync(2, "LogsConfigCodec (journald MaxLevelStore, legacy compat, coredump, disk usage)", () =>
        {
            string rendered = LogsConfigCodec.RenderJournaldDropIn(JournalStorageMode.Persistent, JournalLogLevel.Info, 256, 64, 30);
            ParsedJournaldConfig parsed = LogsConfigCodec.ParseJournaldConfigs(null, rendered);
            if (parsed.StorageMode != JournalStorageMode.Persistent ||
                parsed.MaxLevelStore != JournalLogLevel.Info ||
                parsed.SystemMaxUseMegabytes != 256 ||
                parsed.RuntimeMaxUseMegabytes != 64 ||
                parsed.MaxRetentionDays != 30)
            {
                return Task.FromResult((false, $"Journald drop-in round-trip mismatch: {parsed}"));
            }

            // Legacy drop-in without MaxLevelStore defaults to Debug, overriding main config.
            const string mainCfg = "[Journal]\nStorage=auto\nMaxLevelStore=warning\nSystemMaxUse=512M\n";
            const string legacyDropIn = "[Journal]\nStorage=persistent\nSystemMaxUse=128M\n";
            ParsedJournaldConfig merged = LogsConfigCodec.ParseJournaldConfigs(mainCfg, legacyDropIn);
            if (merged.StorageMode != JournalStorageMode.Persistent ||
                merged.MaxLevelStore != JournalLogLevel.Warning ||
                merged.SystemMaxUseMegabytes != 128)
            {
                return Task.FromResult((false, $"Journald layer merge mismatch: {merged}"));
            }

            string cText = LogsConfigCodec.RenderCoredumpDropIn(false, 128);
            ParsedCoredumpConfig cParsed = LogsConfigCodec.ParseCoredumpDropIn(cText);
            if (cParsed.Enabled || cParsed.MaxUseMegabytes != 128)
                return Task.FromResult((false, "Coredump drop-in round-trip failed."));

            long bytes = JournalJsonParser.ParseJournalDiskUsageBytes("Archived and active journals take up 48.0M in the file system.");
            if (bytes != 48L * 1024L * 1024L)
                return Task.FromResult((false, $"Unexpected journal usage bytes: {bytes}"));

            return Task.FromResult((true, "LogsConfigCodec checks passed."));
        }).ConfigureAwait(false));

        // Case 3: JournalJsonParser (string MESSAGE, byte-array MESSAGE with ANSI, fallbacks, coredumpctl)
        results.Add(await RunCaseAsync(3, "JournalJsonParser (NDJSON, byte-array MESSAGE, ANSI strip, boots, coredumpctl)", () =>
        {
            byte[] ansiBytes = Encoding.UTF8.GetBytes("\u001b[31mDisk error\u001b[0m on sda");
            string ansiArray = "[" + string.Join(',', ansiBytes) + "]";
            string ndjson =
                "{\"__REALTIME_TIMESTAMP\":\"1735000000000000\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"ssh.service\",\"_PID\":\"123\",\"MESSAGE\":\"Auth failed\"}\n" +
                "{\"__REALTIME_TIMESTAMP\":\"1735000001000000\",\"PRIORITY\":\"4\",\"_TRANSPORT\":\"kernel\",\"MESSAGE\":" + ansiArray + "}\n";

            List<JournalLogEntryDto> parsed = JournalJsonParser.ParseJournalJsonLines(ndjson);
            if (parsed.Count != 2)
                return Task.FromResult((false, $"Expected 2 log entries, got {parsed.Count}."));
            if (parsed[0].SourceDisplay != "ssh.service" || parsed[0].Priority != JournalLogLevel.Error || parsed[0].Pid != 123)
                return Task.FromResult((false, $"Entry 0 mismatch: {parsed[0]}"));
            if (parsed[1].SourceDisplay != "kernel" || parsed[1].Message != "Disk error on sda")
                return Task.FromResult((false, $"Entry 1 ANSI byte-array mismatch: '{parsed[1].Message}'"));

            List<JournalBootEntryDto> boots = JournalJsonParser.ParseJournalBoots(
                "-1 0123456789abcdef0123456789abcdef Mon 2026-12-23 10:00:00 UTC Mon 2026-12-23 12:00:00 UTC\n" +
                " 0 fedcba9876543210fedcba9876543210 Tue 2026-12-24 10:00:00 UTC Tue 2026-12-24 12:00:00 UTC\n");
            if (boots.Count != 2 || boots[0].Offset != 0 || boots[1].Offset != -1)
                return Task.FromResult((false, $"Boots parse mismatch: count={boots.Count}"));

            List<CoredumpEntryDto> dumps = JournalJsonParser.ParseCoredumpListJson(
                "[{\"time\":1735000000000000,\"pid\":4321,\"uid\":1000,\"sig\":11,\"exe\":\"/usr/bin/demo\",\"corefile\":\"present\",\"size\":65536}]");
            if (dumps.Count != 1 || dumps[0].Pid != 4321 || !dumps[0].Signal.Contains("SIGSEGV", StringComparison.Ordinal))
                return Task.FromResult((false, $"Coredump parse mismatch: count={dumps.Count}"));

            if (!JournalJsonParser.IsNoCoredumpsMessage(string.Empty, "No coredumps found."))
                return Task.FromResult((false, "No coredumps message detection failed."));

            return Task.FromResult((true, "JournalJsonParser checks passed."));
        }).ConfigureAwait(false));

        // Case 4: Live read-only workspace, query filters, and coredumps
        results.Add(await RunCaseAsync(4, "Live GetWorkspaceAsync, QueryLogsAsync & GetCoredumpsAsync (read-only)", async () =>
        {
            ModuleResult<LogsWorkspaceDto> wsRes = await _logService.GetWorkspaceAsync(session, ct).ConfigureAwait(false);
            if (!wsRes.Succeeded || wsRes.Value is null)
                return (false, $"GetWorkspaceAsync failed: {wsRes.ErrorCode} {wsRes.ErrorMessage}");

            ModuleResult<LogQueryResultDto> qAll = await _logService.QueryLogsAsync(new LogQueryRequest(Limit: 50), session, ct).ConfigureAwait(false);
            if (!qAll.Succeeded || qAll.Value is null)
                return (false, $"QueryLogsAsync(All) failed: {qAll.ErrorCode} {qAll.ErrorMessage}");

            ModuleResult<LogQueryResultDto> qErr = await _logService.QueryLogsAsync(new LogQueryRequest(Preset: LogFilterPreset.ErrorsOnly, Limit: 50), session, ct).ConfigureAwait(false);
            if (!qErr.Succeeded || qErr.Value is null)
                return (false, $"QueryLogsAsync(ErrorsOnly) failed: {qErr.ErrorCode} {qErr.ErrorMessage}");

            ModuleResult<LogQueryResultDto> qKern = await _logService.QueryLogsAsync(new LogQueryRequest(Preset: LogFilterPreset.KernelAndHardware, Limit: 50), session, ct).ConfigureAwait(false);
            if (!qKern.Succeeded || qKern.Value is null)
                return (false, $"QueryLogsAsync(Kernel) failed: {qKern.ErrorCode} {qKern.ErrorMessage}");

            ModuleResult<LogQueryResultDto> qSearch = await _logService.QueryLogsAsync(new LogQueryRequest(SearchText: "systemd", Limit: 25), session, ct).ConfigureAwait(false);
            if (!qSearch.Succeeded || qSearch.Value is null)
                return (false, $"QueryLogsAsync(Search) failed: {qSearch.ErrorCode} {qSearch.ErrorMessage}");

            ModuleResult<LogQueryResultDto> qPrev = await _logService.QueryLogsAsync(new LogQueryRequest(Preset: LogFilterPreset.PreviousBoot, TimeScope: LogTimeScope.PreviousBoot, Limit: 25), session, ct).ConfigureAwait(false);
            if (!qPrev.Succeeded || qPrev.Value is null)
                return (false, $"QueryLogsAsync(PreviousBoot) failed: {qPrev.ErrorCode} {qPrev.ErrorMessage}");

            ModuleResult<IReadOnlyList<CoredumpEntryDto>> dumpsRes = await _logService.GetCoredumpsAsync(session, ct).ConfigureAwait(false);
            if (!dumpsRes.Succeeded || dumpsRes.Value is null)
                return (false, $"GetCoredumpsAsync failed: {dumpsRes.ErrorCode} {dumpsRes.ErrorMessage}");

            if (qAll.Value.ReturnedCount > 0 && wsRes.Value.Settings.CurrentJournalUsageBytes <= 0)
                return (false, $"QueryLogsAsync returned {qAll.Value.ReturnedCount} entries, but CurrentJournalUsageBytes is {wsRes.Value.Settings.CurrentJournalUsageBytes}.");

            return (true, $"Workspace OK: usage={wsRes.Value.Settings.CurrentJournalUsageBytes}B, units={wsRes.Value.AvailableUnits.Count}, boots={wsRes.Value.Boots.Count}, all={qAll.Value.ReturnedCount}, err={qErr.Value.ReturnedCount}, kern={qKern.Value.ReturnedCount}, search={qSearch.Value.ReturnedCount}, prev={qPrev.Value.ReturnedCount}, dumps={dumpsRes.Value.Count}");
        }).ConfigureAwait(false));

        // Case 5: Live ZIP archive export verification (FilteredList + AiDiagnosticBundle)
        results.Add(await RunCaseAsync(5, "Live BuildExportArchiveAsync (FilteredList & AiDiagnosticBundle ZIP integrity)", async () =>
        {
            using var listStream = new MemoryStream();
            ModuleResult<LogArchiveMetaDto> listMeta = await _logService.BuildExportArchiveAsync(
                new LogArchiveExportRequest(LogExportMode.FilteredList, FilterQuery: new LogQueryRequest(Limit: 50)),
                listStream,
                session,
                ct).ConfigureAwait(false);
            if (!listMeta.Succeeded || listMeta.Value is null || listStream.Length == 0)
                return (false, $"FilteredList export failed: {listMeta.ErrorMessage}");

            listStream.Position = 0;
            using (var zip = new ZipArchive(listStream, ZipArchiveMode.Read))
            {
                if (zip.GetEntry("00-context-summary.txt") is null || zip.GetEntry("01-filtered-logs.log") is null || zip.GetEntry("02-filtered-logs.jsonl") is null)
                    return (false, "FilteredList ZIP missing expected entries.");
            }

            using var aiStream = new MemoryStream();
            ModuleResult<LogArchiveMetaDto> aiMeta = await _logService.BuildExportArchiveAsync(
                new LogArchiveExportRequest(LogExportMode.AiDiagnosticBundle, FilterQuery: new LogQueryRequest(Limit: 50)),
                aiStream,
                session,
                ct).ConfigureAwait(false);
            if (!aiMeta.Succeeded || aiMeta.Value is null || aiStream.Length == 0)
                return (false, $"AiDiagnosticBundle export failed: {aiMeta.ErrorMessage}");

            aiStream.Position = 0;
            using (var zip = new ZipArchive(aiStream, ZipArchiveMode.Read))
            {
                if (zip.GetEntry("00-README-FOR-AI-AGENT.txt") is null ||
                    zip.GetEntry("01-selected-filter.log") is null ||
                    zip.GetEntry("02-current-boot-errors.log") is null ||
                    zip.GetEntry("04-kernel-hardware.log") is null ||
                    zip.GetEntry("06-crash-dumps.txt") is null)
                {
                    return (false, "AiDiagnosticBundle ZIP missing expected entries.");
                }
            }

            return (true, $"Exports OK: list={listMeta.Value.SizeBytes}B ({listMeta.Value.TotalLogLines} lines), ai={aiMeta.Value.SizeBytes}B ({aiMeta.Value.TotalLogLines} lines)");
        }).ConfigureAwait(false));

        // Case 6: Isolated storage mutations
        results.Add(await RunCaseAsync(6, "Isolated storage mutations (permission check, MaxLevelStore, coredump clear)", async () =>
        {
            bool canSudo = session.Capabilities is { IsRoot: true } or { CanSudo: true };
            string tempRoot = $"/tmp/utools-debug/logs-selftest-{Guid.NewGuid():N}";
            var isoPaths = new LogsStoragePaths(
                JournaldDropInPath: $"{tempRoot}/journald.conf.d/99-utools.conf",
                JournaldMainConfigPath: $"{tempRoot}/journald.conf",
                CoredumpDropInPath: $"{tempRoot}/coredump.conf.d/99-utools.conf",
                CoredumpMainConfigPath: $"{tempRoot}/coredump.conf",
                CoredumpDirectory: $"{tempRoot}/coredumps");
            var isoService = new LinuxLogManagementService(_commandRunner, _fileAccessor, isoPaths);

            if (!canSudo)
            {
                ModuleResult denied = await isoService.UpdateJournaldSettingsAsync(
                    new JournaldSettingsUpdateRequest(JournalStorageMode.Persistent, JournalLogLevel.Info, 128, 32, 7),
                    session,
                    ct).ConfigureAwait(false);
                if (denied.Succeeded || denied.ErrorCode != ModuleErrorCode.PermissionDenied)
                    return (false, $"Expected PermissionDenied for non-sudo caller, got {denied.ErrorCode}.");
                return (true, "Non-sudo caller cleanly rejected with PermissionDenied.");
            }

            try
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(isoPaths.CoredumpDirectory, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                _ = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest($"{isoPaths.CoredumpDirectory}/core.test", "dump", "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);

                ModuleResult jRes = await isoService.UpdateJournaldSettingsAsync(
                    new JournaldSettingsUpdateRequest(JournalStorageMode.Persistent, JournalLogLevel.Info, 128, 32, 14, VacuumImmediately: false),
                    session,
                    ct).ConfigureAwait(false);
                if (!jRes.Succeeded) return (false, $"Isolated journald write failed: {jRes.ErrorMessage}");

                string? writtenJournal = await _fileAccessor.ReadTextFileAsync(isoPaths.JournaldDropInPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(writtenJournal) || !writtenJournal.Contains("MaxLevelStore=info", StringComparison.Ordinal))
                    return (false, $"Expected MaxLevelStore=info in written drop-in:\n{writtenJournal}");

                ModuleResult cRes = await isoService.UpdateCoredumpSettingsAsync(new CoredumpSettingsUpdateRequest(false, 64), session, ct).ConfigureAwait(false);
                if (!cRes.Succeeded) return (false, $"Isolated coredump write failed: {cRes.ErrorMessage}");

                ModuleResult clrRes = await isoService.ClearCoredumpsAsync(session, ct).ConfigureAwait(false);
                if (!clrRes.Succeeded) return (false, $"Isolated coredump clear failed: {clrRes.ErrorMessage}");

                LinuxPathMetadata metaAfter = await _fileAccessor.GetPathMetadataAsync($"{isoPaths.CoredumpDirectory}/core.test", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                if (metaAfter.Exists)
                    return (false, "Test coredump file was not deleted by ClearCoredumpsAsync.");

                return (true, "All isolated sudo mutations (journald MaxLevelStore=info, coredump, clear) succeeded.");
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
