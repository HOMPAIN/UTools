using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Logs.Internal;

namespace UTools.Modules.Logs;

/// <summary>
/// Default Linux implementation of <see cref="ILogManagementService"/>.
/// </summary>
public sealed class LinuxLogManagementService : ILogManagementService
{
    private const string JournalOutputFields =
        "__REALTIME_TIMESTAMP,__CURSOR,_BOOT_ID,PRIORITY,_SYSTEMD_UNIT,UNIT,SYSLOG_IDENTIFIER,_COMM,_PID,_UID,_EXE,_CMDLINE,MESSAGE,_TRANSPORT";
    private const int MaxCoredumpInfoBytes = 256 * 1024;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly LogsStoragePaths _paths;
    private readonly SemaphoreSlim _mutationLock = new(1, 1);
    private readonly ConcurrentDictionary<Guid, string> _activeOperations = new();

    public LinuxLogManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        LogsStoragePaths? paths = null)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);

        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _paths = paths ?? new LogsStoragePaths();
    }

    public int ActiveOperationsCount => _activeOperations.Count;

    public IReadOnlyList<string> GetActiveOperations() => _activeOperations.Values.ToArray();

    public async Task<ModuleResult<LogsWorkspaceDto>> GetWorkspaceAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        var warnings = new List<string>();
        bool canSudo = CanRunSudo(session);

        Task<LogsAndDumpsSettingsDto> settingsTask = ReadSettingsAsync(session, warnings, ct);
        Task<IReadOnlyList<string>> unitsTask = ReadAvailableUnitsAsync(session, ct);
        Task<IReadOnlyList<JournalBootEntryDto>> bootsTask = ReadBootsAsync(session, ct);

        await Task.WhenAll(settingsTask, unitsTask, bootsTask).ConfigureAwait(false);

        return ModuleResult<LogsWorkspaceDto>.Ok(new LogsWorkspaceDto(
            Settings: settingsTask.Result,
            AvailableUnits: unitsTask.Result,
            Boots: bootsTask.Result,
            RequiresSudoForFullLogs: !canSudo,
            Warnings: warnings));
    }

    public async Task<ModuleResult<LogQueryResultDto>> QueryLogsAsync(
        LogQueryRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult validation = LogsValidators.ValidateQueryRequest(request);
        if (!validation.Succeeded)
        {
            return ModuleResult<LogQueryResultDto>.FromFailure(validation);
        }

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<LogQueryResultDto>.Ok(new LogQueryResultDto([], 0, false, false, "Чтение systemd-journald доступно только на Linux."));
        }

        bool hasSearch = !string.IsNullOrWhiteSpace(request.SearchText);
        int fetchCount = hasSearch
            ? Math.Clamp(request.Limit * 5, 2000, 10000)
            : request.Limit + 1;

        List<string> args = BuildJournalctlQueryArgs(request, fetchCount, reverseOrder: true);
        bool canSudo = CanRunSudo(session);
        CommandPrivilegeMode priv = GetJournalReadPrivilegeMode(session);

        CommandResult res = await RunJournalctlWithFieldFallbackAsync(args, session, priv, TimeSpan.FromSeconds(20), ct)
            .ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            if (JournalJsonParser.IsMissingBootMessage(res.StdOut, res.StdErr))
            {
                string notice = request.TimeScope == LogTimeScope.PreviousBoot || request.Preset == LogFilterPreset.PreviousBoot
                    ? "Записи предыдущего запуска не найдены (это первый запуск системы или хранение журнала на диске выключено)."
                    : "Файлы системного журнала недоступны для выбранного периода.";
                return ModuleResult<LogQueryResultDto>.Ok(new LogQueryResultDto([], 0, false, !canSudo, notice));
            }

            if (!canSudo && IsPermissionDeniedText(res.StdOut, res.StdErr))
            {
                return ModuleResult<LogQueryResultDto>.Ok(new LogQueryResultDto(
                    [],
                    0,
                    false,
                    true,
                    "Без прав sudo системный журнал недоступен для чтения."));
            }

            return ModuleResult<LogQueryResultDto>.FromCommandResult(res, "Не удалось прочитать системный журнал.");
        }

        List<JournalLogEntryDto> parsed = JournalJsonParser.ParseJournalJsonLines(res.StdOut);
        if (hasSearch)
        {
            string needle = request.SearchText!.Trim();
            parsed = parsed
                .Where(e =>
                    e.Message.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                    e.SourceDisplay.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                    (e.UnitName?.Contains(needle, StringComparison.OrdinalIgnoreCase) == true) ||
                    (e.ExecutablePath?.Contains(needle, StringComparison.OrdinalIgnoreCase) == true))
                .ToList();
        }

        bool limitReached = parsed.Count > request.Limit;
        List<JournalLogEntryDto> trimmed = limitReached ? parsed.Take(request.Limit).ToList() : parsed;

        return ModuleResult<LogQueryResultDto>.Ok(new LogQueryResultDto(
            Entries: trimmed,
            ReturnedCount: trimmed.Count,
            LimitReached: limitReached,
            RequiresSudoHint: !canSudo && trimmed.Count == 0,
            InfoNotice: null));
    }

    public async Task<ModuleResult<LogContextResultDto>> GetEntryContextAsync(
        LogContextRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult validation = LogsValidators.ValidateContextRequest(request);
        if (!validation.Succeeded)
        {
            return ModuleResult<LogContextResultDto>.FromFailure(validation);
        }

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<LogContextResultDto>.Ok(new LogContextResultDto(null, []));
        }

        long centerUnix = request.CenterTimestampUtc.ToUnixTimeSeconds();
        long sinceUnix = Math.Max(0, centerUnix - 60);
        long untilUnix = centerUnix + 60;

        var args = new List<string>
        {
            "--no-pager",
            "-o", "json",
            "--output-fields", JournalOutputFields,
            "--since", $"@{sinceUnix.ToString(CultureInfo.InvariantCulture)}",
            "--until", $"@{untilUnix.ToString(CultureInfo.InvariantCulture)}",
            "-n", "1000"
        };

        if (!string.IsNullOrWhiteSpace(request.BootId))
        {
            args.Add("-b");
            args.Add(request.BootId.Trim());
        }

        bool canSudo = CanRunSudo(session);
        CommandPrivilegeMode priv = GetJournalReadPrivilegeMode(session);

        CommandResult res = await RunJournalctlWithFieldFallbackAsync(args, session, priv, TimeSpan.FromSeconds(20), ct)
            .ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            return ModuleResult<LogContextResultDto>.FromCommandResult(res, "Не удалось загрузить контекст вокруг события.");
        }

        List<JournalLogEntryDto> all = JournalJsonParser.ParseJournalJsonLines(res.StdOut);
        if (all.Count == 0)
        {
            return ModuleResult<LogContextResultDto>.Ok(new LogContextResultDto(null, []));
        }

        int targetIndex = FindTargetEntryIndex(all, request.Cursor, request.CenterTimestampUtc);
        int start = Math.Max(0, targetIndex - request.SurroundingLines);
        int end = Math.Min(all.Count - 1, targetIndex + request.SurroundingLines);
        List<JournalLogEntryDto> slice = all.GetRange(start, end - start + 1);
        JournalLogEntryDto target = all[targetIndex];

        return ModuleResult<LogContextResultDto>.Ok(new LogContextResultDto(target, slice));
    }

    public async Task<ModuleResult<IReadOnlyList<CoredumpEntryDto>>> GetCoredumpsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<IReadOnlyList<CoredumpEntryDto>>.Ok([]);
        }

        bool hasCoredumpctl = await CommandExistsAsync("coredumpctl", session, ct).ConfigureAwait(false);
        if (!hasCoredumpctl)
        {
            return ModuleResult<IReadOnlyList<CoredumpEntryDto>>.Ok([]);
        }

        CommandPrivilegeMode priv = GetJournalReadPrivilegeMode(session);
        CommandResult res = await RunAsync("coredumpctl", ["list", "--no-pager", "--json=short"], session, priv, TimeSpan.FromSeconds(12), ct)
            .ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            if (JournalJsonParser.IsNoCoredumpsMessage(res.StdOut, res.StdErr))
            {
                return ModuleResult<IReadOnlyList<CoredumpEntryDto>>.Ok([]);
            }

            if (res.StdErr.Contains("Invalid option", StringComparison.OrdinalIgnoreCase) ||
                res.StdErr.Contains("unrecognized option", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult<IReadOnlyList<CoredumpEntryDto>>.Ok([]);
            }

            return ModuleResult<IReadOnlyList<CoredumpEntryDto>>.FromCommandResult(res, "Не удалось получить список дампов падений (coredumpctl).");
        }

        return ModuleResult<IReadOnlyList<CoredumpEntryDto>>.Ok(JournalJsonParser.ParseCoredumpListJson(res.StdOut));
    }

    public async Task<ModuleResult<CoredumpDetailsDto>> GetCoredumpDetailsAsync(
        int pid,
        DateTimeOffset? timestampUtc,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (pid <= 0)
        {
            return ModuleResult<CoredumpDetailsDto>.Fail(ModuleErrorCode.ValidationError, "Некорректный PID процесса.");
        }

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<CoredumpDetailsDto>.Fail(ModuleErrorCode.CommandFailed, "Чтение дампов падений доступно только на Linux.");
        }

        ModuleResult<IReadOnlyList<CoredumpEntryDto>> listRes = await GetCoredumpsAsync(session, ct).ConfigureAwait(false);
        CoredumpEntryDto? summary = listRes.Succeeded && listRes.Value is not null
            ? listRes.Value.FirstOrDefault(d => d.Pid == pid && (!timestampUtc.HasValue || Math.Abs((d.TimestampUtc - timestampUtc.Value).TotalSeconds) < 5))
              ?? listRes.Value.FirstOrDefault(d => d.Pid == pid)
            : null;

        CommandPrivilegeMode priv = GetJournalReadPrivilegeMode(session);
        CommandResult infoRes = await RunAsync(
            "coredumpctl",
            ["info", pid.ToString(CultureInfo.InvariantCulture), "--no-pager"],
            session,
            priv,
            TimeSpan.FromSeconds(15),
            ct).ConfigureAwait(false);

        if (!infoRes.IsSuccess)
        {
            return ModuleResult<CoredumpDetailsDto>.FromCommandResult(infoRes, $"Не удалось получить отчёт о падении PID {pid}.");
        }

        string text = JournalJsonParser.StripAnsiCodes(infoRes.StdOut);
        if (text.Length > MaxCoredumpInfoBytes)
        {
            text = text[..MaxCoredumpInfoBytes] + "\n... [вывод обрезан из-за превышения 256 КБ]";
        }

        summary ??= new CoredumpEntryDto(
            TimestampUtc: timestampUtc ?? DateTimeOffset.UtcNow,
            Pid: pid,
            Uid: null,
            Gid: null,
            Signal: "—",
            Executable: "(неизвестно)",
            UnitName: null,
            CoredumpState: "unknown",
            SizeBytes: null);

        return ModuleResult<CoredumpDetailsDto>.Ok(new CoredumpDetailsDto(summary, text));
    }

    public async Task<ModuleResult> UpdateJournaldSettingsAsync(
        JournaldSettingsUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!Enum.IsDefined(request.StorageMode) || !Enum.IsDefined(request.MaxLevelStore))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Некорректный режим хранения или степень логирования.");
        }

        ModuleResult valid = LogsValidators.ValidateJournaldLimits(
            request.SystemMaxUseMegabytes,
            request.RuntimeMaxUseMegabytes,
            request.MaxRetentionDays);
        if (!valid.Succeeded)
        {
            return valid;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для настройки системного журнала требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Обновление настроек journald");
        try
        {
            string? dir = GetParentDirectory(_paths.JournaldDropInPath);
            if (!string.IsNullOrEmpty(dir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            string content = LogsConfigCodec.RenderJournaldDropIn(
                request.StorageMode,
                request.MaxLevelStore,
                request.SystemMaxUseMegabytes,
                request.RuntimeMaxUseMegabytes,
                request.MaxRetentionDays);

            FileWriteResult write = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.JournaldDropInPath, content, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!write.Success)
            {
                return ModuleResult.FromFileWriteResult(write, $"Не удалось записать {_paths.JournaldDropInPath}.");
            }

            if (IsRealSystemPath(_paths.JournaldDropInPath, "/etc/"))
            {
                if (request.StorageMode == JournalStorageMode.Persistent)
                {
                    _ = await _fileAccessor.EnsureDirectoryAsync("/var/log/journal", "2755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                    _ = await RunAsync("systemd-tmpfiles", ["--create", "--prefix", "/var/log/journal"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                }

                CommandResult restartRes = await RunAsync("systemctl", ["restart", "systemd-journald.service"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                if (!restartRes.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(restartRes, "Конфигурация сохранена, но не удалось перезапустить systemd-journald.");
                }

                if (request.VacuumImmediately)
                {
                    _ = await RunAsync("journalctl", ["--rotate"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    if (request.SystemMaxUseMegabytes is { } sysMb)
                    {
                        _ = await RunAsync("journalctl", [$"--vacuum-size={sysMb}M"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    }

                    if (request.MaxRetentionDays is { } days)
                    {
                        _ = await RunAsync("journalctl", [$"--vacuum-time={days}d"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    }
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> VacuumJournalAsync(
        int? targetMaxMegabytes,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult valid = LogsValidators.ValidateVacuumTargetMegabytes(targetMaxMegabytes);
        if (!valid.Succeeded)
        {
            return valid;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для очистки системного журнала требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Очистка системного журнала");
        try
        {
            _ = await RunAsync("journalctl", ["--rotate"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            string sizeArg = targetMaxMegabytes is { } targetMb ? $"--vacuum-size={targetMb}M" : "--vacuum-size=50M";
            CommandResult vacRes = await RunAsync("journalctl", [sizeArg], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(vacRes, "Не удалось очистить системный журнал.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> UpdateCoredumpSettingsAsync(
        CoredumpSettingsUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult valid = LogsValidators.ValidateCoredumpMaxUse(request.MaxUseMegabytes);
        if (!valid.Succeeded)
        {
            return valid;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для настройки дампов падений требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Обновление настроек coredump");
        try
        {
            string? dir = GetParentDirectory(_paths.CoredumpDropInPath);
            if (!string.IsNullOrEmpty(dir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            string content = LogsConfigCodec.RenderCoredumpDropIn(request.Enabled, request.MaxUseMegabytes);
            FileWriteResult write = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.CoredumpDropInPath, content, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            return ModuleResult.FromFileWriteResult(write, $"Не удалось записать {_paths.CoredumpDropInPath}.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> ClearCoredumpsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для очистки дампов падений требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Очистка дампов падений");
        try
        {
            LinuxPathMetadata dirMeta = await _fileAccessor.GetPathMetadataAsync(_paths.CoredumpDirectory, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            if (!dirMeta.Exists || dirMeta.Kind != LinuxPathKind.Directory)
            {
                return ModuleResult.Ok();
            }

            CommandResult res = await RunAsync(
                "find",
                [_paths.CoredumpDirectory, "-maxdepth", "1", "-type", "f", "-delete"],
                session,
                CommandPrivilegeMode.RequireSudo,
                TimeSpan.FromMinutes(1),
                ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(res, $"Не удалось очистить каталог дампов {_paths.CoredumpDirectory}.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult<LogArchiveMetaDto>> BuildExportArchiveAsync(
        LogArchiveExportRequest request,
        Stream destination,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(session);

        using IDisposable op = TrackOperation("Формирование архива логов");
        string hostToken = LogsValidators.SanitizeFileNameToken(Environment.MachineName, "linux");
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);

        int filesCount = 0;
        int totalLogLines = 0;
        string fileName;
        Action<ZipArchive> populate;

        switch (request.Mode)
        {
            case LogExportMode.FilteredList:
            {
                LogQueryRequest query = request.FilterQuery ?? new LogQueryRequest();
                fileName = $"utools-logs-{hostToken}-{stamp}.zip";

                ModuleResult<LogQueryResultDto> queryRes = await QueryLogsAsync(query, session, ct).ConfigureAwait(false);
                if (!queryRes.Succeeded || queryRes.Value is null)
                {
                    return ModuleResult<LogArchiveMetaDto>.Fail(queryRes.ErrorCode, queryRes.ErrorMessage ?? "Не удалось получить записи журнала для экспорта.");
                }

                string sysSummary = await BuildSystemSummaryTextAsync(session, extended: false, ct).ConfigureAwait(false);
                List<JournalLogEntryDto> chronological = queryRes.Value.Entries.Reverse().ToList();
                totalLogLines += chronological.Count;

                var ctxSb = new StringBuilder();
                ctxSb.AppendLine(sysSummary);
                ctxSb.AppendLine();
                ctxSb.AppendLine("=== Применённые фильтры ===");
                ctxSb.AppendLine($"Пресет: {query.Preset}");
                ctxSb.AppendLine($"Уровень не ниже: {query.MaxPriority} ({LogsConfigCodec.FormatLogLevel(query.MaxPriority)})");
                ctxSb.AppendLine($"Служба/источник: {(string.IsNullOrWhiteSpace(query.UnitOrSource) ? "Все" : query.UnitOrSource)}");
                ctxSb.AppendLine($"Период: {query.TimeScope}");
                ctxSb.AppendLine($"Поиск по тексту: {(string.IsNullOrWhiteSpace(query.SearchText) ? "—" : query.SearchText)}");
                ctxSb.AppendLine($"Лимит строк: {query.Limit}");
                ctxSb.AppendLine($"Выгружено строк: {chronological.Count}");
                if (!string.IsNullOrWhiteSpace(queryRes.Value.InfoNotice))
                {
                    ctxSb.AppendLine($"Примечание: {queryRes.Value.InfoNotice}");
                }

                string ctxText = ctxSb.ToString();
                string filteredLogText = FormatLogEntriesText(chronological, queryRes.Value.InfoNotice);
                string filteredJsonlText = FormatLogEntriesJsonl(chronological);

                filesCount = 3;
                populate = zip =>
                {
                    WriteZipTextEntry(zip, "00-context-summary.txt", ctxText);
                    WriteZipTextEntry(zip, "01-filtered-logs.log", filteredLogText);
                    WriteZipTextEntry(zip, "02-filtered-logs.jsonl", filteredJsonlText);
                };
                break;
            }

            case LogExportMode.AiDiagnosticBundle:
            {
                LogQueryRequest query = request.FilterQuery ?? new LogQueryRequest();
                fileName = $"utools-ai-diag-{hostToken}-{stamp}.zip";

                string sysSummary = await BuildSystemSummaryTextAsync(session, extended: true, ct).ConfigureAwait(false);
                var selectedTask = QueryLogsAsync(query, session, ct);
                var errorsTask = QueryLogsAsync(new LogQueryRequest(LogFilterPreset.ErrorsOnly, JournalLogLevel.Error, null, LogTimeScope.CurrentBoot, null, 500), session, ct);
                var warningsTask = QueryLogsAsync(new LogQueryRequest(LogFilterPreset.All, JournalLogLevel.Warning, null, LogTimeScope.CurrentBoot, null, 500), session, ct);
                var kernelTask = QueryLogsAsync(new LogQueryRequest(LogFilterPreset.KernelAndHardware, JournalLogLevel.Debug, null, LogTimeScope.CurrentBoot, null, 400), session, ct);
                var prevBootTask = QueryLogsAsync(new LogQueryRequest(LogFilterPreset.PreviousBoot, JournalLogLevel.Debug, null, LogTimeScope.PreviousBoot, null, 300), session, ct);
                var dumpsTask = GetCoredumpsAsync(session, ct);

                await Task.WhenAll(selectedTask, errorsTask, warningsTask, kernelTask, prevBootTask, dumpsTask).ConfigureAwait(false);

                List<JournalLogEntryDto> sel = selectedTask.Result.Value?.Entries.Reverse().ToList() ?? [];
                List<JournalLogEntryDto> errs = errorsTask.Result.Value?.Entries.Reverse().ToList() ?? [];
                List<JournalLogEntryDto> warns = warningsTask.Result.Value?.Entries.Reverse().ToList() ?? [];
                List<JournalLogEntryDto> kern = kernelTask.Result.Value?.Entries.Reverse().ToList() ?? [];
                List<JournalLogEntryDto> prev = prevBootTask.Result.Value?.Entries.Reverse().ToList() ?? [];

                totalLogLines += sel.Count + errs.Count + warns.Count + kern.Count + prev.Count;

                var readmeSb = new StringBuilder();
                readmeSb.AppendLine("UTools Diagnostic Bundle for AI Agent Analysis");
                readmeSb.AppendLine("==============================================");
                readmeSb.AppendLine("All .log and .jsonl files are ordered chronologically (oldest -> newest).");
                readmeSb.AppendLine();
                readmeSb.AppendLine("Contents:");
                readmeSb.AppendLine($"  00-README-FOR-AI-AGENT.txt  - This index and system summary");
                readmeSb.AppendLine($"  01-selected-filter.log      - Currently selected view ({sel.Count} lines)");
                readmeSb.AppendLine($"  01-selected-filter.jsonl    - Same entries in JSON Lines format");
                readmeSb.AppendLine($"  02-current-boot-errors.log  - Current boot errors, err..emerg ({errs.Count} lines)");
                readmeSb.AppendLine($"  03-current-boot-warnings.log - Current boot warnings & errors ({warns.Count} lines)");
                readmeSb.AppendLine($"  04-kernel-hardware.log      - Kernel & hardware messages ({kern.Count} lines)");
                readmeSb.AppendLine($"  05-previous-boot-tail.log   - End of previous boot ({prev.Count} lines)");
                readmeSb.AppendLine($"  06-crash-dumps.txt          - coredumpctl summary and recent crash details");
                readmeSb.AppendLine();
                readmeSb.AppendLine(sysSummary);

                string readmeText = readmeSb.ToString();
                string selLogText = FormatLogEntriesText(sel, selectedTask.Result.Value?.InfoNotice ?? selectedTask.Result.ErrorMessage);
                string selJsonlText = FormatLogEntriesJsonl(sel);
                string errsLogText = FormatLogEntriesText(errs, errorsTask.Result.Value?.InfoNotice ?? errorsTask.Result.ErrorMessage);
                string warnsLogText = FormatLogEntriesText(warns, warningsTask.Result.Value?.InfoNotice ?? warningsTask.Result.ErrorMessage);
                string kernLogText = FormatLogEntriesText(kern, kernelTask.Result.Value?.InfoNotice ?? kernelTask.Result.ErrorMessage);
                string prevLogText = FormatLogEntriesText(prev, prevBootTask.Result.Value?.InfoNotice ?? "Предыдущий запуск недоступен.");
                string crashReport = await BuildCrashBundleTextAsync(dumpsTask.Result.Value ?? [], session, ct).ConfigureAwait(false);

                filesCount = 8;
                populate = zip =>
                {
                    WriteZipTextEntry(zip, "00-README-FOR-AI-AGENT.txt", readmeText);
                    WriteZipTextEntry(zip, "01-selected-filter.log", selLogText);
                    WriteZipTextEntry(zip, "01-selected-filter.jsonl", selJsonlText);
                    WriteZipTextEntry(zip, "02-current-boot-errors.log", errsLogText);
                    WriteZipTextEntry(zip, "03-current-boot-warnings.log", warnsLogText);
                    WriteZipTextEntry(zip, "04-kernel-hardware.log", kernLogText);
                    WriteZipTextEntry(zip, "05-previous-boot-tail.log", prevLogText);
                    WriteZipTextEntry(zip, "06-crash-dumps.txt", crashReport);
                };
                break;
            }

            case LogExportMode.EntryContext:
            {
                if (request.ContextQuery is null)
                {
                    return ModuleResult<LogArchiveMetaDto>.Fail(ModuleErrorCode.ValidationError, "Не указаны параметры целевого события.");
                }

                fileName = $"utools-event-context-{hostToken}-{stamp}.zip";
                ModuleResult<LogContextResultDto> ctxRes = await GetEntryContextAsync(request.ContextQuery, session, ct).ConfigureAwait(false);
                if (!ctxRes.Succeeded || ctxRes.Value is null)
                {
                    return ModuleResult<LogArchiveMetaDto>.Fail(ctxRes.ErrorCode, ctxRes.ErrorMessage ?? "Не удалось получить контекст события для экспорта.");
                }

                var targetSb = new StringBuilder();
                if (ctxRes.Value.TargetEntry is { } t)
                {
                    targetSb.AppendLine("=== Целевое событие ===");
                    targetSb.AppendLine($"Время (UTC): {t.TimestampUtc:yyyy-MM-dd HH:mm:ss.fffzzz}");
                    targetSb.AppendLine($"Важность: {t.Priority} ({LogsConfigCodec.FormatLogLevel(t.Priority)})");
                    targetSb.AppendLine($"Источник: {t.SourceDisplay}");
                    targetSb.AppendLine($"Юнит: {t.UnitName ?? "—"}");
                    targetSb.AppendLine($"Syslog ID: {t.SyslogIdentifier ?? "—"}");
                    targetSb.AppendLine($"PID / UID: {t.Pid?.ToString(CultureInfo.InvariantCulture) ?? "—"} / {t.Uid?.ToString(CultureInfo.InvariantCulture) ?? "—"}");
                    targetSb.AppendLine($"Программа: {t.ExecutablePath ?? "—"}");
                    targetSb.AppendLine($"Команда: {t.CommandLine ?? "—"}");
                    targetSb.AppendLine($"Boot ID: {t.BootId ?? "—"}");
                    targetSb.AppendLine();
                    targetSb.AppendLine(t.Message);
                }
                else
                {
                    targetSb.AppendLine("Целевое событие не найдено в окне контекста.");
                }

                totalLogLines += ctxRes.Value.Entries.Count;
                string targetText = targetSb.ToString();
                string surroundingLogText = FormatLogEntriesText(ctxRes.Value.Entries, null);
                string surroundingJsonlText = FormatLogEntriesJsonl(ctxRes.Value.Entries);

                filesCount = 3;
                populate = zip =>
                {
                    WriteZipTextEntry(zip, "00-target-event.txt", targetText);
                    WriteZipTextEntry(zip, "01-surrounding-events.log", surroundingLogText);
                    WriteZipTextEntry(zip, "01-surrounding-events.jsonl", surroundingJsonlText);
                };
                break;
            }

            case LogExportMode.CoredumpReport:
            {
                if (request.CoredumpPid is not { } pid || pid <= 0)
                {
                    return ModuleResult<LogArchiveMetaDto>.Fail(ModuleErrorCode.ValidationError, "Не указан корректный PID дампа падения.");
                }

                fileName = $"utools-crash-pid{pid.ToString(CultureInfo.InvariantCulture)}-{stamp}.zip";
                ModuleResult<CoredumpDetailsDto> dumpRes = await GetCoredumpDetailsAsync(pid, request.CoredumpTimestampUtc, session, ct).ConfigureAwait(false);
                if (!dumpRes.Succeeded || dumpRes.Value is null)
                {
                    return ModuleResult<LogArchiveMetaDto>.Fail(dumpRes.ErrorCode, dumpRes.ErrorMessage ?? "Не удалось получить отчёт о падении для экспорта.");
                }

                DateTimeOffset center = request.CoredumpTimestampUtc ?? dumpRes.Value.Summary.TimestampUtc;
                ModuleResult<LogContextResultDto> logsRes = await GetEntryContextAsync(
                    new LogContextRequest(center, Cursor: null, BootId: null, SurroundingLines: 100),
                    session,
                    ct).ConfigureAwait(false);

                IReadOnlyList<JournalLogEntryDto> around = logsRes.Value?.Entries ?? [];
                totalLogLines += around.Count;

                string rawInfoText = dumpRes.Value.RawInfoText;
                string aroundLogText = FormatLogEntriesText(around, logsRes.ErrorMessage);

                filesCount = 2;
                populate = zip =>
                {
                    WriteZipTextEntry(zip, "00-coredump-info.txt", rawInfoText);
                    WriteZipTextEntry(zip, "01-logs-around-crash.log", aroundLogText);
                };
                break;
            }

            default:
                return ModuleResult<LogArchiveMetaDto>.Fail(ModuleErrorCode.ValidationError, "Неизвестный режим экспорта логов.");
        }

        long archiveSize = await WriteArchiveAsync(destination, populate, ct).ConfigureAwait(false);

        return ModuleResult<LogArchiveMetaDto>.Ok(new LogArchiveMetaDto(
            FileName: fileName,
            SizeBytes: archiveSize,
            IncludedFilesCount: filesCount,
            TotalLogLines: totalLogLines));
    }

    private static async Task<long> WriteArchiveAsync(
        Stream destination,
        Action<ZipArchive> populate,
        CancellationToken ct)
    {
        if (destination.CanSeek)
        {
            long startPosition = destination.Position;
            using (var zip = new ZipArchive(destination, ZipArchiveMode.Create, leaveOpen: true))
            {
                populate(zip);
            }

            await destination.FlushAsync(ct).ConfigureAwait(false);
            return destination.Position - startPosition;
        }

        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            populate(zip);
        }

        buffer.Position = 0;
        await buffer.CopyToAsync(destination, ct).ConfigureAwait(false);
        await destination.FlushAsync(ct).ConfigureAwait(false);
        return buffer.Length;
    }

    // ==================== Private Readers & Helpers ====================

    private async Task<LogsAndDumpsSettingsDto> ReadSettingsAsync(
        UserExecutionSession session,
        List<string> warnings,
        CancellationToken ct)
    {
        long journalUsageBytes = 0;
        if (OperatingSystem.IsLinux())
        {
            CommandResult usageRes = await RunAsync(
                "journalctl",
                ["--disk-usage"],
                session,
                GetJournalReadPrivilegeMode(session),
                TimeSpan.FromSeconds(6),
                ct).ConfigureAwait(false);
            if (usageRes.IsSuccess)
            {
                journalUsageBytes = JournalJsonParser.ParseJournalDiskUsageBytes(usageRes.StdOut);
            }
            else
            {
                warnings.Add("Нет доступа для определения размера системного журнала.");
            }
        }

        string? mainJournalText = await ReadTextSafeAsync(_paths.JournaldMainConfigPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        string? dropInJournalText = await ReadTextSafeAsync(_paths.JournaldDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedJournaldConfig jCfg = LogsConfigCodec.ParseJournaldConfigs(mainJournalText, dropInJournalText);

        bool coredumpInstalled = await IsFilePresentAsync("/lib/systemd/systemd-coredump", session, ct).ConfigureAwait(false) ||
                                 await IsFilePresentAsync("/usr/lib/systemd/systemd-coredump", session, ct).ConfigureAwait(false) ||
                                 await CommandExistsAsync("coredumpctl", session, ct).ConfigureAwait(false);

        string? mainCoredumpText = await ReadTextSafeAsync(_paths.CoredumpMainConfigPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        string? dropInCoredumpText = await ReadTextSafeAsync(_paths.CoredumpDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedCoredumpConfig cCfg = LogsConfigCodec.ParseCoredumpConfigs(mainCoredumpText, dropInCoredumpText);

        int coredumpCount = 0;
        long coredumpBytes = 0;
        if (OperatingSystem.IsLinux())
        {
            LinuxPathMetadata dumpDirMeta = await _fileAccessor.GetPathMetadataAsync(_paths.CoredumpDirectory, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            if (dumpDirMeta.Exists && dumpDirMeta.Kind == LinuxPathKind.Directory)
            {
                CommandResult duRes = await RunAsync(
                    "find",
                    [_paths.CoredumpDirectory, "-maxdepth", "1", "-type", "f", "-printf", "%s\n"],
                    session,
                    GetJournalReadPrivilegeMode(session),
                    TimeSpan.FromSeconds(6),
                    ct).ConfigureAwait(false);
                if (duRes.IsSuccess)
                {
                    foreach (string line in duRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        if (long.TryParse(line, NumberStyles.Integer, CultureInfo.InvariantCulture, out long sz) && sz >= 0)
                        {
                            coredumpCount++;
                            coredumpBytes += sz;
                        }
                    }
                }
                else
                {
                    warnings.Add("Нет доступа для подсчёта файлов дампов падений.");
                }
            }
        }

        return new LogsAndDumpsSettingsDto(
            CurrentJournalUsageBytes: journalUsageBytes,
            StorageMode: jCfg.StorageMode,
            MaxLevelStore: jCfg.MaxLevelStore,
            SystemMaxUseMegabytes: jCfg.SystemMaxUseMegabytes,
            RuntimeMaxUseMegabytes: jCfg.RuntimeMaxUseMegabytes,
            MaxRetentionDays: jCfg.MaxRetentionDays,
            IsCoredumpInstalled: coredumpInstalled,
            CoredumpEnabled: cCfg.Enabled,
            CoredumpMaxUseMegabytes: cCfg.MaxUseMegabytes,
            CurrentCoredumpCount: coredumpCount,
            CurrentCoredumpBytes: coredumpBytes);
    }

    private async Task<IReadOnlyList<string>> ReadAvailableUnitsAsync(UserExecutionSession session, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return [];
        }

        var units = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        Task<CommandResult> systemctlTask = RunAsync(
            "systemctl",
            ["list-units", "--type=service,timer", "--all", "--no-legend", "--no-pager"],
            session,
            CommandPrivilegeMode.CurrentProcess,
            TimeSpan.FromSeconds(8),
            ct);

        CommandPrivilegeMode journalPriv = GetJournalReadPrivilegeMode(session);
        Task<CommandResult> journalUnitsTask = RunAsync(
            "journalctl",
            ["-F", "_SYSTEMD_UNIT", "--no-pager"],
            session,
            journalPriv,
            TimeSpan.FromSeconds(8),
            ct);

        await Task.WhenAll(systemctlTask, journalUnitsTask).ConfigureAwait(false);

        if (systemctlTask.Result.IsSuccess)
        {
            foreach (string rawLine in systemctlTask.Result.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.Length == 0)
                {
                    continue;
                }

                if (line.StartsWith('●') || line.StartsWith('*'))
                {
                    line = line[1..].TrimStart();
                }

                int space = line.IndexOfAny([' ', '\t']);
                string unit = space > 0 ? line[..space] : line;
                if ((unit.EndsWith(".service", StringComparison.OrdinalIgnoreCase) || unit.EndsWith(".timer", StringComparison.OrdinalIgnoreCase)) &&
                    LogsValidators.IsSafeUnitName(unit))
                {
                    units.Add(unit);
                }
            }
        }

        if (journalUnitsTask.Result.IsSuccess)
        {
            foreach (string rawLine in journalUnitsTask.Result.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if ((rawLine.EndsWith(".service", StringComparison.OrdinalIgnoreCase) || rawLine.EndsWith(".timer", StringComparison.OrdinalIgnoreCase)) &&
                    LogsValidators.IsSafeUnitName(rawLine))
                {
                    units.Add(rawLine);
                }
            }
        }

        return units.OrderBy(u => u, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private async Task<IReadOnlyList<JournalBootEntryDto>> ReadBootsAsync(UserExecutionSession session, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return [];
        }

        CommandPrivilegeMode priv = GetJournalReadPrivilegeMode(session);
        CommandResult res = await RunAsync("journalctl", ["--list-boots", "--no-pager"], session, priv, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
        return res.IsSuccess
            ? JournalJsonParser.ParseJournalBoots(res.StdOut)
            : [];
    }

    private async Task<string> BuildSystemSummaryTextAsync(UserExecutionSession session, bool extended, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== Сводка системы ===");
        sb.AppendLine($"Время формирования (UTC): {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:sszzz}");
        sb.AppendLine($"Время формирования (Local): {DateTimeOffset.Now:yyyy-MM-dd HH:mm:sszzz}");
        sb.AppendLine($"Имя хоста: {Environment.MachineName}");

        if (!OperatingSystem.IsLinux())
        {
            sb.AppendLine("Платформа: не Linux");
            return sb.ToString();
        }

        CommandPrivilegeMode readPriv = CommandPrivilegeMode.CurrentProcess;
        Task<string?> osReleaseTask = ReadTextSafeAsync("/etc/os-release", session, readPriv, ct);
        Task<string?> uptimeTask = ReadTextSafeAsync("/proc/uptime", session, readPriv, ct);
        Task<string?> meminfoTask = ReadTextSafeAsync("/proc/meminfo", session, readPriv, ct);
        Task<CommandResult> unameTask = RunAsync("uname", [extended ? "-a" : "-r"], session, readPriv, TimeSpan.FromSeconds(5), ct);
        Task<CommandResult> dfTask = RunAsync("df", extended ? ["-h"] : ["-h", "/"], session, readPriv, TimeSpan.FromSeconds(5), ct);
        Task<CommandResult> failedTask = RunAsync("systemctl", ["--failed", "--no-legend", "--no-pager"], session, readPriv, TimeSpan.FromSeconds(6), ct);

        await Task.WhenAll(osReleaseTask, uptimeTask, meminfoTask, unameTask, dfTask, failedTask).ConfigureAwait(false);

        string? prettyName = ParseOsPrettyName(osReleaseTask.Result);
        if (!string.IsNullOrWhiteSpace(prettyName))
        {
            sb.AppendLine($"ОС: {prettyName}");
        }

        if (unameTask.Result.IsSuccess && !string.IsNullOrWhiteSpace(unameTask.Result.StdOut))
        {
            sb.AppendLine($"Ядро: {unameTask.Result.StdOut.Trim()}");
        }

        if (!string.IsNullOrWhiteSpace(uptimeTask.Result))
        {
            string secToken = uptimeTask.Result.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "0";
            if (double.TryParse(secToken, NumberStyles.Float, CultureInfo.InvariantCulture, out double upSec))
            {
                TimeSpan ts = TimeSpan.FromSeconds(upSec);
                sb.AppendLine($"Uptime: {(int)ts.TotalDays}d {ts.Hours}h {ts.Minutes}m");
            }
        }

        if (!string.IsNullOrWhiteSpace(meminfoTask.Result))
        {
            sb.AppendLine();
            sb.AppendLine("--- Память (/proc/meminfo) ---");
            foreach (string line in meminfoTask.Result.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                if (line.StartsWith("MemTotal:", StringComparison.Ordinal) ||
                    line.StartsWith("MemAvailable:", StringComparison.Ordinal) ||
                    line.StartsWith("SwapTotal:", StringComparison.Ordinal) ||
                    line.StartsWith("SwapFree:", StringComparison.Ordinal))
                {
                    sb.AppendLine(line.Trim());
                }
            }
        }

        if (dfTask.Result.IsSuccess && !string.IsNullOrWhiteSpace(dfTask.Result.StdOut))
        {
            sb.AppendLine();
            sb.AppendLine("--- Диски (df) ---");
            sb.AppendLine(dfTask.Result.StdOut.TrimEnd());
        }

        sb.AppendLine();
        sb.AppendLine("--- Сбойные службы (systemctl --failed) ---");
        string failedText = failedTask.Result.IsSuccess ? failedTask.Result.StdOut.Trim() : string.Empty;
        sb.AppendLine(string.IsNullOrWhiteSpace(failedText) ? "Нет сбойных служб." : failedText);

        if (extended)
        {
            var warnings = new List<string>();
            LogsAndDumpsSettingsDto cfg = await ReadSettingsAsync(session, warnings, ct).ConfigureAwait(false);
            sb.AppendLine();
            sb.AppendLine("--- Настройки журнала и дампов ---");
            sb.AppendLine($"Объём журнала: {cfg.CurrentJournalUsageBytes} байт");
            sb.AppendLine($"Режим хранения: {cfg.StorageMode}");
            sb.AppendLine($"MaxLevelStore: {LogsConfigCodec.FormatLogLevel(cfg.MaxLevelStore)}");
            sb.AppendLine($"SystemMaxUse MB: {cfg.SystemMaxUseMegabytes?.ToString(CultureInfo.InvariantCulture) ?? "default"}");
            sb.AppendLine($"RuntimeMaxUse MB: {cfg.RuntimeMaxUseMegabytes?.ToString(CultureInfo.InvariantCulture) ?? "default"}");
            sb.AppendLine($"MaxRetentionDays: {cfg.MaxRetentionDays?.ToString(CultureInfo.InvariantCulture) ?? "default"}");
            sb.AppendLine($"Дампов coredump: {cfg.CurrentCoredumpCount} шт. ({cfg.CurrentCoredumpBytes} байт)");
        }

        return sb.ToString();
    }

    private async Task<string> BuildCrashBundleTextAsync(
        IReadOnlyList<CoredumpEntryDto> dumps,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== Дампы падений (systemd-coredump) ===");
        if (dumps.Count == 0)
        {
            sb.AppendLine("Зафиксированных падений программ нет.");
            return sb.ToString();
        }

        sb.AppendLine($"Всего найдено записей: {dumps.Count}");
        sb.AppendLine();
        foreach (CoredumpEntryDto d in dumps)
        {
            sb.AppendLine($"{d.TimestampUtc:yyyy-MM-dd HH:mm:sszzz} | PID={d.Pid} | {d.Signal} | {d.Executable} | Unit={d.UnitName ?? "-"} | State={d.CoredumpState} | Size={d.SizeBytes?.ToString(CultureInfo.InvariantCulture) ?? "-"}");
        }

        foreach (CoredumpEntryDto d in dumps.Take(3))
        {
            sb.AppendLine();
            sb.AppendLine($"--- Подробности для PID {d.Pid} ({d.Executable}) ---");
            ModuleResult<CoredumpDetailsDto> info = await GetCoredumpDetailsAsync(d.Pid, d.TimestampUtc, session, ct).ConfigureAwait(false);
            sb.AppendLine(info.Succeeded && info.Value is not null ? info.Value.RawInfoText : $"Не удалось получить детали: {info.ErrorMessage}");
        }

        return sb.ToString();
    }

    private static List<string> BuildJournalctlQueryArgs(LogQueryRequest request, int count, bool reverseOrder)
    {
        var args = new List<string>
        {
            "--no-pager",
            "-o", "json",
            "--output-fields", JournalOutputFields,
            "-n", count.ToString(CultureInfo.InvariantCulture)
        };

        if (reverseOrder)
        {
            args.Add("-r");
        }

        if (request.Preset == LogFilterPreset.PreviousBoot || request.TimeScope == LogTimeScope.PreviousBoot)
        {
            args.Add("-b");
            args.Add("-1");
        }
        else
        {
            switch (request.TimeScope)
            {
                case LogTimeScope.CurrentBoot:
                    args.Add("-b");
                    args.Add("0");
                    break;
                case LogTimeScope.Last15Minutes:
                    args.Add("--since");
                    args.Add("-15min");
                    break;
                case LogTimeScope.Last1Hour:
                    args.Add("--since");
                    args.Add("-1h");
                    break;
                case LogTimeScope.Last24Hours:
                    args.Add("--since");
                    args.Add("-24h");
                    break;
                case LogTimeScope.Last7Days:
                    args.Add("--since");
                    args.Add("-7d");
                    break;
            }
        }

        JournalLogLevel effectivePriority = request.MaxPriority;
        if (request.Preset == LogFilterPreset.ErrorsOnly && effectivePriority > JournalLogLevel.Error)
        {
            effectivePriority = JournalLogLevel.Error;
        }

        if (effectivePriority < JournalLogLevel.Debug)
        {
            args.Add("-p");
            args.Add(LogsConfigCodec.FormatLogLevel(effectivePriority));
        }

        if (request.Preset == LogFilterPreset.KernelAndHardware)
        {
            args.Add("-k");
        }
        else if (request.Preset == LogFilterPreset.SecurityAndAuth)
        {
            args.AddRange(["-u", "ssh.service", "-u", "sshd.service", "-t", "sshd", "-t", "sudo", "-t", "su", "-t", "login", "-t", "systemd-logind", "-t", "polkitd"]);
        }

        if (!string.IsNullOrWhiteSpace(request.UnitOrSource))
        {
            string trimmed = request.UnitOrSource.Trim();
            if (trimmed.Contains('.', StringComparison.Ordinal))
            {
                args.Add("-u");
                args.Add(trimmed);
            }
            else
            {
                args.Add("-t");
                args.Add(trimmed);
            }
        }

        return args;
    }

    private async Task<CommandResult> RunJournalctlWithFieldFallbackAsync(
        List<string> args,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        TimeSpan timeout,
        CancellationToken ct)
    {
        CommandResult res = await RunAsync("journalctl", args, session, privilegeMode, timeout, ct).ConfigureAwait(false);
        if (!res.IsSuccess &&
            (res.StdErr.Contains("output-fields", StringComparison.OrdinalIgnoreCase) ||
             res.StdErr.Contains("unrecognized option", StringComparison.OrdinalIgnoreCase)))
        {
            int idx = args.IndexOf("--output-fields");
            if (idx >= 0 && idx + 1 < args.Count)
            {
                var fallbackArgs = new List<string>(args);
                fallbackArgs.RemoveRange(idx, 2);
                res = await RunAsync("journalctl", fallbackArgs, session, privilegeMode, timeout, ct).ConfigureAwait(false);
            }
        }

        return res;
    }

    private static int FindTargetEntryIndex(
        List<JournalLogEntryDto> entries,
        string? cursor,
        DateTimeOffset centerTimestampUtc)
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            int byCursor = entries.FindIndex(e => string.Equals(e.Cursor, cursor, StringComparison.Ordinal));
            if (byCursor >= 0)
            {
                return byCursor;
            }
        }

        int closestIdx = 0;
        long smallestDiff = long.MaxValue;
        for (int i = 0; i < entries.Count; i++)
        {
            long diff = Math.Abs((entries[i].TimestampUtc - centerTimestampUtc).Ticks);
            if (diff < smallestDiff)
            {
                smallestDiff = diff;
                closestIdx = i;
            }
        }

        return closestIdx;
    }

    private static string FormatLogEntriesText(IReadOnlyList<JournalLogEntryDto> entries, string? notice)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(notice))
        {
            sb.AppendLine($"# Note: {notice}");
        }

        if (entries.Count == 0)
        {
            sb.AppendLine("# No entries.");
            return sb.ToString();
        }

        foreach (JournalLogEntryDto e in entries)
        {
            string pidText = e.Pid.HasValue ? $"({e.Pid.Value.ToString(CultureInfo.InvariantCulture)})" : string.Empty;
            string lvl = LogsConfigCodec.FormatLogLevel(e.Priority).ToUpperInvariant();
            sb.Append(e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fffzzz", CultureInfo.InvariantCulture));
            sb.Append($" [{lvl}] {e.SourceDisplay}{pidText}: ");
            sb.AppendLine(e.Message);
        }

        return sb.ToString();
    }

    private static string FormatLogEntriesJsonl(IReadOnlyList<JournalLogEntryDto> entries)
    {
        if (entries.Count == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        foreach (JournalLogEntryDto e in entries)
        {
            sb.AppendLine(JsonSerializer.Serialize(new
            {
                timestampUtc = e.TimestampUtc,
                priority = LogsConfigCodec.FormatLogLevel(e.Priority),
                priorityNum = (int)e.Priority,
                source = e.SourceDisplay,
                unit = e.UnitName,
                pid = e.Pid,
                uid = e.Uid,
                exe = e.ExecutablePath,
                cmdline = e.CommandLine,
                message = e.Message
            }));
        }

        return sb.ToString();
    }

    private static void WriteZipTextEntry(ZipArchive zip, string entryName, string content)
    {
        ZipArchiveEntry entry = zip.CreateEntry(entryName, CompressionLevel.Optimal);
        using Stream stream = entry.Open();
        using var writer = new StreamWriter(stream, Utf8NoBom);
        writer.Write(content);
    }

    private static string? ParseOsPrettyName(string? osRelease)
    {
        if (string.IsNullOrWhiteSpace(osRelease))
        {
            return null;
        }

        foreach (string line in osRelease.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))
            {
                return line["PRETTY_NAME=".Length..].Trim().Trim('"');
            }
        }

        return null;
    }

    private async Task<bool> CommandExistsAsync(string commandName, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await RunAsync("which", [commandName], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
        return res.IsSuccess && !string.IsNullOrWhiteSpace(res.StdOut);
    }

    private async Task<bool> IsFilePresentAsync(string path, UserExecutionSession session, CancellationToken ct)
    {
        LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        return meta.Exists;
    }

    private async Task<string?> ReadTextSafeAsync(string path, UserExecutionSession session, CommandPrivilegeMode privilegeMode, CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.ReadTextFileAsync(path, session, privilegeMode, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private Task<CommandResult> RunAsync(
        string executable,
        IReadOnlyList<string> args,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = args,
                PrivilegeMode = privilegeMode,
                Timeout = timeout ?? TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    private IDisposable TrackOperation(string title)
    {
        Guid id = Guid.NewGuid();
        _activeOperations[id] = title;
        return new OperationScope(_activeOperations, id);
    }

    private static bool CanRunSudo(UserExecutionSession session) =>
        session.Capabilities is { IsRoot: true } or { CanSudo: true };

    private static CommandPrivilegeMode GetJournalReadPrivilegeMode(UserExecutionSession session) =>
        CanRunSudo(session) ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.AsSessionUser;

    private static bool IsPermissionDeniedText(string? stdOut, string? stdErr)
    {
        string combined = $"{stdOut}\n{stdErr}";
        return combined.Contains("insufficient permissions", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("No journal files were opened", StringComparison.OrdinalIgnoreCase) ||
               combined.Contains("Permission denied", StringComparison.OrdinalIgnoreCase);
    }

    private static ModuleResult PermissionDenied(string message) =>
        ModuleResult.Fail(ModuleErrorCode.PermissionDenied, message);

    private static bool IsRealSystemPath(string path, string prefix) =>
        path.StartsWith(prefix, StringComparison.Ordinal);

    private static string? GetParentDirectory(string path)
    {
        int idx = path.LastIndexOf('/');
        return idx switch
        {
            < 0 => null,
            0 => "/",
            _ => path[..idx]
        };
    }

    private sealed class OperationScope(ConcurrentDictionary<Guid, string> map, Guid id) : IDisposable
    {
        public void Dispose() => map.TryRemove(id, out _);
    }
}
