using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Disks.Internal;

namespace UTools.Modules.Disks;

/// <summary>
/// Executes single-flight asynchronous disk operations (formatting, fsck, read benchmark, RAID creation, dry-run) with streaming logs and progress.
/// </summary>
public sealed partial class DiskJobCoordinator : IDiskJobCoordinator
{
    private const int MaxLogLines = 2000;
    private const int MaxRecentJobs = 20;

    [GeneratedRegex(@"(\d+)\s+bytes\b.*?copied,\s*([0-9]+(?:[.,][0-9]+)?)\s*s(?:ec(?:onds)?)?(?:,\s*([^\r\n]+))?", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex DdProgressRegex();

    [GeneratedRegex(@"(\d{1,3})%", RegexOptions.CultureInvariant)]
    private static partial Regex GenericPercentRegex();

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly Lock _sync = new();
    private readonly List<DiskJobSnapshot> _recentJobs = new();
    private readonly HashSet<Guid> _dismissedJobIds = new();

    private ActiveJobState? _activeJob;
    private bool _disposed;

    public DiskJobCoordinator(ILinuxCommandRunner commandRunner)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        _commandRunner = commandRunner;
    }

    public event Action<DiskJobSnapshot>? JobChanged;

    public DiskJobSnapshot? CurrentJob
    {
        get
        {
            lock (_sync)
            {
                return _activeJob?.BuildSnapshot() ?? _recentJobs.FirstOrDefault();
            }
        }
    }

    public IReadOnlyList<DiskJobSnapshot> RecentJobs
    {
        get
        {
            lock (_sync)
            {
                return _recentJobs.ToArray();
            }
        }
    }

    public async Task<ModuleResult<DiskJobSnapshot>> StartJobAsync(
        DiskJobRequest request,
        UserExecutionSession callerSession,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(callerSession);

        if (ct.IsCancellationRequested)
        {
            return ModuleResult<DiskJobSnapshot>.Fail(
                ModuleErrorCode.Cancelled,
                "Запуск фоновой операции с диском отменён.");
        }

        if (!TryValidateRequestSyntax(request, out ValidatedJobParams? validated, out string? syntaxError) || validated is null)
        {
            return ModuleResult<DiskJobSnapshot>.Fail(ModuleErrorCode.ValidationError, syntaxError!);
        }

        bool requiresSudo = request.Kind != DiskJobKind.DryRunSimulation;
        if (requiresSudo && !DiskSystemTools.CanAttemptSudoForMutation(callerSession))
        {
            return ModuleResult<DiskJobSnapshot>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{callerSession.Username}' отсутствуют права sudo для выполнения дисковой операции.");
        }

        lock (_sync)
        {
            if (_disposed)
            {
                return ModuleResult<DiskJobSnapshot>.Fail(
                    ModuleErrorCode.Cancelled,
                    "Координатор дисковых задач остановлен.");
            }

            if (_activeJob is not null && _activeJob.State is DiskJobState.Pending or DiskJobState.Running)
            {
                return ModuleResult<DiskJobSnapshot>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Уже выполняется другая операция с дисками. Дождитесь её завершения.");
            }
        }

        ModuleResult<ResolvedJobExecutionPlan> planRes =
            await PrepareExecutionPlanAsync(request, validated, callerSession, ct).ConfigureAwait(false);
        if (!planRes.Succeeded)
        {
            return ModuleResult<DiskJobSnapshot>.Fail(planRes.ErrorCode, planRes.ErrorMessage!);
        }

        ResolvedJobExecutionPlan plan = planRes.Value!;

        UserExecutionSession clonedSession;
        try
        {
            clonedSession = callerSession.CloneIndependent();
        }
        catch (ObjectDisposedException)
        {
            return ModuleResult<DiskJobSnapshot>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна.");
        }

        DiskJobSnapshot initialSnapshot;
        ActiveJobState jobState;

        lock (_sync)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return ModuleResult<DiskJobSnapshot>.Fail(
                    ModuleErrorCode.Cancelled,
                    "Координатор дисковых задач остановлен.");
            }

            if (_activeJob is not null && _activeJob.State is DiskJobState.Pending or DiskJobState.Running)
            {
                clonedSession.Dispose();
                return ModuleResult<DiskJobSnapshot>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Уже выполняется другая операция с дисками. Дождитесь её завершения.");
            }

            string title = BuildJobTitle(request, plan);
            var jobCts = new CancellationTokenSource();

            jobState = new ActiveJobState(
                jobId: Guid.NewGuid(),
                kind: request.Kind,
                title: title,
                targetDevice: plan.TargetDeviceDisplay,
                initiatedBy: callerSession.Username,
                canCancel: true,
                startedAt: DateTimeOffset.UtcNow,
                cts: jobCts);

            initialSnapshot = jobState.BuildSnapshot();
            _activeJob = jobState;
            UpsertRecentJobLocked(initialSnapshot);
        }

        NotifyJobChanged(initialSnapshot);

        _ = Task.Run(
            () => RunJobBackgroundAsync(jobState, request, plan, clonedSession),
            CancellationToken.None);

        return ModuleResult<DiskJobSnapshot>.Ok(initialSnapshot);
    }

    public ModuleResult CancelCurrentJob()
    {
        CancellationTokenSource? ctsToCancel = null;
        DiskJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            if (_activeJob is null || _activeJob.State is not (DiskJobState.Pending or DiskJobState.Running))
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, "Нет активной задачи для отмены.");
            }

            if (!_activeJob.CanCancel)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    "Нельзя отменить операцию после начала записи на диск (mkfs/mdadm).");
            }

            _activeJob.StatusMessage = "Отмена операции...";
            _activeJob.CanCancel = false;
            ctsToCancel = _activeJob.Cts;
            snapshotToNotify = _activeJob.BuildSnapshot();
            UpsertRecentJobLocked(snapshotToNotify);
        }

        if (snapshotToNotify is not null)
        {
            NotifyJobChanged(snapshotToNotify);
        }

        try
        {
            ctsToCancel?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Ignore race if job finished concurrently.
        }

        return ModuleResult.Ok();
    }

    public bool IsJobDismissed(Guid jobId)
    {
        if (jobId == Guid.Empty)
        {
            return false;
        }

        lock (_sync)
        {
            return _dismissedJobIds.Contains(jobId);
        }
    }

    public void DismissJob(Guid jobId)
    {
        if (jobId == Guid.Empty)
        {
            return;
        }

        lock (_sync)
        {
            _dismissedJobIds.Add(jobId);
        }
    }

    public void Dispose()
    {
        CancellationTokenSource? ctsToCancel = null;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_activeJob is not null && _activeJob.State is DiskJobState.Pending or DiskJobState.Running)
            {
                ctsToCancel = _activeJob.Cts;
            }
        }

        try
        {
            ctsToCancel?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Ignore race.
        }
    }

    private async Task<ModuleResult<ResolvedJobExecutionPlan>> PrepareExecutionPlanAsync(
        DiskJobRequest request,
        ValidatedJobParams validated,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (request.Kind == DiskJobKind.DryRunSimulation)
        {
            string target = validated.DevicePath ?? "system";
            return ModuleResult<ResolvedJobExecutionPlan>.Ok(new ResolvedJobExecutionPlan(
                TargetDeviceDisplay: target,
                DevicePath: validated.DevicePath,
                CanonicalFilesystem: null,
                NormalizedLabel: null,
                ToolPath: null,
                ToolName: null,
                EffectiveSampleMb: validated.SampleSizeMb,
                RaidArrayDevicePath: null,
                RaidArrayShortName: null,
                RaidLevel: null,
                RaidMembers: Array.Empty<string>()));
        }

        IReadOnlyList<LsblkRawNode> allNodes = await LoadFlattenedLsblkNodesAsync(session, ct).ConfigureAwait(false);

        switch (request.Kind)
        {
            case DiskJobKind.FormatPartition:
            {
                string devPath = validated.DevicePath!;
                string canonicalFs = validated.CanonicalFilesystem!;
                string? mkfsPath = await ResolveMkfsToolAsync(canonicalFs, session, ct).ConfigureAwait(false);
                if (mkfsPath is null)
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        $"Утилита форматирования для '{canonicalFs}' не установлена.");
                }

                LsblkRawNode? node = FindNodeByPath(allNodes, devPath);
                if (node is not null)
                {
                    if (HasProtectedMountRecursive(node, out string? protMp))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ProtectedResource,
                            $"Устройство '{devPath}' защищено системой ({protMp}) и не может быть отформатировано.");
                    }

                    if (IsExtendedContainer(node))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ValidationError,
                            $"'{devPath}' является расширенным контейнером MBR и не подлежит форматированию.");
                    }

                    if (HasAnyMountRecursive(node))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.DependencyConflict,
                            $"Устройство '{devPath}' или один из его разделов сейчас смонтирован. Сначала выполните размонтирование.");
                    }

                    if (IsSpecialSignature(node.FsType) && !request.ForceOverwriteSpecialSignature)
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.DependencyConflict,
                            $"Устройство '{devPath}' содержит специальную сигнатуру '{node.FsType}'. Для перезаписи подтвердите принудительное форматирование.");
                    }
                }

                return ModuleResult<ResolvedJobExecutionPlan>.Ok(new ResolvedJobExecutionPlan(
                    TargetDeviceDisplay: devPath,
                    DevicePath: devPath,
                    CanonicalFilesystem: canonicalFs,
                    NormalizedLabel: validated.NormalizedLabel,
                    ToolPath: mkfsPath,
                    ToolName: Path.GetFileName(mkfsPath),
                    EffectiveSampleMb: 0,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>()));
            }

            case DiskJobKind.CheckFilesystem:
            {
                string devPath = validated.DevicePath!;
                LsblkRawNode? node = FindNodeByPath(allNodes, devPath);
                string? rawFs = !string.IsNullOrWhiteSpace(request.Filesystem) ? request.Filesystem : node?.FsType;

                if (string.IsNullOrWhiteSpace(rawFs))
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Не удалось определить файловую систему на '{devPath}'. Укажите тип ФС явно.");
                }

                if (!DiskPathValidator.ValidateFilesystemName(rawFs, out string canonicalFs, out string? fsErr))
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(ModuleErrorCode.ValidationError, fsErr!);
                }

                if (!DiskFilesystemCatalog.TryGet(canonicalFs, out DiskFilesystemDescriptor? desc) ||
                    desc is null ||
                    desc.CheckBinaries.Length == 0)
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Проверка файловой системы '{canonicalFs}' не поддерживается.");
                }

                string? checkBin = null;
                string? checkBinName = null;
                foreach (string candidate in desc.CheckBinaries)
                {
                    checkBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, candidate, session, ct).ConfigureAwait(false);
                    if (checkBin is not null)
                    {
                        checkBinName = candidate;
                        break;
                    }
                }

                if (checkBin is null)
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        $"Утилита проверки '{string.Join('/', desc.CheckBinaries)}' для '{canonicalFs}' не установлена.");
                }

                if (request.RepairErrors && node is not null)
                {
                    if (HasProtectedMountRecursive(node, out string? protMp))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ProtectedResource,
                            $"Запрещено исправление ошибок на смонтированном системном разделе ({protMp}).");
                    }

                    if (node.MountPoints.Count > 0)
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.DependencyConflict,
                            $"Для исправления ошибок раздел '{devPath}' должен быть размонтирован.");
                    }
                }

                return ModuleResult<ResolvedJobExecutionPlan>.Ok(new ResolvedJobExecutionPlan(
                    TargetDeviceDisplay: devPath,
                    DevicePath: devPath,
                    CanonicalFilesystem: canonicalFs,
                    NormalizedLabel: null,
                    ToolPath: checkBin,
                    ToolName: checkBinName,
                    EffectiveSampleMb: 0,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>()));
            }

            case DiskJobKind.ReadSpeedBenchmark:
            {
                string devPath = validated.DevicePath!;
                string? ddBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "dd", session, ct).ConfigureAwait(false);
                if (ddBin is null)
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита dd не найдена.");
                }

                int effectiveMb = validated.SampleSizeMb;
                LsblkRawNode? node = FindNodeByPath(allNodes, devPath);
                if (node is not null && node.SizeBytes > 0)
                {
                    long deviceMb = node.SizeBytes / (1024L * 1024L);
                    if (deviceMb < 1)
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ValidationError,
                            $"Устройство '{devPath}' слишком мало (меньше 1 МиБ) для замера скорости чтения.");
                    }

                    if (deviceMb < effectiveMb)
                    {
                        effectiveMb = (int)deviceMb;
                    }
                }

                return ModuleResult<ResolvedJobExecutionPlan>.Ok(new ResolvedJobExecutionPlan(
                    TargetDeviceDisplay: devPath,
                    DevicePath: devPath,
                    CanonicalFilesystem: null,
                    NormalizedLabel: null,
                    ToolPath: ddBin,
                    ToolName: "dd",
                    EffectiveSampleMb: effectiveMb,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>()));
            }

            case DiskJobKind.CreateRaidArray:
            {
                string? mdadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "mdadm", session, ct).ConfigureAwait(false);
                if (mdadmBin is null)
                {
                    return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита mdadm не установлена. Установите пакет mdadm в разделе «Пакеты».");
                }

                foreach (string memberPath in validated.RaidMembers)
                {
                    LsblkRawNode? node = FindNodeByPath(allNodes, memberPath);
                    if (node is null)
                    {
                        continue;
                    }

                    if (HasProtectedMountRecursive(node, out string? protMp))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ProtectedResource,
                            $"Системное устройство '{memberPath}' ({protMp}) нельзя включать в RAID.");
                    }

                    if (IsExtendedContainer(node))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ValidationError,
                            $"'{memberPath}' является расширенным контейнером MBR и не может быть участником RAID.");
                    }

                    if (HasAnyMountRecursive(node))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.DependencyConflict,
                            $"Устройство '{memberPath}' сейчас смонтировано. Сначала размонтируйте его.");
                    }

                    if (LsblkJsonParser.IsRaidNode(node))
                    {
                        return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                            ModuleErrorCode.ValidationError,
                            $"'{memberPath}' уже является RAID-массивом.");
                    }
                }

                return ModuleResult<ResolvedJobExecutionPlan>.Ok(new ResolvedJobExecutionPlan(
                    TargetDeviceDisplay: validated.RaidArrayDevicePath!,
                    DevicePath: null,
                    CanonicalFilesystem: null,
                    NormalizedLabel: null,
                    ToolPath: mdadmBin,
                    ToolName: "mdadm",
                    EffectiveSampleMb: 0,
                    RaidArrayDevicePath: validated.RaidArrayDevicePath,
                    RaidArrayShortName: validated.RaidArrayShortName,
                    RaidLevel: validated.RaidLevel,
                    RaidMembers: validated.RaidMembers));
            }

            default:
                return ModuleResult<ResolvedJobExecutionPlan>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Неизвестный тип дисковой задачи: {request.Kind}.");
        }
    }

    private async Task RunJobBackgroundAsync(
        ActiveJobState job,
        DiskJobRequest request,
        ResolvedJobExecutionPlan plan,
        UserExecutionSession clonedSession)
    {
        try
        {
            TransitionState(job, DiskJobState.Running, progressPercent: 5, statusMessage: "Запуск операции...");
            CancellationToken jobToken = job.Cts.Token;

            switch (request.Kind)
            {
                case DiskJobKind.FormatPartition:
                    await RunFormatPartitionAsync(job, plan, clonedSession, jobToken).ConfigureAwait(false);
                    break;

                case DiskJobKind.CheckFilesystem:
                    await RunCheckFilesystemAsync(job, request, plan, clonedSession, jobToken).ConfigureAwait(false);
                    break;

                case DiskJobKind.ReadSpeedBenchmark:
                    await RunReadBenchmarkAsync(job, plan, clonedSession, jobToken).ConfigureAwait(false);
                    break;

                case DiskJobKind.CreateRaidArray:
                    await RunCreateRaidArrayAsync(job, plan, clonedSession, jobToken).ConfigureAwait(false);
                    break;

                case DiskJobKind.DryRunSimulation:
                    await RunDryRunSimulationAsync(job, clonedSession, jobToken).ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            FlushPendingOutputLines(job);
            CompleteJobCancelled(job);
        }
        catch (Exception ex)
        {
            FlushPendingOutputLines(job);
            CompleteJobFailed(job, ex.Message);
        }
        finally
        {
            lock (_sync)
            {
                if (ReferenceEquals(_activeJob, job))
                {
                    _activeJob = null;
                }
            }

            job.Cts.Dispose();
            clonedSession.Dispose();
        }
    }

    private async Task RunFormatPartitionAsync(
        ActiveJobState job,
        ResolvedJobExecutionPlan plan,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string devPath = plan.DevicePath!;
        string canonicalFs = plan.CanonicalFilesystem!;

        ct.ThrowIfCancellationRequested();

        // Disable cancellation once destructive writes begin.
        UpdateProgress(job, progressPercent: 15, statusMessage: $"Очистка старых сигнатур на {devPath}...", canCancel: false);
        AppendSystemLog(job, $"Начало форматирования {devPath} в {canonicalFs}...");

        string? wipefsBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "wipefs", session, ct).ConfigureAwait(false);
        if (wipefsBin is not null)
        {
            CommandResult wipeRes = await ExecuteStreamingCommandAsync(
                job,
                wipefsBin,
                ["-a", "--", devPath],
                CommandPrivilegeMode.RequireSudo,
                standardInput: null,
                session,
                CancellationToken.None).ConfigureAwait(false);
            FlushPendingOutputLines(job);

            if (!wipeRes.IsSuccess &&
                wipeRes.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied)
            {
                CompleteJobFromCommandFailure(job, wipeRes, $"Недостаточно прав для очистки сигнатур {devPath}.");
                return;
            }
        }

        UpdateProgress(job, progressPercent: 30, statusMessage: $"Создание файловой системы {canonicalFs} на {devPath}...", canCancel: false);

        IReadOnlyList<string> mkfsArgs = DiskFilesystemCatalog.BuildFormatArguments(canonicalFs, devPath, plan.NormalizedLabel);
        CommandResult mkfsRes = await ExecuteStreamingCommandAsync(
            job,
            plan.ToolPath!,
            mkfsArgs,
            CommandPrivilegeMode.RequireSudo,
            standardInput: null,
            session,
            CancellationToken.None).ConfigureAwait(false);
        FlushPendingOutputLines(job);

        if (!mkfsRes.IsSuccess)
        {
            CompleteJobFromCommandFailure(job, mkfsRes, $"Ошибка форматирования {devPath} в {canonicalFs}.");
            return;
        }

        UpdateProgress(job, progressPercent: 90, statusMessage: "Обновление таблицы устройств udev...", canCancel: false);
        string? udevadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "udevadm", session, CancellationToken.None).ConfigureAwait(false);
        if (udevadmBin is not null)
        {
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = udevadmBin,
                    Arguments = ["settle", "--timeout=10"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                CancellationToken.None).ConfigureAwait(false);
        }

        CompleteJobSucceeded(job, $"Устройство {devPath} успешно отформатировано в {canonicalFs}.");
    }

    private async Task RunCheckFilesystemAsync(
        ActiveJobState job,
        DiskJobRequest request,
        ResolvedJobExecutionPlan plan,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string devPath = plan.DevicePath!;
        string canonicalFs = plan.CanonicalFilesystem!;
        string toolPath = plan.ToolPath!;
        string toolName = plan.ToolName ?? Path.GetFileName(toolPath);
        bool readOnlyCheck = !request.RepairErrors;

        IReadOnlyList<string> args = BuildFsckArguments(canonicalFs, toolName, devPath, readOnlyCheck);
        UpdateProgress(
            job,
            progressPercent: 15,
            statusMessage: readOnlyCheck
                ? $"Проверка файловой системы {canonicalFs} на {devPath} (только чтение)..."
                : $"Проверка и исправление ошибок {canonicalFs} на {devPath}...",
            canCancel: true);

        CommandResult res = await ExecuteStreamingCommandAsync(
            job,
            toolPath,
            args,
            CommandPrivilegeMode.RequireSudo,
            standardInput: null,
            session,
            ct).ConfigureAwait(false);
        FlushPendingOutputLines(job);

        if (res.FailureKind == CommandFailureKind.Cancelled)
        {
            CompleteJobCancelled(job);
            return;
        }

        if (res.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied or CommandFailureKind.TimedOut or CommandFailureKind.CommandNotFound)
        {
            CompleteJobFromCommandFailure(job, res, $"Не удалось выполнить проверку файловой системы {devPath}.");
            return;
        }

        CompleteCheckFilesystemJob(job, canonicalFs, toolName, devPath, readOnlyCheck, res);
    }

    private void CompleteCheckFilesystemJob(
        ActiveJobState job,
        string canonicalFs,
        string toolName,
        string devPath,
        bool readOnlyCheck,
        CommandResult res)
    {
        int code = res.ExitCode;
        if (code < 0)
        {
            CompleteJobFromCommandFailure(job, res, $"Утилита проверки {toolName} завершилась с ошибкой (код {code}).");
            return;
        }

        string combined = BuildCombinedJobOutput(job, res);

        if (canonicalFs == "ntfs")
        {
            CompleteNtfsCheckJob(job, toolName, devPath, readOnlyCheck, code, res, combined);
            return;
        }

        if (canonicalFs is "btrfs" or "xfs")
        {
            CompleteNonPosixCheckJob(job, canonicalFs, toolName, devPath, readOnlyCheck, code, res, combined);
            return;
        }

        if (code >= 8)
        {
            CompleteJobFromCommandFailure(job, res, $"Утилита проверки {toolName} завершилась с ошибкой (код {code}).");
            return;
        }

        bool clean = code == 0;
        bool corrected = !readOnlyCheck && ((code & 1) != 0 || (code & 2) != 0);
        bool errorsRemain = (code & 4) != 0 || (readOnlyCheck && code != 0);

        string summary = clean
            ? $"Файловая система {canonicalFs} на {devPath} не содержит ошибок."
            : corrected && !errorsRemain
                ? $"Ошибки файловой системы {canonicalFs} на {devPath} успешно исправлены."
                : readOnlyCheck
                    ? $"Обнаружены ошибки на {devPath} (код fsck {code}). Для исправления размонтируйте раздел и запустите проверку с исправлением."
                    : $"После проверки на {devPath} остались неисправленные ошибки (код {code}).";

        var fsckResult = new DiskFsckResultDto(
            DevicePath: devPath,
            ReadOnlyCheck: readOnlyCheck,
            Clean: clean,
            ErrorsCorrected: corrected,
            ErrorsRemain: errorsRemain,
            RawExitCode: code,
            Summary: summary);

        lock (_sync)
        {
            job.FsckResult = fsckResult;
        }

        if (!readOnlyCheck && errorsRemain)
        {
            CompleteJobFailed(job, summary);
        }
        else
        {
            CompleteJobSucceeded(job, summary);
        }
    }

    private void CompleteNtfsCheckJob(
        ActiveJobState job,
        string toolName,
        string devPath,
        bool readOnlyCheck,
        int code,
        CommandResult res,
        string combined)
    {
        if (code != 0)
        {
            if (combined.Contains("Refusing to operate on read-write mounted device", StringComparison.OrdinalIgnoreCase))
            {
                CompleteJobFromCommandFailure(
                    job,
                    res,
                    $"Невозможно проверить NTFS на смонтированном на запись разделе {devPath}. Сначала размонтируйте раздел.");
                return;
            }

            if (combined.Contains("ERROR: You must specify a device", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("ERROR: Unknown option", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("ERROR: Too many arguments", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("Failed to access", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("Error opening", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("Failed to determine whether", StringComparison.OrdinalIgnoreCase))
            {
                CompleteJobFromCommandFailure(job, res, $"Утилита проверки {toolName} завершилась с ошибкой (код {code}).");
                return;
            }

            if (readOnlyCheck &&
                combined.Contains("The startup data can be fixed, but no change was requested", StringComparison.OrdinalIgnoreCase))
            {
                string roSummary = $"Обнаружены ошибки файловой системы ntfs на {devPath}. Для исправления размонтируйте раздел и запустите проверку с исправлением.";
                SetFsckResult(job, new DiskFsckResultDto(
                    DevicePath: devPath,
                    ReadOnlyCheck: true,
                    Clean: false,
                    ErrorsCorrected: false,
                    ErrorsRemain: true,
                    RawExitCode: code,
                    Summary: roSummary));
                CompleteJobSucceeded(job, roSummary);
                return;
            }

            bool mentionsChkdsk = combined.Contains("chkdsk", StringComparison.OrdinalIgnoreCase);
            string failSummary = mentionsChkdsk
                ? $"Не удалось восстановить файловую систему ntfs на {devPath} (код {code}). Рекомендуется выполнить проверку в Windows командой chkdsk /f."
                : readOnlyCheck
                    ? $"Обнаружены ошибки файловой системы ntfs на {devPath} (код {code}). Для исправления размонтируйте раздел и запустите проверку с исправлением."
                    : $"После проверки ntfs на {devPath} остались неисправленные ошибки (код {code}).";

            SetFsckResult(job, new DiskFsckResultDto(
                DevicePath: devPath,
                ReadOnlyCheck: readOnlyCheck,
                Clean: false,
                ErrorsCorrected: false,
                ErrorsRemain: true,
                RawExitCode: code,
                Summary: failSummary));

            if (!readOnlyCheck)
            {
                CompleteJobFailed(job, failSummary);
            }
            else
            {
                CompleteJobSucceeded(job, failSummary);
            }

            return;
        }

        bool issuesFoundOrFixed =
            combined.Contains("Attempting to correct errors", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("Going to empty the journal", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("The startup data can be fixed", StringComparison.OrdinalIgnoreCase) ||
            combined.Contains("FAILED", StringComparison.Ordinal);

        if (readOnlyCheck)
        {
            string summary = issuesFoundOrFixed
                ? $"Обнаружены ошибки файловой системы ntfs на {devPath}. Для исправления размонтируйте раздел и запустите проверку с исправлением."
                : $"Файловая система ntfs на {devPath} не содержит ошибок.";
            SetFsckResult(job, new DiskFsckResultDto(
                DevicePath: devPath,
                ReadOnlyCheck: true,
                Clean: !issuesFoundOrFixed,
                ErrorsCorrected: false,
                ErrorsRemain: issuesFoundOrFixed,
                RawExitCode: code,
                Summary: summary));
            CompleteJobSucceeded(job, summary);
            return;
        }

        string repairSummary = issuesFoundOrFixed
            ? $"Ошибки файловой системы ntfs на {devPath} успешно исправлены (флаг dirty сброшен)."
            : $"Файловая система ntfs на {devPath} проверена: ошибок не обнаружено (флаг dirty проверен/сброшен).";
        SetFsckResult(job, new DiskFsckResultDto(
            DevicePath: devPath,
            ReadOnlyCheck: false,
            Clean: !issuesFoundOrFixed,
            ErrorsCorrected: issuesFoundOrFixed,
            ErrorsRemain: false,
            RawExitCode: code,
            Summary: repairSummary));
        CompleteJobSucceeded(job, repairSummary);
    }

    private void CompleteNonPosixCheckJob(
        ActiveJobState job,
        string canonicalFs,
        string toolName,
        string devPath,
        bool readOnlyCheck,
        int code,
        CommandResult res,
        string combined)
    {
        if (code == 0)
        {
            string okSummary = $"Файловая система {canonicalFs} на {devPath} не содержит ошибок.";
            SetFsckResult(job, new DiskFsckResultDto(
                DevicePath: devPath,
                ReadOnlyCheck: readOnlyCheck,
                Clean: true,
                ErrorsCorrected: false,
                ErrorsRemain: false,
                RawExitCode: 0,
                Summary: okSummary));
            CompleteJobSucceeded(job, okSummary);
            return;
        }

        if (readOnlyCheck)
        {
            bool operationalError =
                (canonicalFs == "xfs" && code >= 3) ||
                (canonicalFs == "btrfs" &&
                 (combined.Contains("cannot open", StringComparison.OrdinalIgnoreCase) ||
                  combined.Contains("No such file", StringComparison.OrdinalIgnoreCase) ||
                  combined.Contains("ERROR: mount check", StringComparison.OrdinalIgnoreCase)));

            if (operationalError)
            {
                CompleteJobFromCommandFailure(job, res, $"Утилита проверки {toolName} завершилась с ошибкой (код {code}).");
                return;
            }

            string roErrSummary = $"Обнаружены ошибки файловой системы {canonicalFs} на {devPath} (код {code}). Для исправления размонтируйте раздел и запустите проверку с исправлением.";
            SetFsckResult(job, new DiskFsckResultDto(
                DevicePath: devPath,
                ReadOnlyCheck: true,
                Clean: false,
                ErrorsCorrected: false,
                ErrorsRemain: true,
                RawExitCode: code,
                Summary: roErrSummary));
            CompleteJobSucceeded(job, roErrSummary);
            return;
        }

        string failSummary = $"После проверки {canonicalFs} на {devPath} остались неисправленные ошибки (код {code}).";
        SetFsckResult(job, new DiskFsckResultDto(
            DevicePath: devPath,
            ReadOnlyCheck: false,
            Clean: false,
            ErrorsCorrected: false,
            ErrorsRemain: true,
            RawExitCode: code,
            Summary: failSummary));
        CompleteJobFailed(job, failSummary);
    }

    private void SetFsckResult(ActiveJobState job, DiskFsckResultDto result)
    {
        lock (_sync)
        {
            job.FsckResult = result;
        }
    }

    private string BuildCombinedJobOutput(ActiveJobState job, CommandResult res)
    {
        var sb = new StringBuilder();
        lock (_sync)
        {
            foreach (string line in job.GetLogLinesView())
            {
                sb.AppendLine(line);
            }
        }

        if (!string.IsNullOrWhiteSpace(res.StdOut))
        {
            sb.AppendLine(res.StdOut);
        }

        if (!string.IsNullOrWhiteSpace(res.StdErr))
        {
            sb.AppendLine(res.StdErr);
        }

        return sb.ToString();
    }

    private async Task RunReadBenchmarkAsync(
        ActiveJobState job,
        ResolvedJobExecutionPlan plan,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string devPath = plan.DevicePath!;
        string ddBin = plan.ToolPath!;
        int sampleMb = plan.EffectiveSampleMb;
        long expectedBytes = (long)sampleMb * 1_048_576L;

        UpdateProgress(job, progressPercent: 10, statusMessage: $"Чтение {sampleMb} МиБ с {devPath} (direct I/O)...", canCancel: true);

        var sw = Stopwatch.StartNew();
        CommandResult ddRes = await ExecuteStreamingCommandAsync(
            job,
            ddBin,
            [$"if={devPath}", "of=/dev/null", "bs=1M", $"count={sampleMb}", "iflag=direct", "status=progress"],
            CommandPrivilegeMode.RequireSudo,
            standardInput: null,
            session,
            ct,
            expectedBytesForDd: expectedBytes).ConfigureAwait(false);
        sw.Stop();
        FlushPendingOutputLines(job);

        if (ddRes.FailureKind == CommandFailureKind.Cancelled)
        {
            CompleteJobCancelled(job);
            return;
        }

        if (!ddRes.IsSuccess && IsDirectIoUnsupported(ddRes, job))
        {
            AppendSystemLog(job, "Устройство не поддерживает iflag=direct; повтор теста в стандартном буферизованном режиме...");
            UpdateProgress(job, progressPercent: 10, statusMessage: $"Чтение {sampleMb} МиБ с {devPath}...", canCancel: true);

            sw.Restart();
            ddRes = await ExecuteStreamingCommandAsync(
                job,
                ddBin,
                [$"if={devPath}", "of=/dev/null", "bs=1M", $"count={sampleMb}", "status=progress"],
                CommandPrivilegeMode.RequireSudo,
                standardInput: null,
                session,
                ct,
                expectedBytesForDd: expectedBytes).ConfigureAwait(false);
            sw.Stop();
            FlushPendingOutputLines(job);
        }

        if (ddRes.FailureKind == CommandFailureKind.Cancelled)
        {
            CompleteJobCancelled(job);
            return;
        }

        if (!ddRes.IsSuccess)
        {
            CompleteJobFromCommandFailure(job, ddRes, $"Тест скорости чтения {devPath} завершился с ошибкой.");
            return;
        }

        (long bytesRead, double elapsedSeconds) = ExtractDdMetrics(ddRes, job, expectedBytes, sw.Elapsed.TotalSeconds);
        double effectiveSeconds = Math.Max(elapsedSeconds, 0.001);
        double mbPerSec = Math.Round((bytesRead / (1024.0 * 1024.0)) / effectiveSeconds, 2);
        (DiskSpeedTier tier, string comparison) = ClassifySpeedTier(mbPerSec);

        var benchmarkResult = new DiskBenchmarkResultDto(
            DevicePath: devPath,
            BytesRead: bytesRead,
            ElapsedSeconds: Math.Round(effectiveSeconds, 3),
            MegabytesPerSecond: mbPerSec,
            Tier: tier,
            HumanTierComparison: comparison);

        lock (_sync)
        {
            job.BenchmarkResult = benchmarkResult;
        }

        CompleteJobSucceeded(
            job,
            $"Замер скорости завершён: {mbPerSec.ToString("F1", CultureInfo.InvariantCulture)} МиБ/с — {comparison}.");
    }

    private async Task RunCreateRaidArrayAsync(
        ActiveJobState job,
        ResolvedJobExecutionPlan plan,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string arrayPath = plan.RaidArrayDevicePath!;
        string shortName = plan.RaidArrayShortName!;
        string level = plan.RaidLevel!;
        IReadOnlyList<string> members = plan.RaidMembers;

        ct.ThrowIfCancellationRequested();

        UpdateProgress(
            job,
            progressPercent: 20,
            statusMessage: $"Создание RAID-{level} массива {arrayPath} из {members.Count} устройств...",
            canCancel: false);
        AppendSystemLog(job, $"Выполнение mdadm --create {arrayPath} (уровень {level}, диски: {string.Join(", ", members)})...");

        var args = new List<string>(8 + members.Count)
        {
            "--create",
            arrayPath,
            $"--level={level}",
            $"--raid-devices={members.Count}",
            "--run",
            "--metadata=1.2",
            $"--name={shortName}"
        };
        args.AddRange(members);

        CommandResult res = await ExecuteStreamingCommandAsync(
            job,
            plan.ToolPath!,
            args,
            CommandPrivilegeMode.RequireSudo,
            standardInput: "y\n",
            session,
            CancellationToken.None).ConfigureAwait(false);
        FlushPendingOutputLines(job);

        if (!res.IsSuccess)
        {
            CompleteJobFromCommandFailure(job, res, $"Не удалось создать RAID-массив {arrayPath}.");
            return;
        }

        UpdateProgress(job, progressPercent: 90, statusMessage: "Синхронизация udev после создания RAID...", canCancel: false);
        string? udevadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "udevadm", session, CancellationToken.None).ConfigureAwait(false);
        if (udevadmBin is not null)
        {
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = udevadmBin,
                    Arguments = ["settle", "--timeout=10"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                CancellationToken.None).ConfigureAwait(false);
        }

        CompleteJobSucceeded(job, $"RAID-{level} массив {arrayPath} успешно создан.");
    }

    private async Task RunDryRunSimulationAsync(
        ActiveJobState job,
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandPrivilegeMode readPriv = session.Mode == ExecutionContextMode.CurrentProcess
            ? CommandPrivilegeMode.CurrentProcess
            : CommandPrivilegeMode.AsSessionUser;

        UpdateProgress(job, 15, "Проверка доступности lsblk (dry-run)...", canCancel: true);

        string lsblkBin = DiskSystemTools.ResolveLocalBinaryOrFallback("lsblk");
        CommandResult versionRes = await ExecuteStreamingCommandAsync(
            job,
            lsblkBin,
            ["--version"],
            readPriv,
            standardInput: null,
            session,
            ct).ConfigureAwait(false);
        FlushPendingOutputLines(job);

        if (!versionRes.IsSuccess)
        {
            CompleteJobFromCommandFailure(job, versionRes, "Тестовая проверка lsblk завершилась с ошибкой.");
            return;
        }

        string[] steps =
        [
            "Шаг 1/3: Проверка политик защиты системных разделов...",
            "Шаг 2/3: Моделирование выравнивания сегментов (1 МиБ)...",
            "Шаг 3/3: Завершение безопасной симуляции без записи на диски..."
        ];

        for (int i = 0; i < steps.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            await Task.Delay(50, ct).ConfigureAwait(false);
            int pct = 35 + (i + 1) * 20;
            AppendSystemLog(job, steps[i]);
            UpdateProgress(job, pct, steps[i], canCancel: true);
        }

        CompleteJobSucceeded(job, "Тестовая симуляция дисковой задачи (dry-run) успешно завершена.");
    }

    private Task<CommandResult> ExecuteStreamingCommandAsync(
        ActiveJobState job,
        string executable,
        IReadOnlyList<string> arguments,
        CommandPrivilegeMode privilegeMode,
        string? standardInput,
        UserExecutionSession session,
        CancellationToken ct,
        long? expectedBytesForDd = null)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = privilegeMode,
                StandardInput = standardInput,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromMinutes(30),
                OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytesForDd)
            },
            session,
            ct);
    }

    private void HandleOutputChunk(ActiveJobState job, CommandOutputChunk chunk, long? expectedBytesForDd)
    {
        if (string.IsNullOrEmpty(chunk.Text))
        {
            return;
        }

        DiskJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            StringBuilder lineBuf = chunk.IsStdErr ? job.StdErrLineBuf : job.StdOutLineBuf;
            lineBuf.Append(chunk.Text);

            bool changed = false;
            string current = lineBuf.ToString();
            int lineStart = 0;
            int i = 0;

            while (i < current.Length)
            {
                char ch = current[i];
                if (ch == '\n')
                {
                    ProcessLineLocked(job, current[lineStart..i], expectedBytesForDd);
                    changed = true;
                    lineStart = i + 1;
                    i++;
                }
                else if (ch == '\r')
                {
                    if (i + 1 == current.Length)
                    {
                        break;
                    }

                    ProcessLineLocked(job, current[lineStart..i], expectedBytesForDd);
                    changed = true;
                    if (current[i + 1] == '\n')
                    {
                        lineStart = i + 2;
                        i += 2;
                    }
                    else
                    {
                        lineStart = i + 1;
                        i++;
                    }
                }
                else
                {
                    i++;
                }
            }

            if (lineStart > 0)
            {
                lineBuf.Clear();
                if (lineStart < current.Length)
                {
                    lineBuf.Append(current.AsSpan(lineStart));
                }
            }

            if (changed)
            {
                snapshotToNotify = job.BuildSnapshot();
                UpsertRecentJobLocked(snapshotToNotify);
            }
        }

        if (snapshotToNotify is not null)
        {
            NotifyJobChanged(snapshotToNotify);
        }
    }

    private void FlushPendingOutputLines(ActiveJobState job)
    {
        DiskJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            bool changed = false;
            if (job.StdOutLineBuf.Length > 0)
            {
                string rem = job.StdOutLineBuf.ToString();
                job.StdOutLineBuf.Clear();
                foreach (string part in SplitPendingLines(rem))
                {
                    ProcessLineLocked(job, part, null);
                    changed = true;
                }
            }

            if (job.StdErrLineBuf.Length > 0)
            {
                string rem = job.StdErrLineBuf.ToString();
                job.StdErrLineBuf.Clear();
                foreach (string part in SplitPendingLines(rem))
                {
                    ProcessLineLocked(job, part, null);
                    changed = true;
                }
            }

            if (changed)
            {
                snapshotToNotify = job.BuildSnapshot();
                UpsertRecentJobLocked(snapshotToNotify);
            }
        }

        if (snapshotToNotify is not null)
        {
            NotifyJobChanged(snapshotToNotify);
        }
    }

    private static string[] SplitPendingLines(string text)
    {
        return text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
    }

    private static void ProcessLineLocked(ActiveJobState job, string rawLine, long? expectedBytesForDd)
    {
        string trimmed = rawLine.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return;
        }

        if (job.Kind == DiskJobKind.ReadSpeedBenchmark)
        {
            Match ddMatch = DdProgressRegex().Match(trimmed);
            if (ddMatch.Success &&
                long.TryParse(ddMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long bytesCopied))
            {
                if (expectedBytesForDd is > 0)
                {
                    int pct = (int)Math.Round(10.0 + Math.Clamp((double)bytesCopied / expectedBytesForDd.Value, 0.0, 1.0) * 85.0);
                    job.ProgressPercent = Math.Max(job.ProgressPercent, Math.Clamp(pct, 10, 95));
                }

                string speedPart = ddMatch.Groups[3].Success ? $" ({ddMatch.Groups[3].Value.Trim()})" : string.Empty;
                job.StatusMessage = $"Прочитано {bytesCopied / (1024L * 1024L)} МиБ{speedPart}...";
            }
        }
        else if (job.Kind is DiskJobKind.CheckFilesystem or DiskJobKind.FormatPartition)
        {
            Match pctMatch = GenericPercentRegex().Match(trimmed);
            if (pctMatch.Success &&
                int.TryParse(pctMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pct) &&
                pct is >= 0 and <= 100)
            {
                job.ProgressPercent = Math.Max(job.ProgressPercent, Math.Clamp(pct, 10, 95));
            }
        }

        job.AppendLog(trimmed);
    }

    private async Task<IReadOnlyList<LsblkRawNode>> LoadFlattenedLsblkNodesAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string lsblkBin = DiskSystemTools.ResolveLocalBinaryOrFallback("lsblk");
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = lsblkBin,
                Arguments = ["-J", "-b", "-o", LsblkJsonParser.FullColumns],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess &&
            (res.StdErr.Contains("unknown column", StringComparison.OrdinalIgnoreCase) ||
             res.StdOut.Contains("unknown column", StringComparison.OrdinalIgnoreCase)))
        {
            res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = lsblkBin,
                    Arguments = ["-J", "-b", "-o", LsblkJsonParser.LegacyColumns],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);
        }

        if (!res.IsSuccess)
        {
            return Array.Empty<LsblkRawNode>();
        }

        return LsblkJsonParser.FlattenUniqueNodes(LsblkJsonParser.ParseRawTree(res.StdOut));
    }

    private async Task<string?> ResolveMkfsToolAsync(
        string canonicalFs,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!DiskFilesystemCatalog.TryGet(canonicalFs, out DiskFilesystemDescriptor? desc) || desc is null)
        {
            return null;
        }

        string? primary = await DiskSystemTools.ResolveToolAsync(_commandRunner, desc.MkfsBinary, session, ct).ConfigureAwait(false);
        if (primary is not null)
        {
            return primary;
        }

        if (!string.IsNullOrEmpty(desc.FallbackMkfsBinary))
        {
            return await DiskSystemTools.ResolveToolAsync(_commandRunner, desc.FallbackMkfsBinary, session, ct).ConfigureAwait(false);
        }

        return null;
    }

    private static IReadOnlyList<string> BuildFsckArguments(
        string canonicalFs,
        string toolName,
        string devicePath,
        bool readOnlyCheck)
    {
        return canonicalFs switch
        {
            "ext2" or "ext3" or "ext4" => readOnlyCheck
                ? ["-n", "-v", "--", devicePath]
                : ["-f", "-p", "-v", "--", devicePath],
            "vfat" => readOnlyCheck
                ? ["-n", "-v", "--", devicePath]
                : ["-a", "-v", "--", devicePath],
            "exfat" => readOnlyCheck
                ? ["-n", "--", devicePath]
                : ["-p", "--", devicePath],
            // ntfs-3g utilities (ntfsfix) reject "--"; devicePath is already validated to start with "/dev/".
            // Use -d (--clear-dirty) in repair mode so ntfsfix clears the dirty flag when repair succeeds instead of setting it.
            "ntfs" => readOnlyCheck
                ? ["-n", devicePath]
                : ["-d", devicePath],
            "xfs" => readOnlyCheck
                ? ["-n", "--", devicePath]
                : ["--", devicePath],
            "btrfs" => readOnlyCheck
                ? ["check", "--readonly", "--", devicePath]
                : ["check", "--repair", "--force", "--", devicePath],
            "f2fs" => readOnlyCheck
                ? ["--dry-run", "--", devicePath]
                : ["-p", "--", devicePath],
            _ => readOnlyCheck ? ["-n", "--", devicePath] : ["-p", "--", devicePath]
        };
    }

    private bool IsDirectIoUnsupported(CommandResult ddRes, ActiveJobState job)
    {
        string combined = $"{ddRes.StdErr}\n{ddRes.StdOut}";
        if (ContainsDirectIoRejection(combined))
        {
            return true;
        }

        lock (_sync)
        {
            foreach (string line in job.GetLogLinesView())
            {
                if (ContainsDirectIoRejection(line))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool ContainsDirectIoRejection(string text) =>
        text.Contains("Invalid argument", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("Invalid input", StringComparison.OrdinalIgnoreCase) ||
        text.Contains("not supported", StringComparison.OrdinalIgnoreCase);

    private (long BytesRead, double ElapsedSeconds) ExtractDdMetrics(
        CommandResult ddRes,
        ActiveJobState job,
        long fallbackBytes,
        double fallbackElapsedSeconds)
    {
        long bytes = fallbackBytes;
        double elapsed = fallbackElapsedSeconds;

        var candidateLines = new List<string>();
        lock (_sync)
        {
            candidateLines.AddRange(job.GetLogLinesView());
        }

        if (!string.IsNullOrWhiteSpace(ddRes.StdErr))
        {
            candidateLines.AddRange(SplitPendingLines(ddRes.StdErr));
        }

        if (!string.IsNullOrWhiteSpace(ddRes.StdOut))
        {
            candidateLines.AddRange(SplitPendingLines(ddRes.StdOut));
        }

        for (int i = candidateLines.Count - 1; i >= 0; i--)
        {
            Match m = DdProgressRegex().Match(candidateLines[i]);
            if (!m.Success)
            {
                continue;
            }

            if (long.TryParse(m.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedBytes) &&
                parsedBytes > 0)
            {
                bytes = parsedBytes;
            }

            string secStr = m.Groups[2].Value.Replace(',', '.');
            if (double.TryParse(secStr, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedSec) &&
                parsedSec > 0)
            {
                elapsed = parsedSec;
            }

            break;
        }

        return (bytes, elapsed);
    }

    private static (DiskSpeedTier Tier, string Description) ClassifySpeedTier(double mbPerSecond)
    {
        if (mbPerSecond < 45.0)
        {
            return (DiskSpeedTier.Usb2OrBasicSd, "Уровень USB 2.0 или базовой SD-карты (< 45 МиБ/с)");
        }

        if (mbPerSecond < 200.0)
        {
            return (DiskSpeedTier.Usb3OrHdd, "Уровень USB 3.0 или жёсткого диска HDD (45–200 МиБ/с)");
        }

        if (mbPerSecond < 700.0)
        {
            return (DiskSpeedTier.SataSsd, "Уровень SATA SSD (200–700 МиБ/с)");
        }

        return (DiskSpeedTier.NvmeSsd, "Уровень NVMe SSD (≥ 700 МиБ/с)");
    }

    private static bool TryValidateRequestSyntax(
        DiskJobRequest request,
        out ValidatedJobParams? validated,
        out string? error)
    {
        validated = null;
        error = null;

        switch (request.Kind)
        {
            case DiskJobKind.FormatPartition:
                if (!DiskPathValidator.ValidateBlockDevicePath(request.DevicePath, out string fmtDev, out error))
                {
                    return false;
                }

                if (!DiskPathValidator.ValidateFilesystemName(request.Filesystem, out string canonicalFs, out error))
                {
                    return false;
                }

                if (!DiskPathValidator.ValidateLabel(canonicalFs, request.Label, out string? normLabel, out error))
                {
                    return false;
                }

                validated = new ValidatedJobParams(
                    DevicePath: fmtDev,
                    CanonicalFilesystem: canonicalFs,
                    NormalizedLabel: normLabel,
                    SampleSizeMb: 0,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>());
                return true;

            case DiskJobKind.CheckFilesystem:
                if (!DiskPathValidator.ValidateBlockDevicePath(request.DevicePath, out string fsckDev, out error))
                {
                    return false;
                }

                validated = new ValidatedJobParams(
                    DevicePath: fsckDev,
                    CanonicalFilesystem: null,
                    NormalizedLabel: null,
                    SampleSizeMb: 0,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>());
                return true;

            case DiskJobKind.ReadSpeedBenchmark:
                if (!DiskPathValidator.ValidateBlockDevicePath(request.DevicePath, out string benchDev, out error))
                {
                    return false;
                }

                if (request.SampleSizeMegabytes is < 1 or > 4096)
                {
                    error = "Размер выборки для теста скорости должен быть от 1 до 4096 МиБ.";
                    return false;
                }

                validated = new ValidatedJobParams(
                    DevicePath: benchDev,
                    CanonicalFilesystem: null,
                    NormalizedLabel: null,
                    SampleSizeMb: request.SampleSizeMegabytes,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>());
                return true;

            case DiskJobKind.CreateRaidArray:
                if (!DiskPathValidator.ValidateRaidArrayName(request.RaidArrayName, out string arrayDev, out string shortName, out error))
                {
                    return false;
                }

                if (!DiskPathValidator.ValidateRaidLevel(request.RaidLevel, out string normLevel, out int minMembers, out error))
                {
                    return false;
                }

                if (request.RaidMemberDevices is null || request.RaidMemberDevices.Count < minMembers)
                {
                    error = $"Для уровня RAID-{normLevel} необходимо выбрать не менее {minMembers} устройств.";
                    return false;
                }

                var validatedMembers = new List<string>(request.RaidMemberDevices.Count);
                var seenMembers = new HashSet<string>(StringComparer.Ordinal);
                foreach (string rawMember in request.RaidMemberDevices)
                {
                    if (!DiskPathValidator.ValidateBlockDevicePath(rawMember, out string normMember, out error))
                    {
                        return false;
                    }

                    if (!seenMembers.Add(normMember))
                    {
                        error = $"Устройство '{normMember}' указано в списке участников RAID дважды.";
                        return false;
                    }

                    validatedMembers.Add(normMember);
                }

                validated = new ValidatedJobParams(
                    DevicePath: null,
                    CanonicalFilesystem: null,
                    NormalizedLabel: null,
                    SampleSizeMb: 0,
                    RaidArrayDevicePath: arrayDev,
                    RaidArrayShortName: shortName,
                    RaidLevel: normLevel,
                    RaidMembers: validatedMembers);
                return true;

            case DiskJobKind.DryRunSimulation:
                string? dryDev = null;
                if (!string.IsNullOrWhiteSpace(request.DevicePath) &&
                    !DiskPathValidator.ValidateBlockDevicePath(request.DevicePath, out dryDev, out error))
                {
                    return false;
                }

                validated = new ValidatedJobParams(
                    DevicePath: dryDev,
                    CanonicalFilesystem: null,
                    NormalizedLabel: null,
                    SampleSizeMb: request.SampleSizeMegabytes,
                    RaidArrayDevicePath: null,
                    RaidArrayShortName: null,
                    RaidLevel: null,
                    RaidMembers: Array.Empty<string>());
                return true;

            default:
                error = $"Неизвестный тип дисковой задачи: {request.Kind}.";
                return false;
        }
    }

    private static LsblkRawNode? FindNodeByPath(IReadOnlyList<LsblkRawNode> nodes, string devicePath)
    {
        return nodes.FirstOrDefault(n => string.Equals(LsblkJsonParser.NormalizeDevicePath(n), devicePath, StringComparison.Ordinal));
    }

    private static bool HasProtectedMountRecursive(LsblkRawNode node, out string? mountPoint)
    {
        foreach (string mp in node.MountPoints)
        {
            if (DiskPathValidator.IsSystemProtectedMountPoint(mp))
            {
                mountPoint = mp;
                return true;
            }
        }

        foreach (LsblkRawNode child in node.Children)
        {
            if (HasProtectedMountRecursive(child, out mountPoint))
            {
                return true;
            }
        }

        mountPoint = null;
        return false;
    }

    private static bool HasAnyMountRecursive(LsblkRawNode node)
    {
        if (node.MountPoints.Count > 0)
        {
            return true;
        }

        return node.Children.Any(HasAnyMountRecursive);
    }

    private static bool IsExtendedContainer(LsblkRawNode node)
    {
        if (string.IsNullOrWhiteSpace(node.PartType))
        {
            return false;
        }

        string norm = node.PartType.Trim().ToLowerInvariant();
        if (norm.StartsWith("0x", StringComparison.Ordinal))
        {
            norm = norm[2..];
        }

        norm = norm.TrimStart('0');
        return norm is "5" or "f" or "85";
    }

    private static bool IsSpecialSignature(string? fsType)
    {
        if (string.IsNullOrWhiteSpace(fsType))
        {
            return false;
        }

        return fsType.Equals("linux_raid_member", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("LVM2_member", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("crypto_LUKS", StringComparison.OrdinalIgnoreCase) ||
               fsType.Equals("swap", StringComparison.OrdinalIgnoreCase);
    }

    private static string BuildJobTitle(DiskJobRequest request, ResolvedJobExecutionPlan plan)
    {
        if (!string.IsNullOrWhiteSpace(request.Description))
        {
            return request.Description.Trim();
        }

        return request.Kind switch
        {
            DiskJobKind.FormatPartition => $"Форматирование {plan.DevicePath} в {plan.CanonicalFilesystem}",
            DiskJobKind.CheckFilesystem => $"{(request.RepairErrors ? "Исправление" : "Проверка")} ФС {plan.CanonicalFilesystem} на {plan.DevicePath}",
            DiskJobKind.ReadSpeedBenchmark => $"Тест скорости чтения {plan.DevicePath} ({plan.EffectiveSampleMb} МиБ)",
            DiskJobKind.CreateRaidArray => $"Создание RAID-{plan.RaidLevel} массива {plan.RaidArrayDevicePath}",
            DiskJobKind.DryRunSimulation => "Тестовая симуляция дисковой задачи (dry-run)",
            _ => "Операция с диском"
        };
    }

    private void AppendSystemLog(ActiveJobState job, string message)
    {
        DiskJobSnapshot snapshot;
        lock (_sync)
        {
            job.StatusMessage = message;
            job.AppendLog(message);
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void TransitionState(ActiveJobState job, DiskJobState state, int progressPercent, string statusMessage)
    {
        DiskJobSnapshot snapshot;
        lock (_sync)
        {
            job.State = state;
            job.ProgressPercent = progressPercent;
            job.StatusMessage = statusMessage;
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void UpdateProgress(ActiveJobState job, int progressPercent, string statusMessage, bool canCancel)
    {
        DiskJobSnapshot snapshot;
        lock (_sync)
        {
            job.ProgressPercent = progressPercent;
            job.StatusMessage = statusMessage;
            job.CanCancel = canCancel;
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void CompleteJobSucceeded(ActiveJobState job, string statusMessage)
    {
        DiskJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = DiskJobState.Succeeded;
            job.ProgressPercent = 100;
            job.StatusMessage = statusMessage;
            job.ErrorMessage = null;
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void CompleteJobCancelled(ActiveJobState job)
    {
        DiskJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = DiskJobState.Cancelled;
            job.StatusMessage = "Операция отменена.";
            job.ErrorMessage = "Операция отменена пользователем.";
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void CompleteJobFailed(ActiveJobState job, string errorMessage)
    {
        DiskJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = DiskJobState.Failed;
            job.StatusMessage = "Операция завершилась с ошибкой.";
            job.ErrorMessage = errorMessage;
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void CompleteJobFromCommandFailure(ActiveJobState job, CommandResult result, string fallbackMessage)
    {
        string errorMessage = ModuleResult.ExtractDiagnostic(result.StdErr, result.StdOut, fallbackMessage);
        CompleteJobFailed(job, errorMessage);
    }

    private void UpsertRecentJobLocked(DiskJobSnapshot snapshot)
    {
        int existingIdx = _recentJobs.FindIndex(j => j.JobId == snapshot.JobId);
        if (existingIdx >= 0)
        {
            _recentJobs[existingIdx] = snapshot;
        }
        else
        {
            _recentJobs.Insert(0, snapshot);
            if (_recentJobs.Count > MaxRecentJobs)
            {
                for (int i = MaxRecentJobs; i < _recentJobs.Count; i++)
                {
                    _dismissedJobIds.Remove(_recentJobs[i].JobId);
                }

                _recentJobs.RemoveRange(MaxRecentJobs, _recentJobs.Count - MaxRecentJobs);
            }
        }
    }

    private void NotifyJobChanged(DiskJobSnapshot snapshot)
    {
        Action<DiskJobSnapshot>? handler = JobChanged;
        if (handler is null)
        {
            return;
        }

        foreach (Delegate subscriber in handler.GetInvocationList())
        {
            try
            {
                ((Action<DiskJobSnapshot>)subscriber).Invoke(snapshot);
            }
            catch
            {
                // Never propagate subscriber faults to background job thread.
            }
        }
    }

    private sealed record ValidatedJobParams(
        string? DevicePath,
        string? CanonicalFilesystem,
        string? NormalizedLabel,
        int SampleSizeMb,
        string? RaidArrayDevicePath,
        string? RaidArrayShortName,
        string? RaidLevel,
        IReadOnlyList<string> RaidMembers);

    private sealed record ResolvedJobExecutionPlan(
        string TargetDeviceDisplay,
        string? DevicePath,
        string? CanonicalFilesystem,
        string? NormalizedLabel,
        string? ToolPath,
        string? ToolName,
        int EffectiveSampleMb,
        string? RaidArrayDevicePath,
        string? RaidArrayShortName,
        string? RaidLevel,
        IReadOnlyList<string> RaidMembers);

    private sealed class ActiveJobState
    {
        private readonly Queue<string> _logQueue = new();

        public ActiveJobState(
            Guid jobId,
            DiskJobKind kind,
            string title,
            string targetDevice,
            string initiatedBy,
            bool canCancel,
            DateTimeOffset startedAt,
            CancellationTokenSource cts)
        {
            JobId = jobId;
            Kind = kind;
            Title = title;
            TargetDevice = targetDevice;
            InitiatedBy = initiatedBy;
            CanCancel = canCancel;
            StartedAt = startedAt;
            Cts = cts;
            State = DiskJobState.Pending;
            StatusMessage = "Подготовка к запуску...";
        }

        public Guid JobId { get; }
        public DiskJobKind Kind { get; }
        public string Title { get; }
        public string TargetDevice { get; }
        public string InitiatedBy { get; }
        public DiskJobState State { get; set; }
        public int ProgressPercent { get; set; }
        public string StatusMessage { get; set; }
        public bool CanCancel { get; set; }
        public DateTimeOffset StartedAt { get; }
        public DateTimeOffset? FinishedAt { get; set; }
        public string? ErrorMessage { get; set; }
        public DiskBenchmarkResultDto? BenchmarkResult { get; set; }
        public DiskFsckResultDto? FsckResult { get; set; }
        public CancellationTokenSource Cts { get; }
        public StringBuilder StdOutLineBuf { get; } = new();
        public StringBuilder StdErrLineBuf { get; } = new();

        public void AppendLog(string line)
        {
            if (_logQueue.Count >= MaxLogLines)
            {
                _logQueue.Dequeue();
            }

            _logQueue.Enqueue(line);
        }

        public IEnumerable<string> GetLogLinesView() => _logQueue;

        public DiskJobSnapshot BuildSnapshot()
        {
            return new DiskJobSnapshot(
                JobId: JobId,
                Kind: Kind,
                Title: Title,
                TargetDevice: TargetDevice,
                InitiatedBy: InitiatedBy,
                State: State,
                ProgressPercent: ProgressPercent,
                StatusMessage: StatusMessage,
                CanCancel: CanCancel,
                StartedAt: StartedAt,
                FinishedAt: FinishedAt,
                ErrorMessage: ErrorMessage,
                BenchmarkResult: BenchmarkResult,
                FsckResult: FsckResult,
                LogLines: _logQueue.ToArray());
        }
    }
}
