using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups.Internal;
using UTools.Modules.Common;

namespace UTools.Modules.Backups;

/// <summary>
/// Executes single-flight asynchronous backup, restore, system snapshot, and disk-image jobs.
/// </summary>
public sealed partial class BackupJobCoordinator : IBackupJobCoordinator
{
    private const int MaxLogLines = 2000;
    private const int MaxRecentJobs = 20;

    [GeneratedRegex(@"(\d+)\s+bytes\b.*?copied", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex DdProgressRegex();

    [GeneratedRegex(@"(\d{1,3})%", RegexOptions.CultureInvariant)]
    private static partial Regex GenericPercentRegex();

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IBackupManagementService _backupService;
    private readonly BackupStoragePaths _storagePaths;
    private readonly Lock _sync = new();
    private readonly List<BackupJobSnapshot> _recentJobs = new();
    private readonly HashSet<Guid> _dismissedJobIds = new();

    private ActiveJobState? _activeJob;
    private bool _disposed;

    public BackupJobCoordinator(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IBackupManagementService backupService,
        BackupStoragePaths? storagePaths = null)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        ArgumentNullException.ThrowIfNull(backupService);

        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _backupService = backupService;
        _storagePaths = storagePaths ?? backupService.StoragePaths;
    }

    public event Action<BackupJobSnapshot>? JobChanged;

    public BackupJobSnapshot? CurrentJob
    {
        get
        {
            lock (_sync)
            {
                return _activeJob?.BuildSnapshot() ?? _recentJobs.FirstOrDefault();
            }
        }
    }

    public IReadOnlyList<BackupJobSnapshot> RecentJobs
    {
        get
        {
            lock (_sync)
            {
                return _recentJobs.ToArray();
            }
        }
    }

    public async Task<ModuleResult<BackupJobSnapshot>> StartJobAsync(
        BackupJobRequest request,
        UserExecutionSession callerSession,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(callerSession);

        if (ct.IsCancellationRequested)
        {
            return ModuleResult<BackupJobSnapshot>.Fail(
                ModuleErrorCode.Cancelled,
                "Запуск задачи резервного копирования отменён.");
        }

        if (!TryValidateRequestSyntax(request, out ValidatedParams? validated, out string? syntaxErr) || validated is null)
        {
            return ModuleResult<BackupJobSnapshot>.Fail(ModuleErrorCode.ValidationError, syntaxErr!);
        }

        bool requiresSudo = request.Kind != BackupJobKind.DryRunSimulation;
        if (requiresSudo && !BackupValidators.CanAttemptSudoForMutation(callerSession))
        {
            return ModuleResult<BackupJobSnapshot>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{callerSession.Username}' отсутствуют права sudo для выполнения операции резервного копирования.");
        }

        lock (_sync)
        {
            if (_disposed)
            {
                return ModuleResult<BackupJobSnapshot>.Fail(
                    ModuleErrorCode.Cancelled,
                    "Координатор задач резервного копирования остановлен.");
            }

            if (_activeJob is not null && _activeJob.State is BackupJobState.Pending or BackupJobState.Running)
            {
                return ModuleResult<BackupJobSnapshot>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Уже выполняется другая операция резервного копирования. Дождитесь её завершения.");
            }
        }

        ModuleResult<PreparedJobPlan> planRes =
            await PrepareExecutionPlanAsync(request, validated, callerSession, ct).ConfigureAwait(false);
        if (!planRes.Succeeded)
        {
            return ModuleResult<BackupJobSnapshot>.Fail(planRes.ErrorCode, planRes.ErrorMessage!);
        }

        PreparedJobPlan plan = planRes.Value!;

        UserExecutionSession clonedSession;
        try
        {
            clonedSession = callerSession.CloneIndependent();
        }
        catch (ObjectDisposedException)
        {
            return ModuleResult<BackupJobSnapshot>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна.");
        }

        BackupJobSnapshot initialSnapshot;
        ActiveJobState jobState;

        lock (_sync)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return ModuleResult<BackupJobSnapshot>.Fail(
                    ModuleErrorCode.Cancelled,
                    "Координатор задач резервного копирования остановлен.");
            }

            if (_activeJob is not null && _activeJob.State is BackupJobState.Pending or BackupJobState.Running)
            {
                clonedSession.Dispose();
                return ModuleResult<BackupJobSnapshot>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Уже выполняется другая операция резервного копирования. Дождитесь её завершения.");
            }

            var jobCts = new CancellationTokenSource();
            jobState = new ActiveJobState(
                jobId: Guid.NewGuid(),
                kind: request.Kind,
                title: plan.Title,
                targetSummary: plan.TargetSummary,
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

        return ModuleResult<BackupJobSnapshot>.Ok(initialSnapshot);
    }

    public ModuleResult CancelCurrentJob()
    {
        CancellationTokenSource? ctsToCancel = null;
        BackupJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            if (_activeJob is null || _activeJob.State is not (BackupJobState.Pending or BackupJobState.Running))
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, "Нет активной задачи для отмены.");
            }

            if (!_activeJob.CanCancel)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    "Нельзя отменить операцию на текущем критическом этапе.");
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
            // Ignore race if job completed concurrently.
        }

        return ModuleResult.Ok();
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
            if (_activeJob is not null && _activeJob.State is BackupJobState.Pending or BackupJobState.Running)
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

    private static bool TryValidateRequestSyntax(
        BackupJobRequest request,
        out ValidatedParams? validated,
        out string? error)
    {
        validated = null;

        switch (request.Kind)
        {
            case BackupJobKind.DryRunSimulation:
            {
                string title = BackupValidators.ValidateTitle(request.Title, "Тестовая симуляция резервного копирования (dry-run)");
                validated = new ValidatedParams(
                    Title: title,
                    SourcePath: null,
                    TargetDirectory: null,
                    RestoreTargetDirectory: null,
                    SourceDiskDevice: null,
                    BackupId: null,
                    ScheduleId: null,
                    ExcludePatterns: Array.Empty<string>());
                error = null;
                return true;
            }

            case BackupJobKind.CreateFolderBackup:
            {
                if (request.BackupKind is not (BackupKind.FolderRsync or BackupKind.FolderArchive))
                {
                    error = $"Для создания копии папки выберите формат FolderRsync или FolderArchive (передано: {request.BackupKind}).";
                    return false;
                }

                if (!BackupValidators.NormalizeAndValidateAbsolutePath(request.SourcePath, "Исходный каталог", out string normSource, out error))
                {
                    return false;
                }

                if (BackupValidators.IsVirtualSystemPath(normSource))
                {
                    error = $"Виртуальная файловая система '{normSource}' не может быть источником резервной копии.";
                    return false;
                }

                if (!BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "Целевой каталог", out string normTarget, out error))
                {
                    return false;
                }

                if (normTarget == "/" || BackupValidators.IsVirtualSystemPath(normTarget) || BackupValidators.IsProtectedDeletePath(normTarget))
                {
                    error = $"Каталог '{normTarget}' не может использоваться как место хранения резервных копий.";
                    return false;
                }

                if (normSource != "/" && BackupValidators.IsSameOrNestedPath(normTarget, normSource))
                {
                    error = "Целевой каталог не может совпадать с исходным или находиться внутри него.";
                    return false;
                }

                if (!BackupValidators.ValidateExcludePatterns(request.ExcludePatterns, out IReadOnlyList<string> excludes, out error))
                {
                    return false;
                }

                string? normSchedId = null;
                if (!string.IsNullOrWhiteSpace(request.ScheduleId) &&
                    !BackupValidators.ValidateId(request.ScheduleId, "ScheduleId", out normSchedId, out error))
                {
                    return false;
                }

                string title = BackupValidators.ValidateTitle(request.Title, $"Резервная копия {normSource}");
                validated = new ValidatedParams(title, normSource, normTarget, null, null, null, normSchedId, excludes);
                return true;
            }

            case BackupJobKind.RestoreFolderBackup:
            {
                if (!BackupValidators.ValidateId(request.BackupId, "BackupId", out string normId, out error))
                {
                    return false;
                }

                string? normRestoreTarget = null;
                if (!string.IsNullOrWhiteSpace(request.RestoreTargetDirectory))
                {
                    if (!BackupValidators.NormalizeAndValidateAbsolutePath(request.RestoreTargetDirectory, "Каталог восстановления", out normRestoreTarget, out error))
                    {
                        return false;
                    }

                    if (normRestoreTarget == "/" || BackupValidators.IsVirtualSystemPath(normRestoreTarget))
                    {
                        error = $"Каталог '{normRestoreTarget}' не может быть целевым для восстановления папки.";
                        return false;
                    }

                    if (request.DeleteExtraneousFiles && BackupValidators.IsProtectedDeletePath(normRestoreTarget))
                    {
                        error = $"Каталог '{normRestoreTarget}' защищён от восстановления с удалением лишних файлов.";
                        return false;
                    }
                }

                string title = BackupValidators.ValidateTitle(request.Title, $"Восстановление копии {normId}");
                validated = new ValidatedParams(title, null, null, normRestoreTarget, null, normId, null, Array.Empty<string>());
                return true;
            }

            case BackupJobKind.CreateSystemSnapshot:
            {
                string rawSource = string.IsNullOrWhiteSpace(request.SourcePath) ? "/" : request.SourcePath;
                if (!BackupValidators.NormalizeAndValidateAbsolutePath(rawSource, "Исходный корень системы", out string normSource, out error))
                {
                    return false;
                }

                if (BackupValidators.IsVirtualSystemPath(normSource))
                {
                    error = $"Виртуальная файловая система '{normSource}' не может быть источником снимка системы.";
                    return false;
                }

                if (!BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "Целевой каталог", out string normTarget, out error))
                {
                    return false;
                }

                if (normTarget == "/" || BackupValidators.IsVirtualSystemPath(normTarget) || BackupValidators.IsProtectedDeletePath(normTarget))
                {
                    error = $"Каталог '{normTarget}' не может использоваться как место хранения системного снимка.";
                    return false;
                }

                if (!BackupValidators.ValidateExcludePatterns(request.ExcludePatterns, out IReadOnlyList<string> excludes, out error))
                {
                    return false;
                }

                string? normSchedId = null;
                if (!string.IsNullOrWhiteSpace(request.ScheduleId) &&
                    !BackupValidators.ValidateId(request.ScheduleId, "ScheduleId", out normSchedId, out error))
                {
                    return false;
                }

                string title = BackupValidators.ValidateTitle(request.Title, $"Снимок системы ({normSource})");
                validated = new ValidatedParams(title, normSource, normTarget, null, null, null, normSchedId, excludes);
                return true;
            }

            case BackupJobKind.RestoreSystemSnapshot:
            {
                if (!BackupValidators.ValidateId(request.BackupId, "BackupId", out string normId, out error))
                {
                    return false;
                }

                string rawTarget = string.IsNullOrWhiteSpace(request.RestoreTargetDirectory) ? "/" : request.RestoreTargetDirectory;
                if (!BackupValidators.NormalizeAndValidateAbsolutePath(rawTarget, "Целевой каталог восстановления", out string normRestoreTarget, out error))
                {
                    return false;
                }

                if (BackupValidators.IsVirtualSystemPath(normRestoreTarget))
                {
                    error = $"Виртуальная файловая система '{normRestoreTarget}' не может быть целью восстановления.";
                    return false;
                }

                string title = BackupValidators.ValidateTitle(request.Title, $"Восстановление системного снимка {normId}");
                validated = new ValidatedParams(title, null, null, normRestoreTarget, null, normId, null, Array.Empty<string>());
                return true;
            }

            case BackupJobKind.CreateSystemDiskImage:
            {
                string? normDevice = null;
                if (!string.IsNullOrWhiteSpace(request.SourceDiskDevice) &&
                    !BackupValidators.ValidateDevicePath(request.SourceDiskDevice, out normDevice, out error))
                {
                    return false;
                }

                if (!BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "Целевой каталог", out string normTarget, out error))
                {
                    return false;
                }

                if (normTarget == "/" || BackupValidators.IsVirtualSystemPath(normTarget) || BackupValidators.IsProtectedDeletePath(normTarget))
                {
                    error = $"Каталог '{normTarget}' не может использоваться для хранения образа диска.";
                    return false;
                }

                string? normSchedId = null;
                if (!string.IsNullOrWhiteSpace(request.ScheduleId) &&
                    !BackupValidators.ValidateId(request.ScheduleId, "ScheduleId", out normSchedId, out error))
                {
                    return false;
                }

                string title = BackupValidators.ValidateTitle(request.Title, "Образ системного диска");
                validated = new ValidatedParams(title, null, normTarget, null, normDevice, null, normSchedId, Array.Empty<string>());
                return true;
            }

            case BackupJobKind.RunScheduleNow:
            {
                if (!BackupValidators.ValidateId(request.ScheduleId, "ScheduleId", out string normSchedId, out error))
                {
                    return false;
                }

                string title = BackupValidators.ValidateTitle(request.Title, $"Запуск расписания {normSchedId}");
                validated = new ValidatedParams(title, null, null, null, null, null, normSchedId, Array.Empty<string>());
                return true;
            }

            case BackupJobKind.RepeatBackup:
            case BackupJobKind.OverwriteBackup:
            {
                if (!BackupValidators.ValidateId(request.BackupId, "BackupId", out string normId, out error))
                {
                    return false;
                }

                string defaultTitle = request.Kind == BackupJobKind.RepeatBackup
                    ? $"Повторное копирование {normId}"
                    : $"Перезапись копии {normId}";
                string title = BackupValidators.ValidateTitle(request.Title, defaultTitle);
                validated = new ValidatedParams(title, null, null, null, null, normId, null, Array.Empty<string>());
                return true;
            }

            default:
                error = $"Неизвестный тип задачи резервного копирования: {request.Kind}.";
                return false;
        }
    }

    private async Task<ModuleResult<PreparedJobPlan>> PrepareExecutionPlanAsync(
        BackupJobRequest request,
        ValidatedParams validated,
        UserExecutionSession session,
        CancellationToken ct)
    {
        switch (request.Kind)
        {
            case BackupJobKind.DryRunSimulation:
                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: validated.Title,
                    TargetSummary: "dry-run",
                    Item: null,
                    Schedule: null,
                    EffectiveRestoreTarget: null,
                    ResolvedDiskDevice: null,
                    ResolvedDiskSizeBytes: 0,
                    SystemExcludes: Array.Empty<string>()));

            case BackupJobKind.CreateFolderBackup:
            {
                string neededTool = request.BackupKind == BackupKind.FolderRsync ? "rsync" : "tar";
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, neededTool, session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        $"Утилита '{neededTool}' не установлена в системе.");
                }

                if (request.BackupKind == BackupKind.FolderArchive &&
                    request.Compression == BackupCompressionKind.Zstd &&
                    await BackupSystemTools.ResolveToolAsync(_commandRunner, "zstd", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита сжатия 'zstd' не установлена. Выберите Gzip или сжатие Без сжатия.");
                }

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: validated.Title,
                    TargetSummary: $"{validated.SourcePath} -> {validated.TargetDirectory}",
                    Item: null,
                    Schedule: null,
                    EffectiveRestoreTarget: null,
                    ResolvedDiskDevice: null,
                    ResolvedDiskSizeBytes: 0,
                    SystemExcludes: Array.Empty<string>(),
                    ScheduleId: validated.ScheduleId));
            }

            case BackupJobKind.RestoreFolderBackup:
            {
                ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(validated.BackupId!, session, ct).ConfigureAwait(false);
                if (!itemRes.Succeeded)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(itemRes.ErrorCode, itemRes.ErrorMessage!);
                }

                BackupItemDto item = itemRes.Value!;
                if (item.Kind is not (BackupKind.FolderRsync or BackupKind.FolderArchive))
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Копия '{item.BackupId}' имеет тип '{item.Kind}' и не может быть восстановлена как резервная копия папки.");
                }

                string restoreTarget = validated.RestoreTargetDirectory ?? item.SourcePath;
                if (request.DeleteExtraneousFiles && BackupValidators.IsProtectedDeletePath(restoreTarget))
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.ProtectedResource,
                        $"Каталог '{restoreTarget}' защищён от восстановления с удалением лишних файлов.");
                }

                string neededTool = item.Kind == BackupKind.FolderRsync ? "rsync" : "tar";
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, neededTool, session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        $"Утилита '{neededTool}' не установлена в системе.");
                }

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: validated.Title,
                    TargetSummary: $"{item.BackupId} -> {restoreTarget}",
                    Item: item,
                    Schedule: null,
                    EffectiveRestoreTarget: restoreTarget,
                    ResolvedDiskDevice: null,
                    ResolvedDiskSizeBytes: 0,
                    SystemExcludes: Array.Empty<string>()));
            }

            case BackupJobKind.CreateSystemSnapshot:
            {
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, "rsync", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита 'rsync' не установлена в системе.");
                }

                IReadOnlyList<string> extraTargets = await CollectKnownTargetDirectoriesAsync(session, ct).ConfigureAwait(false);
                IReadOnlyList<string> sysExcludes = BackupValidators
                    .BuildSystemExcludes(validated.TargetDirectory, extraTargets, _storagePaths)
                    .Concat(validated.ExcludePatterns)
                    .Distinct(StringComparer.Ordinal)
                    .ToArray();

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: validated.Title,
                    TargetSummary: $"{validated.SourcePath} -> {validated.TargetDirectory}",
                    Item: null,
                    Schedule: null,
                    EffectiveRestoreTarget: null,
                    ResolvedDiskDevice: null,
                    ResolvedDiskSizeBytes: 0,
                    SystemExcludes: sysExcludes,
                    ScheduleId: validated.ScheduleId));
            }

            case BackupJobKind.RestoreSystemSnapshot:
            {
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, "rsync", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита 'rsync' не установлена в системе.");
                }

                ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(validated.BackupId!, session, ct).ConfigureAwait(false);
                if (!itemRes.Succeeded)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(itemRes.ErrorCode, itemRes.ErrorMessage!);
                }

                BackupItemDto item = itemRes.Value!;
                if (item.Kind is not (BackupKind.SystemSnapshot or BackupKind.FolderRsync))
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Копия '{item.BackupId}' не является снимком каталогов (тип '{item.Kind}').");
                }

                LinuxPathMetadata etcMeta = await _fileAccessor
                    .GetPathMetadataAsync($"{item.ArtifactPath.TrimEnd('/')}/etc", session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (!etcMeta.Exists || etcMeta.Kind != LinuxPathKind.Directory)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"В снимке '{item.ArtifactPath}' отсутствует системный каталог 'etc'.");
                }

                string restoreTarget = validated.RestoreTargetDirectory!;
                IReadOnlyList<string> sysExcludes = BackupValidators.BuildSystemExcludes(
                    item.TargetDirectory,
                    restoreTarget == "/" ? null : [item.TargetDirectory],
                    _storagePaths);

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: validated.Title,
                    TargetSummary: $"{item.BackupId} -> {restoreTarget}",
                    Item: item,
                    Schedule: null,
                    EffectiveRestoreTarget: restoreTarget,
                    ResolvedDiskDevice: null,
                    ResolvedDiskSizeBytes: 0,
                    SystemExcludes: sysExcludes));
            }

            case BackupJobKind.CreateSystemDiskImage:
            {
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, "dd", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита 'dd' не установлена в системе.");
                }

                if (request.Compression == BackupCompressionKind.Zstd &&
                    await BackupSystemTools.ResolveToolAsync(_commandRunner, "zstd", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита 'zstd' не установлена. Выберите Gzip или Без сжатия.");
                }

                if (request.Compression == BackupCompressionKind.Gzip &&
                    await BackupSystemTools.ResolveToolAsync(_commandRunner, "gzip", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита 'gzip' не установлена.");
                }

                string? diskDevice = validated.SourceDiskDevice;
                long diskSize = 0;

                if (string.IsNullOrEmpty(diskDevice))
                {
                    SystemDiskTargetInfoDto? sysDisk = _backupService is LinuxBackupManagementService svc
                        ? await svc.GetSystemDiskTargetInfoAsync(session, ct).ConfigureAwait(false)
                        : (await _backupService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false)).Value?.SystemDisk;

                    if (sysDisk is null || string.IsNullOrWhiteSpace(sysDisk.PhysicalDiskPath))
                    {
                        return ModuleResult<PreparedJobPlan>.Fail(
                            ModuleErrorCode.NotFound,
                            "Не удалось автоматически определить физический системный диск.");
                    }

                    diskDevice = sysDisk.PhysicalDiskPath;
                    diskSize = sysDisk.PhysicalDiskSizeBytes;
                }

                if (diskSize <= 0)
                {
                    diskSize = await QueryBlockDeviceSizeBytesAsync(diskDevice, session, ct).ConfigureAwait(false);
                }

                ModuleResult sameDiskCheck = await BackupSystemTools
                    .EnsureTargetIsNotOnSourceDiskAsync(_commandRunner, validated.TargetDirectory!, diskDevice, session, ct)
                    .ConfigureAwait(false);
                if (!sameDiskCheck.Succeeded)
                {
                    return ModuleResult<PreparedJobPlan>.FromFailure(sameDiskCheck);
                }

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: validated.Title,
                    TargetSummary: $"{diskDevice} -> {validated.TargetDirectory}",
                    Item: null,
                    Schedule: null,
                    EffectiveRestoreTarget: null,
                    ResolvedDiskDevice: diskDevice,
                    ResolvedDiskSizeBytes: diskSize,
                    SystemExcludes: Array.Empty<string>(),
                    ScheduleId: validated.ScheduleId));
            }

            case BackupJobKind.RunScheduleNow:
            {
                string schedPath = _storagePaths.GetScheduleJsonPath(validated.ScheduleId!);
                string? json = await _fileAccessor
                    .ReadTextFileAsync(schedPath, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (json is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.NotFound,
                        $"Расписание '{validated.ScheduleId}' не найдено.");
                }

                BackupScheduleDto? schedule = JsonSerializer.Deserialize<BackupScheduleDto>(json, BackupJson.Options);
                if (schedule is null)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.NotFound,
                        $"Конфигурация расписания '{validated.ScheduleId}' повреждена.");
                }

                string runnerPath = _storagePaths.GetRunnerScriptPath(schedule.ScheduleId);
                LinuxPathMetadata runnerMeta = await _fileAccessor
                    .GetPathMetadataAsync(runnerPath, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (!runnerMeta.Exists)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(
                        ModuleErrorCode.NotFound,
                        $"Скрипт запуска '{runnerPath}' не найден.");
                }

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: string.IsNullOrWhiteSpace(request.Title) ? $"Запуск расписания: {schedule.Title}" : validated.Title,
                    TargetSummary: $"{schedule.SourcePath} -> {schedule.TargetDirectory}",
                    Item: null,
                    Schedule: schedule,
                    EffectiveRestoreTarget: null,
                    ResolvedDiskDevice: null,
                    ResolvedDiskSizeBytes: 0,
                    SystemExcludes: Array.Empty<string>()));
            }

            case BackupJobKind.RepeatBackup:
            case BackupJobKind.OverwriteBackup:
            {
                ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(validated.BackupId!, session, ct).ConfigureAwait(false);
                if (!itemRes.Succeeded)
                {
                    return ModuleResult<PreparedJobPlan>.Fail(itemRes.ErrorCode, itemRes.ErrorMessage!);
                }

                BackupItemDto item = itemRes.Value!;
                ModuleResult toolCheck = await ValidateToolsForBackupKindAsync(item.Kind, item.Compression, session, ct)
                    .ConfigureAwait(false);
                if (!toolCheck.Succeeded)
                {
                    return ModuleResult<PreparedJobPlan>.FromFailure(toolCheck);
                }

                IReadOnlyList<string> sysExcludes = Array.Empty<string>();
                string? diskDevice = null;
                long diskSize = 0;

                if (item.Kind == BackupKind.SystemSnapshot)
                {
                    IReadOnlyList<string> extraTargets = await CollectKnownTargetDirectoriesAsync(session, ct).ConfigureAwait(false);
                    sysExcludes = BackupValidators
                        .BuildSystemExcludes(item.TargetDirectory, extraTargets, _storagePaths)
                        .Concat(item.ExcludePatterns ?? Array.Empty<string>())
                        .Distinct(StringComparer.Ordinal)
                        .ToArray();
                }
                else if (item.Kind == BackupKind.SystemDiskImage)
                {
                    if (!BackupValidators.ValidateDevicePath(item.SourceDiskDevice, out diskDevice, out string? devErr))
                    {
                        return ModuleResult<PreparedJobPlan>.Fail(ModuleErrorCode.ValidationError, devErr!);
                    }

                    ModuleResult sameDiskCheck = await BackupSystemTools
                        .EnsureTargetIsNotOnSourceDiskAsync(_commandRunner, item.TargetDirectory, diskDevice, session, ct)
                        .ConfigureAwait(false);
                    if (!sameDiskCheck.Succeeded)
                    {
                        return ModuleResult<PreparedJobPlan>.FromFailure(sameDiskCheck);
                    }

                    diskSize = await QueryBlockDeviceSizeBytesAsync(diskDevice, session, ct).ConfigureAwait(false);
                }

                string title = string.IsNullOrWhiteSpace(request.Title)
                    ? (request.Kind == BackupJobKind.RepeatBackup ? $"Повтор: {item.Title}" : $"Перезапись: {item.Title}")
                    : validated.Title;

                string targetSummary = request.Kind == BackupJobKind.RepeatBackup
                    ? (item.Kind == BackupKind.SystemDiskImage
                        ? $"{diskDevice} -> {item.TargetDirectory}"
                        : $"{item.SourcePath} -> {item.TargetDirectory}")
                    : $"{item.BackupId} ({item.ArtifactPath})";

                return ModuleResult<PreparedJobPlan>.Ok(new PreparedJobPlan(
                    Title: title,
                    TargetSummary: targetSummary,
                    Item: item,
                    Schedule: null,
                    EffectiveRestoreTarget: null,
                    ResolvedDiskDevice: diskDevice,
                    ResolvedDiskSizeBytes: diskSize,
                    SystemExcludes: sysExcludes,
                    ScheduleId: item.ScheduleId));
            }

            default:
                return ModuleResult<PreparedJobPlan>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Неизвестный тип задачи: {request.Kind}.");
        }
    }

    private async Task RunJobBackgroundAsync(
        ActiveJobState job,
        BackupJobRequest request,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        try
        {
            TransitionState(job, BackupJobState.Running, 2, "Выполнение задачи...");

            switch (request.Kind)
            {
                case BackupJobKind.DryRunSimulation:
                    await ExecuteDryRunAsync(job).ConfigureAwait(false);
                    break;

                case BackupJobKind.CreateFolderBackup:
                    await ExecuteCreateFolderBackupAsync(job, request, plan, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.RestoreFolderBackup:
                    await ExecuteRestoreFolderBackupAsync(job, request, plan, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.CreateSystemSnapshot:
                    await ExecuteCreateSystemSnapshotAsync(job, request, plan, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.RestoreSystemSnapshot:
                    await ExecuteRestoreSystemSnapshotAsync(job, request, plan, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.CreateSystemDiskImage:
                    await ExecuteCreateSystemDiskImageAsync(job, request, plan, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.RunScheduleNow:
                    await ExecuteRunScheduleNowAsync(job, plan.Schedule!, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.RepeatBackup:
                    await ExecuteRepeatBackupAsync(job, plan, session).ConfigureAwait(false);
                    break;

                case BackupJobKind.OverwriteBackup:
                    await ExecuteOverwriteBackupAsync(job, plan, session).ConfigureAwait(false);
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
            session.Dispose();
            job.Cts.Dispose();
        }
    }

    private async Task ExecuteDryRunAsync(ActiveJobState job)
    {
        CancellationToken ct = job.Cts.Token;

        AppendSystemLog(job, "[1/3] Проверка параметров и исключений резервного копирования...");
        UpdateProgress(job, 25, "Проверка параметров...", canCancel: true);
        await Task.Delay(50, ct).ConfigureAwait(false);

        AppendSystemLog(job, "[2/3] Симуляция инкрементальной синхронизации (без записи на диск)...");
        UpdateProgress(job, 65, "Симуляция копирования...", canCancel: true);
        await Task.Delay(50, ct).ConfigureAwait(false);

        AppendSystemLog(job, "[3/3] Симуляция обновления каталога резервных копий...");
        UpdateProgress(job, 95, "Завершение симуляции...", canCancel: true);
        await Task.Delay(50, ct).ConfigureAwait(false);

        CompleteJobSucceeded(job, "Симуляция резервного копирования успешно завершена.");
    }

    private async Task ExecuteCreateFolderBackupAsync(
        ActiveJobState job,
        BackupJobRequest request,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        string sourcePath = request.SourcePath!.Trim().TrimEnd('/');
        if (sourcePath.Length == 0)
        {
            sourcePath = "/";
        }
        else
        {
            BackupValidators.NormalizeAndValidateAbsolutePath(request.SourcePath, "source", out sourcePath, out _);
        }

        BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "target", out string targetDir, out _);
        BackupValidators.ValidateExcludePatterns(request.ExcludePatterns, out IReadOnlyList<string> excludes, out _);

        LinuxPathMetadata sourceMeta = await _fileAccessor
            .GetPathMetadataAsync(sourcePath, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!sourceMeta.Exists || sourceMeta.Kind != LinuxPathKind.Directory)
        {
            CompleteJobFailed(job, $"Исходный каталог '{sourcePath}' не найден.");
            return;
        }

        string? computedFingerprint = null;
        string fpKey = BuildManualFingerprintKey(request.BackupKind, sourcePath, targetDir);
        string fpPath = _storagePaths.GetFingerprintPath(fpKey);

        if (request.SkipIfUnchanged)
        {
            AppendSystemLog(job, "Вычисление отпечатка исходного каталога (без обращения к целевому диску)...");
            UpdateProgress(job, 8, "Проверка изменений источника...", canCancel: true);

            string fpCmd = BackupShellScriptBuilder.BuildFindFingerprintCommand(
                sourcePath,
                excludes,
                isSystemSnapshot: false,
                _storagePaths,
                targetDir);

            CommandResult fpRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "/bin/sh",
                    Arguments = ["-c", fpCmd],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromMinutes(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (fpRes.FailureKind == CommandFailureKind.Cancelled)
            {
                CompleteJobCancelled(job);
                return;
            }

            if (fpRes.IsSuccess)
            {
                computedFingerprint = fpRes.StdOut.Trim();
                if (!string.IsNullOrEmpty(computedFingerprint))
                {
                    string? prevFp = await ReadTextSafeAsync(fpPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                    if (prevFp is not null && string.Equals(prevFp.Trim(), computedFingerprint, StringComparison.Ordinal))
                    {
                        const string skipMsg = "Изменений не обнаружено — целевой диск не затрагивался";
                        AppendSystemLog(job, skipMsg);
                        CompleteJobSkipped(job, skipMsg);
                        return;
                    }
                }
            }
        }

        ModuleResult prepDirs = await EnsureCatalogAndTargetDirsAsync(targetDir, session, ct).ConfigureAwait(false);
        if (!prepDirs.Succeeded)
        {
            CompleteJobFailed(job, prepDirs.ErrorMessage!);
            return;
        }

        string backupId = BackupValidators.GenerateBackupId(request.BackupKind, sourcePath, null);
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        string? scheduleId = plan.ScheduleId;
        BackupOriginKind origin = string.IsNullOrWhiteSpace(scheduleId) ? BackupOriginKind.Manual : BackupOriginKind.Scheduled;

        BackupItemDto? createdItem;
        if (request.BackupKind == BackupKind.FolderRsync)
        {
            createdItem = await RunRsyncBackupCoreAsync(
                job: job,
                backupId: backupId,
                title: plan.Title,
                kind: BackupKind.FolderRsync,
                origin: origin,
                scheduleId: scheduleId,
                sourcePath: sourcePath,
                targetDir: targetDir,
                excludes: excludes,
                createdAtUtc: nowUtc,
                session: session,
                ct: ct).ConfigureAwait(false);
        }
        else
        {
            createdItem = await RunTarArchiveBackupCoreAsync(
                job: job,
                backupId: backupId,
                title: plan.Title,
                origin: origin,
                scheduleId: scheduleId,
                sourcePath: sourcePath,
                targetDir: targetDir,
                compression: request.Compression,
                excludes: excludes,
                createdAtUtc: nowUtc,
                session: session,
                ct: ct).ConfigureAwait(false);
        }

        if (createdItem is null)
        {
            return;
        }

        if (request.SkipIfUnchanged && !string.IsNullOrEmpty(computedFingerprint))
        {
            await _fileAccessor.EnsureDirectoryAsync(
                _storagePaths.FingerprintDir,
                "0755",
                null,
                null,
                session,
                CommandPrivilegeMode.RequireSudo,
                ct).ConfigureAwait(false);

            await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: fpPath,
                    Content: computedFingerprint,
                    OctalPermissions: "0644",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
        }

        lock (_sync)
        {
            job.ResultItem = createdItem;
        }

        CompleteJobSucceeded(job, $"Резервная копия '{createdItem.BackupId}' успешно создана.");
    }

    private async Task ExecuteRestoreFolderBackupAsync(
        ActiveJobState job,
        BackupJobRequest request,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        BackupItemDto item = plan.Item!;
        string targetDir = plan.EffectiveRestoreTarget!;

        LinuxPathMetadata artMeta = await _fileAccessor
            .GetPathMetadataAsync(item.ArtifactPath, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!artMeta.Exists)
        {
            CompleteJobFailed(job, $"Артефакт резервной копии '{item.ArtifactPath}' не найден на диске.");
            return;
        }

        FileWriteResult ensureRes = await _fileAccessor
            .EnsureDirectoryAsync(targetDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!ensureRes.Success)
        {
            CompleteJobFailed(job, ensureRes.ErrorMessage ?? $"Не удалось подготовить каталог '{targetDir}'.");
            return;
        }

        if (item.Kind == BackupKind.FolderRsync)
        {
            string srcSlash = item.ArtifactPath.TrimEnd('/') + "/";
            string dstSlash = targetDir.TrimEnd('/') + "/";
            AppendSystemLog(job, $"Восстановление файлов из '{srcSlash}' в '{dstSlash}'...");
            UpdateProgress(job, 15, "Синхронизация файлов (rsync)...", canCancel: true);

            CommandResult res = await RunRsyncWithNoAclFallbackAsync(
                job: job,
                sourceSlash: srcSlash,
                destSlash: dstSlash,
                excludes: Array.Empty<string>(),
                deleteExtraneous: request.DeleteExtraneousFiles,
                linkDestDir: null,
                session: session,
                ct: ct).ConfigureAwait(false);

            FlushPendingOutputLines(job);
            if (res.FailureKind == CommandFailureKind.Cancelled)
            {
                CompleteJobCancelled(job);
                return;
            }

            if (res.FailureKind != CommandFailureKind.None && res.ExitCode != 24)
            {
                if (!(res.FailureKind == CommandFailureKind.NonZeroExit && res.ExitCode == 24))
                {
                    CompleteJobFromCommandFailure(job, res, "Ошибка восстановления файлов через rsync.");
                    return;
                }
            }
        }
        else
        {
            if (request.DeleteExtraneousFiles)
            {
                AppendSystemLog(job, $"Очистка лишних файлов в '{targetDir}' перед распаковкой...");
                CommandResult cleanRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "find",
                        Arguments = [targetDir, "-mindepth", "1", "-delete"],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                        Environment = BackupSystemTools.FullPathEnv,
                        ForceEnglishLocale = true,
                        Timeout = TimeSpan.FromMinutes(10)
                    },
                    session,
                    ct).ConfigureAwait(false);
                if (!cleanRes.IsSuccess)
                {
                    CompleteJobFromCommandFailure(job, cleanRes, $"Не удалось очистить '{targetDir}'.");
                    return;
                }
            }

            var tarArgs = new List<string> { "--acls", "--xattrs", "--numeric-owner" };
            string? compFlag = ResolveTarCompressionFlag(item.Compression, item.ArtifactPath);
            if (compFlag is not null)
            {
                tarArgs.Add(compFlag);
            }

            tarArgs.Add("-xf");
            tarArgs.Add(item.ArtifactPath);
            tarArgs.Add("-C");
            tarArgs.Add(targetDir);

            AppendSystemLog(job, $"Распаковка архива '{item.ArtifactPath}' в '{targetDir}'...");
            UpdateProgress(job, 25, "Распаковка архива (tar)...", canCancel: true);

            CommandResult tarRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "tar",
                    Arguments = tarArgs,
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromHours(6),
                    OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytesForDd: null)
                },
                session,
                ct).ConfigureAwait(false);

            FlushPendingOutputLines(job);
            if (tarRes.FailureKind == CommandFailureKind.Cancelled)
            {
                CompleteJobCancelled(job);
                return;
            }

            if (!tarRes.IsSuccess)
            {
                CompleteJobFromCommandFailure(job, tarRes, "Ошибка распаковки архива tar.");
                return;
            }
        }

        CompleteJobSucceeded(job, $"Восстановление в '{targetDir}' успешно завершено.");
    }

    private async Task ExecuteCreateSystemSnapshotAsync(
        ActiveJobState job,
        BackupJobRequest request,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        string rawSource = string.IsNullOrWhiteSpace(request.SourcePath) ? "/" : request.SourcePath;
        BackupValidators.NormalizeAndValidateAbsolutePath(rawSource, "source", out string sourcePath, out _);
        BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "target", out string targetDir, out _);

        ModuleResult prepDirs = await EnsureCatalogAndTargetDirsAsync(targetDir, session, ct).ConfigureAwait(false);
        if (!prepDirs.Succeeded)
        {
            CompleteJobFailed(job, prepDirs.ErrorMessage!);
            return;
        }

        string backupId = BackupValidators.GenerateBackupId(BackupKind.SystemSnapshot, sourcePath, null);
        string? scheduleId = plan.ScheduleId;
        BackupOriginKind origin = string.IsNullOrWhiteSpace(scheduleId) ? BackupOriginKind.Manual : BackupOriginKind.Scheduled;

        BackupItemDto? createdItem = await RunRsyncBackupCoreAsync(
            job: job,
            backupId: backupId,
            title: plan.Title,
            kind: BackupKind.SystemSnapshot,
            origin: origin,
            scheduleId: scheduleId,
            sourcePath: sourcePath,
            targetDir: targetDir,
            excludes: plan.SystemExcludes,
            createdAtUtc: DateTimeOffset.UtcNow,
            session: session,
            ct: ct).ConfigureAwait(false);

        if (createdItem is null)
        {
            return;
        }

        lock (_sync)
        {
            job.ResultItem = createdItem;
        }

        CompleteJobSucceeded(job, $"Системный снимок '{createdItem.BackupId}' успешно создан.");
    }

    private async Task ExecuteRestoreSystemSnapshotAsync(
        ActiveJobState job,
        BackupJobRequest request,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        BackupItemDto item = plan.Item!;
        string targetDir = plan.EffectiveRestoreTarget!;

        FileWriteResult ensureRes = await _fileAccessor
            .EnsureDirectoryAsync(targetDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!ensureRes.Success)
        {
            CompleteJobFailed(job, ensureRes.ErrorMessage ?? $"Не удалось подготовить каталог '{targetDir}'.");
            return;
        }

        UpdateProgress(job, 10, "Восстановление системного снимка...", canCancel: false);
        AppendSystemLog(job, $"Восстановление снимка '{item.ArtifactPath}' в '{targetDir}'...");

        string srcSlash = item.ArtifactPath.TrimEnd('/') + "/";
        string dstSlash = targetDir == "/" ? "/" : targetDir.TrimEnd('/') + "/";

        CommandResult res = await RunRsyncWithNoAclFallbackAsync(
            job: job,
            sourceSlash: srcSlash,
            destSlash: dstSlash,
            excludes: plan.SystemExcludes,
            deleteExtraneous: true,
            linkDestDir: null,
            session: session,
            ct: ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (res.FailureKind == CommandFailureKind.Cancelled)
        {
            CompleteJobCancelled(job);
            return;
        }

        if (!(res.IsSuccess || (res.FailureKind == CommandFailureKind.NonZeroExit && res.ExitCode == 24)))
        {
            CompleteJobFromCommandFailure(job, res, "Ошибка восстановления системного снимка.");
            return;
        }

        UpdateProgress(job, 95, "Сброс буферов на диск (sync)...", canCancel: false);
        await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "sync",
                Arguments = Array.Empty<string>(),
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromMinutes(2)
            },
            session,
            ct).ConfigureAwait(false);

        if (request.RebootAfterRestore && targetDir == "/")
        {
            AppendSystemLog(job, "Инициирована перезагрузка системы после восстановления...");
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "systemctl",
                    Arguments = ["reboot"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                CancellationToken.None).ConfigureAwait(false);
        }

        CompleteJobSucceeded(job, $"Системный снимок '{item.BackupId}' успешно восстановлен в '{targetDir}'.");
    }

    private async Task ExecuteCreateSystemDiskImageAsync(
        ActiveJobState job,
        BackupJobRequest request,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        string diskDevice = plan.ResolvedDiskDevice!;
        BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "target", out string targetDir, out _);

        ModuleResult prepDirs = await EnsureCatalogAndTargetDirsAsync(targetDir, session, ct).ConfigureAwait(false);
        if (!prepDirs.Succeeded)
        {
            CompleteJobFailed(job, prepDirs.ErrorMessage!);
            return;
        }

        string backupId = BackupValidators.GenerateBackupId(BackupKind.SystemDiskImage, "/", diskDevice);
        string? scheduleId = plan.ScheduleId;
        BackupOriginKind origin = string.IsNullOrWhiteSpace(scheduleId) ? BackupOriginKind.Manual : BackupOriginKind.Scheduled;

        BackupItemDto? item = await RunSystemDiskImageBackupCoreAsync(
            job: job,
            backupId: backupId,
            title: plan.Title,
            origin: origin,
            scheduleId: scheduleId,
            diskDevice: diskDevice,
            diskSizeBytes: plan.ResolvedDiskSizeBytes,
            targetDir: targetDir,
            compression: request.Compression,
            createdAtUtc: DateTimeOffset.UtcNow,
            session: session,
            ct: ct).ConfigureAwait(false);

        if (item is null)
        {
            return;
        }

        lock (_sync)
        {
            job.ResultItem = item;
        }

        CompleteJobSucceeded(job, $"Образ системного диска '{backupId}' успешно создан.");
    }

    private async Task ExecuteRepeatBackupAsync(
        ActiveJobState job,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        BackupItemDto item = plan.Item!;

        if (item.Kind != BackupKind.SystemDiskImage &&
            !await VerifySourceDirectoryExistsAsync(job, item.SourcePath, session, ct).ConfigureAwait(false))
        {
            return;
        }

        ModuleResult prepDirs = await EnsureCatalogAndTargetDirsAsync(item.TargetDirectory, session, ct).ConfigureAwait(false);
        if (!prepDirs.Succeeded)
        {
            CompleteJobFailed(job, prepDirs.ErrorMessage!);
            return;
        }

        string? scheduleId = string.IsNullOrWhiteSpace(item.ScheduleId) ? null : item.ScheduleId.Trim();
        BackupOriginKind origin = scheduleId is null ? BackupOriginKind.Manual : BackupOriginKind.Scheduled;
        IReadOnlyList<string> excludes = item.ExcludePatterns ?? Array.Empty<string>();
        string newBackupId = BackupValidators.GenerateBackupId(item.Kind, item.SourcePath, item.SourceDiskDevice);
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

        BackupItemDto? createdItem = item.Kind switch
        {
            BackupKind.FolderRsync => await RunRsyncBackupCoreAsync(
                job: job,
                backupId: newBackupId,
                title: item.Title,
                kind: BackupKind.FolderRsync,
                origin: origin,
                scheduleId: scheduleId,
                sourcePath: item.SourcePath,
                targetDir: item.TargetDirectory,
                excludes: excludes,
                createdAtUtc: nowUtc,
                session: session,
                ct: ct).ConfigureAwait(false),

            BackupKind.SystemSnapshot => await RunRsyncBackupCoreAsync(
                job: job,
                backupId: newBackupId,
                title: item.Title,
                kind: BackupKind.SystemSnapshot,
                origin: origin,
                scheduleId: scheduleId,
                sourcePath: item.SourcePath,
                targetDir: item.TargetDirectory,
                excludes: plan.SystemExcludes,
                createdAtUtc: nowUtc,
                session: session,
                ct: ct).ConfigureAwait(false),

            BackupKind.FolderArchive => await RunTarArchiveBackupCoreAsync(
                job: job,
                backupId: newBackupId,
                title: item.Title,
                origin: origin,
                scheduleId: scheduleId,
                sourcePath: item.SourcePath,
                targetDir: item.TargetDirectory,
                compression: item.Compression,
                excludes: excludes,
                createdAtUtc: nowUtc,
                session: session,
                ct: ct).ConfigureAwait(false),

            BackupKind.SystemDiskImage => await RunSystemDiskImageBackupCoreAsync(
                job: job,
                backupId: newBackupId,
                title: item.Title,
                origin: origin,
                scheduleId: scheduleId,
                diskDevice: plan.ResolvedDiskDevice!,
                diskSizeBytes: plan.ResolvedDiskSizeBytes,
                targetDir: item.TargetDirectory,
                compression: item.Compression,
                createdAtUtc: nowUtc,
                session: session,
                ct: ct).ConfigureAwait(false),

            _ => null
        };

        if (createdItem is null)
        {
            return;
        }

        lock (_sync)
        {
            job.ResultItem = createdItem;
        }

        CompleteJobSucceeded(job, $"Повторная резервная копия '{createdItem.BackupId}' успешно создана.");
    }

    private async Task ExecuteOverwriteBackupAsync(
        ActiveJobState job,
        PreparedJobPlan plan,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        BackupItemDto item = plan.Item!;

        if (item.Kind != BackupKind.SystemDiskImage &&
            !await VerifySourceDirectoryExistsAsync(job, item.SourcePath, session, ct).ConfigureAwait(false))
        {
            return;
        }

        ModuleResult prepDirs = await EnsureCatalogAndTargetDirsAsync(item.TargetDirectory, session, ct).ConfigureAwait(false);
        if (!prepDirs.Succeeded)
        {
            CompleteJobFailed(job, prepDirs.ErrorMessage!);
            return;
        }

        BackupItemDto updatedItem;
        string sidecarPath;
        string targetDir = item.TargetDirectory.TrimEnd('/');
        string? oldArtifactToCleanup = null;
        string? oldSidecarToCleanup = null;

        switch (item.Kind)
        {
            case BackupKind.FolderRsync:
            case BackupKind.SystemSnapshot:
            {
                string leafDir = Path.GetFileName(item.ArtifactPath.TrimEnd('/'));
                if (string.IsNullOrWhiteSpace(leafDir))
                {
                    leafDir = item.BackupId;
                }

                string desiredArtifactPath = BackupValidators.IsSameOrNestedPath(item.ArtifactPath, item.TargetDirectory)
                    ? item.ArtifactPath
                    : $"{targetDir}/{leafDir}";

                FileWriteResult ensureArtifact = await _fileAccessor
                    .EnsureDirectoryAsync(desiredArtifactPath, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (!ensureArtifact.Success)
                {
                    CompleteJobFailed(job, ensureArtifact.ErrorMessage ?? $"Не удалось подготовить каталог '{desiredArtifactPath}'.");
                    return;
                }

                string sourceSlash = item.SourcePath == "/" ? "/" : item.SourcePath.TrimEnd('/') + "/";
                string destSlash = desiredArtifactPath.TrimEnd('/') + "/";
                IReadOnlyList<string> baseExcludes = item.Kind == BackupKind.SystemSnapshot
                    ? plan.SystemExcludes
                    : (item.ExcludePatterns ?? Array.Empty<string>());
                IReadOnlyList<string> rsyncExcludes = baseExcludes
                    .Concat(["/.utools-backup.json"])
                    .Distinct(StringComparer.Ordinal)
                    .ToArray();

                AppendSystemLog(job, $"Перезапись снимка '{desiredArtifactPath}' из '{sourceSlash}'...");
                UpdateProgress(job, 15, "Синхронизация файлов (rsync)...", canCancel: true);

                CommandResult res = await RunRsyncWithNoAclFallbackAsync(
                    job: job,
                    sourceSlash: sourceSlash,
                    destSlash: destSlash,
                    excludes: rsyncExcludes,
                    deleteExtraneous: true,
                    linkDestDir: null,
                    session: session,
                    ct: ct).ConfigureAwait(false);

                FlushPendingOutputLines(job);
                if (res.FailureKind == CommandFailureKind.Cancelled)
                {
                    CompleteJobCancelled(job);
                    return;
                }

                if (!(res.IsSuccess || (res.FailureKind == CommandFailureKind.NonZeroExit && res.ExitCode == 24)))
                {
                    CompleteJobFromCommandFailure(job, res, "Ошибка перезаписи снимка через rsync.");
                    return;
                }

                long sizeBytes = await MeasurePathSizeBytesAsync(desiredArtifactPath, isDirectory: true, session, ct).ConfigureAwait(false);
                sidecarPath = $"{desiredArtifactPath.TrimEnd('/')}/.utools-backup.json";
                if (!string.Equals(desiredArtifactPath, item.ArtifactPath, StringComparison.Ordinal))
                {
                    oldArtifactToCleanup = item.ArtifactPath;
                }

                updatedItem = item with
                {
                    ArtifactPath = desiredArtifactPath,
                    CreatedAtUtc = DateTimeOffset.UtcNow,
                    SizeBytes = sizeBytes,
                    UsedHardlinkBase = null
                };
                break;
            }

            case BackupKind.FolderArchive:
            {
                string ext = ResolveTarExtension(item.Compression);
                bool keepExistingPath =
                    BackupValidators.IsSameOrNestedPath(item.ArtifactPath, item.TargetDirectory) &&
                    item.ArtifactPath.EndsWith(ext, StringComparison.OrdinalIgnoreCase);
                string desiredArtifactPath = keepExistingPath ? item.ArtifactPath : $"{targetDir}/{item.BackupId}{ext}";
                string desiredDownloadName = keepExistingPath ? item.DownloadFileName : $"{item.BackupId}{ext}";

                string workFile = $"{targetDir}/.tmp-overwrite-{item.BackupId}{ext}";
                IReadOnlyList<string> excludes = item.ExcludePatterns ?? Array.Empty<string>();

                bool tarOk = await ExecuteTarToFileAsync(
                    job: job,
                    sourcePath: item.SourcePath,
                    workFile: workFile,
                    finalDisplayPath: desiredArtifactPath,
                    compression: item.Compression,
                    excludes: excludes,
                    session: session,
                    ct: ct).ConfigureAwait(false);
                if (!tarOk)
                {
                    return;
                }

                if (!await MoveTempArtifactAsync(job, workFile, desiredArtifactPath, "Не удалось переместить архив в целевой каталог.", session, ct).ConfigureAwait(false))
                {
                    return;
                }

                long sizeBytes = await MeasurePathSizeBytesAsync(desiredArtifactPath, isDirectory: false, session, ct).ConfigureAwait(false);
                sidecarPath = $"{desiredArtifactPath}.utools.json";
                if (!string.Equals(desiredArtifactPath, item.ArtifactPath, StringComparison.Ordinal))
                {
                    oldArtifactToCleanup = item.ArtifactPath;
                    oldSidecarToCleanup = $"{item.ArtifactPath}.utools.json";
                }

                updatedItem = item with
                {
                    ArtifactPath = desiredArtifactPath,
                    DownloadFileName = desiredDownloadName,
                    CreatedAtUtc = DateTimeOffset.UtcNow,
                    SizeBytes = sizeBytes
                };
                break;
            }

            case BackupKind.SystemDiskImage:
            {
                string diskDevice = plan.ResolvedDiskDevice!;
                ModuleResult sameDiskCheck = await BackupSystemTools
                    .EnsureTargetIsNotOnSourceDiskAsync(_commandRunner, item.TargetDirectory, diskDevice, session, ct)
                    .ConfigureAwait(false);
                if (!sameDiskCheck.Succeeded)
                {
                    CompleteJobFailed(job, sameDiskCheck.ErrorMessage!);
                    return;
                }

                string? sfdiskNotes = await CaptureSfdiskNotesAsync(diskDevice, session, ct).ConfigureAwait(false);
                string ext = ResolveDiskImageExtension(item.Compression);
                bool keepExistingPath =
                    BackupValidators.IsSameOrNestedPath(item.ArtifactPath, item.TargetDirectory) &&
                    item.ArtifactPath.EndsWith(ext, StringComparison.OrdinalIgnoreCase);
                string desiredArtifactPath = keepExistingPath ? item.ArtifactPath : $"{targetDir}/{item.BackupId}{ext}";
                string desiredDownloadName = keepExistingPath ? item.DownloadFileName : $"{item.BackupId}{ext}";

                string workFile = $"{targetDir}/.tmp-overwrite-{item.BackupId}{ext}";
                string ddRcFile = $"{targetDir}/.tmp-overwrite-{item.BackupId}.ddrc";

                bool ddOk = await ExecuteDdToFileAsync(
                    job: job,
                    diskDevice: diskDevice,
                    diskSizeBytes: plan.ResolvedDiskSizeBytes,
                    workFile: workFile,
                    ddRcFile: ddRcFile,
                    finalDisplayPath: desiredArtifactPath,
                    compression: item.Compression,
                    session: session,
                    ct: ct).ConfigureAwait(false);
                if (!ddOk)
                {
                    return;
                }

                if (!await MoveTempArtifactAsync(job, workFile, desiredArtifactPath, "Не удалось переместить образ диска в целевой файл.", session, ct).ConfigureAwait(false))
                {
                    return;
                }

                long sizeBytes = await MeasurePathSizeBytesAsync(desiredArtifactPath, isDirectory: false, session, ct).ConfigureAwait(false);
                sidecarPath = $"{desiredArtifactPath}.utools.json";
                if (!string.Equals(desiredArtifactPath, item.ArtifactPath, StringComparison.Ordinal))
                {
                    oldArtifactToCleanup = item.ArtifactPath;
                    oldSidecarToCleanup = $"{item.ArtifactPath}.utools.json";
                }

                updatedItem = item with
                {
                    ArtifactPath = desiredArtifactPath,
                    DownloadFileName = desiredDownloadName,
                    CreatedAtUtc = DateTimeOffset.UtcNow,
                    SizeBytes = sizeBytes,
                    Notes = sfdiskNotes ?? item.Notes
                };
                break;
            }

            default:
                CompleteJobFailed(job, $"Неподдерживаемый тип копии '{item.Kind}' для перезаписи.");
                return;
        }

        ModuleResult writeMetaRes = await PersistBackupItemMetadataAsync(updatedItem, sidecarPath, session, ct).ConfigureAwait(false);
        if (!writeMetaRes.Succeeded)
        {
            CompleteJobFailed(job, writeMetaRes.ErrorMessage!);
            return;
        }

        if (!string.IsNullOrWhiteSpace(oldArtifactToCleanup) &&
            !BackupValidators.IsProtectedDeletePath(oldArtifactToCleanup) &&
            !BackupValidators.IsVirtualSystemPath(oldArtifactToCleanup))
        {
            try
            {
                await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "rm",
                        Arguments = ["-rf", "--", oldArtifactToCleanup],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                        ForceEnglishLocale = true,
                        Timeout = TimeSpan.FromMinutes(10)
                    },
                    session,
                    CancellationToken.None).ConfigureAwait(false);

                if (!string.IsNullOrWhiteSpace(oldSidecarToCleanup))
                {
                    await _fileAccessor
                        .DeleteFileAsync(oldSidecarToCleanup, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None)
                        .ConfigureAwait(false);
                }
            }
            catch
            {
                // Best-effort cleanup of the previous artifact path after metadata was updated.
            }
        }

        lock (_sync)
        {
            job.ResultItem = updatedItem;
        }

        CompleteJobSucceeded(job, $"Резервная копия '{updatedItem.BackupId}' успешно перезаписана.");
    }

    private async Task<BackupItemDto?> RunSystemDiskImageBackupCoreAsync(
        ActiveJobState job,
        string backupId,
        string title,
        BackupOriginKind origin,
        string? scheduleId,
        string diskDevice,
        long diskSizeBytes,
        string targetDir,
        BackupCompressionKind compression,
        DateTimeOffset createdAtUtc,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? sfdiskNotes = await CaptureSfdiskNotesAsync(diskDevice, session, ct).ConfigureAwait(false);
        string ext = ResolveDiskImageExtension(compression);
        string workFile = $"{targetDir}/.tmp-{backupId}{ext}";
        string finalPath = $"{targetDir}/{backupId}{ext}";
        string ddRcFile = $"{targetDir}/.tmp-{backupId}.ddrc";
        string downloadName = $"{backupId}{ext}";

        bool ddOk = await ExecuteDdToFileAsync(
            job: job,
            diskDevice: diskDevice,
            diskSizeBytes: diskSizeBytes,
            workFile: workFile,
            ddRcFile: ddRcFile,
            finalDisplayPath: finalPath,
            compression: compression,
            session: session,
            ct: ct).ConfigureAwait(false);
        if (!ddOk)
        {
            return null;
        }

        if (!await MoveTempArtifactAsync(job, workFile, finalPath, "Не удалось переместить образ диска в целевой файл.", session, ct).ConfigureAwait(false))
        {
            return null;
        }

        long sizeBytes = await MeasurePathSizeBytesAsync(finalPath, isDirectory: false, session, ct).ConfigureAwait(false);
        var item = new BackupItemDto(
            BackupId: backupId,
            Title: title,
            Kind: BackupKind.SystemDiskImage,
            Origin: origin,
            ScheduleId: scheduleId,
            CreatedAtUtc: createdAtUtc,
            SourcePath: "/",
            SourceDiskDevice: diskDevice,
            TargetDirectory: targetDir,
            ArtifactPath: finalPath,
            DownloadFileName: downloadName,
            Compression: compression,
            SizeBytes: sizeBytes,
            UsedHardlinkBase: null,
            ExcludePatterns: Array.Empty<string>(),
            Notes: sfdiskNotes);

        ModuleResult writeMetaRes = await PersistBackupItemMetadataAsync(item, $"{finalPath}.utools.json", session, ct)
            .ConfigureAwait(false);
        if (!writeMetaRes.Succeeded)
        {
            CompleteJobFailed(job, writeMetaRes.ErrorMessage!);
            return null;
        }

        return item;
    }

    private async Task ExecuteRunScheduleNowAsync(
        ActiveJobState job,
        BackupScheduleDto schedule,
        UserExecutionSession session)
    {
        CancellationToken ct = job.Cts.Token;
        string runnerPath = _storagePaths.GetRunnerScriptPath(schedule.ScheduleId);

        AppendSystemLog(job, $"Запуск скрипта расписания '{runnerPath}'...");
        UpdateProgress(job, 15, "Выполнение задания по расписанию...", canCancel: true);

        CommandResult runRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "/bin/sh",
                Arguments = [runnerPath],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromHours(12),
                OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytesForDd: null)
            },
            session,
            ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (runRes.FailureKind == CommandFailureKind.Cancelled)
        {
            CompleteJobCancelled(job);
            return;
        }

        BackupScheduleStatusDto? status = null;
        string? statusJson = await ReadTextSafeAsync(
            _storagePaths.GetStatusJsonPath(schedule.ScheduleId),
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(statusJson))
        {
            try
            {
                status = JsonSerializer.Deserialize<BackupScheduleStatusDto>(statusJson, BackupJson.Options);
            }
            catch (JsonException)
            {
                // Ignore malformed status file; rely on command exit code.
            }
        }

        if (status is not null && !string.IsNullOrWhiteSpace(status.LastCreatedBackupId))
        {
            ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(status.LastCreatedBackupId, session, ct)
                .ConfigureAwait(false);
            if (itemRes.Succeeded)
            {
                lock (_sync)
                {
                    job.ResultItem = itemRes.Value;
                }
            }
        }

        if (status?.LastOutcome == BackupRunOutcome.SkippedNoChanges)
        {
            string skipMsg = string.IsNullOrWhiteSpace(status.LastMessage)
                ? "Изменений не обнаружено — целевой диск не затрагивался"
                : status.LastMessage;
            CompleteJobSkipped(job, skipMsg);
            return;
        }

        if (!runRes.IsSuccess || status?.LastOutcome == BackupRunOutcome.Failed)
        {
            string errMsg = !string.IsNullOrWhiteSpace(status?.LastMessage)
                ? status.LastMessage
                : ModuleResult.ExtractDiagnostic(runRes.StdErr, runRes.StdOut, "Скрипт расписания завершился с ошибкой.");
            CompleteJobFailed(job, errMsg);
            return;
        }

        string okMsg = !string.IsNullOrWhiteSpace(status?.LastMessage)
            ? status.LastMessage
            : $"Расписание '{schedule.Title}' выполнено успешно.";
        CompleteJobSucceeded(job, okMsg);
    }

    private async Task<BackupItemDto?> RunRsyncBackupCoreAsync(
        ActiveJobState job,
        string backupId,
        string title,
        BackupKind kind,
        BackupOriginKind origin,
        string? scheduleId,
        string sourcePath,
        string targetDir,
        IReadOnlyList<string> excludes,
        DateTimeOffset createdAtUtc,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string workDir = $"{targetDir}/.tmp-{backupId}";
        string finalPath = $"{targetDir}/{backupId}";
        string sourceSlash = sourcePath == "/" ? "/" : sourcePath.TrimEnd('/') + "/";

        string? prevDir = await FindLatestRsyncHardlinkCandidateAsync(kind, sourcePath, targetDir, session, ct)
            .ConfigureAwait(false);

        string? usedHardlinkBase = null;
        if (prevDir is not null && await CheckHardlinkSupportAsync(targetDir, session, ct).ConfigureAwait(false))
        {
            usedHardlinkBase = prevDir;
            AppendSystemLog(job, $"Обнаружена база для жёстких ссылок (--link-dest): {prevDir}");
        }

        UpdateProgress(job, 15, "Копирование файлов (rsync)...", canCancel: true);

        CommandResult res = await RunRsyncWithNoAclFallbackAsync(
            job: job,
            sourceSlash: sourceSlash,
            destSlash: workDir + "/",
            excludes: excludes,
            deleteExtraneous: true,
            linkDestDir: usedHardlinkBase,
            session: session,
            ct: ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (res.FailureKind == CommandFailureKind.Cancelled)
        {
            await DeletePathForceAsync(workDir, session).ConfigureAwait(false);
            CompleteJobCancelled(job);
            return null;
        }

        if (!(res.IsSuccess || (res.FailureKind == CommandFailureKind.NonZeroExit && res.ExitCode == 24)))
        {
            await DeletePathForceAsync(workDir, session).ConfigureAwait(false);
            CompleteJobFromCommandFailure(job, res, "Ошибка копирования через rsync.");
            return null;
        }

        UpdateProgress(job, 92, "Финализация снимка...", canCancel: false);
        CommandResult mvRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "mv",
                Arguments = ["-f", "--", workDir, finalPath],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(30)
            },
            session,
            ct).ConfigureAwait(false);

        if (!mvRes.IsSuccess)
        {
            await DeletePathForceAsync(workDir, session).ConfigureAwait(false);
            CompleteJobFromCommandFailure(job, mvRes, "Не удалось переименовать временный каталог снимка.");
            return null;
        }

        long sizeBytes = await MeasurePathSizeBytesAsync(finalPath, isDirectory: true, session, ct).ConfigureAwait(false);
        var item = new BackupItemDto(
            BackupId: backupId,
            Title: title,
            Kind: kind,
            Origin: origin,
            ScheduleId: scheduleId,
            CreatedAtUtc: createdAtUtc,
            SourcePath: sourcePath,
            SourceDiskDevice: null,
            TargetDirectory: targetDir,
            ArtifactPath: finalPath,
            DownloadFileName: $"{backupId}.tar.gz",
            Compression: BackupCompressionKind.None,
            SizeBytes: sizeBytes,
            UsedHardlinkBase: usedHardlinkBase,
            ExcludePatterns: excludes,
            Notes: null);

        ModuleResult metaRes = await PersistBackupItemMetadataAsync(item, $"{finalPath}/.utools-backup.json", session, ct)
            .ConfigureAwait(false);
        if (!metaRes.Succeeded)
        {
            CompleteJobFailed(job, metaRes.ErrorMessage!);
            return null;
        }

        return item;
    }

    private async Task<BackupItemDto?> RunTarArchiveBackupCoreAsync(
        ActiveJobState job,
        string backupId,
        string title,
        BackupOriginKind origin,
        string? scheduleId,
        string sourcePath,
        string targetDir,
        BackupCompressionKind compression,
        IReadOnlyList<string> excludes,
        DateTimeOffset createdAtUtc,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string ext = ResolveTarExtension(compression);
        string workFile = $"{targetDir}/.tmp-{backupId}{ext}";
        string finalPath = $"{targetDir}/{backupId}{ext}";
        string downloadName = $"{backupId}{ext}";

        bool tarOk = await ExecuteTarToFileAsync(
            job: job,
            sourcePath: sourcePath,
            workFile: workFile,
            finalDisplayPath: finalPath,
            compression: compression,
            excludes: excludes,
            session: session,
            ct: ct).ConfigureAwait(false);
        if (!tarOk)
        {
            return null;
        }

        if (!await MoveTempArtifactAsync(job, workFile, finalPath, "Не удалось переместить архив в целевой каталог.", session, ct).ConfigureAwait(false))
        {
            return null;
        }

        long sizeBytes = await MeasurePathSizeBytesAsync(finalPath, isDirectory: false, session, ct).ConfigureAwait(false);
        var item = new BackupItemDto(
            BackupId: backupId,
            Title: title,
            Kind: BackupKind.FolderArchive,
            Origin: origin,
            ScheduleId: scheduleId,
            CreatedAtUtc: createdAtUtc,
            SourcePath: sourcePath,
            SourceDiskDevice: null,
            TargetDirectory: targetDir,
            ArtifactPath: finalPath,
            DownloadFileName: downloadName,
            Compression: compression,
            SizeBytes: sizeBytes,
            UsedHardlinkBase: null,
            ExcludePatterns: excludes,
            Notes: null);

        ModuleResult metaRes = await PersistBackupItemMetadataAsync(item, $"{finalPath}.utools.json", session, ct)
            .ConfigureAwait(false);
        if (!metaRes.Succeeded)
        {
            CompleteJobFailed(job, metaRes.ErrorMessage!);
            return null;
        }

        return item;
    }

    private async Task<ModuleResult> ValidateToolsForBackupKindAsync(
        BackupKind kind,
        BackupCompressionKind compression,
        UserExecutionSession session,
        CancellationToken ct)
    {
        switch (kind)
        {
            case BackupKind.FolderRsync:
            case BackupKind.SystemSnapshot:
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, "rsync", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Утилита 'rsync' не установлена в системе.");
                }

                return ModuleResult.Ok();

            case BackupKind.FolderArchive:
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, "tar", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Утилита 'tar' не установлена в системе.");
                }

                if (compression == BackupCompressionKind.Zstd &&
                    await BackupSystemTools.ResolveToolAsync(_commandRunner, "zstd", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита сжатия 'zstd' не установлена. Выберите Gzip или сжатие Без сжатия.");
                }

                return ModuleResult.Ok();

            case BackupKind.SystemDiskImage:
                if (await BackupSystemTools.ResolveToolAsync(_commandRunner, "dd", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Утилита 'dd' не установлена в системе.");
                }

                if (compression == BackupCompressionKind.Zstd &&
                    await BackupSystemTools.ResolveToolAsync(_commandRunner, "zstd", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Утилита 'zstd' не установлена. Выберите Gzip или Без сжатия.");
                }

                if (compression == BackupCompressionKind.Gzip &&
                    await BackupSystemTools.ResolveToolAsync(_commandRunner, "gzip", session, ct).ConfigureAwait(false) is null)
                {
                    return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Утилита 'gzip' не установлена.");
                }

                return ModuleResult.Ok();

            default:
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Неподдерживаемый тип резервной копии: {kind}.");
        }
    }

    private async Task<bool> VerifySourceDirectoryExistsAsync(
        ActiveJobState job,
        string sourcePath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        LinuxPathMetadata sourceMeta = await _fileAccessor
            .GetPathMetadataAsync(sourcePath, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!sourceMeta.Exists || sourceMeta.Kind != LinuxPathKind.Directory)
        {
            CompleteJobFailed(job, $"Исходный каталог '{sourcePath}' не найден.");
            return false;
        }

        return true;
    }

    private async Task<string?> CaptureSfdiskNotesAsync(
        string diskDevice,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? sfdiskBin = await BackupSystemTools.ResolveToolAsync(_commandRunner, "sfdisk", session, ct).ConfigureAwait(false);
        if (sfdiskBin is null)
        {
            return null;
        }

        CommandResult sfdiskRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = sfdiskBin,
                Arguments = ["-d", diskDevice],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        return sfdiskRes.IsSuccess && !string.IsNullOrWhiteSpace(sfdiskRes.StdOut)
            ? sfdiskRes.StdOut.Trim()
            : null;
    }

    private async Task<bool> ExecuteTarToFileAsync(
        ActiveJobState job,
        string sourcePath,
        string workFile,
        string finalDisplayPath,
        BackupCompressionKind compression,
        IReadOnlyList<string> excludes,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var tarArgs = new List<string> { "--acls", "--xattrs", "--numeric-owner" };
        if (compression == BackupCompressionKind.Zstd)
        {
            tarArgs.Add("--zstd");
        }
        else if (compression == BackupCompressionKind.Gzip)
        {
            tarArgs.Add("-z");
        }

        foreach (string pattern in excludes)
        {
            tarArgs.Add($"--exclude={pattern}");
        }

        tarArgs.Add("-cf");
        tarArgs.Add(workFile);
        tarArgs.Add("-C");
        tarArgs.Add(sourcePath);
        tarArgs.Add(".");

        AppendSystemLog(job, $"Упаковка каталога '{sourcePath}' в архив '{finalDisplayPath}'...");
        UpdateProgress(job, 20, "Создание архива (tar)...", canCancel: true);

        CommandResult tarRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "tar",
                Arguments = tarArgs,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromHours(6),
                OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytesForDd: null)
            },
            session,
            ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (tarRes.FailureKind == CommandFailureKind.Cancelled)
        {
            await DeletePathForceAsync(workFile, session).ConfigureAwait(false);
            CompleteJobCancelled(job);
            return false;
        }

        bool acceptableExit = tarRes.IsSuccess;
        if (!acceptableExit && tarRes.FailureKind == CommandFailureKind.NonZeroExit && tarRes.ExitCode == 1)
        {
            LinuxPathMetadata workMeta = await _fileAccessor
                .GetPathMetadataAsync(workFile, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            acceptableExit = workMeta.Exists && (workMeta.SizeBytes ?? 0) > 0;
        }

        if (!acceptableExit)
        {
            await DeletePathForceAsync(workFile, session).ConfigureAwait(false);
            CompleteJobFromCommandFailure(job, tarRes, "Ошибка создания архива tar.");
            return false;
        }

        return true;
    }

    private async Task<bool> ExecuteDdToFileAsync(
        ActiveJobState job,
        string diskDevice,
        long diskSizeBytes,
        string workFile,
        string ddRcFile,
        string finalDisplayPath,
        BackupCompressionKind compression,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string pipelineScript = compression switch
        {
            BackupCompressionKind.Zstd => "{ dd if=\"$1\" bs=4M status=progress; echo $? > \"$3\"; } | zstd -T0 -1 -f -o \"$2\"",
            BackupCompressionKind.Gzip => "{ dd if=\"$1\" bs=4M status=progress; echo $? > \"$3\"; } | gzip -1 -c > \"$2\"",
            _ => "dd if=\"$1\" of=\"$2\" bs=4M status=progress; echo $? > \"$3\""
        };

        AppendSystemLog(job, $"Снятие посекторного образа '{diskDevice}' в '{finalDisplayPath}'...");
        UpdateProgress(job, 5, "Снятие образа диска (dd)...", canCancel: true);

        long? expectedBytes = diskSizeBytes > 0 ? diskSizeBytes : null;
        CommandResult ddRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "/bin/sh",
                Arguments = ["-c", pipelineScript, "sh", diskDevice, workFile, ddRcFile],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromHours(12),
                OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytes)
            },
            session,
            ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);

        string? ddRcText = await ReadTextSafeAsync(ddRcFile, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None).ConfigureAwait(false);
        await _fileAccessor.DeleteFileAsync(ddRcFile, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None).ConfigureAwait(false);

        bool ddFailed = !int.TryParse(ddRcText?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int ddExit) || ddExit != 0;

        if (ddRes.FailureKind == CommandFailureKind.Cancelled)
        {
            await DeletePathForceAsync(workFile, session).ConfigureAwait(false);
            CompleteJobCancelled(job);
            return false;
        }

        if (!ddRes.IsSuccess || ddFailed)
        {
            await DeletePathForceAsync(workFile, session).ConfigureAwait(false);
            string msg = ddFailed && ddRcText is not null
                ? $"dd завершился с кодом {ddExit}."
                : ModuleResult.ExtractDiagnostic(ddRes.StdErr, ddRes.StdOut, "Ошибка при снятии образа диска.");
            CompleteJobFailed(job, msg);
            return false;
        }

        return true;
    }

    private async Task<bool> MoveTempArtifactAsync(
        ActiveJobState job,
        string workFile,
        string finalPath,
        string failureMessage,
        UserExecutionSession session,
        CancellationToken ct)
    {
        UpdateProgress(job, 92, "Финализация файла копии...", canCancel: false);
        CommandResult mvRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "mv",
                Arguments = ["-f", "--", workFile, finalPath],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(30)
            },
            session,
            ct).ConfigureAwait(false);

        if (!mvRes.IsSuccess)
        {
            await DeletePathForceAsync(workFile, session).ConfigureAwait(false);
            CompleteJobFromCommandFailure(job, mvRes, failureMessage);
            return false;
        }

        return true;
    }

    private static string ResolveTarExtension(BackupCompressionKind compression) => compression switch
    {
        BackupCompressionKind.Zstd => ".tar.zst",
        BackupCompressionKind.Gzip => ".tar.gz",
        _ => ".tar"
    };

    private static string ResolveDiskImageExtension(BackupCompressionKind compression) => compression switch
    {
        BackupCompressionKind.Zstd => ".img.zst",
        BackupCompressionKind.Gzip => ".img.gz",
        _ => ".img"
    };

    private async Task<CommandResult> RunRsyncWithNoAclFallbackAsync(
        ActiveJobState job,
        string sourceSlash,
        string destSlash,
        IReadOnlyList<string> excludes,
        bool deleteExtraneous,
        string? linkDestDir,
        UserExecutionSession session,
        CancellationToken ct)
    {
        IReadOnlyList<string> primaryArgs = BuildRsyncArgs(
            preserveAclsAndXattrs: true,
            sourceSlash,
            destSlash,
            excludes,
            deleteExtraneous,
            linkDestDir);

        CommandResult primaryRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "rsync",
                Arguments = primaryArgs,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromHours(12),
                OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytesForDd: null)
            },
            session,
            ct).ConfigureAwait(false);

        if (primaryRes.IsSuccess ||
            primaryRes.FailureKind == CommandFailureKind.Cancelled ||
            (primaryRes.FailureKind == CommandFailureKind.NonZeroExit && primaryRes.ExitCode == 24))
        {
            return primaryRes;
        }

        AppendSystemLog(job, $"rsync с ACL/xattrs завершился с кодом {primaryRes.ExitCode}; повтор без -A -X для совместимости с ФС...");

        IReadOnlyList<string> fallbackArgs = BuildRsyncArgs(
            preserveAclsAndXattrs: false,
            sourceSlash,
            destSlash,
            excludes,
            deleteExtraneous,
            linkDestDir);

        return await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "rsync",
                Arguments = fallbackArgs,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromHours(12),
                OnOutput = chunk => HandleOutputChunk(job, chunk, expectedBytesForDd: null)
            },
            session,
            ct).ConfigureAwait(false);
    }

    private static IReadOnlyList<string> BuildRsyncArgs(
        bool preserveAclsAndXattrs,
        string sourceSlash,
        string destSlash,
        IReadOnlyList<string> excludes,
        bool deleteExtraneous,
        string? linkDestDir)
    {
        var args = new List<string>
        {
            preserveAclsAndXattrs ? "-aAXH" : "-rlptgoDH",
            "--numeric-ids",
            "--info=progress2"
        };

        if (deleteExtraneous)
        {
            args.Add("--delete");
        }

        foreach (string pattern in excludes)
        {
            args.Add($"--exclude={pattern}");
        }

        if (!string.IsNullOrWhiteSpace(linkDestDir))
        {
            args.Add($"--link-dest={linkDestDir}");
        }

        args.Add("--");
        args.Add(sourceSlash);
        args.Add(destSlash);
        return args;
    }

    private async Task<string?> FindLatestRsyncHardlinkCandidateAsync(
        BackupKind kind,
        string sourcePath,
        string targetDir,
        UserExecutionSession session,
        CancellationToken ct)
    {
        List<BackupItemDto> items = _backupService is LinuxBackupManagementService svc
            ? await svc.LoadAllCatalogItemsAsync(session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false)
            : (await _backupService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false)).Value?.Items.ToList() ?? [];

        BackupItemDto? latest = items
            .Where(i => i.Kind == kind &&
                        string.Equals(i.SourcePath, sourcePath, StringComparison.Ordinal) &&
                        string.Equals(i.TargetDirectory, targetDir, StringComparison.Ordinal))
            .OrderByDescending(i => i.CreatedAtUtc)
            .FirstOrDefault();

        if (latest is null)
        {
            return null;
        }

        LinuxPathMetadata meta = await _fileAccessor
            .GetPathMetadataAsync(latest.ArtifactPath, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);

        return meta.Exists && meta.Kind == LinuxPathKind.Directory ? latest.ArtifactPath : null;
    }

    private async Task<bool> CheckHardlinkSupportAsync(string targetDir, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "/bin/sh",
                Arguments =
                [
                    "-c",
                    "a=\"$1/.utools-hl-a-$$\"; b=\"$1/.utools-hl-b-$$\"; if : > \"$a\" 2>/dev/null && ln \"$a\" \"$b\" 2>/dev/null; then rc=0; else rc=1; fi; rm -f \"$a\" \"$b\" 2>/dev/null || true; exit $rc",
                    "sh",
                    targetDir
                ],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        return res.IsSuccess;
    }

    private async Task<ModuleResult> PersistBackupItemMetadataAsync(
        BackupItemDto item,
        string sidecarPath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string json = JsonSerializer.Serialize(item, BackupJson.Options);

        FileWriteResult sidecarRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: sidecarPath,
                Content: json,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!sidecarRes.Success)
        {
            return ModuleResult.FromFileWriteResult(sidecarRes, $"Не удалось записать метаданные '{sidecarPath}'.");
        }

        FileWriteResult catalogRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: _storagePaths.GetItemJsonPath(item.BackupId),
                Content: json,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        return catalogRes.Success
            ? ModuleResult.Ok()
            : ModuleResult.FromFileWriteResult(catalogRes, "Не удалось сохранить запись в каталоге резервных копий.");
    }

    private async Task<ModuleResult> EnsureCatalogAndTargetDirsAsync(
        string targetDir,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string[] dirs =
        [
            _storagePaths.StateRoot.TrimEnd('/'),
            _storagePaths.ItemsDir,
            targetDir
        ];

        foreach (string dir in dirs)
        {
            FileWriteResult res = await _fileAccessor
                .EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            if (!res.Success)
            {
                return ModuleResult.FromFileWriteResult(res, $"Не удалось создать каталог '{dir}'.");
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<long> MeasurePathSizeBytesAsync(
        string path,
        bool isDirectory,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!isDirectory)
        {
            LinuxPathMetadata meta = await _fileAccessor
                .GetPathMetadataAsync(path, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            return meta.SizeBytes ?? 0;
        }

        CommandResult duRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "du",
                Arguments = ["-sb", "--", path],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromMinutes(2)
            },
            session,
            ct).ConfigureAwait(false);

        if (duRes.IsSuccess && !string.IsNullOrWhiteSpace(duRes.StdOut))
        {
            string firstToken = duRes.StdOut.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
            if (long.TryParse(firstToken, NumberStyles.Integer, CultureInfo.InvariantCulture, out long bytes))
            {
                return bytes;
            }
        }

        return 0;
    }

    private async Task<long> QueryBlockDeviceSizeBytesAsync(string diskDevice, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "lsblk",
                Arguments = ["-nb", "-d", "-o", "SIZE", diskDevice],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        if (res.IsSuccess &&
            long.TryParse(res.StdOut.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long size))
        {
            return size;
        }

        return 0;
    }

    private async Task<IReadOnlyList<string>> CollectKnownTargetDirectoriesAsync(UserExecutionSession session, CancellationToken ct)
    {
        List<BackupItemDto> items = _backupService is LinuxBackupManagementService svc
            ? await svc.LoadAllCatalogItemsAsync(session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false)
            : (await _backupService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false)).Value?.Items.ToList() ?? [];

        return items
            .Select(i => i.TargetDirectory)
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private async Task<ModuleResult<BackupItemDto>> ReadCatalogItemAsync(string backupId, UserExecutionSession session, CancellationToken ct)
    {
        string path = _storagePaths.GetItemJsonPath(backupId);
        string? json;
        try
        {
            json = await _fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ModuleResult<BackupItemDto>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (json is null)
        {
            return ModuleResult<BackupItemDto>.Fail(ModuleErrorCode.NotFound, $"Резервная копия '{backupId}' не найдена.");
        }

        try
        {
            BackupItemDto? item = JsonSerializer.Deserialize<BackupItemDto>(json, BackupJson.Options);
            return item is null
                ? ModuleResult<BackupItemDto>.Fail(ModuleErrorCode.NotFound, $"Запись резервной копии '{backupId}' пуста.")
                : ModuleResult<BackupItemDto>.Ok(item);
        }
        catch (JsonException ex)
        {
            return ModuleResult<BackupItemDto>.Fail(ModuleErrorCode.CommandFailed, $"Некорректный JSON копии '{backupId}': {ex.Message}");
        }
    }

    private async Task<string?> ReadTextSafeAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.ReadTextFileAsync(path, session, privilegeMode, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    private async Task DeletePathForceAsync(string path, UserExecutionSession session)
    {
        await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "rm",
                Arguments = ["-rf", "--", path],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(30)
            },
            session,
            CancellationToken.None).ConfigureAwait(false);
    }

    private static string BuildManualFingerprintKey(BackupKind kind, string sourcePath, string targetDir)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"manual|{kind}|{sourcePath}|{targetDir}"));
        string hex = Convert.ToHexString(hash).ToLowerInvariant();
        return $"manual_{hex[..16]}";
    }

    private static string? ResolveTarCompressionFlag(BackupCompressionKind compression, string artifactPath)
    {
        if (artifactPath.EndsWith(".zst", StringComparison.OrdinalIgnoreCase))
        {
            return "--zstd";
        }

        if (artifactPath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ||
            artifactPath.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase))
        {
            return "-z";
        }

        if (artifactPath.EndsWith(".tar", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return compression switch
        {
            BackupCompressionKind.Zstd => "--zstd",
            BackupCompressionKind.Gzip => "-z",
            _ => null
        };
    }

    private void HandleOutputChunk(ActiveJobState job, CommandOutputChunk chunk, long? expectedBytesForDd)
    {
        if (string.IsNullOrEmpty(chunk.Text))
        {
            return;
        }

        BackupJobSnapshot? snapshotToNotify = null;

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
        BackupJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            bool changed = false;
            if (job.StdOutLineBuf.Length > 0)
            {
                string rem = job.StdOutLineBuf.ToString();
                job.StdOutLineBuf.Clear();
                foreach (string part in rem.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    ProcessLineLocked(job, part, expectedBytesForDd: null);
                    changed = true;
                }
            }

            if (job.StdErrLineBuf.Length > 0)
            {
                string rem = job.StdErrLineBuf.ToString();
                job.StdErrLineBuf.Clear();
                foreach (string part in rem.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    ProcessLineLocked(job, part, expectedBytesForDd: null);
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

    private static void ProcessLineLocked(ActiveJobState job, string rawLine, long? expectedBytesForDd)
    {
        string line = rawLine.Trim();
        if (line.Length == 0)
        {
            return;
        }

        job.AppendLog(line);

        if (expectedBytesForDd is > 0)
        {
            Match ddMatch = DdProgressRegex().Match(line);
            if (ddMatch.Success &&
                long.TryParse(ddMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long copiedBytes))
            {
                int pct = (int)Math.Clamp((copiedBytes * 95L) / expectedBytesForDd.Value, 5, 95);
                if (pct > job.ProgressPercent)
                {
                    job.ProgressPercent = pct;
                }

                job.StatusMessage = $"Запись образа: {pct}% ({copiedBytes / (1024.0 * 1024.0):F1} МиБ)";
                return;
            }
        }

        Match pctMatch = GenericPercentRegex().Match(line);
        if (pctMatch.Success &&
            int.TryParse(pctMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPct))
        {
            int clamped = Math.Clamp(parsedPct, 5, 95);
            if (clamped > job.ProgressPercent)
            {
                job.ProgressPercent = clamped;
            }
        }
    }

    private void AppendSystemLog(ActiveJobState job, string message)
    {
        BackupJobSnapshot snapshot;
        lock (_sync)
        {
            job.StatusMessage = message;
            job.AppendLog(message);
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void TransitionState(ActiveJobState job, BackupJobState state, int progressPercent, string statusMessage)
    {
        BackupJobSnapshot snapshot;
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
        BackupJobSnapshot snapshot;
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
        BackupJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = BackupJobState.Succeeded;
            job.ProgressPercent = 100;
            job.StatusMessage = statusMessage;
            job.ErrorMessage = null;
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void CompleteJobSkipped(ActiveJobState job, string statusMessage)
    {
        BackupJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = BackupJobState.Succeeded;
            job.SkippedNoChanges = true;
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
        BackupJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = BackupJobState.Cancelled;
            job.StatusMessage = "Операция отменена.";
            job.ErrorMessage = "Операция отменена пользователем.";
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void CompleteJobFailed(ActiveJobState job, string errorMessage)
    {
        BackupJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;
            job.State = BackupJobState.Failed;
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

    private void UpsertRecentJobLocked(BackupJobSnapshot snapshot)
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

    private void NotifyJobChanged(BackupJobSnapshot snapshot)
    {
        Action<BackupJobSnapshot>? handler = JobChanged;
        if (handler is null)
        {
            return;
        }

        foreach (Delegate subscriber in handler.GetInvocationList())
        {
            try
            {
                ((Action<BackupJobSnapshot>)subscriber).Invoke(snapshot);
            }
            catch
            {
                // Never propagate subscriber faults to background job thread.
            }
        }
    }

    private sealed record ValidatedParams(
        string Title,
        string? SourcePath,
        string? TargetDirectory,
        string? RestoreTargetDirectory,
        string? SourceDiskDevice,
        string? BackupId,
        string? ScheduleId,
        IReadOnlyList<string> ExcludePatterns);

    private sealed record PreparedJobPlan(
        string Title,
        string TargetSummary,
        BackupItemDto? Item,
        BackupScheduleDto? Schedule,
        string? EffectiveRestoreTarget,
        string? ResolvedDiskDevice,
        long ResolvedDiskSizeBytes,
        IReadOnlyList<string> SystemExcludes,
        string? ScheduleId = null);

    private sealed class ActiveJobState
    {
        private readonly Queue<string> _logQueue = new();

        public ActiveJobState(
            Guid jobId,
            BackupJobKind kind,
            string title,
            string targetSummary,
            string initiatedBy,
            bool canCancel,
            DateTimeOffset startedAt,
            CancellationTokenSource cts)
        {
            JobId = jobId;
            Kind = kind;
            Title = title;
            TargetSummary = targetSummary;
            InitiatedBy = initiatedBy;
            CanCancel = canCancel;
            StartedAt = startedAt;
            Cts = cts;
            State = BackupJobState.Pending;
            StatusMessage = "Подготовка к запуску...";
        }

        public Guid JobId { get; }
        public BackupJobKind Kind { get; }
        public string Title { get; }
        public string TargetSummary { get; }
        public string InitiatedBy { get; }
        public BackupJobState State { get; set; }
        public int ProgressPercent { get; set; }
        public string StatusMessage { get; set; }
        public bool CanCancel { get; set; }
        public DateTimeOffset StartedAt { get; }
        public DateTimeOffset? FinishedAt { get; set; }
        public string? ErrorMessage { get; set; }
        public BackupItemDto? ResultItem { get; set; }
        public bool SkippedNoChanges { get; set; }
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

        public BackupJobSnapshot BuildSnapshot()
        {
            return new BackupJobSnapshot(
                JobId: JobId,
                Kind: Kind,
                Title: Title,
                TargetSummary: TargetSummary,
                InitiatedBy: InitiatedBy,
                State: State,
                ProgressPercent: ProgressPercent,
                StatusMessage: StatusMessage,
                CanCancel: CanCancel,
                StartedAt: StartedAt,
                FinishedAt: FinishedAt,
                ErrorMessage: ErrorMessage,
                ResultItem: ResultItem,
                SkippedNoChanges: SkippedNoChanges,
                LogLines: _logQueue.ToArray());
        }
    }
}
