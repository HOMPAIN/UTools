using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Network.Internal;

namespace UTools.Modules.Network;

/// <summary>
/// Coordinates single-flight safe network mutations with pre-change snapshots and a timed auto-rollback safeguard (default 60s).
/// </summary>
public sealed class NetworkChangeCoordinator : INetworkChangeCoordinator
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MinTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxTimeout = TimeSpan.FromSeconds(300);

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly Lock _stateLock = new();

    private ActiveChangeContext? _active;
    private PendingNetworkChangeInfo? _lastChange;
    private bool _disposed;

    public NetworkChangeCoordinator(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public event Action<PendingNetworkChangeInfo>? StateChanged;

    public PendingNetworkChangeInfo? CurrentChange
    {
        get
        {
            lock (_stateLock)
            {
                return _active?.BuildDto() ?? _lastChange;
            }
        }
    }

    public bool HasPendingChange
    {
        get
        {
            lock (_stateLock)
            {
                return _active is not null;
            }
        }
    }

    public async Task<ModuleResult<PendingNetworkChangeInfo>> ApplyProtectedAsync(
        string operationTitle,
        string? targetInterface,
        Func<UserExecutionSession, CancellationToken, Task<ModuleResult>> applyMutation,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationTitle);
        ArgumentNullException.ThrowIfNull(applyMutation);
        ArgumentNullException.ThrowIfNull(callerSession);

        if (ct.IsCancellationRequested)
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Операция отменена.");
        }

        TimeSpan effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout < MinTimeout || effectiveTimeout > MaxTimeout)
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(
                ModuleErrorCode.ValidationError,
                $"Таймаут безопасного применения должен быть от {(int)MinTimeout.TotalSeconds} до {(int)MaxTimeout.TotalSeconds} секунд.");
        }

        if (!NetworkBackendHelpers.CanAttemptSudoForMutation(callerSession))
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{callerSession.Username}' отсутствуют права sudo для изменения конфигурации сети.");
        }

        UserExecutionSession clonedSession;
        try
        {
            clonedSession = callerSession.CloneIndependent();
        }
        catch (ObjectDisposedException)
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна.");
        }

        DetectedBackendContext backendCtx;
        try
        {
            backendCtx = await NetworkBackendHelpers
                .DetectBackendAsync(_commandRunner, _fileAccessor, clonedSession, ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            clonedSession.Dispose();
            return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (!backendCtx.Status.CanPersistChanges)
        {
            clonedSession.Dispose();
            return ModuleResult<PendingNetworkChangeInfo>.Fail(
                ModuleErrorCode.DependencyConflict,
                backendCtx.Status.DiagnosticNote ?? "Активный бэкенд сети не поддерживает сохранение изменений (read-only).");
        }

        ActiveChangeContext ctx;
        lock (_stateLock)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Координатор сетевых изменений остановлен.");
            }

            if (_active is not null)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Уже ожидается подтверждение операции '{_active.OperationTitle}'. Подтвердите или откатите её перед новой операцией.");
            }

            ctx = new ActiveChangeContext(
                ChangeId: Guid.NewGuid(),
                OperationTitle: operationTitle.Trim(),
                TargetInterface: targetInterface,
                Backend: backendCtx.Status.Backend,
                InitiatedBy: callerSession.Username,
                TimeoutSeconds: (int)Math.Ceiling(effectiveTimeout.TotalSeconds),
                EffectiveTimeout: effectiveTimeout,
                ClonedSession: clonedSession,
                IsSimulated: false);

            _active = ctx;
        }

        bool handoffToTimer = false;
        try
        {
            NetworkSnapshot snapshot = await CaptureSnapshotAsync(backendCtx.Status, clonedSession, ct).ConfigureAwait(false);
            ctx.RollbackAction = () => RestoreSnapshotAsync(snapshot, clonedSession);

            ModuleResult applyResult = await applyMutation(clonedSession, ct).ConfigureAwait(false);
            if (!applyResult.Succeeded)
            {
                await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
                PendingNetworkChangeInfo failedInfo = CompleteAsFailedOrRolledBackLocked(
                    ctx,
                    PendingChangeStatus.RolledBack,
                    "Изменение отклонено: выполнен откат исходной конфигурации.",
                    applyResult.ErrorMessage);
                NotifyStateChanged(failedInfo);
                return ModuleResult<PendingNetworkChangeInfo>.FromFailure(applyResult);
            }

            PendingNetworkChangeInfo pendingDto = ActivateCountdownLocked(ctx);
            handoffToTimer = true;
            NotifyStateChanged(pendingDto);
            _ = Task.Run(() => RunCountdownAsync(ctx), CancellationToken.None);
            return ModuleResult<PendingNetworkChangeInfo>.Ok(pendingDto);
        }
        catch (OperationCanceledException)
        {
            await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
            PendingNetworkChangeInfo cancelledInfo = CompleteAsFailedOrRolledBackLocked(
                ctx,
                PendingChangeStatus.RolledBack,
                "Операция отменена; конфигурация восстановлена.",
                "Операция отменена.");
            NotifyStateChanged(cancelledInfo);
            return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Операция применения сетевых настроек отменена.");
        }
        catch (Exception ex)
        {
            await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
            PendingNetworkChangeInfo errorInfo = CompleteAsFailedOrRolledBackLocked(
                ctx,
                PendingChangeStatus.RolledBack,
                "Произошла ошибка применения; выполнен откат.",
                ex.Message);
            NotifyStateChanged(errorInfo);
            return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }
        finally
        {
            if (!handoffToTimer)
            {
                CleanupContextResources(ctx);
            }
        }
    }

    public async Task<ModuleResult<PendingNetworkChangeInfo>> RunSimulatedProtectedChangeAsync(
        string operationTitle,
        Func<CancellationToken, Task<ModuleResult>> applyAction,
        Func<CancellationToken, Task<ModuleResult>> rollbackAction,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        string? targetInterface = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationTitle);
        ArgumentNullException.ThrowIfNull(applyAction);
        ArgumentNullException.ThrowIfNull(rollbackAction);
        ArgumentNullException.ThrowIfNull(callerSession);

        if (ct.IsCancellationRequested)
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Симуляция отменена.");
        }

        TimeSpan effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout < MinTimeout || effectiveTimeout > MaxTimeout)
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(
                ModuleErrorCode.ValidationError,
                $"Таймаут должен быть от {(int)MinTimeout.TotalSeconds} до {(int)MaxTimeout.TotalSeconds} секунд.");
        }

        UserExecutionSession clonedSession;
        try
        {
            clonedSession = callerSession.CloneIndependent();
        }
        catch (ObjectDisposedException)
        {
            return ModuleResult<PendingNetworkChangeInfo>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна.");
        }

        ActiveChangeContext ctx;
        lock (_stateLock)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Координатор сетевых изменений остановлен.");
            }

            if (_active is not null)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Уже ожидается подтверждение операции '{_active.OperationTitle}'.");
            }

            ctx = new ActiveChangeContext(
                ChangeId: Guid.NewGuid(),
                OperationTitle: operationTitle.Trim(),
                TargetInterface: targetInterface,
                Backend: NetworkBackendKind.ReadOnlyFallback,
                InitiatedBy: callerSession.Username,
                TimeoutSeconds: (int)Math.Ceiling(effectiveTimeout.TotalSeconds),
                EffectiveTimeout: effectiveTimeout,
                ClonedSession: clonedSession,
                IsSimulated: true);

            ctx.RollbackAction = () => rollbackAction(CancellationToken.None);
            _active = ctx;
        }

        bool handoffToTimer = false;
        try
        {
            ModuleResult applyResult = await applyAction(ct).ConfigureAwait(false);
            if (!applyResult.Succeeded)
            {
                await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
                PendingNetworkChangeInfo failedInfo = CompleteAsFailedOrRolledBackLocked(
                    ctx,
                    PendingChangeStatus.RolledBack,
                    "Симуляция завершилась ошибкой; выполнен откат.",
                    applyResult.ErrorMessage);
                NotifyStateChanged(failedInfo);
                return ModuleResult<PendingNetworkChangeInfo>.FromFailure(applyResult);
            }

            PendingNetworkChangeInfo pendingDto = ActivateCountdownLocked(ctx);
            handoffToTimer = true;
            NotifyStateChanged(pendingDto);
            _ = Task.Run(() => RunCountdownAsync(ctx), CancellationToken.None);
            return ModuleResult<PendingNetworkChangeInfo>.Ok(pendingDto);
        }
        catch (Exception ex)
        {
            await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
            PendingNetworkChangeInfo errorInfo = CompleteAsFailedOrRolledBackLocked(
                ctx,
                PendingChangeStatus.RolledBack,
                "Сбой симуляции; выполнен откат.",
                ex.Message);
            NotifyStateChanged(errorInfo);
            return ModuleResult<PendingNetworkChangeInfo>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }
        finally
        {
            if (!handoffToTimer)
            {
                CleanupContextResources(ctx);
            }
        }
    }

    public async Task<ModuleResult<PendingNetworkChangeInfo>> ConfirmAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default)
    {
        ActiveChangeContext? ctx;
        lock (_stateLock)
        {
            if (_active is null || _active.Completed)
            {
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.NotFound,
                    "Нет активного сетевого изменения, ожидающего подтверждения.");
            }

            if (expectedChangeId.HasValue && _active.ChangeId != expectedChangeId.Value)
            {
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Идентификатор ожидающего изменения не совпадает.");
            }

            if (_active.Status != PendingChangeStatus.PendingConfirmation)
            {
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Операция уже находится в состоянии '{_active.Status}'.");
            }

            ctx = _active;
            ctx.Status = PendingChangeStatus.Confirming;
            ctx.StatusMessage = "Подтверждение изменений...";
        }

        CancelTimerSafe(ctx);

        await ctx.LifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            PendingNetworkChangeInfo finalDto;
            lock (_stateLock)
            {
                if (ctx.Completed)
                {
                    return ModuleResult<PendingNetworkChangeInfo>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Истекло время подтверждения: изменения уже откатаны.");
                }

                ctx.Completed = true;
                ctx.Status = PendingChangeStatus.Confirmed;
                ctx.RemainingSeconds = 0;
                ctx.StatusMessage = "Сетевые изменения подтверждены.";
                ctx.ErrorMessage = null;
                finalDto = ctx.BuildDto();
                _lastChange = finalDto;
                if (ReferenceEquals(_active, ctx))
                {
                    _active = null;
                }
            }

            CleanupContextResources(ctx);
            NotifyStateChanged(finalDto);
            return ModuleResult<PendingNetworkChangeInfo>.Ok(finalDto);
        }
        finally
        {
            ctx.LifecycleLock.Release();
        }
    }

    public async Task<ModuleResult<PendingNetworkChangeInfo>> RollbackNowAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default)
    {
        ActiveChangeContext? ctx;
        lock (_stateLock)
        {
            if (_active is null || _active.Completed)
            {
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.NotFound,
                    "Нет активного сетевого изменения для отката.");
            }

            if (expectedChangeId.HasValue && _active.ChangeId != expectedChangeId.Value)
            {
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Идентификатор ожидающего изменения не совпадает.");
            }

            if (_active.Status != PendingChangeStatus.PendingConfirmation)
            {
                return ModuleResult<PendingNetworkChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Операция уже находится в состоянии '{_active.Status}'.");
            }

            ctx = _active;
        }

        CancelTimerSafe(ctx);
        return await ExecuteRollbackCoreAsync(ctx, isAutoTimeout: false).ConfigureAwait(false);
    }

    public void Dispose()
    {
        ActiveChangeContext? activeToCancel;
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            activeToCancel = _active;
        }

        if (activeToCancel is not null)
        {
            CancelTimerSafe(activeToCancel);
        }
    }

    private async Task RunCountdownAsync(ActiveChangeContext ctx)
    {
        int lastRemaining = ctx.RemainingSeconds;
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));

        try
        {
            while (await timer.WaitForNextTickAsync(ctx.TimerCts.Token).ConfigureAwait(false))
            {
                if (ctx.DeadlineUtc is not DateTimeOffset deadline)
                {
                    continue;
                }

                DateTimeOffset now = DateTimeOffset.UtcNow;
                if (now >= deadline)
                {
                    break;
                }

                int remaining = Math.Max(0, (int)Math.Ceiling((deadline - now).TotalSeconds));
                if (remaining != lastRemaining)
                {
                    lastRemaining = remaining;
                    PendingNetworkChangeInfo? tickDto = null;
                    lock (_stateLock)
                    {
                        if (!ctx.Completed && ctx.Status == PendingChangeStatus.PendingConfirmation)
                        {
                            ctx.RemainingSeconds = remaining;
                            tickDto = ctx.BuildDto();
                        }
                    }

                    if (tickDto is not null)
                    {
                        NotifyStateChanged(tickDto);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Cancelled by ConfirmAsync, RollbackNowAsync, or Dispose.
            bool shouldRollbackOnDispose;
            lock (_stateLock)
            {
                shouldRollbackOnDispose = _disposed && !ctx.Completed && ctx.Status == PendingChangeStatus.PendingConfirmation;
            }

            if (shouldRollbackOnDispose)
            {
                await ExecuteRollbackCoreAsync(ctx, isAutoTimeout: true).ConfigureAwait(false);
            }

            return;
        }

        await ExecuteRollbackCoreAsync(ctx, isAutoTimeout: true).ConfigureAwait(false);
    }

    private async Task<ModuleResult<PendingNetworkChangeInfo>> ExecuteRollbackCoreAsync(
        ActiveChangeContext ctx,
        bool isAutoTimeout)
    {
        await ctx.LifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            PendingNetworkChangeInfo? rollingBackDto = null;
            lock (_stateLock)
            {
                if (ctx.Completed)
                {
                    return ModuleResult<PendingNetworkChangeInfo>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Сетевое изменение уже завершено.");
                }

                ctx.Status = PendingChangeStatus.RollingBack;
                ctx.RemainingSeconds = 0;
                ctx.StatusMessage = isAutoTimeout
                    ? "Таймер подтверждения истёк — выполняется автоматический откат..."
                    : "Выполняется откат сетевой конфигурации...";
                rollingBackDto = ctx.BuildDto();
            }

            NotifyStateChanged(rollingBackDto);

            ModuleResult rollbackResult;
            try
            {
                rollbackResult = ctx.RollbackAction is not null
                    ? await ctx.RollbackAction().ConfigureAwait(false)
                    : ModuleResult.Ok();
            }
            catch (Exception ex)
            {
                rollbackResult = ModuleResult.Fail(ModuleErrorCode.CommandFailed, ex.Message);
            }

            PendingNetworkChangeInfo finalDto;
            lock (_stateLock)
            {
                ctx.Completed = true;
                ctx.RemainingSeconds = 0;
                if (rollbackResult.Succeeded)
                {
                    ctx.Status = PendingChangeStatus.RolledBack;
                    ctx.StatusMessage = isAutoTimeout
                        ? "Выполнен автоматический откат сетевых настроек (подтверждение не получено)."
                        : "Выполнен ручной откат сетевых настроек.";
                    ctx.ErrorMessage = null;
                }
                else
                {
                    ctx.Status = PendingChangeStatus.RollbackFailed;
                    ctx.StatusMessage = "Не удалось выполнить откат сетевой конфигурации.";
                    ctx.ErrorMessage = rollbackResult.ErrorMessage;
                }

                finalDto = ctx.BuildDto();
                _lastChange = finalDto;
                if (ReferenceEquals(_active, ctx))
                {
                    _active = null;
                }
            }

            CleanupContextResources(ctx);
            NotifyStateChanged(finalDto);

            return rollbackResult.Succeeded
                ? ModuleResult<PendingNetworkChangeInfo>.Ok(finalDto)
                : ModuleResult<PendingNetworkChangeInfo>.Fail(
                    rollbackResult.ErrorCode,
                    rollbackResult.ErrorMessage ?? "Ошибка отката конфигурации.");
        }
        finally
        {
            ctx.LifecycleLock.Release();
        }
    }

    private PendingNetworkChangeInfo ActivateCountdownLocked(ActiveChangeContext ctx)
    {
        lock (_stateLock)
        {
            ctx.StartedAtUtc = DateTimeOffset.UtcNow;
            ctx.DeadlineUtc = ctx.StartedAtUtc + ctx.EffectiveTimeout;
            ctx.Status = PendingChangeStatus.PendingConfirmation;
            ctx.RemainingSeconds = ctx.TimeoutSeconds;
            ctx.StatusMessage = $"Ожидается подтверждение ({ctx.TimeoutSeconds} сек до автоматического отката).";
            return ctx.BuildDto();
        }
    }

    private PendingNetworkChangeInfo CompleteAsFailedOrRolledBackLocked(
        ActiveChangeContext ctx,
        PendingChangeStatus status,
        string statusMessage,
        string? errorMessage)
    {
        lock (_stateLock)
        {
            ctx.Completed = true;
            ctx.Status = status;
            ctx.RemainingSeconds = 0;
            ctx.StatusMessage = statusMessage;
            ctx.ErrorMessage = errorMessage;
            PendingNetworkChangeInfo dto = ctx.BuildDto();
            _lastChange = dto;
            if (ReferenceEquals(_active, ctx))
            {
                _active = null;
            }

            return dto;
        }
    }

    private static async Task TryImmediateCleanupRollbackAsync(ActiveChangeContext ctx)
    {
        if (ctx.RollbackAction is null)
        {
            return;
        }

        try
        {
            await ctx.RollbackAction().ConfigureAwait(false);
        }
        catch
        {
            // Preserve the primary failure error from applyMutation.
        }
    }

    private async Task<NetworkSnapshot> CaptureSnapshotAsync(
        NetworkBackendStatusInfo backendStatus,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var netplanFiles = new Dictionary<string, string>(StringComparer.Ordinal);
        IReadOnlyList<string> listedNetplan = await NetworkBackendHelpers
            .ListFilesInDirectoryAsync(_commandRunner, "/etc/netplan", [".yaml", ".yml"], session, ct, allowSudoFallback: true)
            .ConfigureAwait(false);

        foreach (string path in listedNetplan)
        {
            try
            {
                string? content = await _fileAccessor
                    .ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (content is not null)
                {
                    netplanFiles[path] = content;
                }
            }
            catch
            {
                // Ignore transient missing file.
            }
        }

        var nmConnectionFiles = new Dictionary<string, string>(StringComparer.Ordinal);
        var activeNmUuids = new List<string>();
        var knownNmUuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (backendStatus.IsNetworkManagerRunning)
        {
            IReadOnlyList<string> listedNmFiles = await NetworkBackendHelpers
                .ListFilesInDirectoryAsync(
                    _commandRunner,
                    "/etc/NetworkManager/system-connections",
                    Array.Empty<string>(),
                    session,
                    ct,
                    allowSudoFallback: true)
                .ConfigureAwait(false);

            foreach (string path in listedNmFiles)
            {
                try
                {
                    string? content = await _fileAccessor
                        .ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct)
                        .ConfigureAwait(false);
                    if (content is not null)
                    {
                        nmConnectionFiles[path] = content;
                    }
                }
                catch
                {
                    // Ignore unreadable transient entries.
                }
            }

            CommandResult connRes = await NetworkBackendHelpers.RunReadCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["-t", "-f", "UUID,NAME,TYPE,DEVICE,ACTIVE,FILENAME", "connection", "show"],
                session,
                ct).ConfigureAwait(false);

            foreach (NmConnectionSummary summary in NmcliParser.ParseConnectionList(connRes.StdOut))
            {
                knownNmUuids.Add(summary.Uuid);
                if (summary.IsActive)
                {
                    activeNmUuids.Add(summary.Uuid);
                }
            }
        }

        return new NetworkSnapshot(
            backendStatus.Backend,
            backendStatus.IsNetworkManagerRunning,
            netplanFiles,
            nmConnectionFiles,
            knownNmUuids,
            activeNmUuids);
    }

    private async Task<ModuleResult> RestoreSnapshotAsync(
        NetworkSnapshot snapshot,
        UserExecutionSession session)
    {
        var errors = new List<string>();

        // 1. Restore Netplan files if any existed or were added
        IReadOnlyList<string> currentNetplan = await NetworkBackendHelpers
            .ListFilesInDirectoryAsync(_commandRunner, "/etc/netplan", [".yaml", ".yml"], session, CancellationToken.None, allowSudoFallback: true)
            .ConfigureAwait(false);

        bool touchedNetplan = false;
        foreach (string currentFile in currentNetplan)
        {
            if (!snapshot.NetplanFiles.ContainsKey(currentFile))
            {
                FileWriteResult delRes = await _fileAccessor
                    .DeleteFileAsync(currentFile, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None)
                    .ConfigureAwait(false);
                if (!delRes.Success)
                {
                    errors.Add($"Не удалось удалить временный файл {currentFile}: {delRes.ErrorMessage}");
                }
                else
                {
                    touchedNetplan = true;
                }
            }
        }

        foreach ((string path, string content) in snapshot.NetplanFiles)
        {
            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: path,
                    Content: content,
                    OctalPermissions: "0600",
                    OwnerUser: "root",
                    OwnerGroup: "root",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                CancellationToken.None).ConfigureAwait(false);

            if (!writeRes.Success)
            {
                errors.Add($"Не удалось восстановить {path}: {writeRes.ErrorMessage}");
            }
            else
            {
                touchedNetplan = true;
            }
        }

        if (snapshot.Backend == NetworkBackendKind.Netplan || (touchedNetplan && snapshot.NetplanFiles.Count > 0))
        {
            CommandResult genRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NetplanExecutable,
                ["generate"],
                session,
                CancellationToken.None).ConfigureAwait(false);

            if (!genRes.IsSuccess)
            {
                errors.Add(ModuleResult.ExtractDiagnostic(genRes.StdErr, genRes.StdOut, "netplan generate failed during rollback."));
            }
            else
            {
                CommandResult applyRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    NetworkBackendHelpers.NetplanExecutable,
                    ["apply"],
                    session,
                    CancellationToken.None,
                    TimeSpan.FromSeconds(45)).ConfigureAwait(false);

                if (!applyRes.IsSuccess)
                {
                    errors.Add(ModuleResult.ExtractDiagnostic(applyRes.StdErr, applyRes.StdOut, "netplan apply failed during rollback."));
                }
            }
        }

        // 2. Restore NetworkManager connections if NetworkManager is active
        if (snapshot.IsNetworkManagerRunning)
        {
            IReadOnlyList<string> currentNmFiles = await NetworkBackendHelpers
                .ListFilesInDirectoryAsync(
                    _commandRunner,
                    "/etc/NetworkManager/system-connections",
                    Array.Empty<string>(),
                    session,
                    CancellationToken.None,
                    allowSudoFallback: true)
                .ConfigureAwait(false);

            foreach (string currentFile in currentNmFiles)
            {
                if (!snapshot.NmConnectionFiles.ContainsKey(currentFile))
                {
                    FileWriteResult delRes = await _fileAccessor
                        .DeleteFileAsync(currentFile, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None)
                        .ConfigureAwait(false);
                    if (!delRes.Success)
                    {
                        errors.Add($"Не удалось удалить профиль NM {currentFile}: {delRes.ErrorMessage}");
                    }
                }
            }

            foreach ((string path, string content) in snapshot.NmConnectionFiles)
            {
                FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(
                        TargetPath: path,
                        Content: content,
                        OctalPermissions: "0600",
                        OwnerUser: "root",
                        OwnerGroup: "root",
                        PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    CancellationToken.None).ConfigureAwait(false);

                if (!writeRes.Success)
                {
                    errors.Add($"Не удалось восстановить профиль NM {path}: {writeRes.ErrorMessage}");
                }
            }

            CommandResult reloadRes = await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                NetworkBackendHelpers.NmcliExecutable,
                ["connection", "reload"],
                session,
                CancellationToken.None).ConfigureAwait(false);

            if (!reloadRes.IsSuccess)
            {
                errors.Add(ModuleResult.ExtractDiagnostic(reloadRes.StdErr, reloadRes.StdOut, "nmcli connection reload failed during rollback."));
            }

            if (snapshot.Backend == NetworkBackendKind.NetworkManager)
            {
                CommandResult afterListRes = await NetworkBackendHelpers.RunReadCommandAsync(
                    _commandRunner,
                    NetworkBackendHelpers.NmcliExecutable,
                    ["-t", "-f", "UUID,NAME,TYPE,DEVICE,ACTIVE,FILENAME", "connection", "show"],
                    session,
                    CancellationToken.None).ConfigureAwait(false);

                foreach (NmConnectionSummary currentConn in NmcliParser.ParseConnectionList(afterListRes.StdOut))
                {
                    if (!snapshot.KnownNmUuids.Contains(currentConn.Uuid) &&
                        (currentConn.Filename is null || !currentConn.Filename.StartsWith("/run/NetworkManager/system-connections/netplan-", StringComparison.Ordinal)))
                    {
                        await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                            _commandRunner,
                            NetworkBackendHelpers.NmcliExecutable,
                            ["connection", "delete", "uuid", currentConn.Uuid],
                            session,
                            CancellationToken.None).ConfigureAwait(false);
                    }
                }

                foreach (string activeUuid in snapshot.ActiveNmUuids)
                {
                    await NetworkBackendHelpers.RunPrivilegedCommandAsync(
                        _commandRunner,
                        NetworkBackendHelpers.NmcliExecutable,
                        ["connection", "up", "uuid", activeUuid],
                        session,
                        CancellationToken.None,
                        TimeSpan.FromSeconds(30)).ConfigureAwait(false);
                }
            }
        }

        if (errors.Count > 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, string.Join(" | ", errors));
        }

        return ModuleResult.Ok();
    }

    private void NotifyStateChanged(PendingNetworkChangeInfo info)
    {
        Action<PendingNetworkChangeInfo>? handlers = StateChanged;
        if (handlers is null)
        {
            return;
        }

        foreach (Delegate d in handlers.GetInvocationList())
        {
            try
            {
                ((Action<PendingNetworkChangeInfo>)d)(info);
            }
            catch
            {
                // Ignore subscriber failures (e.g. disconnected Blazor circuit).
            }
        }
    }

    private static void CancelTimerSafe(ActiveChangeContext ctx)
    {
        try
        {
            ctx.TimerCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Ignore race.
        }
    }

    private static void CleanupContextResources(ActiveChangeContext ctx)
    {
        try
        {
            ctx.TimerCts.Dispose();
        }
        catch
        {
            // Ignore.
        }

        try
        {
            ctx.ClonedSession.Dispose();
        }
        catch
        {
            // Ignore.
        }
    }

    private sealed record NetworkSnapshot(
        NetworkBackendKind Backend,
        bool IsNetworkManagerRunning,
        IReadOnlyDictionary<string, string> NetplanFiles,
        IReadOnlyDictionary<string, string> NmConnectionFiles,
        IReadOnlySet<string> KnownNmUuids,
        IReadOnlyList<string> ActiveNmUuids);

    private sealed class ActiveChangeContext
    {
        public ActiveChangeContext(
            Guid ChangeId,
            string OperationTitle,
            string? TargetInterface,
            NetworkBackendKind Backend,
            string InitiatedBy,
            int TimeoutSeconds,
            TimeSpan EffectiveTimeout,
            UserExecutionSession ClonedSession,
            bool IsSimulated)
        {
            this.ChangeId = ChangeId;
            this.OperationTitle = OperationTitle;
            this.TargetInterface = TargetInterface;
            this.Backend = Backend;
            this.InitiatedBy = InitiatedBy;
            this.TimeoutSeconds = TimeoutSeconds;
            this.EffectiveTimeout = EffectiveTimeout;
            this.ClonedSession = ClonedSession;
            this.IsSimulated = IsSimulated;
            StartedAtUtc = DateTimeOffset.UtcNow;
            RemainingSeconds = TimeoutSeconds;
        }

        public Guid ChangeId { get; }
        public string OperationTitle { get; }
        public string? TargetInterface { get; }
        public NetworkBackendKind Backend { get; }
        public string InitiatedBy { get; }
        public int TimeoutSeconds { get; }
        public TimeSpan EffectiveTimeout { get; }
        public UserExecutionSession ClonedSession { get; }
        public bool IsSimulated { get; }
        public CancellationTokenSource TimerCts { get; } = new();
        public SemaphoreSlim LifecycleLock { get; } = new(1, 1);
        public Func<Task<ModuleResult>>? RollbackAction { get; set; }

        public DateTimeOffset StartedAtUtc { get; set; }
        public DateTimeOffset? DeadlineUtc { get; set; }
        public PendingChangeStatus Status { get; set; } = PendingChangeStatus.Idle;
        public int RemainingSeconds { get; set; }
        public string? StatusMessage { get; set; }
        public string? ErrorMessage { get; set; }
        public bool Completed { get; set; }

        public PendingNetworkChangeInfo BuildDto() => new(
            ChangeId,
            Status,
            OperationTitle,
            TargetInterface,
            Backend,
            InitiatedBy,
            StartedAtUtc,
            DeadlineUtc,
            TimeoutSeconds,
            RemainingSeconds,
            StatusMessage,
            ErrorMessage,
            IsSimulated);
    }
}
