using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Firewall.Internal;

namespace UTools.Modules.Firewall;

/// <summary>
/// Coordinates single-flight protected UFW firewall mutations with pre-change snapshots and a timed auto-rollback safeguard (default 60s).
/// </summary>
public sealed class FirewallChangeCoordinator : IFirewallChangeCoordinator
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MinTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxTimeout = TimeSpan.FromSeconds(300);

    private static readonly string[] SnapshotFileCandidates =
    [
        "/etc/default/ufw",
        "/etc/ufw/ufw.conf",
        "/etc/ufw/user.rules",
        "/etc/ufw/user6.rules",
        "/lib/ufw/user.rules",
        "/lib/ufw/user6.rules"
    ];

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly Lock _stateLock = new();

    private ActiveChangeContext? _active;
    private PendingFirewallChangeInfo? _lastChange;
    private bool _disposed;

    public FirewallChangeCoordinator(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public event Action<PendingFirewallChangeInfo>? StateChanged;

    public PendingFirewallChangeInfo? CurrentChange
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

    public async Task<ModuleResult<PendingFirewallChangeInfo>> ApplyProtectedAsync(
        string operationTitle,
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
            return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Операция отменена.");
        }

        TimeSpan effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout < MinTimeout || effectiveTimeout > MaxTimeout)
        {
            return ModuleResult<PendingFirewallChangeInfo>.Fail(
                ModuleErrorCode.ValidationError,
                $"Таймаут безопасного применения должен быть от {(int)MinTimeout.TotalSeconds} до {(int)MaxTimeout.TotalSeconds} секунд.");
        }

        if (!FirewallSystemHelpers.CanAttemptSudoForMutation(callerSession))
        {
            return ModuleResult<PendingFirewallChangeInfo>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{callerSession.Username}' отсутствуют права sudo для изменения настроек UFW.");
        }

        UserExecutionSession clonedSession;
        try
        {
            clonedSession = callerSession.CloneIndependent();
        }
        catch (ObjectDisposedException)
        {
            return ModuleResult<PendingFirewallChangeInfo>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна.");
        }

        ActiveChangeContext ctx;
        lock (_stateLock)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Координатор фаервола остановлен.");
            }

            if (_active is not null)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Уже ожидается подтверждение операции '{_active.OperationTitle}'. Подтвердите или откатите её перед новой операцией.");
            }

            ctx = new ActiveChangeContext(
                ChangeId: Guid.NewGuid(),
                OperationTitle: operationTitle.Trim(),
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
            FirewallSnapshot snapshot = await CaptureSnapshotAsync(clonedSession, ct).ConfigureAwait(false);
            ctx.RollbackAction = () => RestoreSnapshotAsync(snapshot, clonedSession);

            ModuleResult applyResult = await applyMutation(clonedSession, ct).ConfigureAwait(false);
            if (!applyResult.Succeeded)
            {
                await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
                PendingFirewallChangeInfo failedInfo = CompleteAsFailedOrRolledBackLocked(
                    ctx,
                    FirewallPendingChangeStatus.RolledBack,
                    "Изменение отклонено: выполнен откат исходных правил фаервола.",
                    applyResult.ErrorMessage);
                NotifyStateChanged(failedInfo);
                return ModuleResult<PendingFirewallChangeInfo>.FromFailure(applyResult);
            }

            PendingFirewallChangeInfo pendingDto = ActivateCountdownLocked(ctx);
            handoffToTimer = true;
            NotifyStateChanged(pendingDto);
            _ = Task.Run(() => RunCountdownAsync(ctx), CancellationToken.None);
            return ModuleResult<PendingFirewallChangeInfo>.Ok(pendingDto);
        }
        catch (OperationCanceledException)
        {
            await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
            PendingFirewallChangeInfo cancelledInfo = CompleteAsFailedOrRolledBackLocked(
                ctx,
                FirewallPendingChangeStatus.RolledBack,
                "Операция отменена; правила фаервола восстановлены.",
                "Операция отменена.");
            NotifyStateChanged(cancelledInfo);
            return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Операция изменения фаервола отменена.");
        }
        catch (Exception ex)
        {
            await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
            PendingFirewallChangeInfo errorInfo = CompleteAsFailedOrRolledBackLocked(
                ctx,
                FirewallPendingChangeStatus.RolledBack,
                "Произошла ошибка применения; выполнен откат правил фаервола.",
                ex.Message);
            NotifyStateChanged(errorInfo);
            return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }
        finally
        {
            if (!handoffToTimer)
            {
                CleanupContextResources(ctx);
            }
        }
    }

    public async Task<ModuleResult<PendingFirewallChangeInfo>> RunSimulatedProtectedChangeAsync(
        string operationTitle,
        Func<CancellationToken, Task<ModuleResult>> applyAction,
        Func<CancellationToken, Task<ModuleResult>> rollbackAction,
        UserExecutionSession callerSession,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationTitle);
        ArgumentNullException.ThrowIfNull(applyAction);
        ArgumentNullException.ThrowIfNull(rollbackAction);
        ArgumentNullException.ThrowIfNull(callerSession);

        if (ct.IsCancellationRequested)
        {
            return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Симуляция отменена.");
        }

        TimeSpan effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout < MinTimeout || effectiveTimeout > MaxTimeout)
        {
            return ModuleResult<PendingFirewallChangeInfo>.Fail(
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
            return ModuleResult<PendingFirewallChangeInfo>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна.");
        }

        ActiveChangeContext ctx;
        lock (_stateLock)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.Cancelled, "Координатор фаервола остановлен.");
            }

            if (_active is not null)
            {
                clonedSession.Dispose();
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Уже ожидается подтверждение операции '{_active.OperationTitle}'.");
            }

            ctx = new ActiveChangeContext(
                ChangeId: Guid.NewGuid(),
                OperationTitle: operationTitle.Trim(),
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
                PendingFirewallChangeInfo failedInfo = CompleteAsFailedOrRolledBackLocked(
                    ctx,
                    FirewallPendingChangeStatus.RolledBack,
                    "Симуляция завершилась ошибкой; выполнен откат.",
                    applyResult.ErrorMessage);
                NotifyStateChanged(failedInfo);
                return ModuleResult<PendingFirewallChangeInfo>.FromFailure(applyResult);
            }

            PendingFirewallChangeInfo pendingDto = ActivateCountdownLocked(ctx);
            handoffToTimer = true;
            NotifyStateChanged(pendingDto);
            _ = Task.Run(() => RunCountdownAsync(ctx), CancellationToken.None);
            return ModuleResult<PendingFirewallChangeInfo>.Ok(pendingDto);
        }
        catch (Exception ex)
        {
            await TryImmediateCleanupRollbackAsync(ctx).ConfigureAwait(false);
            PendingFirewallChangeInfo errorInfo = CompleteAsFailedOrRolledBackLocked(
                ctx,
                FirewallPendingChangeStatus.RolledBack,
                "Сбой симуляции; выполнен откат.",
                ex.Message);
            NotifyStateChanged(errorInfo);
            return ModuleResult<PendingFirewallChangeInfo>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }
        finally
        {
            if (!handoffToTimer)
            {
                CleanupContextResources(ctx);
            }
        }
    }

    public async Task<ModuleResult<PendingFirewallChangeInfo>> ConfirmAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default)
    {
        ActiveChangeContext? ctx;
        lock (_stateLock)
        {
            if (_active is null || _active.Completed)
            {
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.NotFound,
                    "Нет активного изменения фаервола, ожидающего подтверждения.");
            }

            if (expectedChangeId.HasValue && _active.ChangeId != expectedChangeId.Value)
            {
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Идентификатор ожидающего изменения не совпадает.");
            }

            if (_active.Status != FirewallPendingChangeStatus.PendingConfirmation)
            {
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Операция уже находится в состоянии '{_active.Status}'.");
            }

            ctx = _active;
            ctx.Status = FirewallPendingChangeStatus.Confirming;
            ctx.StatusMessage = "Подтверждение изменений фаервола...";
        }

        CancelTimerSafe(ctx);

        await ctx.LifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            PendingFirewallChangeInfo finalDto;
            lock (_stateLock)
            {
                if (ctx.Completed)
                {
                    return ModuleResult<PendingFirewallChangeInfo>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Истекло время подтверждения: изменения уже откатаны.");
                }

                ctx.Completed = true;
                ctx.Status = FirewallPendingChangeStatus.Confirmed;
                ctx.RemainingSeconds = 0;
                ctx.StatusMessage = "Настройки фаервола подтверждены.";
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
            return ModuleResult<PendingFirewallChangeInfo>.Ok(finalDto);
        }
        finally
        {
            ctx.LifecycleLock.Release();
        }
    }

    public async Task<ModuleResult<PendingFirewallChangeInfo>> RollbackNowAsync(
        Guid? expectedChangeId = null,
        CancellationToken ct = default)
    {
        ActiveChangeContext? ctx;
        lock (_stateLock)
        {
            if (_active is null || _active.Completed)
            {
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.NotFound,
                    "Нет активного изменения фаервола для отката.");
            }

            if (expectedChangeId.HasValue && _active.ChangeId != expectedChangeId.Value)
            {
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Идентификатор ожидающего изменения не совпадает.");
            }

            if (_active.Status != FirewallPendingChangeStatus.PendingConfirmation)
            {
                return ModuleResult<PendingFirewallChangeInfo>.Fail(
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
                    PendingFirewallChangeInfo? tickDto = null;
                    lock (_stateLock)
                    {
                        if (!ctx.Completed && ctx.Status == FirewallPendingChangeStatus.PendingConfirmation)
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
            bool shouldRollbackOnDispose;
            lock (_stateLock)
            {
                shouldRollbackOnDispose = _disposed && !ctx.Completed && ctx.Status == FirewallPendingChangeStatus.PendingConfirmation;
            }

            if (shouldRollbackOnDispose)
            {
                await ExecuteRollbackCoreAsync(ctx, isAutoTimeout: true).ConfigureAwait(false);
            }

            return;
        }

        await ExecuteRollbackCoreAsync(ctx, isAutoTimeout: true).ConfigureAwait(false);
    }

    private async Task<ModuleResult<PendingFirewallChangeInfo>> ExecuteRollbackCoreAsync(
        ActiveChangeContext ctx,
        bool isAutoTimeout)
    {
        await ctx.LifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            PendingFirewallChangeInfo? rollingBackDto = null;
            lock (_stateLock)
            {
                if (ctx.Completed)
                {
                    return ModuleResult<PendingFirewallChangeInfo>.Fail(
                        ModuleErrorCode.DependencyConflict,
                        "Изменение фаервола уже завершено.");
                }

                ctx.Status = FirewallPendingChangeStatus.RollingBack;
                ctx.RemainingSeconds = 0;
                ctx.StatusMessage = isAutoTimeout
                    ? "Время подтверждения истекло — выполняется автоматический откат правил фаервола..."
                    : "Выполняется откат правил фаервола...";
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

            PendingFirewallChangeInfo finalDto;
            lock (_stateLock)
            {
                ctx.Completed = true;
                ctx.RemainingSeconds = 0;
                if (rollbackResult.Succeeded)
                {
                    ctx.Status = FirewallPendingChangeStatus.RolledBack;
                    ctx.StatusMessage = isAutoTimeout
                        ? "Выполнен автоматический откат настроек фаервола (подтверждение не получено)."
                        : "Выполнен ручной откат настроек фаервола.";
                    ctx.ErrorMessage = null;
                }
                else
                {
                    ctx.Status = FirewallPendingChangeStatus.RollbackFailed;
                    ctx.StatusMessage = "Не удалось выполнить откат настроек фаервола.";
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
                ? ModuleResult<PendingFirewallChangeInfo>.Ok(finalDto)
                : ModuleResult<PendingFirewallChangeInfo>.Fail(
                    rollbackResult.ErrorCode,
                    rollbackResult.ErrorMessage ?? "Ошибка отката правил фаервола.");
        }
        finally
        {
            ctx.LifecycleLock.Release();
        }
    }

    private async Task<FirewallSnapshot> CaptureSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult statusRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            FirewallSystemHelpers.UfwExecutable,
            ["status", "verbose"],
            session,
            ct).ConfigureAwait(false);

        bool wasActive = statusRes.IsSuccess &&
                         UfwOutputParser.ParseVerboseStatus(statusRes.StdOut).ActiveState == FirewallActiveState.Active;

        var files = new List<(string Path, string? Content, string Permissions)>();
        foreach (string path in SnapshotFileCandidates)
        {
            string? content = await FirewallSystemHelpers.ReadTextBestEffortAsync(
                _fileAccessor, path, session, trySudoIfDenied: true, ct).ConfigureAwait(false);
            if (content is not null)
            {
                string perms = path.EndsWith(".rules", StringComparison.Ordinal) ? "0640" : "0644";
                files.Add((path, content, perms));
            }
        }

        return new FirewallSnapshot(wasActive, files);
    }

    private async Task<ModuleResult> RestoreSnapshotAsync(
        FirewallSnapshot snapshot,
        UserExecutionSession session)
    {
        foreach ((string path, string? content, string perms) in snapshot.Files)
        {
            if (content is null)
            {
                continue;
            }

            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: path,
                    Content: content,
                    OctalPermissions: perms,
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                CancellationToken.None).ConfigureAwait(false);

            if (!writeRes.Success)
            {
                return ModuleResult.FromFileWriteResult(writeRes, $"Не удалось восстановить файл '{path}'.");
            }
        }

        string[] cmdArgs = snapshot.WasActive ? ["--force", "enable"] : ["--force", "disable"];
        CommandResult stateRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            FirewallSystemHelpers.UfwExecutable,
            cmdArgs,
            session,
            CancellationToken.None,
            TimeSpan.FromSeconds(30)).ConfigureAwait(false);

        if (!stateRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(stateRes, "Не удалось восстановить состояние UFW.");
        }

        if (snapshot.WasActive)
        {
            CommandResult reloadRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["reload"],
                session,
                CancellationToken.None,
                TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            if (!reloadRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(reloadRes, "Не удалось перезагрузить восстановленные правила UFW.");
            }
        }

        return ModuleResult.Ok();
    }

    private PendingFirewallChangeInfo ActivateCountdownLocked(ActiveChangeContext ctx)
    {
        lock (_stateLock)
        {
            ctx.StartedAtUtc = DateTimeOffset.UtcNow;
            ctx.DeadlineUtc = ctx.StartedAtUtc + ctx.EffectiveTimeout;
            ctx.Status = FirewallPendingChangeStatus.PendingConfirmation;
            ctx.RemainingSeconds = ctx.TimeoutSeconds;
            ctx.StatusMessage = $"Ожидается подтверждение ({ctx.TimeoutSeconds} сек до автоматического отката).";
            return ctx.BuildDto();
        }
    }

    private PendingFirewallChangeInfo CompleteAsFailedOrRolledBackLocked(
        ActiveChangeContext ctx,
        FirewallPendingChangeStatus status,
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
            PendingFirewallChangeInfo dto = ctx.BuildDto();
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
            // Best-effort cleanup rollback after failed apply.
        }
    }

    private static void CancelTimerSafe(ActiveChangeContext ctx)
    {
        try
        {
            ctx.TimerCts.Cancel();
        }
        catch
        {
            // Ignore cancellation races.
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

    private void NotifyStateChanged(PendingFirewallChangeInfo dto)
    {
        try
        {
            StateChanged?.Invoke(dto);
        }
        catch
        {
            // Do not allow UI subscriber exceptions to crash background timer threads.
        }
    }

    private sealed record FirewallSnapshot(
        bool WasActive,
        IReadOnlyList<(string Path, string? Content, string Permissions)> Files);

    private sealed class ActiveChangeContext
    {
        public ActiveChangeContext(
            Guid ChangeId,
            string OperationTitle,
            string InitiatedBy,
            int TimeoutSeconds,
            TimeSpan EffectiveTimeout,
            UserExecutionSession ClonedSession,
            bool IsSimulated)
        {
            this.ChangeId = ChangeId;
            this.OperationTitle = OperationTitle;
            this.InitiatedBy = InitiatedBy;
            this.TimeoutSeconds = TimeoutSeconds;
            this.EffectiveTimeout = EffectiveTimeout;
            this.ClonedSession = ClonedSession;
            this.IsSimulated = IsSimulated;
            StartedAtUtc = DateTimeOffset.UtcNow;
            DeadlineUtc = StartedAtUtc + EffectiveTimeout;
            RemainingSeconds = TimeoutSeconds;
            Status = FirewallPendingChangeStatus.PendingConfirmation;
        }

        public Guid ChangeId { get; }
        public string OperationTitle { get; }
        public string InitiatedBy { get; }
        public int TimeoutSeconds { get; }
        public TimeSpan EffectiveTimeout { get; }
        public UserExecutionSession ClonedSession { get; }
        public bool IsSimulated { get; }

        public SemaphoreSlim LifecycleLock { get; } = new(1, 1);
        public CancellationTokenSource TimerCts { get; } = new();
        public Func<Task<ModuleResult>>? RollbackAction { get; set; }
        public DateTimeOffset StartedAtUtc { get; set; }
        public DateTimeOffset? DeadlineUtc { get; set; }
        public FirewallPendingChangeStatus Status { get; set; }
        public int RemainingSeconds { get; set; }
        public string? StatusMessage { get; set; }
        public string? ErrorMessage { get; set; }
        public bool Completed { get; set; }

        public PendingFirewallChangeInfo BuildDto() => new(
            ChangeId: ChangeId,
            OperationTitle: OperationTitle,
            Status: Status,
            InitiatedBy: InitiatedBy,
            StartedAtUtc: StartedAtUtc,
            ExpiresAtUtc: DeadlineUtc ?? StartedAtUtc,
            TimeoutSeconds: TimeoutSeconds,
            AutoRollbackRemainingSeconds: RemainingSeconds,
            StatusMessage: StatusMessage,
            ErrorMessage: ErrorMessage);
    }
}
