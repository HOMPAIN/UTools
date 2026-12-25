using System.Collections.Concurrent;
using System.Runtime;
using UTools.Modules.Backups;
using UTools.Modules.Disks;
using UTools.Modules.Firewall;
using UTools.Modules.Logs;
using UTools.Modules.Network;
using UTools.Modules.Packages;
using UTools.Modules.SystemSettings;

namespace UTools.Web.Services;

public sealed record UToolsLifecycleSnapshot(
    UToolsOperatingMode EffectiveMode,
    int ActiveAuthenticatedConnections,
    TimeSpan IdleTimeout,
    DateTimeOffset? IdleSinceUtc,
    TimeSpan? RemainingBeforeAutoStop,
    bool WaitingForBackgroundTasks,
    IReadOnlyList<string> ActiveBackgroundTasks);

/// <summary>
/// Tracks authenticated Blazor Server connections and background tasks.
/// In OneShot mode, automatically stops the host 10 minutes after launch (if nobody logged in)
/// or 10 minutes after the last authenticated user disconnects, waiting for any active background tasks first.
/// </summary>
public sealed class UToolsLifecycleMonitor : BackgroundService
{
    private readonly IHostApplicationLifetime _lifetime;
    private readonly IPackageJobCoordinator _packageJobs;
    private readonly IDiskJobCoordinator _diskJobs;
    private readonly IBackupJobCoordinator _backupJobs;
    private readonly INetworkChangeCoordinator _networkChanges;
    private readonly IFirewallChangeCoordinator _firewallChanges;
    private readonly BackupDownloadTicketService _downloadService;
    private readonly LogDownloadTicketService _logDownloadService;
    private readonly ILogManagementService _logService;
    private readonly ISystemBackgroundActivityTracker _systemActivity;
    private readonly ILogger<UToolsLifecycleMonitor> _logger;
    private readonly TimeSpan _idleTimeout;

    private readonly ConcurrentDictionary<string, CircuitEntry> _circuits = new(StringComparer.Ordinal);
    private readonly Lock _sync = new();
    private UToolsOperatingMode _effectiveMode;
    private DateTimeOffset? _idleSinceUtc;
    private DateTimeOffset? _pendingIdleCompactAtUtc;
    private bool _waitingForBackgroundTasks;
    private bool _stopRequested;

    public UToolsLifecycleMonitor(
        UToolsStartupConfig startupConfig,
        IHostApplicationLifetime lifetime,
        IPackageJobCoordinator packageJobs,
        IDiskJobCoordinator diskJobs,
        IBackupJobCoordinator backupJobs,
        INetworkChangeCoordinator networkChanges,
        IFirewallChangeCoordinator firewallChanges,
        BackupDownloadTicketService downloadService,
        LogDownloadTicketService logDownloadService,
        ILogManagementService logService,
        ISystemBackgroundActivityTracker systemActivity,
        ILogger<UToolsLifecycleMonitor> logger)
    {
        _effectiveMode = startupConfig.Mode;
        _idleTimeout = startupConfig.OneShotIdleTimeout;
        _lifetime = lifetime;
        _packageJobs = packageJobs;
        _diskJobs = diskJobs;
        _backupJobs = backupJobs;
        _networkChanges = networkChanges;
        _firewallChanges = firewallChanges;
        _downloadService = downloadService;
        _logDownloadService = logDownloadService;
        _logService = logService;
        _systemActivity = systemActivity;
        _logger = logger;

        if (_effectiveMode == UToolsOperatingMode.OneShot)
        {
            _idleSinceUtc = DateTimeOffset.UtcNow;
        }
    }

    public void SetLiveMode(UToolsOperatingMode mode)
    {
        lock (_sync)
        {
            _effectiveMode = mode;
            if (mode == UToolsOperatingMode.OneShot)
            {
                _idleSinceUtc = CountActiveAuthenticatedLocked() > 0 ? null : DateTimeOffset.UtcNow;
                _waitingForBackgroundTasks = false;
            }
            else
            {
                _idleSinceUtc = null;
                _waitingForBackgroundTasks = false;
            }
        }
    }

    public void UpdateCircuitState(string circuitId, bool isConnected, bool isAuthenticated)
    {
        if (string.IsNullOrEmpty(circuitId))
        {
            return;
        }

        if (!isConnected && !isAuthenticated)
        {
            _circuits.TryRemove(circuitId, out _);
        }
        else
        {
            _circuits[circuitId] = new CircuitEntry(isConnected, isAuthenticated);
        }

        lock (_sync)
        {
            int activeAuth = CountActiveAuthenticatedLocked();
            if (activeAuth > 0 || !_circuits.IsEmpty)
            {
                _pendingIdleCompactAtUtc = null;
            }

            if (activeAuth > 0)
            {
                _idleSinceUtc = null;
                _waitingForBackgroundTasks = false;
            }
            else if (_effectiveMode == UToolsOperatingMode.OneShot && _idleSinceUtc is null)
            {
                _idleSinceUtc = DateTimeOffset.UtcNow;
            }
        }
    }

    public void RemoveCircuit(string circuitId)
    {
        if (string.IsNullOrEmpty(circuitId))
        {
            return;
        }

        _circuits.TryRemove(circuitId, out _);

        lock (_sync)
        {
            if (_circuits.IsEmpty)
            {
                _pendingIdleCompactAtUtc = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(3);
            }

            if (CountActiveAuthenticatedLocked() == 0 && _effectiveMode == UToolsOperatingMode.OneShot && _idleSinceUtc is null)
            {
                _idleSinceUtc = DateTimeOffset.UtcNow;
            }
        }
    }

    public IReadOnlyList<string> GetActiveBackgroundTasks()
    {
        var tasks = new List<string>();

        if (_packageJobs.CurrentJob is { State: PackageJobState.Pending or PackageJobState.Running } pkgJob)
        {
            tasks.Add(UiLang.T($"Packages: {pkgJob.Title}", $"Пакеты: {pkgJob.Title}"));
        }

        if (_diskJobs.CurrentJob is { State: DiskJobState.Pending or DiskJobState.Running } diskJob)
        {
            tasks.Add(UiLang.T($"Disks: {diskJob.Title}", $"Диски: {diskJob.Title}"));
        }

        if (_backupJobs.CurrentJob is { State: BackupJobState.Pending or BackupJobState.Running } bkpJob)
        {
            tasks.Add(UiLang.T($"Backups: {bkpJob.Title}", $"Резервное копирование: {bkpJob.Title}"));
        }

        if (_networkChanges.HasPendingChange)
        {
            tasks.Add(UiLang.T("Network: awaiting change confirmation (auto-rollback)", "Сеть: ожидание подтверждения изменений (автооткат)"));
        }

        if (_firewallChanges.HasPendingChange)
        {
            tasks.Add(UiLang.T("Firewall: awaiting change confirmation (auto-rollback)", "Фаервол: ожидание подтверждения изменений (автооткат)"));
        }

        int activeDownloads = _downloadService.ActiveDownloadsCount;
        if (activeDownloads > 0)
        {
            tasks.Add(UiLang.T($"Backup downloads ({activeDownloads})", $"Скачивание резервных копий ({activeDownloads})"));
        }

        int activeLogDownloads = _logDownloadService.ActiveDownloadsCount;
        if (activeLogDownloads > 0)
        {
            tasks.Add(UiLang.T($"Log archive downloads ({activeLogDownloads})", $"Скачивание архивов логов ({activeLogDownloads})"));
        }

        foreach (string op in _logService.GetActiveOperations())
        {
            tasks.Add(UiLang.T($"Logs: {op}", $"Журнал: {op}"));
        }

        foreach (string op in _systemActivity.GetActiveOperations())
        {
            tasks.Add(UiLang.T($"System settings: {op}", $"Системные настройки: {op}"));
        }

        return tasks;
    }

    public UToolsLifecycleSnapshot GetSnapshot()
    {
        IReadOnlyList<string> activeTasks = GetActiveBackgroundTasks();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            int activeAuth = CountActiveAuthenticatedLocked();
            TimeSpan? remaining = null;
            if (_effectiveMode == UToolsOperatingMode.OneShot && activeAuth == 0 && _idleSinceUtc is { } since)
            {
                TimeSpan elapsed = now - since;
                remaining = elapsed >= _idleTimeout ? TimeSpan.Zero : _idleTimeout - elapsed;
            }

            return new UToolsLifecycleSnapshot(
                _effectiveMode,
                activeAuth,
                _idleTimeout,
                _idleSinceUtc,
                remaining,
                _waitingForBackgroundTasks,
                activeTasks);
        }
    }

    public (bool Accepted, IReadOnlyList<string> BlockingTasks) RequestManualShutdown(bool force = false)
    {
        IReadOnlyList<string> tasks = GetActiveBackgroundTasks();
        if (!force && tasks.Count > 0)
        {
            return (false, tasks);
        }

        lock (_sync)
        {
            if (_stopRequested)
            {
                return (true, Array.Empty<string>());
            }

            _stopRequested = true;
        }

        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false);
            _logger.LogInformation("Manual shutdown requested from UTools web interface.");
            _lifetime.StopApplication();
        });

        return (true, Array.Empty<string>());
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        TimeSpan pollInterval = _idleTimeout <= TimeSpan.FromSeconds(15)
            ? TimeSpan.FromSeconds(1)
            : TimeSpan.FromSeconds(3);

        using var timer = new PeriodicTimer(pollInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                EvaluateAutoShutdown();
                EvaluateIdleGcCompaction();
            }
        }
        catch (OperationCanceledException)
        {
            // Host is shutting down.
        }
    }

    private void EvaluateIdleGcCompaction()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            if (_stopRequested ||
                _pendingIdleCompactAtUtc is null ||
                now < _pendingIdleCompactAtUtc.Value ||
                !_circuits.IsEmpty)
            {
                return;
            }
        }

        if (GetActiveBackgroundTasks().Count > 0)
        {
            lock (_sync)
            {
                if (_pendingIdleCompactAtUtc is not null && _circuits.IsEmpty && !_stopRequested)
                {
                    _pendingIdleCompactAtUtc = now + TimeSpan.FromSeconds(10);
                }
            }

            return;
        }

        lock (_sync)
        {
            if (_stopRequested || !_circuits.IsEmpty || _pendingIdleCompactAtUtc is null)
            {
                return;
            }

            _pendingIdleCompactAtUtc = null;
        }

        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
    }

    private void EvaluateAutoShutdown()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        bool shouldCheckTasks;
        lock (_sync)
        {
            if (_stopRequested || _effectiveMode != UToolsOperatingMode.OneShot)
            {
                return;
            }

            if (CountActiveAuthenticatedLocked() > 0)
            {
                _idleSinceUtc = null;
                _waitingForBackgroundTasks = false;
                return;
            }

            _idleSinceUtc ??= now;
            shouldCheckTasks = now - _idleSinceUtc.Value >= _idleTimeout;
        }

        if (!shouldCheckTasks)
        {
            return;
        }

        IReadOnlyList<string> tasks = GetActiveBackgroundTasks();
        if (tasks.Count > 0)
        {
            lock (_sync)
            {
                if (!_waitingForBackgroundTasks)
                {
                    _waitingForBackgroundTasks = true;
                    _logger.LogInformation(
                        "OneShot idle timeout reached, waiting for {Count} background task(s) to finish: {Tasks}",
                        tasks.Count,
                        string.Join("; ", tasks));
                }
            }

            return;
        }

        lock (_sync)
        {
            if (_stopRequested || _effectiveMode != UToolsOperatingMode.OneShot || CountActiveAuthenticatedLocked() > 0)
            {
                return;
            }

            _stopRequested = true;
        }

        _logger.LogInformation(
            "OneShot idle timeout ({Minutes:0.##} min) elapsed with no active users or background tasks. Stopping UTools.",
            _idleTimeout.TotalMinutes);
        _lifetime.StopApplication();
    }

    private int CountActiveAuthenticatedLocked()
    {
        int count = 0;
        foreach (CircuitEntry entry in _circuits.Values)
        {
            if (entry.IsConnected && entry.IsAuthenticated)
            {
                count++;
            }
        }

        return count;
    }

    private sealed record CircuitEntry(bool IsConnected, bool IsAuthenticated);
}
