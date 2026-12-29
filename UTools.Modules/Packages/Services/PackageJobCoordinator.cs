using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Packages.Internal;

namespace UTools.Modules.Packages;

/// <summary>
/// Executes single-flight non-interactive APT/dpkg background operations with real-time progress and logs.
/// </summary>
public sealed partial class PackageJobCoordinator : IPackageJobCoordinator
{
    private const int MaxLogLines = 2000;
    private const int MaxRecentJobs = 20;
    private const string DebUploadPrefix = "/tmp/utools-pkg-upload/";

    private static readonly string[] AptStatusPrefixes =
    [
        "dlstatus:",
        "pmstatus:",
        "pmerror:",
        "pmconffile:"
    ];

    [GeneratedRegex(@"\A\d{1,3}%(?:\s+\[[^\]]+\])+\z", RegexOptions.CultureInvariant)]
    private static partial Regex AptSpinnerLineRegex();

    private static readonly IReadOnlyDictionary<string, string> NonInteractiveAptEnvironment =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["DEBIAN_FRONTEND"] = "noninteractive",
            ["APT_LISTCHANGES_FRONTEND"] = "none",
            ["NEEDRESTART_MODE"] = "a"
        };

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly Lock _sync = new();
    private readonly List<PackageJobSnapshot> _recentJobs = new();
    private readonly HashSet<Guid> _dismissedJobIds = new();

    private ActiveJobState? _activeJob;
    private bool _disposed;

    public PackageJobCoordinator(ILinuxCommandRunner commandRunner)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        _commandRunner = commandRunner;
    }

    public event Action<PackageJobSnapshot>? JobChanged;

    public PackageJobSnapshot? CurrentJob
    {
        get
        {
            lock (_sync)
            {
                return _activeJob?.Snapshot ?? _recentJobs.FirstOrDefault();
            }
        }
    }

    public IReadOnlyList<PackageJobSnapshot> RecentJobs
    {
        get
        {
            lock (_sync)
            {
                return _recentJobs.ToArray();
            }
        }
    }

    public Task<ModuleResult<PackageJobSnapshot>> StartJobAsync(
        PackageJobRequest request,
        UserExecutionSession callerSession,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(callerSession);

        if (ct.IsCancellationRequested)
        {
            return Task.FromResult(ModuleResult<PackageJobSnapshot>.Fail(
                ModuleErrorCode.Cancelled,
                "Запуск операции с пакетами отменён."));
        }

        if (!TryValidateJobRequest(request, out IReadOnlyList<string> validatedPackages, out string? validationError))
        {
            return Task.FromResult(ModuleResult<PackageJobSnapshot>.Fail(
                ModuleErrorCode.ValidationError,
                validationError!));
        }

        bool requiresSudo = request.Kind != PackageJobKind.DryRunSimulation;
        if (requiresSudo &&
            callerSession.Mode == ExecutionContextMode.UserSession &&
            callerSession.Capabilities is not null &&
            !callerSession.Capabilities.CanSudo)
        {
            return Task.FromResult(ModuleResult<PackageJobSnapshot>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{callerSession.Username}' отсутствуют права sudo для выполнения операций с пакетами."));
        }

        UserExecutionSession clonedSession;
        try
        {
            clonedSession = callerSession.CloneIndependent();
        }
        catch (ObjectDisposedException)
        {
            return Task.FromResult(ModuleResult<PackageJobSnapshot>.Fail(
                ModuleErrorCode.AuthenticationFailed,
                "Сессия пользователя завершена или недействительна."));
        }

        PackageJobSnapshot initialSnapshot;
        ActiveJobState jobState;

        lock (_sync)
        {
            if (_disposed)
            {
                clonedSession.Dispose();
                return Task.FromResult(ModuleResult<PackageJobSnapshot>.Fail(
                    ModuleErrorCode.Cancelled,
                    "Координатор задач пакетов уже остановлен."));
            }

            if (_activeJob is not null && _activeJob.State is PackageJobState.Pending or PackageJobState.Running)
            {
                clonedSession.Dispose();
                return Task.FromResult(ModuleResult<PackageJobSnapshot>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Уже выполняется другая операция с пакетами. Дождитесь её завершения."));
            }

            bool initiallyCancellable = IsInitiallyCancellable(request.Kind);
            string title = BuildJobTitle(request, validatedPackages);
            var jobCts = new CancellationTokenSource();

            jobState = new ActiveJobState(
                Guid.NewGuid(),
                request.Kind,
                title,
                callerSession.Username,
                initiallyCancellable,
                DateTimeOffset.UtcNow,
                jobCts);

            initialSnapshot = jobState.BuildSnapshot();
            _activeJob = jobState;
            UpsertRecentJobLocked(initialSnapshot);
        }

        NotifyJobChanged(initialSnapshot);

        _ = Task.Run(
            () => RunJobBackgroundAsync(jobState, request, validatedPackages, clonedSession),
            CancellationToken.None);

        return Task.FromResult(ModuleResult<PackageJobSnapshot>.Ok(initialSnapshot));
    }

    public ModuleResult CancelCurrentJob()
    {
        CancellationTokenSource? ctsToCancel = null;
        PackageJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            if (_activeJob is null || _activeJob.State is not (PackageJobState.Pending or PackageJobState.Running))
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, "Нет активной задачи для отмены.");
            }

            if (!_activeJob.CanCancel)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    "Нельзя отменить операцию после начала распаковки или настройки пакетов dpkg.");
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
            if (_activeJob is not null && _activeJob.State is PackageJobState.Pending or PackageJobState.Running)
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

    private async Task RunJobBackgroundAsync(
        ActiveJobState job,
        PackageJobRequest request,
        IReadOnlyList<string> validatedPackages,
        UserExecutionSession clonedSession)
    {
        try
        {
            TransitionState(job, PackageJobState.Running, progressPercent: 0, statusMessage: "Запуск операции...");

            CancellationToken jobToken = job.Cts.Token;
            CommandPrivilegeMode readPriv = clonedSession.Mode == ExecutionContextMode.CurrentProcess
                ? CommandPrivilegeMode.CurrentProcess
                : CommandPrivilegeMode.AsSessionUser;

            CommandResult finalResult;
            switch (request.Kind)
            {
                case PackageJobKind.UpdateLists:
                    finalResult = await ExecuteStreamingAptGetWithStatusFdAsync(
                        job,
                        ["-q", "-y", "-o", "APT::Status-Fd=3", "update"],
                        CommandPrivilegeMode.RequireSudo,
                        NonInteractiveAptEnvironment,
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.UpgradeAll:
                    finalResult = await ExecuteWithStaleIndexRetryAsync(
                        job,
                        BuildStandardAptGetArgs("--with-new-pkgs", "upgrade"),
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.FullUpgrade:
                    finalResult = await ExecuteWithStaleIndexRetryAsync(
                        job,
                        BuildStandardAptGetArgs("dist-upgrade"),
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.UpgradeSelected:
                    finalResult = await ExecuteWithStaleIndexRetryAsync(
                        job,
                        BuildStandardAptGetArgs(["install", "--only-upgrade", "--"], validatedPackages),
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.InstallPackages:
                    finalResult = await ExecuteWithStaleIndexRetryAsync(
                        job,
                        BuildStandardAptGetArgs(["install", "--"], validatedPackages),
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.InstallDebFile:
                    finalResult = await ExecuteStreamingAptGetWithStatusFdAsync(
                        job,
                        BuildStandardAptGetArgs(["install", "--"], [request.LocalDebFilePath!]),
                        CommandPrivilegeMode.RequireSudo,
                        NonInteractiveAptEnvironment,
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.RemovePackages:
                    finalResult = await ExecuteStreamingAptGetWithStatusFdAsync(
                        job,
                        BuildStandardAptGetArgs([request.Purge ? "purge" : "remove", "--"], validatedPackages),
                        CommandPrivilegeMode.RequireSudo,
                        NonInteractiveAptEnvironment,
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.Autoremove:
                    string[] autoremoveCmd = request.Purge ? ["autoremove", "--purge"] : ["autoremove"];
                    finalResult = await ExecuteStreamingAptGetWithStatusFdAsync(
                        job,
                        BuildStandardAptGetArgs(autoremoveCmd),
                        CommandPrivilegeMode.RequireSudo,
                        NonInteractiveAptEnvironment,
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.CleanCache:
                    finalResult = await ExecuteStreamingCommandAsync(
                        job,
                        "apt-get",
                        ["-y", request.AutocleanOnly ? "autoclean" : "clean"],
                        CommandPrivilegeMode.RequireSudo,
                        NonInteractiveAptEnvironment,
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.PurgeResidualConfigs:
                    finalResult = await RunPurgeResidualConfigsAsync(job, clonedSession, jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.RepairBrokenPackages:
                    finalResult = await RunRepairBrokenPackagesAsync(job, clonedSession, jobToken).ConfigureAwait(false);
                    break;

                case PackageJobKind.DryRunSimulation:
                    IReadOnlyList<string> simArgs = validatedPackages.Count > 0
                        ? ["-s", "-o", "Debug::NoLocking=true", "install", "--", .. validatedPackages]
                        : ["-s", "-y", "-o", "Debug::NoLocking=true", "--with-new-pkgs", "upgrade"];
                    finalResult = await ExecuteStreamingCommandAsync(
                        job,
                        "apt-get",
                        simArgs,
                        readPriv,
                        environment: null,
                        clonedSession,
                        jobToken).ConfigureAwait(false);
                    break;

                default:
                    finalResult = new CommandResult(-1, string.Empty, "Unsupported job kind.", TimeSpan.Zero, CommandFailureKind.NonZeroExit);
                    break;
            }

            FlushPendingOutputLines(job);
            CompleteJob(job, finalResult);
        }
        catch (OperationCanceledException)
        {
            FlushPendingOutputLines(job);
            CompleteJob(job, new CommandResult(-1, string.Empty, "Операция отменена.", TimeSpan.Zero, CommandFailureKind.Cancelled));
        }
        catch (Exception ex)
        {
            FlushPendingOutputLines(job);
            CompleteJob(job, new CommandResult(-1, string.Empty, ex.Message, TimeSpan.Zero, CommandFailureKind.NonZeroExit));
        }
        finally
        {
            await CleanupStagedDebAsync(request, clonedSession).ConfigureAwait(false);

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

    private async Task<CommandResult> RunPurgeResidualConfigsAsync(
        ActiveJobState job,
        UserExecutionSession clonedSession,
        CancellationToken ct)
    {
        CommandResult queryRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "dpkg-query",
                Arguments = ["-W", "-f=${Package}\\t${db:Status-Abbrev}\\n"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(30)
            },
            clonedSession,
            ct).ConfigureAwait(false);

        if (!queryRes.IsSuccess)
        {
            return queryRes;
        }

        var residualPkgs = new List<string>();
        foreach (string line in queryRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] parts = line.Split('\t', 2);
            if (parts.Length == 2 &&
                AptParsers.ParseDpkgStatusAbbrev(parts[1], out _) == PackageInstallState.ResidualConfig)
            {
                string pkg = parts[0].Trim();
                if (PackageValidation.ValidatePackageName(pkg, out _))
                {
                    residualPkgs.Add(pkg);
                }
            }
        }

        if (residualPkgs.Count == 0)
        {
            AppendSystemLog(job, "Пакеты с остаточными конфигурациями (rc) не найдены.");
            return new CommandResult(0, string.Empty, string.Empty, TimeSpan.Zero, CommandFailureKind.None);
        }

        var args = new List<string>(residualPkgs.Count + 2) { "--purge", "--" };
        args.AddRange(residualPkgs);

        return await ExecuteStreamingCommandAsync(
            job,
            "dpkg",
            args,
            CommandPrivilegeMode.RequireSudo,
            NonInteractiveAptEnvironment,
            clonedSession,
            ct).ConfigureAwait(false);
    }

    private async Task<CommandResult> RunRepairBrokenPackagesAsync(
        ActiveJobState job,
        UserExecutionSession clonedSession,
        CancellationToken ct)
    {
        AppendSystemLog(job, "Шаг 1/2: выполнение dpkg --configure -a...");
        CommandResult configureRes = await ExecuteStreamingCommandAsync(
            job,
            "dpkg",
            ["--configure", "-a", "--force-confdef", "--force-confold"],
            CommandPrivilegeMode.RequireSudo,
            NonInteractiveAptEnvironment,
            clonedSession,
            ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (!configureRes.IsSuccess)
        {
            return configureRes;
        }

        AppendSystemLog(job, "Шаг 2/2: выполнение apt-get -f install...");
        return await ExecuteStreamingAptGetWithStatusFdAsync(
            job,
            ["-q", "-o", "Dpkg::Use-Pty=0", "-y", "-f", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "APT::Status-Fd=3", "install"],
            CommandPrivilegeMode.RequireSudo,
            NonInteractiveAptEnvironment,
            clonedSession,
            ct).ConfigureAwait(false);
    }

    private async Task<CommandResult> ExecuteWithStaleIndexRetryAsync(
        ActiveJobState job,
        IReadOnlyList<string> commandArgs,
        UserExecutionSession clonedSession,
        CancellationToken ct)
    {
        CommandResult result = await ExecuteStreamingAptGetWithStatusFdAsync(
            job,
            commandArgs,
            CommandPrivilegeMode.RequireSudo,
            NonInteractiveAptEnvironment,
            clonedSession,
            ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (result.IsSuccess || ct.IsCancellationRequested || !IsStaleAptIndexFailure(job, result))
        {
            return result;
        }

        AppendSystemLog(job, "Локальные списки пакетов устарели (404 Not Found на зеркале). Обновляю индексы (apt-get update) и повторяю операцию...");

        CommandResult updateResult = await ExecuteStreamingAptGetWithStatusFdAsync(
            job,
            ["-q", "-y", "-o", "APT::Status-Fd=3", "update"],
            CommandPrivilegeMode.RequireSudo,
            NonInteractiveAptEnvironment,
            clonedSession,
            ct).ConfigureAwait(false);

        FlushPendingOutputLines(job);
        if (!updateResult.IsSuccess || ct.IsCancellationRequested)
        {
            return updateResult;
        }

        AppendSystemLog(job, "Индексы пакетов обновлены. Повторяю операцию...");
        return await ExecuteStreamingAptGetWithStatusFdAsync(
            job,
            commandArgs,
            CommandPrivilegeMode.RequireSudo,
            NonInteractiveAptEnvironment,
            clonedSession,
            ct).ConfigureAwait(false);
    }

    private bool IsStaleAptIndexFailure(ActiveJobState job, CommandResult result)
    {
        if (ContainsStaleIndexMarker(result.StdErr) || ContainsStaleIndexMarker(result.StdOut))
        {
            return true;
        }

        lock (_sync)
        {
            foreach (string logLine in job.GetLogLinesView())
            {
                if (ContainsStaleIndexMarker(logLine))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool ContainsStaleIndexMarker(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        return text.Contains("Unable to fetch some archives", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("maybe run apt update", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("404  Not Found", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("404 Not Found", StringComparison.OrdinalIgnoreCase);
    }

    private Task<CommandResult> ExecuteStreamingAptGetWithStatusFdAsync(
        ActiveJobState job,
        IReadOnlyList<string> aptGetArguments,
        CommandPrivilegeMode privilegeMode,
        IReadOnlyDictionary<string, string>? environment,
        UserExecutionSession session,
        CancellationToken ct)
    {
        // APT marks APT::Status-Fd as FD_CLOEXEC / closes it when spawning dpkg.
        // Using Status-Fd=1 with Dpkg::Use-Pty=0 leaves dpkg and maintainer scripts with a closed stdout (EBADF).
        // Duplicate stdout onto fd 3 inside the elevated process (after sudo closes fds >= 3) and pass APT::Status-Fd=3.
        var shArgs = new List<string>(aptGetArguments.Count + 4)
        {
            "-c",
            "exec \"$@\" 3>&1",
            "_",
            "apt-get"
        };
        shArgs.AddRange(aptGetArguments);

        return ExecuteStreamingCommandAsync(
            job,
            "/bin/sh",
            shArgs,
            privilegeMode,
            environment,
            session,
            ct);
    }

    private Task<CommandResult> ExecuteStreamingCommandAsync(
        ActiveJobState job,
        string executable,
        IReadOnlyList<string> arguments,
        CommandPrivilegeMode privilegeMode,
        IReadOnlyDictionary<string, string>? environment,
        UserExecutionSession session,
        CancellationToken ct)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = privilegeMode,
                Environment = environment,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromMinutes(30),
                OnOutput = chunk => HandleOutputChunk(job, chunk)
            },
            session,
            ct);
    }

    private void HandleOutputChunk(ActiveJobState job, CommandOutputChunk chunk)
    {
        if (string.IsNullOrEmpty(chunk.Text))
        {
            return;
        }

        PackageJobSnapshot? snapshotToNotify = null;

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
                    ProcessCompletedLineLocked(job, current[lineStart..i]);
                    changed = true;
                    lineStart = i + 1;
                    i++;
                }
                else if (ch == '\r')
                {
                    if (i + 1 == current.Length)
                    {
                        // Preserve a single trailing \r across chunks in case \r\n is split.
                        break;
                    }

                    ProcessCompletedLineLocked(job, current[lineStart..i]);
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
        PackageJobSnapshot? snapshotToNotify = null;

        lock (_sync)
        {
            bool changed = false;
            if (job.StdOutLineBuf.Length > 0)
            {
                string remOut = job.StdOutLineBuf.ToString();
                job.StdOutLineBuf.Clear();
                foreach (string part in SplitPendingLines(remOut))
                {
                    ProcessCompletedLineLocked(job, part);
                    changed = true;
                }
            }

            if (job.StdErrLineBuf.Length > 0)
            {
                string remErr = job.StdErrLineBuf.ToString();
                job.StdErrLineBuf.Clear();
                foreach (string part in SplitPendingLines(remErr))
                {
                    ProcessCompletedLineLocked(job, part);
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

    private static void ProcessCompletedLineLocked(ActiveJobState job, string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        int searchFrom = 0;
        while (searchFrom < line.Length)
        {
            int statusIdx = FindEmbeddedStatusPrefixIndex(line, searchFrom);
            if (statusIdx < 0)
            {
                ProcessSingleSegmentLocked(job, line[searchFrom..]);
                break;
            }

            if (statusIdx > searchFrom)
            {
                ProcessSingleSegmentLocked(job, line[searchFrom..statusIdx]);
                searchFrom = statusIdx;
                continue;
            }

            // Status prefix starts at searchFrom; check if another status prefix was concatenated later on the same line.
            int nextStatusIdx = FindEmbeddedStatusPrefixIndex(line, searchFrom + 1);
            if (nextStatusIdx > searchFrom)
            {
                ProcessSingleSegmentLocked(job, line[searchFrom..nextStatusIdx]);
                searchFrom = nextStatusIdx;
                continue;
            }

            ProcessSingleSegmentLocked(job, line[searchFrom..]);
            break;
        }
    }

    private static int FindEmbeddedStatusPrefixIndex(string line, int startIndex)
    {
        int earliest = -1;
        foreach (string prefix in AptStatusPrefixes)
        {
            int idx = line.IndexOf(prefix, startIndex, StringComparison.Ordinal);
            if (idx >= 0 && (earliest < 0 || idx < earliest))
            {
                earliest = idx;
            }
        }

        return earliest;
    }

    private static void ProcessSingleSegmentLocked(ActiveJobState job, string segment)
    {
        if (string.IsNullOrWhiteSpace(segment))
        {
            return;
        }

        if (AptParsers.TryParseAptStatusLine(segment, out AptStatusProgress? status) && status is not null)
        {
            switch (status.Kind)
            {
                case AptStatusKind.Download:
                    if (!string.IsNullOrWhiteSpace(status.Message))
                    {
                        job.StatusMessage = status.Message;
                    }

                    if (status.Percent.HasValue)
                    {
                        double pct = Math.Clamp(status.Percent.Value, 0d, 100d);
                        int mapped = job.Kind == PackageJobKind.UpdateLists
                            ? (int)Math.Round(5 + pct * 0.90)
                            : (int)Math.Round(pct * 0.40);
                        job.ProgressPercent = Math.Max(job.ProgressPercent, Math.Clamp(mapped, 0, 95));
                    }

                    return;

                case AptStatusKind.PackageManager:
                    job.CanCancel = false;
                    if (!string.IsNullOrWhiteSpace(status.Message))
                    {
                        job.StatusMessage = status.Message;
                    }

                    if (status.Percent.HasValue)
                    {
                        double pct = Math.Clamp(status.Percent.Value, 0d, 100d);
                        int mapped = (int)Math.Round(40 + pct * 0.59);
                        job.ProgressPercent = Math.Max(job.ProgressPercent, Math.Clamp(mapped, 40, 99));
                    }

                    return;

                case AptStatusKind.Error:
                    job.CanCancel = false;
                    job.StatusMessage = status.Message;
                    job.AppendLog($"ERROR: {status.Message}");
                    return;

                case AptStatusKind.ConfFile:
                    job.AppendLog(status.Message);
                    return;
            }
        }

        string trimmed = segment.Trim();
        if (IsProgressSpinnerNoise(trimmed))
        {
            return;
        }

        if (AptParsers.IsDpkgMutatingLogLine(trimmed))
        {
            job.CanCancel = false;
            job.StatusMessage = trimmed;
        }

        job.AppendLog(segment);
    }

    private static bool IsProgressSpinnerNoise(string trimmed)
    {
        if (AptSpinnerLineRegex().IsMatch(trimmed))
        {
            return true;
        }

        return trimmed is "[Working]" or "[Waiting for headers]" ||
               (trimmed.StartsWith("[Connecting", StringComparison.Ordinal) && trimmed.EndsWith(']'));
    }

    private void AppendSystemLog(ActiveJobState job, string message)
    {
        PackageJobSnapshot snapshot;
        lock (_sync)
        {
            job.StatusMessage = message;
            job.AppendLog(message);
            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private void TransitionState(ActiveJobState job, PackageJobState state, int progressPercent, string statusMessage)
    {
        PackageJobSnapshot snapshot;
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

    private void CompleteJob(ActiveJobState job, CommandResult result)
    {
        PackageJobSnapshot snapshot;
        lock (_sync)
        {
            job.FinishedAt = DateTimeOffset.UtcNow;
            job.CanCancel = false;

            if (result.FailureKind == CommandFailureKind.Cancelled)
            {
                job.State = PackageJobState.Cancelled;
                job.StatusMessage = "Операция отменена.";
                job.ErrorMessage = "Операция отменена пользователем.";
            }
            else if (result.IsSuccess)
            {
                job.State = PackageJobState.Succeeded;
                job.ProgressPercent = 100;
                job.StatusMessage = "Операция успешно завершена.";
                job.ErrorMessage = null;
            }
            else
            {
                job.State = PackageJobState.Failed;
                job.StatusMessage = "Операция завершилась с ошибкой.";
                job.ErrorMessage = BuildConciseErrorMessageLocked(job, result);
            }

            snapshot = job.BuildSnapshot();
            UpsertRecentJobLocked(snapshot);
        }

        NotifyJobChanged(snapshot);
    }

    private static string BuildConciseErrorMessageLocked(ActiveJobState job, CommandResult result)
    {
        const int maxDiagnosticLines = 8;
        var diagnosticLines = new List<string>(maxDiagnosticLines);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var fallbackLines = new List<string>();

        IEnumerable<string> rawSources = Enumerable.Empty<string>()
            .Concat(SplitCleanedLines(result.StdErr))
            .Concat(job.GetLogLinesView().Select(l => l.Trim()))
            .Concat(SplitCleanedLines(result.StdOut));

        foreach (string line in rawSources)
        {
            if (string.IsNullOrWhiteSpace(line) ||
                IsProgressSpinnerNoise(line) ||
                AptParsers.TryParseAptStatusLine(line, out _))
            {
                continue;
            }

            fallbackLines.Add(line);

            if (IsDiagnosticLine(line) && seen.Add(line))
            {
                diagnosticLines.Add(line);
                if (diagnosticLines.Count >= maxDiagnosticLines)
                {
                    break;
                }
            }
        }

        if (diagnosticLines.Count > 0)
        {
            return string.Join('\n', diagnosticLines);
        }

        if (fallbackLines.Count > 0)
        {
            string[] tail = fallbackLines
                .Distinct(StringComparer.Ordinal)
                .TakeLast(3)
                .ToArray();
            if (tail.Length > 0)
            {
                return string.Join('\n', tail);
            }
        }

        return $"Команда завершилась с кодом {result.ExitCode}.";
    }

    private static IEnumerable<string> SplitCleanedLines(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            yield break;
        }

        foreach (string raw in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split(['\r', '\n']))
        {
            string trimmed = raw.Trim();
            if (!string.IsNullOrEmpty(trimmed))
            {
                yield return trimmed;
            }
        }
    }

    private static bool IsDiagnosticLine(string trimmedLine)
    {
        return trimmedLine.StartsWith("E:", StringComparison.Ordinal) ||
               trimmedLine.StartsWith("Err:", StringComparison.OrdinalIgnoreCase) ||
               trimmedLine.StartsWith("ERROR:", StringComparison.OrdinalIgnoreCase) ||
               trimmedLine.StartsWith("W:", StringComparison.Ordinal) ||
               trimmedLine.StartsWith("dpkg:", StringComparison.OrdinalIgnoreCase);
    }

    private async Task CleanupStagedDebAsync(PackageJobRequest request, UserExecutionSession clonedSession)
    {
        if (request.Kind != PackageJobKind.InstallDebFile || string.IsNullOrWhiteSpace(request.LocalDebFilePath))
        {
            return;
        }

        string debPath = request.LocalDebFilePath;
        if (!debPath.StartsWith(DebUploadPrefix, StringComparison.Ordinal))
        {
            return;
        }

        string relative = debPath[DebUploadPrefix.Length..];
        int slashIdx = relative.IndexOf('/');
        string targetToDelete = slashIdx > 0
            ? DebUploadPrefix + relative[..slashIdx]
            : debPath;

        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (Directory.Exists(targetToDelete))
                {
                    Directory.Delete(targetToDelete, recursive: true);
                    return;
                }

                if (File.Exists(targetToDelete))
                {
                    File.Delete(targetToDelete);
                    return;
                }
            }
            catch
            {
                // Fall back to command runner cleanup if owned by another user.
            }
        }

        try
        {
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "rm",
                    Arguments = ["-rf", "--", targetToDelete],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(5)
                },
                clonedSession,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup; never hide job completion status.
        }
    }

    private void UpsertRecentJobLocked(PackageJobSnapshot snapshot)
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

    private void NotifyJobChanged(PackageJobSnapshot snapshot)
    {
        Action<PackageJobSnapshot>? handler = JobChanged;
        if (handler is null)
        {
            return;
        }

        foreach (Delegate subscriber in handler.GetInvocationList())
        {
            try
            {
                ((Action<PackageJobSnapshot>)subscriber).Invoke(snapshot);
            }
            catch
            {
                // Never propagate subscriber faults to background job thread.
            }
        }
    }

    private static bool TryValidateJobRequest(
        PackageJobRequest request,
        out IReadOnlyList<string> validatedPackages,
        out string? error)
    {
        validatedPackages = Array.Empty<string>();
        error = null;

        switch (request.Kind)
        {
            case PackageJobKind.UpgradeSelected:
            case PackageJobKind.InstallPackages:
            case PackageJobKind.RemovePackages:
                return PackageValidation.ValidatePackageList(request.Packages, out validatedPackages, out error);

            case PackageJobKind.InstallDebFile:
                return PackageValidation.ValidateDebFilePath(request.LocalDebFilePath, out error);

            case PackageJobKind.DryRunSimulation:
                if (request.Packages is { Count: > 0 })
                {
                    return PackageValidation.ValidatePackageList(request.Packages, out validatedPackages, out error);
                }

                return true;

            case PackageJobKind.UpdateLists:
            case PackageJobKind.UpgradeAll:
            case PackageJobKind.FullUpgrade:
            case PackageJobKind.Autoremove:
            case PackageJobKind.CleanCache:
            case PackageJobKind.PurgeResidualConfigs:
            case PackageJobKind.RepairBrokenPackages:
                return true;

            default:
                error = $"Неизвестный тип операции с пакетами: {request.Kind}.";
                return false;
        }
    }

    private static bool IsInitiallyCancellable(PackageJobKind kind)
    {
        return kind is not (PackageJobKind.PurgeResidualConfigs or PackageJobKind.RepairBrokenPackages);
    }

    private static string BuildJobTitle(PackageJobRequest request, IReadOnlyList<string> packages)
    {
        if (!string.IsNullOrWhiteSpace(request.Description))
        {
            return request.Description.Trim();
        }

        string pkgSummary = packages.Count > 0 ? $" ({string.Join(", ", packages.Take(3))}{(packages.Count > 3 ? ", ..." : string.Empty)})" : string.Empty;
        return request.Kind switch
        {
            PackageJobKind.UpdateLists => "Обновление списков пакетов (apt-get update)",
            PackageJobKind.UpgradeAll => "Обновление всех пакетов",
            PackageJobKind.FullUpgrade => "Полное обновление пакетов (dist-upgrade)",
            PackageJobKind.UpgradeSelected => $"Обновление выбранных пакетов{pkgSummary}",
            PackageJobKind.InstallPackages => $"Установка пакетов{pkgSummary}",
            PackageJobKind.InstallDebFile => $"Установка .deb файла ({Path.GetFileName(request.LocalDebFilePath)})",
            PackageJobKind.RemovePackages => $"{(request.Purge ? "Полное удаление" : "Удаление")} пакетов{pkgSummary}",
            PackageJobKind.Autoremove => "Удаление неиспользуемых зависимостей (autoremove)",
            PackageJobKind.CleanCache => request.AutocleanOnly ? "Очистка устаревшего кэша APT (autoclean)" : "Полная очистка кэша APT (clean)",
            PackageJobKind.PurgeResidualConfigs => "Удаление остаточных конфигураций (rc)",
            PackageJobKind.RepairBrokenPackages => "Восстановление сломанных зависимостей (dpkg --configure -a)",
            PackageJobKind.DryRunSimulation => $"Тестовая симуляция APT (dry-run){pkgSummary}",
            _ => "Операция с пакетами"
        };
    }

    private static IReadOnlyList<string> BuildStandardAptGetArgs(params string[] commandTokens)
    {
        return BuildStandardAptGetArgs(commandTokens, Array.Empty<string>());
    }

    private static IReadOnlyList<string> BuildStandardAptGetArgs(
        IReadOnlyList<string> commandTokens,
        IReadOnlyList<string> trailingArgs)
    {
        var args = new List<string>(10 + commandTokens.Count + trailingArgs.Count)
        {
            "-q",
            "-o",
            "Dpkg::Use-Pty=0",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "-o",
            "APT::Status-Fd=3"
        };
        args.AddRange(commandTokens);
        args.AddRange(trailingArgs);
        return args;
    }

    private sealed class ActiveJobState
    {
        private readonly Queue<string> _logQueue = new();

        public ActiveJobState(
            Guid jobId,
            PackageJobKind kind,
            string title,
            string initiatedBy,
            bool canCancel,
            DateTimeOffset startedAt,
            CancellationTokenSource cts)
        {
            JobId = jobId;
            Kind = kind;
            Title = title;
            InitiatedBy = initiatedBy;
            CanCancel = canCancel;
            StartedAt = startedAt;
            Cts = cts;
            State = PackageJobState.Pending;
            StatusMessage = "Подготовка к запуску...";
        }

        public Guid JobId { get; }

        public PackageJobKind Kind { get; }

        public string Title { get; }

        public string InitiatedBy { get; }

        public PackageJobState State { get; set; }

        public int ProgressPercent { get; set; }

        public string StatusMessage { get; set; }

        public bool CanCancel { get; set; }

        public DateTimeOffset StartedAt { get; }

        public DateTimeOffset? FinishedAt { get; set; }

        public string? ErrorMessage { get; set; }

        public CancellationTokenSource Cts { get; }

        public StringBuilder StdOutLineBuf { get; } = new();

        public StringBuilder StdErrLineBuf { get; } = new();

        public PackageJobSnapshot Snapshot => BuildSnapshot();

        public void AppendLog(string line)
        {
            if (_logQueue.Count >= MaxLogLines)
            {
                _logQueue.Dequeue();
            }

            _logQueue.Enqueue(line);
        }

        public IEnumerable<string> GetLogLinesView() => _logQueue;

        public PackageJobSnapshot BuildSnapshot()
        {
            return new PackageJobSnapshot(
                JobId,
                Kind,
                Title,
                InitiatedBy,
                State,
                ProgressPercent,
                StatusMessage,
                CanCancel,
                StartedAt,
                FinishedAt,
                ErrorMessage,
                _logQueue.ToArray());
        }
    }
}
