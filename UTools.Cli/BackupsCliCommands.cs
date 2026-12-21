using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups;
using UTools.Modules.Common;

namespace UTools.Cli;

internal static class BackupsCliCommands
{
    public static async Task<int> HandleBackupsAsync(
        string[] subArgs,
        IBackupManagementService backupService,
        IBackupJobCoordinator jobCoordinator,
        ILinuxAuthService authService,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError,
        Func<ModuleErrorCode, string, bool, int> writeModuleFailure,
        Action printUsage)
    {
        bool jsonRequested = subArgs.Contains("--json");
        if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
        {
            printUsage();
            return subArgs.Length == 0 ? 2 : 0;
        }

        string action = subArgs[0];
        string[] actionArgs = subArgs[1..];

        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;

        string? source = null;
        string? target = null;
        string? modeStr = null;
        string? kindStr = null;
        string? compressionStr = null;
        bool skipUnchanged = false;
        bool noSkipUnchanged = false;
        var excludes = new List<string>();
        string? title = null;
        string? id = null;
        bool deleteExtra = false;
        string? device = null;
        string? linkBackupId = null;
        string? outPath = null;
        bool keepFiles = false;
        string? freqStr = null;
        string? timeOfDay = null;
        string? daysStr = null;
        int? dayOfMonth = null;
        string? calendarExpr = null;
        bool disabled = false;

        for (int i = 0; i < actionArgs.Length; i++)
        {
            string arg = actionArgs[i];
            switch (arg)
            {
                case "--json":
                    json = true;
                    break;
                case "--user":
                    if (!TryNext(actionArgs, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested);
                    break;
                case "--pass-env":
                    if (!TryNext(actionArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested);
                    break;
                case "--pass-stdin":
                    passStdin = true;
                    break;
                case "--source":
                    if (!TryNext(actionArgs, ref i, out source)) return writeUsageError("Missing value for --source.", jsonRequested);
                    break;
                case "--target":
                    if (!TryNext(actionArgs, ref i, out target)) return writeUsageError("Missing value for --target.", jsonRequested);
                    break;
                case "--mode":
                    if (!TryNext(actionArgs, ref i, out modeStr)) return writeUsageError("Missing value for --mode.", jsonRequested);
                    break;
                case "--kind":
                    if (!TryNext(actionArgs, ref i, out kindStr)) return writeUsageError("Missing value for --kind.", jsonRequested);
                    break;
                case "--compression":
                    if (!TryNext(actionArgs, ref i, out compressionStr)) return writeUsageError("Missing value for --compression.", jsonRequested);
                    break;
                case "--skip-unchanged":
                    skipUnchanged = true;
                    break;
                case "--no-skip-unchanged":
                    noSkipUnchanged = true;
                    break;
                case "--exclude":
                    if (!TryNext(actionArgs, ref i, out string excl)) return writeUsageError("Missing value for --exclude.", jsonRequested);
                    excludes.Add(excl);
                    break;
                case "--title":
                    if (!TryNext(actionArgs, ref i, out title)) return writeUsageError("Missing value for --title.", jsonRequested);
                    break;
                case "--id":
                    if (!TryNext(actionArgs, ref i, out id)) return writeUsageError("Missing value for --id.", jsonRequested);
                    break;
                case "--delete-extra":
                    deleteExtra = true;
                    break;
                case "--device":
                    if (!TryNext(actionArgs, ref i, out device)) return writeUsageError("Missing value for --device.", jsonRequested);
                    break;
                case "--link-backup":
                    if (!TryNext(actionArgs, ref i, out linkBackupId)) return writeUsageError("Missing value for --link-backup.", jsonRequested);
                    break;
                case "--out":
                    if (!TryNext(actionArgs, ref i, out outPath)) return writeUsageError("Missing value for --out.", jsonRequested);
                    break;
                case "--keep-files":
                    keepFiles = true;
                    break;
                case "--freq":
                    if (!TryNext(actionArgs, ref i, out freqStr)) return writeUsageError("Missing value for --freq.", jsonRequested);
                    break;
                case "--time":
                    if (!TryNext(actionArgs, ref i, out timeOfDay)) return writeUsageError("Missing value for --time.", jsonRequested);
                    break;
                case "--days":
                    if (!TryNext(actionArgs, ref i, out daysStr)) return writeUsageError("Missing value for --days.", jsonRequested);
                    break;
                case "--day-of-month":
                    if (!TryNext(actionArgs, ref i, out string domStr) ||
                        !int.TryParse(domStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int dom))
                    {
                        return writeUsageError("Invalid integer value for --day-of-month.", jsonRequested);
                    }
                    dayOfMonth = dom;
                    break;
                case "--calendar":
                    if (!TryNext(actionArgs, ref i, out calendarExpr)) return writeUsageError("Missing value for --calendar.", jsonRequested);
                    break;
                case "--disabled":
                    disabled = true;
                    break;
                case "-h":
                case "--help":
                    printUsage();
                    return 0;
                default:
                    return writeUsageError($"Unknown option '{arg}' for backups {action}.", jsonRequested);
            }
        }

        (UserExecutionSession? session, string? sessionErr, _) =
            await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(sessionErr ?? "Failed to establish session.", json);
        }

        using (session)
        {
            switch (action)
            {
                case "capabilities":
                {
                    ModuleResult<BackupCapabilitiesDto> res = await backupService.GetCapabilitiesAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to probe backup capabilities.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        BackupCapabilitiesDto c = res.Value;
                        Console.WriteLine($"rsync={c.HasRsync} tar={c.HasTar} zstd={c.HasZstd} gzip={c.HasGzip} dd={c.HasDd} sfdisk={c.HasSfdisk} find={c.HasFind} sha256sum={c.HasSha256Sum} systemctl={c.HasSystemctl} systemd-analyze={c.HasSystemdAnalyze} mkfifo={c.HasMkfifo} flock={c.HasFlock}");
                    }
                    return 0;
                }

                case "status":
                {
                    ModuleResult<BackupWorkspaceSnapshotDto> res = await backupService.GetWorkspaceSnapshotAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to get backup workspace snapshot.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        BackupWorkspaceSnapshotDto s = res.Value;
                        string diskText = s.SystemDisk is { } sd
                            ? $"{sd.PhysicalDiskPath} (root={sd.RootMountSource}, fs={sd.RootFilesystem}, size={sd.PhysicalDiskSizeBytes}B)"
                            : "N/A";
                        Console.WriteLine($"SystemDisk={diskText} | Items={s.Items.Count} | Schedules={s.Schedules.Count}");
                        foreach (BackupItemDto item in s.Items)
                        {
                            Console.WriteLine($"  Item {item.BackupId} | {item.Kind} | {item.Origin} | {item.SizeBytes}B | {item.ArtifactPath}");
                        }
                        foreach (BackupScheduleDto sched in s.Schedules)
                        {
                            Console.WriteLine($"  Sched {sched.ScheduleId} | Enabled={sched.Enabled} Active={sched.IsTimerActive} | {sched.Kind} | {sched.ResolvedOnCalendar} | Last={sched.LastOutcome}");
                        }
                    }
                    return 0;
                }

                case "scan":
                {
                    if (string.IsNullOrWhiteSpace(target))
                    {
                        return writeUsageError("--target <dir> is required for backups scan.", json);
                    }

                    ModuleResult<IReadOnlyList<BackupItemDto>> res = await backupService.ScanStorageDirectoryAsync(target, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to scan backup storage directory.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        Console.WriteLine($"Discovered {res.Value.Count} backup item(s) in '{target}':");
                        foreach (BackupItemDto item in res.Value)
                        {
                            Console.WriteLine($"  {item.BackupId} | {item.Kind} | {item.SizeBytes}B | {item.ArtifactPath}");
                        }
                    }
                    return 0;
                }

                case "create-folder":
                {
                    if (string.IsNullOrWhiteSpace(source))
                    {
                        return writeUsageError("--source <dir> is required for backups create-folder.", json);
                    }

                    if (string.IsNullOrWhiteSpace(target))
                    {
                        return writeUsageError("--target <dir> is required for backups create-folder.", json);
                    }

                    if (string.IsNullOrWhiteSpace(modeStr))
                    {
                        return writeUsageError("--mode rsync|archive is required for backups create-folder.", json);
                    }

                    BackupKind kind;
                    switch (modeStr.Trim().ToLowerInvariant())
                    {
                        case "rsync":
                            kind = BackupKind.FolderRsync;
                            break;
                        case "archive":
                            kind = BackupKind.FolderArchive;
                            break;
                        default:
                            return writeUsageError($"Invalid --mode '{modeStr}'. Expected: rsync or archive.", json);
                    }

                    if (!TryParseCompression(compressionStr, BackupCompressionKind.Zstd, out BackupCompressionKind compression))
                    {
                        return writeUsageError($"Invalid --compression '{compressionStr}'. Expected: zstd, gzip, or none.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.CreateFolderBackup,
                        Title: title,
                        BackupKind: kind,
                        SourcePath: source,
                        TargetDirectory: target,
                        Compression: compression,
                        ExcludePatterns: excludes,
                        SkipIfUnchanged: skipUnchanged);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "restore-folder":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <backupId> is required for backups restore-folder.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.RestoreFolderBackup,
                        BackupId: id,
                        RestoreTargetDirectory: target,
                        DeleteExtraneousFiles: deleteExtra);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "create-system-snapshot":
                {
                    if (string.IsNullOrWhiteSpace(target))
                    {
                        return writeUsageError("--target <dir> is required for backups create-system-snapshot.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.CreateSystemSnapshot,
                        Title: title,
                        BackupKind: BackupKind.SystemSnapshot,
                        SourcePath: source,
                        TargetDirectory: target);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "create-disk-image":
                {
                    if (string.IsNullOrWhiteSpace(target))
                    {
                        return writeUsageError("--target <dir> is required for backups create-disk-image.", json);
                    }

                    if (!TryParseCompression(compressionStr, BackupCompressionKind.Zstd, out BackupCompressionKind compression) ||
                        compression == BackupCompressionKind.None)
                    {
                        return writeUsageError($"Invalid --compression '{compressionStr}'. Expected: zstd or gzip.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.CreateSystemDiskImage,
                        Title: title,
                        BackupKind: BackupKind.SystemDiskImage,
                        SourceDiskDevice: device,
                        TargetDirectory: target,
                        Compression: compression);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "repeat":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <backupId> is required for backups repeat.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.RepeatBackup,
                        BackupId: id);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "overwrite":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <backupId> is required for backups overwrite.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.OverwriteBackup,
                        BackupId: id);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "download":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <backupId> is required for backups download.", json);
                    }

                    if (string.IsNullOrWhiteSpace(outPath))
                    {
                        return writeUsageError("--out <localFilePath> is required for backups download.", json);
                    }

                    string? parentDir = Path.GetDirectoryName(outPath);
                    if (!string.IsNullOrEmpty(parentDir))
                    {
                        Directory.CreateDirectory(parentDir);
                    }

                    ModuleResult dlRes;
                    long bytesWritten = 0;
                    await using (var fs = new FileStream(
                                     outPath,
                                     FileMode.Create,
                                     FileAccess.Write,
                                     FileShare.None,
                                     bufferSize: 65536,
                                     useAsync: true))
                    {
                        dlRes = await backupService.StreamBackupDownloadAsync(id, fs, session).ConfigureAwait(false);
                        bytesWritten = fs.Length;
                    }

                    if (!dlRes.Succeeded)
                    {
                        try
                        {
                            if (File.Exists(outPath))
                            {
                                File.Delete(outPath);
                            }
                        }
                        catch
                        {
                            // Best-effort cleanup of failed download output.
                        }

                        return writeModuleFailure(dlRes.ErrorCode, dlRes.ErrorMessage ?? "Failed to download backup artifact.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(new { ok = true, backupId = id, outPath, bytes = bytesWritten });
                    }
                    else
                    {
                        Console.WriteLine($"Downloaded '{id}' to '{outPath}' ({bytesWritten} bytes).");
                    }
                    return 0;
                }

                case "delete":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <backupId> is required for backups delete.", json);
                    }

                    ModuleResult res = await backupService.DeleteBackupItemAsync(id, deleteFilesFromDisk: !keepFiles, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to delete backup item.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(new { ok = true, backupId = id, deletedFilesFromDisk = !keepFiles });
                    }
                    else
                    {
                        Console.WriteLine($"Deleted backup '{id}' (deleteFilesFromDisk={!keepFiles}).");
                    }
                    return 0;
                }

                case "schedule-add":
                {
                    if (string.IsNullOrWhiteSpace(title))
                    {
                        return writeUsageError("--title <t> is required for backups schedule-add.", json);
                    }

                    if (string.IsNullOrWhiteSpace(kindStr))
                    {
                        return writeUsageError("--kind rsync|archive|system|disk-image is required for backups schedule-add.", json);
                    }

                    BackupKind kind;
                    switch (kindStr.Trim().ToLowerInvariant())
                    {
                        case "rsync":
                            kind = BackupKind.FolderRsync;
                            break;
                        case "archive":
                            kind = BackupKind.FolderArchive;
                            break;
                        case "system":
                            kind = BackupKind.SystemSnapshot;
                            break;
                        case "disk-image":
                        case "system-disk-image":
                            kind = BackupKind.SystemDiskImage;
                            break;
                        default:
                            return writeUsageError($"Invalid --kind '{kindStr}'. Expected: rsync, archive, system, or disk-image.", json);
                    }

                    string effectiveSource = string.IsNullOrWhiteSpace(source)
                        ? (kind is BackupKind.SystemSnapshot or BackupKind.SystemDiskImage ? "/" : string.Empty)
                        : source;
                    if (string.IsNullOrWhiteSpace(effectiveSource))
                    {
                        return writeUsageError("--source <dir> is required for backups schedule-add.", json);
                    }

                    if (string.IsNullOrWhiteSpace(target))
                    {
                        return writeUsageError("--target <dir> is required for backups schedule-add.", json);
                    }

                    if (!TryParseCompression(compressionStr, BackupCompressionKind.Zstd, out BackupCompressionKind compression))
                    {
                        return writeUsageError($"Invalid --compression '{compressionStr}'. Expected: zstd, gzip, or none.", json);
                    }

                    if (!TryParseFrequency(freqStr, out BackupScheduleFrequency freq))
                    {
                        return writeUsageError($"Invalid --freq '{freqStr}'. Expected: daily, weekly, monthly, or custom.", json);
                    }

                    IReadOnlyList<DayOfWeek>? days = null;
                    if (!string.IsNullOrWhiteSpace(daysStr))
                    {
                        if (!TryParseDaysOfWeek(daysStr, out days))
                        {
                            return writeUsageError($"Invalid --days '{daysStr}'. Expected comma-separated day names like Mon,Thu.", json);
                        }
                    }
                    else if (freq == BackupScheduleFrequency.Weekly)
                    {
                        days = [DayOfWeek.Sunday];
                    }

                    var req = new BackupScheduleUpsertRequest(
                        ScheduleId: null,
                        Title: title,
                        Enabled: !disabled,
                        Kind: kind,
                        SourcePath: effectiveSource,
                        TargetDirectory: target,
                        Compression: compression,
                        ExcludePatterns: excludes,
                        SkipIfUnchanged: !noSkipUnchanged,
                        Frequency: freq,
                        TimeOfDay: string.IsNullOrWhiteSpace(timeOfDay) ? "03:00" : timeOfDay,
                        DaysOfWeek: days,
                        DayOfMonth: dayOfMonth ?? 1,
                        CustomCalendarSpec: calendarExpr,
                        SourceDiskDevice: device,
                        LinkBackupId: linkBackupId);

                    ModuleResult<BackupScheduleDto> res = await backupService.UpsertScheduleAsync(req, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to save backup schedule.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(res.Value);
                    }
                    else
                    {
                        BackupScheduleDto s = res.Value;
                        Console.WriteLine($"Schedule '{s.ScheduleId}' saved | Enabled={s.Enabled} Active={s.IsTimerActive} | OnCalendar='{s.ResolvedOnCalendar}' | Kind={s.Kind}");
                    }
                    return 0;
                }

                case "schedule-run":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <scheduleId> is required for backups schedule-run.", json);
                    }

                    var req = new BackupJobRequest(
                        Kind: BackupJobKind.RunScheduleNow,
                        ScheduleId: id);

                    return await RunJobAndPrintAsync(req, session, jobCoordinator, json, writeModuleFailure).ConfigureAwait(false);
                }

                case "schedule-delete":
                {
                    if (string.IsNullOrWhiteSpace(id))
                    {
                        return writeUsageError("--id <scheduleId> is required for backups schedule-delete.", json);
                    }

                    ModuleResult res = await backupService.DeleteScheduleAsync(id, session).ConfigureAwait(false);
                    if (!res.Succeeded)
                    {
                        return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to delete backup schedule.", json);
                    }

                    if (json)
                    {
                        CliJson.Write(new { ok = true, scheduleId = id });
                    }
                    else
                    {
                        Console.WriteLine($"Deleted schedule '{id}'.");
                    }
                    return 0;
                }

                default:
                    return writeUsageError($"Unknown backups subcommand '{action}'.", jsonRequested);
            }
        }
    }

    public static async Task<int> HandleSelfTestBackupsAsync(
        string[] subArgs,
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        ILinuxAuthService authService,
        IBackupManagementService backupService,
        IBackupJobCoordinator jobCoordinator,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError)
    {
        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;

        for (int i = 0; i < subArgs.Length; i++)
        {
            switch (subArgs[i])
            {
                case "--json":
                    json = true;
                    break;
                case "--user":
                    if (!TryNext(subArgs, ref i, out user)) return writeUsageError("Missing value for --user.", json);
                    break;
                case "--pass-env":
                    if (!TryNext(subArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", json);
                    break;
                case "--pass-stdin":
                    passStdin = true;
                    break;
                default:
                    return writeUsageError($"Unknown option '{subArgs[i]}' for self-test-backups.", json);
            }
        }

        (UserExecutionSession? session, string? sessionErr, _) =
            await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(sessionErr ?? "Failed to establish session.", json);
        }

        using (session)
        {
            var runner = new SelfTestBackupsRunner(commandRunner, fileAccessor, backupService, jobCoordinator);
            SelfTestOutput output = await runner.RunAsync(session).ConfigureAwait(false);

            if (json)
            {
                CliJson.Write(output);
            }
            else
            {
                foreach (SelfTestCaseOutput c in output.Cases)
                {
                    string status = c.Passed ? "PASS" : "FAIL";
                    Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
                }

                Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
            }

            return output.AllPassed ? 0 : 1;
        }
    }

    internal static async Task<(bool Started, BackupJobSnapshot? FinalSnapshot, ModuleErrorCode ErrorCode, string? ErrorMessage)> RunJobAndWaitAsync(
        IBackupJobCoordinator coordinator,
        BackupJobRequest request,
        UserExecutionSession session,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var completedTcs = new TaskCompletionSource<BackupJobSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sync = new object();
        Guid? jobId = null;

        void OnJobChanged(BackupJobSnapshot snapshot)
        {
            lock (sync)
            {
                if (jobId.HasValue &&
                    snapshot.JobId == jobId.Value &&
                    IsTerminalState(snapshot.State))
                {
                    completedTcs.TrySetResult(snapshot);
                }
            }
        }

        coordinator.JobChanged += OnJobChanged;
        try
        {
            ModuleResult<BackupJobSnapshot> startRes = await coordinator
                .StartJobAsync(request, session, ct)
                .ConfigureAwait(false);

            if (!startRes.Succeeded || startRes.Value is null)
            {
                return (false, null, startRes.ErrorCode, startRes.ErrorMessage ?? "Failed to start backup job.");
            }

            lock (sync)
            {
                jobId = startRes.Value.JobId;
                BackupJobSnapshot? latest = coordinator.CurrentJob is { } curr && curr.JobId == jobId.Value
                    ? curr
                    : coordinator.RecentJobs.FirstOrDefault(j => j.JobId == jobId.Value);

                if (latest is not null && IsTerminalState(latest.State))
                {
                    completedTcs.TrySetResult(latest);
                }
            }

            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            waitCts.CancelAfter(timeout);
            BackupJobSnapshot finalSnap = await completedTcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);
            return (true, finalSnap, ModuleErrorCode.None, null);
        }
        finally
        {
            coordinator.JobChanged -= OnJobChanged;
        }
    }

    private static async Task<int> RunJobAndPrintAsync(
        BackupJobRequest req,
        UserExecutionSession session,
        IBackupJobCoordinator jobCoordinator,
        bool json,
        Func<ModuleErrorCode, string, bool, int> writeModuleFailure)
    {
        (bool started, BackupJobSnapshot? finalSnap, ModuleErrorCode errCode, string? errMsg) =
            await RunJobAndWaitAsync(jobCoordinator, req, session, TimeSpan.FromHours(12), CancellationToken.None).ConfigureAwait(false);

        if (!started || finalSnap is null)
        {
            return writeModuleFailure(errCode == ModuleErrorCode.None ? ModuleErrorCode.CommandFailed : errCode, errMsg ?? "Failed to run backup job.", json);
        }

        if (json)
        {
            CliJson.Write(finalSnap);
        }
        else
        {
            Console.WriteLine($"Job={finalSnap.JobId} | Kind={finalSnap.Kind} | State={finalSnap.State} | Progress={finalSnap.ProgressPercent}% | SkippedNoChanges={finalSnap.SkippedNoChanges} | Message={finalSnap.StatusMessage}");
            if (finalSnap.ResultItem is { } item)
            {
                Console.WriteLine($"  ResultItem: {item.BackupId} | {item.ArtifactPath} | {item.SizeBytes}B");
            }
            if (!string.IsNullOrWhiteSpace(finalSnap.ErrorMessage))
            {
                Console.Error.WriteLine($"Error: {finalSnap.ErrorMessage}");
            }
        }

        return finalSnap.State == BackupJobState.Succeeded ? 0 : 1;
    }

    private static bool IsTerminalState(BackupJobState state) =>
        state is BackupJobState.Succeeded or BackupJobState.Failed or BackupJobState.Cancelled;

    private static bool TryParseCompression(
        string? raw,
        BackupCompressionKind defaultValue,
        out BackupCompressionKind compression)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            compression = defaultValue;
            return true;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "zstd":
                compression = BackupCompressionKind.Zstd;
                return true;
            case "gzip":
            case "gz":
                compression = BackupCompressionKind.Gzip;
                return true;
            case "none":
                compression = BackupCompressionKind.None;
                return true;
            default:
                compression = defaultValue;
                return false;
        }
    }

    private static bool TryParseFrequency(string? raw, out BackupScheduleFrequency frequency)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            frequency = BackupScheduleFrequency.Weekly;
            return true;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "daily":
                frequency = BackupScheduleFrequency.Daily;
                return true;
            case "weekly":
                frequency = BackupScheduleFrequency.Weekly;
                return true;
            case "monthly":
                frequency = BackupScheduleFrequency.Monthly;
                return true;
            case "custom":
            case "customoncalendar":
                frequency = BackupScheduleFrequency.CustomOnCalendar;
                return true;
            default:
                frequency = BackupScheduleFrequency.Weekly;
                return false;
        }
    }

    private static bool TryParseDaysOfWeek(string raw, out IReadOnlyList<DayOfWeek> days)
    {
        var list = new List<DayOfWeek>();
        foreach (string token in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            DayOfWeek? day = token.ToLowerInvariant() switch
            {
                "mon" or "monday" => DayOfWeek.Monday,
                "tue" or "tuesday" => DayOfWeek.Tuesday,
                "wed" or "wednesday" => DayOfWeek.Wednesday,
                "thu" or "thursday" => DayOfWeek.Thursday,
                "fri" or "friday" => DayOfWeek.Friday,
                "sat" or "saturday" => DayOfWeek.Saturday,
                "sun" or "sunday" => DayOfWeek.Sunday,
                _ => null
            };

            if (!day.HasValue)
            {
                days = Array.Empty<DayOfWeek>();
                return false;
            }

            list.Add(day.Value);
        }

        if (list.Count == 0)
        {
            days = Array.Empty<DayOfWeek>();
            return false;
        }

        days = list;
        return true;
    }

    private static bool TryNext(string[] args, ref int index, out string value)
    {
        if (index + 1 >= args.Length)
        {
            value = string.Empty;
            return false;
        }

        index++;
        value = args[index];
        return true;
    }
}
