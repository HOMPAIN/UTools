using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups;
using UTools.Modules.Backups.Internal;
using UTools.Modules.Common;

namespace UTools.Cli;

internal sealed class SelfTestBackupsRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IBackupManagementService _backupService;
    private readonly IBackupJobCoordinator _jobCoordinator;

    public SelfTestBackupsRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IBackupManagementService backupService,
        IBackupJobCoordinator jobCoordinator)
    {
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _backupService = backupService;
        _jobCoordinator = jobCoordinator;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();
        BackupCapabilitiesDto? cachedCaps = null;
        SystemDiskTargetInfoDto? cachedSystemDisk = null;

        bool isPrivileged = session.Capabilities is { IsRoot: true } or { CanSudo: true } ||
                            (session.Mode == ExecutionContextMode.CurrentProcess &&
                             string.Equals(session.Username, "root", StringComparison.Ordinal));

        // Case 1: Capabilities
        results.Add(await RunCaseAsync(1, "Capabilities (rsync, tar, zstd, gzip, dd, systemctl, mkfifo, find, sha256sum)", async () =>
        {
            ModuleResult<BackupCapabilitiesDto> res = await _backupService
                .GetCapabilitiesAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetCapabilitiesAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            BackupCapabilitiesDto c = res.Value;
            cachedCaps = c;

            var missing = new List<string>();
            if (!c.HasRsync) missing.Add("rsync");
            if (!c.HasTar) missing.Add("tar");
            if (!c.HasZstd) missing.Add("zstd");
            if (!c.HasGzip) missing.Add("gzip");
            if (!c.HasDd) missing.Add("dd");
            if (!c.HasSystemctl) missing.Add("systemctl");
            if (!c.HasMkfifo) missing.Add("mkfifo");
            if (!c.HasFind) missing.Add("find");
            if (!c.HasSha256Sum) missing.Add("sha256sum");

            if (missing.Count > 0)
            {
                return (false, $"Missing required backup tools: {string.Join(", ", missing)}.");
            }

            return (true, $"All required tools present (sfdisk={c.HasSfdisk}, systemd-analyze={c.HasSystemdAnalyze}, flock={c.HasFlock}).");
        }).ConfigureAwait(false));

        // Case 2: SystemDiskDetection
        results.Add(await RunCaseAsync(2, "SystemDiskDetection (root mount & physical disk)", async () =>
        {
            ModuleResult<BackupWorkspaceSnapshotDto> res = await _backupService
                .GetWorkspaceSnapshotAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetWorkspaceSnapshotAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            cachedSystemDisk = res.Value.SystemDisk;

            if (OperatingSystem.IsLinux())
            {
                if (cachedSystemDisk is null)
                {
                    return (false, "SystemDisk is null on Linux.");
                }

                if (string.IsNullOrWhiteSpace(cachedSystemDisk.RootMountSource) ||
                    string.IsNullOrWhiteSpace(cachedSystemDisk.PhysicalDiskPath) ||
                    cachedSystemDisk.PhysicalDiskSizeBytes <= 0 ||
                    cachedSystemDisk.RootTotalBytes <= 0)
                {
                    return (false, $"Incomplete SystemDisk info: {cachedSystemDisk}");
                }

                return (true, $"Root={cachedSystemDisk.RootMountSource} ({cachedSystemDisk.RootFilesystem}), Disk={cachedSystemDisk.PhysicalDiskPath} ({cachedSystemDisk.PhysicalDiskSizeBytes}B, RootTotal={cachedSystemDisk.RootTotalBytes}B).");
            }

            return (true, $"Non-Linux host; workspace snapshot succeeded (SystemDisk={cachedSystemDisk is not null}).");
        }).ConfigureAwait(false));

        // Case 3: ValidatorsAndExcludes
        results.Add(await RunCaseAsync(3, "ValidatorsAndExcludes (traversal, virtual paths, nesting, IDs, sys excludes)", () =>
        {
            if (BackupValidators.NormalizeAndValidateAbsolutePath("/tmp/../etc", "p", out _, out _))
            {
                return Task.FromResult((false, "Expected '..' traversal to be rejected."));
            }

            if (BackupValidators.NormalizeAndValidateAbsolutePath("/tmp/a\nb", "p", out _, out _) ||
                BackupValidators.NormalizeAndValidateAbsolutePath("/tmp/a\0b", "p", out _, out _))
            {
                return Task.FromResult((false, "Expected newline/NUL characters in path to be rejected."));
            }

            if (!BackupValidators.IsVirtualSystemPath("/proc") ||
                !BackupValidators.IsVirtualSystemPath("/proc/1") ||
                !BackupValidators.IsVirtualSystemPath("/sys/class") ||
                BackupValidators.IsVirtualSystemPath("/var/backups"))
            {
                return Task.FromResult((false, "IsVirtualSystemPath checks failed."));
            }

            if (!BackupValidators.IsSameOrNestedPath("/data/app/backups", "/data/app") ||
                !BackupValidators.IsSameOrNestedPath("/data/app", "/data/app") ||
                BackupValidators.IsSameOrNestedPath("/data/app2", "/data/app"))
            {
                return Task.FromResult((false, "IsSameOrNestedPath nesting checks failed."));
            }

            if (BackupValidators.ValidateId("../bad", "id") ||
                BackupValidators.ValidateId("ab", "id") ||
                BackupValidators.ValidateId("_bad", "id") ||
                !BackupValidators.ValidateId("bkp_20260101_abcd", "id"))
            {
                return Task.FromResult((false, "ValidateId checks failed."));
            }

            string genRsyncId = BackupValidators.GenerateBackupId(BackupKind.FolderRsync, "/srv/data/myfolder", null);
            string genDocsId = BackupValidators.GenerateBackupId(BackupKind.FolderArchive, "/home/u/Документы", null);
            string genRootfsId = BackupValidators.GenerateBackupId(BackupKind.SystemSnapshot, "/", null);
            string genDiskId = BackupValidators.GenerateBackupId(BackupKind.SystemDiskImage, "/", "/dev/mmcblk0");

            if (!genRsyncId.StartsWith("bkp_myfolder_", StringComparison.Ordinal) ||
                !genDocsId.StartsWith("bkp_dokumenty_", StringComparison.Ordinal) ||
                !genRootfsId.StartsWith("bkp_rootfs_", StringComparison.Ordinal) ||
                !genDiskId.StartsWith("bkp_mmcblk0_", StringComparison.Ordinal))
            {
                return Task.FromResult((false, $"GenerateBackupId prefix mismatch: rsync='{genRsyncId}', docs='{genDocsId}', rootfs='{genRootfsId}', disk='{genDiskId}'."));
            }

            if (!BackupValidators.ValidateId(genRsyncId, "id") ||
                !BackupValidators.ValidateId(genDocsId, "id") ||
                !BackupValidators.ValidateId(genRootfsId, "id") ||
                !BackupValidators.ValidateId(genDiskId, "id"))
            {
                return Task.FromResult((false, "ValidateId rejected one or more generated backup IDs."));
            }

            if (BackupValidators.ValidateScheduleId(new string('a', 49), "scheduleId", out _, out _) ||
                !BackupValidators.ValidateScheduleId(new string('a', 48), "scheduleId", out _, out _))
            {
                return Task.FromResult((false, "ValidateScheduleId length boundary (>48) check failed."));
            }

            IReadOnlyList<string> sysExcl = BackupValidators.BuildSystemExcludes(
                "/mnt/backup-drive",
                ["/srv/extra-backups"],
                _backupService.StoragePaths);

            if (!sysExcl.Contains("/mnt/backup-drive/**") ||
                !sysExcl.Contains("/srv/extra-backups/**") ||
                !sysExcl.Contains("/proc/*") ||
                !sysExcl.Contains("/dev/*"))
            {
                return Task.FromResult((false, "BuildSystemExcludes missing expected target or virtual system excludes."));
            }

            if (BackupValidators.ValidateExcludePatterns(["*.log", "bad'pat"], out _, out _) ||
                !BackupValidators.ValidateExcludePatterns(["*.log", "node_modules/**"], out IReadOnlyList<string> cleaned, out _) ||
                cleaned.Count != 2)
            {
                return Task.FromResult((false, "ValidateExcludePatterns checks failed."));
            }

            return Task.FromResult((true, $"All validator assertions passed; BuildSystemExcludes generated {sysExcl.Count} patterns including target dir."));
        }).ConfigureAwait(false));

        // Case 4: CalendarCodec
        results.Add(await RunCaseAsync(4, "CalendarCodec (Daily, Weekly, Monthly, invalid CustomOnCalendar & systemd-analyze)", async () =>
        {
            if (!BackupCalendarCodec.BuildOnCalendar(BackupScheduleFrequency.Daily, "03:15", null, null, null, out string daily, out string? err) ||
                daily != "*-*-* 03:15:00")
            {
                return (false, $"Daily calendar mismatch: '{daily}', err={err}");
            }

            if (!BackupCalendarCodec.BuildOnCalendar(BackupScheduleFrequency.Weekly, "04:30", [DayOfWeek.Thursday, DayOfWeek.Monday], null, null, out string weekly, out err) ||
                weekly != "Mon,Thu *-*-* 04:30:00")
            {
                return (false, $"Weekly calendar mismatch: '{weekly}', err={err}");
            }

            if (!BackupCalendarCodec.BuildOnCalendar(BackupScheduleFrequency.Monthly, "02:00", null, 15, null, out string monthly, out err) ||
                monthly != "*-*-15 02:00:00")
            {
                return (false, $"Monthly calendar mismatch: '{monthly}', err={err}");
            }

            if (BackupCalendarCodec.BuildOnCalendar(BackupScheduleFrequency.CustomOnCalendar, "03:00", null, null, "*-*-* 03:00;rm -rf /", out _, out _) ||
                BackupCalendarCodec.BuildOnCalendar(BackupScheduleFrequency.CustomOnCalendar, "03:00", null, null, "   ", out _, out _))
            {
                return (false, "Expected invalid CustomOnCalendar expressions to be rejected.");
            }

            string analyzeInfo = "systemd-analyze skipped";
            if (OperatingSystem.IsLinux())
            {
                string? saBin = await BackupSystemTools.ResolveToolAsync(_commandRunner, "systemd-analyze", session, ct).ConfigureAwait(false);
                if (saBin is not null)
                {
                    CommandResult saRes = await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = saBin,
                            Arguments = ["calendar", "--", weekly],
                            PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                            ForceEnglishLocale = true,
                            Timeout = TimeSpan.FromSeconds(5)
                        },
                        session,
                        ct).ConfigureAwait(false);

                    if (!saRes.IsSuccess)
                    {
                        return (false, $"systemd-analyze calendar -- '{weekly}' failed: {saRes.StdErr}");
                    }

                    analyzeInfo = "systemd-analyze verified";
                }
            }

            return (true, $"Daily='{daily}', Weekly='{weekly}', Monthly='{monthly}', {analyzeInfo}.");
        }).ConfigureAwait(false));

        // Case 5: ShellScriptBuilder
        results.Add(await RunCaseAsync(5, "ShellScriptBuilder (FolderRsync, FolderArchive & SystemDiskImage POSIX /bin/sh -n check)", async () =>
        {
            var rsyncSched = new BackupScheduleDto(
                ScheduleId: "selftest_sh_rsync",
                Title: "Backup 'App' (Prod & Test)",
                Enabled: true,
                Kind: BackupKind.FolderRsync,
                SourcePath: "/var/data/app",
                TargetDirectory: "/mnt/backups",
                Compression: BackupCompressionKind.None,
                ExcludePatterns: ["*.log", "cache/*"],
                SkipIfUnchanged: true,
                Frequency: BackupScheduleFrequency.Daily,
                TimeOfDay: "03:00",
                DaysOfWeek: Array.Empty<DayOfWeek>(),
                DayOfMonth: null,
                CustomCalendarSpec: null,
                ResolvedOnCalendar: "*-*-* 03:00:00",
                NextRunAtUtc: null,
                LastRunAtUtc: null,
                LastOutcome: BackupRunOutcome.NeverRun,
                LastMessage: null,
                LastCreatedBackupId: null,
                IsTimerActive: false);

            BackupScheduleDto archiveSched = rsyncSched with
            {
                ScheduleId = "selftest_sh_archive",
                Title = "Archive 'Docs' (Weekly #1)",
                Kind = BackupKind.FolderArchive,
                Compression = BackupCompressionKind.Zstd
            };

            BackupScheduleDto diskImageSched = rsyncSched with
            {
                ScheduleId = "selftest_sh_diskimg",
                Title = "Disk Image 'mmcblk0'",
                Kind = BackupKind.SystemDiskImage,
                SourcePath = "/",
                SourceDiskDevice = "/dev/mmcblk0",
                Compression = BackupCompressionKind.Zstd,
                ExcludePatterns = Array.Empty<string>(),
                SkipIfUnchanged = false
            };

            string rsyncScript = BackupShellScriptBuilder.BuildRunnerScript(rsyncSched, _backupService.StoragePaths);
            string archiveScript = BackupShellScriptBuilder.BuildRunnerScript(archiveSched, _backupService.StoragePaths);
            string diskImageScript = BackupShellScriptBuilder.BuildRunnerScript(diskImageSched, _backupService.StoragePaths);

            if (!rsyncScript.Contains("--exclude='*.log'", StringComparison.Ordinal) ||
                !archiveScript.Contains("--exclude='*.log'", StringComparison.Ordinal))
            {
                return (false, "Generated runner scripts missing expected --exclude='*.log' argument.");
            }

            if (!rsyncScript.Contains("BACKUP_PREFIX='bkp_", StringComparison.Ordinal) ||
                !archiveScript.Contains("BACKUP_PREFIX='bkp_", StringComparison.Ordinal) ||
                !diskImageScript.Contains("BACKUP_PREFIX='bkp_", StringComparison.Ordinal))
            {
                return (false, "Generated runner scripts missing expected BACKUP_PREFIX='bkp_ assignment.");
            }

            if (OperatingSystem.IsLinux())
            {
                foreach ((string label, string content) in new[]
                {
                    ("FolderRsync", rsyncScript),
                    ("FolderArchive", archiveScript),
                    ("SystemDiskImage", diskImageScript)
                })
                {
                    string fileName = $"backups-shcheck-{Guid.NewGuid():N}.sh";
                    string scriptPath = $"/tmp/utools-debug/{fileName}";
                    try
                    {
                        try
                        {
                            Directory.CreateDirectory("/tmp/utools-debug");
                            await File.WriteAllTextAsync(scriptPath, content, ct).ConfigureAwait(false);
                        }
                        catch (UnauthorizedAccessException)
                        {
                            scriptPath = Path.Combine(Path.GetTempPath(), fileName);
                            await File.WriteAllTextAsync(scriptPath, content, ct).ConfigureAwait(false);
                        }

                        CommandResult checkRes = await _commandRunner.ExecuteAsync(
                            new CommandRequest
                            {
                                Executable = "/bin/sh",
                                Arguments = ["-n", scriptPath],
                                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                                ForceEnglishLocale = true,
                                Timeout = TimeSpan.FromSeconds(5)
                            },
                            session,
                            ct).ConfigureAwait(false);

                        if (!checkRes.IsSuccess)
                        {
                            return (false, $"/bin/sh -n failed for {label}: {checkRes.StdErr}");
                        }
                    }
                    finally
                    {
                        try
                        {
                            if (File.Exists(scriptPath))
                            {
                                File.Delete(scriptPath);
                            }
                        }
                        catch
                        {
                            // Best-effort cleanup.
                        }
                    }
                }
            }

            return (true, $"Generated and syntax-checked FolderRsync ({rsyncScript.Length} chars), FolderArchive ({archiveScript.Length} chars), and SystemDiskImage ({diskImageScript.Length} chars) scripts.");
        }).ConfigureAwait(false));

        // Case 6: WorkspaceSnapshotReadOnly
        results.Add(await RunCaseAsync(6, "WorkspaceSnapshotReadOnly (current user read)", async () =>
        {
            ModuleResult<BackupWorkspaceSnapshotDto> res = await _backupService
                .GetWorkspaceSnapshotAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetWorkspaceSnapshotAsync failed for '{session.Username}': {res.ErrorCode} {res.ErrorMessage}");
            }

            return (true, $"User='{session.Username}', Items={res.Value.Items.Count}, Schedules={res.Value.Schedules.Count}.");
        }).ConfigureAwait(false));

        // Case 7: CoordinatorDryRun
        results.Add(await RunCaseAsync(7, "CoordinatorDryRun (DryRunSimulation, JobChanged & DismissJob)", async () =>
        {
            var req = new BackupJobRequest(
                Kind: BackupJobKind.DryRunSimulation,
                Title: "SelfTest DryRun");

            (bool started, BackupJobSnapshot? finalSnap, ModuleErrorCode errCode, string? errMsg) =
                await BackupsCliCommands.RunJobAndWaitAsync(_jobCoordinator, req, session, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);

            if (!started || finalSnap is null || finalSnap.State != BackupJobState.Succeeded)
            {
                return (false, $"DryRunSimulation failed: started={started}, state={finalSnap?.State}, err={errCode} {errMsg ?? finalSnap?.ErrorMessage}");
            }

            if (_jobCoordinator.IsJobDismissed(finalSnap.JobId))
            {
                return (false, "Expected newly finished job not to be dismissed yet.");
            }

            _jobCoordinator.DismissJob(finalSnap.JobId);
            if (!_jobCoordinator.IsJobDismissed(finalSnap.JobId))
            {
                return (false, "DismissJob did not mark job as dismissed.");
            }

            return (true, $"DryRunSimulation job {finalSnap.JobId} succeeded ({finalSnap.LogLines.Count} log lines) and DismissJob verified.");
        }).ConfigureAwait(false));

        // Case 8: NonSudoMutationGuard
        results.Add(await RunCaseAsync(8, isPrivileged
            ? "NonSudoMutationGuard (privileged mode: invalid BackupId guard)"
            : "NonSudoMutationGuard (unprivileged mutation blocked)", async () =>
        {
            if (!isPrivileged)
            {
                ModuleResult<BackupScheduleDto> schedRes = await _backupService.UpsertScheduleAsync(
                    new BackupScheduleUpsertRequest(
                        ScheduleId: "selftest_guard_unpriv",
                        Title: "Guard",
                        Enabled: false,
                        Kind: BackupKind.FolderRsync,
                        SourcePath: "/tmp/utools-backups-guard-src",
                        TargetDirectory: "/tmp/utools-backups-guard-dst",
                        Frequency: BackupScheduleFrequency.Daily),
                    session,
                    ct).ConfigureAwait(false);

                if (schedRes.Succeeded ||
                    schedRes.ErrorCode is not (ModuleErrorCode.PermissionDenied or ModuleErrorCode.AuthenticationFailed))
                {
                    return (false, $"Expected PermissionDenied/AuthenticationFailed for UpsertScheduleAsync, got Succeeded={schedRes.Succeeded}, Code={schedRes.ErrorCode}, Msg={schedRes.ErrorMessage}.");
                }

                var jobReq = new BackupJobRequest(
                    Kind: BackupJobKind.CreateFolderBackup,
                    Title: "Guard",
                    BackupKind: BackupKind.FolderRsync,
                    SourcePath: "/tmp/utools-backups-guard-src",
                    TargetDirectory: "/tmp/utools-backups-guard-dst");

                ModuleResult<BackupJobSnapshot> startRes = await _jobCoordinator
                    .StartJobAsync(jobReq, session, ct)
                    .ConfigureAwait(false);

                if (!startRes.Succeeded)
                {
                    if (startRes.ErrorCode is not (ModuleErrorCode.PermissionDenied or ModuleErrorCode.AuthenticationFailed))
                    {
                        return (false, $"Expected PermissionDenied/AuthenticationFailed for StartJobAsync, got {startRes.ErrorCode}: {startRes.ErrorMessage}");
                    }

                    return (true, $"Unprivileged '{session.Username}' cleanly rejected: UpsertSchedule={schedRes.ErrorCode}, StartJob={startRes.ErrorCode}.");
                }

                // CurrentProcess unprivileged sessions (e.g. nobody) pass CanAttemptSudoForMutation and fail in background sudo -n.
                BackupJobSnapshot? snap = await WaitForExistingJobAsync(_jobCoordinator, startRes.Value!.JobId, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                if (snap is null || snap.State != BackupJobState.Failed || snap.ResultItem is not null)
                {
                    return (false, $"Expected background CreateFolderBackup to fail under '{session.Username}', got State={snap?.State}.");
                }

                return (true, $"Unprivileged '{session.Username}' cleanly rejected: UpsertSchedule={schedRes.ErrorCode}, StartJob failed in sudo guard ({snap.ErrorMessage}).");
            }

            ModuleResult delInvalid = await _backupService.DeleteBackupItemAsync("../bad", true, session, ct).ConfigureAwait(false);
            ModuleResult<BackupDownloadMetadataDto> metaInvalid = await _backupService.GetDownloadMetadataAsync("bad/id", session, ct).ConfigureAwait(false);
            ModuleResult<BackupJobSnapshot> restoreInvalid = await _jobCoordinator.StartJobAsync(
                new BackupJobRequest(BackupJobKind.RestoreFolderBackup, BackupId: "bad id"),
                session,
                ct).ConfigureAwait(false);

            if (delInvalid.Succeeded || delInvalid.ErrorCode != ModuleErrorCode.ValidationError ||
                metaInvalid.Succeeded || metaInvalid.ErrorCode != ModuleErrorCode.ValidationError ||
                restoreInvalid.Succeeded || restoreInvalid.ErrorCode != ModuleErrorCode.ValidationError)
            {
                return (false, $"Expected ValidationError for invalid BackupIds: del={delInvalid.ErrorCode}, meta={metaInvalid.ErrorCode}, restore={restoreInvalid.ErrorCode}.");
            }

            return (true, "Invalid BackupId rejected cleanly with ValidationError across Delete/Download/Restore.");
        }).ConfigureAwait(false));

        if (isPrivileged)
        {
            string selftestRoot = $"/tmp/utools-debug/backups-selftest-{Guid.NewGuid():N}";
            try
            {
                await EnsurePrivilegedDirAsync(selftestRoot, "0777", session, ct).ConfigureAwait(false);

                // Case 9: FolderRsyncIncrementalAndRestore
                results.Add(await RunCaseAsync(9, "FolderRsyncIncrementalAndRestore (--link-dest hardlinks, restore, FIFO download)", async () =>
                {
                    return await RunCase9FolderRsyncAsync(selftestRoot, session, ct).ConfigureAwait(false);
                }).ConfigureAwait(false));

                // Case 10: FolderArchiveZstdRestoreAndDownload
                results.Add(await RunCaseAsync(10, "FolderArchiveZstdRestoreAndDownload (zstd archive, binary sha256, restore)", async () =>
                {
                    return await RunCase10FolderArchiveZstdAsync(selftestRoot, session, ct).ConfigureAwait(false);
                }).ConfigureAwait(false));

                // Case 11: SystemSnapshotAndLiveRollbackIsolated
                results.Add(await RunCaseAsync(11, "SystemSnapshotAndLiveRollbackIsolated (mini rootfs snapshot & rollback)", async () =>
                {
                    return await RunCase11SystemSnapshotAsync(selftestRoot, session, ct).ConfigureAwait(false);
                }).ConfigureAwait(false));

                // Case 12: DiskImageLoopAndSameDiskGuard
                results.Add(await RunCaseAsync(12, "DiskImageLoopAndSameDiskGuard (same-disk guard, 16MiB loop dd|zstd sha256)", async () =>
                {
                    return await RunCase12DiskImageLoopAsync(selftestRoot, cachedSystemDisk, session, ct).ConfigureAwait(false);
                }).ConfigureAwait(false));

                // Case 13: SystemdScheduleAutonomousAndZeroHddTouch
                results.Add(await RunCaseAsync(13, "SystemdScheduleAutonomousAndZeroHddTouch (timer, oneshot, zero-HDD-touch skip)", async () =>
                {
                    return await RunCase13SystemdScheduleAsync(selftestRoot, session, ct).ConfigureAwait(false);
                }).ConfigureAwait(false));
            }
            finally
            {
                await ForceRemoveDirAsync(selftestRoot, session).ConfigureAwait(false);
            }
        }

        int passed = results.Count(r => r.Passed);
        int failed = results.Count - passed;
        return new SelfTestOutput(
            AllPassed: failed == 0,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: failed,
            Cases: results);
    }

    private async Task<(bool Passed, string Details)> RunCase9FolderRsyncAsync(
        string selftestRoot,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string caseDir = $"{selftestRoot}/case9";
        string srcDir = $"{caseDir}/src";
        string targetDir = $"{caseDir}/target";
        string dlFile = $"{caseDir}/download.tar.gz";

        await EnsurePrivilegedDirAsync(srcDir, "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync(targetDir, "0777", session, ct).ConfigureAwait(false);

        var createdIds = new List<string>();
        try
        {
            const string unchangedText = "unchanged-content-12345\n";
            const string changingV1Text = "changing-v1\n";

            await WriteTextAsync($"{srcDir}/unchanged.txt", unchangedText, session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{srcDir}/changing.txt", changingV1Text, session, ct).ConfigureAwait(false);

            // Backup #1
            (bool s1, BackupJobSnapshot? snap1, ModuleErrorCode ec1, string? em1) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.CreateFolderBackup,
                    Title: "SelfTest Rsync #1",
                    BackupKind: BackupKind.FolderRsync,
                    SourcePath: srcDir,
                    TargetDirectory: targetDir,
                    SkipIfUnchanged: false),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!s1 || snap1 is null || snap1.State != BackupJobState.Succeeded || snap1.ResultItem is null)
            {
                return (false, $"CreateFolderBackup #1 failed: started={s1}, state={snap1?.State}, err={ec1} {em1 ?? snap1?.ErrorMessage}");
            }

            BackupItemDto item1 = snap1.ResultItem;
            createdIds.Add(item1.BackupId);

            // Update only changing.txt (different length & content)
            await WriteTextAsync($"{srcDir}/changing.txt", "changing-v2-updated-longer-payload\n", session, ct).ConfigureAwait(false);

            // Backup #2
            (bool s2, BackupJobSnapshot? snap2, ModuleErrorCode ec2, string? em2) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.CreateFolderBackup,
                    Title: "SelfTest Rsync #2",
                    BackupKind: BackupKind.FolderRsync,
                    SourcePath: srcDir,
                    TargetDirectory: targetDir,
                    SkipIfUnchanged: false),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!s2 || snap2 is null || snap2.State != BackupJobState.Succeeded || snap2.ResultItem is null)
            {
                return (false, $"CreateFolderBackup #2 failed: started={s2}, state={snap2?.State}, err={ec2} {em2 ?? snap2?.ErrorMessage}");
            }

            BackupItemDto item2 = snap2.ResultItem;
            createdIds.Add(item2.BackupId);

            long? inode1 = await GetInodeAsync($"{item1.ArtifactPath}/unchanged.txt", session, ct).ConfigureAwait(false);
            long? inode2 = await GetInodeAsync($"{item2.ArtifactPath}/unchanged.txt", session, ct).ConfigureAwait(false);
            if (!inode1.HasValue || !inode2.HasValue || inode1.Value != inode2.Value)
            {
                return (false, $"Expected equal hardlink inodes for unchanged.txt across backup #1 ({inode1}) and #2 ({inode2}).");
            }

            // Corrupt source directory
            await WriteTextAsync($"{srcDir}/unchanged.txt", "CORRUPTED\n", session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{srcDir}/changing.txt", "CORRUPTED\n", session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{srcDir}/extra_bad.txt", "EXTRA\n", session, ct).ConfigureAwait(false);

            // Restore backup #1 with DeleteExtraneousFiles = true
            (bool sr, BackupJobSnapshot? snapRestore, ModuleErrorCode ecr, string? emr) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.RestoreFolderBackup,
                    BackupId: item1.BackupId,
                    RestoreTargetDirectory: srcDir,
                    DeleteExtraneousFiles: true),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!sr || snapRestore is null || snapRestore.State != BackupJobState.Succeeded)
            {
                return (false, $"RestoreFolderBackup failed: started={sr}, state={snapRestore?.State}, err={ecr} {emr ?? snapRestore?.ErrorMessage}");
            }

            string? restoredUnchanged = await _fileAccessor.ReadTextFileAsync($"{srcDir}/unchanged.txt", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            string? restoredChanging = await _fileAccessor.ReadTextFileAsync($"{srcDir}/changing.txt", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            LinuxPathMetadata extraMeta = await _fileAccessor.GetPathMetadataAsync($"{srcDir}/extra_bad.txt", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);

            if (restoredUnchanged != unchangedText || restoredChanging != changingV1Text || extraMeta.Exists)
            {
                return (false, $"Restore verification failed: unchangedMatch={restoredUnchanged == unchangedText}, changingMatch={restoredChanging == changingV1Text}, extraExists={extraMeta.Exists}.");
            }

            // Stream FIFO .tar.gz download
            await using (var fs = new FileStream(dlFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536, useAsync: true))
            {
                ModuleResult dlRes = await _backupService.StreamBackupDownloadAsync(item1.BackupId, fs, session, ct).ConfigureAwait(false);
                if (!dlRes.Succeeded)
                {
                    return (false, $"StreamBackupDownloadAsync failed: {dlRes.ErrorCode} {dlRes.ErrorMessage}");
                }
            }

            CommandResult tarList = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "tar",
                    Arguments = ["-tzf", dlFile],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);

            if (!tarList.IsSuccess || !tarList.StdOut.Contains("unchanged.txt", StringComparison.Ordinal))
            {
                return (false, $"tar -tzf verification failed: success={tarList.IsSuccess}, err={tarList.StdErr}");
            }

            // Clean up via DeleteBackupItemAsync
            foreach (string id in createdIds.ToArray())
            {
                ModuleResult delRes = await _backupService.DeleteBackupItemAsync(id, deleteFilesFromDisk: true, session, ct).ConfigureAwait(false);
                if (!delRes.Succeeded)
                {
                    return (false, $"DeleteBackupItemAsync('{id}') failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
                }
                createdIds.Remove(id);
            }

            return (true, $"Hardlink inode={inode1.Value} verified across #1/#2, restore + --delete verified, FIFO .tar.gz stream verified.");
        }
        finally
        {
            foreach (string id in createdIds)
            {
                try
                {
                    await _backupService.DeleteBackupItemAsync(id, deleteFilesFromDisk: true, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private async Task<(bool Passed, string Details)> RunCase10FolderArchiveZstdAsync(
        string selftestRoot,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string caseDir = $"{selftestRoot}/case10";
        string srcDir = $"{caseDir}/src";
        string subDir = $"{srcDir}/sub";
        string targetDir = $"{caseDir}/target";
        string restoreDir = $"{caseDir}/restore";
        string dlFile = $"{caseDir}/downloaded.tar.zst";

        await EnsurePrivilegedDirAsync(subDir, "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync(targetDir, "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync(restoreDir, "0777", session, ct).ConfigureAwait(false);

        string? createdId = null;
        try
        {
            const string alphaText = "alpha-zstd-payload\n";
            const string betaText = "beta-nested-payload\n";

            await WriteTextAsync($"{srcDir}/alpha.txt", alphaText, session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{subDir}/beta.txt", betaText, session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{srcDir}/ignored.log", "should-be-excluded\n", session, ct).ConfigureAwait(false);

            (bool started, BackupJobSnapshot? snap, ModuleErrorCode ec, string? em) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.CreateFolderBackup,
                    Title: "SelfTest Archive Zstd",
                    BackupKind: BackupKind.FolderArchive,
                    SourcePath: srcDir,
                    TargetDirectory: targetDir,
                    Compression: BackupCompressionKind.Zstd,
                    ExcludePatterns: ["*.log"],
                    SkipIfUnchanged: false),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!started || snap is null || snap.State != BackupJobState.Succeeded || snap.ResultItem is null)
            {
                return (false, $"CreateFolderBackup(FolderArchive, Zstd) failed: started={started}, state={snap?.State}, err={ec} {em ?? snap?.ErrorMessage}");
            }

            BackupItemDto item = snap.ResultItem;
            createdId = item.BackupId;

            await using (var fs = new FileStream(dlFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536, useAsync: true))
            {
                ModuleResult dlRes = await _backupService.StreamBackupDownloadAsync(item.BackupId, fs, session, ct).ConfigureAwait(false);
                if (!dlRes.Succeeded)
                {
                    return (false, $"StreamBackupDownloadAsync failed: {dlRes.ErrorCode} {dlRes.ErrorMessage}");
                }
            }

            string? artifactHash = await ComputeFileSha256Async(item.ArtifactPath, CommandPrivilegeMode.RequireSudo, session, ct).ConfigureAwait(false);
            string? downloadHash = await ComputeFileSha256Async(dlFile, CommandPrivilegeMode.CurrentProcess, session, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(artifactHash) || artifactHash != downloadHash)
            {
                return (false, $"Downloaded archive sha256 '{downloadHash}' != artifact sha256 '{artifactHash}'.");
            }

            (bool sr, BackupJobSnapshot? snapRestore, ModuleErrorCode ecr, string? emr) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.RestoreFolderBackup,
                    BackupId: item.BackupId,
                    RestoreTargetDirectory: restoreDir,
                    DeleteExtraneousFiles: false),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!sr || snapRestore is null || snapRestore.State != BackupJobState.Succeeded)
            {
                return (false, $"RestoreFolderBackup(Zstd) failed: started={sr}, state={snapRestore?.State}, err={ecr} {emr ?? snapRestore?.ErrorMessage}");
            }

            string? rAlpha = await _fileAccessor.ReadTextFileAsync($"{restoreDir}/alpha.txt", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            string? rBeta = await _fileAccessor.ReadTextFileAsync($"{restoreDir}/sub/beta.txt", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            LinuxPathMetadata ignoredMeta = await _fileAccessor.GetPathMetadataAsync($"{restoreDir}/ignored.log", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);

            if (rAlpha != alphaText || rBeta != betaText || ignoredMeta.Exists)
            {
                return (false, $"Zstd restore content mismatch: alpha={rAlpha == alphaText}, beta={rBeta == betaText}, ignoredExists={ignoredMeta.Exists}.");
            }

            ModuleResult delRes = await _backupService.DeleteBackupItemAsync(item.BackupId, deleteFilesFromDisk: true, session, ct).ConfigureAwait(false);
            if (!delRes.Succeeded)
            {
                return (false, $"DeleteBackupItemAsync failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
            }
            createdId = null;

            return (true, $"Zstd archive created ({item.SizeBytes}B), FIFO download sha256={downloadHash[..12]}..., restore & exclude verified.");
        }
        finally
        {
            if (createdId is not null)
            {
                try
                {
                    await _backupService.DeleteBackupItemAsync(createdId, deleteFilesFromDisk: true, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private async Task<(bool Passed, string Details)> RunCase11SystemSnapshotAsync(
        string selftestRoot,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string caseDir = $"{selftestRoot}/case11";
        string miniRoot = $"{caseDir}/miniroot";
        string snapTarget = $"{caseDir}/snap-target";

        await EnsurePrivilegedDirAsync($"{miniRoot}/etc", "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync($"{miniRoot}/usr/bin", "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync($"{miniRoot}/proc", "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync($"{miniRoot}/tmp", "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync(snapTarget, "0777", session, ct).ConfigureAwait(false);

        string? createdId = null;
        try
        {
            const string goodConf = "mode=production\nport=8080\n";
            const string toolScript = "#!/bin/sh\necho ok\n";
            const string procDummy = "virtual-proc-untouched\n";

            await WriteTextAsync($"{miniRoot}/etc/app.conf", goodConf, session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{miniRoot}/usr/bin/tool", toolScript, session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{miniRoot}/proc/dummy", procDummy, session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{miniRoot}/tmp/ephemeral", "temp-only\n", session, ct).ConfigureAwait(false);

            (bool started, BackupJobSnapshot? snap, ModuleErrorCode ec, string? em) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.CreateSystemSnapshot,
                    Title: "SelfTest MiniRoot Snapshot",
                    BackupKind: BackupKind.SystemSnapshot,
                    SourcePath: miniRoot,
                    TargetDirectory: snapTarget),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!started || snap is null || snap.State != BackupJobState.Succeeded || snap.ResultItem is null)
            {
                return (false, $"CreateSystemSnapshot failed: started={started}, state={snap?.State}, err={ec} {em ?? snap?.ErrorMessage}");
            }

            BackupItemDto item = snap.ResultItem;
            createdId = item.BackupId;

            // Verify virtual /proc and /tmp were excluded from the snapshot
            LinuxPathMetadata snapProcMeta = await _fileAccessor.GetPathMetadataAsync($"{item.ArtifactPath}/proc/dummy", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            if (snapProcMeta.Exists)
            {
                return (false, "Expected /proc/dummy to be excluded from SystemSnapshot artifact.");
            }

            // Mutate miniRoot
            await WriteTextAsync($"{miniRoot}/etc/app.conf", "mode=broken\n", session, ct).ConfigureAwait(false);
            await WriteTextAsync($"{miniRoot}/usr/bin/bad_file", "bad\n", session, ct).ConfigureAwait(false);

            // Rollback miniRoot
            (bool sr, BackupJobSnapshot? snapRestore, ModuleErrorCode ecr, string? emr) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.RestoreSystemSnapshot,
                    BackupId: item.BackupId,
                    RestoreTargetDirectory: miniRoot,
                    RebootAfterRestore: false),
                session,
                TimeSpan.FromMinutes(2),
                ct).ConfigureAwait(false);

            if (!sr || snapRestore is null || snapRestore.State != BackupJobState.Succeeded)
            {
                return (false, $"RestoreSystemSnapshot failed: started={sr}, state={snapRestore?.State}, err={ecr} {emr ?? snapRestore?.ErrorMessage}");
            }

            string? restoredConf = await _fileAccessor.ReadTextFileAsync($"{miniRoot}/etc/app.conf", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            string? restoredTool = await _fileAccessor.ReadTextFileAsync($"{miniRoot}/usr/bin/tool", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            LinuxPathMetadata badFileMeta = await _fileAccessor.GetPathMetadataAsync($"{miniRoot}/usr/bin/bad_file", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            string? procContent = await _fileAccessor.ReadTextFileAsync($"{miniRoot}/proc/dummy", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);

            if (restoredConf != goodConf || restoredTool != toolScript || badFileMeta.Exists || procContent != procDummy)
            {
                return (false, $"Rollback mismatch: conf={restoredConf == goodConf}, tool={restoredTool == toolScript}, badExists={badFileMeta.Exists}, procUntouched={procContent == procDummy}.");
            }

            ModuleResult delRes = await _backupService.DeleteBackupItemAsync(item.BackupId, deleteFilesFromDisk: true, session, ct).ConfigureAwait(false);
            if (!delRes.Succeeded)
            {
                return (false, $"DeleteBackupItemAsync failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
            }
            createdId = null;

            return (true, $"Mini-rootfs snapshot {item.BackupId} rolled back etc/app.conf, deleted bad_file, and preserved proc/dummy.");
        }
        finally
        {
            if (createdId is not null)
            {
                try
                {
                    await _backupService.DeleteBackupItemAsync(createdId, deleteFilesFromDisk: true, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private async Task<(bool Passed, string Details)> RunCase12DiskImageLoopAsync(
        string selftestRoot,
        SystemDiskTargetInfoDto? systemDisk,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (systemDisk is null || string.IsNullOrWhiteSpace(systemDisk.PhysicalDiskPath))
        {
            return (false, "SystemDisk.PhysicalDiskPath is unavailable for same-disk guard check.");
        }

        // 1. Verify same-disk protection rejects targeting '/' (and paths residing on SystemDisk)
        ModuleResult<BackupJobSnapshot> rootRejected = await _jobCoordinator.StartJobAsync(
            new BackupJobRequest(
                Kind: BackupJobKind.CreateSystemDiskImage,
                SourceDiskDevice: systemDisk.PhysicalDiskPath,
                TargetDirectory: "/"),
            session,
            ct).ConfigureAwait(false);

        ModuleResult<BackupJobSnapshot> sameDiskRejected = await _jobCoordinator.StartJobAsync(
            new BackupJobRequest(
                Kind: BackupJobKind.CreateSystemDiskImage,
                SourceDiskDevice: systemDisk.PhysicalDiskPath,
                TargetDirectory: "/utools-samedisk-guard-check"),
            session,
            ct).ConfigureAwait(false);

        if (rootRejected.Succeeded || sameDiskRejected.Succeeded ||
            sameDiskRejected.ErrorCode != ModuleErrorCode.DependencyConflict)
        {
            return (false, $"Expected same-disk rejection: root={rootRejected.Succeeded}/{rootRejected.ErrorCode}, sameDisk={sameDiskRejected.Succeeded}/{sameDiskRejected.ErrorCode}.");
        }

        string caseDir = $"{selftestRoot}/case12";
        string rawFile = $"{caseDir}/loop16m.raw";
        string imgTarget = $"{caseDir}/img-target";

        await EnsurePrivilegedDirAsync(caseDir, "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync(imgTarget, "0777", session, ct).ConfigureAwait(false);

        string? loopDev = null;
        string? createdId = null;

        try
        {
            // 2. Create 16 MiB raw file
            CommandResult ddRaw = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "dd",
                    Arguments = ["if=/dev/urandom", $"of={rawFile}", "bs=1M", "count=16"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromMinutes(2)
                },
                session,
                ct).ConfigureAwait(false);

            if (!ddRaw.IsSuccess)
            {
                return (false, $"Failed to create 16 MiB raw file: {ddRaw.StdErr}");
            }

            string? expectedHash = await ComputeFileSha256Async(rawFile, CommandPrivilegeMode.RequireSudo, session, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(expectedHash))
            {
                return (false, "Failed to compute sha256sum of raw 16 MiB file.");
            }

            // 3. Attach loop device
            CommandResult losetupRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "losetup",
                    Arguments = ["-f", "--show", rawFile],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);

            if (!losetupRes.IsSuccess || !losetupRes.StdOut.Trim().StartsWith("/dev/loop", StringComparison.Ordinal))
            {
                return (false, $"losetup -f --show failed: {losetupRes.StdErr}");
            }

            loopDev = losetupRes.StdOut.Trim();

            // 4. CreateSystemDiskImage on loopDev with Zstd
            (bool started, BackupJobSnapshot? snap, ModuleErrorCode ec, string? em) = await BackupsCliCommands.RunJobAndWaitAsync(
                _jobCoordinator,
                new BackupJobRequest(
                    Kind: BackupJobKind.CreateSystemDiskImage,
                    Title: "SelfTest Loop Image",
                    BackupKind: BackupKind.SystemDiskImage,
                    SourceDiskDevice: loopDev,
                    TargetDirectory: imgTarget,
                    Compression: BackupCompressionKind.Zstd),
                session,
                TimeSpan.FromMinutes(5),
                ct).ConfigureAwait(false);

            if (!started || snap is null || snap.State != BackupJobState.Succeeded || snap.ResultItem is null)
            {
                return (false, $"CreateSystemDiskImage('{loopDev}') failed: started={started}, state={snap?.State}, err={ec} {em ?? snap?.ErrorMessage}");
            }

            BackupItemDto item = snap.ResultItem;
            createdId = item.BackupId;

            // 5. Verify zstd -dc <artifact> | sha256sum == expectedHash
            CommandResult verifyRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "/bin/sh",
                    Arguments = ["-c", "zstd -dc -- \"$1\" | sha256sum | awk '{print $1}'", "sh", item.ArtifactPath],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromMinutes(2)
                },
                session,
                ct).ConfigureAwait(false);

            string actualHash = verifyRes.StdOut.Trim();
            if (!verifyRes.IsSuccess || actualHash != expectedHash)
            {
                return (false, $"zstd -dc sha256 mismatch: expected={expectedHash}, actual={actualHash}, err={verifyRes.StdErr}");
            }

            ModuleResult delRes = await _backupService.DeleteBackupItemAsync(item.BackupId, deleteFilesFromDisk: true, session, ct).ConfigureAwait(false);
            if (!delRes.Succeeded)
            {
                return (false, $"DeleteBackupItemAsync failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
            }
            createdId = null;

            return (true, $"Same-disk guard ({systemDisk.PhysicalDiskPath}) rejected with DependencyConflict; {loopDev} zstd image verified sha256={actualHash[..12]}....");
        }
        finally
        {
            if (createdId is not null)
            {
                try
                {
                    await _backupService.DeleteBackupItemAsync(createdId, deleteFilesFromDisk: true, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }

            if (!string.IsNullOrEmpty(loopDev))
            {
                try
                {
                    await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "losetup",
                            Arguments = ["-d", loopDev],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                            Environment = BackupSystemTools.FullPathEnv,
                            ForceEnglishLocale = true,
                            Timeout = TimeSpan.FromSeconds(15)
                        },
                        session,
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private async Task<(bool Passed, string Details)> RunCase13SystemdScheduleAsync(
        string selftestRoot,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string shortHex = Guid.NewGuid().ToString("N")[..8];
        string schedId = $"selftest{shortHex}";

        string caseDir = $"{selftestRoot}/case13";
        string srcDir = $"{caseDir}/src";
        string targetDir = $"{caseDir}/target";
        string movedTargetDir = $"{targetDir}.moved_away";

        await EnsurePrivilegedDirAsync(srcDir, "0777", session, ct).ConfigureAwait(false);
        await EnsurePrivilegedDirAsync(targetDir, "0777", session, ct).ConfigureAwait(false);
        await WriteTextAsync($"{srcDir}/data.txt", "initial-schedule-data\n", session, ct).ConfigureAwait(false);

        bool schedCreated = false;
        var createdItemIds = new List<string>();
        string timerUnit = _backupService.StoragePaths.GetSystemdTimerName(schedId);
        string serviceUnit = _backupService.StoragePaths.GetSystemdServiceName(schedId);
        string statusPath = _backupService.StoragePaths.GetStatusJsonPath(schedId);

        try
        {
            ModuleResult<BackupScheduleDto> createRes = await _backupService.UpsertScheduleAsync(
                new BackupScheduleUpsertRequest(
                    ScheduleId: schedId,
                    Title: $"SelfTest Autonomous {schedId}",
                    Enabled: true,
                    Kind: BackupKind.FolderRsync,
                    SourcePath: srcDir,
                    TargetDirectory: targetDir,
                    Compression: BackupCompressionKind.None,
                    ExcludePatterns: null,
                    SkipIfUnchanged: true,
                    Frequency: BackupScheduleFrequency.Daily,
                    TimeOfDay: "04:00"),
                session,
                ct).ConfigureAwait(false);

            if (!createRes.Succeeded || createRes.Value is null)
            {
                return (false, $"UpsertScheduleAsync('{schedId}') failed: {createRes.ErrorCode} {createRes.ErrorMessage}");
            }

            schedCreated = true;

            // Verify timer is enabled
            CommandResult isEnabledRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "systemctl",
                    Arguments = ["is-enabled", timerUnit],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (!isEnabledRes.IsSuccess)
            {
                return (false, $"systemctl is-enabled {timerUnit} failed: {isEnabledRes.StdOut} {isEnabledRes.StdErr}");
            }

            // Run 1: systemctl start service -> Succeeded + backup item exists
            CommandResult run1Res = await StartSystemdServiceAsync(serviceUnit, session, ct).ConfigureAwait(false);
            if (!run1Res.IsSuccess)
            {
                return (false, $"Run 1 systemctl start {serviceUnit} failed: {run1Res.StdErr}");
            }

            BackupScheduleStatusDto? status1 = await ReadScheduleStatusAsync(statusPath, session, ct).ConfigureAwait(false);
            if (status1 is null || status1.LastOutcome != BackupRunOutcome.Succeeded || string.IsNullOrWhiteSpace(status1.LastCreatedBackupId))
            {
                return (false, $"Run 1 status mismatch: outcome={status1?.LastOutcome}, backupId={status1?.LastCreatedBackupId}, msg={status1?.LastMessage}");
            }

            string item1Id = status1.LastCreatedBackupId;
            createdItemIds.Add(item1Id);

            ModuleResult<BackupWorkspaceSnapshotDto> ws1 = await _backupService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
            if (!ws1.Succeeded || ws1.Value is null || !ws1.Value.Items.Any(i => i.BackupId == item1Id))
            {
                return (false, $"Run 1 item '{item1Id}' not found in workspace catalog.");
            }

            // Run 2: Zero HDD touch test — move targetDir away so it does NOT exist
            CommandResult mvAwayRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "mv",
                    Arguments = ["--", targetDir, movedTargetDir],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (!mvAwayRes.IsSuccess)
            {
                return (false, $"Failed to rename targetDir away: {mvAwayRes.StdErr}");
            }

            CommandResult run2Res = await StartSystemdServiceAsync(serviceUnit, session, ct).ConfigureAwait(false);
            if (!run2Res.IsSuccess)
            {
                return (false, $"Run 2 (zero HDD touch) systemctl start {serviceUnit} failed: {run2Res.StdErr}");
            }

            BackupScheduleStatusDto? status2 = await ReadScheduleStatusAsync(statusPath, session, ct).ConfigureAwait(false);
            LinuxPathMetadata targetAfterSkip = await _fileAccessor.GetPathMetadataAsync(targetDir, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            if (status2 is null || status2.LastOutcome != BackupRunOutcome.SkippedNoChanges || targetAfterSkip.Exists)
            {
                return (false, $"Zero HDD touch failed: outcome={status2?.LastOutcome}, targetRecreated={targetAfterSkip.Exists}, msg={status2?.LastMessage}");
            }

            // Run 3: Restore targetDir, modify source file -> Succeeded + 2nd backup item created
            CommandResult mvBackRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "mv",
                    Arguments = ["--", movedTargetDir, targetDir],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (!mvBackRes.IsSuccess)
            {
                return (false, $"Failed to restore targetDir: {mvBackRes.StdErr}");
            }

            await WriteTextAsync($"{srcDir}/data.txt", $"modified-schedule-data-{Guid.NewGuid():N}\n", session, ct).ConfigureAwait(false);

            CommandResult run3Res = await StartSystemdServiceAsync(serviceUnit, session, ct).ConfigureAwait(false);
            if (!run3Res.IsSuccess)
            {
                return (false, $"Run 3 systemctl start {serviceUnit} failed: {run3Res.StdErr}");
            }

            BackupScheduleStatusDto? status3 = await ReadScheduleStatusAsync(statusPath, session, ct).ConfigureAwait(false);
            if (status3 is null ||
                status3.LastOutcome != BackupRunOutcome.Succeeded ||
                string.IsNullOrWhiteSpace(status3.LastCreatedBackupId) ||
                status3.LastCreatedBackupId == item1Id)
            {
                return (false, $"Run 3 status mismatch: outcome={status3?.LastOutcome}, backupId={status3?.LastCreatedBackupId}, item1={item1Id}, msg={status3?.LastMessage}");
            }

            string item2Id = status3.LastCreatedBackupId;
            createdItemIds.Add(item2Id);

            ModuleResult<BackupWorkspaceSnapshotDto> ws3 = await _backupService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
            if (!ws3.Succeeded || ws3.Value is null || !ws3.Value.Items.Any(i => i.BackupId == item2Id))
            {
                return (false, $"Run 3 item '{item2Id}' not found in workspace catalog.");
            }

            // Explicit cleanup + verification of systemd unit removal
            foreach (string itemId in createdItemIds.ToArray())
            {
                ModuleResult delItemRes = await _backupService.DeleteBackupItemAsync(itemId, deleteFilesFromDisk: true, session, ct).ConfigureAwait(false);
                if (!delItemRes.Succeeded)
                {
                    return (false, $"DeleteBackupItemAsync('{itemId}') failed: {delItemRes.ErrorCode} {delItemRes.ErrorMessage}");
                }
                createdItemIds.Remove(itemId);
            }

            ModuleResult delSchedRes = await _backupService.DeleteScheduleAsync(schedId, session, ct).ConfigureAwait(false);
            if (!delSchedRes.Succeeded)
            {
                return (false, $"DeleteScheduleAsync('{schedId}') failed: {delSchedRes.ErrorCode} {delSchedRes.ErrorMessage}");
            }
            schedCreated = false;

            LinuxPathMetadata timerAfterDel = await _fileAccessor.GetPathMetadataAsync(_backupService.StoragePaths.GetSystemdTimerPath(schedId), session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            LinuxPathMetadata serviceAfterDel = await _fileAccessor.GetPathMetadataAsync(_backupService.StoragePaths.GetSystemdServicePath(schedId), session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);

            if (timerAfterDel.Exists || serviceAfterDel.Exists)
            {
                return (false, $"Systemd unit files still exist after DeleteScheduleAsync: timer={timerAfterDel.Exists}, service={serviceAfterDel.Exists}.");
            }

            return (true, $"Schedule '{schedId}' timer enabled, Run1={item1Id}, Run2=SkippedNoChanges (target untouched), Run3={item2Id}, systemd units cleaned.");
        }
        finally
        {
            foreach (string itemId in createdItemIds)
            {
                try
                {
                    await _backupService.DeleteBackupItemAsync(itemId, deleteFilesFromDisk: true, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }

            if (schedCreated)
            {
                try
                {
                    await _backupService.DeleteScheduleAsync(schedId, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private async Task<CommandResult> StartSystemdServiceAsync(
        string serviceUnit,
        UserExecutionSession session,
        CancellationToken ct)
    {
        return await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["start", serviceUnit],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromMinutes(2)
            },
            session,
            ct).ConfigureAwait(false);
    }

    private async Task<BackupScheduleStatusDto?> ReadScheduleStatusAsync(
        string statusPath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? json = await _fileAccessor
            .ReadTextFileAsync(statusPath, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        return JsonSerializer.Deserialize<BackupScheduleStatusDto>(json, BackupJson.Options);
    }

    private async Task EnsurePrivilegedDirAsync(
        string path,
        string octalPermissions,
        UserExecutionSession session,
        CancellationToken ct)
    {
        FileWriteResult res = await _fileAccessor
            .EnsureDirectoryAsync(path, octalPermissions, null, null, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);

        if (!res.Success)
        {
            throw new IOException($"Failed to create directory '{path}': {res.ErrorMessage}");
        }
    }

    private async Task WriteTextAsync(
        string path,
        string content,
        UserExecutionSession session,
        CancellationToken ct)
    {
        FileWriteResult res = await _fileAccessor
            .WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(path, content, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct)
            .ConfigureAwait(false);

        if (!res.Success)
        {
            throw new IOException($"Failed to write '{path}': {res.ErrorMessage}");
        }
    }

    private async Task<long?> GetInodeAsync(
        string path,
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "stat",
                Arguments = ["-c", "%i", "--", path],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (res.IsSuccess && long.TryParse(res.StdOut.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long inode))
        {
            return inode;
        }

        return null;
    }

    private async Task<string?> ComputeFileSha256Async(
        string path,
        CommandPrivilegeMode privilegeMode,
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "sha256sum",
                Arguments = ["--", path],
                PrivilegeMode = privilegeMode,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromMinutes(2)
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return null;
        }

        return res.StdOut.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
    }

    private async Task ForceRemoveDirAsync(string path, UserExecutionSession session)
    {
        try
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
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static async Task<BackupJobSnapshot?> WaitForExistingJobAsync(
        IBackupJobCoordinator coordinator,
        Guid jobId,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<BackupJobSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnJobChanged(BackupJobSnapshot snapshot)
        {
            if (snapshot.JobId == jobId &&
                snapshot.State is BackupJobState.Succeeded or BackupJobState.Failed or BackupJobState.Cancelled)
            {
                tcs.TrySetResult(snapshot);
            }
        }

        coordinator.JobChanged += OnJobChanged;
        try
        {
            BackupJobSnapshot? latest = coordinator.CurrentJob is { } curr && curr.JobId == jobId
                ? curr
                : coordinator.RecentJobs.FirstOrDefault(j => j.JobId == jobId);

            if (latest is not null &&
                latest.State is BackupJobState.Succeeded or BackupJobState.Failed or BackupJobState.Cancelled)
            {
                tcs.TrySetResult(latest);
            }

            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            waitCts.CancelAfter(timeout);
            return await tcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);
        }
        finally
        {
            coordinator.JobChanged -= OnJobChanged;
        }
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
            return new SelfTestCaseOutput(
                id,
                name,
                false,
                Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Unhandled exception: {ex.GetType().Name}: {ex.Message}");
        }
    }
}
