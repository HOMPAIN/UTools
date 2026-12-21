using System.Globalization;
using System.Text.Json;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups.Internal;
using UTools.Modules.Common;

namespace UTools.Modules.Backups;

/// <summary>
/// Linux implementation of backup catalog management, systemd timer schedules, and FIFO binary streaming.
/// </summary>
public sealed class LinuxBackupManagementService : IBackupManagementService
{
    private static readonly string[] ProbeToolNames =
    [
        "rsync",
        "tar",
        "zstd",
        "gzip",
        "dd",
        "sfdisk",
        "find",
        "sha256sum",
        "systemctl",
        "systemd-analyze",
        "mkfifo",
        "flock"
    ];

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;

    public LinuxBackupManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        BackupStoragePaths? storagePaths = null)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);

        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        StoragePaths = storagePaths ?? new BackupStoragePaths();
    }

    public BackupStoragePaths StoragePaths { get; }

    public async Task<ModuleResult<BackupCapabilitiesDto>> GetCapabilitiesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        Dictionary<string, string?> tools = await BackupSystemTools
            .ProbeToolsAsync(_commandRunner, ProbeToolNames, session, ct)
            .ConfigureAwait(false);

        static bool Has(Dictionary<string, string?> map, string key) =>
            map.TryGetValue(key, out string? path) && !string.IsNullOrWhiteSpace(path);

        return ModuleResult<BackupCapabilitiesDto>.Ok(new BackupCapabilitiesDto(
            HasRsync: Has(tools, "rsync"),
            HasTar: Has(tools, "tar"),
            HasZstd: Has(tools, "zstd"),
            HasGzip: Has(tools, "gzip"),
            HasDd: Has(tools, "dd"),
            HasSfdisk: Has(tools, "sfdisk"),
            HasFind: Has(tools, "find"),
            HasSha256Sum: Has(tools, "sha256sum"),
            HasSystemctl: Has(tools, "systemctl"),
            HasSystemdAnalyze: Has(tools, "systemd-analyze"),
            HasMkfifo: Has(tools, "mkfifo"),
            HasFlock: Has(tools, "flock")));
    }

    public async Task<ModuleResult<BackupWorkspaceSnapshotDto>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        Task<ModuleResult<BackupCapabilitiesDto>> capsTask = GetCapabilitiesAsync(session, ct);
        Task<SystemDiskTargetInfoDto?> sysDiskTask = GetSystemDiskTargetInfoAsync(session, ct);
        Task<List<BackupItemDto>> itemsTask = LoadAllCatalogItemsAsync(session, CommandPrivilegeMode.CurrentProcess, ct);
        Task<List<BackupScheduleDto>> schedulesTask = LoadAllSchedulesRawAsync(session, ct);
        Task<Dictionary<string, BackupScheduleStatusDto>> statusesTask = LoadAllScheduleStatusesAsync(session, ct);

        await Task.WhenAll(capsTask, sysDiskTask, itemsTask, schedulesTask, statusesTask).ConfigureAwait(false);

        BackupCapabilitiesDto caps = (await capsTask.ConfigureAwait(false)).Value!;
        SystemDiskTargetInfoDto? sysDisk = await sysDiskTask.ConfigureAwait(false);
        List<BackupItemDto> items = await itemsTask.ConfigureAwait(false);
        List<BackupScheduleDto> rawSchedules = await schedulesTask.ConfigureAwait(false);
        Dictionary<string, BackupScheduleStatusDto> statuses = await statusesTask.ConfigureAwait(false);

        var hydratedSchedules = new List<BackupScheduleDto>(rawSchedules.Count);
        foreach (BackupScheduleDto sched in rawSchedules)
        {
            statuses.TryGetValue(sched.ScheduleId, out BackupScheduleStatusDto? status);
            (bool isActive, DateTimeOffset? nextRun) = caps.HasSystemctl
                ? await QuerySystemdTimerStateAsync(sched.ScheduleId, session, ct).ConfigureAwait(false)
                : (false, null);

            hydratedSchedules.Add(sched with
            {
                NextRunAtUtc = nextRun,
                LastRunAtUtc = status?.LastRunAtUtc ?? sched.LastRunAtUtc,
                LastOutcome = status?.LastOutcome ?? sched.LastOutcome,
                LastMessage = status?.LastMessage ?? sched.LastMessage,
                LastCreatedBackupId = status?.LastCreatedBackupId ?? sched.LastCreatedBackupId,
                IsTimerActive = isActive
            });
        }

        IReadOnlyList<BackupItemDto> sortedItems = items
            .OrderByDescending(i => i.CreatedAtUtc)
            .ToArray();

        IReadOnlyList<BackupScheduleDto> sortedSchedules = hydratedSchedules
            .OrderBy(s => s.Title, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(s => s.ScheduleId, StringComparer.Ordinal)
            .ToArray();

        return ModuleResult<BackupWorkspaceSnapshotDto>.Ok(new BackupWorkspaceSnapshotDto(
            Capabilities: caps,
            SystemDisk: sysDisk,
            Items: sortedItems,
            Schedules: sortedSchedules));
    }

    public async Task<ModuleResult<IReadOnlyList<BackupItemDto>>> ScanStorageDirectoryAsync(
        string targetDirectory,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.NormalizeAndValidateAbsolutePath(targetDirectory, "Целевой каталог", out string normTarget, out string? pathErr))
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.Fail(ModuleErrorCode.ValidationError, pathErr!);
        }

        if (normTarget == "/" || BackupValidators.IsVirtualSystemPath(normTarget))
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.Fail(
                ModuleErrorCode.ValidationError,
                $"Каталог '{normTarget}' не может использоваться как хранилище резервных копий.");
        }

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для сканирования хранилища '{normTarget}'.");
        }

        LinuxPathMetadata targetMeta;
        try
        {
            targetMeta = await _fileAccessor
                .GetPathMetadataAsync(normTarget, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (!targetMeta.Exists || targetMeta.Kind != LinuxPathKind.Directory)
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.Fail(
                ModuleErrorCode.NotFound,
                $"Каталог '{normTarget}' не найден.");
        }

        CommandResult findRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "find",
                Arguments =
                [
                    normTarget,
                    "-maxdepth", "2",
                    "-type", "f",
                    "(", "-name", "*.utools.json", "-o", "-name", ".utools-backup.json", ")"
                ],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(60)
            },
            session,
            ct).ConfigureAwait(false);

        if (!findRes.IsSuccess && findRes.FailureKind != CommandFailureKind.NonZeroExit)
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.FromCommandResult(
                findRes,
                $"Не удалось просканировать каталог '{normTarget}'.");
        }

        FileWriteResult ensureDir = await _fileAccessor
            .EnsureDirectoryAsync(StoragePaths.ItemsDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!ensureDir.Success)
        {
            return ModuleResult<IReadOnlyList<BackupItemDto>>.FromFileWriteResult(
                ensureDir,
                "Не удалось подготовить каталог метаданных резервных копий.");
        }

        List<BackupItemDto> existingCatalog = await LoadAllCatalogItemsAsync(session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        var existingIds = new HashSet<string>(existingCatalog.Select(i => i.BackupId), StringComparer.Ordinal);

        string[] sidecarPaths = findRes.StdOut
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Trim())
            .Where(p => p.StartsWith('/'))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var discoveredItems = new List<BackupItemDto>();
        var discoveredIds = new HashSet<string>(StringComparer.Ordinal);
        var discoveredArtifacts = new HashSet<string>(StringComparer.Ordinal);

        foreach (string sidecarPath in sidecarPaths)
        {
            string? json;
            try
            {
                json = await _fileAccessor
                    .ReadTextFileAsync(sidecarPath, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(json))
            {
                continue;
            }

            BackupItemDto? parsed;
            try
            {
                parsed = JsonSerializer.Deserialize<BackupItemDto>(json, BackupJson.Options);
            }
            catch (JsonException)
            {
                continue;
            }

            if (parsed is null)
            {
                continue;
            }

            string resolvedArtifactPath = ResolveArtifactPathFromSidecar(sidecarPath, parsed.ArtifactPath);
            string resolvedTargetDir = normTarget;
            string backupId = BackupValidators.ValidateId(parsed.BackupId, "backupId")
                ? parsed.BackupId
                : BackupValidators.GenerateId("imp");

            BackupOriginKind origin = existingIds.Contains(backupId)
                ? parsed.Origin
                : BackupOriginKind.Imported;

            BackupItemDto normalizedItem = parsed with
            {
                BackupId = backupId,
                Origin = origin,
                TargetDirectory = resolvedTargetDir,
                ArtifactPath = resolvedArtifactPath,
                ExcludePatterns = parsed.ExcludePatterns ?? Array.Empty<string>()
            };

            string catalogJson = JsonSerializer.Serialize(normalizedItem, BackupJson.Options);
            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: StoragePaths.GetItemJsonPath(backupId),
                    Content: catalogJson,
                    OctalPermissions: "0644",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);

            if (writeRes.Success)
            {
                discoveredItems.Add(normalizedItem);
                discoveredIds.Add(backupId);
                discoveredArtifacts.Add(resolvedArtifactPath);
            }
        }

        // Prune catalog entries belonging to this targetDirectory whose artifacts are gone.
        foreach (BackupItemDto existing in existingCatalog)
        {
            if (!BackupValidators.IsSameOrNestedPath(existing.TargetDirectory, normTarget))
            {
                continue;
            }

            if (discoveredIds.Contains(existing.BackupId) || discoveredArtifacts.Contains(existing.ArtifactPath))
            {
                continue;
            }

            bool stillExists = false;
            try
            {
                LinuxPathMetadata meta = await _fileAccessor
                    .GetPathMetadataAsync(existing.ArtifactPath, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                stillExists = meta.Exists;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                stillExists = false;
            }

            if (!stillExists)
            {
                await _fileAccessor
                    .DeleteFileAsync(StoragePaths.GetItemJsonPath(existing.BackupId), session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
            }
            else
            {
                discoveredItems.Add(existing);
            }
        }

        IReadOnlyList<BackupItemDto> sorted = discoveredItems
            .OrderByDescending(i => i.CreatedAtUtc)
            .ToArray();

        return ModuleResult<IReadOnlyList<BackupItemDto>>.Ok(sorted);
    }

    public async Task<ModuleResult> DeleteBackupItemAsync(
        string backupId,
        bool deleteFilesFromDisk,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.ValidateId(backupId, "backupId", out string normId, out string? idErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для удаления резервной копии.");
        }

        string itemPath = StoragePaths.GetItemJsonPath(normId);
        BackupItemDto? item;
        try
        {
            string? json = await _fileAccessor
                .ReadTextFileAsync(itemPath, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            if (json is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Резервная копия '{normId}' не найдена в каталоге.");
            }

            item = JsonSerializer.Deserialize<BackupItemDto>(json, BackupJson.Options);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, $"Не удалось прочитать метаданные копии '{normId}': {ex.Message}");
        }

        if (item is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Метаданные копии '{normId}' повреждены или пусты.");
        }

        if (deleteFilesFromDisk)
        {
            if (!BackupValidators.NormalizeAndValidateAbsolutePath(item.ArtifactPath, "ArtifactPath", out string normArtifact, out string? artErr))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, artErr!);
            }

            if (BackupValidators.IsProtectedDeletePath(normArtifact) || BackupValidators.IsVirtualSystemPath(normArtifact))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Путь '{normArtifact}' защищён от удаления.");
            }

            bool normTargetValid = BackupValidators.NormalizeAndValidateAbsolutePath(item.TargetDirectory, "TargetDirectory", out string normTarget, out _);
            bool withinTarget = normTargetValid &&
                                normArtifact != normTarget &&
                                BackupValidators.IsSameOrNestedPath(normArtifact, normTarget);

            string artifactParent = Path.GetDirectoryName(normArtifact)?.Replace('\\', '/') ?? string.Empty;
            string artifactLeaf = Path.GetFileName(normArtifact);
            bool matchesMovedBackupArtifact =
                !string.IsNullOrEmpty(artifactParent) &&
                artifactParent != "/" &&
                artifactLeaf.StartsWith(item.BackupId, StringComparison.Ordinal);

            if (!withinTarget && !matchesMovedBackupArtifact)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Путь артефакта '{normArtifact}' выходит за пределы целевого каталога '{item.TargetDirectory}'.");
            }

            CommandResult rmArtifactRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "rm",
                    Arguments = ["-rf", "--", normArtifact],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromMinutes(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (!rmArtifactRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(rmArtifactRes, $"Не удалось удалить файлы копии '{normArtifact}'.");
            }

            string sidecarFile = $"{normArtifact}.utools.json";
            await _fileAccessor
                .DeleteFileAsync(sidecarFile, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
        }

        FileWriteResult delCatalog = await _fileAccessor
            .DeleteFileAsync(itemPath, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);

        return delCatalog.Success
            ? ModuleResult.Ok()
            : ModuleResult.FromFileWriteResult(delCatalog, $"Не удалось удалить запись каталога '{normId}'.");
    }

    public async Task<ModuleResult<BackupItemUpdateResultDto>> UpdateBackupItemAsync(
        BackupItemUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<BackupItemUpdateResultDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для редактирования резервной копии.");
        }

        if (!BackupValidators.ValidateId(request.BackupId, "BackupId", out string normId, out string? idErr))
        {
            return ModuleResult<BackupItemUpdateResultDto>.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        ModuleResult<BackupItemDto> existingRes =
            await ReadCatalogItemAsync(normId, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        if (!existingRes.Succeeded || existingRes.Value is null)
        {
            return ModuleResult<BackupItemUpdateResultDto>.Fail(
                existingRes.ErrorCode,
                existingRes.ErrorMessage ?? $"Резервная копия '{normId}' не найдена.");
        }

        BackupItemDto existing = existingRes.Value;
        string rawTarget = request.TargetDirectory ?? existing.TargetDirectory;
        if (!BackupValidators.NormalizeAndValidateAbsolutePath(rawTarget, "Целевой каталог", out string normTarget, out string? dstErr))
        {
            return ModuleResult<BackupItemUpdateResultDto>.Fail(ModuleErrorCode.ValidationError, dstErr!);
        }

        if (normTarget == "/" || BackupValidators.IsVirtualSystemPath(normTarget) || BackupValidators.IsProtectedDeletePath(normTarget))
        {
            return ModuleResult<BackupItemUpdateResultDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Каталог '{normTarget}' не может использоваться как место хранения резервных копий.");
        }

        string title = BackupValidators.ValidateTitle(request.Title, existing.Title);
        string normSource;
        string? resolvedDisk;
        BackupCompressionKind effectiveCompression;
        IReadOnlyList<string> cleanExcludes;

        switch (existing.Kind)
        {
            case BackupKind.SystemDiskImage:
            {
                normSource = "/";
                string? rawDisk = string.IsNullOrWhiteSpace(existing.SourceDiskDevice)
                    ? (await GetSystemDiskTargetInfoAsync(session, ct).ConfigureAwait(false))?.PhysicalDiskPath
                    : existing.SourceDiskDevice;

                if (!string.IsNullOrWhiteSpace(rawDisk))
                {
                    if (!BackupValidators.ValidateDevicePath(rawDisk, out string validatedDisk, out string? devErr))
                    {
                        return ModuleResult<BackupItemUpdateResultDto>.Fail(ModuleErrorCode.ValidationError, devErr!);
                    }

                    ModuleResult sameDiskRes = await BackupSystemTools
                        .EnsureTargetIsNotOnSourceDiskAsync(_commandRunner, normTarget, validatedDisk, session, ct)
                        .ConfigureAwait(false);
                    if (!sameDiskRes.Succeeded)
                    {
                        return ModuleResult<BackupItemUpdateResultDto>.FromFailure(sameDiskRes);
                    }

                    resolvedDisk = validatedDisk;
                }
                else
                {
                    resolvedDisk = null;
                }

                effectiveCompression = request.Compression ?? existing.Compression;
                if (effectiveCompression == BackupCompressionKind.None)
                {
                    return ModuleResult<BackupItemUpdateResultDto>.Fail(
                        ModuleErrorCode.ValidationError,
                        "Для образа системного диска требуется сжатие Zstd или Gzip.");
                }

                cleanExcludes = Array.Empty<string>();
                break;
            }

            case BackupKind.SystemSnapshot:
            {
                normSource = "/";
                resolvedDisk = null;
                effectiveCompression = BackupCompressionKind.None;

                if (request.ExcludePatterns is not null)
                {
                    if (!BackupValidators.ValidateExcludePatterns(request.ExcludePatterns, out cleanExcludes, out string? exclErr))
                    {
                        return ModuleResult<BackupItemUpdateResultDto>.Fail(ModuleErrorCode.ValidationError, exclErr!);
                    }
                }
                else
                {
                    cleanExcludes = existing.ExcludePatterns;
                }

                break;
            }

            case BackupKind.FolderRsync:
            case BackupKind.FolderArchive:
            {
                string rawSource = request.SourcePath ?? existing.SourcePath;
                if (!BackupValidators.NormalizeAndValidateAbsolutePath(rawSource, "Исходный каталог", out normSource, out string? srcErr))
                {
                    return ModuleResult<BackupItemUpdateResultDto>.Fail(ModuleErrorCode.ValidationError, srcErr!);
                }

                if (BackupValidators.IsVirtualSystemPath(normSource))
                {
                    return ModuleResult<BackupItemUpdateResultDto>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Виртуальная файловая система '{normSource}' не может быть источником резервной копии.");
                }

                if (normSource != "/" && BackupValidators.IsSameOrNestedPath(normTarget, normSource))
                {
                    return ModuleResult<BackupItemUpdateResultDto>.Fail(
                        ModuleErrorCode.ValidationError,
                        "Целевой каталог не может совпадать с исходным или находиться внутри него.");
                }

                resolvedDisk = null;
                effectiveCompression = existing.Kind == BackupKind.FolderArchive
                    ? (request.Compression ?? existing.Compression)
                    : BackupCompressionKind.None;

                if (request.ExcludePatterns is not null)
                {
                    if (!BackupValidators.ValidateExcludePatterns(request.ExcludePatterns, out cleanExcludes, out string? exclErr))
                    {
                        return ModuleResult<BackupItemUpdateResultDto>.Fail(ModuleErrorCode.ValidationError, exclErr!);
                    }
                }
                else
                {
                    cleanExcludes = existing.ExcludePatterns;
                }

                break;
            }

            default:
                return ModuleResult<BackupItemUpdateResultDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Неподдерживаемый тип резервной копии '{existing.Kind}'.");
        }

        BackupItemDto updatedItem = existing with
        {
            Title = title,
            SourcePath = normSource,
            SourceDiskDevice = resolvedDisk,
            TargetDirectory = normTarget,
            Compression = effectiveCompression,
            ExcludePatterns = cleanExcludes
        };

        ModuleResult dirsRes = await EnsureStorageDirectoriesAsync(session, ct).ConfigureAwait(false);
        if (!dirsRes.Succeeded)
        {
            return ModuleResult<BackupItemUpdateResultDto>.FromFailure(dirsRes);
        }

        string serializedItem = JsonSerializer.Serialize(updatedItem, BackupJson.Options);
        FileWriteResult writeCatalogRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: StoragePaths.GetItemJsonPath(updatedItem.BackupId),
                Content: serializedItem,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!writeCatalogRes.Success)
        {
            return ModuleResult<BackupItemUpdateResultDto>.FromFileWriteResult(
                writeCatalogRes,
                $"Не удалось сохранить изменения копии '{updatedItem.BackupId}'.");
        }

        // Best-effort sidecar update if the artifact is currently accessible on disk.
        try
        {
            LinuxPathMetadata artifactMeta = await _fileAccessor
                .GetPathMetadataAsync(existing.ArtifactPath, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            if (artifactMeta.Exists)
            {
                string sidecarPath = existing.Kind is BackupKind.FolderRsync or BackupKind.SystemSnapshot
                    ? $"{existing.ArtifactPath.TrimEnd('/')}/.utools-backup.json"
                    : $"{existing.ArtifactPath}.utools.json";

                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(
                        TargetPath: sidecarPath,
                        Content: serializedItem,
                        OctalPermissions: "0644",
                        PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Ignore sidecar write failures (e.g. external backup drive currently disconnected).
        }

        BackupScheduleDto? updatedSchedule = null;
        string? candidateSchedId = !string.IsNullOrWhiteSpace(request.LinkedScheduleId)
            ? request.LinkedScheduleId.Trim()
            : existing.ScheduleId;

        if (!string.IsNullOrWhiteSpace(candidateSchedId) &&
            BackupValidators.ValidateScheduleId(candidateSchedId, "LinkedScheduleId", out string normSchedId, out _))
        {
            BackupScheduleDto? existingSched = null;
            try
            {
                string? schedJson = await _fileAccessor
                    .ReadTextFileAsync(StoragePaths.GetScheduleJsonPath(normSchedId), session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(schedJson))
                {
                    existingSched = JsonSerializer.Deserialize<BackupScheduleDto>(schedJson, BackupJson.Options);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Treat unreadable schedule as missing.
            }

            if (existingSched is not null)
            {
                var schedReq = new BackupScheduleUpsertRequest(
                    ScheduleId: existingSched.ScheduleId,
                    Title: updatedItem.Title,
                    Enabled: existingSched.Enabled,
                    Kind: updatedItem.Kind,
                    SourcePath: updatedItem.SourcePath,
                    TargetDirectory: updatedItem.TargetDirectory,
                    Compression: updatedItem.Compression,
                    ExcludePatterns: updatedItem.ExcludePatterns,
                    SkipIfUnchanged: updatedItem.Kind != BackupKind.SystemDiskImage &&
                                     (request.SkipIfUnchanged ?? existingSched.SkipIfUnchanged),
                    Frequency: existingSched.Frequency,
                    TimeOfDay: existingSched.TimeOfDay,
                    DaysOfWeek: existingSched.DaysOfWeek,
                    DayOfMonth: existingSched.DayOfMonth,
                    CustomCalendarSpec: existingSched.CustomCalendarSpec,
                    SourceDiskDevice: updatedItem.SourceDiskDevice,
                    LinkBackupId: null);

                ModuleResult<BackupScheduleDto> schedRes =
                    await UpsertScheduleAsync(schedReq, session, ct).ConfigureAwait(false);
                if (!schedRes.Succeeded)
                {
                    return ModuleResult<BackupItemUpdateResultDto>.Fail(
                        schedRes.ErrorCode,
                        schedRes.ErrorMessage ?? "Не удалось синхронизировать связанное расписание.");
                }

                updatedSchedule = schedRes.Value;
            }
        }

        return ModuleResult<BackupItemUpdateResultDto>.Ok(new BackupItemUpdateResultDto(updatedItem, updatedSchedule));
    }

    public async Task<ModuleResult<BackupScheduleDto>> UpsertScheduleAsync(
        BackupScheduleUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<BackupScheduleDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для управления расписаниями.");
        }

        string scheduleId;
        if (string.IsNullOrWhiteSpace(request.ScheduleId))
        {
            scheduleId = BackupValidators.GenerateId("sched");
        }
        else if (!BackupValidators.ValidateScheduleId(request.ScheduleId, "ScheduleId", out scheduleId, out string? idErr))
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        string? linkBackupId = null;
        if (!string.IsNullOrWhiteSpace(request.LinkBackupId) &&
            !BackupValidators.ValidateId(request.LinkBackupId, "LinkBackupId", out linkBackupId, out string? linkErr))
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, linkErr!);
        }

        if (request.Kind is not (BackupKind.FolderRsync or BackupKind.FolderArchive or BackupKind.SystemSnapshot or BackupKind.SystemDiskImage))
        {
            return ModuleResult<BackupScheduleDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Тип копирования '{request.Kind}' не поддерживается для расписаний.");
        }

        if (!BackupValidators.NormalizeAndValidateAbsolutePath(request.TargetDirectory, "Целевой каталог", out string normTarget, out string? dstErr))
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, dstErr!);
        }

        if (normTarget == "/" || BackupValidators.IsVirtualSystemPath(normTarget) || BackupValidators.IsProtectedDeletePath(normTarget))
        {
            return ModuleResult<BackupScheduleDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Каталог '{normTarget}' не может использоваться как место хранения резервных копий.");
        }

        string normSource;
        string? resolvedSourceDisk;
        IReadOnlyList<string> cleanExcludes;
        bool skipIfUnchanged;
        BackupCompressionKind effectiveCompression;

        if (request.Kind == BackupKind.SystemDiskImage)
        {
            string? rawDisk = string.IsNullOrWhiteSpace(request.SourceDiskDevice)
                ? (await GetSystemDiskTargetInfoAsync(session, ct).ConfigureAwait(false))?.PhysicalDiskPath
                : request.SourceDiskDevice;

            if (string.IsNullOrWhiteSpace(rawDisk))
            {
                return ModuleResult<BackupScheduleDto>.Fail(
                    ModuleErrorCode.NotFound,
                    "Не удалось автоматически определить физический системный диск.");
            }

            if (!BackupValidators.ValidateDevicePath(rawDisk, out string validatedDisk, out string? devErr))
            {
                return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, devErr!);
            }

            ModuleResult sameDiskRes = await BackupSystemTools
                .EnsureTargetIsNotOnSourceDiskAsync(_commandRunner, normTarget, validatedDisk, session, ct)
                .ConfigureAwait(false);
            if (!sameDiskRes.Succeeded)
            {
                return ModuleResult<BackupScheduleDto>.FromFailure(sameDiskRes);
            }

            resolvedSourceDisk = validatedDisk;
            normSource = "/";
            skipIfUnchanged = false;
            effectiveCompression = request.Compression is BackupCompressionKind.Zstd or BackupCompressionKind.Gzip
                ? request.Compression
                : BackupCompressionKind.Zstd;
            cleanExcludes = Array.Empty<string>();
        }
        else
        {
            string rawSource = request.Kind == BackupKind.SystemSnapshot && string.IsNullOrWhiteSpace(request.SourcePath)
                ? "/"
                : request.SourcePath;

            if (!BackupValidators.NormalizeAndValidateAbsolutePath(rawSource, "Исходный каталог", out normSource, out string? srcErr))
            {
                return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, srcErr!);
            }

            if (BackupValidators.IsVirtualSystemPath(normSource))
            {
                return ModuleResult<BackupScheduleDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Виртуальная файловая система '{normSource}' не может быть источником резервной копии.");
            }

            if (request.Kind != BackupKind.SystemSnapshot &&
                normSource != "/" &&
                BackupValidators.IsSameOrNestedPath(normTarget, normSource))
            {
                return ModuleResult<BackupScheduleDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    "Целевой каталог не может совпадать с исходным или находиться внутри него.");
            }

            if (!BackupValidators.ValidateExcludePatterns(request.ExcludePatterns, out cleanExcludes, out string? exclErr))
            {
                return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, exclErr!);
            }

            resolvedSourceDisk = null;
            skipIfUnchanged = request.SkipIfUnchanged;
            effectiveCompression = request.Compression;
        }

        if (!BackupCalendarCodec.BuildOnCalendar(
                request.Frequency,
                request.TimeOfDay,
                request.DaysOfWeek,
                request.DayOfMonth,
                request.CustomCalendarSpec,
                out string resolvedOnCalendar,
                out string? calErr))
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, calErr!);
        }

        if (request.Frequency == BackupScheduleFrequency.CustomOnCalendar)
        {
            string? systemdAnalyzeBin = await BackupSystemTools
                .ResolveToolAsync(_commandRunner, "systemd-analyze", session, ct)
                .ConfigureAwait(false);
            if (systemdAnalyzeBin is not null)
            {
                CommandResult analyzeRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = systemdAnalyzeBin,
                        Arguments = ["calendar", "--", resolvedOnCalendar],
                        PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                        ForceEnglishLocale = true,
                        Timeout = TimeSpan.FromSeconds(5)
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!analyzeRes.IsSuccess)
                {
                    return ModuleResult<BackupScheduleDto>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Некорректное выражение OnCalendar '{resolvedOnCalendar}': {ModuleResult.ExtractDiagnostic(analyzeRes.StdErr, analyzeRes.StdOut, "ошибка синтаксиса")}");
                }
            }
        }

        string? systemctlBin = await BackupSystemTools
            .ResolveToolAsync(_commandRunner, "systemctl", session, ct)
            .ConfigureAwait(false);
        if (systemctlBin is null)
        {
            return ModuleResult<BackupScheduleDto>.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита systemctl недоступна в системе.");
        }

        ModuleResult dirsRes = await EnsureStorageDirectoriesAsync(session, ct).ConfigureAwait(false);
        if (!dirsRes.Succeeded)
        {
            return ModuleResult<BackupScheduleDto>.FromFailure(dirsRes);
        }

        BackupScheduleStatusDto? existingStatus = await ReadScheduleStatusSafeAsync(scheduleId, session, ct).ConfigureAwait(false);
        string title = BackupValidators.ValidateTitle(request.Title, $"Расписание {scheduleId}");
        IReadOnlyList<DayOfWeek> normalizedDays = request.DaysOfWeek?.Distinct().ToArray() ?? Array.Empty<DayOfWeek>();

        var schedule = new BackupScheduleDto(
            ScheduleId: scheduleId,
            Title: title,
            Enabled: request.Enabled,
            Kind: request.Kind,
            SourcePath: normSource,
            TargetDirectory: normTarget,
            Compression: effectiveCompression,
            ExcludePatterns: cleanExcludes,
            SkipIfUnchanged: skipIfUnchanged,
            Frequency: request.Frequency,
            TimeOfDay: request.TimeOfDay.Trim(),
            DaysOfWeek: normalizedDays,
            DayOfMonth: request.DayOfMonth,
            CustomCalendarSpec: request.CustomCalendarSpec?.Trim(),
            ResolvedOnCalendar: resolvedOnCalendar,
            NextRunAtUtc: null,
            LastRunAtUtc: existingStatus?.LastRunAtUtc,
            LastOutcome: existingStatus?.LastOutcome ?? BackupRunOutcome.NeverRun,
            LastMessage: existingStatus?.LastMessage,
            LastCreatedBackupId: existingStatus?.LastCreatedBackupId,
            IsTimerActive: false,
            SourceDiskDevice: resolvedSourceDisk);

        ModuleResult writeFilesRes = await WriteScheduleFilesAsync(schedule, session, ct).ConfigureAwait(false);
        if (!writeFilesRes.Succeeded)
        {
            return ModuleResult<BackupScheduleDto>.FromFailure(writeFilesRes);
        }

        CommandResult reloadRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = systemctlBin,
                Arguments = ["daemon-reload"],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (!reloadRes.IsSuccess)
        {
            return ModuleResult<BackupScheduleDto>.FromCommandResult(reloadRes, "Не удалось выполнить systemctl daemon-reload.");
        }

        string timerUnit = StoragePaths.GetSystemdTimerName(scheduleId);
        CommandResult toggleRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = systemctlBin,
                Arguments = [schedule.Enabled ? "enable" : "disable", "--now", timerUnit],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (!toggleRes.IsSuccess && schedule.Enabled)
        {
            return ModuleResult<BackupScheduleDto>.FromCommandResult(toggleRes, $"Не удалось активировать таймер '{timerUnit}'.");
        }

        if (linkBackupId is not null)
        {
            await TryUpdateItemScheduleIdAsync(linkBackupId, schedule.ScheduleId, session, ct).ConfigureAwait(false);
        }

        (bool isActive, DateTimeOffset? nextRun) = await QuerySystemdTimerStateAsync(scheduleId, session, ct).ConfigureAwait(false);
        return ModuleResult<BackupScheduleDto>.Ok(schedule with
        {
            IsTimerActive = isActive,
            NextRunAtUtc = nextRun
        });
    }

    public async Task<ModuleResult<BackupScheduleDto>> SetScheduleEnabledAsync(
        string scheduleId,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.ValidateId(scheduleId, "scheduleId", out string normId, out string? idErr))
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<BackupScheduleDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для изменения состояния расписания.");
        }

        string schedPath = StoragePaths.GetScheduleJsonPath(normId);
        string? json;
        try
        {
            json = await _fileAccessor
                .ReadTextFileAsync(schedPath, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (json is null)
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.NotFound, $"Расписание '{normId}' не найдено.");
        }

        BackupScheduleDto? existing;
        try
        {
            existing = JsonSerializer.Deserialize<BackupScheduleDto>(json, BackupJson.Options);
        }
        catch (JsonException ex)
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.CommandFailed, $"Файл расписания '{normId}' повреждён: {ex.Message}");
        }

        if (existing is null)
        {
            return ModuleResult<BackupScheduleDto>.Fail(ModuleErrorCode.NotFound, $"Расписание '{normId}' не найдено.");
        }

        string? systemctlBin = await BackupSystemTools
            .ResolveToolAsync(_commandRunner, "systemctl", session, ct)
            .ConfigureAwait(false);
        if (systemctlBin is null)
        {
            return ModuleResult<BackupScheduleDto>.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита systemctl недоступна в системе.");
        }

        BackupScheduleDto updated = existing with { Enabled = enabled };
        string updatedJson = JsonSerializer.Serialize(updated, BackupJson.Options);

        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: schedPath,
                Content: updatedJson,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!writeRes.Success)
        {
            return ModuleResult<BackupScheduleDto>.FromFileWriteResult(writeRes, "Не удалось обновить конфигурацию расписания.");
        }

        string timerUnit = StoragePaths.GetSystemdTimerName(normId);
        CommandResult toggleRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = systemctlBin,
                Arguments = [enabled ? "enable" : "disable", "--now", timerUnit],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (!toggleRes.IsSuccess && enabled)
        {
            return ModuleResult<BackupScheduleDto>.FromCommandResult(toggleRes, $"Не удалось включить таймер '{timerUnit}'.");
        }

        BackupScheduleStatusDto? status = await ReadScheduleStatusSafeAsync(normId, session, ct).ConfigureAwait(false);
        (bool isActive, DateTimeOffset? nextRun) = await QuerySystemdTimerStateAsync(normId, session, ct).ConfigureAwait(false);

        return ModuleResult<BackupScheduleDto>.Ok(updated with
        {
            IsTimerActive = isActive,
            NextRunAtUtc = nextRun,
            LastRunAtUtc = status?.LastRunAtUtc ?? updated.LastRunAtUtc,
            LastOutcome = status?.LastOutcome ?? updated.LastOutcome,
            LastMessage = status?.LastMessage ?? updated.LastMessage,
            LastCreatedBackupId = status?.LastCreatedBackupId ?? updated.LastCreatedBackupId
        });
    }

    public async Task<ModuleResult> DeleteScheduleAsync(
        string scheduleId,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.ValidateId(scheduleId, "scheduleId", out string normId, out string? idErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для удаления расписания.");
        }

        string? systemctlBin = await BackupSystemTools
            .ResolveToolAsync(_commandRunner, "systemctl", session, ct)
            .ConfigureAwait(false);

        string timerUnit = StoragePaths.GetSystemdTimerName(normId);
        string serviceUnit = StoragePaths.GetSystemdServiceName(normId);

        if (systemctlBin is not null)
        {
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = systemctlBin,
                    Arguments = ["disable", "--now", timerUnit],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);

            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = systemctlBin,
                    Arguments = ["stop", serviceUnit],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);
        }

        string[] filesToRemove =
        [
            StoragePaths.GetSystemdTimerPath(normId),
            StoragePaths.GetSystemdServicePath(normId),
            StoragePaths.GetRunnerScriptPath(normId),
            StoragePaths.GetScheduleJsonPath(normId),
            StoragePaths.GetStatusJsonPath(normId),
            StoragePaths.GetFingerprintPath($"sched_{normId}"),
            StoragePaths.GetLastDirPath(normId)
        ];

        foreach (string filePath in filesToRemove)
        {
            FileWriteResult delRes = await _fileAccessor
                .DeleteFileAsync(filePath, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            if (!delRes.Success)
            {
                return ModuleResult.FromFileWriteResult(delRes, $"Не удалось удалить файл расписания '{filePath}'.");
            }
        }

        if (systemctlBin is not null)
        {
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = systemctlBin,
                    Arguments = ["daemon-reload"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);

            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = systemctlBin,
                    Arguments = ["reset-failed"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);
        }

        List<BackupItemDto> catalogItems = await LoadAllCatalogItemsAsync(session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        foreach (BackupItemDto item in catalogItems)
        {
            if (!string.Equals(item.ScheduleId, normId, StringComparison.Ordinal))
            {
                continue;
            }

            await TryRewriteCatalogItemAsync(item with { ScheduleId = null }, session, ct).ConfigureAwait(false);
        }

        return ModuleResult.Ok();
    }

    private async Task TryUpdateItemScheduleIdAsync(
        string backupId,
        string scheduleId,
        UserExecutionSession session,
        CancellationToken ct)
    {
        ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(backupId, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!itemRes.Succeeded || itemRes.Value is null)
        {
            return;
        }

        await TryRewriteCatalogItemAsync(itemRes.Value with { ScheduleId = scheduleId }, session, ct)
            .ConfigureAwait(false);
    }

    private async Task TryRewriteCatalogItemAsync(
        BackupItemDto item,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            string json = JsonSerializer.Serialize(item, BackupJson.Options);
            await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: StoragePaths.GetItemJsonPath(item.BackupId),
                    Content: json,
                    OctalPermissions: "0644",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Best-effort system-disk catalog metadata update; ignore individual item write failures.
        }
    }

    public async Task<ModuleResult<BackupDownloadMetadataDto>> GetDownloadMetadataAsync(
        string backupId,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.ValidateId(backupId, "backupId", out string normId, out string? idErr))
        {
            return ModuleResult<BackupDownloadMetadataDto>.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<BackupDownloadMetadataDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для скачивания резервной копии.");
        }

        ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(normId, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!itemRes.Succeeded)
        {
            return ModuleResult<BackupDownloadMetadataDto>.Fail(itemRes.ErrorCode, itemRes.ErrorMessage!);
        }

        BackupItemDto item = itemRes.Value!;
        LinuxPathMetadata meta;
        try
        {
            meta = await _fileAccessor
                .GetPathMetadataAsync(item.ArtifactPath, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ModuleResult<BackupDownloadMetadataDto>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (!meta.Exists)
        {
            return ModuleResult<BackupDownloadMetadataDto>.Fail(
                ModuleErrorCode.NotFound,
                $"Артефакт резервной копии '{item.ArtifactPath}' не найден на диске.");
        }

        bool isDirStream = item.Kind is BackupKind.FolderRsync or BackupKind.SystemSnapshot ||
                           meta.Kind == LinuxPathKind.Directory;

        string defaultName = isDirStream ? $"{normId}.tar.gz" : $"{normId}.bin";
        string rawName = string.IsNullOrWhiteSpace(item.DownloadFileName) ? defaultName : item.DownloadFileName;
        string safeName = BackupValidators.SanitizeDownloadFileName(rawName);
        if (isDirStream && !safeName.EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase) && !safeName.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase))
        {
            safeName = $"{safeName}.tar.gz";
        }

        return ModuleResult<BackupDownloadMetadataDto>.Ok(new BackupDownloadMetadataDto(
            FileName: safeName,
            ContentLength: isDirStream ? null : meta.SizeBytes,
            IsDirectoryStream: isDirStream));
    }

    public async Task<ModuleResult> StreamBackupDownloadAsync(
        string backupId,
        Stream destination,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(session);

        if (!BackupValidators.ValidateId(backupId, "backupId", out string normId, out string? idErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, idErr!);
        }

        if (!BackupValidators.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для скачивания резервной копии.");
        }

        ModuleResult<BackupItemDto> itemRes = await ReadCatalogItemAsync(normId, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);
        if (!itemRes.Succeeded)
        {
            return ModuleResult.Fail(itemRes.ErrorCode, itemRes.ErrorMessage!);
        }

        BackupItemDto item = itemRes.Value!;
        LinuxPathMetadata meta;
        try
        {
            meta = await _fileAccessor
                .GetPathMetadataAsync(item.ArtifactPath, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (!meta.Exists)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.NotFound,
                $"Артефакт резервной копии '{item.ArtifactPath}' не найден на диске.");
        }

        string tempDir = $"/tmp/utools-backup-dl-{Guid.NewGuid():N}";
        string fifoPath = $"{tempDir}/stream.fifo";

        CommandResult mkdirRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "mkdir",
                Arguments = ["-m", "0700", "--", tempDir],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        if (!mkdirRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(mkdirRes, "Не удалось создать временный каталог для потокового скачивания.");
        }

        try
        {
            CommandResult mkfifoRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "mkfifo",
                    Arguments = ["-m", "0600", "--", fifoPath],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(5)
                },
                session,
                ct).ConfigureAwait(false);

            if (!mkfifoRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(mkfifoRes, "Не удалось создать именованный канал FIFO (mkfifo).");
            }

            bool isDirectory = item.Kind is BackupKind.FolderRsync or BackupKind.SystemSnapshot ||
                               meta.Kind == LinuxPathKind.Directory;

            string writerScript = isDirectory
                ? "tar --acls --xattrs --numeric-owner -czf - -C \"$1\" . > \"$2\""
                : "cat -- \"$1\" > \"$2\"";

            int readerOpened = 0;
            Task<CommandResult> writerTask = _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "/bin/sh",
                    Arguments = ["-c", writerScript, "sh", item.ArtifactPath, fifoPath],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Environment = BackupSystemTools.FullPathEnv,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromHours(6)
                },
                session,
                ct);

            // If writer fails before opening the FIFO for writing, unblock open(O_RDONLY) cleanly.
            _ = writerTask.ContinueWith(
                _ =>
                {
                    if (Volatile.Read(ref readerOpened) == 0)
                    {
                        TryUnblockFifo(fifoPath);
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            using CancellationTokenRegistration cancelReg = ct.Register(() =>
            {
                if (Volatile.Read(ref readerOpened) == 0)
                {
                    TryUnblockFifo(fifoPath);
                }
            });

            await using (var fifoStream = new FileStream(
                             fifoPath,
                             FileMode.Open,
                             FileAccess.Read,
                             FileShare.ReadWrite,
                             bufferSize: 65536,
                             useAsync: true))
            {
                Interlocked.Exchange(ref readerOpened, 1);

                if (!writerTask.IsCompleted || writerTask.Result.IsSuccess)
                {
                    await fifoStream.CopyToAsync(destination, 65536, ct).ConfigureAwait(false);
                    await destination.FlushAsync(ct).ConfigureAwait(false);
                }
            }

            CommandResult writerRes = await writerTask.ConfigureAwait(false);
            if (!writerRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(writerRes, "Ошибка при потоковой передаче резервной копии.");
            }

            return ModuleResult.Ok();
        }
        catch (OperationCanceledException)
        {
            return ModuleResult.Fail(ModuleErrorCode.Cancelled, "Скачивание резервной копии отменено.");
        }
        catch (Exception ex)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, $"Ошибка чтения потока резервной копии: {ex.Message}");
        }
        finally
        {
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "rm",
                    Arguments = ["-rf", "--", tempDir],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                CancellationToken.None).ConfigureAwait(false);
        }
    }

    internal async Task<SystemDiskTargetInfoDto?> GetSystemDiskTargetInfoAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        Task<CommandResult> findmntTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "findmnt",
                Arguments = ["-n", "-o", "SOURCE,FSTYPE", "/"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct);

        Task<CommandResult> dfTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "df",
                Arguments = ["-PB1", "/"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct);

        Task<CommandResult> lsblkTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "lsblk",
                Arguments = ["-J", "-b", "-o", "NAME,KNAME,PATH,PKNAME,TYPE,SIZE,MOUNTPOINT"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(8)
            },
            session,
            ct);

        await Task.WhenAll(findmntTask, dfTask, lsblkTask).ConfigureAwait(false);

        CommandResult findmntRes = await findmntTask.ConfigureAwait(false);
        CommandResult dfRes = await dfTask.ConfigureAwait(false);
        CommandResult lsblkRes = await lsblkTask.ConfigureAwait(false);

        string rootSource = string.Empty;
        string rootFs = string.Empty;

        if (findmntRes.IsSuccess && !string.IsNullOrWhiteSpace(findmntRes.StdOut))
        {
            string line = findmntRes.StdOut.Trim().Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
            string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 1)
            {
                rootSource = parts[0];
                int subvolIdx = rootSource.IndexOf('[');
                if (subvolIdx > 0)
                {
                    rootSource = rootSource[..subvolIdx];
                }
            }

            if (parts.Length >= 2)
            {
                rootFs = parts[1];
            }
        }

        long rootTotal = 0;
        long rootUsed = 0;
        long rootAvail = 0;
        if (dfRes.IsSuccess && !string.IsNullOrWhiteSpace(dfRes.StdOut))
        {
            string[] lines = dfRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length >= 2)
            {
                string[] cols = lines[^1].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length >= 4)
                {
                    if (string.IsNullOrEmpty(rootSource))
                    {
                        rootSource = cols[0];
                    }

                    long.TryParse(cols[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out rootTotal);
                    long.TryParse(cols[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out rootUsed);
                    long.TryParse(cols[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out rootAvail);
                }
            }
        }

        string physicalPath = string.Empty;
        string physicalName = string.Empty;
        long physicalSize = 0;

        if (lsblkRes.IsSuccess && !string.IsNullOrWhiteSpace(lsblkRes.StdOut))
        {
            (physicalPath, physicalName, physicalSize) = ResolvePhysicalDiskFromLsblkJson(lsblkRes.StdOut, rootSource);
        }

        if (string.IsNullOrEmpty(rootSource) && string.IsNullOrEmpty(physicalPath))
        {
            return null;
        }

        if (string.IsNullOrEmpty(physicalPath) && !string.IsNullOrEmpty(rootSource))
        {
            physicalPath = rootSource;
            int slash = rootSource.LastIndexOf('/');
            physicalName = slash >= 0 ? rootSource[(slash + 1)..] : rootSource;
        }

        return new SystemDiskTargetInfoDto(
            RootMountSource: rootSource,
            RootFilesystem: rootFs,
            PhysicalDiskPath: physicalPath,
            PhysicalDiskName: physicalName,
            PhysicalDiskSizeBytes: physicalSize,
            RootTotalBytes: rootTotal,
            RootUsedBytes: rootUsed,
            RootAvailableBytes: rootAvail);
    }

    internal async Task<List<BackupItemDto>> LoadAllCatalogItemsAsync(
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        return await LoadJsonDirectoryAsync<BackupItemDto>(StoragePaths.ItemsDir, session, privilegeMode, ct).ConfigureAwait(false);
    }

    private async Task<List<BackupScheduleDto>> LoadAllSchedulesRawAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        return await LoadJsonDirectoryAsync<BackupScheduleDto>(
            StoragePaths.SchedulesDir,
            session,
            CommandPrivilegeMode.CurrentProcess,
            ct).ConfigureAwait(false);
    }

    private async Task<Dictionary<string, BackupScheduleStatusDto>> LoadAllScheduleStatusesAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        List<BackupScheduleStatusDto> list = await LoadJsonDirectoryAsync<BackupScheduleStatusDto>(
            StoragePaths.StatusDir,
            session,
            CommandPrivilegeMode.CurrentProcess,
            ct).ConfigureAwait(false);

        var dict = new Dictionary<string, BackupScheduleStatusDto>(StringComparer.Ordinal);
        foreach (BackupScheduleStatusDto status in list)
        {
            if (!string.IsNullOrWhiteSpace(status.ScheduleId))
            {
                dict[status.ScheduleId] = status;
            }
        }

        return dict;
    }

    private async Task<List<T>> LoadJsonDirectoryAsync<T>(
        string directoryPath,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        var items = new List<T>();
        CommandResult findRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "/bin/sh",
                Arguments =
                [
                    "-c",
                    "if [ -d \"$1\" ]; then find \"$1\" -maxdepth 1 -type f -name '*.json'; fi",
                    "sh",
                    directoryPath
                ],
                PrivilegeMode = privilegeMode,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (!findRes.IsSuccess || string.IsNullOrWhiteSpace(findRes.StdOut))
        {
            return items;
        }

        string[] files = findRes.StdOut
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(f => f.Trim())
            .Where(f => f.StartsWith('/'))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        foreach (string file in files)
        {
            try
            {
                string? content = await _fileAccessor
                    .ReadTextFileAsync(file, session, privilegeMode, ct)
                    .ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(content))
                {
                    continue;
                }

                T? parsed = JsonSerializer.Deserialize<T>(content, BackupJson.Options);
                if (parsed is not null)
                {
                    items.Add(parsed);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Skip unreadable or malformed JSON metadata files without failing the entire listing.
            }
        }

        return items;
    }

    private async Task<ModuleResult<BackupItemDto>> ReadCatalogItemAsync(
        string backupId,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        string path = StoragePaths.GetItemJsonPath(backupId);
        string? json;
        try
        {
            json = await _fileAccessor.ReadTextFileAsync(path, session, privilegeMode, ct).ConfigureAwait(false);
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
            return ModuleResult<BackupItemDto>.Fail(ModuleErrorCode.CommandFailed, $"Повреждённый JSON копии '{backupId}': {ex.Message}");
        }
    }

    private async Task<BackupScheduleStatusDto?> ReadScheduleStatusSafeAsync(
        string scheduleId,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            string? json = await _fileAccessor
                .ReadTextFileAsync(StoragePaths.GetStatusJsonPath(scheduleId), session, CommandPrivilegeMode.CurrentProcess, ct)
                .ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return null;
            }

            return JsonSerializer.Deserialize<BackupScheduleStatusDto>(json, BackupJson.Options);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    private async Task<(bool IsActive, DateTimeOffset? NextRunAtUtc)> QuerySystemdTimerStateAsync(
        string scheduleId,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string timerUnit = StoragePaths.GetSystemdTimerName(scheduleId);
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "systemctl",
                Arguments = ["show", "--property=ActiveState,NextElapseUSecRealtime", "--", timerUnit],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = BackupSystemTools.FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return (false, null);
        }

        bool isActive = false;
        DateTimeOffset? nextRun = null;

        foreach (string rawLine in res.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal)
                     .Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = rawLine.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = rawLine[..eq].Trim();
            string val = rawLine[(eq + 1)..].Trim();

            if (key.Equals("ActiveState", StringComparison.Ordinal))
            {
                isActive = val.Equals("active", StringComparison.OrdinalIgnoreCase);
            }
            else if (key.Equals("NextElapseUSecRealtime", StringComparison.Ordinal))
            {
                nextRun = BackupCalendarCodec.TryParseSystemdTimestamp(val);
            }
        }

        return (isActive, nextRun);
    }

    private async Task<ModuleResult> EnsureStorageDirectoriesAsync(UserExecutionSession session, CancellationToken ct)
    {
        string[] dirs =
        [
            StoragePaths.ConfigRoot.TrimEnd('/'),
            StoragePaths.SchedulesDir,
            StoragePaths.RunnersDir,
            StoragePaths.StateRoot.TrimEnd('/'),
            StoragePaths.ItemsDir,
            StoragePaths.StatusDir,
            StoragePaths.FingerprintDir
        ];

        foreach (string dir in dirs)
        {
            FileWriteResult res = await _fileAccessor
                .EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            if (!res.Success)
            {
                return ModuleResult.FromFileWriteResult(res, $"Не удалось создать системный каталог '{dir}'.");
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> WriteScheduleFilesAsync(
        BackupScheduleDto schedule,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string scheduleJson = JsonSerializer.Serialize(schedule, BackupJson.Options);
        string runnerScript = BackupShellScriptBuilder.BuildRunnerScript(schedule, StoragePaths);
        string serviceUnit = BackupShellScriptBuilder.BuildSystemdServiceUnit(schedule, StoragePaths);
        string timerUnit = BackupShellScriptBuilder.BuildSystemdTimerUnit(schedule);

        AtomicFileWriteRequest[] writes =
        [
            new AtomicFileWriteRequest(
                TargetPath: StoragePaths.GetScheduleJsonPath(schedule.ScheduleId),
                Content: scheduleJson,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            new AtomicFileWriteRequest(
                TargetPath: StoragePaths.GetRunnerScriptPath(schedule.ScheduleId),
                Content: runnerScript,
                OctalPermissions: "0755",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            new AtomicFileWriteRequest(
                TargetPath: StoragePaths.GetSystemdServicePath(schedule.ScheduleId),
                Content: serviceUnit,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            new AtomicFileWriteRequest(
                TargetPath: StoragePaths.GetSystemdTimerPath(schedule.ScheduleId),
                Content: timerUnit,
                OctalPermissions: "0644",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo)
        ];

        foreach (AtomicFileWriteRequest req in writes)
        {
            FileWriteResult res = await _fileAccessor.WriteTextFileAtomicAsync(req, session, ct).ConfigureAwait(false);
            if (!res.Success)
            {
                return ModuleResult.FromFileWriteResult(res, $"Не удалось записать файл '{req.TargetPath}'.");
            }
        }

        return ModuleResult.Ok();
    }

    private static string ResolveArtifactPathFromSidecar(string sidecarPath, string? fallbackArtifact)
    {
        if (sidecarPath.EndsWith("/.utools-backup.json", StringComparison.Ordinal))
        {
            return sidecarPath[..^"/.utools-backup.json".Length];
        }

        if (sidecarPath.EndsWith(".utools.json", StringComparison.Ordinal))
        {
            return sidecarPath[..^".utools.json".Length];
        }

        return fallbackArtifact ?? sidecarPath;
    }

    private static void TryUnblockFifo(string fifoPath)
    {
        try
        {
            using var dummy = new FileStream(fifoPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        }
        catch
        {
            // Ignore cleanup race if FIFO was already removed or opened.
        }
    }

    private sealed record LsblkFlatNode(
        string Name,
        string KName,
        string Path,
        string? PkName,
        string Type,
        long SizeBytes,
        string? MountPoint);

    private static (string PhysicalPath, string PhysicalName, long PhysicalSizeBytes) ResolvePhysicalDiskFromLsblkJson(
        string json,
        string rootMountSource)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("blockdevices", out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
            {
                return (string.Empty, string.Empty, 0);
            }

            var nodes = new List<LsblkFlatNode>();
            var parentMap = new Dictionary<string, string>(StringComparer.Ordinal);
            void Collect(JsonElement el, string? parentKey)
            {
                string name = GetStr(el, "name");
                string kname = GetStr(el, "kname");
                string path = GetStr(el, "path");
                string? pkname = el.TryGetProperty("pkname", out JsonElement pkEl) && pkEl.ValueKind == JsonValueKind.String
                    ? pkEl.GetString()
                    : null;
                string type = GetStr(el, "type");
                long size = GetLong(el, "size");
                string? mp = el.TryGetProperty("mountpoint", out JsonElement mpEl) && mpEl.ValueKind == JsonValueKind.String
                    ? mpEl.GetString()
                    : null;

                string key = !string.IsNullOrEmpty(kname) ? kname : name;
                if (!string.IsNullOrEmpty(key))
                {
                    nodes.Add(new LsblkFlatNode(
                        name,
                        kname,
                        string.IsNullOrEmpty(path) ? $"/dev/{key}" : path,
                        pkname,
                        type,
                        size,
                        mp));

                    if (!string.IsNullOrEmpty(parentKey))
                    {
                        parentMap[key] = parentKey;
                    }
                }

                if (el.TryGetProperty("children", out JsonElement children) && children.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement child in children.EnumerateArray())
                    {
                        if (child.ValueKind == JsonValueKind.Object)
                        {
                            Collect(child, key);
                        }
                    }
                }
            }

            foreach (JsonElement root in arr.EnumerateArray())
            {
                if (root.ValueKind == JsonValueKind.Object)
                {
                    Collect(root, null);
                }
            }

            var byKey = new Dictionary<string, LsblkFlatNode>(StringComparer.Ordinal);
            foreach (LsblkFlatNode n in nodes)
            {
                string k = !string.IsNullOrEmpty(n.KName) ? n.KName : n.Name;
                if (!string.IsNullOrEmpty(k))
                {
                    byKey.TryAdd(k, n);
                }
            }

            LsblkFlatNode? rootNode = nodes.FirstOrDefault(n =>
                string.Equals(n.Path, rootMountSource, StringComparison.Ordinal) ||
                string.Equals($"/dev/{n.Name}", rootMountSource, StringComparison.Ordinal) ||
                string.Equals(n.MountPoint, "/", StringComparison.Ordinal));

            if (rootNode is null)
            {
                return (string.Empty, string.Empty, 0);
            }

            LsblkFlatNode current = rootNode;
            var visited = new HashSet<string>(StringComparer.Ordinal);
            while (true)
            {
                string curKey = !string.IsNullOrEmpty(current.KName) ? current.KName : current.Name;
                if (!visited.Add(curKey))
                {
                    break;
                }

                if (current.Type.Equals("disk", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                if (!string.IsNullOrEmpty(current.PkName) && byKey.TryGetValue(current.PkName, out LsblkFlatNode? pkParent))
                {
                    current = pkParent;
                    continue;
                }

                if (parentMap.TryGetValue(curKey, out string? treeParentKey) && byKey.TryGetValue(treeParentKey, out LsblkFlatNode? treeParent))
                {
                    current = treeParent;
                    continue;
                }

                break;
            }

            string diskName = !string.IsNullOrEmpty(current.Name) ? current.Name : current.KName;
            string diskPath = !string.IsNullOrEmpty(current.Path) ? current.Path : $"/dev/{diskName}";
            return (diskPath, diskName, current.SizeBytes);
        }
        catch (JsonException)
        {
            return (string.Empty, string.Empty, 0);
        }
    }

    private static string GetStr(JsonElement el, string prop)
    {
        return el.TryGetProperty(prop, out JsonElement val) && val.ValueKind == JsonValueKind.String
            ? val.GetString() ?? string.Empty
            : string.Empty;
    }

    private static long GetLong(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out JsonElement val))
        {
            return 0;
        }

        if (val.ValueKind == JsonValueKind.Number && val.TryGetInt64(out long n))
        {
            return n;
        }

        if (val.ValueKind == JsonValueKind.String &&
            long.TryParse(val.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long s))
        {
            return s;
        }

        return 0;
    }
}
