using System.Collections.Concurrent;
using System.Globalization;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Disks.Internal;

namespace UTools.Modules.Disks;

/// <summary>
/// Manages Linux disks, partitions, filesystems, mounts, /etc/fstab, loop images, mdadm RAID arrays, and S.M.A.R.T. health.
/// </summary>
public sealed partial class LinuxDiskManagementService : IDiskManagementService
{
    private const string FstabPath = "/etc/fstab";
    private const string ProcMdstatPath = "/proc/mdstat";
    private const string ProcMountInfoPath = "/proc/self/mountinfo";
    private static readonly TimeSpan SmartSummaryCacheTtl = TimeSpan.FromSeconds(10);

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly ConcurrentDictionary<string, CachedSmartSummary> _smartCache = new(StringComparer.Ordinal);

    [GeneratedRegex(@"^(.+?)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex DfPosixBytesLineRegex();

    [GeneratedRegex(@"^(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex DfPosixInodesLineRegex();

    public LinuxDiskManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public async Task<ModuleResult<DiskToolCapabilitiesDto>> GetCapabilitiesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        Dictionary<string, string?> tools = await DiskSystemTools
            .ProbeToolsAsync(_commandRunner, DiskFilesystemCatalog.GetAllProbeBinaries(), session, ct)
            .ConfigureAwait(false);

        return ModuleResult<DiskToolCapabilitiesDto>.Ok(new DiskToolCapabilitiesDto(
            HasParted: HasTool(tools, "parted"),
            HasSfdisk: HasTool(tools, "sfdisk"),
            HasSmartctl: HasTool(tools, "smartctl"),
            HasMdadm: HasTool(tools, "mdadm"),
            HasLosetup: HasTool(tools, "losetup"),
            HasFuser: HasTool(tools, "fuser"),
            HasLsof: HasTool(tools, "lsof"),
            HasUdisksctl: HasTool(tools, "udisksctl"),
            HasMountCifs: HasTool(tools, "mount.cifs"),
            HasMountNfs: HasTool(tools, "mount.nfs") || HasTool(tools, "mount.nfs4"),
            Filesystems: DiskFilesystemCatalog.BuildSupportList(tools)));
    }

    public async Task<ModuleResult<IReadOnlyList<DiskSummaryDto>>> GetDisksAsync(
        UserExecutionSession session,
        bool forceRefresh = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (forceRefresh)
        {
            _smartCache.Clear();
        }

        Task<ModuleResult<IReadOnlyList<LsblkRawNode>>> lsblkTask = LoadLsblkTreeAsync(session, ct);
        Task<IReadOnlyList<FstabRecordDto>> fstabTask = ReadFstabSafeAsync(session, ct);
        Task<MountInfoLookup> mountInfoTask = ReadMountInfoSafeAsync(session, ct);

        await Task.WhenAll(lsblkTask, fstabTask, mountInfoTask).ConfigureAwait(false);

        ModuleResult<IReadOnlyList<LsblkRawNode>> lsblkRes = await lsblkTask.ConfigureAwait(false);
        if (!lsblkRes.Succeeded)
        {
            return ModuleResult<IReadOnlyList<DiskSummaryDto>>.Fail(lsblkRes.ErrorCode, lsblkRes.ErrorMessage!);
        }

        IReadOnlyList<LsblkRawNode> roots = lsblkRes.Value!;
        IReadOnlyList<FstabRecordDto> fstabRecords = await fstabTask.ConfigureAwait(false);
        MountInfoLookup mountInfo = await mountInfoTask.ConfigureAwait(false);

        IReadOnlyList<LsblkRawNode> topLevel = LsblkJsonParser.CollectTopLevelDiskNodes(roots);
        var sysfsByKname = new ConcurrentDictionary<string, DiskSysfsInfo>(StringComparer.Ordinal);
        var smartByPath = new ConcurrentDictionary<string, DiskSmartSummary>(StringComparer.Ordinal);

        bool canAttemptSudoForSmart = DiskSystemTools.CanAttemptSudoForRead(session);
        string? smartctlBin = canAttemptSudoForSmart
            ? await DiskSystemTools.ResolveToolAsync(_commandRunner, "smartctl", session, ct).ConfigureAwait(false)
            : null;

        var tasks = new List<Task>(topLevel.Count * 2);
        foreach (LsblkRawNode node in topLevel)
        {
            string kname = !string.IsNullOrEmpty(node.KName) ? node.KName : node.Name;
            if (node.SizeBytes <= 0 || LsblkJsonParser.IsIgnoredVirtualBlockName(kname))
            {
                continue;
            }

            bool isLoop = LsblkJsonParser.IsLoopNode(node, kname);
            bool isRaid = LsblkJsonParser.IsRaidNode(node);
            bool isMmc = kname.StartsWith("mmcblk", StringComparison.OrdinalIgnoreCase);

            tasks.Add(Task.Run(async () =>
            {
                DiskSysfsInfo sysfs = await ReadSysfsForDiskAsync(kname, isLoop, isMmc, session, ct).ConfigureAwait(false);
                sysfsByKname[kname] = sysfs;
            }, ct));

            if (!isLoop && !isRaid && !isMmc && smartctlBin is not null)
            {
                string devPath = LsblkJsonParser.NormalizeDevicePath(node);
                tasks.Add(Task.Run(async () =>
                {
                    DiskSmartSummary summary = await GetCachedSmartSummaryAsync(
                        smartctlBin,
                        devPath,
                        forceRefresh,
                        session,
                        ct).ConfigureAwait(false);
                    smartByPath[devPath] = summary;
                }, ct));
            }
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);

        IReadOnlyList<DiskSummaryDto> summaries = LsblkJsonParser.BuildDiskSummaries(
            roots,
            sysfsByKname,
            smartByPath,
            fstabRecords,
            mountInfo.MountPointsByDevice,
            canAttemptSudoForSmart: canAttemptSudoForSmart,
            hasSmartctl: !canAttemptSudoForSmart || smartctlBin is not null);

        return ModuleResult<IReadOnlyList<DiskSummaryDto>>.Ok(summaries);
    }

    public async Task<ModuleResult<DiskSummaryDto>> GetDiskDetailsAsync(
        string diskDevicePath,
        UserExecutionSession session,
        bool forceRefresh = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(diskDevicePath, out string normPath, out string? err))
        {
            return ModuleResult<DiskSummaryDto>.Fail(ModuleErrorCode.ValidationError, err!);
        }

        ModuleResult<IReadOnlyList<DiskSummaryDto>> listRes = await GetDisksAsync(session, forceRefresh, ct).ConfigureAwait(false);
        if (!listRes.Succeeded)
        {
            return ModuleResult<DiskSummaryDto>.Fail(listRes.ErrorCode, listRes.ErrorMessage!);
        }

        DiskSummaryDto? match = listRes.Value!.FirstOrDefault(d =>
            string.Equals(d.DevicePath, normPath, StringComparison.Ordinal) ||
            string.Equals("/dev/" + d.Name, normPath, StringComparison.Ordinal));

        if (match is null)
        {
            return ModuleResult<DiskSummaryDto>.Fail(ModuleErrorCode.NotFound, $"Диск '{normPath}' не найден.");
        }

        return ModuleResult<DiskSummaryDto>.Ok(match);
    }

    public async Task<ModuleResult> InitializePartitionTableAsync(
        DiskInitializeTableRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(request.DiskDevicePath, out string diskPath, out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (request.TableKind is not (PartitionTableKind.Gpt or PartitionTableKind.Mbr))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Инициализация поддерживается только для таблиц разделов GPT или MBR.");
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для разметки диска.");
        }

        ModuleResult<DiskSummaryDto> diskRes = await GetDiskDetailsAsync(diskPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!diskRes.Succeeded)
        {
            return ModuleResult.Fail(diskRes.ErrorCode, diskRes.ErrorMessage!);
        }

        DiskSummaryDto disk = diskRes.Value!;
        if (disk.IsSystemProtected)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                disk.ProtectionReason ?? $"Диск '{diskPath}' является системным и защищён от переразметки.");
        }

        if (disk.IsReadOnly)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Диск '{diskPath}' доступен только для чтения.");
        }

        if (disk.Partitions.Any(p => p.IsMounted))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"На диске '{diskPath}' есть смонтированные разделы. Сначала размонтируйте их.");
        }

        if (!disk.CanInitializeTable)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Диск '{diskPath}' сейчас используется или недоступен для инициализации таблицы разделов.");
        }

        string? partedBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "parted", session, ct).ConfigureAwait(false);
        string? sfdiskBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "sfdisk", session, ct).ConfigureAwait(false);
        if (partedBin is null && sfdiskBin is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Для создания таблицы разделов требуется утилита parted или sfdisk.");
        }

        string? wipefsBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "wipefs", session, ct).ConfigureAwait(false);
        if (wipefsBin is not null)
        {
            CommandResult wipeRes = await RunPrivilegedAsync(wipefsBin, ["-a", "--", diskPath], session, ct).ConfigureAwait(false);
            if (!wipeRes.IsSuccess &&
                (wipeRes.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied))
            {
                return ModuleResult.FromCommandResult(wipeRes, $"Не удалось очистить сигнатуры диска '{diskPath}'.");
            }
        }

        CommandResult labelRes;
        if (partedBin is not null)
        {
            string labelType = request.TableKind == PartitionTableKind.Gpt ? "gpt" : "msdos";
            labelRes = await RunPrivilegedAsync(partedBin, ["-s", "--", diskPath, "mklabel", labelType], session, ct).ConfigureAwait(false);
        }
        else
        {
            string script = request.TableKind == PartitionTableKind.Gpt ? "label: gpt\n" : "label: dos\n";
            labelRes = await RunPrivilegedAsync(
                sfdiskBin!,
                ["--wipe", "always", "--wipe-partitions", "always", "--", diskPath],
                session,
                ct,
                standardInput: script).ConfigureAwait(false);
        }

        if (!labelRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(labelRes, $"Не удалось создать таблицу разделов на '{diskPath}'.");
        }

        await RefreshKernelPartitionTableAsync(diskPath, session, ct).ConfigureAwait(false);
        _smartCache.TryRemove(diskPath, out _);
        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<DiskPartitionDto>> CreatePartitionAsync(
        DiskCreatePartitionRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(request.DiskDevicePath, out string diskPath, out string? diskErr))
        {
            return ModuleResult<DiskPartitionDto>.Fail(ModuleErrorCode.ValidationError, diskErr!);
        }

        if (request.UnallocatedStartBytes < 0)
        {
            return ModuleResult<DiskPartitionDto>.Fail(ModuleErrorCode.ValidationError, "Смещение начала раздела не может быть отрицательным.");
        }

        if (request.SizeBytes < DiskPathValidator.MinPartitionOrGapBytes)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                "Минимальный размер создаваемого раздела составляет 4 МиБ (4 194 304 байт).");
        }

        string? canonicalFs = null;
        string? normalizedLabel = null;
        string? mkfsPath = null;

        if (!string.IsNullOrWhiteSpace(request.FormatFilesystem))
        {
            if (!DiskPathValidator.ValidateFilesystemName(request.FormatFilesystem, out canonicalFs, out string? fsErr))
            {
                return ModuleResult<DiskPartitionDto>.Fail(ModuleErrorCode.ValidationError, fsErr!);
            }

            if (!DiskPathValidator.ValidateLabel(canonicalFs, request.Label, out normalizedLabel, out string? labelErr))
            {
                return ModuleResult<DiskPartitionDto>.Fail(ModuleErrorCode.ValidationError, labelErr!);
            }

            mkfsPath = await ResolveMkfsBinaryAsync(canonicalFs, session, ct).ConfigureAwait(false);
            if (mkfsPath is null)
            {
                return ModuleResult<DiskPartitionDto>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Утилита форматирования для файловой системы '{canonicalFs}' не установлена.");
            }
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для создания разделов.");
        }

        ModuleResult<DiskSummaryDto> diskRes = await GetDiskDetailsAsync(diskPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!diskRes.Succeeded)
        {
            return ModuleResult<DiskPartitionDto>.Fail(diskRes.ErrorCode, diskRes.ErrorMessage!);
        }

        DiskSummaryDto disk = diskRes.Value!;
        if (disk.IsSystemProtected)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ProtectedResource,
                disk.ProtectionReason ?? $"Диск '{diskPath}' защищён от изменения таблицы разделов.");
        }

        if (disk.IsReadOnly)
        {
            return ModuleResult<DiskPartitionDto>.Fail(ModuleErrorCode.ValidationError, $"Диск '{diskPath}' доступен только для чтения.");
        }

        if (disk.PartitionTable is PartitionTableKind.None or PartitionTableKind.Other)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"На диске '{diskPath}' отсутствует таблица разделов GPT или MBR. Сначала инициализируйте таблицу разделов.");
        }

        if (disk.PartitionTable == PartitionTableKind.Mbr &&
            disk.Partitions.Count(p => p.PartitionNumber is >= 1 and <= 4) >= 4)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                "Таблица разделов MBR уже содержит максимум 4 первичных раздела.");
        }

        DiskLayoutSegmentDto? targetSegment = disk.Segments.FirstOrDefault(s =>
            s.Kind == DiskSegmentKind.Unallocated &&
            request.UnallocatedStartBytes >= s.StartBytes &&
            request.UnallocatedStartBytes < s.StartBytes + s.SizeBytes);

        if (targetSegment is null)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                "Указанное смещение не соответствует свободной неразмеченной области на диске.");
        }

        long sectorSize = disk.LogicalSectorSize > 0 ? disk.LogicalSectorSize : 512L;
        const long alignBytes = 1_048_576L; // 1 MiB
        long segEnd = targetSegment.StartBytes + targetSegment.SizeBytes;
        long maxDiskEnd = disk.PartitionTable == PartitionTableKind.Gpt
            ? Math.Max(0L, disk.SizeBytes - 34L * sectorSize)
            : disk.SizeBytes;
        long maxAllowedEnd = Math.Min(segEnd, maxDiskEnd);

        long alignedStartBytes = ((request.UnallocatedStartBytes + alignBytes - 1) / alignBytes) * alignBytes;
        long startSector = Math.Max(2048L, alignedStartBytes / sectorSize);
        long actualStartBytes = startSector * sectorSize;

        long requestedEndBytes = request.UnallocatedStartBytes + request.SizeBytes;
        long endBytes = Math.Min(requestedEndBytes, maxAllowedEnd);
        long endSector = (endBytes / sectorSize) - 1;
        long sectorCount = endSector - startSector + 1;

        if (actualStartBytes >= maxAllowedEnd || sectorCount * sectorSize < 1_048_576L)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                "Выбранная область слишком мала для выровненного раздела (требуется не менее 1 МиБ после выравнивания).");
        }

        string? sfdiskBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "sfdisk", session, ct).ConfigureAwait(false);
        string? partedBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "parted", session, ct).ConfigureAwait(false);
        if (sfdiskBin is null && partedBin is null)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.DependencyConflict,
                "Для создания раздела требуется утилита sfdisk или parted.");
        }

        var beforeDevicePaths = disk.Partitions.Select(p => p.DevicePath).ToHashSet(StringComparer.Ordinal);

        CommandResult createRes;
        if (sfdiskBin is not null)
        {
            string sfdiskInput = string.Create(CultureInfo.InvariantCulture, $"start={startSector}, size={sectorCount}\n");
            createRes = await RunPrivilegedAsync(
                sfdiskBin,
                ["--no-reread", "--append", "--", diskPath],
                session,
                ct,
                standardInput: sfdiskInput).ConfigureAwait(false);
        }
        else
        {
            string partTypeOrName = disk.PartitionTable == PartitionTableKind.Mbr ? "primary" : "data";
            createRes = await RunPrivilegedAsync(
                partedBin!,
                ["-s", "--align", "none", "--", diskPath, "unit", "s", "mkpart", partTypeOrName, $"{startSector}s", $"{endSector}s"],
                session,
                ct).ConfigureAwait(false);
        }

        if (!createRes.IsSuccess)
        {
            return ModuleResult<DiskPartitionDto>.FromCommandResult(createRes, $"Не удалось создать раздел на '{diskPath}'.");
        }

        await RefreshKernelPartitionTableAsync(diskPath, session, ct).ConfigureAwait(false);

        ModuleResult<DiskSummaryDto> reloadRes = await GetDiskDetailsAsync(diskPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!reloadRes.Succeeded)
        {
            return ModuleResult<DiskPartitionDto>.Fail(reloadRes.ErrorCode, reloadRes.ErrorMessage!);
        }

        DiskPartitionDto? newPartition = reloadRes.Value!.Partitions
            .FirstOrDefault(p => !beforeDevicePaths.Contains(p.DevicePath))
            ?? reloadRes.Value.Partitions
                .OrderBy(p => Math.Abs(p.StartBytes - actualStartBytes))
                .FirstOrDefault();

        if (newPartition is null)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.CommandFailed,
                "Раздел создан в таблице, но ядро не обнаружило новое блочное устройство.");
        }

        if (canonicalFs is not null && mkfsPath is not null)
        {
            string? wipefsBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "wipefs", session, ct).ConfigureAwait(false);
            if (wipefsBin is not null)
            {
                await RunPrivilegedAsync(wipefsBin, ["-a", "--", newPartition.DevicePath], session, ct).ConfigureAwait(false);
            }

            IReadOnlyList<string> mkfsArgs = DiskFilesystemCatalog.BuildFormatArguments(canonicalFs, newPartition.DevicePath, normalizedLabel);
            CommandResult mkfsRes = await RunPrivilegedAsync(
                mkfsPath,
                mkfsArgs,
                session,
                ct,
                timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

            if (!mkfsRes.IsSuccess)
            {
                return ModuleResult<DiskPartitionDto>.FromCommandResult(
                    mkfsRes,
                    $"Раздел {newPartition.DevicePath} создан, но форматирование в {canonicalFs} завершилось с ошибкой.");
            }

            await SettleUdevAsync(session, ct).ConfigureAwait(false);

            ModuleResult<DiskSummaryDto> afterFmtRes = await GetDiskDetailsAsync(diskPath, session, forceRefresh: true, ct).ConfigureAwait(false);
            if (afterFmtRes.Succeeded)
            {
                DiskPartitionDto? refreshed = afterFmtRes.Value!.Partitions.FirstOrDefault(p =>
                    string.Equals(p.DevicePath, newPartition.DevicePath, StringComparison.Ordinal));
                if (refreshed is not null)
                {
                    newPartition = refreshed;
                }
            }
        }

        _smartCache.TryRemove(diskPath, out _);
        return ModuleResult<DiskPartitionDto>.Ok(newPartition);
    }

    public async Task<ModuleResult> DeletePartitionAsync(
        string partitionDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(partitionDevicePath, out string partPath, out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для удаления разделов.");
        }

        ModuleResult<(DiskSummaryDto Disk, DiskPartitionDto Partition)> findRes =
            await FindPartitionAsync(partPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!findRes.Succeeded)
        {
            return ModuleResult.Fail(findRes.ErrorCode, findRes.ErrorMessage!);
        }

        (DiskSummaryDto disk, DiskPartitionDto part) = findRes.Value;
        if (part.IsSystemProtected)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                part.ProtectionReason ?? $"Системный раздел '{partPath}' защищён от удаления.");
        }

        if (part.IsMounted)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Раздел '{partPath}' сейчас смонтирован ({part.PrimaryMountPoint}). Сначала размонтируйте его.");
        }

        if (part.PartitionNumber <= 0)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Не удалось определить номер раздела для '{partPath}'.");
        }

        string? partedBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "parted", session, ct).ConfigureAwait(false);
        string? sfdiskBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "sfdisk", session, ct).ConfigureAwait(false);
        if (partedBin is null && sfdiskBin is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Для удаления раздела требуется утилита parted или sfdisk.");
        }

        string? wipefsBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "wipefs", session, ct).ConfigureAwait(false);
        if (wipefsBin is not null && part.Role != DiskPartitionRole.ExtendedContainer)
        {
            await RunPrivilegedAsync(wipefsBin, ["-a", "--", partPath], session, ct).ConfigureAwait(false);
        }

        CommandResult delRes = partedBin is not null
            ? await RunPrivilegedAsync(
                partedBin,
                ["-s", "--", disk.DevicePath, "rm", part.PartitionNumber.ToString(CultureInfo.InvariantCulture)],
                session,
                ct).ConfigureAwait(false)
            : await RunPrivilegedAsync(
                sfdiskBin!,
                ["--no-reread", "--delete", "--", disk.DevicePath, part.PartitionNumber.ToString(CultureInfo.InvariantCulture)],
                session,
                ct).ConfigureAwait(false);

        if (!delRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(delRes, $"Не удалось удалить раздел '{partPath}'.");
        }

        await RefreshKernelPartitionTableAsync(disk.DevicePath, session, ct).ConfigureAwait(false);
        _smartCache.TryRemove(disk.DevicePath, out _);
        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> SetPartitionLabelAsync(
        DiskSetLabelRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(request.PartitionDevicePath, out string partPath, out string? pathErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, pathErr!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для изменения метки тома.");
        }

        ModuleResult<(DiskSummaryDto Disk, DiskPartitionDto Partition)> findRes =
            await FindPartitionAsync(partPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!findRes.Succeeded)
        {
            return ModuleResult.Fail(findRes.ErrorCode, findRes.ErrorMessage!);
        }

        (_, DiskPartitionDto part) = findRes.Value;
        if (part.IsSystemProtected)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                part.ProtectionReason ?? $"Системный раздел '{partPath}' защищён от изменения метки.");
        }

        if (string.IsNullOrWhiteSpace(part.Filesystem))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"На разделе '{partPath}' отсутствует файловая система.");
        }

        if (!DiskPathValidator.ValidateFilesystemName(part.Filesystem, out string canonicalFs, out string? fsErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, fsErr!);
        }

        if (!DiskFilesystemCatalog.TryGet(canonicalFs, out DiskFilesystemDescriptor? desc) || desc is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Файловая система '{canonicalFs}' не поддерживается.");
        }

        if (desc.LabelBinaries.Length == 0)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Изменение метки существующего тома для '{canonicalFs}' не поддерживается (задаётся при форматировании).");
        }

        if (!DiskPathValidator.ValidateLabel(canonicalFs, request.NewLabel, out string? cleanLabel, out string? labelErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, labelErr!);
        }

        string effectiveLabel = cleanLabel ?? string.Empty;
        if (desc.RequiresUnmountToLabel && part.IsMounted)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Для изменения метки файловой системы '{canonicalFs}' необходимо сначала размонтировать раздел '{partPath}'.");
        }

        string? labelBin = null;
        string? labelBinName = null;
        foreach (string candidate in desc.LabelBinaries)
        {
            labelBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, candidate, session, ct).ConfigureAwait(false);
            if (labelBin is not null)
            {
                labelBinName = candidate;
                break;
            }
        }

        if (labelBin is null || labelBinName is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Утилита задания метки для '{canonicalFs}' ({string.Join('/', desc.LabelBinaries)}) не установлена.");
        }

        IReadOnlyList<string> args = BuildLabelCommandArgs(canonicalFs, labelBinName, part, effectiveLabel);
        CommandResult labelRes = await RunPrivilegedAsync(labelBin, args, session, ct).ConfigureAwait(false);
        if (!labelRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(labelRes, $"Не удалось изменить метку тома '{partPath}'.");
        }

        await SettleUdevAsync(session, ct).ConfigureAwait(false);
        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<DiskPartitionDto>> GrowPartitionAsync(
        DiskGrowPartitionRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(request.PartitionDevicePath, out string partPath, out string? pathErr))
        {
            return ModuleResult<DiskPartitionDto>.Fail(ModuleErrorCode.ValidationError, pathErr!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для расширения раздела.");
        }

        ModuleResult<(DiskSummaryDto Disk, DiskPartitionDto Partition)> findRes =
            await FindPartitionAsync(partPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!findRes.Succeeded)
        {
            return ModuleResult<DiskPartitionDto>.Fail(findRes.ErrorCode, findRes.ErrorMessage!);
        }

        (DiskSummaryDto disk, DiskPartitionDto part) = findRes.Value;
        if (part.IsSystemProtected)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ProtectedResource,
                part.ProtectionReason ?? $"Системный раздел '{partPath}' защищён от изменения границ.");
        }

        if (part.Role != DiskPartitionRole.Normal)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                "Расширение поддерживается только для обычных разделов данных.");
        }

        if (part.MaxGrowableAdditionalBytes < DiskPathValidator.MinPartitionOrGapBytes)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"После раздела '{partPath}' недостаточно свободного места (требуется минимум 4 МиБ) для расширения.");
        }

        long additionalBytes = request.TargetAdditionalBytes ?? part.MaxGrowableAdditionalBytes;
        if (additionalBytes < DiskPathValidator.MinPartitionOrGapBytes || additionalBytes > part.MaxGrowableAdditionalBytes)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Дополнительный размер должен быть в диапазоне от 4 МиБ до {part.MaxGrowableAdditionalBytes} байт.");
        }

        string? canonicalFs = null;
        if (!string.IsNullOrWhiteSpace(part.Filesystem))
        {
            if (!DiskPathValidator.ValidateFilesystemName(part.Filesystem, out canonicalFs, out _) ||
                !DiskFilesystemCatalog.TryGet(canonicalFs, out DiskFilesystemDescriptor? fsDesc) ||
                fsDesc is null)
            {
                return ModuleResult<DiskPartitionDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Расширение файловой системы '{part.Filesystem}' не поддерживается.");
            }

            if (part.IsMounted && !fsDesc.SupportsOnlineGrow)
            {
                return ModuleResult<DiskPartitionDto>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Файловая система '{canonicalFs}' не поддерживает онлайн-расширение. Сначала размонтируйте '{partPath}'.");
            }

            if (!part.IsMounted && !fsDesc.SupportsOfflineGrow)
            {
                return ModuleResult<DiskPartitionDto>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Файловая система '{canonicalFs}' расширяется только в смонтированном состоянии.");
            }

            if (string.IsNullOrEmpty(fsDesc.GrowBinary) ||
                await DiskSystemTools.ResolveToolAsync(_commandRunner, fsDesc.GrowBinary, session, ct).ConfigureAwait(false) is null)
            {
                return ModuleResult<DiskPartitionDto>.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Утилита расширения '{fsDesc.GrowBinary ?? canonicalFs}' не установлена.");
            }
        }

        string? sfdiskBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "sfdisk", session, ct).ConfigureAwait(false);
        string? partedBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "parted", session, ct).ConfigureAwait(false);
        if (sfdiskBin is null && partedBin is null)
        {
            return ModuleResult<DiskPartitionDto>.Fail(
                ModuleErrorCode.DependencyConflict,
                "Для изменения границ раздела требуется утилита sfdisk или parted.");
        }

        long sectorSize = disk.LogicalSectorSize > 0 ? disk.LogicalSectorSize : 512L;
        long startSector = part.StartBytes / sectorSize;
        long newEndBytes = part.StartBytes + part.SizeBytes + additionalBytes;
        long newEndSector = (newEndBytes / sectorSize) - 1;
        long newTotalSectors = newEndSector - startSector + 1;

        CommandResult resizePartRes;
        if (sfdiskBin is not null)
        {
            string input = string.Create(CultureInfo.InvariantCulture, $", {newTotalSectors}\n");
            resizePartRes = await RunPrivilegedAsync(
                sfdiskBin,
                ["--no-reread", "-N", part.PartitionNumber.ToString(CultureInfo.InvariantCulture), "--", disk.DevicePath],
                session,
                ct,
                standardInput: input).ConfigureAwait(false);
        }
        else
        {
            resizePartRes = await RunPrivilegedAsync(
                partedBin!,
                ["-s", "--", disk.DevicePath, "unit", "s", "resizepart", part.PartitionNumber.ToString(CultureInfo.InvariantCulture), $"{newEndSector}s"],
                session,
                ct).ConfigureAwait(false);
        }

        if (!resizePartRes.IsSuccess)
        {
            return ModuleResult<DiskPartitionDto>.FromCommandResult(
                resizePartRes,
                $"Не удалось расширить границы раздела '{partPath}' в таблице разделов.");
        }

        await RefreshKernelPartitionTableAsync(disk.DevicePath, session, ct, includePartxUpdate: part.IsMounted).ConfigureAwait(false);

        if (canonicalFs is not null)
        {
            ModuleResult fsGrowRes = await ResizeFilesystemAsync(canonicalFs, part, session, ct).ConfigureAwait(false);
            if (!fsGrowRes.Succeeded)
            {
                return ModuleResult<DiskPartitionDto>.Fail(fsGrowRes.ErrorCode, fsGrowRes.ErrorMessage!);
            }

            await SettleUdevAsync(session, ct).ConfigureAwait(false);
        }

        ModuleResult<(DiskSummaryDto Disk, DiskPartitionDto Partition)> reloaded =
            await FindPartitionAsync(partPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        return reloaded.Succeeded
            ? ModuleResult<DiskPartitionDto>.Ok(reloaded.Value.Partition)
            : ModuleResult<DiskPartitionDto>.Ok(part);
    }

    public async Task<ModuleResult> EjectDiskAsync(
        string diskDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(diskDevicePath, out string diskPath, out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для безопасного извлечения.");
        }

        ModuleResult<DiskSummaryDto> diskRes = await GetDiskDetailsAsync(diskPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (!diskRes.Succeeded)
        {
            return ModuleResult.Fail(diskRes.ErrorCode, diskRes.ErrorMessage!);
        }

        DiskSummaryDto disk = diskRes.Value!;
        if (disk.IsSystemProtected)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                disk.ProtectionReason ?? $"Системный диск '{diskPath}' нельзя безопасно извлечь.");
        }

        if (!disk.CanEject)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Диск '{diskPath}' не является съёмным USB/removable накопителем.");
        }

        if (disk.Partitions.Any(p => p.IsMounted))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"На диске '{diskPath}' остались смонтированные разделы. Сначала размонтируйте их.");
        }

        string syncBin = DiskSystemTools.ResolveLocalBinaryOrFallback("sync");
        await RunPrivilegedAsync(syncBin, Array.Empty<string>(), session, ct).ConfigureAwait(false);

        string? udisksctlBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "udisksctl", session, ct).ConfigureAwait(false);
        if (udisksctlBin is not null)
        {
            CommandResult udRes = await RunPrivilegedAsync(udisksctlBin, ["power-off", "-b", diskPath], session, ct).ConfigureAwait(false);
            if (udRes.IsSuccess)
            {
                _smartCache.TryRemove(diskPath, out _);
                return ModuleResult.Ok();
            }
        }

        string? ejectBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "eject", session, ct).ConfigureAwait(false);
        if (ejectBin is not null)
        {
            CommandResult ejRes = await RunPrivilegedAsync(ejectBin, ["--", diskPath], session, ct).ConfigureAwait(false);
            if (ejRes.IsSuccess)
            {
                _smartCache.TryRemove(diskPath, out _);
                return ModuleResult.Ok();
            }
        }

        string? blockdevBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "blockdev", session, ct).ConfigureAwait(false);
        if (blockdevBin is not null)
        {
            CommandResult bdRes = await RunPrivilegedAsync(blockdevBin, ["--flushbufs", "--", diskPath], session, ct).ConfigureAwait(false);
            if (bdRes.IsSuccess)
            {
                _smartCache.TryRemove(diskPath, out _);
                return ModuleResult.Ok();
            }

            return ModuleResult.FromCommandResult(bdRes, $"Не удалось безопасно извлечь диск '{diskPath}'.");
        }

        return ModuleResult.Fail(
            ModuleErrorCode.DependencyConflict,
            "Не найдены утилиты udisksctl, eject или blockdev для безопасного извлечения устройства.");
    }

    public async Task<ModuleResult<DiskMountsOverviewDto>> GetMountsOverviewAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        Task<ModuleResult<IReadOnlyList<LsblkRawNode>>> lsblkTask = LoadLsblkTreeAsync(session, ct);
        Task<IReadOnlyList<FstabRecordDto>> fstabTask = ReadFstabSafeAsync(session, ct);
        Task<MountInfoLookup> mountInfoTask = ReadMountInfoSafeAsync(session, ct);
        Task<IReadOnlyDictionary<string, DfBytesRow>> dfBytesTask = ReadDfBytesAsync(session, ct);
        Task<IReadOnlyDictionary<string, DfInodesRow>> dfInodesTask = ReadDfInodesAsync(session, ct);

        await Task.WhenAll(lsblkTask, fstabTask, mountInfoTask, dfBytesTask, dfInodesTask).ConfigureAwait(false);

        ModuleResult<IReadOnlyList<LsblkRawNode>> lsblkRes = await lsblkTask.ConfigureAwait(false);
        if (!lsblkRes.Succeeded)
        {
            return ModuleResult<DiskMountsOverviewDto>.Fail(lsblkRes.ErrorCode, lsblkRes.ErrorMessage!);
        }

        IReadOnlyList<LsblkRawNode> allNodes = LsblkJsonParser.FlattenUniqueNodes(lsblkRes.Value!);
        IReadOnlyList<FstabRecordDto> fstabRecords = await fstabTask.ConfigureAwait(false);
        MountInfoLookup mountInfo = await mountInfoTask.ConfigureAwait(false);
        IReadOnlyDictionary<string, DfBytesRow> dfBytesByMount = await dfBytesTask.ConfigureAwait(false);
        IReadOnlyDictionary<string, DfInodesRow> dfInodesByMount = await dfInodesTask.ConfigureAwait(false);

        var nodeByPath = new Dictionary<string, LsblkRawNode>(StringComparer.Ordinal);
        var loopBackingByPath = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (LsblkRawNode node in allNodes)
        {
            string devPath = LsblkJsonParser.NormalizeDevicePath(node);
            nodeByPath[devPath] = node;
            string kname = !string.IsNullOrEmpty(node.KName) ? node.KName : node.Name;
            if (LsblkJsonParser.IsLoopNode(node, kname))
            {
                string? backing = await ReadLoopBackingFileAsync(kname, session, ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(backing))
                {
                    loopBackingByPath[devPath] = backing;
                }
            }
        }

        var entries = new List<DiskMountEntryDto>();
        var coveredMountPoints = new HashSet<string>(StringComparer.Ordinal);
        var coveredBlockDevices = new HashSet<string>(StringComparer.Ordinal);

        // 1. Add active mounts reported by df / mountinfo (excluding virtual kernel pseudo-filesystems).
        foreach (KeyValuePair<string, DfBytesRow> kvp in dfBytesByMount)
        {
            string mountPoint = kvp.Key;
            DfBytesRow df = kvp.Value;
            mountInfo.EntriesByMountPoint.TryGetValue(mountPoint, out MountInfoRow? mi);

            string sourceDev = mi?.MountSource ?? df.Source;
            if (IsVirtualKernelMount(sourceDev, df.Filesystem, loopBackingByPath.ContainsKey(sourceDev)))
            {
                continue;
            }

            nodeByPath.TryGetValue(sourceDev, out LsblkRawNode? blk);
            if (blk is null && sourceDev.StartsWith("/dev/", StringComparison.Ordinal))
            {
                // Try matching by mountpoint in lsblk if source is symlink (/dev/disk/by-uuid/... or /dev/mapper/...).
                blk = allNodes.FirstOrDefault(n => n.MountPoints.Contains(mountPoint, StringComparer.Ordinal));
            }

            string? resolvedDev = blk is not null
                ? LsblkJsonParser.NormalizeDevicePath(blk)
                : (sourceDev.StartsWith("/dev/", StringComparison.Ordinal) ? sourceDev : null);

            dfInodesByMount.TryGetValue(mountPoint, out DfInodesRow? inodes);

            FstabRecordDto? fstabMatch = FindFstabMatchForMountEntry(
                fstabRecords,
                mountPoint,
                resolvedDev ?? sourceDev,
                blk);

            string? loopBacking = null;
            bool isLoop = false;
            if (resolvedDev is not null)
            {
                isLoop = resolvedDev.StartsWith("/dev/loop", StringComparison.Ordinal);
                if (!loopBackingByPath.TryGetValue(resolvedDev, out loopBacking))
                {
                    string? parentLoop = FindLoopParentPath(resolvedDev, loopBackingByPath);
                    if (parentLoop is not null)
                    {
                        isLoop = true;
                        loopBackingByPath.TryGetValue(parentLoop, out loopBacking);
                    }
                }
            }

            string options = mi?.CombinedOptions ?? string.Empty;
            bool isReadOnly = options.Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Contains("ro", StringComparer.OrdinalIgnoreCase);

            bool isProtected = DiskPathValidator.IsSystemProtectedMountPoint(mountPoint);
            string? protectionReason = isProtected ? DiskPathValidator.BuildMountProtectionReason(mountPoint) : null;
            bool isNetwork = DiskPathValidator.IsNetworkFilesystem(df.Filesystem);
            NetworkShareProtocol? netProto = DiskPathValidator.TryGetNetworkProtocol(df.Filesystem);

            coveredMountPoints.Add(mountPoint);
            if (resolvedDev is not null)
            {
                coveredBlockDevices.Add(resolvedDev);
            }

            entries.Add(new DiskMountEntryDto(
                SourceDevice: sourceDev,
                ResolvedDevicePath: resolvedDev,
                Uuid: blk?.Uuid,
                Label: blk?.Label,
                Filesystem: df.Filesystem,
                MountPoint: mountPoint,
                IsMounted: true,
                IsReadOnly: isReadOnly,
                Options: string.IsNullOrEmpty(options) ? null : options,
                TotalBytes: df.TotalBytes,
                UsedBytes: df.UsedBytes,
                AvailableBytes: df.AvailableBytes,
                UsePercent: df.UsePercent,
                InodesTotal: inodes?.Total,
                InodesUsed: inodes?.Used,
                InodesUsePercent: inodes?.UsePercent,
                HasFstabEntry: fstabMatch is not null,
                FstabSpec: fstabMatch?.Spec,
                FstabOptions: fstabMatch?.Options,
                IsLoopMount: isLoop,
                LoopBackingFile: loopBacking,
                IsSystemProtected: isProtected,
                ProtectionReason: protectionReason,
                IsNetworkMount: isNetwork,
                NetworkProtocol: netProto));
        }

        // 1b. Add active network mounts from mountinfo that df may have skipped or timed out on.
        foreach (KeyValuePair<string, MountInfoRow> kvp in mountInfo.EntriesByMountPoint)
        {
            string mountPoint = kvp.Key;
            MountInfoRow mi = kvp.Value;
            if (coveredMountPoints.Contains(mountPoint) || !DiskPathValidator.IsNetworkFilesystem(mi.Filesystem))
            {
                continue;
            }

            NetworkShareProtocol? netProto = DiskPathValidator.TryGetNetworkProtocol(mi.Filesystem);
            FstabRecordDto? fstabMatch = FindFstabMatchForMountEntry(
                fstabRecords,
                mountPoint,
                mi.MountSource,
                null);

            bool isReadOnly = mi.CombinedOptions.Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Contains("ro", StringComparer.OrdinalIgnoreCase);

            bool isProtected = DiskPathValidator.IsSystemProtectedMountPoint(mountPoint);
            string? protectionReason = isProtected ? DiskPathValidator.BuildMountProtectionReason(mountPoint) : null;

            coveredMountPoints.Add(mountPoint);
            entries.Add(new DiskMountEntryDto(
                SourceDevice: mi.MountSource,
                ResolvedDevicePath: null,
                Uuid: null,
                Label: null,
                Filesystem: mi.Filesystem,
                MountPoint: mountPoint,
                IsMounted: true,
                IsReadOnly: isReadOnly,
                Options: string.IsNullOrEmpty(mi.CombinedOptions) ? null : mi.CombinedOptions,
                TotalBytes: null,
                UsedBytes: null,
                AvailableBytes: null,
                UsePercent: null,
                InodesTotal: null,
                InodesUsed: null,
                InodesUsePercent: null,
                HasFstabEntry: fstabMatch is not null,
                FstabSpec: fstabMatch?.Spec,
                FstabOptions: fstabMatch?.Options,
                IsLoopMount: false,
                LoopBackingFile: null,
                IsSystemProtected: isProtected,
                ProtectionReason: protectionReason,
                IsNetworkMount: true,
                NetworkProtocol: netProto));
        }

        // 2. Add unmounted mountable block filesystems from lsblk (partitions, whole-disk FS, loop, md).
        foreach (LsblkRawNode node in allNodes)
        {
            string kname = !string.IsNullOrEmpty(node.KName) ? node.KName : node.Name;
            if (node.SizeBytes <= 0 || LsblkJsonParser.IsIgnoredVirtualBlockName(kname))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(node.FsType) ||
                node.FsType.Equals("swap", StringComparison.OrdinalIgnoreCase) ||
                node.FsType.Equals("linux_raid_member", StringComparison.OrdinalIgnoreCase) ||
                node.FsType.Equals("LVM2_member", StringComparison.OrdinalIgnoreCase) ||
                node.FsType.Equals("crypto_LUKS", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string devPath = LsblkJsonParser.NormalizeDevicePath(node);
            if (coveredBlockDevices.Contains(devPath))
            {
                continue;
            }

            FstabRecordDto? fstabMatch = LsblkJsonParser.FindMatchingFstabRecord(
                fstabRecords,
                devPath,
                node.Uuid,
                node.PartUuid,
                node.Label,
                node.PartLabel);

            bool isLoop = devPath.StartsWith("/dev/loop", StringComparison.Ordinal);
            loopBackingByPath.TryGetValue(devPath, out string? loopBacking);
            if (loopBacking is null)
            {
                string? parentLoop = FindLoopParentPath(devPath, loopBackingByPath);
                if (parentLoop is not null)
                {
                    isLoop = true;
                    loopBackingByPath.TryGetValue(parentLoop, out loopBacking);
                }
            }

            if (fstabMatch is not null)
            {
                coveredMountPoints.Add(fstabMatch.MountPoint);
            }

            entries.Add(new DiskMountEntryDto(
                SourceDevice: devPath,
                ResolvedDevicePath: devPath,
                Uuid: node.Uuid,
                Label: node.Label,
                Filesystem: node.FsType,
                MountPoint: fstabMatch?.MountPoint,
                IsMounted: false,
                IsReadOnly: node.Ro,
                Options: null,
                TotalBytes: node.SizeBytes,
                UsedBytes: null,
                AvailableBytes: null,
                UsePercent: null,
                InodesTotal: null,
                InodesUsed: null,
                InodesUsePercent: null,
                HasFstabEntry: fstabMatch is not null,
                FstabSpec: fstabMatch?.Spec,
                FstabOptions: fstabMatch?.Options,
                IsLoopMount: isLoop,
                LoopBackingFile: loopBacking,
                IsSystemProtected: false,
                ProtectionReason: null));
        }

        // 3. Add any enabled non-swap /etc/fstab records not yet attached/listed.
        foreach (FstabRecordDto rec in fstabRecords)
        {
            if (rec.Filesystem.Equals("swap", StringComparison.OrdinalIgnoreCase) ||
                coveredMountPoints.Contains(rec.MountPoint) ||
                IsVirtualKernelMount(rec.Spec, rec.Filesystem, false))
            {
                continue;
            }

            bool isNetwork = DiskPathValidator.IsNetworkFilesystem(rec.Filesystem);
            NetworkShareProtocol? netProto = DiskPathValidator.TryGetNetworkProtocol(rec.Filesystem);

            entries.Add(new DiskMountEntryDto(
                SourceDevice: rec.Spec,
                ResolvedDevicePath: rec.Spec.StartsWith("/dev/", StringComparison.Ordinal) ? rec.Spec : null,
                Uuid: rec.Spec.StartsWith("UUID=", StringComparison.OrdinalIgnoreCase) ? rec.Spec[5..] : null,
                Label: rec.Spec.StartsWith("LABEL=", StringComparison.OrdinalIgnoreCase) ? rec.Spec[6..] : null,
                Filesystem: rec.Filesystem,
                MountPoint: rec.MountPoint,
                IsMounted: false,
                IsReadOnly: rec.Options.Split(',').Contains("ro", StringComparer.OrdinalIgnoreCase),
                Options: rec.Options,
                TotalBytes: null,
                UsedBytes: null,
                AvailableBytes: null,
                UsePercent: null,
                InodesTotal: null,
                InodesUsed: null,
                InodesUsePercent: null,
                HasFstabEntry: true,
                FstabSpec: rec.Spec,
                FstabOptions: rec.Options,
                IsLoopMount: false,
                LoopBackingFile: null,
                IsSystemProtected: rec.IsSystemProtected,
                ProtectionReason: rec.IsSystemProtected ? DiskPathValidator.BuildMountProtectionReason(rec.MountPoint) : null,
                IsNetworkMount: isNetwork,
                NetworkProtocol: netProto));
        }

        return ModuleResult<DiskMountsOverviewDto>.Ok(new DiskMountsOverviewDto(entries, fstabRecords));
    }

    public async Task<ModuleResult> MountPartitionAsync(
        DiskMountRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(request.DevicePath, out string devPath, out string? devErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, devErr!);
        }

        if (!DiskPathValidator.ValidateMountPoint(request.MountPoint, out string mountPoint, out string? mpErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, mpErr!);
        }

        if (DiskPathValidator.IsSystemProtectedMountPoint(mountPoint))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Запрещено монтирование в системную директорию '{mountPoint}'.");
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для монтирования.");
        }

        LsblkRawNode? targetNode = await FindLsblkNodeAsync(devPath, session, ct).ConfigureAwait(false);
        if (targetNode is not null)
        {
            if (string.Equals(targetNode.FsType, "swap", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult.Fail(ModuleErrorCode.ProtectedResource, "Монтирование разделов подкачки (swap) запрещено.");
            }

            if (string.Equals(targetNode.FsType, "linux_raid_member", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(targetNode.FsType, "LVM2_member", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(targetNode.FsType, "crypto_LUKS", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Устройство '{devPath}' имеет сигнатуру {targetNode.FsType} и не может быть смонтировано напрямую.");
            }

            if (targetNode.MountPoints.Any(DiskPathValidator.IsSystemProtectedMountPoint))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Устройство '{devPath}' уже используется системой.");
            }
        }

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            mountPoint,
            "0755",
            null,
            null,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!dirRes.Success)
        {
            return ModuleResult.FromFileWriteResult(dirRes, $"Не удалось подготовить точку монтирования '{mountPoint}'.");
        }

        string? detectedFs = targetNode?.FsType;
        if (string.IsNullOrWhiteSpace(detectedFs))
        {
            detectedFs = await ProbeFilesystemTypeAsync(devPath, session, ct).ConfigureAwait(false);
        }

        string options = BuildMountOptions(
            detectedFs,
            request.ReadOnly,
            request.AllowRegularUserWrite,
            request.NoAtime,
            forFstab: false);

        string mountBin = DiskSystemTools.ResolveLocalBinaryOrFallback("mount");
        CommandResult mountRes = await RunPrivilegedAsync(
            mountBin,
            ["-o", options, "--", devPath, mountPoint],
            session,
            ct).ConfigureAwait(false);

        if (!mountRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(mountRes, $"Не удалось смонтировать '{devPath}' в '{mountPoint}'.");
        }

        if (request.PersistInFstab)
        {
            string? uuid = targetNode?.Uuid ?? await ProbeUuidAsync(devPath, session, ct).ConfigureAwait(false);
            string fstabSpec = !string.IsNullOrWhiteSpace(uuid) ? $"UUID={uuid}" : devPath;
            ModuleResult fstabRes = await UpsertFstabEntryAsync(
                new FstabUpsertRequest(
                    DevicePathOrUuid: fstabSpec,
                    MountPoint: mountPoint,
                    Filesystem: detectedFs,
                    ReadOnly: request.ReadOnly,
                    AllowRegularUserWrite: request.AllowRegularUserWrite,
                    NoAtime: request.NoAtime),
                session,
                ct).ConfigureAwait(false);

            if (!fstabRes.Succeeded)
            {
                return fstabRes;
            }
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> MountNetworkShareAsync(
        DiskNetworkMountRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (request.Protocol is not (NetworkShareProtocol.Smb or NetworkShareProtocol.Nfs))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Неизвестный сетевой протокол монтирования.");
        }

        if (!DiskPathValidator.ValidateNetworkServer(request.Server, out string normServer, out string? srvErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, srvErr!);
        }

        if (!DiskPathValidator.ValidateNetworkRemotePath(request.Protocol, request.RemotePath, out string normRemote, out string? remoteErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, remoteErr!);
        }

        if (!DiskPathValidator.ValidateMountPoint(request.MountPoint, out string mountPoint, out string? mpErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, mpErr!);
        }

        if (DiskPathValidator.IsSystemProtectedMountPoint(mountPoint))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Запрещено монтирование сетевого ресурса в системную директорию '{mountPoint}'.");
        }

        if (!DiskPathValidator.ValidateNetworkProtocolVersion(request.Protocol, request.ProtocolVersion, out string? normVersion, out string? verErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, verErr!);
        }

        if (request.Protocol == NetworkShareProtocol.Smb &&
            !DiskPathValidator.ValidateSmbCredentials(request.Username, request.Password, request.Domain, request.Guest, out string? credErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, credErr!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для монтирования сетевых ресурсов.");
        }

        ModuleResult helperCheck = await EnsureNetworkMountHelperInstalledAsync(request.Protocol, session, ct).ConfigureAwait(false);
        if (!helperCheck.Succeeded)
        {
            return helperCheck;
        }

        MountInfoLookup mountInfo = await ReadMountInfoSafeAsync(session, ct).ConfigureAwait(false);
        if (mountInfo.EntriesByMountPoint.ContainsKey(mountPoint))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Точка монтирования '{mountPoint}' уже занята.");
        }

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            mountPoint,
            "0755",
            null,
            null,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!dirRes.Success)
        {
            return ModuleResult.FromFileWriteResult(dirRes, $"Не удалось подготовить точку монтирования '{mountPoint}'.");
        }

        string sourceSpec = DiskPathValidator.BuildNetworkSourceSpec(request.Protocol, normServer, normRemote);
        string fsType = request.Protocol == NetworkShareProtocol.Smb ? "cifs" : "nfs";

        string? tempCredPath = null;
        string? persistentCredPath = null;
        string? effectiveCredPath = null;
        bool createdNewPersistentCred = false;
        string? existingFstabContent = null;
        bool fstabLoaded = false;

        try
        {
            if (request.Protocol == NetworkShareProtocol.Smb && !request.Guest)
            {
                string credContent = DiskPathValidator.BuildSmbCredentialsFileContent(
                    request.Username!,
                    request.Password,
                    request.Domain);

                if (request.PersistInFstab)
                {
                    existingFstabContent = await ReadFstabTextAsync(session, ct).ConfigureAwait(false);
                    fstabLoaded = true;
                    persistentCredPath = DiskPathValidator.BuildManagedCifsCredentialsPath(mountPoint);

                    LinuxPathMetadata credMeta = await _fileAccessor.GetPathMetadataAsync(
                        persistentCredPath,
                        session,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);
                    createdNewPersistentCred = !credMeta.Exists;

                    FileWriteResult parentDirRes = await _fileAccessor.EnsureDirectoryAsync(
                        "/etc/utools",
                        "0755",
                        "root",
                        "root",
                        session,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);
                    if (!parentDirRes.Success)
                    {
                        return ModuleResult.FromFileWriteResult(parentDirRes, "Не удалось создать каталог /etc/utools для файла учётных данных.");
                    }

                    FileWriteResult credDirRes = await _fileAccessor.EnsureDirectoryAsync(
                        DiskPathValidator.ManagedCifsCredentialsDir,
                        "0700",
                        "root",
                        "root",
                        session,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);
                    if (!credDirRes.Success)
                    {
                        return ModuleResult.FromFileWriteResult(credDirRes, $"Не удалось создать каталог {DiskPathValidator.ManagedCifsCredentialsDir}.");
                    }

                    FileWriteResult credWriteRes = await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(
                            TargetPath: persistentCredPath,
                            Content: credContent,
                            OctalPermissions: "0600",
                            OwnerUser: "root",
                            OwnerGroup: "root",
                            PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                        session,
                        ct).ConfigureAwait(false);
                    if (!credWriteRes.Success)
                    {
                        return ModuleResult.FromFileWriteResult(credWriteRes, "Не удалось сохранить файл учётных данных SMB.");
                    }

                    effectiveCredPath = persistentCredPath;
                }
                else
                {
                    tempCredPath = $"/tmp/utools-cifs-cred-{Guid.NewGuid():N}.cred";
                    FileWriteResult tempWriteRes = await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(
                            TargetPath: tempCredPath,
                            Content: credContent,
                            OctalPermissions: "0600",
                            OwnerUser: "root",
                            OwnerGroup: "root",
                            PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                        session,
                        ct).ConfigureAwait(false);
                    if (!tempWriteRes.Success)
                    {
                        return ModuleResult.FromFileWriteResult(tempWriteRes, "Не удалось подготовить временный файл учётных данных SMB.");
                    }

                    effectiveCredPath = tempCredPath;
                }
            }

            string mountOptions = DiskPathValidator.BuildNetworkMountOptions(
                request.Protocol,
                request.Guest,
                effectiveCredPath,
                normVersion,
                request.ReadOnly,
                request.AllowRegularUserWrite,
                forFstab: false);

            string mountBin = DiskSystemTools.ResolveLocalBinaryOrFallback("mount");
            CommandResult mountRes = await RunPrivilegedAsync(
                mountBin,
                ["-t", fsType, "-o", mountOptions, "--", sourceSpec, mountPoint],
                session,
                ct,
                timeout: TimeSpan.FromSeconds(30)).ConfigureAwait(false);

            if (!mountRes.IsSuccess)
            {
                if (createdNewPersistentCred && persistentCredPath is not null)
                {
                    bool referencedInFstab = existingFstabContent is not null &&
                        FstabCodec.Parse(existingFstabContent).Any(r =>
                            string.Equals(
                                DiskPathValidator.TryExtractManagedCifsCredentialsPath(r.Options),
                                persistentCredPath,
                                StringComparison.Ordinal));
                    if (!referencedInFstab)
                    {
                        await DeleteFileBestEffortAsync(persistentCredPath, session).ConfigureAwait(false);
                    }
                }

                if (mountRes.FailureKind == CommandFailureKind.TimedOut)
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.TimedOut,
                        $"Истекло время ожидания подключения к '{sourceSpec}'. Проверьте доступность сервера и сетевые порты.");
                }

                return ModuleResult.FromCommandResult(
                    mountRes,
                    $"Не удалось подключить сетевой ресурс '{sourceSpec}' в '{mountPoint}'.");
            }

            if (request.PersistInFstab)
            {
                string? content = fstabLoaded
                    ? existingFstabContent
                    : await ReadFstabTextAsync(session, ct).ConfigureAwait(false);

                string? oldCredPath = FstabCodec.Parse(content)
                    .FirstOrDefault(r => string.Equals(r.MountPoint, mountPoint, StringComparison.Ordinal))
                    is { } existingRec
                    ? DiskPathValidator.TryExtractManagedCifsCredentialsPath(existingRec.Options)
                    : null;

                string fstabOptions = DiskPathValidator.BuildNetworkMountOptions(
                    request.Protocol,
                    request.Guest,
                    persistentCredPath,
                    normVersion,
                    request.ReadOnly,
                    request.AllowRegularUserWrite,
                    forFstab: true);

                FstabCodecMutationResult codecRes = FstabCodec.Upsert(
                    content,
                    sourceSpec,
                    mountPoint,
                    fsType,
                    fstabOptions,
                    dump: 0,
                    pass: 0);

                if (!codecRes.Succeeded)
                {
                    if (createdNewPersistentCred && persistentCredPath is not null)
                    {
                        await DeleteFileBestEffortAsync(persistentCredPath, session).ConfigureAwait(false);
                    }

                    return ModuleResult.Fail(
                        codecRes.ErrorCode,
                        $"Сетевой ресурс смонтирован в '{mountPoint}', но не удалось сформировать запись /etc/fstab: {codecRes.ErrorMessage}");
                }

                ModuleResult writeRes = await WriteFstabTextAsync(codecRes.UpdatedContent, session, ct).ConfigureAwait(false);
                if (!writeRes.Succeeded)
                {
                    if (createdNewPersistentCred && persistentCredPath is not null)
                    {
                        await DeleteFileBestEffortAsync(persistentCredPath, session).ConfigureAwait(false);
                    }

                    return ModuleResult.Fail(
                        writeRes.ErrorCode,
                        $"Сетевой ресурс смонтирован в '{mountPoint}', но не удалось сохранить запись в /etc/fstab: {writeRes.ErrorMessage}");
                }

                if (oldCredPath is not null &&
                    !string.Equals(oldCredPath, persistentCredPath, StringComparison.Ordinal) &&
                    !IsManagedCredentialsReferenced(codecRes.Records, oldCredPath))
                {
                    await DeleteFileBestEffortAsync(oldCredPath, session).ConfigureAwait(false);
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            if (tempCredPath is not null)
            {
                await DeleteFileBestEffortAsync(tempCredPath, session).ConfigureAwait(false);
            }
        }
    }

    public async Task<ModuleResult> MountFromFstabAsync(
        string mountPoint,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateMountPoint(mountPoint, out string normMount, out string? mpErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, mpErr!);
        }

        if (DiskPathValidator.IsSystemProtectedMountPoint(normMount))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                DiskPathValidator.BuildMountProtectionReason(normMount));
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для монтирования.");
        }

        string? fstabContent = await ReadFstabTextAsync(session, ct).ConfigureAwait(false);
        FstabRecordDto? record = FstabCodec.Parse(fstabContent)
            .FirstOrDefault(r => string.Equals(r.MountPoint, normMount, StringComparison.Ordinal));

        if (record is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.NotFound,
                $"Запись для '{normMount}' не найдена в /etc/fstab.");
        }

        if (!record.IsEnabled)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Запись /etc/fstab для '{normMount}' отключена. Включите её перед монтированием.");
        }

        if (record.IsSystemProtected)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Системная запись /etc/fstab для '{normMount}' защищена.");
        }

        NetworkShareProtocol? netProto = DiskPathValidator.TryGetNetworkProtocol(record.Filesystem);
        if (netProto is { } proto)
        {
            ModuleResult helperCheck = await EnsureNetworkMountHelperInstalledAsync(proto, session, ct).ConfigureAwait(false);
            if (!helperCheck.Succeeded)
            {
                return helperCheck;
            }
        }

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            normMount,
            "0755",
            null,
            null,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!dirRes.Success)
        {
            return ModuleResult.FromFileWriteResult(dirRes, $"Не удалось подготовить точку монтирования '{normMount}'.");
        }

        string mountBin = DiskSystemTools.ResolveLocalBinaryOrFallback("mount");
        CommandResult mountRes = await RunPrivilegedAsync(
            mountBin,
            ["--", normMount],
            session,
            ct,
            timeout: TimeSpan.FromSeconds(30)).ConfigureAwait(false);

        if (!mountRes.IsSuccess)
        {
            if (mountRes.FailureKind == CommandFailureKind.TimedOut)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.TimedOut,
                    $"Истекло время ожидания монтирования '{normMount}' по /etc/fstab.");
            }

            return ModuleResult.FromCommandResult(mountRes, $"Не удалось смонтировать '{normMount}' из /etc/fstab.");
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> UnmountAsync(
        DiskUnmountRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateTargetOrDevicePath(
                request.TargetOrDevicePath,
                out string target,
                out bool isDevicePath,
                out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!isDevicePath && DiskPathValidator.IsSystemProtectedMountPoint(target))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                DiskPathValidator.BuildMountProtectionReason(target));
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для размонтирования.");
        }

        // Verify neither target mountpoint nor underlying device holds any protected system mountpoint.
        ModuleResult<IReadOnlyList<LsblkRawNode>> lsblkRes = await LoadLsblkTreeAsync(session, ct).ConfigureAwait(false);
        if (lsblkRes.Succeeded)
        {
            IReadOnlyList<LsblkRawNode> allNodes = LsblkJsonParser.FlattenUniqueNodes(lsblkRes.Value!);
            foreach (LsblkRawNode node in allNodes)
            {
                string nodePath = LsblkJsonParser.NormalizeDevicePath(node);
                bool matches = isDevicePath
                    ? string.Equals(nodePath, target, StringComparison.Ordinal)
                    : node.MountPoints.Contains(target, StringComparer.Ordinal);

                if (matches && node.MountPoints.Any(DiskPathValidator.IsSystemProtectedMountPoint))
                {
                    string protMp = node.MountPoints.First(DiskPathValidator.IsSystemProtectedMountPoint);
                    return ModuleResult.Fail(
                        ModuleErrorCode.ProtectedResource,
                        $"Запрещено размонтирование системного ресурса ({nodePath}: {protMp}).");
                }
            }
        }

        string umountBin = DiskSystemTools.ResolveLocalBinaryOrFallback("umount");
        IReadOnlyList<string> args = request.Lazy ? ["-l", "--", target] : ["--", target];
        CommandResult res = await RunPrivilegedAsync(umountBin, args, session, ct).ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            string combined = $"{res.StdErr}\n{res.StdOut}";
            if (combined.Contains("target is busy", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("device is busy", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Устройство или точка монтирования '{target}' занята другим процессом. Проверьте список занятых процессов или используйте отложенное размонтирование.");
            }

            return ModuleResult.FromCommandResult(res, $"Не удалось размонтировать '{target}'.");
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> UpsertFstabEntryAsync(
        FstabUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateFstabSpec(request.DevicePathOrUuid, out string normSpec, out string? specErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, specErr!);
        }

        if (!DiskPathValidator.ValidateMountPoint(request.MountPoint, out string normMount, out string? mpErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, mpErr!);
        }

        if (DiskPathValidator.IsSystemProtectedMountPoint(normMount))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Точка монтирования '{normMount}' является системной и защищена в /etc/fstab.");
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для редактирования /etc/fstab.");
        }

        string? fs = string.IsNullOrWhiteSpace(request.Filesystem) ? null : request.Filesystem.Trim();
        if (fs is null && normSpec.StartsWith("/dev/", StringComparison.Ordinal))
        {
            fs = await ProbeFilesystemTypeAsync(normSpec, session, ct).ConfigureAwait(false);
        }

        fs ??= "auto";
        if (fs.Equals("swap", StringComparison.OrdinalIgnoreCase))
        {
            return ModuleResult.Fail(ModuleErrorCode.ProtectedResource, "Управление записями подкачки (swap) запрещено.");
        }

        string options = BuildMountOptions(
            fs,
            request.ReadOnly,
            request.AllowRegularUserWrite,
            request.NoAtime,
            forFstab: true);

        string? content = await ReadFstabTextAsync(session, ct).ConfigureAwait(false);
        FstabCodecMutationResult codecRes = FstabCodec.Upsert(
            content,
            normSpec,
            normMount,
            fs,
            options,
            dump: 0,
            pass: 2);

        if (!codecRes.Succeeded)
        {
            return ModuleResult.Fail(codecRes.ErrorCode, codecRes.ErrorMessage!);
        }

        return await WriteFstabTextAsync(codecRes.UpdatedContent, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> SetFstabEntryEnabledAsync(
        int lineNumber,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (lineNumber <= 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Номер строки в /etc/fstab должен быть больше нуля.");
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для редактирования /etc/fstab.");
        }

        string? content = await ReadFstabTextAsync(session, ct).ConfigureAwait(false);
        FstabCodecMutationResult codecRes = FstabCodec.SetEnabled(content, lineNumber, enabled);
        if (!codecRes.Succeeded)
        {
            return ModuleResult.Fail(codecRes.ErrorCode, codecRes.ErrorMessage!);
        }

        return await WriteFstabTextAsync(codecRes.UpdatedContent, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> RemoveFstabEntryAsync(
        int lineNumber,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (lineNumber <= 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Номер строки в /etc/fstab должен быть больше нуля.");
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для редактирования /etc/fstab.");
        }

        string? content = await ReadFstabTextAsync(session, ct).ConfigureAwait(false);
        string? removedCredPath = FstabCodec.Parse(content)
            .FirstOrDefault(r => r.LineNumber == lineNumber)
            is { } targetRecord
            ? DiskPathValidator.TryExtractManagedCifsCredentialsPath(targetRecord.Options)
            : null;

        FstabCodecMutationResult codecRes = FstabCodec.Remove(content, lineNumber);
        if (!codecRes.Succeeded)
        {
            return ModuleResult.Fail(codecRes.ErrorCode, codecRes.ErrorMessage!);
        }

        ModuleResult writeRes = await WriteFstabTextAsync(codecRes.UpdatedContent, session, ct).ConfigureAwait(false);
        if (!writeRes.Succeeded)
        {
            return writeRes;
        }

        if (removedCredPath is not null && !IsManagedCredentialsReferenced(codecRes.Records, removedCredPath))
        {
            await DeleteFileBestEffortAsync(removedCredPath, session).ConfigureAwait(false);
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<string>> AttachLoopImageAsync(
        DiskLoopAttachRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateImageFilePath(request.ImageFilePath, out string imagePath, out string? imgErr))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, imgErr!);
        }

        string? preferredMountPoint = null;
        if (!string.IsNullOrWhiteSpace(request.PreferredMountPoint))
        {
            if (!DiskPathValidator.ValidateMountPoint(request.PreferredMountPoint, out preferredMountPoint, out string? mpErr))
            {
                return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, mpErr!);
            }

            if (DiskPathValidator.IsSystemProtectedMountPoint(preferredMountPoint))
            {
                return ModuleResult<string>.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Запрещено монтирование образа в системную директорию '{preferredMountPoint}'.");
            }
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для подключения loop-образа.");
        }

        string? losetupBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "losetup", session, ct).ConfigureAwait(false);
        if (losetupBin is null)
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита losetup не установлена.");
        }

        LinuxPathMetadata meta;
        try
        {
            meta = await _fileAccessor.GetPathMetadataAsync(imagePath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            meta = await _fileAccessor.GetPathMetadataAsync(imagePath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }

        if (!meta.Exists)
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.NotFound, $"Файл образа '{imagePath}' не найден.");
        }

        if (meta.Kind is not (LinuxPathKind.RegularFile or LinuxPathKind.Symlink))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, $"Путь '{imagePath}' не является файлом образа.");
        }

        CommandResult attachRes = await RunPrivilegedAsync(
            losetupBin,
            ["--find", "--show", "-P", "--", imagePath],
            session,
            ct).ConfigureAwait(false);

        if (!attachRes.IsSuccess)
        {
            return ModuleResult<string>.FromCommandResult(attachRes, $"Не удалось подключить образ '{imagePath}' через losetup.");
        }

        string loopDev = attachRes.StdOut.Trim();
        if (!DiskPathValidator.ValidateBlockDevicePath(loopDev, out string validLoopDev, out _))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.CommandFailed,
                $"losetup вернул неожиданный путь устройства: '{loopDev}'.");
        }

        await SettleUdevAsync(session, ct).ConfigureAwait(false);

        if (request.MountAutomatically)
        {
            LsblkRawNode? loopNode = await FindLsblkNodeAsync(validLoopDev, session, ct).ConfigureAwait(false);
            LsblkRawNode? mountTarget = null;
            if (loopNode is not null)
            {
                mountTarget = loopNode.Children.FirstOrDefault(c =>
                    string.Equals(c.Type, "part", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(c.FsType) &&
                    !c.FsType.Equals("swap", StringComparison.OrdinalIgnoreCase));

                if (mountTarget is null && !string.IsNullOrWhiteSpace(loopNode.FsType))
                {
                    mountTarget = loopNode;
                }
            }

            if (mountTarget is not null)
            {
                string mountTargetDev = LsblkJsonParser.NormalizeDevicePath(mountTarget);
                string defaultSlug = DiskPathValidator.SanitizeSegmentForPath(
                    Path.GetFileNameWithoutExtension(imagePath),
                    Path.GetFileName(validLoopDev));
                string targetMp = preferredMountPoint ?? $"/mnt/utools-loop-{defaultSlug}";

                ModuleResult mountRes = await MountPartitionAsync(
                    new DiskMountRequest(
                        DevicePath: mountTargetDev,
                        MountPoint: targetMp,
                        ReadOnly: false,
                        AllowRegularUserWrite: true,
                        NoAtime: true,
                        PersistInFstab: false),
                    session,
                    ct).ConfigureAwait(false);

                if (!mountRes.Succeeded)
                {
                    await RunPrivilegedAsync(losetupBin, ["-d", validLoopDev], session, ct).ConfigureAwait(false);
                    return ModuleResult<string>.Fail(mountRes.ErrorCode, mountRes.ErrorMessage!);
                }
            }
        }

        return ModuleResult<string>.Ok(validLoopDev);
    }

    public async Task<ModuleResult> DetachLoopDeviceAsync(
        string loopDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(loopDevicePath, out string loopPath, out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!loopPath.StartsWith("/dev/loop", StringComparison.Ordinal))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Устройство '{loopPath}' не является loop-устройством.");
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для отключения loop-устройства.");
        }

        ModuleResult<DiskSummaryDto> diskRes = await GetDiskDetailsAsync(loopPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (diskRes.Succeeded)
        {
            DiskSummaryDto disk = diskRes.Value!;
            if (disk.IsSystemProtected)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    disk.ProtectionReason ?? $"Устройство '{loopPath}' защищено системой.");
            }

            if (disk.Partitions.Any(p => p.IsMounted) || !disk.CanDetachLoop)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Loop-устройство '{loopPath}' ещё смонтировано. Сначала размонтируйте все его разделы.");
            }
        }

        string? losetupBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "losetup", session, ct).ConfigureAwait(false);
        if (losetupBin is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Утилита losetup не установлена.");
        }

        CommandResult res = await RunPrivilegedAsync(losetupBin, ["-d", loopPath], session, ct).ConfigureAwait(false);
        if (!res.IsSuccess)
        {
            return ModuleResult.FromCommandResult(res, $"Не удалось отключить loop-устройство '{loopPath}'.");
        }

        _smartCache.TryRemove(loopPath, out _);
        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<IReadOnlyList<DiskBusyProcessDto>>> GetBusyProcessesAsync(
        string targetOrDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateTargetOrDevicePath(targetOrDevicePath, out string target, out _, out string? err))
        {
            return ModuleResult<IReadOnlyList<DiskBusyProcessDto>>.Fail(ModuleErrorCode.ValidationError, err!);
        }

        CommandPrivilegeMode privMode = DiskSystemTools.CanAttemptSudoForRead(session)
            ? CommandPrivilegeMode.RequireSudo
            : CommandPrivilegeMode.CurrentProcess;

        string? fuserBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "fuser", session, ct).ConfigureAwait(false);
        if (fuserBin is not null)
        {
            // Note: psmisc fuser rejects "--" before paths; target is already validated to start with '/'.
            CommandResult fuserRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = fuserBin,
                    Arguments = ["-m", "-v", target],
                    PrivilegeMode = privMode,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (fuserRes.FailureKind is not (CommandFailureKind.CommandNotFound or CommandFailureKind.TimedOut or CommandFailureKind.Cancelled))
            {
                IReadOnlyList<DiskBusyProcessDto> parsed = ParseFuserOutput($"{fuserRes.StdOut}\n{fuserRes.StdErr}");
                if (parsed.Count > 0)
                {
                    return ModuleResult<IReadOnlyList<DiskBusyProcessDto>>.Ok(parsed);
                }
            }
        }

        string? lsofBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "lsof", session, ct).ConfigureAwait(false);
        if (lsofBin is not null)
        {
            CommandResult lsofRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = lsofBin,
                    Arguments = ["-F", "pucf", "--", target],
                    PrivilegeMode = privMode,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                session,
                ct).ConfigureAwait(false);

            if (lsofRes.FailureKind is not (CommandFailureKind.CommandNotFound or CommandFailureKind.TimedOut or CommandFailureKind.Cancelled))
            {
                return ModuleResult<IReadOnlyList<DiskBusyProcessDto>>.Ok(ParseLsofMachineOutput(lsofRes.StdOut));
            }
        }

        return ModuleResult<IReadOnlyList<DiskBusyProcessDto>>.Ok(Array.Empty<DiskBusyProcessDto>());
    }

    public async Task<ModuleResult<DiskRaidOverviewDto>> GetRaidOverviewAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        Task<string?> mdstatTask = ReadProcMdstatSafeAsync(session, ct);
        Task<string?> mdadmTask = DiskSystemTools.ResolveToolAsync(_commandRunner, "mdadm", session, ct);
        Task<ModuleResult<IReadOnlyList<DiskSummaryDto>>> disksTask = GetDisksAsync(session, forceRefresh: false, ct);

        await Task.WhenAll(mdstatTask, mdadmTask, disksTask).ConfigureAwait(false);

        string? mdstatText = await mdstatTask.ConfigureAwait(false);
        string? mdadmBin = await mdadmTask.ConfigureAwait(false);
        bool isMdadmInstalled = mdadmBin is not null;

        IReadOnlyList<RaidArrayDto> parsedArrays = MdstatParser.ParseProcMdstat(mdstatText);
        ModuleResult<IReadOnlyList<DiskSummaryDto>> disksRes = await disksTask.ConfigureAwait(false);
        IReadOnlyList<DiskSummaryDto> allDisks = disksRes.Succeeded ? disksRes.Value! : Array.Empty<DiskSummaryDto>();

        var enrichedArrays = new List<RaidArrayDto>(parsedArrays.Count);
        bool canDetail = isMdadmInstalled && DiskSystemTools.CanAttemptSudoForRead(session);

        foreach (RaidArrayDto array in parsedArrays)
        {
            RaidArrayDto current = array;
            if (canDetail)
            {
                CommandResult detRes = await RunPrivilegedAsync(
                    mdadmBin!,
                    ["--detail", "--", array.DevicePath],
                    session,
                    ct).ConfigureAwait(false);
                if (detRes.IsSuccess && !string.IsNullOrWhiteSpace(detRes.StdOut))
                {
                    current = MdstatParser.MergeMdadmDetail(current, detRes.StdOut);
                }
            }

            // Enrich mount status from lsblk/disks summary if array appears as a block device.
            DiskSummaryDto? arrayDisk = allDisks.FirstOrDefault(d =>
                string.Equals(d.DevicePath, current.DevicePath, StringComparison.Ordinal));
            if (arrayDisk is not null)
            {
                DiskPartitionDto? mountedPart = arrayDisk.Partitions.FirstOrDefault(p => p.IsMounted);
                if (mountedPart is not null)
                {
                    current = current with
                    {
                        IsMounted = true,
                        MountPoint = mountedPart.PrimaryMountPoint
                    };
                }
            }

            if (!current.IsMounted)
            {
                LsblkRawNode? rawArray = await FindLsblkNodeAsync(current.DevicePath, session, ct).ConfigureAwait(false);
                if (rawArray is not null && rawArray.MountPoints.Count > 0)
                {
                    current = current with
                    {
                        IsMounted = true,
                        MountPoint = rawArray.MountPoints[0]
                    };
                }
            }

            enrichedArrays.Add(current);
        }

        var existingRaidMemberPaths = enrichedArrays
            .SelectMany(a => a.Members)
            .Select(m => m.DevicePath)
            .ToHashSet(StringComparer.Ordinal);

        var candidates = new List<RaidCandidateDeviceDto>();
        foreach (DiskSummaryDto disk in allDisks)
        {
            if (disk.IsSystemProtected ||
                disk.IsReadOnly ||
                disk.BusKind is DiskBusKind.Loop or DiskBusKind.Raid)
            {
                continue;
            }

            if (disk.Partitions.Count == 0)
            {
                if (!existingRaidMemberPaths.Contains(disk.DevicePath) &&
                    disk.SizeBytes >= DiskPathValidator.MinPartitionOrGapBytes)
                {
                    candidates.Add(new RaidCandidateDeviceDto(
                        DevicePath: disk.DevicePath,
                        DisplayName: $"{disk.DisplayName} ({disk.DevicePath})",
                        SizeBytes: disk.SizeBytes,
                        CurrentFilesystem: null));
                }

                continue;
            }

            foreach (DiskPartitionDto part in disk.Partitions)
            {
                if (part.IsSystemProtected ||
                    part.IsMounted ||
                    part.Role != DiskPartitionRole.Normal ||
                    existingRaidMemberPaths.Contains(part.DevicePath))
                {
                    continue;
                }

                candidates.Add(new RaidCandidateDeviceDto(
                    DevicePath: part.DevicePath,
                    DisplayName: $"{part.DevicePath} ({disk.DisplayName})",
                    SizeBytes: part.SizeBytes,
                    CurrentFilesystem: part.Filesystem));
            }
        }

        return ModuleResult<DiskRaidOverviewDto>.Ok(new DiskRaidOverviewDto(
            IsMdadmInstalled: isMdadmInstalled,
            Arrays: enrichedArrays,
            CandidateDevices: candidates));
    }

    public async Task<ModuleResult> ManageRaidMemberAsync(
        RaidManageMemberRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(request.ArrayDevicePath, out string arrayPath, out string? arrErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, arrErr!);
        }

        if (!DiskPathValidator.ValidateBlockDevicePath(request.MemberDevicePath, out string memberPath, out string? memErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, memErr!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для управления RAID.");
        }

        string? mdadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "mdadm", session, ct).ConfigureAwait(false);
        if (mdadmBin is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита mdadm не установлена. Установите пакет mdadm в разделе «Пакеты».");
        }

        if (request.Action == RaidMemberAction.AddSpare)
        {
            LsblkRawNode? memberNode = await FindLsblkNodeAsync(memberPath, session, ct).ConfigureAwait(false);
            if (memberNode is not null)
            {
                if (memberNode.MountPoints.Count > 0)
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.DependencyConflict,
                        $"Устройство '{memberPath}' сейчас смонтировано. Сначала размонтируйте его.");
                }

                if (memberNode.MountPoints.Any(DiskPathValidator.IsSystemProtectedMountPoint))
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.ProtectedResource,
                        $"Системное устройство '{memberPath}' нельзя добавлять в RAID.");
                }
            }
        }

        string actionFlag = request.Action switch
        {
            RaidMemberAction.AddSpare => "--add",
            RaidMemberAction.MarkFaulty => "--fail",
            RaidMemberAction.Remove => "--remove",
            _ => throw new ArgumentOutOfRangeException(nameof(request), $"Неизвестное действие: {request.Action}")
        };

        CommandResult res = await RunPrivilegedAsync(
            mdadmBin,
            ["--manage", arrayPath, actionFlag, memberPath],
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            return ModuleResult.FromCommandResult(res, $"Не удалось выполнить '{actionFlag}' для '{memberPath}' в '{arrayPath}'.");
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> StopRaidArrayAsync(
        string arrayDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(arrayDevicePath, out string arrayPath, out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для остановки RAID-массива.");
        }

        string? mdadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "mdadm", session, ct).ConfigureAwait(false);
        if (mdadmBin is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита mdadm не установлена. Установите пакет mdadm в разделе «Пакеты».");
        }

        ModuleResult<DiskSummaryDto> diskRes = await GetDiskDetailsAsync(arrayPath, session, forceRefresh: true, ct).ConfigureAwait(false);
        if (diskRes.Succeeded)
        {
            DiskSummaryDto disk = diskRes.Value!;
            if (disk.IsSystemProtected)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    disk.ProtectionReason ?? $"Системный RAID-массив '{arrayPath}' нельзя остановить.");
            }

            if (disk.Partitions.Any(p => p.IsMounted))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"Массив '{arrayPath}' содержит смонтированные разделы. Сначала размонтируйте их.");
            }
        }

        LsblkRawNode? rawNode = await FindLsblkNodeAsync(arrayPath, session, ct).ConfigureAwait(false);
        if (rawNode is not null && rawNode.MountPoints.Count > 0)
        {
            if (rawNode.MountPoints.Any(DiskPathValidator.IsSystemProtectedMountPoint))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Системный RAID-массив '{arrayPath}' защищён от остановки.");
            }

            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"RAID-массив '{arrayPath}' смонтирован в '{rawNode.MountPoints[0]}'. Сначала размонтируйте его.");
        }

        CommandResult res = await RunPrivilegedAsync(mdadmBin, ["--stop", "--", arrayPath], session, ct).ConfigureAwait(false);
        if (!res.IsSuccess)
        {
            return ModuleResult.FromCommandResult(res, $"Не удалось остановить RAID-массив '{arrayPath}'.");
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> AssembleRaidArraysAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для сборки RAID-массивов.");
        }

        string? mdadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "mdadm", session, ct).ConfigureAwait(false);
        if (mdadmBin is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита mdadm не установлена. Установите пакет mdadm в разделе «Пакеты».");
        }

        CommandResult res = await RunPrivilegedAsync(mdadmBin, ["--assemble", "--scan"], session, ct).ConfigureAwait(false);
        if (!res.IsSuccess)
        {
            string combined = $"{res.StdErr}\n{res.StdOut}";
            if (combined.Contains("No arrays found", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult.Ok();
            }

            return ModuleResult.FromCommandResult(res, "Не удалось выполнить сборку RAID-массивов.");
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<DiskHealthDetailsDto>> GetDiskHealthAsync(
        string diskDevicePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(diskDevicePath, out string diskPath, out string? err))
        {
            return ModuleResult<DiskHealthDetailsDto>.Fail(ModuleErrorCode.ValidationError, err!);
        }

        ModuleResult<DiskSummaryDto> diskRes = await GetDiskDetailsAsync(diskPath, session, forceRefresh: false, ct).ConfigureAwait(false);
        if (!diskRes.Succeeded)
        {
            return ModuleResult<DiskHealthDetailsDto>.Fail(diskRes.ErrorCode, diskRes.ErrorMessage!);
        }

        DiskSummaryDto disk = diskRes.Value!;
        if (disk.MediaKind is DiskMediaKind.Emmc or DiskMediaKind.SdCard)
        {
            DiskSysfsInfo sysfs = await ReadSysfsForDiskAsync(disk.Name, isLoop: false, isMmc: true, session, ct).ConfigureAwait(false);
            return ModuleResult<DiskHealthDetailsDto>.Ok(BuildMmcHealthDetails(disk, sysfs));
        }

        if (disk.MediaKind is DiskMediaKind.LoopImage or DiskMediaKind.RaidArray)
        {
            return ModuleResult<DiskHealthDetailsDto>.Ok(new DiskHealthDetailsDto(
                DevicePath: disk.DevicePath,
                DisplayName: disk.DisplayName,
                MediaKind: disk.MediaKind,
                OverallHealth: DiskHealthState.NotSupported,
                SummaryText: disk.MediaKind == DiskMediaKind.LoopImage
                    ? "Для виртуальных loop-образов телеметрия S.M.A.R.T. не применяется."
                    : "Для программных RAID-массивов проверяйте S.M.A.R.T. каждого физического диска-участника отдельно.",
                RequiresSudoForSmart: false,
                SmartSupported: false,
                SmartEnabled: false,
                SmartPassed: null,
                TemperatureCelsius: null,
                PowerOnHours: null,
                PowerCycleCount: null,
                WearRemainingPercent: null,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: null,
                PendingSectors: null,
                UncorrectableErrors: null,
                TotalBytesWritten: null,
                ModelFamily: null,
                SerialNumber: disk.Serial,
                FirmwareVersion: null,
                RotationRateRpm: null,
                InterfaceSpeed: null,
                Attributes: Array.Empty<DiskSmartAttributeDto>(),
                SelfTests: Array.Empty<DiskSmartSelfTestDto>()));
        }

        string? smartctlBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "smartctl", session, ct).ConfigureAwait(false);
        if (smartctlBin is null)
        {
            return ModuleResult<DiskHealthDetailsDto>.Ok(new DiskHealthDetailsDto(
                DevicePath: disk.DevicePath,
                DisplayName: disk.DisplayName,
                MediaKind: disk.MediaKind,
                OverallHealth: DiskHealthState.NotSupported,
                SummaryText: "Утилита smartctl (пакет smartmontools) не установлена.",
                RequiresSudoForSmart: false,
                SmartSupported: false,
                SmartEnabled: false,
                SmartPassed: null,
                TemperatureCelsius: disk.TemperatureCelsius,
                PowerOnHours: null,
                PowerCycleCount: null,
                WearRemainingPercent: null,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: null,
                PendingSectors: null,
                UncorrectableErrors: null,
                TotalBytesWritten: null,
                ModelFamily: null,
                SerialNumber: disk.Serial,
                FirmwareVersion: null,
                RotationRateRpm: null,
                InterfaceSpeed: null,
                Attributes: Array.Empty<DiskSmartAttributeDto>(),
                SelfTests: Array.Empty<DiskSmartSelfTestDto>()));
        }

        if (!DiskSystemTools.CanAttemptSudoForRead(session))
        {
            return ModuleResult<DiskHealthDetailsDto>.Ok(new DiskHealthDetailsDto(
                DevicePath: disk.DevicePath,
                DisplayName: disk.DisplayName,
                MediaKind: disk.MediaKind,
                OverallHealth: DiskHealthState.Unknown,
                SummaryText: "Для чтения S.M.A.R.T.-данных требуются права администратора (sudo).",
                RequiresSudoForSmart: true,
                SmartSupported: true,
                SmartEnabled: false,
                SmartPassed: null,
                TemperatureCelsius: disk.TemperatureCelsius,
                PowerOnHours: null,
                PowerCycleCount: null,
                WearRemainingPercent: null,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: null,
                PendingSectors: null,
                UncorrectableErrors: null,
                TotalBytesWritten: null,
                ModelFamily: null,
                SerialNumber: disk.Serial,
                FirmwareVersion: null,
                RotationRateRpm: null,
                InterfaceSpeed: null,
                Attributes: Array.Empty<DiskSmartAttributeDto>(),
                SelfTests: Array.Empty<DiskSmartSelfTestDto>()));
        }

        CommandResult smartRes = await RunSmartctlWithSatFallbackAsync(
            smartctlBin,
            ["-j", "-a", disk.DevicePath],
            session,
            ct).ConfigureAwait(false);

        if (smartRes.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied)
        {
            return ModuleResult<DiskHealthDetailsDto>.Fail(
                ModuleResult.MapFailureKind(smartRes.FailureKind),
                ModuleResult.ExtractDiagnostic(smartRes.StdErr, smartRes.StdOut, "Недостаточно прав для запуска smartctl."));
        }

        if (smartRes.FailureKind == CommandFailureKind.TimedOut)
        {
            return ModuleResult<DiskHealthDetailsDto>.Fail(ModuleErrorCode.TimedOut, "Истекло время ожидания smartctl.");
        }

        if (smartRes.FailureKind == CommandFailureKind.Cancelled)
        {
            return ModuleResult<DiskHealthDetailsDto>.Fail(ModuleErrorCode.Cancelled, "Чтение S.M.A.R.T. отменено.");
        }

        if (!SmartctlJsonParser.LooksLikeJson(smartRes.StdOut))
        {
            string diag = ModuleResult.ExtractDiagnostic(smartRes.StdErr, smartRes.StdOut, "Устройство не вернуло данные S.M.A.R.T.");
            return ModuleResult<DiskHealthDetailsDto>.Ok(new DiskHealthDetailsDto(
                DevicePath: disk.DevicePath,
                DisplayName: disk.DisplayName,
                MediaKind: disk.MediaKind,
                OverallHealth: DiskHealthState.NotSupported,
                SummaryText: diag,
                RequiresSudoForSmart: false,
                SmartSupported: false,
                SmartEnabled: false,
                SmartPassed: null,
                TemperatureCelsius: disk.TemperatureCelsius,
                PowerOnHours: null,
                PowerCycleCount: null,
                WearRemainingPercent: null,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: null,
                PendingSectors: null,
                UncorrectableErrors: null,
                TotalBytesWritten: null,
                ModelFamily: null,
                SerialNumber: disk.Serial,
                FirmwareVersion: null,
                RotationRateRpm: null,
                InterfaceSpeed: null,
                Attributes: Array.Empty<DiskSmartAttributeDto>(),
                SelfTests: Array.Empty<DiskSmartSelfTestDto>()));
        }

        DiskHealthDetailsDto details = SmartctlJsonParser.ParseDetails(
            disk.DevicePath,
            disk.DisplayName,
            disk.MediaKind,
            smartRes.StdOut,
            disk.TemperatureCelsius);

        return ModuleResult<DiskHealthDetailsDto>.Ok(details);
    }

    public async Task<ModuleResult> StartSmartSelfTestAsync(
        string diskDevicePath,
        bool longTest,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!DiskPathValidator.ValidateBlockDevicePath(diskDevicePath, out string diskPath, out string? err))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, err!);
        }

        if (!DiskSystemTools.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для запуска самотестирования S.M.A.R.T.");
        }

        string? smartctlBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "smartctl", session, ct).ConfigureAwait(false);
        if (smartctlBin is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита smartctl (пакет smartmontools) не установлена.");
        }

        string testType = longTest ? "long" : "short";
        CommandResult res = await RunPrivilegedAsync(smartctlBin, ["-t", testType, diskPath], session, ct).ConfigureAwait(false);

        if (SmartctlJsonParser.NeedsSatDeviceTypeRetry(res.StdOut, res.StdErr))
        {
            res = await RunPrivilegedAsync(smartctlBin, ["-d", "sat", "-t", testType, diskPath], session, ct).ConfigureAwait(false);
        }

        if (res.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied or CommandFailureKind.TimedOut or CommandFailureKind.Cancelled or CommandFailureKind.CommandNotFound)
        {
            return ModuleResult.FromCommandResult(res, $"Не удалось запустить тест S.M.A.R.T. для '{diskPath}'.");
        }

        if (res.ExitCode == 0 ||
            res.StdOut.Contains("Testing has begun", StringComparison.OrdinalIgnoreCase) ||
            res.StdOut.Contains("Self-testing will begin", StringComparison.OrdinalIgnoreCase))
        {
            return ModuleResult.Ok();
        }

        return ModuleResult.FromCommandResult(res, $"Устройство '{diskPath}' отклонило запуск S.M.A.R.T. самотестирования.");
    }

    private async Task<ModuleResult<IReadOnlyList<LsblkRawNode>>> LoadLsblkTreeAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string lsblkBin = DiskSystemTools.ResolveLocalBinaryOrFallback("lsblk");
        CommandResult res = await RunReadAsync(
            lsblkBin,
            ["-J", "-b", "-o", LsblkJsonParser.FullColumns],
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess &&
            (res.StdErr.Contains("unknown column", StringComparison.OrdinalIgnoreCase) ||
             res.StdOut.Contains("unknown column", StringComparison.OrdinalIgnoreCase)))
        {
            res = await RunReadAsync(
                lsblkBin,
                ["-J", "-b", "-o", LsblkJsonParser.LegacyColumns],
                session,
                ct).ConfigureAwait(false);
        }

        if (!res.IsSuccess)
        {
            return ModuleResult<IReadOnlyList<LsblkRawNode>>.FromCommandResult(res, "Не удалось получить список блочных устройств через lsblk.");
        }

        return ModuleResult<IReadOnlyList<LsblkRawNode>>.Ok(LsblkJsonParser.ParseRawTree(res.StdOut));
    }

    private async Task<LsblkRawNode?> FindLsblkNodeAsync(
        string devicePath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        ModuleResult<IReadOnlyList<LsblkRawNode>> res = await LoadLsblkTreeAsync(session, ct).ConfigureAwait(false);
        if (!res.Succeeded)
        {
            return null;
        }

        return LsblkJsonParser.FlattenUniqueNodes(res.Value!)
            .FirstOrDefault(n => string.Equals(LsblkJsonParser.NormalizeDevicePath(n), devicePath, StringComparison.Ordinal));
    }

    private async Task<ModuleResult<(DiskSummaryDto Disk, DiskPartitionDto Partition)>> FindPartitionAsync(
        string partitionDevicePath,
        UserExecutionSession session,
        bool forceRefresh,
        CancellationToken ct)
    {
        ModuleResult<IReadOnlyList<DiskSummaryDto>> disksRes = await GetDisksAsync(session, forceRefresh, ct).ConfigureAwait(false);
        if (!disksRes.Succeeded)
        {
            return ModuleResult<(DiskSummaryDto, DiskPartitionDto)>.Fail(disksRes.ErrorCode, disksRes.ErrorMessage!);
        }

        foreach (DiskSummaryDto disk in disksRes.Value!)
        {
            DiskPartitionDto? part = disk.Partitions.FirstOrDefault(p =>
                string.Equals(p.DevicePath, partitionDevicePath, StringComparison.Ordinal));
            if (part is not null)
            {
                return ModuleResult<(DiskSummaryDto, DiskPartitionDto)>.Ok((disk, part));
            }
        }

        return ModuleResult<(DiskSummaryDto, DiskPartitionDto)>.Fail(
            ModuleErrorCode.NotFound,
            $"Раздел '{partitionDevicePath}' не найден.");
    }

    private async Task<DiskSmartSummary> GetCachedSmartSummaryAsync(
        string smartctlBin,
        string devicePath,
        bool forceRefresh,
        UserExecutionSession session,
        CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (!forceRefresh &&
            _smartCache.TryGetValue(devicePath, out CachedSmartSummary? cached) &&
            now - cached.CachedAt < SmartSummaryCacheTtl)
        {
            return cached.Summary;
        }

        CommandResult res = await RunSmartctlWithSatFallbackAsync(
            smartctlBin,
            ["-j", "-i", "-H", "-A", "-l", "selftest", devicePath],
            session,
            ct,
            timeout: TimeSpan.FromSeconds(8)).ConfigureAwait(false);

        DiskSmartSummary summary = SmartctlJsonParser.LooksLikeJson(res.StdOut)
            ? SmartctlJsonParser.ParseSummary(res.StdOut)
            : new DiskSmartSummary(null, DiskHealthState.Unknown, null);

        _smartCache[devicePath] = new CachedSmartSummary(summary, now);
        return summary;
    }

    private async Task<CommandResult> RunSmartctlWithSatFallbackAsync(
        string smartctlBin,
        IReadOnlyList<string> args,
        UserExecutionSession session,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        CommandPrivilegeMode privMode = (session.Mode == ExecutionContextMode.CurrentProcess &&
                                         string.Equals(session.Username, "root", StringComparison.Ordinal))
            ? CommandPrivilegeMode.CurrentProcess
            : CommandPrivilegeMode.RequireSudo;

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = smartctlBin,
                Arguments = args,
                PrivilegeMode = privMode,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (SmartctlJsonParser.NeedsSatDeviceTypeRetry(res.StdOut, res.StdErr))
        {
            var satArgs = new List<string>(args.Count + 2) { "-d", "sat" };
            satArgs.AddRange(args);
            res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = smartctlBin,
                    Arguments = satArgs,
                    PrivilegeMode = privMode,
                    ForceEnglishLocale = true,
                    Timeout = timeout ?? TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);
        }

        return res;
    }

    private async Task<DiskSysfsInfo> ReadSysfsForDiskAsync(
        string kname,
        bool isLoop,
        bool isMmc,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? loopBacking = isLoop
            ? await ReadLoopBackingFileAsync(kname, session, ct).ConfigureAwait(false)
            : null;

        if (!OperatingSystem.IsLinux())
        {
            return new DiskSysfsInfo(LoopBackingFile: loopBacking);
        }

        string? mmcType = null;
        string? mmcName = null;
        string? mmcDate = null;
        string? mmcFwRev = null;
        string? mmcSerial = null;
        string? mmcPreEol = null;
        string? mmcLifeTime = null;

        if (isMmc)
        {
            string devDir = $"/sys/block/{kname}/device";
            mmcType = ReadLocalSysfsString($"{devDir}/type");
            mmcName = ReadLocalSysfsString($"{devDir}/name");
            mmcDate = ReadLocalSysfsString($"{devDir}/date");
            mmcFwRev = ReadLocalSysfsString($"{devDir}/fwrev");
            mmcSerial = ReadLocalSysfsString($"{devDir}/serial");
            mmcPreEol = ReadLocalSysfsString($"{devDir}/pre_eol_info");
            mmcLifeTime = ReadLocalSysfsString($"{devDir}/life_time");
        }

        int? hwmonTemp = ReadLocalHwmonTemperature(kname);

        return new DiskSysfsInfo(
            LoopBackingFile: loopBacking,
            MmcType: mmcType,
            MmcName: mmcName,
            MmcDate: mmcDate,
            MmcFwRev: mmcFwRev,
            MmcSerial: mmcSerial,
            MmcPreEolInfo: mmcPreEol,
            MmcLifeTime: mmcLifeTime,
            HwmonTemperatureCelsius: hwmonTemp);
    }

    private async Task<string?> ReadLoopBackingFileAsync(
        string kname,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string path = $"/sys/block/{kname}/loop/backing_file";
        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (File.Exists(path))
                {
                    string text = (await File.ReadAllTextAsync(path, ct).ConfigureAwait(false)).Trim();
                    return string.IsNullOrEmpty(text) ? null : text;
                }

                return null;
            }
            catch (UnauthorizedAccessException)
            {
                // Fall back to fileAccessor below if permitted.
            }
            catch
            {
                return null;
            }
        }

        if (!DiskSystemTools.CanAttemptSudoForRead(session))
        {
            return null;
        }

        try
        {
            string? text = await _fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(text) ? null : text.Trim();
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadLocalSysfsString(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            string text = File.ReadAllText(path).Trim();
            return string.IsNullOrEmpty(text) ? null : text;
        }
        catch
        {
            return null;
        }
    }

    private static int? ReadLocalHwmonTemperature(string kname)
    {
        string[] candidateHwmonParents =
        [
            $"/sys/block/{kname}/device/hwmon",
            $"/sys/block/{kname}/device/device/hwmon"
        ];

        foreach (string hwmonRoot in candidateHwmonParents)
        {
            try
            {
                if (!Directory.Exists(hwmonRoot))
                {
                    continue;
                }

                foreach (string hwmonDir in Directory.EnumerateDirectories(hwmonRoot, "hwmon*"))
                {
                    string tempFile = Path.Combine(hwmonDir, "temp1_input");
                    if (!File.Exists(tempFile))
                    {
                        continue;
                    }

                    string raw = File.ReadAllText(tempFile).Trim();
                    if (long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long milliC))
                    {
                        int celsius = (int)(milliC / 1000L);
                        if (celsius is >= 1 and <= 115)
                        {
                            return celsius;
                        }
                    }
                }
            }
            catch
            {
                // Ignore unreadable sysfs hwmon directories.
            }
        }

        return null;
    }

    private static DiskHealthDetailsDto BuildMmcHealthDetails(DiskSummaryDto disk, DiskSysfsInfo sysfs)
    {
        DiskHealthState health = LsblkJsonParser.EvaluateMmcHealthState(sysfs.MmcPreEolInfo, sysfs.MmcLifeTime);
        string? preEolText = null;
        if (LsblkJsonParser.TryParseHexByte(sysfs.MmcPreEolInfo, out int preEol))
        {
            preEolText = preEol switch
            {
                1 => $"Норма (0x{preEol:X2})",
                2 => $"Предупреждение: израсходовано ≥80% резервных блоков (0x{preEol:X2})",
                >= 3 => $"Критично: резервные блоки почти исчерпаны (0x{preEol:X2})",
                _ => sysfs.MmcPreEolInfo
            };
        }

        string? lifeTimeText = null;
        int? wearRemaining = null;
        if (LsblkJsonParser.TryParseLifeTimePair(sysfs.MmcLifeTime, out int typeA, out int typeB))
        {
            string FormatBucket(int val) => val switch
            {
                <= 0 => "нет данных",
                >= 11 => "превышен лимит (100%+)",
                _ => $"{(val - 1) * 10}–{val * 10}%"
            };

            lifeTimeText = $"SLC/кэш (A): {FormatBucket(typeA)}, основной массив (B): {FormatBucket(typeB)} ({sysfs.MmcLifeTime})";
            int worst = Math.Max(typeA, typeB);
            if (worst >= 1)
            {
                wearRemaining = worst >= 11 ? 0 : Math.Clamp(100 - (worst - 1) * 10, 0, 100);
            }
        }

        if (health == DiskHealthState.Unknown && disk.MediaKind == DiskMediaKind.SdCard)
        {
            health = DiskHealthState.NotSupported;
        }

        string summaryText = health switch
        {
            DiskHealthState.Healthy => "Состояние eMMC по регистрам EXT_CSD в норме.",
            DiskHealthState.Warning => "Повышенный износ флеш-памяти eMMC по данным EXT_CSD.",
            DiskHealthState.Critical => "Критический износ eMMC: рекомендуется перенос данных.",
            DiskHealthState.NotSupported => "SD-карты обычно не передают внутренние счётчики износа; доступны базовые сведения из sysfs.",
            _ => "Доступны базовые сведения из sysfs."
        };

        return new DiskHealthDetailsDto(
            DevicePath: disk.DevicePath,
            DisplayName: disk.DisplayName,
            MediaKind: disk.MediaKind,
            OverallHealth: health,
            SummaryText: summaryText,
            RequiresSudoForSmart: false,
            SmartSupported: false,
            SmartEnabled: false,
            SmartPassed: null,
            TemperatureCelsius: disk.TemperatureCelsius,
            PowerOnHours: null,
            PowerCycleCount: null,
            WearRemainingPercent: wearRemaining,
            EmmcPreEolStatus: preEolText,
            EmmcLifeTimeStatus: lifeTimeText,
            ReallocatedSectors: null,
            PendingSectors: null,
            UncorrectableErrors: null,
            TotalBytesWritten: null,
            ModelFamily: sysfs.MmcName,
            SerialNumber: sysfs.MmcSerial ?? disk.Serial,
            FirmwareVersion: sysfs.MmcFwRev,
            RotationRateRpm: null,
            InterfaceSpeed: disk.MediaKind == DiskMediaKind.Emmc ? "eMMC" : "SD/MMC",
            Attributes: Array.Empty<DiskSmartAttributeDto>(),
            SelfTests: Array.Empty<DiskSmartSelfTestDto>());
    }

    private async Task<string?> ResolveMkfsBinaryAsync(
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

    private static IReadOnlyList<string> BuildLabelCommandArgs(
        string canonicalFs,
        string binaryName,
        DiskPartitionDto part,
        string label)
    {
        return canonicalFs switch
        {
            "ext2" or "ext3" or "ext4" => binaryName == "tune2fs"
                ? ["-L", label, "--", part.DevicePath]
                : [part.DevicePath, label],
            "vfat" => [part.DevicePath, label],
            "exfat" => binaryName == "tune.exfat"
                ? ["-L", label, part.DevicePath]
                : [part.DevicePath, label],
            "ntfs" => [part.DevicePath, label],
            "btrfs" => ["filesystem", "label", part.IsMounted && part.PrimaryMountPoint is not null ? part.PrimaryMountPoint : part.DevicePath, label],
            "xfs" => ["-L", string.IsNullOrEmpty(label) ? "--" : label, part.DevicePath],
            _ => [part.DevicePath, label]
        };
    }

    private async Task<ModuleResult> ResizeFilesystemAsync(
        string canonicalFs,
        DiskPartitionDto part,
        UserExecutionSession session,
        CancellationToken ct)
    {
        switch (canonicalFs)
        {
            case "ext2":
            case "ext3":
            case "ext4":
                if (!part.IsMounted)
                {
                    string? e2fsckBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "e2fsck", session, ct).ConfigureAwait(false);
                    if (e2fsckBin is not null)
                    {
                        CommandResult fsckRes = await RunPrivilegedAsync(
                            e2fsckBin,
                            ["-f", "-p", "--", part.DevicePath],
                            session,
                            ct,
                            timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

                        if (fsckRes.FailureKind != CommandFailureKind.None &&
                            fsckRes.FailureKind != CommandFailureKind.NonZeroExit)
                        {
                            return ModuleResult.FromCommandResult(fsckRes, $"Ошибка запуска e2fsck перед расширением '{part.DevicePath}'.");
                        }

                        // Exit codes 0 (clean) and 1 (errors corrected) are successful for e2fsck -p.
                        if (fsckRes.ExitCode is not (0 or 1))
                        {
                            return ModuleResult.Fail(
                                ModuleErrorCode.CommandFailed,
                                $"e2fsck вернул код {fsckRes.ExitCode} перед расширением '{part.DevicePath}': {ModuleResult.ExtractDiagnostic(fsckRes.StdErr, fsckRes.StdOut, "проверка не пройдена")}");
                        }
                    }
                }

                string resize2fsBin = (await DiskSystemTools.ResolveToolAsync(_commandRunner, "resize2fs", session, ct).ConfigureAwait(false))
                                      ?? "resize2fs";
                CommandResult r2Res = await RunPrivilegedAsync(
                    resize2fsBin,
                    ["--", part.DevicePath],
                    session,
                    ct,
                    timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);
                return r2Res.IsSuccess
                    ? ModuleResult.Ok()
                    : ModuleResult.FromCommandResult(r2Res, $"Не удалось расширить файловую систему '{part.DevicePath}'.");

            case "btrfs":
                if (!part.IsMounted || string.IsNullOrEmpty(part.PrimaryMountPoint))
                {
                    return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Для расширения Btrfs раздел должен быть смонтирован.");
                }

                string btrfsBin = (await DiskSystemTools.ResolveToolAsync(_commandRunner, "btrfs", session, ct).ConfigureAwait(false)) ?? "btrfs";
                CommandResult btrfsRes = await RunPrivilegedAsync(
                    btrfsBin,
                    ["filesystem", "resize", "max", part.PrimaryMountPoint],
                    session,
                    ct,
                    timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);
                return btrfsRes.IsSuccess
                    ? ModuleResult.Ok()
                    : ModuleResult.FromCommandResult(btrfsRes, $"Не удалось расширить Btrfs в '{part.PrimaryMountPoint}'.");

            case "xfs":
                if (!part.IsMounted || string.IsNullOrEmpty(part.PrimaryMountPoint))
                {
                    return ModuleResult.Fail(ModuleErrorCode.DependencyConflict, "Для расширения XFS раздел должен быть смонтирован.");
                }

                string xfsBin = (await DiskSystemTools.ResolveToolAsync(_commandRunner, "xfs_growfs", session, ct).ConfigureAwait(false)) ?? "xfs_growfs";
                CommandResult xfsRes = await RunPrivilegedAsync(
                    xfsBin,
                    [part.PrimaryMountPoint],
                    session,
                    ct,
                    timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);
                return xfsRes.IsSuccess
                    ? ModuleResult.Ok()
                    : ModuleResult.FromCommandResult(xfsRes, $"Не удалось расширить XFS в '{part.PrimaryMountPoint}'.");

            case "ntfs":
                string ntfsBin = (await DiskSystemTools.ResolveToolAsync(_commandRunner, "ntfsresize", session, ct).ConfigureAwait(false)) ?? "ntfsresize";
                // ntfsresize rejects "--"; part.DevicePath is already validated to start with "/dev/".
                CommandResult ntfsRes = await RunPrivilegedAsync(
                    ntfsBin,
                    ["-f", part.DevicePath],
                    session,
                    ct,
                    timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);
                return ntfsRes.IsSuccess
                    ? ModuleResult.Ok()
                    : ModuleResult.FromCommandResult(ntfsRes, $"Не удалось расширить NTFS '{part.DevicePath}'.");

            case "f2fs":
                string f2fsBin = (await DiskSystemTools.ResolveToolAsync(_commandRunner, "resize.f2fs", session, ct).ConfigureAwait(false)) ?? "resize.f2fs";
                CommandResult f2fsRes = await RunPrivilegedAsync(
                    f2fsBin,
                    ["--", part.DevicePath],
                    session,
                    ct,
                    timeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);
                return f2fsRes.IsSuccess
                    ? ModuleResult.Ok()
                    : ModuleResult.FromCommandResult(f2fsRes, $"Не удалось расширить F2FS '{part.DevicePath}'.");

            default:
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Расширение для '{canonicalFs}' не поддерживается.");
        }
    }

    private async Task RefreshKernelPartitionTableAsync(
        string diskPath,
        UserExecutionSession session,
        CancellationToken ct,
        bool includePartxUpdate = false)
    {
        if (includePartxUpdate)
        {
            string? partxBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "partx", session, ct).ConfigureAwait(false);
            if (partxBin is not null)
            {
                await RunPrivilegedAsync(partxBin, ["-u", "--", diskPath], session, ct).ConfigureAwait(false);
            }
        }

        string? partprobeBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "partprobe", session, ct).ConfigureAwait(false);
        if (partprobeBin is not null)
        {
            await RunPrivilegedAsync(partprobeBin, ["--", diskPath], session, ct).ConfigureAwait(false);
        }

        await SettleUdevAsync(session, ct).ConfigureAwait(false);
    }

    private async Task SettleUdevAsync(UserExecutionSession session, CancellationToken ct)
    {
        string? udevadmBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "udevadm", session, ct).ConfigureAwait(false);
        if (udevadmBin is not null)
        {
            await RunPrivilegedAsync(udevadmBin, ["settle", "--timeout=10"], session, ct).ConfigureAwait(false);
        }
    }

    private async Task<string?> ProbeFilesystemTypeAsync(
        string devicePath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? blkidBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "blkid", session, ct).ConfigureAwait(false);
        if (blkidBin is not null && DiskSystemTools.CanAttemptSudoForRead(session))
        {
            CommandResult res = await RunPrivilegedAsync(blkidBin, ["-o", "value", "-s", "TYPE", "--", devicePath], session, ct).ConfigureAwait(false);
            if (res.IsSuccess && !string.IsNullOrWhiteSpace(res.StdOut))
            {
                return res.StdOut.Trim();
            }
        }

        LsblkRawNode? node = await FindLsblkNodeAsync(devicePath, session, ct).ConfigureAwait(false);
        return node?.FsType;
    }

    private async Task<string?> ProbeUuidAsync(
        string devicePath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? blkidBin = await DiskSystemTools.ResolveToolAsync(_commandRunner, "blkid", session, ct).ConfigureAwait(false);
        if (blkidBin is not null && DiskSystemTools.CanAttemptSudoForRead(session))
        {
            CommandResult res = await RunPrivilegedAsync(blkidBin, ["-o", "value", "-s", "UUID", "--", devicePath], session, ct).ConfigureAwait(false);
            if (res.IsSuccess && !string.IsNullOrWhiteSpace(res.StdOut))
            {
                return res.StdOut.Trim();
            }
        }

        LsblkRawNode? node = await FindLsblkNodeAsync(devicePath, session, ct).ConfigureAwait(false);
        return node?.Uuid;
    }

    private static string BuildMountOptions(
        string? filesystem,
        bool readOnly,
        bool allowRegularUserWrite,
        bool noAtime,
        bool forFstab)
    {
        var opts = new List<string>();
        if (forFstab)
        {
            opts.Add("defaults");
            opts.Add("nofail");
        }

        opts.Add(readOnly ? "ro" : "rw");
        if (noAtime)
        {
            opts.Add("noatime");
        }

        if (allowRegularUserWrite && !readOnly && !string.IsNullOrWhiteSpace(filesystem))
        {
            string lowerFs = filesystem.Trim().ToLowerInvariant();
            if (lowerFs is "vfat" or "fat" or "fat32" or "msdos" or "exfat" or "ntfs" or "ntfs3" or "fuseblk")
            {
                opts.Add("umask=000");
            }
        }

        return string.Join(',', opts);
    }

    private async Task<IReadOnlyList<FstabRecordDto>> ReadFstabSafeAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            string? text = await ReadFstabTextAsync(session, ct).ConfigureAwait(false);
            return FstabCodec.Parse(text);
        }
        catch
        {
            return Array.Empty<FstabRecordDto>();
        }
    }

    private async Task<string?> ReadFstabTextAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.ReadTextFileAsync(FstabPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            if (!DiskSystemTools.CanAttemptSudoForRead(session))
            {
                return null;
            }

            return await _fileAccessor.ReadTextFileAsync(FstabPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }
    }

    private async Task<ModuleResult> WriteFstabTextAsync(
        string content,
        UserExecutionSession session,
        CancellationToken ct)
    {
        FileWriteResult res = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: FstabPath,
                Content: content,
                OctalPermissions: "0644",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromFileWriteResult(res, "Не удалось сохранить изменения в /etc/fstab.");
    }

    private async Task<string?> ReadProcMdstatSafeAsync(UserExecutionSession session, CancellationToken ct)
    {
        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (!File.Exists(ProcMdstatPath))
                {
                    return null;
                }

                return await File.ReadAllTextAsync(ProcMdstatPath, ct).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
        }

        try
        {
            return await _fileAccessor.ReadTextFileAsync(ProcMdstatPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private async Task<MountInfoLookup> ReadMountInfoSafeAsync(UserExecutionSession session, CancellationToken ct)
    {
        string? raw = null;
        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (File.Exists(ProcMountInfoPath))
                {
                    raw = await File.ReadAllTextAsync(ProcMountInfoPath, ct).ConfigureAwait(false);
                }
            }
            catch
            {
                raw = null;
            }
        }
        else
        {
            try
            {
                raw = await _fileAccessor.ReadTextFileAsync(ProcMountInfoPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            }
            catch
            {
                raw = null;
            }
        }

        return ParseMountInfo(raw);
    }

    private static MountInfoLookup ParseMountInfo(string? raw)
    {
        var byMountPoint = new Dictionary<string, MountInfoRow>(StringComparer.Ordinal);
        var mountsByDevice = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        if (string.IsNullOrWhiteSpace(raw))
        {
            return new MountInfoLookup(byMountPoint, new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal));
        }

        foreach (string line in raw.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 10)
            {
                continue;
            }

            int sepIdx = Array.IndexOf(tokens, "-");
            if (sepIdx < 6 || sepIdx + 3 >= tokens.Length)
            {
                continue;
            }

            string mountPoint = UnescapeMountInfoToken(tokens[4]);
            string mountOpts = tokens[5];
            string fsType = tokens[sepIdx + 1];
            string source = UnescapeMountInfoToken(tokens[sepIdx + 2]);
            string superOpts = tokens[sepIdx + 3];

            string combinedOpts = string.IsNullOrEmpty(superOpts) ? mountOpts : $"{mountOpts},{superOpts}";
            byMountPoint[mountPoint] = new MountInfoRow(source, mountPoint, fsType, combinedOpts);

            if (source.StartsWith("/dev/", StringComparison.Ordinal))
            {
                if (!mountsByDevice.TryGetValue(source, out List<string>? list))
                {
                    list = new List<string>();
                    mountsByDevice[source] = list;
                }

                if (!list.Contains(mountPoint, StringComparer.Ordinal))
                {
                    list.Add(mountPoint);
                }
            }
        }

        var readOnlyMap = mountsByDevice.ToDictionary(
            k => k.Key,
            v => (IReadOnlyList<string>)v.Value,
            StringComparer.Ordinal);

        return new MountInfoLookup(byMountPoint, readOnlyMap);
    }

    private static string UnescapeMountInfoToken(string token)
    {
        if (!token.Contains('\\', StringComparison.Ordinal))
        {
            return token;
        }

        return token
            .Replace("\\040", " ", StringComparison.Ordinal)
            .Replace("\\011", "\t", StringComparison.Ordinal)
            .Replace("\\134", "\\", StringComparison.Ordinal);
    }

    private async Task<IReadOnlyDictionary<string, DfBytesRow>> ReadDfBytesAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult res = await RunReadAsync("df", ["-B1", "-P", "-T"], session, ct).ConfigureAwait(false);
        var map = new Dictionary<string, DfBytesRow>(StringComparer.Ordinal);
        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return map;
        }

        foreach (string line in res.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Filesystem", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Match m = DfPosixBytesLineRegex().Match(line.Trim());
            if (!m.Success)
            {
                continue;
            }

            string source = m.Groups[1].Value;
            string fs = m.Groups[2].Value;
            long.TryParse(m.Groups[3].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long total);
            long.TryParse(m.Groups[4].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long used);
            long.TryParse(m.Groups[5].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long avail);
            int.TryParse(m.Groups[6].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pct);
            string mp = m.Groups[7].Value.Trim();

            map[mp] = new DfBytesRow(source, fs, total, used, avail, pct, mp);
        }

        return map;
    }

    private async Task<IReadOnlyDictionary<string, DfInodesRow>> ReadDfInodesAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult res = await RunReadAsync("df", ["-i", "-P"], session, ct).ConfigureAwait(false);
        var map = new Dictionary<string, DfInodesRow>(StringComparer.Ordinal);
        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return map;
        }

        foreach (string line in res.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Filesystem", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Match m = DfPosixInodesLineRegex().Match(line.Trim());
            if (!m.Success)
            {
                continue;
            }

            long.TryParse(m.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long total);
            long.TryParse(m.Groups[3].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long used);
            int.TryParse(m.Groups[5].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pct);
            string mp = m.Groups[6].Value.Trim();

            map[mp] = new DfInodesRow(total, used, pct);
        }

        return map;
    }

    private static FstabRecordDto? FindFstabMatchForMountEntry(
        IReadOnlyList<FstabRecordDto> records,
        string mountPoint,
        string sourceDev,
        LsblkRawNode? blk)
    {
        FstabRecordDto? byMp = records.FirstOrDefault(r => string.Equals(r.MountPoint, mountPoint, StringComparison.Ordinal));
        if (byMp is not null)
        {
            return byMp;
        }

        if (blk is not null)
        {
            return LsblkJsonParser.FindMatchingFstabRecord(
                records,
                LsblkJsonParser.NormalizeDevicePath(blk),
                blk.Uuid,
                blk.PartUuid,
                blk.Label,
                blk.PartLabel);
        }

        return records.FirstOrDefault(r => string.Equals(r.Spec, sourceDev, StringComparison.Ordinal));
    }

    private static string? FindLoopParentPath(string devPath, IReadOnlyDictionary<string, string> loopBackingByPath)
    {
        foreach (string loopKey in loopBackingByPath.Keys)
        {
            if (devPath.StartsWith(loopKey + "p", StringComparison.Ordinal))
            {
                return loopKey;
            }
        }

        return null;
    }

    private static bool IsVirtualKernelMount(string sourceDev, string fsType, bool isLoopBackingKnown)
    {
        if (isLoopBackingKnown || sourceDev.StartsWith("/dev/", StringComparison.Ordinal))
        {
            return false;
        }

        return fsType.ToLowerInvariant() is
            "proc" or "sysfs" or "devtmpfs" or "devpts" or "tmpfs" or "cgroup" or "cgroup2" or
            "pstore" or "bpf" or "tracefs" or "debugfs" or "securityfs" or "configfs" or
            "fusectl" or "hugetlbfs" or "mqueue" or "autofs" or "rpc_pipefs" or "efivarfs" or
            "binfmt_misc" or "ramfs" or "nsfs" or "overlay" or "squashfs";
    }

    private static IReadOnlyList<DiskBusyProcessDto> ParseFuserOutput(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return Array.Empty<DiskBusyProcessDto>();
        }

        var list = new List<DiskBusyProcessDto>();
        var seenPids = new HashSet<int>();

        foreach (string rawLine in raw.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.StartsWith("USER", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // First line may include "<path>:" prefix before USER/PID/ACCESS/COMMAND
            int colonIdx = trimmed.IndexOf(':');
            if (colonIdx > 0 && trimmed.StartsWith('/'))
            {
                trimmed = trimmed[(colonIdx + 1)..].Trim();
            }

            string[] tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 4)
            {
                continue;
            }

            string user = tokens[0];
            if (!int.TryParse(tokens[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid) || pid <= 0)
            {
                continue;
            }

            string access = tokens[2];
            string procName = string.Join(' ', tokens[3..]);
            if (seenPids.Add(pid))
            {
                list.Add(new DiskBusyProcessDto(pid, user, procName, access));
            }
        }

        return list;
    }

    private static IReadOnlyList<DiskBusyProcessDto> ParseLsofMachineOutput(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return Array.Empty<DiskBusyProcessDto>();
        }

        var list = new List<DiskBusyProcessDto>();
        var seenPids = new HashSet<int>();

        int? currentPid = null;
        string currentUser = string.Empty;
        string currentCmd = string.Empty;
        string currentAccess = "open";

        void FlushCurrent()
        {
            if (currentPid.HasValue && currentPid.Value > 0 && seenPids.Add(currentPid.Value))
            {
                list.Add(new DiskBusyProcessDto(
                    currentPid.Value,
                    string.IsNullOrEmpty(currentUser) ? "unknown" : currentUser,
                    string.IsNullOrEmpty(currentCmd) ? "unknown" : currentCmd,
                    currentAccess));
            }
        }

        foreach (string rawLine in raw.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (rawLine.Length < 2)
            {
                continue;
            }

            char field = rawLine[0];
            string val = rawLine[1..];
            switch (field)
            {
                case 'p':
                    FlushCurrent();
                    currentPid = int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) ? p : null;
                    currentUser = string.Empty;
                    currentCmd = string.Empty;
                    currentAccess = "open";
                    break;
                case 'u':
                    currentUser = val;
                    break;
                case 'L':
                    if (string.IsNullOrEmpty(currentUser))
                    {
                        currentUser = val;
                    }

                    break;
                case 'c':
                    currentCmd = val;
                    break;
                case 'f':
                    currentAccess = val;
                    break;
            }
        }

        FlushCurrent();
        return list;
    }

    private Task<CommandResult> RunReadAsync(
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    private Task<CommandResult> RunPrivilegedAsync(
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct,
        string? standardInput = null,
        TimeSpan? timeout = null)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                StandardInput = standardInput,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(60)
            },
            session,
            ct);
    }

    private async Task<ModuleResult> EnsureNetworkMountHelperInstalledAsync(
        NetworkShareProtocol protocol,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (protocol == NetworkShareProtocol.Smb)
        {
            string? mountCifs = await DiskSystemTools.ResolveToolAsync(_commandRunner, "mount.cifs", session, ct).ConfigureAwait(false);
            if (mountCifs is null)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    "Утилита mount.cifs (пакет cifs-utils) не установлена. Установите пакет cifs-utils в разделе «Пакеты».");
            }

            return ModuleResult.Ok();
        }

        string? mountNfs = await DiskSystemTools.ResolveToolAsync(_commandRunner, "mount.nfs", session, ct).ConfigureAwait(false);
        string? mountNfs4 = mountNfs is null
            ? await DiskSystemTools.ResolveToolAsync(_commandRunner, "mount.nfs4", session, ct).ConfigureAwait(false)
            : mountNfs;

        if (mountNfs4 is null)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Утилита mount.nfs (пакет nfs-common) не установлена. Установите пакет nfs-common в разделе «Пакеты».");
        }

        return ModuleResult.Ok();
    }

    private static bool IsManagedCredentialsReferenced(IReadOnlyList<FstabRecordDto> records, string credPath) =>
        records.Any(r => string.Equals(
            DiskPathValidator.TryExtractManagedCifsCredentialsPath(r.Options),
            credPath,
            StringComparison.Ordinal));

    private async Task DeleteFileBestEffortAsync(string path, UserExecutionSession session)
    {
        try
        {
            await _fileAccessor.DeleteFileAsync(path, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static bool HasTool(IReadOnlyDictionary<string, string?> tools, string name) =>
        tools.TryGetValue(name, out string? path) && !string.IsNullOrEmpty(path);

    private sealed record CachedSmartSummary(DiskSmartSummary Summary, DateTimeOffset CachedAt);
    private sealed record MountInfoRow(string MountSource, string MountPoint, string Filesystem, string CombinedOptions);
    private sealed record MountInfoLookup(
        IReadOnlyDictionary<string, MountInfoRow> EntriesByMountPoint,
        IReadOnlyDictionary<string, IReadOnlyList<string>> MountPointsByDevice);
    private sealed record DfBytesRow(
        string Source,
        string Filesystem,
        long TotalBytes,
        long UsedBytes,
        long AvailableBytes,
        int UsePercent,
        string MountPoint);
    private sealed record DfInodesRow(long Total, long Used, int UsePercent);
}
