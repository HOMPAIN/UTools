using System.Globalization;
using System.Text;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Firewall;
using UTools.Modules.Shares.Internal;

namespace UTools.Modules.Shares;

/// <summary>
/// Manages Samba (SMB/CIFS) network folder shares, POSIX ACL synchronization,
/// SMB user accounts, and live connections over ILinuxCommandRunner.
/// </summary>
public sealed class LinuxShareManagementService : IShareManagementService
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IFirewallManagementService? _firewallService;
    private readonly string _smbConfPath;
    private readonly string _utoolsSharesConfPath;
    private readonly string? _userSharesDirOverride;
    private readonly bool _allowSystemSideEffects;
    private readonly SemaphoreSlim _mutationLock = new(1, 1);

    public LinuxShareManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IFirewallManagementService? firewallService = null)
        : this(
            commandRunner,
            fileAccessor,
            firewallService,
            SambaConfigCodec.DefaultSmbConfPath,
            SambaConfigCodec.DefaultUToolsSharesConfPath,
            userSharesDirOverride: null,
            allowSystemSideEffects: true)
    {
    }

    internal LinuxShareManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IFirewallManagementService? firewallService,
        string smbConfPath,
        string utoolsSharesConfPath,
        string? userSharesDirOverride,
        bool allowSystemSideEffects)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        ArgumentException.ThrowIfNullOrWhiteSpace(smbConfPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(utoolsSharesConfPath);

        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _firewallService = firewallService;
        _smbConfPath = ShareValidators.NormalizeLinuxPath(smbConfPath);
        _utoolsSharesConfPath = ShareValidators.NormalizeLinuxPath(utoolsSharesConfPath);
        _userSharesDirOverride = string.IsNullOrWhiteSpace(userSharesDirOverride)
            ? null
            : ShareValidators.NormalizeLinuxPath(userSharesDirOverride);
        _allowSystemSideEffects = allowSystemSideEffects;
    }

    public async Task<ModuleResult<ShareWorkspaceSnapshot>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var statusTask = GetStatusInternalAsync(session, ct);
        var passwdTask = ShareSystemHelpers.ReadPasswdEntriesAsync(ct);
        var groupNamesTask = ShareSystemHelpers.ReadGroupNamesByGidAsync(ct);
        var uidMinTask = ShareSystemHelpers.ReadUidMinAsync(ct);

        await Task.WhenAll(statusTask, passwdTask, groupNamesTask, uidMinTask).ConfigureAwait(false);

        SambaServiceStatusInfo status = await statusTask.ConfigureAwait(false);
        IReadOnlyList<LinuxPasswdEntry> passwdEntries = await passwdTask.ConfigureAwait(false);
        Dictionary<int, string> groupNames = await groupNamesTask.ConfigureAwait(false);
        int uidMin = await uidMinTask.ConfigureAwait(false);

        var groupMembersByName = await ShareSystemHelpers.ReadGroupMembersByNameAsync(passwdEntries, ct).ConfigureAwait(false);
        var usernameByUid = passwdEntries
            .GroupBy(p => p.Uid)
            .ToDictionary(g => g.Key, g => g.First().Username);

        var pdbUsersTask = ReadPdbUsersBestEffortAsync(status.IsSambaInstalled, session, ct);
        var rawSharesTask = DiscoverAllShareSectionsAsync(usernameByUid, session, ct);
        var smbStatusTask = status.IsSambaInstalled && status.DaemonState == SambaDaemonState.Running
            ? ReadSmbStatusBestEffortAsync(session, ct)
            : Task.FromResult(new ParsedSmbStatusResult([], [], []));

        await Task.WhenAll(pdbUsersTask, rawSharesTask, smbStatusTask).ConfigureAwait(false);

        IReadOnlyList<ParsedPdbUserEntry> pdbUsers = await pdbUsersTask.ConfigureAwait(false);
        IReadOnlyList<(ShareSourceKind Source, ParsedSmbShareSection Section)> rawShares = await rawSharesTask.ConfigureAwait(false);
        ParsedSmbStatusResult smbStatus = await smbStatusTask.ConfigureAwait(false);

        var pdbByUser = pdbUsers
            .GroupBy(u => u.Username, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        IReadOnlyList<ShareFolderInfo> shares = await BuildShareFolderInfosAsync(
            rawShares,
            pdbByUser,
            groupMembersByName,
            status.IsSambaInstalled,
            session,
            ct).ConfigureAwait(false);

        IReadOnlyList<SmbUserInfo> users = BuildSmbUsersList(passwdEntries, groupNames, uidMin, pdbByUser, shares);

        return ModuleResult<ShareWorkspaceSnapshot>.Ok(new ShareWorkspaceSnapshot(
            status,
            shares,
            users,
            smbStatus.Sessions,
            smbStatus.Connections,
            smbStatus.LockedFiles));
    }

    public async Task<ModuleResult<SambaServiceStatusInfo>> GetStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        SambaServiceStatusInfo status = await GetStatusInternalAsync(session, ct).ConfigureAwait(false);
        return ModuleResult<SambaServiceStatusInfo>.Ok(status);
    }

    public async Task<ModuleResult<IReadOnlyList<ShareFolderInfo>>> GetSharesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult<ShareWorkspaceSnapshot> snap = await GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
        return snap.Succeeded
            ? ModuleResult<IReadOnlyList<ShareFolderInfo>>.Ok(snap.Value!.Shares)
            : ModuleResult<IReadOnlyList<ShareFolderInfo>>.FromFailure(ModuleResult.Fail(snap.ErrorCode, snap.ErrorMessage!));
    }

    public async Task<ModuleResult<IReadOnlyList<SmbUserInfo>>> GetSmbUsersAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult<ShareWorkspaceSnapshot> snap = await GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
        return snap.Succeeded
            ? ModuleResult<IReadOnlyList<SmbUserInfo>>.Ok(snap.Value!.Users)
            : ModuleResult<IReadOnlyList<SmbUserInfo>>.FromFailure(ModuleResult.Fail(snap.ErrorCode, snap.ErrorMessage!));
    }

    public async Task<ModuleResult<SharePathInspectionInfo>> InspectPathAsync(
        string path,
        IReadOnlyList<string>? usernames,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> pathRes = ShareValidators.ValidateShareDirectoryPath(path);
        if (!pathRes.Succeeded)
        {
            return ModuleResult<SharePathInspectionInfo>.FromFailure(ModuleResult.Fail(pathRes.ErrorCode, pathRes.ErrorMessage!));
        }

        string normalized = pathRes.Value!;
        var targetUsers = (usernames ?? Array.Empty<string>())
            .Where(u => !string.IsNullOrWhiteSpace(u))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var ancestors = ShareValidators.GetAncestorPaths(normalized);
        var statTargets = new List<string>(ancestors) { normalized };

        Dictionary<string, BatchStatEntry> statMap = await ShareSystemHelpers.StatBatchAsync(
            _commandRunner,
            statTargets,
            session,
            preferSudo: true,
            ct).ConfigureAwait(false);

        bool exists = statMap.TryGetValue(normalized, out BatchStatEntry? targetStat) && targetStat.Exists;
        LinuxPathKind kind = exists ? targetStat!.Kind : LinuxPathKind.Missing;
        string? perms = exists ? targetStat!.OctalPermissions : null;
        string? owner = exists ? FormatOwner(targetStat!) : null;

        var blockedAncestors = new List<ShareBlockedAncestorInfo>();
        if (targetUsers.Count > 0 && ancestors.Count > 0)
        {
            IReadOnlyList<LinuxPasswdEntry> passwdEntries = await ShareSystemHelpers.ReadPasswdEntriesAsync(ct).ConfigureAwait(false);
            Dictionary<string, HashSet<string>> groupMembersByName =
                await ShareSystemHelpers.ReadGroupMembersByNameAsync(passwdEntries, ct).ConfigureAwait(false);

            foreach (string ancestorPath in ancestors)
            {
                if (!statMap.TryGetValue(ancestorPath, out BatchStatEntry? ancStat) || !ancStat.Exists)
                {
                    continue;
                }

                // Fast path: if o+x is set, everyone can traverse without reading ACLs.
                if (ShareSystemHelpers.HasOtherExecuteBit(ancStat.OctalPermissions))
                {
                    continue;
                }

                ParsedPosixAcl? acl = await ShareAclHelper.ReadAclAsync(
                    _commandRunner,
                    ancestorPath,
                    session,
                    preferSudo: true,
                    ct).ConfigureAwait(false);

                var blocked = targetUsers
                    .Where(u => !ShareAclHelper.CanUserTraverseDirectory(u, ancStat, acl, groupMembersByName))
                    .ToList();

                if (blocked.Count > 0)
                {
                    blockedAncestors.Add(new ShareBlockedAncestorInfo(ancestorPath, ancStat.OctalPermissions, blocked));
                }
            }
        }

        return ModuleResult<SharePathInspectionInfo>.Ok(new SharePathInspectionInfo(
            normalized,
            exists,
            kind,
            perms,
            owner,
            blockedAncestors));
    }

    public async Task<ModuleResult<ShareBrowserListingInfo>> BrowseDirectoriesAsync(
        string path,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> pathRes = ShareValidators.ValidateBrowsePath(path);
        if (!pathRes.Succeeded)
        {
            return ModuleResult<ShareBrowserListingInfo>.FromFailure(ModuleResult.Fail(pathRes.ErrorCode, pathRes.ErrorMessage!));
        }

        string currentPath = pathRes.Value!;
        string? parentPath = ShareValidators.GetParentDirectory(currentPath);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<ShareBrowserListingInfo>.Ok(new ShareBrowserListingInfo(currentPath, parentPath, []));
        }

        CommandPrivilegeMode mode = ShareSystemHelpers.CanAttemptSudoForRead(session)
            ? CommandPrivilegeMode.RequireSudo
            : CommandPrivilegeMode.CurrentProcess;

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ShareSystemHelpers.FindExecutable,
                Arguments = [currentPath, "-mindepth", "1", "-maxdepth", "1", "-type", "d", "-printf", "%f\t%p\t%m\t%u:%g\n"],
                PrivilegeMode = mode,
                WorkingDirectory = "/",
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            if (res.FailureKind == CommandFailureKind.PermissionDenied)
            {
                return ModuleResult<ShareBrowserListingInfo>.FromCommandResult(res, $"Недостаточно прав для чтения каталога '{currentPath}'.");
            }

            if (res.StdErr.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult<ShareBrowserListingInfo>.Fail(ModuleErrorCode.NotFound, $"Каталог '{currentPath}' не найден.");
            }

            return ModuleResult<ShareBrowserListingInfo>.FromCommandResult(res, $"Не удалось прочитать каталог '{currentPath}'.");
        }

        var dirs = new List<ShareDirectoryEntryInfo>();
        if (!string.IsNullOrWhiteSpace(res.StdOut))
        {
            foreach (string rawLine in res.StdOut.Split('\n'))
            {
                string line = rawLine.TrimEnd('\r');
                if (line.Length == 0)
                {
                    continue;
                }

                string[] parts = line.Split('\t');
                if (parts.Length < 2)
                {
                    continue;
                }

                string name = parts[0];
                string fullPath = ShareValidators.NormalizeLinuxPath(parts[1]);
                if (currentPath == "/" && name is "proc" or "sys" or "dev" or "run")
                {
                    continue;
                }

                string? perms = parts.Length >= 3 ? parts[2].PadLeft(4, '0') : null;
                string? owner = parts.Length >= 4 ? parts[3] : null;
                dirs.Add(new ShareDirectoryEntryInfo(name, fullPath, perms, owner));
            }
        }

        dirs.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));
        return ModuleResult<ShareBrowserListingInfo>.Ok(new ShareBrowserListingInfo(currentPath, parentPath, dirs));
    }

    public async Task<ModuleResult<ShareDirectoryEntryInfo>> CreateDirectoryAsync(
        string parentPath,
        string directoryName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> parentRes = ShareValidators.ValidateBrowsePath(parentPath);
        if (!parentRes.Succeeded)
        {
            return ModuleResult<ShareDirectoryEntryInfo>.FromFailure(ModuleResult.Fail(parentRes.ErrorCode, parentRes.ErrorMessage!));
        }

        ModuleResult<string> nameRes = ShareValidators.ValidateDirectoryName(directoryName);
        if (!nameRes.Succeeded)
        {
            return ModuleResult<ShareDirectoryEntryInfo>.FromFailure(ModuleResult.Fail(nameRes.ErrorCode, nameRes.ErrorMessage!));
        }

        string fullPath = parentRes.Value == "/"
            ? "/" + nameRes.Value!
            : $"{parentRes.Value}/{nameRes.Value}";

        ModuleResult<string> checkSharePath = ShareValidators.ValidateShareDirectoryPath(fullPath);
        if (!checkSharePath.Succeeded)
        {
            return ModuleResult<ShareDirectoryEntryInfo>.FromFailure(ModuleResult.Fail(checkSharePath.ErrorCode, checkSharePath.ErrorMessage!));
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return ModuleResult<ShareDirectoryEntryInfo>.FromFailure(permCheck);
        }

        FileWriteResult mkdirRes = await _fileAccessor.EnsureDirectoryAsync(
            checkSharePath.Value!,
            "0755",
            ownerUser: null,
            ownerGroup: null,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!mkdirRes.Success)
        {
            return ModuleResult<ShareDirectoryEntryInfo>.FromFileWriteResult(mkdirRes, $"Не удалось создать каталог '{checkSharePath.Value}'.");
        }

        return ModuleResult<ShareDirectoryEntryInfo>.Ok(new ShareDirectoryEntryInfo(
            nameRes.Value!,
            checkSharePath.Value!,
            "0755",
            null));
    }

    public async Task<ModuleResult<ShareMutationResult>> UpsertShareAsync(
        ShareUpsertRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> nameRes = ShareValidators.ValidateShareName(request.Name);
        if (!nameRes.Succeeded)
        {
            return ModuleResult<ShareMutationResult>.FromFailure(ModuleResult.Fail(nameRes.ErrorCode, nameRes.ErrorMessage!));
        }

        string shareName = nameRes.Value!;
        string? originalName = string.IsNullOrWhiteSpace(request.OriginalName) ? null : request.OriginalName.Trim();

        ModuleResult<string> pathRes = ShareValidators.ValidateShareDirectoryPath(request.Path);
        if (!pathRes.Succeeded)
        {
            return ModuleResult<ShareMutationResult>.FromFailure(ModuleResult.Fail(pathRes.ErrorCode, pathRes.ErrorMessage!));
        }

        string normalizedPath = pathRes.Value!;

        ModuleResult<string?> commentRes = ShareValidators.ValidateComment(request.Comment);
        if (!commentRes.Succeeded)
        {
            return ModuleResult<ShareMutationResult>.FromFailure(ModuleResult.Fail(commentRes.ErrorCode, commentRes.ErrorMessage!));
        }

        ModuleResult<(IReadOnlyList<string> ReadOnlyUsers, IReadOnlyList<string> ReadWriteUsers)> permsRes =
            ShareValidators.ValidateAndPartitionPermissions(request.UserPermissions, request.IsEnabled);
        if (!permsRes.Succeeded)
        {
            return ModuleResult<ShareMutationResult>.FromFailure(ModuleResult.Fail(permsRes.ErrorCode, permsRes.ErrorMessage!));
        }

        (IReadOnlyList<string> roUsers, IReadOnlyList<string> rwUsers) = permsRes.Value;
        var allAssignedUsers = roUsers.Concat(rwUsers).Distinct(StringComparer.Ordinal).OrderBy(u => u, StringComparer.Ordinal).ToList();

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return ModuleResult<ShareMutationResult>.FromFailure(permCheck);
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var warnings = new List<string>();

            // 1. Validate / create target directory.
            LinuxPathMetadata dirMeta;
            try
            {
                dirMeta = await _fileAccessor.GetPathMetadataAsync(
                    normalizedPath,
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    ct).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                return ModuleResult<ShareMutationResult>.Fail(
                    ModuleErrorCode.PermissionDenied,
                    "Для изменения настроек общих папок требуются права sudo.");
            }

            if (!dirMeta.Exists)
            {
                if (!request.CreateDirectoryIfMissing)
                {
                    return ModuleResult<ShareMutationResult>.Fail(
                        ModuleErrorCode.NotFound,
                        $"Папка '{normalizedPath}' не существует на диске. Включите создание папки или выберите существующую.");
                }

                FileWriteResult mkdirRes = await _fileAccessor.EnsureDirectoryAsync(
                    normalizedPath,
                    "2775",
                    ownerUser: null,
                    ownerGroup: null,
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    ct).ConfigureAwait(false);

                if (!mkdirRes.Success)
                {
                    return ModuleResult<ShareMutationResult>.FromFileWriteResult(mkdirRes, $"Не удалось создать папку '{normalizedPath}'.");
                }
            }
            else if (dirMeta.Kind != LinuxPathKind.Directory)
            {
                return ModuleResult<ShareMutationResult>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Путь '{normalizedPath}' не является каталогом.");
            }

            // 2. Read current configs for lossless edit & rollback on testparm failure.
            string originalSmbConf = await ReadConfigTextForMutationAsync(_smbConfPath, session, ct).ConfigureAwait(false);
            string originalUToolsConf = await ReadConfigTextForMutationAsync(_utoolsSharesConfPath, session, ct).ConfigureAwait(false);
            bool utoolsConfExisted = originalUToolsConf.Length > 0;

            ParsedSmbConfigDocument smbDoc = SambaConfigCodec.ParseSmbConfig(originalSmbConf, _smbConfPath);
            ParsedSmbConfigDocument utoolsDoc = SambaConfigCodec.ParseSmbConfig(originalUToolsConf, _utoolsSharesConfPath);

            var managedEntries = utoolsDoc.Shares
                .Select(s => new UToolsShareConfigEntry(s.Name, s.Path, s.Comment, s.IsEnabled, s.IsBrowseable, s.ReadOnlyUsers, s.ReadWriteUsers))
                .ToList();

            string effectiveOriginalName = originalName ?? shareName;
            bool isRename = originalName is not null &&
                            !string.Equals(originalName, shareName, StringComparison.OrdinalIgnoreCase);

            // Check collisions with existing managed shares when creating or renaming.
            if (originalName is null && managedEntries.Any(e => string.Equals(e.Name, shareName, StringComparison.OrdinalIgnoreCase)))
            {
                return ModuleResult<ShareMutationResult>.Fail(
                    ModuleErrorCode.AlreadyExists,
                    $"Общая папка с именем '{shareName}' уже существует.");
            }

            if (isRename && managedEntries.Any(e => string.Equals(e.Name, shareName, StringComparison.OrdinalIgnoreCase)))
            {
                return ModuleResult<ShareMutationResult>.Fail(
                    ModuleErrorCode.AlreadyExists,
                    $"Общая папка с именем '{shareName}' уже существует.");
            }

            // Check collisions / adoption of external smb.conf section or usershare.
            string updatedSmbConf = originalSmbConf;
            string? userShareToDelete = null;

            bool existsInMainSmb = smbDoc.Shares.Any(s => string.Equals(s.Name, shareName, StringComparison.OrdinalIgnoreCase));
            bool originalInMainSmb = smbDoc.Shares.Any(s => string.Equals(s.Name, effectiveOriginalName, StringComparison.OrdinalIgnoreCase));

            if (existsInMainSmb && (!request.AdoptExternal || (originalName is not null && !string.Equals(shareName, originalName, StringComparison.OrdinalIgnoreCase))))
            {
                return ModuleResult<ShareMutationResult>.Fail(
                    ModuleErrorCode.AlreadyExists,
                    $"Секция [{shareName}] уже определена в '{_smbConfPath}'. Используйте перевод под управление UTools или выберите другое имя.");
            }

            if (request.AdoptExternal && originalInMainSmb)
            {
                updatedSmbConf = SambaConfigCodec.RemoveSectionLossless(updatedSmbConf, effectiveOriginalName, out _);
            }

            string userSharesDir = _userSharesDirOverride ?? smbDoc.UserSharePath;
            var userShareFiles = await ReadUserShareFilesBestEffortAsync(userSharesDir, session, ct).ConfigureAwait(false);
            IReadOnlyList<LinuxPasswdEntry> passwdEntries = await ShareSystemHelpers.ReadPasswdEntriesAsync(ct).ConfigureAwait(false);
            var usernameByUid = passwdEntries.GroupBy(p => p.Uid).ToDictionary(g => g.Key, g => g.First().Username);

            foreach ((string filePath, string content) in userShareFiles)
            {
                ParsedSmbShareSection? parsedUs = SambaOutputParser.ParseUserShareFile(filePath, content, usernameByUid);
                if (parsedUs is null)
                {
                    continue;
                }

                if (string.Equals(parsedUs.Name, effectiveOriginalName, StringComparison.OrdinalIgnoreCase) && request.AdoptExternal)
                {
                    userShareToDelete = filePath;
                }
                else if (string.Equals(parsedUs.Name, shareName, StringComparison.OrdinalIgnoreCase) && !request.AdoptExternal)
                {
                    return ModuleResult<ShareMutationResult>.Fail(
                        ModuleErrorCode.AlreadyExists,
                        $"Пользовательская шара '{shareName}' уже существует ({filePath}). Используйте перевод под управление UTools или выберите другое имя.");
                }
            }

            // Replace existing entry (or append new).
            managedEntries.RemoveAll(e =>
                string.Equals(e.Name, effectiveOriginalName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(e.Name, shareName, StringComparison.OrdinalIgnoreCase));

            managedEntries.Add(new UToolsShareConfigEntry(
                shareName,
                normalizedPath,
                commentRes.Value,
                request.IsEnabled,
                request.IsBrowseable,
                roUsers,
                rwUsers));

            string newUToolsConf = SambaConfigCodec.RenderUToolsSharesConfig(managedEntries);
            updatedSmbConf = SambaConfigCodec.EnsureUToolsIncludeLossless(updatedSmbConf, _utoolsSharesConfPath);

            ModuleResult writeRes = await WriteAndValidateConfigsAsync(
                originalSmbConf,
                updatedSmbConf,
                originalUToolsConf,
                utoolsConfExisted,
                newUToolsConf,
                session,
                ct).ConfigureAwait(false);
            if (!writeRes.Succeeded)
            {
                return ModuleResult<ShareMutationResult>.FromFailure(writeRes);
            }

            if (userShareToDelete is not null)
            {
                FileWriteResult delUsRes = await _fileAccessor.DeleteFileAsync(
                    userShareToDelete,
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    ct).ConfigureAwait(false);
                if (!delUsRes.Success)
                {
                    warnings.Add($"Шара переведена в UTools, но не удалось удалить исходный файл '{userShareToDelete}': {delUsRes.ErrorMessage}");
                }
            }

            // 3. Synchronize POSIX ACLs & optional parent traverse ACLs.
            if (request.SyncFilesystemPermissions && allAssignedUsers.Count > 0)
            {
                AclSyncResult aclRes = await ShareAclHelper.SyncShareDirectoryAclAsync(
                    _commandRunner,
                    normalizedPath,
                    roUsers,
                    rwUsers,
                    request.ApplyPermissionsRecursively,
                    session,
                    ct).ConfigureAwait(false);
                warnings.AddRange(aclRes.Warnings);
            }

            if (request.GrantParentTraverseAcl && allAssignedUsers.Count > 0)
            {
                ModuleResult<SharePathInspectionInfo> inspectRes =
                    await InspectPathAsync(normalizedPath, allAssignedUsers, session, ct).ConfigureAwait(false);
                if (inspectRes.Succeeded && inspectRes.Value is { BlockedAncestors.Count: > 0 })
                {
                    IReadOnlyList<string> traverseWarnings = await ShareAclHelper.GrantAncestorTraverseAclAsync(
                        _commandRunner,
                        inspectRes.Value.BlockedAncestors,
                        session,
                        ct).ConfigureAwait(false);
                    warnings.AddRange(traverseWarnings);
                }
            }

            // 4. Reload smbd gracefully if running.
            if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
            {
                await TryReloadSambaAsync(session, ct, warnings).ConfigureAwait(false);
            }

            // 5. Return freshly built DTO for the saved share.
            ModuleResult<IReadOnlyList<ShareFolderInfo>> sharesRes = await GetSharesAsync(session, ct).ConfigureAwait(false);
            ShareFolderInfo savedShare = sharesRes.Succeeded && sharesRes.Value is not null
                ? sharesRes.Value.FirstOrDefault(s => string.Equals(s.Name, shareName, StringComparison.OrdinalIgnoreCase)) ?? BuildFallbackShareInfo(shareName, normalizedPath, commentRes.Value, request.IsEnabled, request.IsBrowseable, roUsers, rwUsers, warnings)
                : BuildFallbackShareInfo(shareName, normalizedPath, commentRes.Value, request.IsEnabled, request.IsBrowseable, roUsers, rwUsers, warnings);

            var combinedWarnings = savedShare.Warnings
                .Concat(warnings)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            return ModuleResult<ShareMutationResult>.Ok(new ShareMutationResult(savedShare with { Warnings = combinedWarnings }, warnings));
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetShareEnabledAsync(
        string shareName,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> nameRes = ShareValidators.ValidateShareName(shareName);
        if (!nameRes.Succeeded)
        {
            return ModuleResult.Fail(nameRes.ErrorCode, nameRes.ErrorMessage!);
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string originalSmbConf = await ReadConfigTextForMutationAsync(_smbConfPath, session, ct).ConfigureAwait(false);
            string originalUToolsConf = await ReadConfigTextForMutationAsync(_utoolsSharesConfPath, session, ct).ConfigureAwait(false);
            ParsedSmbConfigDocument utoolsDoc = SambaConfigCodec.ParseSmbConfig(originalUToolsConf, _utoolsSharesConfPath);

            var entries = utoolsDoc.Shares
                .Select(s => new UToolsShareConfigEntry(s.Name, s.Path, s.Comment, s.IsEnabled, s.IsBrowseable, s.ReadOnlyUsers, s.ReadWriteUsers))
                .ToList();

            int idx = entries.FindIndex(e => string.Equals(e.Name, nameRes.Value!, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.NotFound,
                    $"Шара '{nameRes.Value}' не находится под управлением UTools. Сначала переведите её под управление UTools.");
            }

            UToolsShareConfigEntry current = entries[idx];
            if (enabled && current.ReadOnlyUsers.Count == 0 && current.ReadWriteUsers.Count == 0)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    "Нельзя включить общую папку без назначенных пользователей.");
            }

            entries[idx] = current with { IsEnabled = enabled };
            string newUToolsConf = SambaConfigCodec.RenderUToolsSharesConfig(entries);
            string updatedSmbConf = SambaConfigCodec.EnsureUToolsIncludeLossless(originalSmbConf, _utoolsSharesConfPath);

            ModuleResult writeRes = await WriteAndValidateConfigsAsync(
                originalSmbConf,
                updatedSmbConf,
                originalUToolsConf,
                originalUToolsConf.Length > 0,
                newUToolsConf,
                session,
                ct).ConfigureAwait(false);
            if (!writeRes.Succeeded)
            {
                return writeRes;
            }

            if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
            {
                await TryReloadSambaAsync(session, ct, warnings: null).ConfigureAwait(false);
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> DeleteShareAsync(
        string shareName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> nameRes = ShareValidators.ValidateShareName(shareName);
        if (!nameRes.Succeeded)
        {
            return ModuleResult.Fail(nameRes.ErrorCode, nameRes.ErrorMessage!);
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string targetName = nameRes.Value!;
            string originalSmbConf = await ReadConfigTextForMutationAsync(_smbConfPath, session, ct).ConfigureAwait(false);
            string originalUToolsConf = await ReadConfigTextForMutationAsync(_utoolsSharesConfPath, session, ct).ConfigureAwait(false);
            ParsedSmbConfigDocument smbDoc = SambaConfigCodec.ParseSmbConfig(originalSmbConf, _smbConfPath);
            ParsedSmbConfigDocument utoolsDoc = SambaConfigCodec.ParseSmbConfig(originalUToolsConf, _utoolsSharesConfPath);

            // 1. Check UTools-managed config.
            var remainingEntries = utoolsDoc.Shares
                .Where(s => !string.Equals(s.Name, targetName, StringComparison.OrdinalIgnoreCase))
                .Select(s => new UToolsShareConfigEntry(s.Name, s.Path, s.Comment, s.IsEnabled, s.IsBrowseable, s.ReadOnlyUsers, s.ReadWriteUsers))
                .ToList();

            if (remainingEntries.Count != utoolsDoc.Shares.Count)
            {
                string newUToolsConf = SambaConfigCodec.RenderUToolsSharesConfig(remainingEntries);
                ModuleResult writeRes = await WriteAndValidateConfigsAsync(
                    originalSmbConf,
                    originalSmbConf,
                    originalUToolsConf,
                    originalUToolsConf.Length > 0,
                    newUToolsConf,
                    session,
                    ct).ConfigureAwait(false);
                if (!writeRes.Succeeded)
                {
                    return writeRes;
                }

                if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
                {
                    await TryReloadSambaAsync(session, ct, warnings: null).ConfigureAwait(false);
                }

                return ModuleResult.Ok();
            }

            // 2. Check main smb.conf.
            string updatedSmbConf = SambaConfigCodec.RemoveSectionLossless(originalSmbConf, targetName, out bool removedFromMain);
            if (removedFromMain)
            {
                ModuleResult writeRes = await WriteAndValidateConfigsAsync(
                    originalSmbConf,
                    updatedSmbConf,
                    originalUToolsConf,
                    originalUToolsConf.Length > 0,
                    originalUToolsConf,
                    session,
                    ct).ConfigureAwait(false);
                if (!writeRes.Succeeded)
                {
                    return writeRes;
                }

                if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
                {
                    await TryReloadSambaAsync(session, ct, warnings: null).ConfigureAwait(false);
                }

                return ModuleResult.Ok();
            }

            // 3. Check external include files referenced by smb.conf.
            string normalizedUToolsPath = ShareValidators.NormalizeLinuxPath(_utoolsSharesConfPath);
            foreach (string inc in smbDoc.Includes)
            {
                if (!inc.StartsWith('/'))
                {
                    continue;
                }

                string normalizedInc = ShareValidators.NormalizeLinuxPath(inc);
                if (string.Equals(normalizedInc, normalizedUToolsPath, StringComparison.Ordinal))
                {
                    continue;
                }

                string? incContent = await ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, normalizedInc, session, allowSudoFallback: true, ct).ConfigureAwait(false);
                if (incContent is null)
                {
                    continue;
                }

                string updatedInc = SambaConfigCodec.RemoveSectionLossless(incContent, targetName, out bool removedFromInc);
                if (removedFromInc)
                {
                    FileWriteResult writeInc = await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(normalizedInc, updatedInc, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                        session,
                        ct).ConfigureAwait(false);
                    if (!writeInc.Success)
                    {
                        return ModuleResult.FromFileWriteResult(writeInc, $"Не удалось обновить '{normalizedInc}'.");
                    }

                    if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
                    {
                        await TryReloadSambaAsync(session, ct, warnings: null).ConfigureAwait(false);
                    }

                    return ModuleResult.Ok();
                }
            }

            // 4. Check Samba usershares.
            string userSharesDir = _userSharesDirOverride ?? smbDoc.UserSharePath;
            var userShareFiles = await ReadUserShareFilesBestEffortAsync(userSharesDir, session, ct).ConfigureAwait(false);
            IReadOnlyList<LinuxPasswdEntry> passwdEntries = await ShareSystemHelpers.ReadPasswdEntriesAsync(ct).ConfigureAwait(false);
            var usernameByUid = passwdEntries.GroupBy(p => p.Uid).ToDictionary(g => g.Key, g => g.First().Username);

            foreach ((string filePath, string content) in userShareFiles)
            {
                ParsedSmbShareSection? parsedUs = SambaOutputParser.ParseUserShareFile(filePath, content, usernameByUid);
                if (parsedUs is not null && string.Equals(parsedUs.Name, targetName, StringComparison.OrdinalIgnoreCase))
                {
                    FileWriteResult delRes = await _fileAccessor.DeleteFileAsync(
                        filePath,
                        session,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);
                    if (!delRes.Success)
                    {
                        return ModuleResult.FromFileWriteResult(delRes, $"Не удалось удалить пользовательскую шару '{filePath}'.");
                    }

                    if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
                    {
                        await TryReloadSambaAsync(session, ct, warnings: null).ConfigureAwait(false);
                    }

                    return ModuleResult.Ok();
                }
            }

            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Общая папка '{targetName}' не найдена.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetSmbUserPasswordAsync(
        string username,
        ReadOnlyMemory<char> password,
        bool enableAccount,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> userRes = ShareValidators.ValidateUsername(username);
        if (!userRes.Succeeded)
        {
            return ModuleResult.Fail(userRes.ErrorCode, userRes.ErrorMessage!);
        }

        ModuleResult pwdRes = ShareValidators.ValidateSmbPassword(password.Span);
        if (!pwdRes.Succeeded)
        {
            return pwdRes;
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        if (!ShareSystemHelpers.IsSambaBinaryPresent())
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, "Пакет samba не установлен.");
        }

        // Verify Linux user exists before invoking smbpasswd.
        IReadOnlyList<LinuxPasswdEntry> passwdEntries = await ShareSystemHelpers.ReadPasswdEntriesAsync(ct).ConfigureAwait(false);
        if (!passwdEntries.Any(p => string.Equals(p.Username, userRes.Value!, StringComparison.Ordinal)))
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Системный пользователь Linux '{userRes.Value}' не найден.");
        }

        char[] pwdChars = password.ToArray();
        try
        {
            string pwdText = new(pwdChars);
            string stdinPayload = $"{pwdText}\n{pwdText}\n";

            await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                CommandResult res = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    ShareSystemHelpers.SmbPasswdExecutable,
                    ["-s", "-a", "--", userRes.Value!],
                    session,
                    ct,
                    TimeSpan.FromSeconds(15),
                    standardInput: stdinPayload,
                    isSensitiveInput: true).ConfigureAwait(false);

                if (!res.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(res, $"Не удалось задать пароль SMB для '{userRes.Value}'.");
                }

                if (enableAccount)
                {
                    CommandResult enableRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                        _commandRunner,
                        ShareSystemHelpers.SmbPasswdExecutable,
                        ["-e", "--", userRes.Value!],
                        session,
                        ct,
                        TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                    if (!enableRes.IsSuccess)
                    {
                        return ModuleResult.FromCommandResult(enableRes, $"Пароль задан, но не удалось включить SMB-учётную запись '{userRes.Value}'.");
                    }
                }

                return ModuleResult.Ok();
            }
            finally
            {
                _mutationLock.Release();
            }
        }
        finally
        {
            Array.Clear(pwdChars);
        }
    }

    public async Task<ModuleResult> SetSmbUserEnabledAsync(
        string username,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> userRes = ShareValidators.ValidateUsername(username);
        if (!userRes.Succeeded)
        {
            return ModuleResult.Fail(userRes.ErrorCode, userRes.ErrorMessage!);
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        if (!ShareSystemHelpers.IsSambaBinaryPresent())
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, "Пакет samba не установлен.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            CommandResult res = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                ShareSystemHelpers.SmbPasswdExecutable,
                [enabled ? "-e" : "-d", "--", userRes.Value!],
                session,
                ct,
                TimeSpan.FromSeconds(15)).ConfigureAwait(false);

            return ModuleResult.FromCommandResult(
                res,
                enabled
                    ? $"Не удалось включить SMB-доступ для '{userRes.Value}'."
                    : $"Не удалось отключить SMB-доступ для '{userRes.Value}'.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> RemoveSmbUserAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> userRes = ShareValidators.ValidateUsername(username);
        if (!userRes.Succeeded)
        {
            return ModuleResult.Fail(userRes.ErrorCode, userRes.ErrorMessage!);
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        if (!ShareSystemHelpers.IsSambaBinaryPresent())
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, "Пакет samba не установлен.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            CommandResult res = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                ShareSystemHelpers.PdbEditExecutable,
                ["-x", "-u", userRes.Value!],
                session,
                ct,
                TimeSpan.FromSeconds(15)).ConfigureAwait(false);

            return ModuleResult.FromCommandResult(res, $"Не удалось удалить пользователя '{userRes.Value}' из базы Samba.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> ControlServiceAsync(
        SambaServiceAction action,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        if (!ShareSystemHelpers.IsSambaBinaryPresent())
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, "Пакет samba не установлен.");
        }

        string systemctlVerb = action switch
        {
            SambaServiceAction.Start => "start",
            SambaServiceAction.Stop => "stop",
            SambaServiceAction.Restart => "restart",
            SambaServiceAction.Reload => "reload",
            SambaServiceAction.EnableBoot => "enable",
            SambaServiceAction.DisableBoot => "disable",
            _ => throw new ArgumentOutOfRangeException(nameof(action), action, null)
        };

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            CommandResult res = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                ShareSystemHelpers.SystemctlExecutable,
                [systemctlVerb, "smbd"],
                session,
                ct,
                TimeSpan.FromSeconds(25)).ConfigureAwait(false);

            return ModuleResult.FromCommandResult(res, $"Не удалось выполнить 'systemctl {systemctlVerb} smbd'.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetWorkgroupAsync(
        string workgroup,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> wgRes = ShareValidators.ValidateWorkgroup(workgroup);
        if (!wgRes.Succeeded)
        {
            return ModuleResult.Fail(wgRes.ErrorCode, wgRes.ErrorMessage!);
        }

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string originalSmbConf = await ReadConfigTextForMutationAsync(_smbConfPath, session, ct).ConfigureAwait(false);
            string originalUToolsConf = await ReadConfigTextForMutationAsync(_utoolsSharesConfPath, session, ct).ConfigureAwait(false);
            string updatedSmbConf = SambaConfigCodec.SetGlobalParameterLossless(originalSmbConf, "workgroup", wgRes.Value!);

            ModuleResult writeRes = await WriteAndValidateConfigsAsync(
                originalSmbConf,
                updatedSmbConf,
                originalUToolsConf,
                originalUToolsConf.Length > 0,
                originalUToolsConf,
                session,
                ct).ConfigureAwait(false);
            if (!writeRes.Succeeded)
            {
                return writeRes;
            }

            if (_allowSystemSideEffects && ShareSystemHelpers.IsSambaBinaryPresent())
            {
                await TryReloadSambaAsync(session, ct, warnings: null).ConfigureAwait(false);
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> AllowSambaInFirewallAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult permCheck = EnsureCanMutate(session);
        if (!permCheck.Succeeded)
        {
            return permCheck;
        }

        if (_firewallService is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, "Сервис управления фаерволом UFW не подключён.");
        }

        ModuleResult<IReadOnlyList<FirewallAppProfileInfo>> profilesRes =
            await _firewallService.GetAppProfilesAsync(session, ct).ConfigureAwait(false);

        bool hasSambaProfile = profilesRes.Succeeded &&
                               profilesRes.Value is not null &&
                               profilesRes.Value.Any(p => string.Equals(p.Name, "Samba", StringComparison.OrdinalIgnoreCase));

        if (hasSambaProfile)
        {
            return await _firewallService.SetAppProfileAccessAsync(
                "Samba",
                FirewallRuleAction.Allow,
                "UTools Samba",
                session,
                ct).ConfigureAwait(false);
        }

        // Fallback: allow SMB TCP 445 if the Samba UFW app profile is not installed.
        return await _firewallService.AddRuleAsync(
            new FirewallRuleCreateRequest(
                FirewallRuleAction.Allow,
                FirewallDirection.Incoming,
                "445",
                IsAppProfile: false,
                Protocol: FirewallProtocol.Tcp,
                Comment: "UTools Samba SMB"),
            session,
            ct).ConfigureAwait(false);
    }

    private async Task<SambaServiceStatusInfo> GetStatusInternalAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        bool isSambaInstalled = ShareSystemHelpers.IsSambaBinaryPresent();
        bool isAclInstalled = ShareSystemHelpers.IsAclBinaryPresent();
        bool canManage = ShareSystemHelpers.CanAttemptSudoForRead(session);

        var versionTask = isSambaInstalled
            ? ShareSystemHelpers.QueryDpkgVersionAsync(_commandRunner, "samba", session, ct)
            : Task.FromResult<string?>(null);
        var ipv4Task = ShareSystemHelpers.ReadLocalIpv4AddressesAsync(_commandRunner, session, ct);
        var smbConfTask = ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, _smbConfPath, session, allowSudoFallback: true, ct);
        var daemonTask = isSambaInstalled
            ? QuerySystemdStateAsync(session, ct)
            : Task.FromResult((SambaDaemonState.NotInstalled, false));
        var firewallTask = QueryFirewallStateAsync(session, ct);

        await Task.WhenAll(versionTask, ipv4Task, smbConfTask, daemonTask, firewallTask).ConfigureAwait(false);

        string? version = await versionTask.ConfigureAwait(false);
        IReadOnlyList<string> ipv4 = await ipv4Task.ConfigureAwait(false);
        string? smbConf = await smbConfTask.ConfigureAwait(false);
        (SambaDaemonState daemonState, bool isBootEnabled) = await daemonTask.ConfigureAwait(false);
        ShareFirewallState fwState = await firewallTask.ConfigureAwait(false);

        ParsedSmbConfigDocument doc = SambaConfigCodec.ParseSmbConfig(smbConf ?? string.Empty, _smbConfPath);
        bool includeConfigured = SambaConfigCodec.HasIncludePath(smbConf ?? string.Empty, _utoolsSharesConfPath);

        string? diagnosticNote = null;
        if (!isSambaInstalled)
        {
            diagnosticNote = "Пакет samba не установлен. Установите пакеты samba и acl для запуска сетевого доступа к папкам.";
        }
        else if (!isAclInstalled)
        {
            diagnosticNote = "Пакет acl (setfacl/getfacl) не установлен — автоматическая настройка прав на диске недоступна.";
        }

        return new SambaServiceStatusInfo(
            isSambaInstalled,
            version,
            isAclInstalled,
            daemonState,
            isBootEnabled,
            doc.Workgroup,
            doc.ServerString,
            includeConfigured,
            fwState,
            ipv4,
            canManage,
            diagnosticNote);
    }

    private async Task<(SambaDaemonState State, bool IsBootEnabled)> QuerySystemdStateAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return (SambaDaemonState.Stopped, false);
        }

        var activeTask = ShareSystemHelpers.RunReadCommandAsync(
            _commandRunner,
            ShareSystemHelpers.SystemctlExecutable,
            ["is-active", "smbd"],
            session,
            ct,
            TimeSpan.FromSeconds(5));

        var enabledTask = ShareSystemHelpers.RunReadCommandAsync(
            _commandRunner,
            ShareSystemHelpers.SystemctlExecutable,
            ["is-enabled", "smbd"],
            session,
            ct,
            TimeSpan.FromSeconds(5));

        await Task.WhenAll(activeTask, enabledTask).ConfigureAwait(false);

        string activeRaw = (await activeTask.ConfigureAwait(false)).StdOut.Trim().ToLowerInvariant();
        string enabledRaw = (await enabledTask.ConfigureAwait(false)).StdOut.Trim().ToLowerInvariant();

        SambaDaemonState state = activeRaw switch
        {
            "active" => SambaDaemonState.Running,
            "failed" => SambaDaemonState.Failed,
            _ => SambaDaemonState.Stopped
        };

        bool isBootEnabled = enabledRaw is "enabled" or "enabled-runtime" or "alias" or "static";
        return (state, isBootEnabled);
    }

    private async Task<ShareFirewallState> QueryFirewallStateAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (_firewallService is null)
        {
            return ShareFirewallState.UfwNotInstalled;
        }

        try
        {
            ModuleResult<FirewallStatusInfo> statusRes = await _firewallService.GetStatusAsync(session, ct).ConfigureAwait(false);
            if (!statusRes.Succeeded || statusRes.Value is null || !statusRes.Value.IsInstalled)
            {
                return ShareFirewallState.UfwNotInstalled;
            }

            if (statusRes.Value.State != FirewallActiveState.Active)
            {
                return ShareFirewallState.UfwInactive;
            }

            if (!statusRes.Value.CanInspectRules)
            {
                return ShareFirewallState.UfwInactive;
            }

            if (statusRes.Value.DefaultIncoming == FirewallDefaultPolicy.Allow)
            {
                return ShareFirewallState.Allowed;
            }

            ModuleResult<IReadOnlyList<FirewallRuleInfo>> rulesRes = await _firewallService.GetRulesAsync(session, ct).ConfigureAwait(false);
            if (rulesRes.Succeeded && rulesRes.Value is not null)
            {
                bool sambaAllowed = rulesRes.Value.Any(r =>
                    r.Direction == FirewallDirection.Incoming &&
                    r.Action == FirewallRuleAction.Allow &&
                    ((r.IsAppProfile && string.Equals(r.PortOrApp, "Samba", StringComparison.OrdinalIgnoreCase)) ||
                     (!r.IsAppProfile && r.PortOrApp is not null &&
                      r.PortOrApp.Split(',', StringSplitOptions.TrimEntries).Contains("445", StringComparer.Ordinal) &&
                      r.Protocol is FirewallProtocol.Tcp or FirewallProtocol.Any)));

                return sambaAllowed ? ShareFirewallState.Allowed : ShareFirewallState.Blocked;
            }

            return ShareFirewallState.UfwInactive;
        }
        catch
        {
            return ShareFirewallState.UfwNotInstalled;
        }
    }

    private async Task<IReadOnlyList<ParsedPdbUserEntry>> ReadPdbUsersBestEffortAsync(
        bool isSambaInstalled,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux() || !isSambaInstalled || !ShareSystemHelpers.CanAttemptSudoForRead(session))
        {
            return Array.Empty<ParsedPdbUserEntry>();
        }

        CommandResult res = await ShareSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            ShareSystemHelpers.PdbEditExecutable,
            ["-L", "-w"],
            session,
            ct,
            TimeSpan.FromSeconds(10)).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return Array.Empty<ParsedPdbUserEntry>();
        }

        return SambaOutputParser.ParsePdbEditSmbPasswd(res.StdOut);
    }

    private async Task<ParsedSmbStatusResult> ReadSmbStatusBestEffortAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux() || !ShareSystemHelpers.CanAttemptSudoForRead(session))
        {
            return new ParsedSmbStatusResult([], [], []);
        }

        CommandResult jsonRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            ShareSystemHelpers.SmbStatusExecutable,
            ["--json"],
            session,
            ct,
            TimeSpan.FromSeconds(10)).ConfigureAwait(false);

        if (jsonRes.IsSuccess && !string.IsNullOrWhiteSpace(jsonRes.StdOut))
        {
            ParsedSmbStatusResult? parsedJson = SambaOutputParser.ParseSmbStatusJson(jsonRes.StdOut);
            if (parsedJson is not null)
            {
                return parsedJson;
            }
        }

        var briefTask = ShareSystemHelpers.RunPrivilegedCommandAsync(_commandRunner, ShareSystemHelpers.SmbStatusExecutable, ["-b"], session, ct, TimeSpan.FromSeconds(10));
        var sharesTask = ShareSystemHelpers.RunPrivilegedCommandAsync(_commandRunner, ShareSystemHelpers.SmbStatusExecutable, ["-S"], session, ct, TimeSpan.FromSeconds(10));
        var locksTask = ShareSystemHelpers.RunPrivilegedCommandAsync(_commandRunner, ShareSystemHelpers.SmbStatusExecutable, ["-L"], session, ct, TimeSpan.FromSeconds(10));

        await Task.WhenAll(briefTask, sharesTask, locksTask).ConfigureAwait(false);

        return SambaOutputParser.ParseSmbStatusText(
            (await briefTask.ConfigureAwait(false)).StdOut,
            (await sharesTask.ConfigureAwait(false)).StdOut,
            (await locksTask.ConfigureAwait(false)).StdOut);
    }

    private async Task<IReadOnlyList<(ShareSourceKind Source, ParsedSmbShareSection Section)>> DiscoverAllShareSectionsAsync(
        IReadOnlyDictionary<int, string> usernameByUid,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var result = new List<(ShareSourceKind, ParsedSmbShareSection)>();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var smbConfTask = ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, _smbConfPath, session, allowSudoFallback: true, ct);
        var utoolsConfTask = ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, _utoolsSharesConfPath, session, allowSudoFallback: true, ct);

        await Task.WhenAll(smbConfTask, utoolsConfTask).ConfigureAwait(false);

        string smbConfText = await smbConfTask.ConfigureAwait(false) ?? string.Empty;
        string utoolsConfText = await utoolsConfTask.ConfigureAwait(false) ?? string.Empty;

        ParsedSmbConfigDocument utoolsDoc = SambaConfigCodec.ParseSmbConfig(utoolsConfText, _utoolsSharesConfPath);
        foreach (ParsedSmbShareSection s in utoolsDoc.Shares)
        {
            if (seenNames.Add(s.Name))
            {
                result.Add((ShareSourceKind.UToolsManaged, s));
            }
        }

        ParsedSmbConfigDocument smbDoc = SambaConfigCodec.ParseSmbConfig(smbConfText, _smbConfPath);
        foreach (ParsedSmbShareSection s in smbDoc.Shares)
        {
            if (seenNames.Add(s.Name))
            {
                result.Add((ShareSourceKind.SystemSmbConf, s));
            }
        }

        // External include files referenced inside smb.conf
        string normalizedUToolsPath = ShareValidators.NormalizeLinuxPath(_utoolsSharesConfPath);
        foreach (string inc in smbDoc.Includes)
        {
            if (!inc.StartsWith('/') || inc.Contains('%', StringComparison.Ordinal))
            {
                continue;
            }

            string normalizedInc = ShareValidators.NormalizeLinuxPath(inc);
            if (string.Equals(normalizedInc, normalizedUToolsPath, StringComparison.Ordinal))
            {
                continue;
            }

            string? incText = await ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, normalizedInc, session, allowSudoFallback: true, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(incText))
            {
                continue;
            }

            ParsedSmbConfigDocument incDoc = SambaConfigCodec.ParseSmbConfig(incText, normalizedInc);
            foreach (ParsedSmbShareSection s in incDoc.Shares)
            {
                if (seenNames.Add(s.Name))
                {
                    result.Add((ShareSourceKind.SystemSmbConf, s));
                }
            }
        }

        // User shares (created by GNOME/KDE file managers via net usershare)
        string userSharesDir = _userSharesDirOverride ?? smbDoc.UserSharePath;
        var userShareFiles = await ReadUserShareFilesBestEffortAsync(userSharesDir, session, ct).ConfigureAwait(false);
        foreach ((string filePath, string content) in userShareFiles)
        {
            ParsedSmbShareSection? parsedUs = SambaOutputParser.ParseUserShareFile(filePath, content, usernameByUid);
            if (parsedUs is not null && seenNames.Add(parsedUs.Name))
            {
                result.Add((ShareSourceKind.UserShare, parsedUs));
            }
        }

        return result;
    }

    private async Task<IReadOnlyList<(string FilePath, string Content)>> ReadUserShareFilesBestEffortAsync(
        string userSharesDir,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var files = new List<(string, string)>();
        if (!OperatingSystem.IsLinux() || string.IsNullOrWhiteSpace(userSharesDir))
        {
            return files;
        }

        CommandPrivilegeMode mode = ShareSystemHelpers.CanAttemptSudoForRead(session)
            ? CommandPrivilegeMode.RequireSudo
            : CommandPrivilegeMode.CurrentProcess;

        CommandResult listRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ShareSystemHelpers.FindExecutable,
                Arguments = [userSharesDir, "-maxdepth", "1", "-type", "f"],
                PrivilegeMode = mode,
                WorkingDirectory = "/",
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        if (!listRes.IsSuccess || string.IsNullOrWhiteSpace(listRes.StdOut))
        {
            return files;
        }

        var paths = listRes.StdOut
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .OrderBy(p => p, StringComparer.Ordinal)
            .ToList();

        foreach (string path in paths)
        {
            string? content = await ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, path, session, allowSudoFallback: true, ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(content))
            {
                files.Add((path, content));
            }
        }

        return files;
    }

    private async Task<IReadOnlyList<ShareFolderInfo>> BuildShareFolderInfosAsync(
        IReadOnlyList<(ShareSourceKind Source, ParsedSmbShareSection Section)> rawShares,
        IReadOnlyDictionary<string, ParsedPdbUserEntry> pdbByUser,
        IReadOnlyDictionary<string, HashSet<string>> groupMembersByName,
        bool isSambaInstalled,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (rawShares.Count == 0)
        {
            return Array.Empty<ShareFolderInfo>();
        }

        var statTargets = new HashSet<string>(StringComparer.Ordinal);
        foreach ((_, ParsedSmbShareSection section) in rawShares)
        {
            if (section.Path.StartsWith('/'))
            {
                statTargets.Add(section.Path);
                foreach (string anc in ShareValidators.GetAncestorPaths(section.Path))
                {
                    statTargets.Add(anc);
                }
            }
        }

        Dictionary<string, BatchStatEntry> statMap = await ShareSystemHelpers.StatBatchAsync(
            _commandRunner,
            statTargets,
            session,
            preferSudo: true,
            ct).ConfigureAwait(false);

        var ancAclCache = new Dictionary<string, ParsedPosixAcl?>(StringComparer.Ordinal);
        var infos = new List<ShareFolderInfo>(rawShares.Count);

        foreach ((ShareSourceKind source, ParsedSmbShareSection s) in rawShares.OrderBy(x => x.Section.Name, StringComparer.OrdinalIgnoreCase))
        {
            var warnings = new List<string>();
            bool dirExists = statMap.TryGetValue(s.Path, out BatchStatEntry? dirStat) &&
                             dirStat.Exists &&
                             dirStat.Kind == LinuxPathKind.Directory;

            string? perms = dirExists ? dirStat!.OctalPermissions : null;
            string? owner = dirExists ? FormatOwner(dirStat!) : null;
            bool hasPosixAcl = false;

            if (dirExists && ShareSystemHelpers.IsAclBinaryPresent())
            {
                ParsedPosixAcl? dirAcl = await ShareAclHelper.ReadAclAsync(_commandRunner, s.Path, session, preferSudo: true, ct).ConfigureAwait(false);
                hasPosixAcl = dirAcl?.HasExtendedAcl ?? false;
            }

            var assignedUsers = s.ReadOnlyUsers
                .Concat(s.ReadWriteUsers)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            bool traverseBlocked = false;
            if (dirExists && assignedUsers.Count > 0 && s.Path.StartsWith('/'))
            {
                foreach (string anc in ShareValidators.GetAncestorPaths(s.Path))
                {
                    if (!statMap.TryGetValue(anc, out BatchStatEntry? ancStat) || !ancStat.Exists)
                    {
                        continue;
                    }

                    if (ShareSystemHelpers.HasOtherExecuteBit(ancStat.OctalPermissions))
                    {
                        continue;
                    }

                    if (!ancAclCache.TryGetValue(anc, out ParsedPosixAcl? ancAcl))
                    {
                        ancAcl = await ShareAclHelper.ReadAclAsync(_commandRunner, anc, session, preferSudo: true, ct).ConfigureAwait(false);
                        ancAclCache[anc] = ancAcl;
                    }

                    var blockedUsers = assignedUsers
                        .Where(u => !ShareAclHelper.CanUserTraverseDirectory(u, ancStat, ancAcl, groupMembersByName))
                        .ToList();

                    if (blockedUsers.Count > 0)
                    {
                        traverseBlocked = true;
                        warnings.Add($"Родительский каталог '{anc}' ({ancStat.OctalPermissions}) закрыт для прохода пользователям: {string.Join(", ", blockedUsers)}.");
                    }
                }
            }

            var missingPwdUsers = new List<string>();
            if (isSambaInstalled && ShareSystemHelpers.CanAttemptSudoForRead(session))
            {
                foreach (string u in assignedUsers)
                {
                    if (!pdbByUser.TryGetValue(u, out ParsedPdbUserEntry? pdb) || !pdb.HasPassword || !pdb.IsEnabled)
                    {
                        missingPwdUsers.Add(u);
                    }
                }
            }

            if (s.GuestAllowed)
            {
                warnings.Add("Разрешён гостевой доступ. Переведите шару под управление UTools, чтобы ограничить доступ по пользователям.");
            }

            if (!dirExists)
            {
                warnings.Add($"Каталог '{s.Path}' не существует на диске.");
            }

            if (assignedUsers.Count == 0 && !s.GuestAllowed)
            {
                warnings.Add("Не назначен ни один пользователь.");
            }

            if (missingPwdUsers.Count > 0)
            {
                warnings.Add($"Не задан или отключён пароль SMB у пользователей: {string.Join(", ", missingPwdUsers)}.");
            }

            ShareHealthState health;
            if (!s.IsEnabled)
            {
                health = ShareHealthState.Disabled;
            }
            else if (!dirExists)
            {
                health = ShareHealthState.MissingDirectory;
            }
            else if (assignedUsers.Count == 0 && !s.GuestAllowed)
            {
                health = ShareHealthState.NoUsersAssigned;
            }
            else if (traverseBlocked)
            {
                health = ShareHealthState.TraverseBlocked;
            }
            else if (missingPwdUsers.Count > 0)
            {
                health = ShareHealthState.UsersMissingSmbPassword;
            }
            else
            {
                health = ShareHealthState.Healthy;
            }

            infos.Add(new ShareFolderInfo(
                s.Name,
                s.Path,
                s.Comment,
                source,
                s.SourceLocation,
                s.IsEnabled,
                s.IsBrowseable,
                dirExists,
                perms,
                owner,
                hasPosixAcl,
                s.ReadOnlyUsers,
                s.ReadWriteUsers,
                s.GuestAllowed,
                health,
                warnings));
        }

        return infos;
    }

    private static IReadOnlyList<SmbUserInfo> BuildSmbUsersList(
        IReadOnlyList<LinuxPasswdEntry> passwdEntries,
        IReadOnlyDictionary<int, string> groupNames,
        int uidMin,
        IReadOnlyDictionary<string, ParsedPdbUserEntry> pdbByUser,
        IReadOnlyList<ShareFolderInfo> shares)
    {
        var rwSharesByUser = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var roSharesByUser = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        foreach (ShareFolderInfo share in shares)
        {
            foreach (string u in share.ReadWriteUsers)
            {
                if (!rwSharesByUser.TryGetValue(u, out List<string>? list))
                {
                    list = [];
                    rwSharesByUser[u] = list;
                }

                list.Add(share.Name);
            }

            foreach (string u in share.ReadOnlyUsers)
            {
                if (!roSharesByUser.TryGetValue(u, out List<string>? list))
                {
                    list = [];
                    roSharesByUser[u] = list;
                }

                list.Add(share.Name);
            }
        }

        var assignedUserNames = new HashSet<string>(rwSharesByUser.Keys, StringComparer.Ordinal);
        foreach (string u in roSharesByUser.Keys)
        {
            assignedUserNames.Add(u);
        }

        var result = new List<SmbUserInfo>();
        foreach (LinuxPasswdEntry p in passwdEntries)
        {
            bool isSystem = p.Uid < uidMin || p.Uid == 65534;
            bool inPdb = pdbByUser.TryGetValue(p.Username, out ParsedPdbUserEntry? pdb);
            bool inShares = assignedUserNames.Contains(p.Username);

            // Include all regular users (even with nologin/false shell — common for SMB-only accounts),
            // plus any user already registered in pdbedit or referenced by a share.
            if (isSystem && !inPdb && !inShares)
            {
                continue;
            }

            string primaryGroup = groupNames.TryGetValue(p.Gid, out string? gName) ? gName : p.Gid.ToString(CultureInfo.InvariantCulture);
            IReadOnlyList<string> rwList = rwSharesByUser.TryGetValue(p.Username, out List<string>? rw) ? rw : Array.Empty<string>();
            IReadOnlyList<string> roList = roSharesByUser.TryGetValue(p.Username, out List<string>? ro) ? ro : Array.Empty<string>();

            result.Add(new SmbUserInfo(
                p.Username,
                p.Uid,
                primaryGroup,
                p.HomePath,
                p.Shell,
                isSystem,
                HasSmbAccount: inPdb,
                HasSmbPassword: pdb?.HasPassword ?? false,
                IsSmbEnabled: pdb?.IsEnabled ?? false,
                PasswordLastChangedUtc: pdb?.PasswordLastChangedUtc,
                ReadWriteShares: rwList,
                ReadOnlyShares: roList));
        }

        return result
            .OrderByDescending(u => u.HasSmbAccount)
            .ThenBy(u => u.IsSystemUser)
            .ThenBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private async Task<string> ReadConfigTextForMutationAsync(
        string path,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            string? text = await _fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);
            return text ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private async Task<ModuleResult> WriteAndValidateConfigsAsync(
        string originalSmbConf,
        string newSmbConf,
        string originalUToolsConf,
        bool utoolsConfExisted,
        string newUToolsConf,
        UserExecutionSession session,
        CancellationToken ct)
    {
        bool smbChanged = !string.Equals(originalSmbConf, newSmbConf, StringComparison.Ordinal);
        bool utoolsChanged = !utoolsConfExisted || !string.Equals(originalUToolsConf, newUToolsConf, StringComparison.Ordinal);

        if (utoolsChanged)
        {
            FileWriteResult writeUTools = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_utoolsSharesConfPath, newUToolsConf, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!writeUTools.Success)
            {
                return ModuleResult.FromFileWriteResult(writeUTools, $"Не удалось записать '{_utoolsSharesConfPath}'.");
            }
        }

        if (smbChanged)
        {
            FileWriteResult writeSmb = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_smbConfPath, newSmbConf, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!writeSmb.Success)
            {
                if (utoolsChanged)
                {
                    await RollbackFileAsync(_utoolsSharesConfPath, originalUToolsConf, utoolsConfExisted, session).ConfigureAwait(false);
                }

                return ModuleResult.FromFileWriteResult(writeSmb, $"Не удалось записать '{_smbConfPath}'.");
            }
        }

        // Validate generated configuration via testparm -s when available.
        if (ShareSystemHelpers.FindExistingBinary("/usr/bin/testparm", "/usr/sbin/testparm", "/bin/testparm", "/sbin/testparm") is not null)
        {
            CommandResult testRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                ShareSystemHelpers.TestParmExecutable,
                ["-s", _smbConfPath],
                session,
                ct,
                TimeSpan.FromSeconds(10)).ConfigureAwait(false);

            if (!testRes.IsSuccess)
            {
                if (smbChanged)
                {
                    await RollbackFileAsync(_smbConfPath, originalSmbConf, existed: true, session).ConfigureAwait(false);
                }

                if (utoolsChanged)
                {
                    await RollbackFileAsync(_utoolsSharesConfPath, originalUToolsConf, utoolsConfExisted, session).ConfigureAwait(false);
                }

                return ModuleResult.FromCommandResult(testRes, "Проверка конфигурации Samba (testparm) завершилась с ошибкой; изменения отменены.");
            }
        }

        return ModuleResult.Ok();
    }

    private async Task RollbackFileAsync(
        string path,
        string originalContent,
        bool existed,
        UserExecutionSession session)
    {
        try
        {
            if (existed)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(path, originalContent, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }
            else
            {
                await _fileAccessor.DeleteFileAsync(path, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None)
                    .ConfigureAwait(false);
            }
        }
        catch
        {
            // Best-effort rollback.
        }
    }

    private async Task TryReloadSambaAsync(
        UserExecutionSession session,
        CancellationToken ct,
        List<string>? warnings)
    {
        try
        {
            CommandResult isActive = await ShareSystemHelpers.RunReadCommandAsync(
                _commandRunner,
                ShareSystemHelpers.SystemctlExecutable,
                ["is-active", "smbd"],
                session,
                ct,
                TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            if (!string.Equals(isActive.StdOut.Trim(), "active", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            CommandResult reloadRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                ShareSystemHelpers.SmbControlExecutable,
                ["smbd", "reload-config"],
                session,
                ct,
                TimeSpan.FromSeconds(10)).ConfigureAwait(false);

            if (!reloadRes.IsSuccess)
            {
                reloadRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    ShareSystemHelpers.SystemctlExecutable,
                    ["reload", "smbd"],
                    session,
                    ct,
                    TimeSpan.FromSeconds(15)).ConfigureAwait(false);
            }

            if (!reloadRes.IsSuccess)
            {
                warnings?.Add("Конфигурация сохранена, но не удалось перезагрузить службу smbd.");
            }
        }
        catch
        {
            warnings?.Add("Конфигурация сохранена, но не удалось выполнить перезагрузку службы smbd.");
        }
    }

    private static ModuleResult EnsureCanMutate(UserExecutionSession session)
    {
        if (!ShareSystemHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, "Для изменения настроек общих папок требуются права sudo.");
        }

        return ModuleResult.Ok();
    }

    private static string? FormatOwner(BatchStatEntry stat)
    {
        if (stat.OwnerUserName is null && stat.OwnerGroupName is null)
        {
            return null;
        }

        return $"{stat.OwnerUserName ?? stat.OwnerUid.ToString(CultureInfo.InvariantCulture)}:{stat.OwnerGroupName ?? stat.OwnerGid.ToString(CultureInfo.InvariantCulture)}";
    }

    private static ShareFolderInfo BuildFallbackShareInfo(
        string name,
        string path,
        string? comment,
        bool isEnabled,
        bool isBrowseable,
        IReadOnlyList<string> roUsers,
        IReadOnlyList<string> rwUsers,
        IReadOnlyList<string> warnings)
    {
        return new ShareFolderInfo(
            name,
            path,
            comment,
            ShareSourceKind.UToolsManaged,
            SambaConfigCodec.DefaultUToolsSharesConfPath,
            isEnabled,
            isBrowseable,
            DirectoryExists: true,
            DirectoryOctalPermissions: null,
            DirectoryOwner: null,
            HasPosixAcl: false,
            roUsers,
            rwUsers,
            GuestAllowed: false,
            isEnabled ? ShareHealthState.Healthy : ShareHealthState.Disabled,
            warnings);
    }
}
