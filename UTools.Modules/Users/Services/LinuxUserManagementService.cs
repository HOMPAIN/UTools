using System.Globalization;
using System.Text;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Users.Internal;

namespace UTools.Modules.Users;

/// <summary>
/// Manages Linux user accounts, profiles, passwords, SSH keys, sudo privileges, and live processes.
/// </summary>
public sealed class LinuxUserManagementService : IUserManagementService
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly LinuxUserDataReader _reader;

    public LinuxUserManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _reader = new LinuxUserDataReader(commandRunner, fileAccessor);
    }

    public async Task<ModuleResult<IReadOnlyList<UserSummaryDto>>> GetUsersAsync(
        UserFilterQuery query,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(session);

        var usersTask = _reader.ReadAllUsersAsync(session, ct);
        var groupsTask = _reader.ReadAllGroupsAsync(session, ct);
        var loginDefsTask = _reader.ReadLoginDefsAsync(session, ct);
        var whoResultTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = LinuxUserDataReader.ResolveSystemBinary("who", "/usr/bin/who", "/bin/who"),
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess
            },
            session,
            ct);
        var lastLoginTask = _reader.TryReadLastLoginBatchAsync(session, ct);

        await Task.WhenAll(usersTask, groupsTask, loginDefsTask, whoResultTask, lastLoginTask).ConfigureAwait(false);

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> passwdEntries) = await usersTask.ConfigureAwait(false);
        if (usersErr is not null)
        {
            return ModuleResult<IReadOnlyList<UserSummaryDto>>.FromFailure(usersErr);
        }

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> groupEntries) = await groupsTask.ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return ModuleResult<IReadOnlyList<UserSummaryDto>>.FromFailure(groupsErr);
        }

        LoginDefsInfo loginDefs = await loginDefsTask.ConfigureAwait(false);
        CommandResult whoRes = await whoResultTask.ConfigureAwait(false);
        var whoMap = whoRes.IsSuccess
            ? LinuxUserParsers.ParseWho(whoRes.StdOut)
            : new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);
        (_, Dictionary<string, DateTimeOffset?> lastLoginMap) = await lastLoginTask.ConfigureAwait(false);

        var shadowTask = _reader.TryReadShadowAsync(session, ct);
        var sshdTask = _reader.TryReadSshdConfigAsync(session, targetUsername: null, ct);
        var sudoersTask = _reader.TryReadSudoersSummaryAsync(session, ct);
        await Task.WhenAll(shadowTask, sshdTask, sudoersTask).ConfigureAwait(false);

        (bool shadowReadable, _, Dictionary<string, ParsedShadowEntry> shadowMap) = await shadowTask.ConfigureAwait(false);
        (bool sshdAvailable, bool sshdDenied, ParsedSshdConfig sshdConfig) = await sshdTask.ConfigureAwait(false);
        (bool sudoersReadable, ParsedSudoersSummary sudoersSummary) = await sudoersTask.ConfigureAwait(false);

        bool hasPrivilegedDetails = shadowReadable && !sshdDenied && sudoersReadable;

        Dictionary<int, string> groupNameByGid = groupEntries
            .GroupBy(g => g.Gid)
            .ToDictionary(g => g.Key, g => g.First().Name);

        var secondaryGroupsByUser = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (ParsedGroupEntry group in groupEntries)
        {
            foreach (string member in group.SecondaryMembers)
            {
                if (!secondaryGroupsByUser.TryGetValue(member, out List<string>? list))
                {
                    list = [];
                    secondaryGroupsByUser[member] = list;
                }

                list.Add(group.Name);
            }
        }

        string? adminGroupName = LinuxUserDataReader.DetectAdminGroupName(groupEntries);

        // Select paths for ONE batch stat call (avoid unnecessary ~/.ssh probes for obvious service accounts).
        var statPaths = new List<string>();
        var statPathSet = new HashSet<string>(StringComparer.Ordinal);
        var authKeysCandidates = new List<(string Username, string AuthKeysPath)>();

        foreach (ParsedPasswdEntry entry in passwdEntries)
        {
            bool isSystemUser = entry.Uid < loginDefs.UidMin || entry.Uid == 65534;
            bool hasRealHome = !string.IsNullOrWhiteSpace(entry.HomePath) &&
                               !IsTrivialSystemHome(entry.HomePath);

            bool shouldInspectHome = !isSystemUser || entry.Uid == 0 || hasRealHome;
            if (!shouldInspectHome || string.IsNullOrWhiteSpace(entry.HomePath))
            {
                continue;
            }

            string normalizedHome = LinuxUserDataReader.NormalizeLinuxPath(entry.HomePath);
            if (statPathSet.Add(normalizedHome))
            {
                statPaths.Add(normalizedHome);
            }

            bool inspectSsh = (!isSystemUser || entry.Uid == 0) &&
                              normalizedHome != "/" &&
                              (hasPrivilegedDetails || string.Equals(entry.Username, session.Username, StringComparison.Ordinal));

            if (inspectSsh)
            {
                string sshDir = $"{normalizedHome}/.ssh";
                string authKeys = $"{sshDir}/authorized_keys";
                if (statPathSet.Add(sshDir))
                {
                    statPaths.Add(sshDir);
                }

                if (statPathSet.Add(authKeys))
                {
                    statPaths.Add(authKeys);
                }

                authKeysCandidates.Add((entry.Username, authKeys));
            }
        }

        CommandPrivilegeMode statMode = hasPrivilegedDetails
            ? CommandPrivilegeMode.RequireSudo
            : CommandPrivilegeMode.CurrentProcess;

        Dictionary<string, LinuxPathMetadata> statMap = await _reader.StatBatchAsync(statPaths, session, statMode, ct)
            .ConfigureAwait(false);

        // Batch read only existing, non-empty authorized_keys files in a single grep call.
        var existingAuthKeysFiles = new List<string>();
        foreach ((string username, string authKeysPath) in authKeysCandidates)
        {
            if (statMap.TryGetValue(authKeysPath, out LinuxPathMetadata? meta) &&
                meta.Exists &&
                meta.Kind == LinuxPathKind.RegularFile &&
                meta.SizeBytes > 0)
            {
                if (hasPrivilegedDetails || string.Equals(username, session.Username, StringComparison.Ordinal))
                {
                    existingAuthKeysFiles.Add(authKeysPath);
                }
            }
        }

        var authKeysContents = new Dictionary<string, string>(StringComparer.Ordinal);
        if (existingAuthKeysFiles.Count > 0)
        {
            CommandPrivilegeMode readMode = hasPrivilegedDetails
                ? CommandPrivilegeMode.RequireSudo
                : CommandPrivilegeMode.AsSessionUser;

            const int chunkSize = 100;
            for (int offset = 0; offset < existingAuthKeysFiles.Count; offset += chunkSize)
            {
                int count = Math.Min(chunkSize, existingAuthKeysFiles.Count - offset);
                var grepArgs = new List<string>(count + 3) { "-H", "^", "--" };
                var chunkFiles = new List<string>(count);
                for (int i = 0; i < count; i++)
                {
                    string file = existingAuthKeysFiles[offset + i];
                    grepArgs.Add(file);
                    chunkFiles.Add(file);
                }

                CommandResult grepRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "grep",
                        Arguments = grepArgs,
                        PrivilegeMode = readMode
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!string.IsNullOrWhiteSpace(grepRes.StdOut))
                {
                    foreach (var (file, content) in LinuxUserParsers.ParseGrepFilesBatch(grepRes.StdOut, chunkFiles))
                    {
                        authKeysContents[file] = content;
                    }
                }
            }
        }

        string? searchText = string.IsNullOrWhiteSpace(query.SearchText) ? null : query.SearchText.Trim();
        var summaries = new List<UserSummaryDto>();

        foreach (ParsedPasswdEntry entry in passwdEntries)
        {
            bool isSystemUser = entry.Uid < loginDefs.UidMin || entry.Uid == 65534;
            string? primaryGroupName = groupNameByGid.GetValueOrDefault(entry.PrimaryGid);

            IReadOnlyList<string> secGroups = secondaryGroupsByUser.TryGetValue(entry.Username, out List<string>? secList)
                ? secList.Where(g => !string.Equals(g, primaryGroupName, StringComparison.Ordinal))
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(g => g, StringComparer.Ordinal)
                    .ToArray()
                : [];

            bool isOnline = whoMap.TryGetValue(entry.Username, out List<ActiveLoginSessionDto>? sessions) && sessions.Count > 0;

            ParsedShadowEntry? shadow = shadowMap.GetValueOrDefault(entry.Username);
            PasswordStatus passwordStatus = shadow?.PasswordStatus ?? PasswordStatus.Unknown;
            bool isAccountLocked = shadow?.IsAccountLocked ?? false;
            bool isPasswordLocked = passwordStatus == PasswordStatus.LockedByPasswd;

            SudoAccessMode sudoMode = LinuxUserDataReader.ResolveSudoMode(
                entry.Username,
                entry.Uid,
                primaryGroupName,
                secGroups,
                adminGroupName,
                sudoersSummary,
                out _);

            string normalizedHome = string.IsNullOrWhiteSpace(entry.HomePath)
                ? string.Empty
                : LinuxUserDataReader.NormalizeLinuxPath(entry.HomePath);

            LinuxPathMetadata homeMeta = statMap.GetValueOrDefault(normalizedHome)
                ?? new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);
            HomeHealthDto homeHealth = LinuxUserDataReader.EvaluateHomeHealth(
                homeMeta,
                entry.Uid,
                hasStatsAccess: hasPrivilegedDetails || (!isSystemUser && statMap.ContainsKey(normalizedHome)));

            var homeSummary = new HomeDirectorySummary(
                entry.HomePath,
                homeMeta.Exists && homeMeta.Kind == LinuxPathKind.Directory,
                !homeHealth.IsHealthy);

            string sshDirPath = normalizedHome.Length > 0 ? $"{normalizedHome}/.ssh" : string.Empty;
            string authKeysPath = normalizedHome.Length > 0 ? $"{normalizedHome}/.ssh/authorized_keys" : string.Empty;
            LinuxPathMetadata sshDirMeta = statMap.GetValueOrDefault(sshDirPath)
                ?? new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);
            LinuxPathMetadata authKeysMeta = statMap.GetValueOrDefault(authKeysPath)
                ?? new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);

            bool canInspectUserSsh = hasPrivilegedDetails || string.Equals(entry.Username, session.Username, StringComparison.Ordinal);
            SshPermissionsHealthDto sshHealth = LinuxUserDataReader.EvaluateSshPermissionsHealth(
                sshDirMeta,
                authKeysMeta,
                entry.Uid,
                canInspectUserSsh && (!isSystemUser || entry.Uid == 0));

            int keysCount = 0;
            if (authKeysContents.TryGetValue(authKeysPath, out string? rawKeys))
            {
                keysCount = SshKeyHelper.ParseAuthorizedKeys(rawKeys).Keys.Count;
            }

            var allUserGroups = new List<string>(secGroups.Count + 1);
            if (primaryGroupName is not null)
            {
                allUserGroups.Add(primaryGroupName);
            }
            allUserGroups.AddRange(secGroups);

            EffectiveSshStatusDto effectiveSsh = LinuxUserDataReader.ComputeEffectiveSshStatus(
                entry.Username,
                isAccountLocked,
                LinuxUserDataReader.IsInteractiveShell(entry.Shell),
                passwordStatus,
                keysCount,
                sshHealth,
                homeHealth,
                sshdConfig,
                sshdAvailable,
                hasPrivilegedDetails,
                allUserGroups);

            var sshSummary = new SshAccessSummary(
                effectiveSsh.CanLogin,
                keysCount,
                !sshHealth.IsHealthy);

            DateTimeOffset? lastLoginAt = lastLoginMap.GetValueOrDefault(entry.Username);

            var dto = new UserSummaryDto(
                entry.Username,
                entry.Uid,
                entry.PrimaryGid,
                entry.DisplayName,
                isSystemUser,
                isOnline,
                isAccountLocked,
                isPasswordLocked,
                sudoMode,
                sshSummary,
                homeSummary,
                secGroups,
                lastLoginAt,
                hasPrivilegedDetails);

            if (!MatchesPreset(dto, query.Preset))
            {
                continue;
            }

            if (!MatchesSearch(dto, primaryGroupName, searchText))
            {
                continue;
            }

            summaries.Add(dto);
        }

        IReadOnlyList<UserSummaryDto> ordered = summaries
            .OrderBy(u => u.IsSystemUser)
            .ThenBy(u => u.Uid)
            .ThenBy(u => u.Username, StringComparer.Ordinal)
            .ToArray();

        return ModuleResult<IReadOnlyList<UserSummaryDto>>.Ok(ordered);
    }

    public async Task<ModuleResult<UserDetailsDto>> GetUserDetailsAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!LinuxUserDataReader.IsValidLinuxIdentifier(username))
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя пользователя '{username}'.");
        }

        var usersTask = _reader.ReadAllUsersAsync(session, ct);
        var groupsTask = _reader.ReadAllGroupsAsync(session, ct);
        var loginDefsTask = _reader.ReadLoginDefsAsync(session, ct);
        var shellsTask = _reader.ReadAvailableShellsAsync(session, ct);
        var whoTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = LinuxUserDataReader.ResolveSystemBinary("who", "/usr/bin/who", "/bin/who"),
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess
            },
            session,
            ct);
        var psTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = LinuxUserDataReader.ResolveSystemBinary("ps", "/usr/bin/ps", "/bin/ps"),
                Arguments = ["-eo", "uid=,pid=,stat=,etimes=,comm="],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess
            },
            session,
            ct);
        var lastLoginTask = _reader.TryReadLastLoginForUserAsync(username, session, ct);

        await Task.WhenAll(usersTask, groupsTask, loginDefsTask, shellsTask, whoTask, psTask, lastLoginTask)
            .ConfigureAwait(false);

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> passwdEntries) = await usersTask.ConfigureAwait(false);
        if (usersErr is not null)
        {
            return ModuleResult<UserDetailsDto>.FromFailure(usersErr);
        }

        ParsedPasswdEntry? user = passwdEntries.FirstOrDefault(u => string.Equals(u.Username, username, StringComparison.Ordinal));
        if (user is null)
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.NotFound,
                $"Пользователь '{username}' не найден.");
        }

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> groupEntries) = await groupsTask.ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return ModuleResult<UserDetailsDto>.FromFailure(groupsErr);
        }

        LoginDefsInfo loginDefs = await loginDefsTask.ConfigureAwait(false);
        IReadOnlyList<string> availableShells = await shellsTask.ConfigureAwait(false);
        CommandResult whoRes = await whoTask.ConfigureAwait(false);
        CommandResult psRes = await psTask.ConfigureAwait(false);
        (bool isLastLoginSupported, DateTimeOffset? lastLoginAt) = await lastLoginTask.ConfigureAwait(false);

        var shadowTask = _reader.TryReadShadowAsync(session, ct);
        var sshdTask = _reader.TryReadSshdConfigAsync(session, user.Username, ct);
        var sudoersTask = _reader.TryReadSudoersSummaryAsync(session, ct);
        await Task.WhenAll(shadowTask, sshdTask, sudoersTask).ConfigureAwait(false);

        (bool shadowReadable, _, Dictionary<string, ParsedShadowEntry> shadowMap) = await shadowTask.ConfigureAwait(false);
        (bool sshdAvailable, bool sshdDenied, ParsedSshdConfig sshdConfig) = await sshdTask.ConfigureAwait(false);
        (bool sudoersReadable, ParsedSudoersSummary sudoersSummary) = await sudoersTask.ConfigureAwait(false);

        bool canAttemptSudo = LinuxUserDataReader.CanAttemptSudo(session);
        bool isSelf = string.Equals(user.Username, session.Username, StringComparison.Ordinal);

        CommandPrivilegeMode fsInspectMode = (shadowReadable || canAttemptSudo)
            ? CommandPrivilegeMode.RequireSudo
            : (isSelf ? CommandPrivilegeMode.AsSessionUser : CommandPrivilegeMode.CurrentProcess);

        string normalizedHome = string.IsNullOrWhiteSpace(user.HomePath)
            ? string.Empty
            : LinuxUserDataReader.NormalizeLinuxPath(user.HomePath);

        LinuxPathMetadata homeMeta = normalizedHome.Length > 0
            ? await _reader.TryGetPathMetadataNoThrowAsync(normalizedHome, session, fsInspectMode, ct).ConfigureAwait(false)
            : new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);

        HomeHealthDto homeHealth = LinuxUserDataReader.EvaluateHomeHealth(
            homeMeta,
            user.Uid,
            hasStatsAccess: shadowReadable || isSelf || homeMeta.Exists);

        bool canInspectSsh = (shadowReadable || isSelf) && normalizedHome.Length > 0 && normalizedHome != "/";
        string sshDirPath = $"{normalizedHome}/.ssh";
        string authKeysPath = $"{sshDirPath}/authorized_keys";

        LinuxPathMetadata sshDirMeta = new(false, LinuxPathKind.Missing, null, null, null, null);
        LinuxPathMetadata authKeysMeta = new(false, LinuxPathKind.Missing, null, null, null, null);
        string? authKeysRaw = null;

        if (canInspectSsh)
        {
            Dictionary<string, LinuxPathMetadata> sshStats = await _reader
                .StatBatchAsync([sshDirPath, authKeysPath], session, fsInspectMode, ct)
                .ConfigureAwait(false);

            sshDirMeta = sshStats.GetValueOrDefault(sshDirPath) ?? sshDirMeta;
            authKeysMeta = sshStats.GetValueOrDefault(authKeysPath) ?? authKeysMeta;

            if (authKeysMeta.Exists && authKeysMeta.Kind == LinuxPathKind.RegularFile && authKeysMeta.SizeBytes > 0)
            {
                authKeysRaw = await _reader.TryReadTextFileNoThrowAsync(authKeysPath, session, fsInspectMode, ct)
                    .ConfigureAwait(false);
            }
        }

        IReadOnlyList<SshPublicKeyDto> authorizedKeys = SshKeyHelper.ParseAuthorizedKeys(authKeysRaw)
            .Keys
            .Select(k => k.Dto)
            .ToArray();

        SshPermissionsHealthDto sshHealth = LinuxUserDataReader.EvaluateSshPermissionsHealth(
            sshDirMeta,
            authKeysMeta,
            user.Uid,
            canInspectSsh);

        bool hasPrivilegedDetails = shadowReadable && !sshdDenied && sudoersReadable;

        ParsedShadowEntry? shadow = shadowMap.GetValueOrDefault(user.Username);
        PasswordStatus passwordStatus = shadow?.PasswordStatus ?? PasswordStatus.Unknown;
        bool isAccountLocked = shadow?.IsAccountLocked ?? false;
        bool isInteractiveShell = LinuxUserDataReader.IsInteractiveShell(user.Shell);

        bool isPasswordLoginAllowed = passwordStatus == PasswordStatus.HasPassword &&
                                      !isAccountLocked &&
                                      (!sshdAvailable || sshdConfig.PasswordAuthentication);

        ParsedGroupEntry? primaryGroup = groupEntries.FirstOrDefault(g => g.Gid == user.PrimaryGid);
        string primaryGroupName = primaryGroup?.Name ?? user.PrimaryGid.ToString(CultureInfo.InvariantCulture);

        var secondaryGroups = new HashSet<string>(StringComparer.Ordinal);
        var categorizedGroups = new List<CategorizedGroupItemDto>(groupEntries.Count);

        foreach (ParsedGroupEntry group in groupEntries)
        {
            bool isPrimary = group.Gid == user.PrimaryGid;
            bool isSecondary = group.SecondaryMembers.Contains(user.Username, StringComparer.Ordinal);
            if (!isPrimary && isSecondary)
            {
                secondaryGroups.Add(group.Name);
            }

            (GroupCategory category, string? description) = GroupCatalog.Describe(group.Name);
            bool isSystemGroup = group.Gid < loginDefs.GidMin || group.Gid == 65534;

            categorizedGroups.Add(new CategorizedGroupItemDto(
                group.Name,
                group.Gid,
                category,
                description,
                isSystemGroup,
                isPrimary,
                isPrimary || isSecondary));
        }

        IReadOnlyList<CategorizedGroupItemDto> orderedGroups = categorizedGroups
            .OrderBy(g => g.Category)
            .ThenByDescending(g => g.IsMember)
            .ThenBy(g => g.IsSystemGroup)
            .ThenBy(g => g.Name, StringComparer.Ordinal)
            .ToArray();

        string? adminGroupName = LinuxUserDataReader.DetectAdminGroupName(groupEntries);
        SudoAccessMode sudoMode = LinuxUserDataReader.ResolveSudoMode(
            user.Username,
            user.Uid,
            primaryGroup?.Name,
            secondaryGroups,
            adminGroupName,
            sudoersSummary,
            out bool hasCustomSudoersFile);

        var allUserGroupNames = new List<string>(secondaryGroups.Count + 1);
        if (primaryGroup is not null)
        {
            allUserGroupNames.Add(primaryGroup.Name);
        }
        allUserGroupNames.AddRange(secondaryGroups);

        EffectiveSshStatusDto effectiveSshStatus = LinuxUserDataReader.ComputeEffectiveSshStatus(
            user.Username,
            isAccountLocked,
            isInteractiveShell,
            passwordStatus,
            authorizedKeys.Count,
            sshHealth,
            homeHealth,
            sshdConfig,
            sshdAvailable,
            hasPrivilegedDetails,
            allUserGroupNames);

        var whoMap = whoRes.IsSuccess
            ? LinuxUserParsers.ParseWho(whoRes.StdOut)
            : new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);
        IReadOnlyList<ActiveLoginSessionDto> activeSessions = whoMap.TryGetValue(user.Username, out List<ActiveLoginSessionDto>? userSessions)
            ? userSessions.ToArray()
            : [];

        IReadOnlyList<UserProcessDto> activeProcesses = psRes.IsSuccess
            ? LinuxUserParsers.ParsePsWithUid(psRes.StdOut)
                .Where(p => p.Uid == user.Uid)
                .Select(p => p.Process)
                .OrderBy(p => p.Pid)
                .ToArray()
            : [];

        ModuleResult? protection = LinuxUserDataReader.CheckAccountProtection(user.Uid, user.Username, session, "изменение/удаление");
        bool isProtected = protection is not null;

        var profileDto = new UserProfileAndHomeDto(
            user.Username,
            user.Uid,
            primaryGroupName,
            user.DisplayName,
            user.HomePath,
            homeHealth,
            user.Shell,
            isInteractiveShell,
            availableShells,
            isAccountLocked);

        var authAndSshDto = new UserAuthAndSshDto(
            passwordStatus,
            isPasswordLoginAllowed,
            effectiveSshStatus,
            authorizedKeys,
            sshHealth);

        var groupsAndSudoDto = new UserGroupsAndSudoDto(
            sudoMode,
            hasCustomSudoersFile,
            orderedGroups);

        var activityDto = new UserActivityAndMaintenanceDto(
            activeSessions,
            lastLoginAt,
            isLastLoginSupported,
            activeProcesses,
            CanDelete: !isProtected,
            CanLockOrRevokeSudo: !isProtected,
            ProtectionReason: protection?.ErrorMessage);

        return ModuleResult<UserDetailsDto>.Ok(
            new UserDetailsDto(
                profileDto,
                authAndSshDto,
                groupsAndSudoDto,
                activityDto,
                hasPrivilegedDetails));
    }

    public async Task<ModuleResult<UserDetailsDto>> CreateUserAsync(
        CreateUserRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!LinuxUserDataReader.IsValidLinuxIdentifier(request.Username))
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя пользователя '{request.Username}'.");
        }

        if (request.Password is not null)
        {
            if (request.Password.Length == 0 || request.Password.IndexOfAny(['\0', '\r', '\n']) >= 0)
            {
                return ModuleResult<UserDetailsDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    "Пароль не может быть пустым или содержать управляющие символы перевода строки.");
            }
        }

        string? displayErr = LinuxUserDataReader.ValidateDisplayName(request.DisplayName);
        if (displayErr is not null)
        {
            return ModuleResult<UserDetailsDto>.Fail(ModuleErrorCode.ValidationError, displayErr);
        }

        string? normalizedHome = null;
        if (request.HomePath is not null)
        {
            string? homeErr = LinuxUserDataReader.ValidateLinuxPath(request.HomePath, "Домашний каталог", forbidRoot: true);
            if (homeErr is not null)
            {
                return ModuleResult<UserDetailsDto>.Fail(ModuleErrorCode.ValidationError, homeErr);
            }

            normalizedHome = LinuxUserDataReader.NormalizeLinuxPath(request.HomePath);
        }

        if (request.Shell is not null)
        {
            string? shellErr = LinuxUserDataReader.ValidateShellPath(request.Shell);
            if (shellErr is not null)
            {
                return ModuleResult<UserDetailsDto>.Fail(ModuleErrorCode.ValidationError, shellErr);
            }
        }

        if (request.Uid.HasValue && request.Uid.Value <= 0)
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.ValidationError,
                "UID нового пользователя должен быть положительным целым числом (>= 1).");
        }

        if (!string.IsNullOrWhiteSpace(request.SshPublicKey))
        {
            if (!SshKeyHelper.TryValidateSingleKeyLine(request.SshPublicKey, out _, out _, out _, out _, out string? sshErr))
            {
                return ModuleResult<UserDetailsDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    sshErr ?? "Некорректный публичный SSH-ключ.");
            }
        }

        if (request.SecondaryGroups is not null)
        {
            foreach (string g in request.SecondaryGroups)
            {
                if (!LinuxUserDataReader.IsValidLinuxIdentifier(g))
                {
                    return ModuleResult<UserDetailsDto>.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Некорректное имя группы '{g}'.");
                }
            }
        }

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> existingUsers) = await _reader.ReadAllUsersAsync(session, ct)
            .ConfigureAwait(false);
        if (usersErr is not null)
        {
            return ModuleResult<UserDetailsDto>.FromFailure(usersErr);
        }

        if (existingUsers.Any(u => string.Equals(u.Username, request.Username, StringComparison.Ordinal)))
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.AlreadyExists,
                $"Пользователь '{request.Username}' уже существует.");
        }

        if (request.Uid.HasValue && existingUsers.Any(u => u.Uid == request.Uid.Value))
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.AlreadyExists,
                $"UID {request.Uid.Value} уже занят другим пользователем.");
        }

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> existingGroups) = await _reader.ReadAllGroupsAsync(session, ct)
            .ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return ModuleResult<UserDetailsDto>.FromFailure(groupsErr);
        }

        var existingGroupNames = new HashSet<string>(existingGroups.Select(g => g.Name), StringComparer.Ordinal);
        string? adminGroupName = LinuxUserDataReader.DetectAdminGroupName(existingGroups);

        var secondaryGroups = new List<string>();
        if (request.SecondaryGroups is not null)
        {
            foreach (string g in request.SecondaryGroups.Distinct(StringComparer.Ordinal))
            {
                if (!existingGroupNames.Contains(g))
                {
                    return ModuleResult<UserDetailsDto>.Fail(
                        ModuleErrorCode.NotFound,
                        $"Группа '{g}' не существует.");
                }

                secondaryGroups.Add(g);
            }
        }

        if (request.SudoMode is SudoAccessMode.RequirePassword or SudoAccessMode.NoPassword)
        {
            if (adminGroupName is null)
            {
                return ModuleResult<UserDetailsDto>.Fail(
                    ModuleErrorCode.NotFound,
                    "В системе не найдена административная группа (sudo или wheel).");
            }

            if (!secondaryGroups.Contains(adminGroupName, StringComparer.Ordinal))
            {
                secondaryGroups.Add(adminGroupName);
            }
        }
        else if (adminGroupName is not null)
        {
            secondaryGroups.RemoveAll(g => string.Equals(g, adminGroupName, StringComparison.Ordinal));
        }

        var useraddArgs = new List<string>
        {
            request.CreateHome ? "-m" : "-M"
        };

        if (normalizedHome is not null)
        {
            useraddArgs.Add("-d");
            useraddArgs.Add(normalizedHome);
        }

        if (request.Shell is not null)
        {
            useraddArgs.Add("-s");
            useraddArgs.Add(request.Shell.Trim());
        }

        if (!string.IsNullOrEmpty(request.DisplayName))
        {
            useraddArgs.Add("-c");
            useraddArgs.Add(request.DisplayName);
        }

        if (request.Uid.HasValue)
        {
            useraddArgs.Add("-u");
            useraddArgs.Add(request.Uid.Value.ToString(CultureInfo.InvariantCulture));
        }

        if (secondaryGroups.Count > 0)
        {
            useraddArgs.Add("-G");
            useraddArgs.Add(string.Join(',', secondaryGroups));
        }

        useraddArgs.Add("--");
        useraddArgs.Add(request.Username);

        string useraddBin = LinuxUserDataReader.ResolveSystemBinary("useradd", "/usr/sbin/useradd", "/sbin/useradd");
        CommandResult createRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = useraddBin,
                Arguments = useraddArgs,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!createRes.IsSuccess)
        {
            return ModuleResult<UserDetailsDto>.FromCommandResult(
                createRes,
                $"Не удалось создать пользователя '{request.Username}'.");
        }

        try
        {
            if (request.Password is not null)
            {
                ModuleResult passRes = await SetPasswordInternalAsync(
                    request.Username,
                    request.Password.AsMemory(),
                    session,
                    ct).ConfigureAwait(false);

                if (!passRes.Succeeded)
                {
                    await RollbackCreatedUserAsync(request.Username, request.CreateHome, session).ConfigureAwait(false);
                    return ModuleResult<UserDetailsDto>.FromFailure(passRes);
                }
            }

            if (request.SudoMode == SudoAccessMode.NoPassword)
            {
                ModuleResult sudoersRes = await WriteSudoersDropInAsync(request.Username, session, ct).ConfigureAwait(false);
                if (!sudoersRes.Succeeded)
                {
                    await RollbackCreatedUserAsync(request.Username, request.CreateHome, session).ConfigureAwait(false);
                    return ModuleResult<UserDetailsDto>.FromFailure(sudoersRes);
                }
            }

            if (!string.IsNullOrWhiteSpace(request.SshPublicKey))
            {
                ModuleResult<IReadOnlyList<SshPublicKeyDto>> keyRes = await AddSshKeyAsync(
                    request.Username,
                    request.SshPublicKey,
                    session,
                    ct).ConfigureAwait(false);

                if (!keyRes.Succeeded)
                {
                    await RollbackCreatedUserAsync(request.Username, request.CreateHome, session).ConfigureAwait(false);
                    return ModuleResult<UserDetailsDto>.Fail(
                        keyRes.ErrorCode,
                        keyRes.ErrorMessage ?? "Не удалось добавить SSH-ключ при создании пользователя.");
                }
            }
        }
        catch
        {
            await RollbackCreatedUserAsync(request.Username, request.CreateHome, session).ConfigureAwait(false);
            throw;
        }

        return await GetUserDetailsAsync(request.Username, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult<UserDetailsDto>> UpdateProfileAsync(
        UpdateUserProfileRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!LinuxUserDataReader.IsValidLinuxIdentifier(request.Username))
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя пользователя '{request.Username}'.");
        }

        string? displayErr = LinuxUserDataReader.ValidateDisplayName(request.DisplayName);
        if (displayErr is not null)
        {
            return ModuleResult<UserDetailsDto>.Fail(ModuleErrorCode.ValidationError, displayErr);
        }

        if (request.Shell is not null)
        {
            string? shellErr = LinuxUserDataReader.ValidateShellPath(request.Shell);
            if (shellErr is not null)
            {
                return ModuleResult<UserDetailsDto>.Fail(ModuleErrorCode.ValidationError, shellErr);
            }
        }

        string? normalizedTargetHome = null;
        if (request.HomePath is not null)
        {
            string? homeErr = LinuxUserDataReader.ValidateLinuxPath(request.HomePath, "Домашний каталог", forbidRoot: true);
            if (homeErr is not null)
            {
                return ModuleResult<UserDetailsDto>.Fail(ModuleErrorCode.ValidationError, homeErr);
            }

            normalizedTargetHome = LinuxUserDataReader.NormalizeLinuxPath(request.HomePath);
        }

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> users) = await _reader.ReadAllUsersAsync(session, ct)
            .ConfigureAwait(false);
        if (usersErr is not null)
        {
            return ModuleResult<UserDetailsDto>.FromFailure(usersErr);
        }

        ParsedPasswdEntry? user = users.FirstOrDefault(u => string.Equals(u.Username, request.Username, StringComparison.Ordinal));
        if (user is null)
        {
            return ModuleResult<UserDetailsDto>.Fail(
                ModuleErrorCode.NotFound,
                $"Пользователь '{request.Username}' не найден.");
        }

        if (request.Shell is not null && !LinuxUserDataReader.IsInteractiveShell(request.Shell))
        {
            ModuleResult? protection = LinuxUserDataReader.CheckAccountProtection(
                user.Uid,
                user.Username,
                session,
                "назначение неинтерактивной оболочки");
            if (protection is not null)
            {
                return ModuleResult<UserDetailsDto>.FromFailure(protection);
            }
        }

        var usermodArgs = new List<string>();
        if (request.DisplayName is not null)
        {
            usermodArgs.Add("-c");
            usermodArgs.Add(request.DisplayName);
        }

        if (request.Shell is not null)
        {
            usermodArgs.Add("-s");
            usermodArgs.Add(request.Shell.Trim());
        }

        bool homeChanged = false;
        bool shouldCreateHomeAfterMod = false;

        if (normalizedTargetHome is not null)
        {
            string currentHome = string.IsNullOrWhiteSpace(user.HomePath)
                ? string.Empty
                : LinuxUserDataReader.NormalizeLinuxPath(user.HomePath);

            homeChanged = !string.Equals(normalizedTargetHome, currentHome, StringComparison.Ordinal);

            LinuxPathMetadata newHomeMeta = await _reader
                .TryGetPathMetadataNoThrowAsync(normalizedTargetHome, session, CommandPrivilegeMode.RequireSudo, ct)
                .ConfigureAwait(false);

            if (homeChanged)
            {
                LinuxPathMetadata oldHomeMeta = currentHome.Length > 0
                    ? await _reader.TryGetPathMetadataNoThrowAsync(currentHome, session, CommandPrivilegeMode.RequireSudo, ct)
                        .ConfigureAwait(false)
                    : new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);

                usermodArgs.Add("-d");
                usermodArgs.Add(normalizedTargetHome);

                if (request.MoveHomeIfChanged && oldHomeMeta.Exists && !newHomeMeta.Exists)
                {
                    usermodArgs.Add("-m");
                }
                else if (request.CreateHomeIfMissing && !newHomeMeta.Exists)
                {
                    shouldCreateHomeAfterMod = true;
                }
            }
            else if (request.CreateHomeIfMissing && !newHomeMeta.Exists)
            {
                shouldCreateHomeAfterMod = true;
            }
        }

        if (usermodArgs.Count > 0)
        {
            usermodArgs.Add("--");
            usermodArgs.Add(user.Username);

            string usermodBin = LinuxUserDataReader.ResolveSystemBinary("usermod", "/usr/sbin/usermod", "/sbin/usermod");
            CommandResult modRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = usermodBin,
                    Arguments = usermodArgs,
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo
                },
                session,
                ct).ConfigureAwait(false);

            if (!modRes.IsSuccess)
            {
                return ModuleResult<UserDetailsDto>.FromCommandResult(
                    modRes,
                    $"Не удалось обновить профиль пользователя '{user.Username}'.");
            }
        }

        if (shouldCreateHomeAfterMod && normalizedTargetHome is not null)
        {
            FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
                normalizedTargetHome,
                "0750",
                user.Uid.ToString(CultureInfo.InvariantCulture),
                user.PrimaryGid.ToString(CultureInfo.InvariantCulture),
                session,
                CommandPrivilegeMode.RequireSudo,
                ct).ConfigureAwait(false);

            if (!dirRes.Success)
            {
                return ModuleResult<UserDetailsDto>.FromFileWriteResult(
                    dirRes,
                    $"Профиль обновлён, но не удалось создать домашнюю директорию '{normalizedTargetHome}'.");
            }
        }

        return await GetUserDetailsAsync(user.Username, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> SetAccountLockedAsync(
        string username,
        bool locked,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        (ModuleResult? err, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (err is not null || user is null)
        {
            return err!;
        }

        if (locked)
        {
            ModuleResult? protection = LinuxUserDataReader.CheckAccountProtection(
                user.Uid,
                user.Username,
                session,
                "полная блокировка учётной записи");
            if (protection is not null)
            {
                return protection;
            }
        }

        string chageBin = LinuxUserDataReader.ResolveSystemBinary("chage", "/usr/bin/chage", "/bin/chage");
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = chageBin,
                Arguments = ["-E", locked ? "0" : "-1", user.Username],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(
            res,
            locked
                ? $"Не удалось заблокировать учётную запись '{user.Username}'."
                : $"Не удалось разблокировать учётную запись '{user.Username}'.");
    }

    public async Task<ModuleResult> SetPasswordAsync(
        string username,
        ReadOnlyMemory<char> password,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        (ModuleResult? err, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (err is not null || user is null)
        {
            return err!;
        }

        return await SetPasswordInternalAsync(user.Username, password, session, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult> SetPasswordLoginAllowedAsync(
        string username,
        bool allowed,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        (ModuleResult? err, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (err is not null || user is null)
        {
            return err!;
        }

        if (allowed)
        {
            (bool shadowReadable, bool denied, Dictionary<string, ParsedShadowEntry> shadowMap) =
                await _reader.TryReadShadowAsync(session, ct).ConfigureAwait(false);

            if (!shadowReadable)
            {
                return ModuleResult.Fail(
                    denied ? ModuleErrorCode.PermissionDenied : ModuleErrorCode.CommandFailed,
                    "Не удалось прочитать /etc/shadow для проверки наличия пароля.");
            }

            if (!shadowMap.TryGetValue(user.Username, out ParsedShadowEntry? shadow) ||
                !shadow.HasStoredPasswordHash)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    "Сначала задайте пароль пользователю.");
            }
        }

        string passwdBin = LinuxUserDataReader.ResolveSystemBinary("passwd", "/usr/bin/passwd", "/bin/passwd");
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = passwdBin,
                Arguments = [allowed ? "-u" : "-l", user.Username],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(
            res,
            allowed
                ? $"Не удалось разблокировать вход по паролю для '{user.Username}'."
                : $"Не удалось заблокировать вход по паролю для '{user.Username}'.");
    }

    public async Task<ModuleResult> UpdateGroupsAndSudoAsync(
        UpdateUserGroupsRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(request.SecondaryGroups);

        if (!LinuxUserDataReader.IsValidLinuxIdentifier(request.Username))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя пользователя '{request.Username}'.");
        }

        foreach (string groupName in request.SecondaryGroups)
        {
            if (!LinuxUserDataReader.IsValidLinuxIdentifier(groupName))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Некорректное имя группы '{groupName}'.");
            }
        }

        var usersTask = _reader.ReadAllUsersAsync(session, ct);
        var groupsTask = _reader.ReadAllGroupsAsync(session, ct);
        await Task.WhenAll(usersTask, groupsTask).ConfigureAwait(false);

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> users) = await usersTask.ConfigureAwait(false);
        if (usersErr is not null)
        {
            return usersErr;
        }

        ParsedPasswdEntry? user = users.FirstOrDefault(u => string.Equals(u.Username, request.Username, StringComparison.Ordinal));
        if (user is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Пользователь '{request.Username}' не найден.");
        }

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> groups) = await groupsTask.ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return groupsErr;
        }

        if (request.SudoMode == SudoAccessMode.None)
        {
            ModuleResult? protection = LinuxUserDataReader.CheckAccountProtection(
                user.Uid,
                user.Username,
                session,
                "снятие прав sudo");
            if (protection is not null)
            {
                return protection;
            }
        }

        var existingGroupNames = new HashSet<string>(groups.Select(g => g.Name), StringComparer.Ordinal);
        string? primaryGroupName = groups.FirstOrDefault(g => g.Gid == user.PrimaryGid)?.Name;
        string? adminGroupName = LinuxUserDataReader.DetectAdminGroupName(groups);

        var targetSecondaryGroups = new List<string>();
        foreach (string g in request.SecondaryGroups.Distinct(StringComparer.Ordinal))
        {
            if (!existingGroupNames.Contains(g))
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Группа '{g}' не существует.");
            }

            if (string.Equals(g, primaryGroupName, StringComparison.Ordinal))
            {
                continue;
            }

            targetSecondaryGroups.Add(g);
        }

        if (request.SudoMode is SudoAccessMode.RequirePassword or SudoAccessMode.NoPassword)
        {
            if (adminGroupName is null)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.NotFound,
                    "В системе не найдена административная группа (sudo или wheel).");
            }

            if (!string.Equals(primaryGroupName, adminGroupName, StringComparison.Ordinal) &&
                !targetSecondaryGroups.Contains(adminGroupName, StringComparer.Ordinal))
            {
                targetSecondaryGroups.Add(adminGroupName);
            }
        }
        else if (adminGroupName is not null)
        {
            targetSecondaryGroups.RemoveAll(g => string.Equals(g, adminGroupName, StringComparison.Ordinal));
        }

        string usermodBin = LinuxUserDataReader.ResolveSystemBinary("usermod", "/usr/sbin/usermod", "/sbin/usermod");
        CommandResult modRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = usermodBin,
                Arguments = ["-G", string.Join(',', targetSecondaryGroups), "--", user.Username],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!modRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(
                modRes,
                $"Не удалось обновить список групп пользователя '{user.Username}'.");
        }

        if (request.SudoMode == SudoAccessMode.NoPassword)
        {
            return await WriteSudoersDropInAsync(user.Username, session, ct).ConfigureAwait(false);
        }

        string dropInPath = LinuxUserDataReader.GetSudoersDropInPath(user.Username);
        FileWriteResult delRes = await _fileAccessor.DeleteFileAsync(
            dropInPath,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        return ModuleResult.FromFileWriteResult(
            delRes,
            $"Не удалось удалить правило sudoers '{dropInPath}'.");
    }

    public async Task<ModuleResult<IReadOnlyList<SshPublicKeyDto>>> AddSshKeyAsync(
        string username,
        string publicKeyLine,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!SshKeyHelper.TryValidateSingleKeyLine(
                publicKeyLine,
                out string normalizedLine,
                out string keyType,
                out string base64Blob,
                out _,
                out string? keyErr))
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.ValidationError,
                keyErr ?? "Некорректный публичный SSH-ключ.");
        }

        (ModuleResult? userErr, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (userErr is not null || user is null)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.FromFailure(userErr!);
        }

        if (string.IsNullOrWhiteSpace(user.HomePath) || IsTrivialSystemHome(user.HomePath))
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.ValidationError,
                $"У пользователя '{user.Username}' отсутствует корректный домашний каталог ('{user.HomePath}').");
        }

        (CommandPrivilegeMode privMode, string? ownerUidStr, string? ownerGidStr) =
            ResolveSshFileOwnershipAndMode(user, session);

        string home = LinuxUserDataReader.NormalizeLinuxPath(user.HomePath);
        string sshDir = $"{home}/.ssh";
        string authKeysPath = $"{sshDir}/authorized_keys";

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            sshDir,
            "0700",
            ownerUidStr,
            ownerGidStr,
            session,
            privMode,
            ct).ConfigureAwait(false);

        if (!dirRes.Success)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.FromFileWriteResult(
                dirRes,
                $"Не удалось подготовить каталог '{sshDir}'.");
        }

        string? existingContent;
        try
        {
            existingContent = await _fileAccessor.ReadTextFileAsync(authKeysPath, session, privMode, ct)
                .ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.PermissionDenied, ex.Message);
        }
        catch (TimeoutException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.TimedOut, ex.Message);
        }
        catch (OperationCanceledException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.Cancelled, ex.Message);
        }
        catch (IOException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        ParsedAuthorizedKeysFile parsed = SshKeyHelper.ParseAuthorizedKeys(existingContent);
        if (SshKeyHelper.ContainsDuplicate(parsed.Keys, keyType, base64Blob))
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.AlreadyExists,
                "Такой публичный SSH-ключ уже добавлен пользователю.");
        }

        var sb = new StringBuilder();
        foreach (string line in parsed.RawLines)
        {
            sb.Append(line);
            sb.Append('\n');
        }
        sb.Append(normalizedLine);
        sb.Append('\n');

        string updatedContent = sb.ToString();
        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: authKeysPath,
                Content: updatedContent,
                OctalPermissions: "0600",
                OwnerUser: ownerUidStr,
                OwnerGroup: ownerGidStr,
                PrivilegeMode: privMode),
            session,
            ct).ConfigureAwait(false);

        if (!writeRes.Success)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.FromFileWriteResult(
                writeRes,
                $"Не удалось записать файл '{authKeysPath}'.");
        }

        IReadOnlyList<SshPublicKeyDto> updatedKeys = SshKeyHelper.ParseAuthorizedKeys(updatedContent)
            .Keys
            .Select(k => k.Dto)
            .ToArray();

        return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Ok(updatedKeys);
    }

    public async Task<ModuleResult<IReadOnlyList<SshPublicKeyDto>>> RemoveSshKeyAsync(
        string username,
        int keyIndex,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (keyIndex < 0)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.ValidationError,
                "Индекс SSH-ключа должен быть неотрицательным.");
        }

        (ModuleResult? userErr, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (userErr is not null || user is null)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.FromFailure(userErr!);
        }

        if (string.IsNullOrWhiteSpace(user.HomePath) || IsTrivialSystemHome(user.HomePath))
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.NotFound,
                $"У пользователя '{user.Username}' отсутствует домашний каталог.");
        }

        (CommandPrivilegeMode privMode, string? ownerUidStr, string? ownerGidStr) =
            ResolveSshFileOwnershipAndMode(user, session);

        string authKeysPath = $"{LinuxUserDataReader.NormalizeLinuxPath(user.HomePath)}/.ssh/authorized_keys";
        string? existingContent;
        try
        {
            existingContent = await _fileAccessor.ReadTextFileAsync(authKeysPath, session, privMode, ct)
                .ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.PermissionDenied, ex.Message);
        }
        catch (TimeoutException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.TimedOut, ex.Message);
        }
        catch (OperationCanceledException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.Cancelled, ex.Message);
        }
        catch (IOException ex)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(ModuleErrorCode.CommandFailed, ex.Message);
        }

        if (existingContent is null)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.NotFound,
                $"Файл '{authKeysPath}' не найден.");
        }

        ParsedAuthorizedKeysFile parsed = SshKeyHelper.ParseAuthorizedKeys(existingContent);
        ParsedAuthorizedKeyLine? target = parsed.Keys.FirstOrDefault(k => k.Dto.Index == keyIndex);
        if (target is null)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Fail(
                ModuleErrorCode.NotFound,
                $"SSH-ключ с индексом {keyIndex} не найден.");
        }

        var sb = new StringBuilder();
        for (int i = 0; i < parsed.RawLines.Count; i++)
        {
            if (i == target.RawLineIndex)
            {
                continue;
            }

            sb.Append(parsed.RawLines[i]);
            sb.Append('\n');
        }

        string updatedContent = sb.ToString();
        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: authKeysPath,
                Content: updatedContent,
                OctalPermissions: "0600",
                OwnerUser: ownerUidStr,
                OwnerGroup: ownerGidStr,
                PrivilegeMode: privMode),
            session,
            ct).ConfigureAwait(false);

        if (!writeRes.Success)
        {
            return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.FromFileWriteResult(
                writeRes,
                $"Не удалось обновить файл '{authKeysPath}'.");
        }

        IReadOnlyList<SshPublicKeyDto> updatedKeys = SshKeyHelper.ParseAuthorizedKeys(updatedContent)
            .Keys
            .Select(k => k.Dto)
            .ToArray();

        return ModuleResult<IReadOnlyList<SshPublicKeyDto>>.Ok(updatedKeys);
    }

    public async Task<ModuleResult> RepairSshPermissionsAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        (ModuleResult? userErr, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (userErr is not null || user is null)
        {
            return userErr!;
        }

        if (string.IsNullOrWhiteSpace(user.HomePath) || IsTrivialSystemHome(user.HomePath))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"У пользователя '{user.Username}' отсутствует корректный домашний каталог ('{user.HomePath}').");
        }

        string home = LinuxUserDataReader.NormalizeLinuxPath(user.HomePath);
        string sshDir = $"{home}/.ssh";
        string authKeysPath = $"{sshDir}/authorized_keys";

        (CommandPrivilegeMode privMode, string? ownerUidStr, string? ownerGidStr) =
            ResolveSshFileOwnershipAndMode(user, session);

        FileWriteResult dirRes = await _fileAccessor.EnsureDirectoryAsync(
            sshDir,
            "0700",
            ownerUidStr,
            ownerGidStr,
            session,
            privMode,
            ct).ConfigureAwait(false);

        if (!dirRes.Success)
        {
            return ModuleResult.FromFileWriteResult(dirRes, $"Не удалось исправить права каталога '{sshDir}'.");
        }

        LinuxPathMetadata authKeysMeta = await _reader
            .TryGetPathMetadataNoThrowAsync(authKeysPath, session, privMode, ct)
            .ConfigureAwait(false);

        if (authKeysMeta.Exists)
        {
            if (ownerUidStr is not null && ownerGidStr is not null)
            {
                CommandResult chownRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "chown",
                        Arguments = [$"{ownerUidStr}:{ownerGidStr}", "--", authKeysPath],
                        PrivilegeMode = privMode
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!chownRes.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(chownRes, $"Не удалось исправить владельца '{authKeysPath}'.");
                }
            }

            CommandResult chmodRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "chmod",
                    Arguments = ["0600", "--", authKeysPath],
                    PrivilegeMode = privMode
                },
                session,
                ct).ConfigureAwait(false);

            if (!chmodRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(chmodRes, $"Не удалось исправить права файла '{authKeysPath}'.");
            }
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult> RepairHomeDirectoryAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        (ModuleResult? userErr, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (userErr is not null || user is null)
        {
            return userErr!;
        }

        if (string.IsNullOrWhiteSpace(user.HomePath) || IsTrivialSystemHome(user.HomePath))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Домашний путь '{user.HomePath}' пользователя '{user.Username}' является системным и не может быть пересоздан/исправлен автоматически.");
        }

        string home = LinuxUserDataReader.NormalizeLinuxPath(user.HomePath);
        string ownerSpec = $"{user.Uid.ToString(CultureInfo.InvariantCulture)}:{user.PrimaryGid.ToString(CultureInfo.InvariantCulture)}";

        LinuxPathMetadata meta = await _reader
            .TryGetPathMetadataNoThrowAsync(home, session, CommandPrivilegeMode.RequireSudo, ct)
            .ConfigureAwait(false);

        if (!meta.Exists)
        {
            FileWriteResult mkdirRes = await _fileAccessor.EnsureDirectoryAsync(
                home,
                "0750",
                user.Uid.ToString(CultureInfo.InvariantCulture),
                user.PrimaryGid.ToString(CultureInfo.InvariantCulture),
                session,
                CommandPrivilegeMode.RequireSudo,
                ct).ConfigureAwait(false);

            return ModuleResult.FromFileWriteResult(mkdirRes, $"Не удалось создать домашнюю директорию '{home}'.");
        }

        if (meta.Kind != LinuxPathKind.Directory)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Путь '{home}' существует, но не является директорией ({meta.Kind}).");
        }

        CommandResult chownRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "chown",
                Arguments = [ownerSpec, "--", home],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!chownRes.IsSuccess)
        {
            return ModuleResult.FromCommandResult(chownRes, $"Не удалось назначить владельца '{ownerSpec}' для '{home}'.");
        }

        CommandResult chmodRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "chmod",
                Arguments = ["0750", "--", home],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(chmodRes, $"Не удалось назначить права 0750 на '{home}'.");
    }

    public async Task<ModuleResult> TerminateUserProcessesAsync(
        string username,
        bool force,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        (ModuleResult? userErr, ParsedPasswdEntry? user) = await FindSingleUserAsync(username, session, ct).ConfigureAwait(false);
        if (userErr is not null || user is null)
        {
            return userErr!;
        }

        ModuleResult? protection = LinuxUserDataReader.CheckAccountProtection(
            user.Uid,
            user.Username,
            session,
            "завершение процессов");
        if (protection is not null)
        {
            return protection;
        }

        string pkillBin = LinuxUserDataReader.ResolveSystemBinary("pkill", "/usr/bin/pkill", "/bin/pkill");
        IReadOnlyList<string> args = force
            ? ["-9", "-u", user.Username]
            : ["-u", user.Username];

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = pkillBin,
                Arguments = args,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        // pkill returns exit code 1 when no matching processes exist.
        if (res.FailureKind == CommandFailureKind.NonZeroExit &&
            res.ExitCode == 1 &&
            string.IsNullOrWhiteSpace(res.StdErr))
        {
            return ModuleResult.Ok();
        }

        return ModuleResult.FromCommandResult(
            res,
            $"Не удалось завершить процессы пользователя '{user.Username}'.");
    }

    public async Task<ModuleResult> DeleteUserAsync(
        DeleteUserRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        (ModuleResult? userErr, ParsedPasswdEntry? user) = await FindSingleUserAsync(request.Username, session, ct)
            .ConfigureAwait(false);
        if (userErr is not null || user is null)
        {
            return userErr!;
        }

        ModuleResult? protection = LinuxUserDataReader.CheckAccountProtection(
            user.Uid,
            user.Username,
            session,
            "удаление пользователя");
        if (protection is not null)
        {
            return protection;
        }

        int processCount = await CountUserProcessesAsync(user.Uid, session, ct).ConfigureAwait(false);
        if (processCount > 0)
        {
            if (!request.ForceKillProcesses)
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.DependencyConflict,
                    $"У пользователя '{user.Username}' есть активные процессы ({processCount}). Завершите их или укажите ForceKillProcesses = true.");
            }

            ModuleResult killRes = await TerminateUserProcessesAsync(user.Username, force: true, session, ct)
                .ConfigureAwait(false);
            if (!killRes.Succeeded)
            {
                return killRes;
            }

            // Wait briefly for the kernel to reap SIGKILLed processes before calling userdel.
            for (int attempt = 0; attempt < 15; attempt++)
            {
                int remaining = await CountUserProcessesAsync(user.Uid, session, ct).ConfigureAwait(false);
                if (remaining == 0)
                {
                    break;
                }

                await Task.Delay(50, ct).ConfigureAwait(false);
            }
        }

        string userdelBin = LinuxUserDataReader.ResolveSystemBinary("userdel", "/usr/sbin/userdel", "/sbin/userdel");
        IReadOnlyList<string> delArgs = request.RemoveHomeAndMailSpool
            ? ["-r", "--", user.Username]
            : ["--", user.Username];

        CommandResult delRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = userdelBin,
                Arguments = delArgs,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!delRes.IsSuccess)
        {
            // Some shadow-utils versions return exit code 12 if mail spool does not exist even though user was removed.
            if (request.RemoveHomeAndMailSpool && delRes.ExitCode == 12)
            {
                (_, IReadOnlyList<ParsedPasswdEntry> afterUsers) = await _reader.ReadAllUsersAsync(session, ct)
                    .ConfigureAwait(false);
                if (afterUsers.Any(u => string.Equals(u.Username, user.Username, StringComparison.Ordinal)))
                {
                    return ModuleResult.FromCommandResult(delRes, $"Не удалось удалить пользователя '{user.Username}'.");
                }
            }
            else
            {
                return ModuleResult.FromCommandResult(delRes, $"Не удалось удалить пользователя '{user.Username}'.");
            }
        }

        string dropInPath = LinuxUserDataReader.GetSudoersDropInPath(user.Username);
        FileWriteResult sudoersDel = await _fileAccessor.DeleteFileAsync(
            dropInPath,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!sudoersDel.Success)
        {
            return ModuleResult.FromFileWriteResult(
                sudoersDel,
                $"Пользователь '{user.Username}' удалён, но не удалось удалить '{dropInPath}'.");
        }

        return ModuleResult.Ok();
    }

    private async Task<(ModuleResult? Error, ParsedPasswdEntry? User)> FindSingleUserAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!LinuxUserDataReader.IsValidLinuxIdentifier(username))
        {
            return (ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Некорректное имя пользователя '{username}'."), null);
        }

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> users) = await _reader.ReadAllUsersAsync(session, ct)
            .ConfigureAwait(false);
        if (usersErr is not null)
        {
            return (usersErr, null);
        }

        ParsedPasswdEntry? user = users.FirstOrDefault(u => string.Equals(u.Username, username, StringComparison.Ordinal));
        if (user is null)
        {
            return (ModuleResult.Fail(ModuleErrorCode.NotFound, $"Пользователь '{username}' не найден."), null);
        }

        return (null, user);
    }

    private async Task<ModuleResult> SetPasswordInternalAsync(
        string username,
        ReadOnlyMemory<char> password,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (password.IsEmpty)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Пароль не может быть пустым.");
        }

        ReadOnlySpan<char> span = password.Span;
        for (int i = 0; i < span.Length; i++)
        {
            if (span[i] is '\0' or '\r' or '\n')
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    "Пароль не может содержать символы перевода строки или нулевой байт.");
            }
        }

        string chpasswdInput = $"{username}:{new string(span)}\n";
        string chpasswdBin = LinuxUserDataReader.ResolveSystemBinary("chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd");

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = chpasswdBin,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                StandardInput = chpasswdInput,
                IsSensitiveInput = true
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(res, $"Не удалось задать пароль пользователю '{username}'.");
    }

    private async Task<ModuleResult> WriteSudoersDropInAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string dropInPath = LinuxUserDataReader.GetSudoersDropInPath(username);
        string visudoBin = LinuxUserDataReader.ResolveSystemBinary("visudo", "/usr/sbin/visudo", "/sbin/visudo");
        string content = $"{username} ALL=(ALL) NOPASSWD: ALL\n";

        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: dropInPath,
                Content: content,
                OctalPermissions: "0440",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo,
                ValidatorExecutable: visudoBin,
                ValidatorArguments: ["-cf", "{tempFile}"]),
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromFileWriteResult(
            writeRes,
            $"Не удалось записать правило sudoers '{dropInPath}'.");
    }

    private async Task RollbackCreatedUserAsync(string username, bool createdHome, UserExecutionSession session)
    {
        try
        {
            await _fileAccessor.DeleteFileAsync(
                LinuxUserDataReader.GetSudoersDropInPath(username),
                session,
                CommandPrivilegeMode.RequireSudo,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }

        try
        {
            string userdelBin = LinuxUserDataReader.ResolveSystemBinary("userdel", "/usr/sbin/userdel", "/sbin/userdel");
            IReadOnlyList<string> args = createdHome ? ["-r", "--", username] : ["--", username];
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = userdelBin,
                    Arguments = args,
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo
                },
                session,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private async Task<int> CountUserProcessesAsync(int uid, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult psRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = LinuxUserDataReader.ResolveSystemBinary("ps", "/usr/bin/ps", "/bin/ps"),
                Arguments = ["-eo", "uid=,pid=,stat=,etimes=,comm="],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess
            },
            session,
            ct).ConfigureAwait(false);

        if (!psRes.IsSuccess)
        {
            return 0;
        }

        return LinuxUserParsers.ParsePsWithUid(psRes.StdOut).Count(p => p.Uid == uid);
    }

    private static (CommandPrivilegeMode PrivilegeMode, string? OwnerUid, string? OwnerGid) ResolveSshFileOwnershipAndMode(
        ParsedPasswdEntry user,
        UserExecutionSession session)
    {
        if (!LinuxUserDataReader.CanAttemptSudo(session) &&
            string.Equals(user.Username, session.Username, StringComparison.Ordinal))
        {
            return (CommandPrivilegeMode.AsSessionUser, null, null);
        }

        return (
            CommandPrivilegeMode.RequireSudo,
            user.Uid.ToString(CultureInfo.InvariantCulture),
            user.PrimaryGid.ToString(CultureInfo.InvariantCulture));
    }

    private static bool IsTrivialSystemHome(string homePath)
    {
        string normalized = LinuxUserDataReader.NormalizeLinuxPath(homePath);
        return normalized is "/" or "/nonexistent" or "/dev/null" or "/bin" or "/sbin" or "/usr/sbin" or "/var/empty";
    }

    private static bool MatchesPreset(UserSummaryDto user, UserFilterPreset preset)
    {
        return preset switch
        {
            UserFilterPreset.Regular => !user.IsSystemUser,
            UserFilterPreset.SshAllowed => user.SshAccess.CanLoginViaSsh,
            UserFilterPreset.Administrators => user.Uid == 0 || user.SudoMode != SudoAccessMode.None,
            UserFilterPreset.System => user.IsSystemUser,
            UserFilterPreset.Locked => user.IsAccountLocked,
            UserFilterPreset.Online => user.IsOnline,
            UserFilterPreset.All => true,
            _ => true
        };
    }

    private static bool MatchesSearch(UserSummaryDto user, string? primaryGroupName, string? searchText)
    {
        if (searchText is null)
        {
            return true;
        }

        if (user.Username.Contains(searchText, StringComparison.OrdinalIgnoreCase) ||
            (user.DisplayName is not null && user.DisplayName.Contains(searchText, StringComparison.OrdinalIgnoreCase)) ||
            user.Home.Path.Contains(searchText, StringComparison.OrdinalIgnoreCase) ||
            (primaryGroupName is not null && primaryGroupName.Contains(searchText, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        foreach (string group in user.SecondaryGroups)
        {
            if (group.Contains(searchText, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
