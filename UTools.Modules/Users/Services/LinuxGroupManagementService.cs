using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Users.Internal;

namespace UTools.Modules.Users;

/// <summary>
/// Manages Linux groups, group memberships, and safe deletion checks.
/// </summary>
public sealed class LinuxGroupManagementService : IGroupManagementService
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly LinuxUserDataReader _reader;

    public LinuxGroupManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _reader = new LinuxUserDataReader(commandRunner, fileAccessor);
    }

    public async Task<ModuleResult<IReadOnlyList<GroupDetailsDto>>> GetGroupsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var groupsTask = _reader.ReadAllGroupsAsync(session, ct);
        var usersTask = _reader.ReadAllUsersAsync(session, ct);
        var loginDefsTask = _reader.ReadLoginDefsAsync(session, ct);
        await Task.WhenAll(groupsTask, usersTask, loginDefsTask).ConfigureAwait(false);

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> groupEntries) = await groupsTask.ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return ModuleResult<IReadOnlyList<GroupDetailsDto>>.FromFailure(groupsErr);
        }

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> passwdEntries) = await usersTask.ConfigureAwait(false);
        if (usersErr is not null)
        {
            return ModuleResult<IReadOnlyList<GroupDetailsDto>>.FromFailure(usersErr);
        }

        LoginDefsInfo loginDefs = await loginDefsTask.ConfigureAwait(false);

        var primaryUsersByGid = passwdEntries
            .GroupBy(u => u.PrimaryGid)
            .ToDictionary(
                g => g.Key,
                g => (IReadOnlyList<string>)g.Select(u => u.Username).OrderBy(n => n, StringComparer.Ordinal).ToArray());

        var result = new List<GroupDetailsDto>(groupEntries.Count);
        foreach (ParsedGroupEntry entry in groupEntries)
        {
            result.Add(BuildGroupDetailsDto(entry, primaryUsersByGid, loginDefs.GidMin));
        }

        IReadOnlyList<GroupDetailsDto> ordered = result
            .OrderBy(g => g.Category)
            .ThenBy(g => g.IsSystemGroup)
            .ThenBy(g => g.Gid)
            .ThenBy(g => g.Name, StringComparer.Ordinal)
            .ToArray();

        return ModuleResult<IReadOnlyList<GroupDetailsDto>>.Ok(ordered);
    }

    public async Task<ModuleResult<GroupDetailsDto>> CreateGroupAsync(
        CreateGroupRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!LinuxUserDataReader.IsValidLinuxIdentifier(request.Name))
        {
            return ModuleResult<GroupDetailsDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя группы '{request.Name}'.");
        }

        if (request.Gid.HasValue && request.Gid.Value <= 0)
        {
            return ModuleResult<GroupDetailsDto>.Fail(
                ModuleErrorCode.ValidationError,
                "GID новой группы должен быть положительным целым числом (>= 1).");
        }

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> existingGroups) = await _reader.ReadAllGroupsAsync(session, ct)
            .ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return ModuleResult<GroupDetailsDto>.FromFailure(groupsErr);
        }

        if (existingGroups.Any(g => string.Equals(g.Name, request.Name, StringComparison.Ordinal)))
        {
            return ModuleResult<GroupDetailsDto>.Fail(
                ModuleErrorCode.AlreadyExists,
                $"Группа '{request.Name}' уже существует.");
        }

        if (request.Gid.HasValue && existingGroups.Any(g => g.Gid == request.Gid.Value))
        {
            return ModuleResult<GroupDetailsDto>.Fail(
                ModuleErrorCode.AlreadyExists,
                $"GID {request.Gid.Value} уже занят другой группой.");
        }

        var args = new List<string>();
        if (request.IsSystemGroup)
        {
            args.Add("-r");
        }

        if (request.Gid.HasValue)
        {
            args.Add("-g");
            args.Add(request.Gid.Value.ToString(CultureInfo.InvariantCulture));
        }

        args.Add("--");
        args.Add(request.Name);

        string groupaddBin = LinuxUserDataReader.ResolveSystemBinary("groupadd", "/usr/sbin/groupadd", "/sbin/groupadd");
        CommandResult addRes = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = groupaddBin,
                Arguments = args,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!addRes.IsSuccess)
        {
            return ModuleResult<GroupDetailsDto>.FromCommandResult(
                addRes,
                $"Не удалось создать группу '{request.Name}'.");
        }

        ModuleResult<IReadOnlyList<GroupDetailsDto>> allGroupsRes = await GetGroupsAsync(session, ct).ConfigureAwait(false);
        if (!allGroupsRes.Succeeded || allGroupsRes.Value is null)
        {
            return ModuleResult<GroupDetailsDto>.Fail(
                allGroupsRes.ErrorCode,
                allGroupsRes.ErrorMessage ?? "Группа создана, но не удалось перечитать список групп.");
        }

        GroupDetailsDto? created = allGroupsRes.Value.FirstOrDefault(g => string.Equals(g.Name, request.Name, StringComparison.Ordinal));
        if (created is null)
        {
            return ModuleResult<GroupDetailsDto>.Fail(
                ModuleErrorCode.NotFound,
                $"Группа '{request.Name}' не найдена после создания.");
        }

        return ModuleResult<GroupDetailsDto>.Ok(created);
    }

    public async Task<ModuleResult> SetGroupMembersAsync(
        string groupName,
        IReadOnlyList<string> members,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(members);

        if (!LinuxUserDataReader.IsValidLinuxIdentifier(groupName))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя группы '{groupName}'.");
        }

        foreach (string member in members)
        {
            if (!LinuxUserDataReader.IsValidLinuxIdentifier(member))
            {
                return ModuleResult.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Некорректное имя пользователя '{member}' в списке участников.");
            }
        }

        var groupsTask = _reader.ReadAllGroupsAsync(session, ct);
        var usersTask = _reader.ReadAllUsersAsync(session, ct);
        await Task.WhenAll(groupsTask, usersTask).ConfigureAwait(false);

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> groups) = await groupsTask.ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return groupsErr;
        }

        ParsedGroupEntry? targetGroup = groups.FirstOrDefault(g => string.Equals(g.Name, groupName, StringComparison.Ordinal));
        if (targetGroup is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Группа '{groupName}' не найдена.");
        }

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> users) = await usersTask.ConfigureAwait(false);
        if (usersErr is not null)
        {
            return usersErr;
        }

        var existingUsers = new HashSet<string>(users.Select(u => u.Username), StringComparer.Ordinal);
        string[] normalizedMembers = members.Distinct(StringComparer.Ordinal).ToArray();
        foreach (string member in normalizedMembers)
        {
            if (!existingUsers.Contains(member))
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Пользователь '{member}' не существует.");
            }
        }

        if (string.Equals(groupName, "root", StringComparison.Ordinal))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                "Изменение состава системной группы 'root' запрещено.");
        }

        string? adminGroupName = LinuxUserDataReader.DetectAdminGroupName(groups);
        if (adminGroupName is not null &&
            string.Equals(groupName, adminGroupName, StringComparison.Ordinal) &&
            session.Mode == ExecutionContextMode.UserSession &&
            targetGroup.SecondaryMembers.Contains(session.Username, StringComparer.Ordinal) &&
            !normalizedMembers.Contains(session.Username, StringComparer.Ordinal))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.SelfLockoutPrevented,
                $"Нельзя исключить пользователя текущей активной сессии '{session.Username}' из административной группы '{adminGroupName}'.");
        }

        string gpasswdBin = LinuxUserDataReader.ResolveSystemBinary("gpasswd", "/usr/bin/gpasswd", "/bin/gpasswd");
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = gpasswdBin,
                Arguments = ["-M", string.Join(',', normalizedMembers), groupName],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(
            res,
            $"Не удалось обновить участников группы '{groupName}'.");
    }

    public async Task<ModuleResult> DeleteGroupAsync(
        string groupName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!LinuxUserDataReader.IsValidLinuxIdentifier(groupName))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                $"Некорректное имя группы '{groupName}'.");
        }

        var groupsTask = _reader.ReadAllGroupsAsync(session, ct);
        var usersTask = _reader.ReadAllUsersAsync(session, ct);
        await Task.WhenAll(groupsTask, usersTask).ConfigureAwait(false);

        (ModuleResult? groupsErr, IReadOnlyList<ParsedGroupEntry> groups) = await groupsTask.ConfigureAwait(false);
        if (groupsErr is not null)
        {
            return groupsErr;
        }

        ParsedGroupEntry? group = groups.FirstOrDefault(g => string.Equals(g.Name, groupName, StringComparison.Ordinal));
        if (group is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Группа '{groupName}' не найдена.");
        }

        if (GroupCatalog.IsProtectedSystemGroup(group.Name))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Критическая системная группа '{group.Name}' защищена от удаления.");
        }

        (ModuleResult? usersErr, IReadOnlyList<ParsedPasswdEntry> users) = await usersTask.ConfigureAwait(false);
        if (usersErr is not null)
        {
            return usersErr;
        }

        string[] primaryUsers = users
            .Where(u => u.PrimaryGid == group.Gid)
            .Select(u => u.Username)
            .OrderBy(u => u, StringComparer.Ordinal)
            .ToArray();

        if (primaryUsers.Length > 0)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Группа '{group.Name}' является основной для пользователей: {string.Join(", ", primaryUsers)}.");
        }

        string groupdelBin = LinuxUserDataReader.ResolveSystemBinary("groupdel", "/usr/sbin/groupdel", "/sbin/groupdel");
        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = groupdelBin,
                Arguments = ["--", group.Name],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(res, $"Не удалось удалить группу '{group.Name}'.");
    }

    private static GroupDetailsDto BuildGroupDetailsDto(
        ParsedGroupEntry entry,
        IReadOnlyDictionary<int, IReadOnlyList<string>> primaryUsersByGid,
        int gidMin)
    {
        IReadOnlyList<string> primaryUsers = primaryUsersByGid.GetValueOrDefault(entry.Gid) ?? [];
        (GroupCategory category, string? description) = GroupCatalog.Describe(entry.Name);
        bool isSystemGroup = entry.Gid < gidMin || entry.Gid == 65534;

        bool canDelete = true;
        string? blockedReason = null;

        if (GroupCatalog.IsProtectedSystemGroup(entry.Name))
        {
            canDelete = false;
            blockedReason = $"Критическая системная группа '{entry.Name}' защищена от удаления.";
        }
        else if (primaryUsers.Count > 0)
        {
            canDelete = false;
            blockedReason = $"Является основной группой для: {string.Join(", ", primaryUsers)}.";
        }

        return new GroupDetailsDto(
            entry.Name,
            entry.Gid,
            category,
            description,
            isSystemGroup,
            primaryUsers,
            entry.SecondaryMembers,
            canDelete,
            blockedReason);
    }
}
