using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Users.Internal;

internal sealed partial class LinuxUserDataReader
{
    private static readonly HashSet<string> NonInteractiveShellNames =
        new(StringComparer.Ordinal)
        {
            "nologin",
            "false",
            "sync",
            "halt",
            "shutdown",
            "poweroff"
        };

    [GeneratedRegex(@"\A[a-z_][a-z0-9_-]{0,31}\z", RegexOptions.CultureInvariant)]
    private static partial Regex StrictLinuxNameRegex();

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;

    public LinuxUserDataReader(ILinuxCommandRunner commandRunner, ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public static bool IsValidLinuxIdentifier(string? name)
    {
        return !string.IsNullOrEmpty(name) && StrictLinuxNameRegex().IsMatch(name);
    }

    public static string? ValidateLinuxPath(string? path, string fieldLabel, bool forbidRoot = false)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return $"{fieldLabel} не может быть пустым.";
        }

        if (path.IndexOfAny(['\0', '\r', '\n']) >= 0)
        {
            return $"{fieldLabel} содержит недопустимые управляющие символы.";
        }

        foreach (char ch in path)
        {
            if (char.IsControl(ch))
            {
                return $"{fieldLabel} содержит недопустимые управляющие символы.";
            }
        }

        if (!path.StartsWith('/'))
        {
            return $"{fieldLabel} должен быть абсолютным Linux-путём (начинаться с '/').";
        }

        string normalized = NormalizeLinuxPath(path);
        if (forbidRoot && normalized == "/")
        {
            return $"{fieldLabel} не может указывать на корневую директорию '/'.";
        }

        return null;
    }

    public static string NormalizeLinuxPath(string path)
    {
        string trimmed = path.Trim();
        while (trimmed.Length > 1 && trimmed.EndsWith('/'))
        {
            trimmed = trimmed[..^1];
        }

        return trimmed;
    }

    public static string? ValidateShellPath(string? shell)
    {
        string? pathError = ValidateLinuxPath(shell, "Оболочка (shell)", forbidRoot: true);
        if (pathError is not null)
        {
            return pathError;
        }

        if (shell!.Any(char.IsWhiteSpace))
        {
            return "Путь к оболочке (shell) не может содержать пробелы.";
        }

        return null;
    }

    public static string? ValidateDisplayName(string? displayName)
    {
        if (displayName is null)
        {
            return null;
        }

        if (displayName.IndexOfAny([':', '\0', '\r', '\n']) >= 0)
        {
            return "Отображаемое имя (GECOS) не может содержать двоеточия или переводы строк.";
        }

        foreach (char ch in displayName)
        {
            if (char.IsControl(ch))
            {
                return "Отображаемое имя содержит недопустимые управляющие символы.";
            }
        }

        return null;
    }

    public static bool IsInteractiveShell(string? shell)
    {
        if (string.IsNullOrWhiteSpace(shell))
        {
            return false;
        }

        string trimmed = shell.Trim();
        int slashIdx = trimmed.LastIndexOf('/');
        string fileName = slashIdx >= 0 ? trimmed[(slashIdx + 1)..] : trimmed;
        return !NonInteractiveShellNames.Contains(fileName);
    }

    public static bool CanAttemptSudo(UserExecutionSession session)
    {
        if (session.Mode == ExecutionContextMode.UserSession &&
            session.Capabilities is { IsRoot: false, CanSudo: false })
        {
            return false;
        }

        return true;
    }

    public static ModuleResult? CheckAccountProtection(int uid, string username, UserExecutionSession session, string actionDescription)
    {
        if (uid == 0 || string.Equals(username, "root", StringComparison.Ordinal))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                $"Операция '{actionDescription}' запрещена для системного суперпользователя root.");
        }

        if (session.Mode == ExecutionContextMode.UserSession &&
            string.Equals(username, session.Username, StringComparison.Ordinal))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.SelfLockoutPrevented,
                $"Операция '{actionDescription}' запрещена для пользователя текущей активной сессии '{session.Username}'.");
        }

        return null;
    }

    public static string? DetectAdminGroupName(IReadOnlyList<ParsedGroupEntry> groups)
    {
        if (groups.Any(g => string.Equals(g.Name, "sudo", StringComparison.Ordinal)))
        {
            return "sudo";
        }

        if (groups.Any(g => string.Equals(g.Name, "wheel", StringComparison.Ordinal)))
        {
            return "wheel";
        }

        return null;
    }

    public static string ResolveSystemBinary(string fallbackName, params string[] candidatePaths)
    {
        if (OperatingSystem.IsLinux())
        {
            foreach (string path in candidatePaths)
            {
                if (File.Exists(path))
                {
                    return path;
                }
            }
        }

        return fallbackName;
    }

    public static string? FindAvailableExistingBinary(params string[] candidatePaths)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        foreach (string path in candidatePaths)
        {
            if (File.Exists(path))
            {
                return path;
            }
        }

        return null;
    }

    public static string GetSudoersDropInPath(string username) => $"/etc/sudoers.d/utools-{username}";

    public async Task<(ModuleResult? Error, IReadOnlyList<ParsedPasswdEntry> Users)> ReadAllUsersAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ResolveSystemBinary("getent", "/usr/bin/getent", "/bin/getent"),
                Arguments = ["passwd"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess
            },
            session,
            ct).ConfigureAwait(false);

        if (!result.IsSuccess)
        {
            return (ModuleResult.FromCommandResult(result, "Не удалось получить список пользователей (getent passwd)."), []);
        }

        return (null, LinuxUserParsers.ParsePasswd(result.StdOut));
    }

    public async Task<(ModuleResult? Error, IReadOnlyList<ParsedGroupEntry> Groups)> ReadAllGroupsAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ResolveSystemBinary("getent", "/usr/bin/getent", "/bin/getent"),
                Arguments = ["group"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess
            },
            session,
            ct).ConfigureAwait(false);

        if (!result.IsSuccess)
        {
            return (ModuleResult.FromCommandResult(result, "Не удалось получить список групп (getent group)."), []);
        }

        return (null, LinuxUserParsers.ParseGroups(result.StdOut));
    }

    public async Task<LoginDefsInfo> ReadLoginDefsAsync(UserExecutionSession session, CancellationToken ct)
    {
        string? content = await TryReadTextFileNoThrowAsync("/etc/login.defs", session, CommandPrivilegeMode.CurrentProcess, ct)
            .ConfigureAwait(false);
        return LinuxUserParsers.ParseLoginDefs(content);
    }

    public async Task<IReadOnlyList<string>> ReadAvailableShellsAsync(UserExecutionSession session, CancellationToken ct)
    {
        string? content = await TryReadTextFileNoThrowAsync("/etc/shells", session, CommandPrivilegeMode.CurrentProcess, ct)
            .ConfigureAwait(false);
        return LinuxUserParsers.ParseShells(content);
    }

    public async Task<(bool Readable, bool PermissionDenied, Dictionary<string, ParsedShadowEntry> Entries)> TryReadShadowAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!CanAttemptSudo(session))
        {
            return (false, true, new Dictionary<string, ParsedShadowEntry>(StringComparer.Ordinal));
        }

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "cat",
                Arguments = ["--", "/etc/shadow"],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess)
        {
            bool denied = res.FailureKind is CommandFailureKind.PermissionDenied or CommandFailureKind.AuthenticationFailed;
            return (false, denied, new Dictionary<string, ParsedShadowEntry>(StringComparer.Ordinal));
        }

        return (true, false, LinuxUserParsers.ParseShadow(res.StdOut, DateTimeOffset.UtcNow));
    }

    public async Task<(bool Available, bool PermissionDenied, ParsedSshdConfig Config)> TryReadSshdConfigAsync(
        UserExecutionSession session,
        string? targetUsername,
        CancellationToken ct)
    {
        if (!CanAttemptSudo(session))
        {
            return (false, true, LinuxUserParsers.ParseSshdT(null));
        }

        string sshdBin = ResolveSystemBinary("sshd", "/usr/sbin/sshd", "/sbin/sshd");
        string[] args = string.IsNullOrEmpty(targetUsername)
            ? ["-T"]
            : ["-T", "-C", $"user={targetUsername},host=localhost,addr=127.0.0.1"];

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = sshdBin,
                Arguments = args,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess && !string.IsNullOrEmpty(targetUsername))
        {
            // Fallback without -C if sshd rejects the -C argument on older configurations.
            res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = sshdBin,
                    Arguments = ["-T"],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo
                },
                session,
                ct).ConfigureAwait(false);
        }

        if (!res.IsSuccess)
        {
            bool denied = res.FailureKind is CommandFailureKind.PermissionDenied or CommandFailureKind.AuthenticationFailed;
            return (false, denied, LinuxUserParsers.ParseSshdT(null));
        }

        return (true, false, LinuxUserParsers.ParseSshdT(res.StdOut));
    }

    public async Task<(bool Readable, ParsedSudoersSummary Summary)> TryReadSudoersSummaryAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!CanAttemptSudo(session))
        {
            return (false, new ParsedSudoersSummary(
                new Dictionary<string, SudoAccessMode>(StringComparer.Ordinal),
                new Dictionary<string, SudoAccessMode>(StringComparer.Ordinal),
                new HashSet<string>(StringComparer.Ordinal)));
        }

        CommandResult res = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "grep",
                Arguments = ["-r", "-H", "", "/etc/sudoers.d"],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo
            },
            session,
            ct).ConfigureAwait(false);

        if (res.FailureKind is CommandFailureKind.PermissionDenied or CommandFailureKind.AuthenticationFailed)
        {
            return (false, new ParsedSudoersSummary(
                new Dictionary<string, SudoAccessMode>(StringComparer.Ordinal),
                new Dictionary<string, SudoAccessMode>(StringComparer.Ordinal),
                new HashSet<string>(StringComparer.Ordinal)));
        }

        // grep exits 1 when /etc/sudoers.d has no lines; treat as readable empty summary.
        return (true, LinuxUserParsers.ParseSudoersDirectoryGrep(res.StdOut));
    }

    public async Task<Dictionary<string, LinuxPathMetadata>> StatBatchAsync(
        IReadOnlyList<string> paths,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        var combined = new Dictionary<string, LinuxPathMetadata>(StringComparer.Ordinal);
        if (paths.Count == 0)
        {
            return combined;
        }

        const int chunkSize = 150;
        for (int offset = 0; offset < paths.Count; offset += chunkSize)
        {
            int count = Math.Min(chunkSize, paths.Count - offset);
            var args = new List<string>(count + 3) { "-c", "%n|%F|%a|%u|%g|%s", "--" };
            for (int i = 0; i < count; i++)
            {
                args.Add(paths[offset + i]);
            }

            CommandResult res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "stat",
                    Arguments = args,
                    PrivilegeMode = privilegeMode
                },
                session,
                ct).ConfigureAwait(false);

            // Note: stat exits 1 when some paths are missing, while still outputting lines for existing paths.
            if (!string.IsNullOrWhiteSpace(res.StdOut))
            {
                foreach (var (key, value) in LinuxUserParsers.ParseStatBatch(res.StdOut))
                {
                    combined[key] = value;
                }
            }
        }

        return combined;
    }

    public async Task<string?> TryReadTextFileNoThrowAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.ReadTextFileAsync(path, session, privilegeMode, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    public async Task<LinuxPathMetadata> TryGetPathMetadataNoThrowAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.GetPathMetadataAsync(path, session, privilegeMode, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            return new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);
        }
        catch (IOException)
        {
            return new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);
        }
    }

    public static HomeHealthDto EvaluateHomeHealth(LinuxPathMetadata meta, int expectedUid, bool hasStatsAccess)
    {
        if (!hasStatsAccess && !meta.Exists)
        {
            return new HomeHealthDto(false, null, null, null, true, null);
        }

        if (!meta.Exists)
        {
            return new HomeHealthDto(false, null, null, null, false, "Домашняя директория не существует.");
        }

        if (meta.Kind != LinuxPathKind.Directory)
        {
            return new HomeHealthDto(
                false,
                meta.OctalPermissions,
                meta.OwnerUid,
                meta.OwnerGid,
                false,
                $"Путь домашнего каталога не является директорией ({meta.Kind}).");
        }

        if (meta.OwnerUid != expectedUid)
        {
            return new HomeHealthDto(
                true,
                meta.OctalPermissions,
                meta.OwnerUid,
                meta.OwnerGid,
                false,
                $"Владелец домашней директории (UID={meta.OwnerUid}) не совпадает с пользователем (UID={expectedUid}).");
        }

        if (TryParsePermissionsTriplet(meta.OctalPermissions, out int ownerDigit, out int groupDigit, out int otherDigit))
        {
            if (ownerDigit != 7)
            {
                return new HomeHealthDto(
                    true,
                    meta.OctalPermissions,
                    meta.OwnerUid,
                    meta.OwnerGid,
                    false,
                    $"У владельца отсутствуют полные права rwx на домашнюю директорию ({meta.OctalPermissions}).");
            }

            if ((groupDigit & 2) != 0 || (otherDigit & 2) != 0)
            {
                return new HomeHealthDto(
                    true,
                    meta.OctalPermissions,
                    meta.OwnerUid,
                    meta.OwnerGid,
                    false,
                    $"Слишком открытые права на домашнюю директорию ({meta.OctalPermissions}): разрешена запись группе или другим пользователям.");
            }
        }

        return new HomeHealthDto(true, meta.OctalPermissions, meta.OwnerUid, meta.OwnerGid, true, null);
    }

    public static SshPermissionsHealthDto EvaluateSshPermissionsHealth(
        LinuxPathMetadata sshDirMeta,
        LinuxPathMetadata authKeysMeta,
        int expectedUid,
        bool canInspectSsh)
    {
        if (!canInspectSsh)
        {
            return new SshPermissionsHealthDto(
                false,
                null,
                false,
                null,
                false,
                true,
                "Недостаточно прав для проверки каталога ~/.ssh.");
        }

        bool sshDirExists = sshDirMeta.Exists && sshDirMeta.Kind == LinuxPathKind.Directory;
        bool authKeysExists = authKeysMeta.Exists && authKeysMeta.Kind == LinuxPathKind.RegularFile;

        if (!sshDirMeta.Exists && !authKeysMeta.Exists)
        {
            return new SshPermissionsHealthDto(false, null, false, null, true, true, null);
        }

        var issues = new List<string>();
        bool ownerMatches = true;

        if (sshDirMeta.Exists)
        {
            if (sshDirMeta.Kind != LinuxPathKind.Directory)
            {
                issues.Add("~/.ssh не является директорией.");
            }
            else
            {
                if (sshDirMeta.OwnerUid != expectedUid)
                {
                    ownerMatches = false;
                    issues.Add($"Владелец ~/.ssh (UID={sshDirMeta.OwnerUid}) не совпадает с пользователем (UID={expectedUid}).");
                }

                if (!string.Equals(sshDirMeta.OctalPermissions, "0700", StringComparison.Ordinal))
                {
                    issues.Add($"Права ~/.ssh должны быть 0700 (сейчас {sshDirMeta.OctalPermissions}).");
                }
            }
        }

        if (authKeysMeta.Exists)
        {
            if (authKeysMeta.Kind != LinuxPathKind.RegularFile)
            {
                issues.Add("~/.ssh/authorized_keys не является обычным файлом.");
            }
            else
            {
                if (authKeysMeta.OwnerUid != expectedUid)
                {
                    ownerMatches = false;
                    issues.Add($"Владелец authorized_keys (UID={authKeysMeta.OwnerUid}) не совпадает с пользователем (UID={expectedUid}).");
                }

                if (!string.Equals(authKeysMeta.OctalPermissions, "0600", StringComparison.Ordinal))
                {
                    issues.Add($"Права ~/.ssh/authorized_keys должны быть 0600 (сейчас {authKeysMeta.OctalPermissions}).");
                }
            }
        }

        bool isHealthy = issues.Count == 0;
        return new SshPermissionsHealthDto(
            sshDirExists,
            sshDirMeta.OctalPermissions,
            authKeysExists,
            authKeysMeta.OctalPermissions,
            ownerMatches,
            isHealthy,
            isHealthy ? null : string.Join(" ", issues));
    }

    public static EffectiveSshStatusDto ComputeEffectiveSshStatus(
        string username,
        bool isAccountLocked,
        bool isInteractiveShell,
        PasswordStatus passwordStatus,
        int authorizedKeysCount,
        SshPermissionsHealthDto sshHealth,
        HomeHealthDto homeHealth,
        ParsedSshdConfig sshdConfig,
        bool sshdConfigAvailable,
        bool hasPrivilegedDetails,
        IReadOnlyCollection<string> userGroups)
    {
        if (!hasPrivilegedDetails)
        {
            return new EffectiveSshStatusDto(
                false,
                "Требуются права sudo для проверки /etc/shadow, sshd и ~/.ssh.",
                true);
        }

        if (isAccountLocked)
        {
            return new EffectiveSshStatusDto(
                false,
                "Учётная запись полностью заблокирована (срок действия аккаунта истёк).",
                sshdConfigAvailable && LinuxUserParsers.IsAllowedBySshdConfig(sshdConfig, username, userGroups));
        }

        if (!isInteractiveShell)
        {
            return new EffectiveSshStatusDto(
                false,
                "Назначена неинтерактивная оболочка (nologin/false).",
                sshdConfigAvailable && LinuxUserParsers.IsAllowedBySshdConfig(sshdConfig, username, userGroups));
        }

        if (!sshdConfigAvailable)
        {
            return new EffectiveSshStatusDto(
                false,
                "Конфигурация sshd недоступна или демон OpenSSH не установлен.",
                false);
        }

        bool allowedBySshd = LinuxUserParsers.IsAllowedBySshdConfig(sshdConfig, username, userGroups);
        if (!allowedBySshd)
        {
            return new EffectiveSshStatusDto(
                false,
                "Доступ запрещён правилами sshd_config (PermitRootLogin/AllowUsers/DenyUsers/AllowGroups/DenyGroups).",
                false);
        }

        bool isRoot = string.Equals(username, "root", StringComparison.Ordinal);
        bool keyStrictOk = !sshdConfig.StrictModes || (sshHealth.IsHealthy && (!homeHealth.Exists || homeHealth.IsHealthy));
        bool canUseKey = sshdConfig.PubkeyAuthentication && authorizedKeysCount > 0 && keyStrictOk;

        bool rootPasswordForbidden = isRoot && !string.Equals(sshdConfig.PermitRootLogin, "yes", StringComparison.OrdinalIgnoreCase);
        bool canUsePassword = sshdConfig.PasswordAuthentication &&
                              !rootPasswordForbidden &&
                              (passwordStatus == PasswordStatus.HasPassword ||
                               (sshdConfig.PermitEmptyPasswords && passwordStatus == PasswordStatus.EmptyPassword));

        if (canUseKey && canUsePassword)
        {
            return new EffectiveSshStatusDto(true, "Разрешён вход по SSH-ключу и паролю.", true);
        }

        if (canUseKey)
        {
            return new EffectiveSshStatusDto(true, "Разрешён вход по публичному SSH-ключу.", true);
        }

        if (canUsePassword)
        {
            return new EffectiveSshStatusDto(true, "Разрешён вход по паролю.", true);
        }

        if (authorizedKeysCount > 0 && !keyStrictOk)
        {
            return new EffectiveSshStatusDto(
                false,
                "SSH-ключи добавлены, но доступ заблокирован режимом StrictModes из-за некорректных прав доступа.",
                true);
        }

        if (passwordStatus == PasswordStatus.HasPassword && !sshdConfig.PasswordAuthentication)
        {
            return new EffectiveSshStatusDto(
                false,
                "Пароль задан, но в sshd_config отключена PasswordAuthentication, а SSH-ключи отсутствуют.",
                true);
        }

        return new EffectiveSshStatusDto(
            false,
            "Нет активного метода аутентификации (нет разблокированного пароля и нет подходящих SSH-ключей).",
            true);
    }

    public static SudoAccessMode ResolveSudoMode(
        string username,
        int uid,
        string? primaryGroupName,
        IReadOnlyCollection<string> secondaryGroups,
        string? adminGroupName,
        ParsedSudoersSummary sudoersSummary,
        out bool hasCustomSudoersFile)
    {
        hasCustomSudoersFile = sudoersSummary.CustomUtoolsUsers.Contains(username);

        if (uid == 0)
        {
            return SudoAccessMode.NoPassword;
        }

        SudoAccessMode result = SudoAccessMode.None;

        if (adminGroupName is not null &&
            (string.Equals(primaryGroupName, adminGroupName, StringComparison.Ordinal) ||
             secondaryGroups.Contains(adminGroupName, StringComparer.Ordinal)))
        {
            result = SudoAccessMode.RequirePassword;
        }

        if (sudoersSummary.UserModes.TryGetValue(username, out SudoAccessMode userRuleMode) &&
            userRuleMode > result)
        {
            result = userRuleMode;
        }

        if (primaryGroupName is not null &&
            sudoersSummary.GroupModes.TryGetValue(primaryGroupName, out SudoAccessMode primaryGroupMode) &&
            primaryGroupMode > result)
        {
            result = primaryGroupMode;
        }

        foreach (string secGroup in secondaryGroups)
        {
            if (sudoersSummary.GroupModes.TryGetValue(secGroup, out SudoAccessMode secGroupMode) &&
                secGroupMode > result)
            {
                result = secGroupMode;
            }
        }

        return result;
    }

    public async Task<Dictionary<string, List<ActiveLoginSessionDto>>> ReadActiveSessionsAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        var utcEnv = new Dictionary<string, string>(StringComparer.Ordinal) { ["TZ"] = "UTC" };

        Task<CommandResult> whoTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ResolveSystemBinary("who", "/usr/bin/who", "/bin/who"),
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = utcEnv
            },
            session,
            ct);

        Task<CommandResult> listSessionsTask = _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ResolveSystemBinary("loginctl", "/usr/bin/loginctl", "/bin/loginctl"),
                Arguments = ["list-sessions", "--no-legend", "--no-pager"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = utcEnv
            },
            session,
            ct);

        await Task.WhenAll(whoTask, listSessionsTask).ConfigureAwait(false);

        CommandResult whoRes = await whoTask.ConfigureAwait(false);
        CommandResult listRes = await listSessionsTask.ConfigureAwait(false);

        var whoMap = whoRes.IsSuccess
            ? LinuxUserParsers.ParseWho(whoRes.StdOut)
            : new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);

        var loginctlMap = new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);
        if (listRes.IsSuccess)
        {
            IReadOnlyList<string> sessionIds = LinuxUserParsers.ParseLoginctlSessionIds(listRes.StdOut);
            if (sessionIds.Count > 0)
            {
                var showArgs = new List<string>(sessionIds.Count + 12)
                {
                    "show-session",
                    "--property=Id",
                    "--property=Name",
                    "--property=TTY",
                    "--property=Service",
                    "--property=Type",
                    "--property=Class",
                    "--property=State",
                    "--property=Remote",
                    "--property=RemoteHost",
                    "--property=Timestamp",
                    "--"
                };
                showArgs.AddRange(sessionIds);

                CommandResult showRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = ResolveSystemBinary("loginctl", "/usr/bin/loginctl", "/bin/loginctl"),
                        Arguments = showArgs,
                        PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                        Environment = utcEnv
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (showRes.IsSuccess || !string.IsNullOrWhiteSpace(showRes.StdOut))
                {
                    loginctlMap = LinuxUserParsers.ParseLoginctlShowSessions(showRes.StdOut);
                }
            }
        }

        return LinuxUserParsers.MergeActiveSessions(loginctlMap, whoMap);
    }

    public async Task<(bool Supported, Dictionary<string, DateTimeOffset?> Map)> TryReadLastLoginBatchAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? lastlog2Bin = FindAvailableExistingBinary("/usr/bin/lastlog2", "/bin/lastlog2", "/usr/sbin/lastlog2");
        if (lastlog2Bin is not null)
        {
            CommandResult res = await _commandRunner.ExecuteAsync(
                new CommandRequest { Executable = lastlog2Bin, PrivilegeMode = CommandPrivilegeMode.CurrentProcess },
                session,
                ct).ConfigureAwait(false);
            if (res.IsSuccess)
            {
                return (true, LinuxUserParsers.ParseLastlog(res.StdOut));
            }
        }

        string? lastlogBin = FindAvailableExistingBinary("/usr/bin/lastlog", "/bin/lastlog", "/usr/sbin/lastlog");
        if (lastlogBin is not null)
        {
            CommandResult res = await _commandRunner.ExecuteAsync(
                new CommandRequest { Executable = lastlogBin, PrivilegeMode = CommandPrivilegeMode.CurrentProcess },
                session,
                ct).ConfigureAwait(false);
            if (res.IsSuccess)
            {
                return (true, LinuxUserParsers.ParseLastlog(res.StdOut));
            }
        }

        return (false, new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal));
    }

    public async Task<(bool Supported, DateTimeOffset? LastLoginAt)> TryReadLastLoginForUserAsync(
        string username,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? lastlog2Bin = FindAvailableExistingBinary("/usr/bin/lastlog2", "/bin/lastlog2", "/usr/sbin/lastlog2");
        if (lastlog2Bin is not null)
        {
            CommandResult res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = lastlog2Bin,
                    Arguments = ["-u", username],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess
                },
                session,
                ct).ConfigureAwait(false);
            if (res.IsSuccess)
            {
                var map = LinuxUserParsers.ParseLastlog(res.StdOut);
                return (true, map.TryGetValue(username, out DateTimeOffset? dt) ? dt : null);
            }
        }

        string? lastlogBin = FindAvailableExistingBinary("/usr/bin/lastlog", "/bin/lastlog", "/usr/sbin/lastlog");
        if (lastlogBin is not null)
        {
            CommandResult res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = lastlogBin,
                    Arguments = ["-u", username],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess
                },
                session,
                ct).ConfigureAwait(false);
            if (res.IsSuccess)
            {
                var map = LinuxUserParsers.ParseLastlog(res.StdOut);
                return (true, map.TryGetValue(username, out DateTimeOffset? dt) ? dt : null);
            }
        }

        string? wtmpdbBin = FindAvailableExistingBinary("/usr/bin/wtmpdb", "/usr/sbin/wtmpdb");
        if (wtmpdbBin is not null)
        {
            CommandResult res = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = wtmpdbBin,
                    Arguments = ["last", "-n", "1", username],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess
                },
                session,
                ct).ConfigureAwait(false);
            if (res.IsSuccess)
            {
                return (true, LinuxUserParsers.ParseWtmpdbSingleUser(res.StdOut));
            }
        }

        return (false, null);
    }

    private static bool TryParsePermissionsTriplet(string? octal, out int owner, out int group, out int other)
    {
        owner = 0;
        group = 0;
        other = 0;
        if (string.IsNullOrWhiteSpace(octal) || octal.Length < 3)
        {
            return false;
        }

        string last3 = octal[^3..];
        owner = last3[0] - '0';
        group = last3[1] - '0';
        other = last3[2] - '0';
        return owner is >= 0 and <= 7 && group is >= 0 and <= 7 && other is >= 0 and <= 7;
    }
}
