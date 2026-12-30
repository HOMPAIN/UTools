using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Firewall.Internal;

namespace UTools.Modules.Firewall;

/// <summary>
/// Implements UFW firewall management, listening port correlation, app profile management, and log parsing on Linux.
/// </summary>
public sealed partial class LinuxFirewallManagementService : IFirewallManagementService
{
    private const string DefaultUfwPath = "/etc/default/ufw";
    private const string UfwConfPath = "/etc/ufw/ufw.conf";
    private const string EtcUserRulesPath = "/etc/ufw/user.rules";
    private const string EtcUser6RulesPath = "/etc/ufw/user6.rules";
    private const string LibUserRulesPath = "/lib/ufw/user.rules";
    private const string LibUser6RulesPath = "/lib/ufw/user6.rules";
    private const string AppsDir = "/etc/ufw/applications.d";
    private const string UfwLogPath = "/var/log/ufw.log";

    private static readonly TimeSpan PackageProbeTtl = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ServiceProbeTtl = TimeSpan.FromSeconds(15);

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly SemaphoreSlim _mutationLock = new(1, 1);
    private readonly Lock _cacheLock = new();

    private (bool IsInstalled, string? Version, bool BinaryPresent, DateTimeOffset CachedAt)? _packageCache;
    private (bool Enabled, DateTimeOffset CachedAt)? _bootCache;

    [GeneratedRegex(@"^\s*([a-zA-Z0-9.+_-]+)\s+([^\s]+)\s*$", RegexOptions.Compiled)]
    private static partial Regex DpkgQueryLineRegex();

    public LinuxFirewallManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public async Task<ModuleResult<FirewallWorkspaceSnapshot>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<FirewallWorkspaceSnapshot>.Fail(
                ModuleErrorCode.CommandFailed,
                "Управление фаерволом UFW поддерживается только на ОС Linux.");
        }

        return await BuildWorkspaceSnapshotCoreAsync(session, includeRulesAndPortsWhenNoSudo: true, ct).ConfigureAwait(false);
    }

    public async Task<ModuleResult<FirewallStatusInfo>> GetStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<FirewallStatusInfo>.Fail(
                ModuleErrorCode.CommandFailed,
                "Управление фаерволом UFW поддерживается только на ОС Linux.");
        }

        ModuleResult<FirewallWorkspaceSnapshot> snapRes = await BuildWorkspaceSnapshotCoreAsync(
            session,
            includeRulesAndPortsWhenNoSudo: false,
            ct).ConfigureAwait(false);

        return snapRes.Succeeded && snapRes.Value is not null
            ? ModuleResult<FirewallStatusInfo>.Ok(snapRes.Value.Status)
            : ModuleResult<FirewallStatusInfo>.Fail(snapRes.ErrorCode, snapRes.ErrorMessage ?? "Не удалось получить статус UFW.");
    }

    public async Task<ModuleResult<IReadOnlyList<FirewallRuleInfo>>> GetRulesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<IReadOnlyList<FirewallRuleInfo>>.Fail(
                ModuleErrorCode.CommandFailed,
                "Управление фаерволом UFW поддерживается только на ОС Linux.");
        }

        (bool isInstalled, _) = await ProbeUfwPackageAsync(session, ct).ConfigureAwait(false);
        if (!isInstalled)
        {
            return ModuleResult<IReadOnlyList<FirewallRuleInfo>>.Fail(
                ModuleErrorCode.NotFound,
                "Пакет ufw не установлен в системе.");
        }

        if (!FirewallSystemHelpers.CanAttemptSudoForRead(session))
        {
            return ModuleResult<IReadOnlyList<FirewallRuleInfo>>.Fail(
                ModuleErrorCode.PermissionDenied,
                "Для просмотра правил UFW требуются права sudo.");
        }

        string? defaultUfwText = await FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, DefaultUfwPath, session, ct).ConfigureAwait(false);
        ParsedDefaultUfwConfig parsedDefault = UfwConfigCodec.ParseDefaultUfw(defaultUfwText);

        Task<CommandResult> verboseTask = FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner, FirewallSystemHelpers.UfwExecutable, ["status", "verbose"], session, ct);
        Task<(string, string?, string, string?)> rulesTask = ReadUserRulesFilesAsync(session, ct);
        Task<IReadOnlyList<ParsedRawSocket>> socketsTask = ReadSocketsInternalAsync(session, ct);
        Task<IReadOnlyList<FirewallAppProfileInfo>> appsTask = ReadAppProfilesRawAsync(session, ct);

        await Task.WhenAll(verboseTask, rulesTask, socketsTask, appsTask).ConfigureAwait(false);

        CommandResult verboseRes = await verboseTask.ConfigureAwait(false);
        if (!verboseRes.IsSuccess)
        {
            return ModuleResult<IReadOnlyList<FirewallRuleInfo>>.FromCommandResult(verboseRes, "Не удалось получить правила UFW.");
        }

        ParsedUfwVerboseStatus parsedVerbose = UfwOutputParser.ParseVerboseStatus(verboseRes.StdOut, parsedDefault);
        (_, string? ipv4Content, _, string? ipv6Content) = await rulesTask.ConfigureAwait(false);
        IReadOnlyList<FirewallRuleInfo> rules = await ResolveRulesFromFilesOrCliAsync(
            parsedVerbose.ActiveState, ipv4Content, ipv6Content, parsedDefault.Ipv6Enabled, session, ct).ConfigureAwait(false);

        IReadOnlyList<ParsedRawSocket> sockets = await socketsTask.ConfigureAwait(false);
        IReadOnlyList<FirewallAppProfileInfo> apps = await appsTask.ConfigureAwait(false);

        FirewallSessionProtectionInfo protection = SsSocketParser.ComputeSessionProtection(
            sockets,
            rules,
            parsedVerbose.DefaultIncoming,
            apps,
            Environment.ProcessId);

        return ModuleResult<IReadOnlyList<FirewallRuleInfo>>.Ok(
            SsSocketParser.AnnotateCriticalRules(rules, protection, apps));
    }

    public async Task<ModuleResult> AddRuleAsync(
        FirewallRuleCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await AddRuleCoreAsync(request, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> DeleteRulesByIndicesAsync(
        IReadOnlyList<int> indices,
        bool allowCriticalDeletion,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(indices);
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await DeleteRulesByIndicesCoreAsync(indices, allowCriticalDeletion, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> ReplaceRulesAsync(
        IReadOnlyList<int> existingIndices,
        FirewallRuleCreateRequest newRule,
        bool allowCriticalModification,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(existingIndices);
        ArgumentNullException.ThrowIfNull(newRule);
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await ReplaceRulesCoreAsync(existingIndices, newRule, allowCriticalModification, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> MoveRuleAsync(
        int ruleIndex,
        bool moveUp,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await MoveRuleCoreAsync(ruleIndex, moveUp, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> EnsureSessionCriticalRulesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await EnsureSessionCriticalRulesCoreAsync(session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetEnabledAsync(
        bool enabled,
        bool autoAllowCriticalPorts,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            if (enabled)
            {
                ModuleResult<FirewallStatusInfo> statusRes = await GetStatusAsync(session, ct).ConfigureAwait(false);
                if (!statusRes.Succeeded || statusRes.Value is null)
                {
                    return ModuleResult.Fail(statusRes.ErrorCode, statusRes.ErrorMessage ?? "Не удалось получить статус UFW.");
                }

                if (!statusRes.Value.SessionProtection.IsSafeToEnable)
                {
                    if (!autoAllowCriticalPorts)
                    {
                        string portsList = string.Join(", ", statusRes.Value.SessionProtection.MissingCriticalPorts);
                        return ModuleResult.Fail(
                            ModuleErrorCode.SelfLockoutPrevented,
                            $"Включение UFW заблокирует порты текущего подключения ({portsList}). Разрешите их автоматически или добавьте правила вручную.");
                    }

                    ModuleResult ensureRes = await EnsureSessionCriticalRulesCoreAsync(session, ct).ConfigureAwait(false);
                    if (!ensureRes.Succeeded)
                    {
                        return ensureRes;
                    }
                }
            }

            string[] cmdArgs = enabled ? ["--force", "enable"] : ["disable"];
            CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                cmdArgs,
                session,
                ct,
                TimeSpan.FromSeconds(30)).ConfigureAwait(false);

            return ModuleResult.FromCommandResult(
                cmdRes,
                enabled ? "Не удалось включить фаервол UFW." : "Не удалось выключить фаервол UFW.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> ReloadAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await ReloadCoreAsync(session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> ResetAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["--force", "reset"],
                session,
                ct,
                TimeSpan.FromSeconds(30)).ConfigureAwait(false);

            return ModuleResult.FromCommandResult(cmdRes, "Не удалось выполнить сброс настроек UFW.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetDefaultPoliciesAsync(
        FirewallDefaultPolicy incoming,
        FirewallDefaultPolicy outgoing,
        FirewallDefaultPolicy? routed,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (incoming == FirewallDefaultPolicy.Disabled || outgoing == FirewallDefaultPolicy.Disabled)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Политика 'Disabled' поддерживается только для маршрутизируемого трафика (routed).");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            CommandResult inRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["default", PolicyToCliArg(incoming), "incoming"],
                session,
                ct).ConfigureAwait(false);

            if (!inRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(inRes, "Не удалось изменить политику по умолчанию для входящих соединений.");
            }

            CommandResult outRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["default", PolicyToCliArg(outgoing), "outgoing"],
                session,
                ct).ConfigureAwait(false);

            if (!outRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(outRes, "Не удалось изменить политику по умолчанию для исходящих соединений.");
            }

            if (routed.HasValue)
            {
                CommandResult routedRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    FirewallSystemHelpers.UfwExecutable,
                    ["default", PolicyToCliArg(routed.Value), "routed"],
                    session,
                    ct).ConfigureAwait(false);

                if (!routedRes.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(routedRes, "Не удалось изменить политику по умолчанию для маршрутизации.");
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetIpv6EnabledAsync(
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            string? existing = await FirewallSystemHelpers.ReadPublicTextFastAsync(
                _fileAccessor, DefaultUfwPath, session, ct).ConfigureAwait(false);
            if (existing is null)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Файл '{DefaultUfwPath}' не найден.");
            }

            string updated = UfwConfigCodec.UpdateDefaultUfwIpv6(existing, enabled);
            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(
                    TargetPath: DefaultUfwPath,
                    Content: updated,
                    OctalPermissions: "0644",
                    PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);

            if (!writeRes.Success)
            {
                return ModuleResult.FromFileWriteResult(writeRes, $"Не удалось обновить '{DefaultUfwPath}'.");
            }

            ModuleResult<FirewallStatusInfo> statusRes = await GetStatusAsync(session, ct).ConfigureAwait(false);
            if (statusRes.Succeeded && statusRes.Value is { State: FirewallActiveState.Active })
            {
                return await ReloadCoreAsync(session, ct).ConfigureAwait(false);
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetServiceBootEnabledAsync(
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            string action = enabled ? "enable" : "disable";
            CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.SystemctlExecutable,
                [action, "ufw"],
                session,
                ct).ConfigureAwait(false);

            if (cmdRes.IsSuccess)
            {
                lock (_cacheLock)
                {
                    _bootCache = null;
                }
            }

            return ModuleResult.FromCommandResult(
                cmdRes,
                enabled ? "Не удалось включить автозапуск службы ufw." : "Не удалось отключить автозапуск службы ufw.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetLoggingLevelAsync(
        FirewallLoggingLevel level,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            string levelArg = level switch
            {
                FirewallLoggingLevel.Off => "off",
                FirewallLoggingLevel.Low => "low",
                FirewallLoggingLevel.Medium => "medium",
                FirewallLoggingLevel.High => "high",
                FirewallLoggingLevel.Full => "full",
                _ => "low"
            };

            CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["logging", levelArg],
                session,
                ct).ConfigureAwait(false);

            return ModuleResult.FromCommandResult(cmdRes, "Не удалось изменить уровень журналирования UFW.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult<IReadOnlyList<FirewallListeningPortInfo>>> GetListeningPortsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<IReadOnlyList<FirewallListeningPortInfo>>.Fail(
                ModuleErrorCode.CommandFailed,
                "Инспекция слушающих портов поддерживается только на ОС Linux.");
        }

        ModuleResult<FirewallWorkspaceSnapshot> snapRes = await BuildWorkspaceSnapshotCoreAsync(
            session,
            includeRulesAndPortsWhenNoSudo: true,
            ct).ConfigureAwait(false);

        return snapRes.Succeeded && snapRes.Value is not null
            ? ModuleResult<IReadOnlyList<FirewallListeningPortInfo>>.Ok(snapRes.Value.ListeningPorts)
            : ModuleResult<IReadOnlyList<FirewallListeningPortInfo>>.Fail(snapRes.ErrorCode, snapRes.ErrorMessage ?? "Не удалось получить список открытых портов.");
    }

    public async Task<ModuleResult<IReadOnlyList<FirewallAppProfileInfo>>> GetAppProfilesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<IReadOnlyList<FirewallAppProfileInfo>>.Fail(
                ModuleErrorCode.CommandFailed,
                "Чтение профилей приложений UFW поддерживается только на ОС Linux.");
        }

        ModuleResult<FirewallWorkspaceSnapshot> snapRes = await BuildWorkspaceSnapshotCoreAsync(
            session,
            includeRulesAndPortsWhenNoSudo: true,
            ct).ConfigureAwait(false);

        return snapRes.Succeeded && snapRes.Value is not null
            ? ModuleResult<IReadOnlyList<FirewallAppProfileInfo>>.Ok(snapRes.Value.AppProfiles)
            : ModuleResult<IReadOnlyList<FirewallAppProfileInfo>>.Fail(snapRes.ErrorCode, snapRes.ErrorMessage ?? "Не удалось прочитать профили приложений UFW.");
    }

    public async Task<ModuleResult> SetAppProfileAccessAsync(
        string profileName,
        FirewallRuleAction? action,
        string? comment,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!FirewallValidators.ValidateAppProfileName(profileName, out string? nameError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, nameError!);
        }

        if (!FirewallValidators.ValidateOptionalComment(comment, out string? commentError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, commentError!);
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
            if (!preflight.Succeeded)
            {
                return preflight;
            }

            string trimmedName = profileName.Trim();
            ModuleResult<IReadOnlyList<FirewallRuleInfo>> rulesRes = await GetRulesAsync(session, ct).ConfigureAwait(false);
            if (!rulesRes.Succeeded || rulesRes.Value is null)
            {
                return ModuleResult.Fail(rulesRes.ErrorCode, rulesRes.ErrorMessage ?? "Не удалось получить правила UFW.");
            }

            List<int> existingIndices = rulesRes.Value
                .Where(r => r.IsAppProfile &&
                            string.Equals(r.PortOrApp, trimmedName, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.Index)
                .ToList();

            if (existingIndices.Count > 0)
            {
                ModuleResult delRes = await DeleteRulesByIndicesCoreAsync(
                    existingIndices,
                    allowCriticalDeletion: action is FirewallRuleAction.Allow or FirewallRuleAction.Limit,
                    session,
                    ct).ConfigureAwait(false);
                if (!delRes.Succeeded)
                {
                    return delRes;
                }
            }

            if (action is null)
            {
                return ModuleResult.Ok();
            }

            var createReq = new FirewallRuleCreateRequest(
                Action: action.Value,
                Direction: FirewallDirection.Incoming,
                PortOrApp: trimmedName,
                IsAppProfile: true,
                Protocol: FirewallProtocol.Any,
                Comment: string.IsNullOrWhiteSpace(comment) ? $"Приложение {trimmedName}" : comment.Trim());

            return await AddRuleCoreAsync(createReq, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult<FirewallLogReportInfo>> GetLogsAsync(
        int maxEntries,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<FirewallLogReportInfo>.Fail(
                ModuleErrorCode.CommandFailed,
                "Чтение журнала UFW поддерживается только на ОС Linux.");
        }

        int clampedMax = Math.Clamp(maxEntries, 10, 1000);
        FirewallLoggingLevel currentLevel = FirewallLoggingLevel.Low;

        string? ufwConf = await FirewallSystemHelpers.ReadPublicTextFastAsync(
            _fileAccessor, UfwConfPath, session, ct).ConfigureAwait(false);
        if (ufwConf is not null)
        {
            currentLevel = UfwConfigCodec.ParseUfwConf(ufwConf).LoggingLevel;
        }

        if (FirewallSystemHelpers.CanAttemptSudoForRead(session))
        {
            CommandResult verboseRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["status", "verbose"],
                session,
                ct).ConfigureAwait(false);
            if (verboseRes.IsSuccess)
            {
                currentLevel = UfwOutputParser.ParseVerboseStatus(verboseRes.StdOut).LoggingLevel;
            }
        }

        string logSource = "journalctl -k";
        string? rawLogText = null;

        bool canReadUfwLog = FirewallSystemHelpers.CanAttemptSudoForRead(session);
        string? fileLogText = await FirewallSystemHelpers.ReadTextBestEffortAsync(
            _fileAccessor, UfwLogPath, session, trySudoIfDenied: canReadUfwLog, ct).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(fileLogText) && fileLogText.Contains("[UFW ", StringComparison.Ordinal))
        {
            rawLogText = fileLogText;
            logSource = UfwLogPath;
        }
        else
        {
            string[] journalArgs = ["-k", "-n", "500", "--no-pager", "-o", "short-iso"];
            CommandResult journalRes = canReadUfwLog
                ? await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                    _commandRunner, FirewallSystemHelpers.JournalctlExecutable, journalArgs, session, ct).ConfigureAwait(false)
                : await FirewallSystemHelpers.RunReadCommandAsync(
                    _commandRunner, FirewallSystemHelpers.JournalctlExecutable, journalArgs, session, ct).ConfigureAwait(false);

            if (journalRes.IsSuccess && !string.IsNullOrWhiteSpace(journalRes.StdOut))
            {
                rawLogText = journalRes.StdOut;
                logSource = "journalctl -k";
            }
            else if (!canReadUfwLog && journalRes.FailureKind == CommandFailureKind.PermissionDenied)
            {
                return ModuleResult<FirewallLogReportInfo>.Fail(
                    ModuleErrorCode.PermissionDenied,
                    "Для чтения журнала ядра и /var/log/ufw.log требуются права sudo.");
            }
        }

        FirewallLogReportInfo report = UfwLogParser.ParseLogs(rawLogText, currentLevel, logSource, clampedMax);
        return ModuleResult<FirewallLogReportInfo>.Ok(report);
    }

    public async Task<ModuleResult> BlockIpAddressAsync(
        string ipOrCidr,
        string? comment,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult ipValidation = FirewallValidators.ValidateBlockIpAddress(ipOrCidr, out string normalized, out bool isIpv6);
        if (!ipValidation.Succeeded)
        {
            return ipValidation;
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var req = new FirewallRuleCreateRequest(
                Action: FirewallRuleAction.Deny,
                Direction: FirewallDirection.Incoming,
                PortOrApp: null,
                IsAppProfile: false,
                Protocol: FirewallProtocol.Any,
                SourceAddress: normalized,
                Comment: string.IsNullOrWhiteSpace(comment) ? $"Заблокирован {normalized}" : comment.Trim(),
                InsertPosition: 1,
                AddressFamily: isIpv6 ? FirewallAddressFamily.Ipv6Only : FirewallAddressFamily.Ipv4Only);

            return await AddRuleCoreAsync(req, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ---------- Core Snapshot & Mutation Implementations (called under _mutationLock when mutating) ----------

    private async Task<ModuleResult<FirewallWorkspaceSnapshot>> BuildWorkspaceSnapshotCoreAsync(
        UserExecutionSession session,
        bool includeRulesAndPortsWhenNoSudo,
        CancellationToken ct)
    {
        Task<(bool IsInstalled, string? Version)> pkgTask = ProbeUfwPackageAsync(session, ct);
        Task<string?> defaultUfwTask = FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, DefaultUfwPath, session, ct);
        Task<string?> ufwConfTask = FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, UfwConfPath, session, ct);
        Task<bool> bootTask = ProbeServiceEnabledAsync(session, ct);
        Task<IReadOnlyList<FirewallAppProfileInfo>> appsTask = ReadAppProfilesRawAsync(session, ct);
        Task<IReadOnlyList<ParsedRawSocket>> socketsTask = ReadSocketsInternalAsync(session, ct);

        await Task.WhenAll(pkgTask, defaultUfwTask, ufwConfTask, bootTask, appsTask, socketsTask).ConfigureAwait(false);

        (bool isInstalled, string? packageVersion) = await pkgTask.ConfigureAwait(false);
        ParsedDefaultUfwConfig parsedDefault = UfwConfigCodec.ParseDefaultUfw(await defaultUfwTask.ConfigureAwait(false));
        ParsedUfwConf parsedConf = UfwConfigCodec.ParseUfwConf(await ufwConfTask.ConfigureAwait(false));
        bool isBootEnabled = await bootTask.ConfigureAwait(false);
        IReadOnlyList<FirewallAppProfileInfo> rawApps = await appsTask.ConfigureAwait(false);
        IReadOnlyList<ParsedRawSocket> rawSockets = await socketsTask.ConfigureAwait(false);

        if (!isInstalled)
        {
            FirewallSessionProtectionInfo emptyProtection = SsSocketParser.ComputeSessionProtection(
                rawSockets, [], parsedDefault.DefaultIncoming, rawApps, Environment.ProcessId);

            var status = new FirewallStatusInfo(
                IsInstalled: false,
                PackageVersion: null,
                State: FirewallActiveState.NotInstalled,
                IsServiceEnabledOnBoot: false,
                CanInspectRules: false,
                CanManage: false,
                DefaultIncoming: parsedDefault.DefaultIncoming,
                DefaultOutgoing: parsedDefault.DefaultOutgoing,
                DefaultRouted: parsedDefault.DefaultRouted,
                LoggingLevel: parsedConf.LoggingLevel,
                Ipv6Enabled: parsedDefault.Ipv6Enabled,
                TotalRuleCount: 0,
                SessionProtection: emptyProtection,
                DiagnosticNote: "Пакет ufw не установлен в системе. Установите его через раздел «Пакеты».");

            IReadOnlyList<FirewallListeningPortInfo> ports = includeRulesAndPortsWhenNoSudo
                ? SsSocketParser.CorrelateListeningPorts(rawSockets, status.State, false, status.DefaultIncoming, [], rawApps, emptyProtection)
                : [];

            return ModuleResult<FirewallWorkspaceSnapshot>.Ok(new FirewallWorkspaceSnapshot(status, [], ports, rawApps));
        }

        bool canSudoRead = FirewallSystemHelpers.CanAttemptSudoForRead(session);
        bool canManage = FirewallSystemHelpers.CanAttemptSudoForMutation(session);

        if (!canSudoRead)
        {
            FirewallActiveState inferredState = parsedConf.EnabledInConf
                ? FirewallActiveState.Active
                : FirewallActiveState.Inactive;

            FirewallSessionProtectionInfo limitedProtection = SsSocketParser.ComputeSessionProtection(
                rawSockets, [], parsedDefault.DefaultIncoming, rawApps, Environment.ProcessId);

            var status = new FirewallStatusInfo(
                IsInstalled: true,
                PackageVersion: packageVersion,
                State: inferredState,
                IsServiceEnabledOnBoot: isBootEnabled,
                CanInspectRules: false,
                CanManage: false,
                DefaultIncoming: parsedDefault.DefaultIncoming,
                DefaultOutgoing: parsedDefault.DefaultOutgoing,
                DefaultRouted: parsedDefault.DefaultRouted,
                LoggingLevel: parsedConf.LoggingLevel,
                Ipv6Enabled: parsedDefault.Ipv6Enabled,
                TotalRuleCount: 0,
                SessionProtection: limitedProtection,
                DiagnosticNote: "Просмотр правил и изменение настроек UFW требуют прав sudo.");

            IReadOnlyList<FirewallListeningPortInfo> ports = includeRulesAndPortsWhenNoSudo
                ? SsSocketParser.CorrelateListeningPorts(rawSockets, inferredState, false, parsedDefault.DefaultIncoming, [], rawApps, limitedProtection)
                : [];

            return ModuleResult<FirewallWorkspaceSnapshot>.Ok(new FirewallWorkspaceSnapshot(status, [], ports, rawApps));
        }

        // Run ufw status verbose and user.rules/user6.rules batch read in parallel.
        Task<CommandResult> verboseTask = FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner, FirewallSystemHelpers.UfwExecutable, ["status", "verbose"], session, ct);
        Task<(string, string?, string, string?)> rulesFilesTask = ReadUserRulesFilesAsync(session, ct);

        await Task.WhenAll(verboseTask, rulesFilesTask).ConfigureAwait(false);

        CommandResult verboseRes = await verboseTask.ConfigureAwait(false);
        if (!verboseRes.IsSuccess)
        {
            if (verboseRes.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied)
            {
                FirewallActiveState inferredState = parsedConf.EnabledInConf
                    ? FirewallActiveState.Active
                    : FirewallActiveState.Inactive;

                FirewallSessionProtectionInfo noAccessProtection = SsSocketParser.ComputeSessionProtection(
                    rawSockets, [], parsedDefault.DefaultIncoming, rawApps, Environment.ProcessId);

                var status = new FirewallStatusInfo(
                    IsInstalled: true,
                    PackageVersion: packageVersion,
                    State: inferredState,
                    IsServiceEnabledOnBoot: isBootEnabled,
                    CanInspectRules: false,
                    CanManage: false,
                    DefaultIncoming: parsedDefault.DefaultIncoming,
                    DefaultOutgoing: parsedDefault.DefaultOutgoing,
                    DefaultRouted: parsedDefault.DefaultRouted,
                    LoggingLevel: parsedConf.LoggingLevel,
                    Ipv6Enabled: parsedDefault.Ipv6Enabled,
                    TotalRuleCount: 0,
                    SessionProtection: noAccessProtection,
                    DiagnosticNote: "Недостаточно прав sudo для чтения состояния UFW.");

                IReadOnlyList<FirewallListeningPortInfo> ports = includeRulesAndPortsWhenNoSudo
                    ? SsSocketParser.CorrelateListeningPorts(rawSockets, inferredState, false, parsedDefault.DefaultIncoming, [], rawApps, noAccessProtection)
                    : [];

                return ModuleResult<FirewallWorkspaceSnapshot>.Ok(new FirewallWorkspaceSnapshot(status, [], ports, rawApps));
            }

            return ModuleResult<FirewallWorkspaceSnapshot>.FromCommandResult(verboseRes, "Не удалось получить статус UFW.");
        }

        ParsedUfwVerboseStatus parsedVerbose = UfwOutputParser.ParseVerboseStatus(verboseRes.StdOut, parsedDefault, parsedConf);
        (_, string? ipv4Content, _, string? ipv6Content) = await rulesFilesTask.ConfigureAwait(false);

        IReadOnlyList<FirewallRuleInfo> rawRules = await ResolveRulesFromFilesOrCliAsync(
            parsedVerbose.ActiveState, ipv4Content, ipv6Content, parsedDefault.Ipv6Enabled, session, ct).ConfigureAwait(false);

        FirewallSessionProtectionInfo protection = SsSocketParser.ComputeSessionProtection(
            rawSockets, rawRules, parsedVerbose.DefaultIncoming, rawApps, Environment.ProcessId);

        IReadOnlyList<FirewallRuleInfo> annotatedRules = SsSocketParser.AnnotateCriticalRules(rawRules, protection, rawApps);
        IReadOnlyList<FirewallListeningPortInfo> correlatedPorts = SsSocketParser.CorrelateListeningPorts(
            rawSockets, parsedVerbose.ActiveState, canInspectRules: true, parsedVerbose.DefaultIncoming, annotatedRules, rawApps, protection);
        IReadOnlyList<FirewallAppProfileInfo> correlatedApps = CorrelateAppsWithRules(rawApps, annotatedRules);

        var finalStatus = new FirewallStatusInfo(
            IsInstalled: true,
            PackageVersion: packageVersion,
            State: parsedVerbose.ActiveState,
            IsServiceEnabledOnBoot: isBootEnabled,
            CanInspectRules: true,
            CanManage: canManage,
            DefaultIncoming: parsedVerbose.DefaultIncoming,
            DefaultOutgoing: parsedVerbose.DefaultOutgoing,
            DefaultRouted: parsedVerbose.DefaultRouted,
            LoggingLevel: parsedVerbose.LoggingLevel,
            Ipv6Enabled: parsedDefault.Ipv6Enabled,
            TotalRuleCount: annotatedRules.Count,
            SessionProtection: protection,
            DiagnosticNote: null);

        return ModuleResult<FirewallWorkspaceSnapshot>.Ok(
            new FirewallWorkspaceSnapshot(finalStatus, annotatedRules, correlatedPorts, correlatedApps));
    }

    private async Task<ModuleResult> AddRuleCoreAsync(
        FirewallRuleCreateRequest request,
        UserExecutionSession session,
        CancellationToken ct)
    {
        ModuleResult validation = FirewallValidators.ValidateCreateRequest(request);
        if (!validation.Succeeded)
        {
            return validation;
        }

        ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
        if (!preflight.Succeeded)
        {
            return preflight;
        }

        bool explicitV6 = FirewallValidators.IsIpv6AddressOrCidr(request.SourceAddress) ||
                          FirewallValidators.IsIpv6AddressOrCidr(request.DestinationAddress);
        bool explicitV4 = FirewallValidators.IsIpv4AddressOrCidr(request.SourceAddress) ||
                          FirewallValidators.IsIpv4AddressOrCidr(request.DestinationAddress);

        FirewallAddressFamily effectiveFamily = request.AddressFamily != FirewallAddressFamily.Any
            ? request.AddressFamily
            : explicitV6
                ? FirewallAddressFamily.Ipv6Only
                : explicitV4
                    ? FirewallAddressFamily.Ipv4Only
                    : FirewallAddressFamily.Any;

        string? defaultUfwText = await FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, DefaultUfwPath, session, ct).ConfigureAwait(false);
        ParsedDefaultUfwConfig parsedDefault = UfwConfigCodec.ParseDefaultUfw(defaultUfwText);

        if (effectiveFamily == FirewallAddressFamily.Ipv6Only && !parsedDefault.Ipv6Enabled)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Фильтрация IPv6 отключена в настройках UFW. Включите поддержку IPv6 на вкладке «Настройки».");
        }

        // UFW CLI does not accept port ranges (e.g. 200:300) or multi-port lists (e.g. 80,443)
        // without an explicit tcp/udp protocol, so Protocol=Any is expanded into separate TCP and UDP rules.
        if (!request.IsAppProfile &&
            request.Protocol == FirewallProtocol.Any &&
            FirewallValidators.IsMultiPortOrRange(request.PortOrApp))
        {
            (string ipv4Path, string? ipv4Backup, string ipv6Path, string? ipv6Backup) =
                await ReadUserRulesFilesAsync(session, ct).ConfigureAwait(false);

            ModuleResult tcpRes = await AddRuleCoreAsync(
                request with { Protocol = FirewallProtocol.Tcp },
                session,
                ct).ConfigureAwait(false);
            if (!tcpRes.Succeeded)
            {
                return tcpRes;
            }

            int? udpInsertPosition = request.InsertPosition is int pos
                ? (pos < 10000 ? pos + 1 : null)
                : null;

            ModuleResult udpRes = await AddRuleCoreAsync(
                request with
                {
                    Protocol = FirewallProtocol.Udp,
                    InsertPosition = udpInsertPosition
                },
                session,
                ct).ConfigureAwait(false);
            if (!udpRes.Succeeded)
            {
                await RestoreUserRulesBackupAsync(ipv4Path, ipv4Backup, ipv6Path, ipv6Backup, session, ct).ConfigureAwait(false);
                return udpRes;
            }

            return ModuleResult.Ok();
        }

        var args = new List<string>();
        if (request.InsertPosition is int requestedPos)
        {
            (_, string? ipv4Content, _, string? ipv6Content) = await ReadUserRulesFilesAsync(session, ct).ConfigureAwait(false);
            IReadOnlyList<FirewallRuleInfo> existing = UfwUserRulesCodec.ParseUserRulesFiles(
                ipv4Content, ipv6Content, parsedDefault.Ipv6Enabled);

            if (existing.Count > 0)
            {
                int ipv4Count = existing.Count(r => !r.IsIpv6);
                int ipv6Count = existing.Count(r => r.IsIpv6);

                if (effectiveFamily == FirewallAddressFamily.Ipv6Only)
                {
                    if (ipv6Count > 0 && requestedPos <= ipv6Count)
                    {
                        args.Add("insert");
                        args.Add((ipv4Count + requestedPos).ToString(CultureInfo.InvariantCulture));
                    }
                }
                else if (effectiveFamily == FirewallAddressFamily.Ipv4Only)
                {
                    if (ipv4Count > 0 && requestedPos <= ipv4Count)
                    {
                        args.Add("insert");
                        args.Add(requestedPos.ToString(CultureInfo.InvariantCulture));
                    }
                }
                else if (!parsedDefault.Ipv6Enabled)
                {
                    if (ipv4Count > 0 && requestedPos <= ipv4Count)
                    {
                        args.Add("insert");
                        args.Add(requestedPos.ToString(CultureInfo.InvariantCulture));
                    }
                }
                else
                {
                    int minFamily = Math.Min(ipv4Count, ipv6Count);
                    int maxFamily = Math.Max(ipv4Count, ipv6Count);
                    if (minFamily > 0 && requestedPos <= minFamily)
                    {
                        args.Add("insert");
                        args.Add(requestedPos.ToString(CultureInfo.InvariantCulture));
                    }
                    else if (maxFamily > 0 && requestedPos <= maxFamily)
                    {
                        ModuleResult v4Res = await AddRuleCoreAsync(
                            request with { AddressFamily = FirewallAddressFamily.Ipv4Only },
                            session,
                            ct).ConfigureAwait(false);
                        if (!v4Res.Succeeded)
                        {
                            return v4Res;
                        }

                        return await AddRuleCoreAsync(
                            request with { AddressFamily = FirewallAddressFamily.Ipv6Only },
                            session,
                            ct).ConfigureAwait(false);
                    }
                }
            }
        }

        args.Add(request.Action switch
        {
            FirewallRuleAction.Allow => "allow",
            FirewallRuleAction.Deny => "deny",
            FirewallRuleAction.Reject => "reject",
            FirewallRuleAction.Limit => "limit",
            _ => "allow"
        });

        args.Add(request.Direction == FirewallDirection.Outgoing ? "out" : "in");

        if (!string.IsNullOrWhiteSpace(request.InterfaceName))
        {
            args.Add("on");
            args.Add(request.InterfaceName.Trim());
        }

        if (request.Protocol == FirewallProtocol.Tcp)
        {
            args.Add("proto");
            args.Add("tcp");
        }
        else if (request.Protocol == FirewallProtocol.Udp)
        {
            args.Add("proto");
            args.Add("udp");
        }

        string src = NormalizeAddressArg(request.SourceAddress, effectiveFamily);
        string dst = NormalizeAddressArg(request.DestinationAddress, effectiveFamily);

        args.Add("from");
        args.Add(src);
        args.Add("to");
        args.Add(dst);

        if (request.IsAppProfile)
        {
            args.Add("app");
            args.Add(request.PortOrApp!.Trim());
        }
        else if (!string.IsNullOrWhiteSpace(request.PortOrApp))
        {
            args.Add("port");
            args.Add(request.PortOrApp.Trim());
        }

        if (!string.IsNullOrWhiteSpace(request.Comment))
        {
            args.Add("comment");
            args.Add(request.Comment.Trim());
        }

        CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            FirewallSystemHelpers.UfwExecutable,
            args,
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(cmdRes, "Не удалось добавить правило UFW.");
    }

    private async Task<ModuleResult> DeleteRulesByIndicesCoreAsync(
        IReadOnlyList<int> indices,
        bool allowCriticalDeletion,
        UserExecutionSession session,
        CancellationToken ct)
    {
        List<int> sortedDesc = indices
            .Where(i => i > 0)
            .Distinct()
            .OrderByDescending(i => i)
            .ToList();

        if (sortedDesc.Count == 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Укажите хотя бы один корректный номер правила для удаления.");
        }

        ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
        if (!preflight.Succeeded)
        {
            return preflight;
        }

        if (!allowCriticalDeletion)
        {
            ModuleResult<FirewallWorkspaceSnapshot> snapRes = await BuildWorkspaceSnapshotCoreAsync(
                session, includeRulesAndPortsWhenNoSudo: false, ct).ConfigureAwait(false);

            if (snapRes.Succeeded && snapRes.Value is { Status.State: FirewallActiveState.Active } snap)
            {
                var criticalHits = snap.Rules
                    .Where(r => sortedDesc.Contains(r.Index) && r.IsSessionCritical)
                    .ToList();
                if (criticalHits.Count > 0)
                {
                    string labels = string.Join(", ", criticalHits.Select(c => $"#{c.Index} ({c.SessionCriticalLabel})"));
                    return ModuleResult.Fail(
                        ModuleErrorCode.SelfLockoutPrevented,
                        $"Удаление правила {labels} при активном фаерволе может заблокировать текущий доступ к серверу. Подтвердите удаление с безопасным автооткатом.");
                }
            }
        }

        // Delete in strictly descending order so removing higher-numbered rules never shifts lower indices.
        foreach (int index in sortedDesc)
        {
            CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["--force", "delete", index.ToString(CultureInfo.InvariantCulture)],
                session,
                ct).ConfigureAwait(false);

            if (!cmdRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(cmdRes, $"Не удалось удалить правило #{index}.");
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> ReplaceRulesCoreAsync(
        IReadOnlyList<int> existingIndices,
        FirewallRuleCreateRequest newRule,
        bool allowCriticalModification,
        UserExecutionSession session,
        CancellationToken ct)
    {
        ModuleResult validation = FirewallValidators.ValidateCreateRequest(newRule);
        if (!validation.Succeeded)
        {
            return validation;
        }

        List<int> sortedDesc = existingIndices
            .Where(i => i > 0)
            .Distinct()
            .OrderByDescending(i => i)
            .ToList();

        if (sortedDesc.Count == 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Укажите хотя бы один корректный номер правила для редактирования.");
        }

        ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
        if (!preflight.Succeeded)
        {
            return preflight;
        }

        bool explicitV6 = FirewallValidators.IsIpv6AddressOrCidr(newRule.SourceAddress) ||
                          FirewallValidators.IsIpv6AddressOrCidr(newRule.DestinationAddress);
        bool explicitV4 = FirewallValidators.IsIpv4AddressOrCidr(newRule.SourceAddress) ||
                          FirewallValidators.IsIpv4AddressOrCidr(newRule.DestinationAddress);

        FirewallAddressFamily effectiveFamily = newRule.AddressFamily != FirewallAddressFamily.Any
            ? newRule.AddressFamily
            : explicitV6
                ? FirewallAddressFamily.Ipv6Only
                : explicitV4
                    ? FirewallAddressFamily.Ipv4Only
                    : FirewallAddressFamily.Any;

        string? defaultUfwText = await FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, DefaultUfwPath, session, ct).ConfigureAwait(false);
        ParsedDefaultUfwConfig parsedDefault = UfwConfigCodec.ParseDefaultUfw(defaultUfwText);

        if (effectiveFamily == FirewallAddressFamily.Ipv6Only && !parsedDefault.Ipv6Enabled)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Фильтрация IPv6 отключена в настройках UFW. Включите поддержку IPv6 на вкладке «Настройки».");
        }

        if (!allowCriticalModification)
        {
            ModuleResult<FirewallWorkspaceSnapshot> snapRes = await BuildWorkspaceSnapshotCoreAsync(
                session, includeRulesAndPortsWhenNoSudo: false, ct).ConfigureAwait(false);

            if (snapRes.Succeeded && snapRes.Value is { Status.State: FirewallActiveState.Active } snap)
            {
                var criticalHits = snap.Rules
                    .Where(r => sortedDesc.Contains(r.Index) && r.IsSessionCritical)
                    .ToList();
                if (criticalHits.Count > 0)
                {
                    string labels = string.Join(", ", criticalHits.Select(c => $"#{c.Index} ({c.SessionCriticalLabel})"));
                    return ModuleResult.Fail(
                        ModuleErrorCode.SelfLockoutPrevented,
                        $"Изменение правила {labels} при активном фаерволе может заблокировать текущий доступ к серверу. Подтвердите изменение с безопасным автооткатом.");
                }
            }
        }

        (string ipv4Path, string? ipv4Backup, string ipv6Path, string? ipv6Backup) =
            await ReadUserRulesFilesAsync(session, ct).ConfigureAwait(false);

        IReadOnlyList<FirewallRuleInfo> existingRules = UfwUserRulesCodec.ParseUserRulesFiles(
            ipv4Backup, ipv6Backup, parsedDefault.Ipv6Enabled);

        int ipv4Count = existingRules.Count(r => !r.IsIpv6);
        int minIdx = sortedDesc[^1];
        int? preservedPos = existingRules.Count > 0
            ? (minIdx <= ipv4Count ? minIdx : Math.Max(1, minIdx - ipv4Count))
            : null;
        FirewallRuleCreateRequest effectiveRequest = newRule.InsertPosition.HasValue
            ? newRule
            : newRule with { InsertPosition = preservedPos };

        ModuleResult deleteRes = await DeleteRulesByIndicesCoreAsync(
            sortedDesc, allowCriticalDeletion: true, session, ct).ConfigureAwait(false);
        if (!deleteRes.Succeeded)
        {
            await RestoreUserRulesBackupAsync(ipv4Path, ipv4Backup, ipv6Path, ipv6Backup, session, ct).ConfigureAwait(false);
            return deleteRes;
        }

        ModuleResult addRes = await AddRuleCoreAsync(effectiveRequest, session, ct).ConfigureAwait(false);
        if (!addRes.Succeeded)
        {
            await RestoreUserRulesBackupAsync(ipv4Path, ipv4Backup, ipv6Path, ipv6Backup, session, ct).ConfigureAwait(false);
            return addRes;
        }

        return ModuleResult.Ok();
    }

    private async Task RestoreUserRulesBackupAsync(
        string ipv4Path,
        string? ipv4Backup,
        string ipv6Path,
        string? ipv6Backup,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            if (ipv4Backup is not null)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(
                        TargetPath: ipv4Path,
                        Content: ipv4Backup,
                        OctalPermissions: "0640",
                        PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
            }

            if (ipv6Backup is not null)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(
                        TargetPath: ipv6Path,
                        Content: ipv6Backup,
                        OctalPermissions: "0640",
                        PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
            }

            CommandResult verboseRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner, FirewallSystemHelpers.UfwExecutable, ["status", "verbose"], session, ct).ConfigureAwait(false);
            if (verboseRes.IsSuccess &&
                UfwOutputParser.ParseVerboseStatus(verboseRes.StdOut).ActiveState == FirewallActiveState.Active)
            {
                await ReloadCoreAsync(session, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // Best-effort rollback; preserve the original mutation error for the caller.
        }
    }

    private async Task<ModuleResult> MoveRuleCoreAsync(
        int ruleIndex,
        bool moveUp,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (ruleIndex < 1)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Номер правила должен быть положительным числом.");
        }

        ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
        if (!preflight.Succeeded)
        {
            return preflight;
        }

        string? defaultUfwText = await FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, DefaultUfwPath, session, ct).ConfigureAwait(false);
        bool ipv6Enabled = UfwConfigCodec.ParseDefaultUfw(defaultUfwText).Ipv6Enabled;

        Task<CommandResult> verboseTask = FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner, FirewallSystemHelpers.UfwExecutable, ["status", "verbose"], session, ct);
        Task<(string, string?, string, string?)> rulesTask = ReadUserRulesFilesAsync(session, ct);
        await Task.WhenAll(verboseTask, rulesTask).ConfigureAwait(false);

        CommandResult verboseRes = await verboseTask.ConfigureAwait(false);
        bool isActive = verboseRes.IsSuccess &&
                        UfwOutputParser.ParseVerboseStatus(verboseRes.StdOut).ActiveState == FirewallActiveState.Active;

        (string ipv4Path, string? ipv4Content, string ipv6Path, string? ipv6Content) = await rulesTask.ConfigureAwait(false);

        int ipv4Count = UfwUserRulesCodec.CountTupleRules(ipv4Content);
        int ipv6Count = ipv6Enabled ? UfwUserRulesCodec.CountTupleRules(ipv6Content) : 0;
        int totalCount = ipv4Count + ipv6Count;

        if (ruleIndex > totalCount)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Правило #{ruleIndex} не найдено.");
        }

        string targetPath;
        string? targetContent;
        int zeroBasedIndex;

        if (ruleIndex <= ipv4Count)
        {
            targetPath = ipv4Path;
            targetContent = ipv4Content;
            zeroBasedIndex = ruleIndex - 1;
        }
        else
        {
            targetPath = ipv6Path;
            targetContent = ipv6Content;
            zeroBasedIndex = ruleIndex - ipv4Count - 1;
        }

        if (string.IsNullOrWhiteSpace(targetContent))
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Файл правил '{targetPath}' не найден или пуст.");
        }

        if (!UfwUserRulesCodec.TrySwapAdjacentRuleBlock(
                targetContent,
                zeroBasedIndex,
                moveUp,
                out string updatedContent,
                out string? swapError))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, swapError!);
        }

        FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: targetPath,
                Content: updatedContent,
                OctalPermissions: "0640",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!writeRes.Success)
        {
            return ModuleResult.FromFileWriteResult(writeRes, $"Не удалось обновить '{targetPath}'.");
        }

        if (isActive)
        {
            return await ReloadCoreAsync(session, ct).ConfigureAwait(false);
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> EnsureSessionCriticalRulesCoreAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        ModuleResult<FirewallStatusInfo> statusRes = await GetStatusAsync(session, ct).ConfigureAwait(false);
        if (!statusRes.Succeeded || statusRes.Value is null)
        {
            return ModuleResult.Fail(statusRes.ErrorCode, statusRes.ErrorMessage ?? "Не удалось получить статус UFW.");
        }

        if (!statusRes.Value.IsInstalled)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, "Пакет ufw не установлен.");
        }

        if (!statusRes.Value.CanManage)
        {
            return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, "Требуются права sudo для настройки UFW.");
        }

        IReadOnlyList<int> missing = statusRes.Value.SessionProtection.MissingCriticalPorts;
        if (missing.Count == 0)
        {
            return ModuleResult.Ok();
        }

        var webSet = statusRes.Value.SessionProtection.WebPorts.ToHashSet();
        var sshSet = statusRes.Value.SessionProtection.SshPorts.ToHashSet();

        foreach (int port in missing)
        {
            bool isSsh = sshSet.Contains(port);
            bool isWeb = webSet.Contains(port);

            string comment = (isWeb, isSsh) switch
            {
                (true, true) => "UTools Web + SSH",
                (true, false) => "UTools Web UI",
                (false, true) => "SSH доступ",
                _ => "UTools критичный порт"
            };

            var req = new FirewallRuleCreateRequest(
                Action: isSsh && !isWeb ? FirewallRuleAction.Limit : FirewallRuleAction.Allow,
                Direction: FirewallDirection.Incoming,
                PortOrApp: port.ToString(CultureInfo.InvariantCulture),
                IsAppProfile: false,
                Protocol: FirewallProtocol.Tcp,
                Comment: comment,
                InsertPosition: 1);

            ModuleResult addRes = await AddRuleCoreAsync(req, session, ct).ConfigureAwait(false);
            if (!addRes.Succeeded)
            {
                return addRes;
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> ReloadCoreAsync(UserExecutionSession session, CancellationToken ct)
    {
        ModuleResult preflight = await EnsureCanManageUfwAsync(session, ct).ConfigureAwait(false);
        if (!preflight.Succeeded)
        {
            return preflight;
        }

        CommandResult cmdRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
            _commandRunner,
            FirewallSystemHelpers.UfwExecutable,
            ["reload"],
            session,
            ct,
            TimeSpan.FromSeconds(30)).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(cmdRes, "Не удалось перезагрузить правила UFW.");
    }

    // ---------- Private Helpers & Caching ----------

    private async Task<ModuleResult> EnsureCanManageUfwAsync(UserExecutionSession session, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult.Fail(ModuleErrorCode.CommandFailed, "Управление фаерволом UFW поддерживается только на ОС Linux.");
        }

        if (!FirewallSystemHelpers.CanAttemptSudoForMutation(session))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.PermissionDenied,
                $"У пользователя '{session.Username}' отсутствуют права sudo для управления фаерволом.");
        }

        (bool isInstalled, _) = await ProbeUfwPackageAsync(session, ct).ConfigureAwait(false);
        if (!isInstalled)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.NotFound,
                "Пакет ufw не установлен в системе. Установите его через раздел «Пакеты».");
        }

        return ModuleResult.Ok();
    }

    private async Task<(bool IsInstalled, string? Version)> ProbeUfwPackageAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? ufwBin = FirewallSystemHelpers.FindExistingBinary("/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw", "/bin/ufw");
        bool binaryPresent = ufwBin is not null;

        lock (_cacheLock)
        {
            if (_packageCache is { } cached &&
                cached.BinaryPresent == binaryPresent &&
                DateTimeOffset.UtcNow - cached.CachedAt < PackageProbeTtl)
            {
                return (cached.IsInstalled, cached.Version);
            }
        }

        bool isInstalled = false;
        string? version = null;

        CommandResult dpkgRes = await FirewallSystemHelpers.RunReadCommandAsync(
            _commandRunner,
            FirewallSystemHelpers.DpkgQueryExecutable,
            ["-W", "-f=${Package}\t${Version}\n", "ufw"],
            session,
            ct,
            TimeSpan.FromSeconds(5)).ConfigureAwait(false);

        if (dpkgRes.IsSuccess && !string.IsNullOrWhiteSpace(dpkgRes.StdOut))
        {
            Match m = DpkgQueryLineRegex().Match(dpkgRes.StdOut.Trim());
            if (m.Success)
            {
                string parsedVer = m.Groups[2].Value.Trim();
                bool hasVersion = !string.IsNullOrEmpty(parsedVer) && parsedVer != "<none>";
                isInstalled = binaryPresent || hasVersion;
                version = hasVersion ? parsedVer : null;
            }
        }

        if (!isInstalled && ufwBin is not null)
        {
            CommandResult verRes = await FirewallSystemHelpers.RunReadCommandAsync(
                _commandRunner,
                ufwBin,
                ["--version"],
                session,
                ct,
                TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            version = verRes.IsSuccess
                ? verRes.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault()
                : null;
            isInstalled = true;
        }

        lock (_cacheLock)
        {
            _packageCache = (isInstalled, version, binaryPresent, DateTimeOffset.UtcNow);
        }

        return (isInstalled, version);
    }

    private async Task<bool> ProbeServiceEnabledAsync(UserExecutionSession session, CancellationToken ct)
    {
        lock (_cacheLock)
        {
            if (_bootCache is { } cached &&
                DateTimeOffset.UtcNow - cached.CachedAt < ServiceProbeTtl)
            {
                return cached.Enabled;
            }
        }

        CommandResult res = await FirewallSystemHelpers.RunReadCommandAsync(
            _commandRunner,
            FirewallSystemHelpers.SystemctlExecutable,
            ["is-enabled", "ufw"],
            session,
            ct,
            TimeSpan.FromSeconds(5)).ConfigureAwait(false);

        bool enabled = res.IsSuccess &&
                       res.StdOut.Trim().ToLowerInvariant() is "enabled" or "enabled-runtime";

        lock (_cacheLock)
        {
            _bootCache = (enabled, DateTimeOffset.UtcNow);
        }

        return enabled;
    }

    private async Task<IReadOnlyList<FirewallRuleInfo>> ResolveRulesFromFilesOrCliAsync(
        FirewallActiveState activeState,
        string? ipv4Content,
        string? ipv6Content,
        bool ipv6Enabled,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (ipv4Content is not null || ipv6Content is not null)
        {
            return UfwUserRulesCodec.ParseUserRulesFiles(ipv4Content, ipv6Content, ipv6Enabled);
        }

        if (activeState == FirewallActiveState.Active)
        {
            CommandResult numberedRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner,
                FirewallSystemHelpers.UfwExecutable,
                ["status", "numbered"],
                session,
                ct).ConfigureAwait(false);

            if (numberedRes.IsSuccess)
            {
                return UfwOutputParser.ParseNumberedRules(numberedRes.StdOut);
            }
        }

        return [];
    }

    private async Task<(string Ipv4Path, string? Ipv4Content, string Ipv6Path, string? Ipv6Content)> ReadUserRulesFilesAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string ipv4Path = ResolveRuleFilePath(EtcUserRulesPath, LibUserRulesPath);
        string ipv6Path = ResolveRuleFilePath(EtcUser6RulesPath, LibUser6RulesPath);

        // Read both 0640 rule files in a single privileged head call to avoid two sequential su+sudo PTY round-trips.
        if (OperatingSystem.IsLinux())
        {
            var targetPaths = new List<string>(2);
            if (File.Exists(ipv4Path)) targetPaths.Add(ipv4Path);
            if (File.Exists(ipv6Path)) targetPaths.Add(ipv6Path);

            if (targetPaths.Count > 0)
            {
                var headArgs = new List<string>(4 + targetPaths.Count) { "-n", "100000", "-v", "--" };
                headArgs.AddRange(targetPaths);

                CommandResult headRes = await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                    _commandRunner,
                    FirewallSystemHelpers.HeadExecutable,
                    headArgs,
                    session,
                    ct).ConfigureAwait(false);

                if (headRes.IsSuccess && TrySplitHeadOutput(headRes.StdOut, targetPaths, out Dictionary<string, string>? sections))
                {
                    sections.TryGetValue(ipv4Path, out string? v4);
                    sections.TryGetValue(ipv6Path, out string? v6);
                    return (ipv4Path, v4, ipv6Path, v6);
                }
            }
        }

        string? fallbackV4 = await FirewallSystemHelpers.ReadTextBestEffortAsync(
            _fileAccessor, ipv4Path, session, trySudoIfDenied: true, ct).ConfigureAwait(false);
        string? fallbackV6 = await FirewallSystemHelpers.ReadTextBestEffortAsync(
            _fileAccessor, ipv6Path, session, trySudoIfDenied: true, ct).ConfigureAwait(false);

        return (ipv4Path, fallbackV4, ipv6Path, fallbackV6);
    }

    private static string ResolveRuleFilePath(string primary, string secondary)
    {
        if (OperatingSystem.IsLinux())
        {
            if (File.Exists(primary)) return primary;
            if (File.Exists(secondary)) return secondary;
        }

        return primary;
    }

    internal static bool TrySplitHeadOutput(
        string stdOut,
        IReadOnlyList<string> expectedPaths,
        out Dictionary<string, string> sections)
    {
        sections = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return false;
        }

        string normalized = stdOut.Replace("\r\n", "\n", StringComparison.Ordinal);
        string[] lines = normalized.Split('\n');

        string? currentPath = null;
        var sb = new StringBuilder();

        foreach (string line in lines)
        {
            if (line.StartsWith("==> ", StringComparison.Ordinal) &&
                line.EndsWith(" <==", StringComparison.Ordinal) &&
                line.Length > 8)
            {
                string headerPath = line[4..^4];
                if (expectedPaths.Contains(headerPath, StringComparer.Ordinal))
                {
                    if (currentPath is not null)
                    {
                        sections[currentPath] = sb.ToString();
                        sb.Clear();
                    }

                    currentPath = headerPath;
                    continue;
                }
            }

            if (currentPath is not null)
            {
                sb.Append(line).Append('\n');
            }
        }

        if (currentPath is not null)
        {
            sections[currentPath] = sb.ToString();
        }

        return sections.Count > 0;
    }

    private async Task<IReadOnlyList<ParsedRawSocket>> ReadSocketsInternalAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string[] ssArgs = ["-H", "-tulnp"];
        bool canSudo = FirewallSystemHelpers.CanAttemptSudoForRead(session);

        CommandResult res = canSudo
            ? await FirewallSystemHelpers.RunPrivilegedCommandAsync(
                _commandRunner, FirewallSystemHelpers.SsExecutable, ssArgs, session, ct).ConfigureAwait(false)
            : await FirewallSystemHelpers.RunReadCommandAsync(
                _commandRunner, FirewallSystemHelpers.SsExecutable, ssArgs, session, ct).ConfigureAwait(false);

        if (!res.IsSuccess && canSudo)
        {
            res = await FirewallSystemHelpers.RunReadCommandAsync(
                _commandRunner, FirewallSystemHelpers.SsExecutable, ssArgs, session, ct).ConfigureAwait(false);
        }

        return res.IsSuccess ? SsSocketParser.ParseSsOutput(res.StdOut) : [];
    }

    private async Task<IReadOnlyList<FirewallAppProfileInfo>> ReadAppProfilesRawAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux() || !Directory.Exists(AppsDir))
        {
            return [];
        }

        var profiles = new List<FirewallAppProfileInfo>();
        string[] files;
        try
        {
            files = Directory.GetFiles(AppsDir);
            Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return [];
        }

        foreach (string file in files)
        {
            string fileName = Path.GetFileName(file);
            if (fileName.StartsWith('.') || fileName.EndsWith(".dpkg-old", StringComparison.OrdinalIgnoreCase) ||
                fileName.EndsWith(".dpkg-dist", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string? content = await FirewallSystemHelpers.ReadPublicTextFastAsync(_fileAccessor, file, session, ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(content))
            {
                profiles.AddRange(UfwAppProfileParser.ParseIniFile(content));
            }
        }

        return profiles
            .GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static IReadOnlyList<FirewallAppProfileInfo> CorrelateAppsWithRules(
        IReadOnlyList<FirewallAppProfileInfo> rawProfiles,
        IReadOnlyList<FirewallRuleInfo> rules)
    {
        var correlated = new List<FirewallAppProfileInfo>(rawProfiles.Count);
        foreach (FirewallAppProfileInfo profile in rawProfiles)
        {
            List<FirewallRuleInfo> matchingRules = rules
                .Where(r => r.IsAppProfile &&
                            string.Equals(r.PortOrApp, profile.Name, StringComparison.OrdinalIgnoreCase))
                .ToList();

            FirewallAppRuleState state = FirewallAppRuleState.NotConfigured;
            if (matchingRules.Count > 0)
            {
                var distinctActions = matchingRules.Select(r => r.Action).Distinct().ToList();
                if (distinctActions.Count > 1)
                {
                    state = FirewallAppRuleState.Mixed;
                }
                else
                {
                    state = distinctActions[0] switch
                    {
                        FirewallRuleAction.Allow => FirewallAppRuleState.Allowed,
                        FirewallRuleAction.Limit => FirewallAppRuleState.RateLimited,
                        FirewallRuleAction.Deny or FirewallRuleAction.Reject => FirewallAppRuleState.Blocked,
                        _ => FirewallAppRuleState.Mixed
                    };
                }
            }

            correlated.Add(profile with
            {
                RuleState = state,
                MatchingRuleIndices = matchingRules.Select(r => r.Index).ToList()
            });
        }

        return correlated;
    }

    private static string NormalizeAddressArg(string? address, FirewallAddressFamily effectiveFamily)
    {
        if (string.IsNullOrWhiteSpace(address) ||
            address.Trim().Equals("Anywhere", StringComparison.OrdinalIgnoreCase) ||
            address.Trim().Equals("any", StringComparison.OrdinalIgnoreCase))
        {
            return effectiveFamily switch
            {
                FirewallAddressFamily.Ipv4Only => "0.0.0.0/0",
                FirewallAddressFamily.Ipv6Only => "::/0",
                _ => "any"
            };
        }

        return address.Trim();
    }

    private static string PolicyToCliArg(FirewallDefaultPolicy policy) => policy switch
    {
        FirewallDefaultPolicy.Allow => "allow",
        FirewallDefaultPolicy.Deny => "deny",
        FirewallDefaultPolicy.Reject => "reject",
        FirewallDefaultPolicy.Disabled => "disabled",
        _ => "deny"
    };
}
