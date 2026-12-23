using System.Collections.Concurrent;
using System.Globalization;
using System.Reflection;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.SystemSettings.Internal;

namespace UTools.Modules.SystemSettings;

/// <summary>
/// Default Linux implementation of <see cref="ISystemSettingsService"/>.
/// </summary>
public sealed class LinuxSystemSettingsService : ISystemSettingsService
{
    private const string UToolsServiceUnitName = "utools.service";
    private const string UToolsLauncherPath = "/usr/bin/utools";
    private const string ScheduledShutdownPath = "/run/systemd/shutdown/scheduled";

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly SystemSettingsStoragePaths _paths;
    private readonly SemaphoreSlim _mutationLock = new(1, 1);
    private readonly ConcurrentDictionary<Guid, string> _activeOperations = new();

    public LinuxSystemSettingsService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        SystemSettingsStoragePaths? paths = null)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);

        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _paths = paths ?? new SystemSettingsStoragePaths();
    }

    public int ActiveOperationsCount => _activeOperations.Count;

    public IReadOnlyList<string> GetActiveOperations() =>
        _activeOperations.Values.ToArray();

    public async Task<ModuleResult<SystemSettingsSnapshotDto>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        var warnings = new List<string>();
        CommandPrivilegeMode readPriv = session.Capabilities?.IsRoot == true
            ? CommandPrivilegeMode.CurrentProcess
            : CommandPrivilegeMode.CurrentProcess;

        Task<SshSettingsDto> sshTask = ReadSshSettingsAsync(session, warnings, ct);
        Task<LocaleSettingsDto> localeTask = ReadLocaleSettingsAsync(session, warnings, ct);
        Task<DateTimeSettingsDto> timeTask = ReadDateTimeSettingsAsync(session, warnings, ct);
        Task<SwapSettingsDto> swapTask = ReadSwapSettingsAsync(session, warnings, ct);
        Task<LogsAndDumpsSettingsDto> logsTask = ReadLogsAndDumpsSettingsAsync(session, warnings, ct);
        Task<SystemPowerStatusDto> powerTask = ReadPowerStatusAsync(session, readPriv, ct);
        Task<UToolsPanelSettingsDto> panelTask = ReadUToolsPanelSettingsAsync(session, ct);

        await Task.WhenAll(sshTask, localeTask, timeTask, swapTask, logsTask, powerTask, panelTask)
            .ConfigureAwait(false);

        return ModuleResult<SystemSettingsSnapshotDto>.Ok(new SystemSettingsSnapshotDto(
            Ssh: sshTask.Result,
            Locale: localeTask.Result,
            DateTime: timeTask.Result,
            Swap: swapTask.Result,
            LogsAndDumps: logsTask.Result,
            Power: powerTask.Result,
            UToolsPanel: panelTask.Result,
            Warnings: warnings));
    }

    // ==================== SSH ====================

    public async Task<ModuleResult> SetSshServiceEnabledAsync(
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для управления службой SSH требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation(enabled ? "Включение службы SSH" : "Отключение службы SSH");
        try
        {
            (string serviceUnit, string? socketUnit, bool isInstalled) = await DetectSshUnitsAsync(session, ct).ConfigureAwait(false);
            if (!isInstalled)
            {
                return ModuleResult.Fail(ModuleErrorCode.NotFound, "SSH-сервер (openssh-server) не установлен в системе.");
            }

            if (enabled)
            {
                // Ubuntu 24.04/26.04 may use socket activation (ssh.socket) or classic ssh.service.
                if (socketUnit is not null)
                {
                    CommandResult sockRes = await RunAsync("systemctl", ["enable", "--now", socketUnit], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    if (!sockRes.IsSuccess)
                    {
                        return ModuleResult.FromCommandResult(sockRes, $"Не удалось запустить {socketUnit}.");
                    }
                }
                else
                {
                    CommandResult svcRes = await RunAsync("systemctl", ["enable", "--now", serviceUnit], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    if (!svcRes.IsSuccess)
                    {
                        return ModuleResult.FromCommandResult(svcRes, $"Не удалось запустить {serviceUnit}.");
                    }
                }
            }
            else
            {
                if (socketUnit is not null)
                {
                    _ = await RunAsync("systemctl", ["disable", "--now", socketUnit], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                }

                CommandResult stopRes = await RunAsync("systemctl", ["disable", "--now", serviceUnit], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                if (!stopRes.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(stopRes, $"Не удалось остановить {serviceUnit}.");
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> UpdateSshConfigAsync(
        SshConfigUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult portValidation = SystemSettingsValidators.ValidateSshPort(request.Port);
        if (!portValidation.Succeeded)
        {
            return portValidation;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для изменения конфигурации SSH требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Применение настроек SSH");
        try
        {
            if (request.AuthMode == SshAuthMode.KeyOnly && !request.ForceWithoutAuthorizedKeys)
            {
                int keyCount = await CountUserAuthorizedKeysAsync(session.Username, session, ct).ConfigureAwait(false);
                if (keyCount == 0)
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.SelfLockoutPrevented,
                        $"У пользователя '{session.Username}' нет ни одного публичного ключа в ~/.ssh/authorized_keys. " +
                        "Сначала добавьте SSH-ключ в разделе «Пользователи», иначе вы потеряете доступ по SSH.");
                }
            }

            string? mainConfig = await ReadTextSafeAsync(_paths.SshdConfigPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            string? previousDropIn = await ReadTextSafeAsync(_paths.SshdDropInPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);

            bool updatedMainConfig = false;
            if (!string.IsNullOrEmpty(mainConfig) &&
                _paths.SshdConfigPath.StartsWith("/etc/ssh/", StringComparison.Ordinal) &&
                !SystemSettingsConfigCodec.HasSshIncludeDirective(mainConfig))
            {
                string withInclude = SystemSettingsConfigCodec.EnsureSshIncludeDirective(mainConfig);
                FileWriteResult mainWrite = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(_paths.SshdConfigPath, withInclude, "0644", "root", "root", CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
                if (!mainWrite.Success)
                {
                    return ModuleResult.FromFileWriteResult(mainWrite, $"Не удалось обновить {_paths.SshdConfigPath}.");
                }

                updatedMainConfig = true;
            }

            string dropInContent = SystemSettingsConfigCodec.RenderSshDropIn(request.AuthMode, request.RootLoginPolicy, request.Port);
            string? dropInDir = GetParentDirectory(_paths.SshdDropInPath);
            if (!string.IsNullOrEmpty(dropInDir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(dropInDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            FileWriteResult writeRes = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.SshdDropInPath, dropInContent, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!writeRes.Success)
            {
                return ModuleResult.FromFileWriteResult(writeRes, $"Не удалось записать {_paths.SshdDropInPath}.");
            }

            // If targeting real /etc/ssh, validate with sshd -t and reload active SSH units.
            if (IsRealSystemPath(_paths.SshdDropInPath, "/etc/ssh/"))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync("/run/sshd", "0755", "root", "root", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);

                CommandResult testRes = await RunAsync("sshd", ["-t", "-f", _paths.SshdConfigPath], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                if (!testRes.IsSuccess)
                {
                    // Roll back drop-in so SSH configuration remains valid.
                    if (previousDropIn is null)
                    {
                        _ = await _fileAccessor.DeleteFileAsync(_paths.SshdDropInPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        _ = await _fileAccessor.WriteTextFileAtomicAsync(
                            new AtomicFileWriteRequest(_paths.SshdDropInPath, previousDropIn, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                            session,
                            ct).ConfigureAwait(false);
                    }

                    if (updatedMainConfig && mainConfig is not null)
                    {
                        _ = await _fileAccessor.WriteTextFileAtomicAsync(
                            new AtomicFileWriteRequest(_paths.SshdConfigPath, mainConfig, "0644", "root", "root", CommandPrivilegeMode.RequireSudo),
                            session,
                            ct).ConfigureAwait(false);
                    }

                    return ModuleResult.FromCommandResult(testRes, "Проверка sshd -t не пройдена. Изменения отменены.");
                }

                if (request.OpenPortInUfwIfActive)
                {
                    (bool ufwActive, _) = await CheckUfwPortAsync(request.Port, session, ct).ConfigureAwait(false);
                    if (ufwActive)
                    {
                        _ = await RunAsync(
                            "ufw",
                            ["allow", $"{request.Port}/tcp", "comment", "UTools SSH"],
                            session,
                            CommandPrivilegeMode.RequireSudo,
                            ct: ct).ConfigureAwait(false);
                    }
                }

                (string serviceUnit, string? socketUnit, bool isInstalled) = await DetectSshUnitsAsync(session, ct).ConfigureAwait(false);
                if (isInstalled)
                {
                    _ = await RunAsync("systemctl", ["daemon-reload"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    if (socketUnit is not null && await IsUnitActiveAsync(socketUnit, session, ct).ConfigureAwait(false))
                    {
                        _ = await RunAsync("systemctl", ["restart", socketUnit], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    }

                    if (await IsUnitActiveAsync(serviceUnit, session, ct).ConfigureAwait(false))
                    {
                        CommandResult reloadRes = await RunAsync("systemctl", ["reload-or-restart", serviceUnit], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                        if (!reloadRes.IsSuccess)
                        {
                            return ModuleResult.FromCommandResult(reloadRes, $"Конфигурация сохранена, но не удалось перезагрузить {serviceUnit}.");
                        }
                    }
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== Locale ====================

    public async Task<ModuleResult> UpdateLocaleAsync(
        LocaleUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> defaultLocRes = SystemSettingsValidators.ValidateLocaleName(request.DefaultLocale);
        if (!defaultLocRes.Succeeded)
        {
            return ModuleResult.Fail(defaultLocRes.ErrorCode, defaultLocRes.ErrorMessage!);
        }

        var localesToEnable = new List<string> { defaultLocRes.Value! };
        if (request.AdditionalLocalesToGenerate is not null)
        {
            foreach (string rawLoc in request.AdditionalLocalesToGenerate)
            {
                if (string.IsNullOrWhiteSpace(rawLoc))
                {
                    continue;
                }

                ModuleResult<string> v = SystemSettingsValidators.ValidateLocaleName(rawLoc);
                if (!v.Succeeded)
                {
                    return ModuleResult.Fail(v.ErrorCode, v.ErrorMessage!);
                }

                if (!localesToEnable.Contains(v.Value!, StringComparer.OrdinalIgnoreCase))
                {
                    localesToEnable.Add(v.Value!);
                }
            }
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для изменения локали консоли требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Настройка локали и генерация locale-gen");
        try
        {
            string? currentLocaleGen = await ReadTextSafeAsync(_paths.LocaleGenPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            string updatedLocaleGen = SystemSettingsConfigCodec.EnableLocalesInLocaleGenLossless(currentLocaleGen, localesToEnable, out bool genChanged);

            if (genChanged || (currentLocaleGen is null && IsRealSystemPath(_paths.LocaleGenPath, "/etc/")))
            {
                string? dir = GetParentDirectory(_paths.LocaleGenPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                }

                FileWriteResult lgWrite = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(_paths.LocaleGenPath, updatedLocaleGen, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
                if (!lgWrite.Success)
                {
                    return ModuleResult.FromFileWriteResult(lgWrite, $"Не удалось обновить {_paths.LocaleGenPath}.");
                }
            }

            bool isRealLocale = IsRealSystemPath(_paths.DefaultLocalePath, "/etc/");
            if (isRealLocale && genChanged)
            {
                bool hasLocaleGen = await CommandExistsAsync("locale-gen", session, ct).ConfigureAwait(false);
                if (hasLocaleGen)
                {
                    CommandResult genRes = await RunAsync("locale-gen", [], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(3), ct).ConfigureAwait(false);
                    if (!genRes.IsSuccess)
                    {
                        return ModuleResult.FromCommandResult(genRes, "Ошибка выполнения locale-gen.");
                    }
                }
            }

            string? currentDefaultLocale = await ReadTextSafeAsync(_paths.DefaultLocalePath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            string updatedDefaultLocale = SystemSettingsConfigCodec.UpsertDefaultLocaleLang(currentDefaultLocale, defaultLocRes.Value!);

            string? localeDir = GetParentDirectory(_paths.DefaultLocalePath);
            if (!string.IsNullOrEmpty(localeDir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(localeDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            FileWriteResult writeDefault = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.DefaultLocalePath, updatedDefaultLocale, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!writeDefault.Success)
            {
                return ModuleResult.FromFileWriteResult(writeDefault, $"Не удалось записать {_paths.DefaultLocalePath}.");
            }

            if (isRealLocale)
            {
                if (await CommandExistsAsync("localectl", session, ct).ConfigureAwait(false))
                {
                    _ = await RunAsync("localectl", ["set-locale", $"LANG={defaultLocRes.Value}"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                }
                else if (await CommandExistsAsync("update-locale", session, ct).ConfigureAwait(false))
                {
                    _ = await RunAsync("update-locale", [$"LANG={defaultLocRes.Value}"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== Date, Time & NTP ====================

    public async Task<ModuleResult> SetTimezoneAsync(
        string timezone,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult<string> valid = SystemSettingsValidators.ValidateTimezone(timezone);
        if (!valid.Succeeded)
        {
            return ModuleResult.Fail(valid.ErrorCode, valid.ErrorMessage!);
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для изменения часового пояса требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Смена часового пояса");
        try
        {
            CommandResult res = await RunAsync("timedatectl", ["set-timezone", valid.Value!], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(res, $"Не удалось установить часовой пояс '{valid.Value}'.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetNtpSettingsAsync(
        TimeNtpUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<IReadOnlyList<string>> serversRes = SystemSettingsValidators.ValidateNtpServers(request.CustomNtpServers);
        if (!serversRes.Succeeded)
        {
            return ModuleResult.Fail(serversRes.ErrorCode, serversRes.ErrorMessage!);
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для настройки синхронизации времени (NTP) требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Настройка NTP");
        try
        {
            IReadOnlyList<string> servers = serversRes.Value!;
            if (servers.Count > 0)
            {
                string? dir = GetParentDirectory(_paths.TimesyncdDropInPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                }

                string content = SystemSettingsConfigCodec.RenderTimesyncdDropIn(servers);
                FileWriteResult w = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(_paths.TimesyncdDropInPath, content, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
                if (!w.Success)
                {
                    return ModuleResult.FromFileWriteResult(w, $"Не удалось записать {_paths.TimesyncdDropInPath}.");
                }
            }
            else
            {
                LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(_paths.TimesyncdDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
                if (meta.Exists)
                {
                    _ = await _fileAccessor.DeleteFileAsync(_paths.TimesyncdDropInPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                }
            }

            if (IsRealSystemPath(_paths.TimesyncdDropInPath, "/etc/"))
            {
                CommandResult ntpRes = await RunAsync(
                    "timedatectl",
                    ["set-ntp", request.Enabled ? "true" : "false"],
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    ct: ct).ConfigureAwait(false);
                if (!ntpRes.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(ntpRes, "Не удалось изменить статус автообновления времени (NTP).");
                }

                if (request.Enabled && await IsUnitKnownAsync("systemd-timesyncd.service", session, ct).ConfigureAwait(false))
                {
                    _ = await RunAsync("systemctl", ["restart", "systemd-timesyncd.service"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SyncTimeNowAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для принудительной синхронизации времени требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Синхронизация времени по сети");
        try
        {
            _ = await RunAsync("timedatectl", ["set-ntp", "true"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);

            if (await IsUnitKnownAsync("systemd-timesyncd.service", session, ct).ConfigureAwait(false))
            {
                CommandResult res = await RunAsync("systemctl", ["restart", "systemd-timesyncd.service"], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
                if (!res.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(res, "Не удалось перезапустить systemd-timesyncd.");
                }

                await Task.Delay(TimeSpan.FromMilliseconds(800), ct).ConfigureAwait(false);
                return ModuleResult.Ok();
            }

            if (await IsUnitKnownAsync("chrony.service", session, ct).ConfigureAwait(false) ||
                await IsUnitKnownAsync("chronyd.service", session, ct).ConfigureAwait(false))
            {
                CommandResult res = await RunAsync("chronyc", ["makestep"], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(res, "Не удалось выполнить синхронизацию через chronyc makestep.");
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetManualDateTimeAsync(
        ManualDateTimeUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> parsed = SystemSettingsValidators.ValidateManualDateTime(request.LocalDateTimeText);
        if (!parsed.Succeeded)
        {
            return ModuleResult.Fail(parsed.ErrorCode, parsed.ErrorMessage!);
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для ручной установки даты и времени требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Ручная установка даты и времени");
        try
        {
            if (request.DisableNtpIfActive)
            {
                _ = await RunAsync("timedatectl", ["set-ntp", "false"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            }

            CommandResult res = await RunAsync("timedatectl", ["set-time", parsed.Value!], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(res, "Не удалось установить дату и время вручную.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== Swap ====================

    public async Task<ModuleResult> ConfigureSwapAsync(
        SwapConfigureRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult sizeRes = SystemSettingsValidators.ValidateSwapSizeMegabytes(request.SizeMegabytes);
        if (!sizeRes.Succeeded)
        {
            return sizeRes;
        }

        ModuleResult<string> mountRes = SystemSettingsValidators.ValidateSwapMountPoint(request.TargetMountPoint);
        if (!mountRes.Succeeded && request.SizeMegabytes > 0)
        {
            return ModuleResult.Fail(mountRes.ErrorCode, mountRes.ErrorMessage!);
        }

        if (request.Swappiness is { } sw)
        {
            ModuleResult swRes = SystemSettingsValidators.ValidateSwappiness(sw);
            if (!swRes.Succeeded)
            {
                return swRes;
            }
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для настройки swap требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation(request.SizeMegabytes == 0 ? "Отключение файла подкачки" : $"Настройка swap ({request.SizeMegabytes} МБ)");
        try
        {
            string? fstabContent = await ReadTextSafeAsync(_paths.FstabPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            string? existingManagedPath = SystemSettingsConfigCodec.FindManagedSwapFileInFstab(fstabContent);

            string? swapsText = await ReadTextSafeAsync("/proc/swaps", session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            IReadOnlyList<ActiveSwapEntryDto> activeSwaps = SystemSettingsOutputParser.ParseProcSwaps(swapsText);
            ActiveSwapEntryDto? activeManaged = activeSwaps.FirstOrDefault(s => s.IsManagedByUTools);
            existingManagedPath ??= activeManaged?.Path;

            if (request.SizeMegabytes == 0)
            {
                if (!string.IsNullOrWhiteSpace(existingManagedPath))
                {
                    _ = await RunAsync("swapoff", [existingManagedPath], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
                    _ = await _fileAccessor.DeleteFileAsync(existingManagedPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                }

                string updatedFstab = SystemSettingsConfigCodec.UpsertManagedSwapInFstabLossless(fstabContent, newSwapFilePath: null);
                FileWriteResult w = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(_paths.FstabPath, updatedFstab, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
                if (!w.Success)
                {
                    return ModuleResult.FromFileWriteResult(w, $"Не удалось обновить {_paths.FstabPath}.");
                }
            }
            else
            {
                string mountPoint = mountRes.Value!;
                IReadOnlyList<SwapTargetDiskDto> eligible = await ReadEligibleSwapDisksAsync(session, ct).ConfigureAwait(false);
                SwapTargetDiskDto? targetDisk = eligible.FirstOrDefault(d => string.Equals(d.MountPoint, mountPoint, StringComparison.Ordinal));
                if (targetDisk is null)
                {
                    return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Точка монтирования '{mountPoint}' недоступна для размещения swap-файла.");
                }

                string newSwapPath = SystemSettingsValidators.BuildManagedSwapFilePath(mountPoint);
                long reclaimableBytes = 0;
                if (!string.IsNullOrWhiteSpace(existingManagedPath) &&
                    string.Equals(existingManagedPath, newSwapPath, StringComparison.Ordinal))
                {
                    LinuxPathMetadata oldMeta = await _fileAccessor.GetPathMetadataAsync(existingManagedPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                    if (oldMeta.Exists && oldMeta.SizeBytes is { } oldSize)
                    {
                        reclaimableBytes = oldSize;
                    }
                }

                long requiredBytes = (long)request.SizeMegabytes * 1024L * 1024L + SystemSettingsValidators.SwapFreeSpaceReserveBytes;
                if (targetDisk.AvailableBytes + reclaimableBytes < requiredBytes)
                {
                    return ModuleResult.Fail(
                        ModuleErrorCode.ValidationError,
                        $"Недостаточно свободного места на '{mountPoint}' для swap-файла размером {request.SizeMegabytes} МБ (нужен запас не менее 256 МБ).");
                }

                if (!string.IsNullOrWhiteSpace(existingManagedPath))
                {
                    _ = await RunAsync("swapoff", [existingManagedPath], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
                    _ = await _fileAccessor.DeleteFileAsync(existingManagedPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                }

                bool isBtrfs = targetDisk.Filesystem.Equals("btrfs", StringComparison.OrdinalIgnoreCase);
                ModuleResult createRes = await CreateAndActivateSwapFileAsync(newSwapPath, request.SizeMegabytes, isBtrfs, session, ct).ConfigureAwait(false);
                if (!createRes.Succeeded)
                {
                    return createRes;
                }

                string updatedFstab = SystemSettingsConfigCodec.UpsertManagedSwapInFstabLossless(fstabContent, newSwapPath);
                FileWriteResult w = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(_paths.FstabPath, updatedFstab, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);
                if (!w.Success)
                {
                    return ModuleResult.FromFileWriteResult(w, $"Swap-файл создан, но не удалось обновить {_paths.FstabPath}.");
                }
            }

            if (request.Swappiness is { } swValue)
            {
                ModuleResult swApply = await WriteSwappinessInternalAsync(swValue, session, ct).ConfigureAwait(false);
                if (!swApply.Succeeded)
                {
                    return swApply;
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> SetSwappinessAsync(
        int swappiness,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ModuleResult valid = SystemSettingsValidators.ValidateSwappiness(swappiness);
        if (!valid.Succeeded)
        {
            return valid;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для изменения vm.swappiness требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Настройка vm.swappiness");
        try
        {
            return await WriteSwappinessInternalAsync(swappiness, session, ct).ConfigureAwait(false);
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== Logs & Coredumps ====================

    public async Task<ModuleResult> UpdateJournaldSettingsAsync(
        JournaldUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult valid = SystemSettingsValidators.ValidateJournaldLimits(
            request.SystemMaxUseMegabytes,
            request.RuntimeMaxUseMegabytes,
            request.MaxRetentionDays);
        if (!valid.Succeeded)
        {
            return valid;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для настройки лимитов системного журнала требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Обновление лимитов journald");
        try
        {
            string? dir = GetParentDirectory(_paths.JournaldDropInPath);
            if (!string.IsNullOrEmpty(dir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            string content = SystemSettingsConfigCodec.RenderJournaldDropIn(
                request.StorageMode,
                request.SystemMaxUseMegabytes,
                request.RuntimeMaxUseMegabytes,
                request.MaxRetentionDays);

            FileWriteResult write = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.JournaldDropInPath, content, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!write.Success)
            {
                return ModuleResult.FromFileWriteResult(write, $"Не удалось записать {_paths.JournaldDropInPath}.");
            }

            if (IsRealSystemPath(_paths.JournaldDropInPath, "/etc/"))
            {
                if (request.StorageMode == JournalStorageMode.Persistent)
                {
                    _ = await _fileAccessor.EnsureDirectoryAsync("/var/log/journal", "2755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                    _ = await RunAsync("systemd-tmpfiles", ["--create", "--prefix", "/var/log/journal"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                }

                CommandResult restartRes = await RunAsync("systemctl", ["restart", "systemd-journald.service"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                if (!restartRes.IsSuccess)
                {
                    return ModuleResult.FromCommandResult(restartRes, "Конфигурация сохранена, но не удалось перезапустить systemd-journald.");
                }

                if (request.VacuumImmediately)
                {
                    _ = await RunAsync("journalctl", ["--rotate"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    if (request.SystemMaxUseMegabytes is { } sysMb)
                    {
                        _ = await RunAsync("journalctl", [$"--vacuum-size={sysMb}M"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    }
                    if (request.MaxRetentionDays is { } days)
                    {
                        _ = await RunAsync("journalctl", [$"--vacuum-time={days}d"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    }
                }
            }

            return ModuleResult.Ok();
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> VacuumJournalAsync(
        int? targetMaxMegabytes,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (targetMaxMegabytes is { } mb && mb is < 1 or > 102400)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Целевой размер журнала для очистки должен быть в диапазоне 1–102400 МБ.");
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для очистки системного журнала требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Очистка системного журнала");
        try
        {
            _ = await RunAsync("journalctl", ["--rotate"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            string sizeArg = targetMaxMegabytes is { } targetMb ? $"--vacuum-size={targetMb}M" : "--vacuum-size=50M";
            CommandResult vacRes = await RunAsync("journalctl", [sizeArg], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(vacRes, "Не удалось очистить системный журнал.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> UpdateCoredumpSettingsAsync(
        CoredumpUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult valid = SystemSettingsValidators.ValidateCoredumpMaxUse(request.MaxUseMegabytes);
        if (!valid.Succeeded)
        {
            return valid;
        }

        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для настройки лимитов дампов падений требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Обновление настроек coredump");
        try
        {
            string? dir = GetParentDirectory(_paths.CoredumpDropInPath);
            if (!string.IsNullOrEmpty(dir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            string content = SystemSettingsConfigCodec.RenderCoredumpDropIn(request.Enabled, request.MaxUseMegabytes);
            FileWriteResult write = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.CoredumpDropInPath, content, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            return ModuleResult.FromFileWriteResult(write, $"Не удалось записать {_paths.CoredumpDropInPath}.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    public async Task<ModuleResult> ClearCoredumpsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для очистки дампов падений требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Очистка дампов падений");
        try
        {
            LinuxPathMetadata dirMeta = await _fileAccessor.GetPathMetadataAsync(_paths.CoredumpDirectory, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            if (!dirMeta.Exists || dirMeta.Kind != LinuxPathKind.Directory)
            {
                return ModuleResult.Ok();
            }

            CommandResult res = await RunAsync(
                "find",
                [_paths.CoredumpDirectory, "-maxdepth", "1", "-type", "f", "-delete"],
                session,
                CommandPrivilegeMode.RequireSudo,
                TimeSpan.FromMinutes(1),
                ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(res, $"Не удалось очистить каталог дампов {_paths.CoredumpDirectory}.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== Power ====================

    public async Task<ModuleResult> ExecutePowerActionAsync(
        SystemPowerAction action,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!CanRunSudo(session))
        {
            return PermissionDenied("Для управления питанием системы требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (action == SystemPowerAction.CancelScheduled)
            {
                CommandResult cancelRes = await RunAsync("shutdown", ["-c"], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(cancelRes, "Не удалось отменить запланированное выключение.");
            }

            string powerCmd = action == SystemPowerAction.RebootNow
                ? "sleep 1; systemctl reboot || shutdown -r now"
                : "sleep 1; systemctl poweroff || shutdown -h now";

            // Launch delayed shutdown asynchronously so the HTTP/CLI caller receives a clean response first.
            CommandResult res = await RunAsync(
                "sh",
                ["-c", $"nohup sh -c '{powerCmd}' >/dev/null 2>&1 </dev/null &"],
                session,
                CommandPrivilegeMode.RequireSudo,
                TimeSpan.FromSeconds(10),
                ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(res, "Не удалось инициировать операцию питания.");
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== UTools Panel ====================

    public async Task<ModuleResult<UToolsPanelUpdateResultDto>> UpdateUToolsPanelSettingsAsync(
        UToolsPanelUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        ModuleResult<string> bindRes = SystemSettingsValidators.ValidateBindAddress(request.BindAddress);
        if (!bindRes.Succeeded)
        {
            return ModuleResult<UToolsPanelUpdateResultDto>.Fail(bindRes.ErrorCode, bindRes.ErrorMessage!);
        }

        ModuleResult portRes = SystemSettingsValidators.ValidateUToolsPort(request.Port);
        if (!portRes.Succeeded)
        {
            return ModuleResult<UToolsPanelUpdateResultDto>.Fail(portRes.ErrorCode, portRes.ErrorMessage!);
        }

        if (!CanRunSudo(session))
        {
            return ModuleResult<UToolsPanelUpdateResultDto>.Fail(
                ModuleErrorCode.PermissionDenied,
                "Для изменения настроек панели UTools требуются права sudo.");
        }

        await _mutationLock.WaitAsync(ct).ConfigureAwait(false);
        using IDisposable op = TrackOperation("Сохранение настроек панели UTools");
        try
        {
            var warnings = new List<string>();
            string? existing = await ReadTextSafeAsync(_paths.UToolsDefaultConfigPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            ParsedUToolsConfig previous = SystemSettingsConfigCodec.ParseUToolsDefaultConfig(existing);

            string updatedContent = SystemSettingsConfigCodec.UpdateUToolsDefaultConfigLossless(
                existing,
                bindRes.Value!,
                request.Port,
                request.UseHttps,
                request.Mode);

            string? configDir = GetParentDirectory(_paths.UToolsDefaultConfigPath);
            if (!string.IsNullOrEmpty(configDir))
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(configDir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }

            FileWriteResult write = await _fileAccessor.WriteTextFileAtomicAsync(
                new AtomicFileWriteRequest(_paths.UToolsDefaultConfigPath, updatedContent, "0644", null, null, CommandPrivilegeMode.RequireSudo),
                session,
                ct).ConfigureAwait(false);
            if (!write.Success)
            {
                return ModuleResult<UToolsPanelUpdateResultDto>.FromFileWriteResult(write, $"Не удалось записать {_paths.UToolsDefaultConfigPath}.");
            }

            bool isRealConfig = IsRealSystemPath(_paths.UToolsDefaultConfigPath, "/etc/");
            bool endpointChanged =
                !string.Equals(previous.BindAddress, bindRes.Value, StringComparison.OrdinalIgnoreCase) ||
                previous.Port != request.Port ||
                previous.UseHttps != request.UseHttps;
            bool restartScheduled = false;
            string targetUrl = SystemSettingsValidators.FormatUToolsUrl(bindRes.Value!, request.Port, request.UseHttps);

            if (isRealConfig)
            {
                bool serviceInstalled = await IsUToolsServiceUnitInstalledAsync(session, ct).ConfigureAwait(false);
                if (serviceInstalled)
                {
                    if (request.Mode == UToolsOperatingMode.Service)
                    {
                        CommandResult enRes = await RunAsync("systemctl", ["enable", UToolsServiceUnitName], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                        if (!enRes.IsSuccess)
                        {
                            warnings.Add($"Не удалось включить автозагрузку {UToolsServiceUnitName}: {enRes.StdErr.Trim()}");
                        }
                    }
                    else
                    {
                        _ = await RunAsync("systemctl", ["disable", UToolsServiceUnitName], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
                    }
                }

                if (request.ApplyImmediately)
                {
                    bool launcherInstalled = await IsFilePresentAsync(UToolsLauncherPath, session, ct).ConfigureAwait(false);
                    if (request.Mode == UToolsOperatingMode.Service && serviceInstalled)
                    {
                        _ = await RunAsync(
                            "sh",
                            ["-c", $"nohup sh -c 'sleep 1; systemctl restart {UToolsServiceUnitName}' >/dev/null 2>&1 </dev/null &"],
                            session,
                            CommandPrivilegeMode.RequireSudo,
                            TimeSpan.FromSeconds(10),
                            ct).ConfigureAwait(false);
                        restartScheduled = true;
                    }
                    else if (request.Mode != UToolsOperatingMode.Service && endpointChanged && launcherInstalled)
                    {
                        _ = await RunAsync(
                            "sh",
                            ["-c", $"nohup sh -c 'sleep 1; systemctl stop {UToolsServiceUnitName} 2>/dev/null || true; {UToolsLauncherPath} restart --no-open' >/dev/null 2>&1 </dev/null &"],
                            session,
                            CommandPrivilegeMode.RequireSudo,
                            TimeSpan.FromSeconds(10),
                            ct).ConfigureAwait(false);
                        restartScheduled = true;
                    }
                    else if (endpointChanged && !serviceInstalled && !launcherInstalled)
                    {
                        warnings.Add("Служба utools.service и лаунчер /usr/bin/utools не установлены (отладочный запуск). Перезапустите UTools.Web вручную, чтобы применить новый адрес/порт/HTTPS.");
                    }
                }
            }

            UToolsPanelSettingsDto refreshed = await ReadUToolsPanelSettingsAsync(session, ct).ConfigureAwait(false);
            return ModuleResult<UToolsPanelUpdateResultDto>.Ok(
                new UToolsPanelUpdateResultDto(refreshed, restartScheduled, targetUrl, warnings));
        }
        finally
        {
            _mutationLock.Release();
        }
    }

    // ==================== Private Readers ====================

    private async Task<SshSettingsDto> ReadSshSettingsAsync(
        UserExecutionSession session,
        List<string> warnings,
        CancellationToken ct)
    {
        (string serviceUnit, string? socketUnit, bool isInstalled) = await DetectSshUnitsAsync(session, ct).ConfigureAwait(false);
        bool isActive = false;
        bool isEnabled = false;

        if (isInstalled)
        {
            isActive = await IsUnitActiveAsync(serviceUnit, session, ct).ConfigureAwait(false) ||
                       (socketUnit is not null && await IsUnitActiveAsync(socketUnit, session, ct).ConfigureAwait(false));
            isEnabled = await IsUnitEnabledAsync(serviceUnit, session, ct).ConfigureAwait(false) ||
                        (socketUnit is not null && await IsUnitEnabledAsync(socketUnit, session, ct).ConfigureAwait(false));
        }

        string? mainText = await ReadTextSafeAsync(_paths.SshdConfigPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        string? dropInText = await ReadTextSafeAsync(_paths.SshdDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedSshEffectiveConfig effective = SystemSettingsConfigCodec.ParseSshConfigText(mainText);
        if (!string.IsNullOrWhiteSpace(dropInText))
        {
            effective = SystemSettingsConfigCodec.ParseSshConfigText(dropInText, effective);
        }

        if (isInstalled && CanRunSudo(session) && IsRealSystemPath(_paths.SshdConfigPath, "/etc/ssh/"))
        {
            CommandResult sshdT = await RunAsync("sshd", ["-T"], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            if (sshdT.IsSuccess)
            {
                effective = SystemSettingsConfigCodec.ParseSshConfigText(sshdT.StdOut, effective);
            }
            else if (!string.IsNullOrWhiteSpace(sshdT.StdErr) && sshdT.StdErr.Contains("Permission", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add("Не удалось прочитать эффективные параметры sshd -T.");
            }
        }

        int authorizedKeysCount = await CountUserAuthorizedKeysAsync(session.Username, session, ct).ConfigureAwait(false);
        (bool ufwActive, bool portAllowed) = await CheckUfwPortAsync(effective.Port, session, ct).ConfigureAwait(false);

        return new SshSettingsDto(
            IsInstalled: isInstalled,
            ServiceUnitName: serviceUnit,
            SocketUnitName: socketUnit,
            IsActive: isActive,
            IsEnabledOnBoot: isEnabled,
            Port: effective.Port,
            AuthMode: effective.AuthMode,
            RootLoginPolicy: effective.RootLoginPolicy,
            CurrentUser: session.Username,
            CurrentUserAuthorizedKeysCount: authorizedKeysCount,
            IsUfwActive: ufwActive,
            IsPortAllowedInUfw: portAllowed);
    }

    private async Task<LocaleSettingsDto> ReadLocaleSettingsAsync(
        UserExecutionSession session,
        List<string> warnings,
        CancellationToken ct)
    {
        string currentLang = "C.UTF-8";
        string? defaultLocaleText = await ReadTextSafeAsync(_paths.DefaultLocalePath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        string? localeConfText = await ReadTextSafeAsync(_paths.LocaleConfPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        string? fromFile = SystemSettingsConfigCodec.ParseDefaultLocaleLang(defaultLocaleText) ??
                           SystemSettingsConfigCodec.ParseDefaultLocaleLang(localeConfText);
        if (!string.IsNullOrWhiteSpace(fromFile))
        {
            currentLang = fromFile;
        }
        else
        {
            CommandResult localectlRes = await RunAsync("localectl", ["status"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            if (localectlRes.IsSuccess)
            {
                Dictionary<string, string> kv = SystemSettingsOutputParser.ParseKeyValueLines(localectlRes.StdOut);
                if (kv.TryGetValue("LANG", out string? l) && !string.IsNullOrWhiteSpace(l))
                {
                    currentLang = l;
                }
            }
        }

        var generated = new List<string>();
        CommandResult localeARes = await RunAsync("locale", ["-a"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (localeARes.IsSuccess)
        {
            foreach (string line in localeARes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string norm = line.Replace(".utf8", ".UTF-8", StringComparison.OrdinalIgnoreCase);
                if (!generated.Contains(norm, StringComparer.OrdinalIgnoreCase))
                {
                    generated.Add(norm);
                }
            }
        }

        string? localeGenText = await ReadTextSafeAsync(_paths.LocaleGenPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        IReadOnlyList<ParsedLocaleEntry> parsedEntries = SystemSettingsConfigCodec.ParseLocaleGenUtf8(localeGenText);
        var generatedSet = new HashSet<string>(generated, StringComparer.OrdinalIgnoreCase);
        var catalog = new List<LocaleCatalogEntryDto>(parsedEntries.Count);
        foreach (ParsedLocaleEntry e in parsedEntries)
        {
            catalog.Add(new LocaleCatalogEntryDto(e.Locale, e.IsEnabled, generatedSet.Contains(e.Locale)));
        }

        if (catalog.Count == 0)
        {
            warnings.Add("Каталог /etc/locale.gen пуст или недоступен для чтения.");
        }

        bool hasLocaleGen = await CommandExistsAsync("locale-gen", session, ct).ConfigureAwait(false);
        return new LocaleSettingsDto(currentLang, generated, catalog, hasLocaleGen);
    }

    private async Task<DateTimeSettingsDto> ReadDateTimeSettingsAsync(
        UserExecutionSession session,
        List<string> warnings,
        CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.Now;
        var parsedShow = new ParsedTimedatectlShow("UTC", false, false, false);
        CommandResult showRes = await RunAsync("timedatectl", ["show"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (showRes.IsSuccess)
        {
            parsedShow = SystemSettingsOutputParser.ParseTimedatectlShow(showRes.StdOut);
        }
        else
        {
            warnings.Add("Служба timedatectl недоступна; показаны локальные часы системы.");
        }

        var timezones = new List<string>();
        CommandResult tzRes = await RunAsync("timedatectl", ["list-timezones"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(6), ct).ConfigureAwait(false);
        if (tzRes.IsSuccess)
        {
            foreach (string line in tzRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                timezones.Add(line);
            }
        }

        if (timezones.Count == 0)
        {
            timezones.Add("UTC");
            if (!string.Equals(parsedShow.Timezone, "UTC", StringComparison.OrdinalIgnoreCase))
            {
                timezones.Add(parsedShow.Timezone);
            }
        }

        bool hasTimesyncd = await IsUnitKnownAsync("systemd-timesyncd.service", session, ct).ConfigureAwait(false);
        string? dropInText = await ReadTextSafeAsync(_paths.TimesyncdDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        IReadOnlyList<string> customServers = SystemSettingsConfigCodec.ParseTimesyncdNtpServers(dropInText);

        return new DateTimeSettingsDto(
            LocalTimeIso: now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            UtcTimeIso: now.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            Timezone: parsedShow.Timezone,
            AvailableTimezones: timezones,
            CanNtp: parsedShow.CanNtp,
            NtpEnabled: parsedShow.NtpEnabled,
            NtpSynchronized: parsedShow.NtpSynchronized,
            HasTimesyncd: hasTimesyncd,
            CustomNtpServers: customServers);
    }

    private async Task<SwapSettingsDto> ReadSwapSettingsAsync(
        UserExecutionSession session,
        List<string> warnings,
        CancellationToken ct)
    {
        string? memInfoText = await ReadTextSafeAsync("/proc/meminfo", session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedMemInfo mem = SystemSettingsOutputParser.ParseMemInfo(memInfoText);

        string? swapsText = await ReadTextSafeAsync("/proc/swaps", session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        IReadOnlyList<ActiveSwapEntryDto> activeSwaps = SystemSettingsOutputParser.ParseProcSwaps(swapsText);

        string? swappinessLiveText = await ReadTextSafeAsync("/proc/sys/vm/swappiness", session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        int liveSwappiness = int.TryParse(swappinessLiveText?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int s) ? s : 60;

        string? sysctlText = await ReadTextSafeAsync(_paths.SwapSysctlPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        int? configuredSwappiness = SystemSettingsConfigCodec.ParseSwappinessConfig(sysctlText);

        string? fstabText = await ReadTextSafeAsync(_paths.FstabPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        string? managedPath = SystemSettingsConfigCodec.FindManagedSwapFileInFstab(fstabText);
        ActiveSwapEntryDto? activeManaged = activeSwaps.FirstOrDefault(x => x.IsManagedByUTools);
        managedPath ??= activeManaged?.Path;

        string? managedMount = null;
        int managedSizeMb = 0;
        if (!string.IsNullOrWhiteSpace(managedPath))
        {
            string? parent = GetParentDirectory(managedPath);
            managedMount = string.IsNullOrEmpty(parent) ? "/" : parent;
            if (activeManaged is not null)
            {
                managedSizeMb = (int)Math.Round(activeManaged.SizeBytes / (1024d * 1024d));
            }
            else
            {
                LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(managedPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
                if (meta.Exists && meta.SizeBytes is { } sz && sz > 0)
                {
                    managedSizeMb = (int)Math.Round(sz / (1024d * 1024d));
                }
            }
        }

        IReadOnlyList<SwapTargetDiskDto> eligibleDisks = await ReadEligibleSwapDisksAsync(session, ct).ConfigureAwait(false);
        if (eligibleDisks.Count == 0)
        {
            warnings.Add("Не найдено локальных разделов для размещения swap-файла.");
        }

        return new SwapSettingsDto(
            MemTotalBytes: mem.MemTotalBytes,
            MemAvailableBytes: mem.MemAvailableBytes,
            SwapTotalBytes: mem.SwapTotalBytes,
            SwapFreeBytes: mem.SwapFreeBytes,
            Swappiness: liveSwappiness,
            ConfiguredSwappiness: configuredSwappiness,
            ActiveSwaps: activeSwaps,
            ManagedSwapFilePath: managedPath,
            ManagedSwapMountPoint: managedMount,
            ManagedSwapSizeMegabytes: managedSizeMb,
            EligibleDisks: eligibleDisks);
    }

    private async Task<LogsAndDumpsSettingsDto> ReadLogsAndDumpsSettingsAsync(
        UserExecutionSession session,
        List<string> warnings,
        CancellationToken ct)
    {
        long journalUsageBytes = 0;
        CommandResult usageRes = await RunAsync("journalctl", ["--disk-usage"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(6), ct).ConfigureAwait(false);
        if (usageRes.IsSuccess)
        {
            journalUsageBytes = SystemSettingsOutputParser.ParseJournalDiskUsageBytes(usageRes.StdOut);
        }

        string? journaldText = await ReadTextSafeAsync(_paths.JournaldDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedJournaldConfig jCfg = SystemSettingsConfigCodec.ParseJournaldDropIn(journaldText);

        bool coredumpInstalled = await IsFilePresentAsync("/lib/systemd/systemd-coredump", session, ct).ConfigureAwait(false) ||
                                 await IsFilePresentAsync("/usr/lib/systemd/systemd-coredump", session, ct).ConfigureAwait(false) ||
                                 await CommandExistsAsync("coredumpctl", session, ct).ConfigureAwait(false);

        string? coredumpText = await ReadTextSafeAsync(_paths.CoredumpDropInPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedCoredumpConfig cCfg = SystemSettingsConfigCodec.ParseCoredumpDropIn(coredumpText);

        int coredumpCount = 0;
        long coredumpBytes = 0;
        LinuxPathMetadata dumpDirMeta = await _fileAccessor.GetPathMetadataAsync(_paths.CoredumpDirectory, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        if (dumpDirMeta.Exists && dumpDirMeta.Kind == LinuxPathKind.Directory)
        {
            CommandResult duRes = await RunAsync(
                "find",
                [_paths.CoredumpDirectory, "-maxdepth", "1", "-type", "f", "-printf", "%s\n"],
                session,
                CanRunSudo(session) ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.CurrentProcess,
                TimeSpan.FromSeconds(6),
                ct).ConfigureAwait(false);
            if (duRes.IsSuccess)
            {
                foreach (string line in duRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (long.TryParse(line, NumberStyles.Integer, CultureInfo.InvariantCulture, out long sz) && sz >= 0)
                    {
                        coredumpCount++;
                        coredumpBytes += sz;
                    }
                }
            }
            else
            {
                warnings.Add("Нет доступа для подсчёта файлов дампов падений.");
            }
        }

        return new LogsAndDumpsSettingsDto(
            CurrentJournalUsageBytes: journalUsageBytes,
            StorageMode: jCfg.StorageMode,
            SystemMaxUseMegabytes: jCfg.SystemMaxUseMegabytes,
            RuntimeMaxUseMegabytes: jCfg.RuntimeMaxUseMegabytes,
            MaxRetentionDays: jCfg.MaxRetentionDays,
            IsCoredumpInstalled: coredumpInstalled,
            CoredumpEnabled: cCfg.Enabled,
            CoredumpMaxUseMegabytes: cCfg.MaxUseMegabytes,
            CurrentCoredumpCount: coredumpCount,
            CurrentCoredumpBytes: coredumpBytes);
    }

    private async Task<SystemPowerStatusDto> ReadPowerStatusAsync(
        UserExecutionSession session,
        CommandPrivilegeMode readPriv,
        CancellationToken ct)
    {
        string? uptimeText = await ReadTextSafeAsync("/proc/uptime", session, readPriv, ct).ConfigureAwait(false);
        long uptimeSeconds = SystemSettingsOutputParser.ParseProcUptimeSeconds(uptimeText);
        DateTimeOffset bootTimeUtc = DateTimeOffset.UtcNow.AddSeconds(-uptimeSeconds);

        LinuxPathMetadata rebootFlag = await _fileAccessor.GetPathMetadataAsync(_paths.RebootRequiredFlagPath, session, readPriv, ct).ConfigureAwait(false);
        var pkgs = new List<string>();
        if (rebootFlag.Exists)
        {
            string? pkgsText = await ReadTextSafeAsync(_paths.RebootRequiredPackagesPath, session, readPriv, ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(pkgsText))
            {
                foreach (string line in pkgsText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!pkgs.Contains(line, StringComparer.Ordinal))
                    {
                        pkgs.Add(line);
                    }
                }
            }
        }

        string? scheduledText = await ReadTextSafeAsync(ScheduledShutdownPath, session, readPriv, ct).ConfigureAwait(false);
        ParsedScheduledShutdown scheduled = SystemSettingsOutputParser.ParseScheduledShutdown(scheduledText);

        // Intentionally NO OS version or kernel version in SystemPowerStatusDto.
        return new SystemPowerStatusDto(
            UptimeSeconds: uptimeSeconds,
            BootTimeUtc: bootTimeUtc,
            RebootRequired: rebootFlag.Exists,
            RebootRequiredPackages: pkgs,
            HasScheduledShutdown: scheduled.HasScheduled,
            ScheduledShutdownMode: scheduled.Mode,
            ScheduledShutdownTimeUtc: scheduled.TimeUtc);
    }

    private async Task<UToolsPanelSettingsDto> ReadUToolsPanelSettingsAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? configText = await ReadTextSafeAsync(_paths.UToolsDefaultConfigPath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        ParsedUToolsConfig cfg = SystemSettingsConfigCodec.ParseUToolsDefaultConfig(configText);

        bool serviceInstalled = await IsUToolsServiceUnitInstalledAsync(session, ct).ConfigureAwait(false);
        bool serviceActive = serviceInstalled && await IsUnitActiveAsync(UToolsServiceUnitName, session, ct).ConfigureAwait(false);
        bool serviceEnabled = serviceInstalled && await IsUnitEnabledAsync(UToolsServiceUnitName, session, ct).ConfigureAwait(false);

        var bindOptions = new List<string> { "0.0.0.0", "127.0.0.1" };
        CommandResult ipRes = await RunAsync("ip", ["-o", "-4", "addr", "show", "scope", "global"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (ipRes.IsSuccess)
        {
            foreach (string ip in SystemSettingsOutputParser.ParseLocalIpv4Addresses(ipRes.StdOut))
            {
                if (!bindOptions.Contains(ip, StringComparer.Ordinal))
                {
                    bindOptions.Add(ip);
                }
            }
        }

        if (!bindOptions.Contains(cfg.BindAddress, StringComparer.OrdinalIgnoreCase))
        {
            bindOptions.Add(cfg.BindAddress);
        }

        string version = GetUToolsVersionString();
        string computedUrl = SystemSettingsValidators.FormatUToolsUrl(cfg.BindAddress, cfg.Port, cfg.UseHttps);

        return new UToolsPanelSettingsDto(
            Version: version,
            BindAddress: cfg.BindAddress,
            Port: cfg.Port,
            UseHttps: cfg.UseHttps,
            ConfiguredMode: cfg.Mode,
            IsServiceUnitInstalled: serviceInstalled,
            IsServiceActive: serviceActive,
            IsServiceEnabledOnBoot: serviceEnabled,
            AvailableBindAddresses: bindOptions,
            ConfigFilePath: _paths.UToolsDefaultConfigPath,
            ComputedUrl: computedUrl);
    }

    // ==================== Private Helpers ====================

    private async Task<ModuleResult> CreateAndActivateSwapFileAsync(
        string swapPath,
        int sizeMegabytes,
        bool isBtrfs,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (isBtrfs)
        {
            CommandResult touchRes = await RunAsync("touch", [swapPath], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            if (!touchRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(touchRes, $"Не удалось создать {swapPath}.");
            }

            _ = await RunAsync("chmod", ["0600", swapPath], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            _ = await RunAsync("chattr", ["+C", swapPath], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);

            CommandResult ddRes = await RunAsync(
                "dd",
                ["if=/dev/zero", $"of={swapPath}", "bs=1M", $"count={sizeMegabytes.ToString(CultureInfo.InvariantCulture)}", "status=none"],
                session,
                CommandPrivilegeMode.RequireSudo,
                TimeSpan.FromMinutes(10),
                ct).ConfigureAwait(false);
            if (!ddRes.IsSuccess)
            {
                _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(ddRes, $"Не удалось заполнить swap-файл {swapPath} на Btrfs.");
            }
        }
        else
        {
            bool allocated = false;
            if (await CommandExistsAsync("fallocate", session, ct).ConfigureAwait(false))
            {
                CommandResult fallocRes = await RunAsync(
                    "fallocate",
                    ["-l", $"{sizeMegabytes.ToString(CultureInfo.InvariantCulture)}M", swapPath],
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    TimeSpan.FromMinutes(2),
                    ct).ConfigureAwait(false);
                allocated = fallocRes.IsSuccess;
            }

            if (!allocated)
            {
                CommandResult ddRes = await RunAsync(
                    "dd",
                    ["if=/dev/zero", $"of={swapPath}", "bs=1M", $"count={sizeMegabytes.ToString(CultureInfo.InvariantCulture)}", "status=none"],
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    TimeSpan.FromMinutes(10),
                    ct).ConfigureAwait(false);
                if (!ddRes.IsSuccess)
                {
                    _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                    return ModuleResult.FromCommandResult(ddRes, $"Не удалось выделить место для swap-файла {swapPath}.");
                }
            }
        }

        CommandResult chmodRes = await RunAsync("chmod", ["0600", swapPath], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
        if (!chmodRes.IsSuccess)
        {
            _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(chmodRes, $"Не удалось установить права 0600 на {swapPath}.");
        }

        CommandResult mkswapRes = await RunAsync("mkswap", [swapPath], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
        if (!mkswapRes.IsSuccess)
        {
            _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(mkswapRes, $"Ошибка mkswap для {swapPath}.");
        }

        CommandResult swaponRes = await RunAsync("swapon", [swapPath], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        if (!swaponRes.IsSuccess && !isBtrfs)
        {
            // Fallback for filesystems where fallocate produces holes rejected by swapon.
            _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            CommandResult ddRetry = await RunAsync(
                "dd",
                ["if=/dev/zero", $"of={swapPath}", "bs=1M", $"count={sizeMegabytes.ToString(CultureInfo.InvariantCulture)}", "status=none"],
                session,
                CommandPrivilegeMode.RequireSudo,
                TimeSpan.FromMinutes(10),
                ct).ConfigureAwait(false);
            if (!ddRetry.IsSuccess)
            {
                _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(ddRetry, $"Не удалось пересоздать swap-файл {swapPath} через dd.");
            }

            _ = await RunAsync("chmod", ["0600", swapPath], session, CommandPrivilegeMode.RequireSudo, ct: ct).ConfigureAwait(false);
            CommandResult mkRetry = await RunAsync("mkswap", [swapPath], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
            if (!mkRetry.IsSuccess)
            {
                _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                return ModuleResult.FromCommandResult(mkRetry, $"Ошибка mkswap после dd для {swapPath}.");
            }

            swaponRes = await RunAsync("swapon", [swapPath], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        }

        if (!swaponRes.IsSuccess)
        {
            _ = await _fileAccessor.DeleteFileAsync(swapPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            return ModuleResult.FromCommandResult(swaponRes, $"Не удалось активировать swap-файл {swapPath}.");
        }

        return ModuleResult.Ok();
    }

    private async Task<ModuleResult> WriteSwappinessInternalAsync(int swappiness, UserExecutionSession session, CancellationToken ct)
    {
        string? dir = GetParentDirectory(_paths.SwapSysctlPath);
        if (!string.IsNullOrEmpty(dir))
        {
            _ = await _fileAccessor.EnsureDirectoryAsync(dir, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }

        string content = SystemSettingsConfigCodec.RenderSwappinessSysctl(swappiness);
        FileWriteResult w = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(_paths.SwapSysctlPath, content, "0644", null, null, CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);
        if (!w.Success)
        {
            return ModuleResult.FromFileWriteResult(w, $"Не удалось записать {_paths.SwapSysctlPath}.");
        }

        if (IsRealSystemPath(_paths.SwapSysctlPath, "/etc/"))
        {
            CommandResult sysctlRes = await RunAsync(
                "sysctl",
                ["-w", $"vm.swappiness={swappiness.ToString(CultureInfo.InvariantCulture)}"],
                session,
                CommandPrivilegeMode.RequireSudo,
                ct: ct).ConfigureAwait(false);
            if (!sysctlRes.IsSuccess)
            {
                return ModuleResult.FromCommandResult(sysctlRes, "Параметр сохранён, но не удалось применить sysctl vm.swappiness.");
            }
        }

        return ModuleResult.Ok();
    }

    private async Task<IReadOnlyList<SwapTargetDiskDto>> ReadEligibleSwapDisksAsync(UserExecutionSession session, CancellationToken ct)
    {
        CommandResult dfRes = await RunAsync("df", ["-B1", "-PT"], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        return dfRes.IsSuccess
            ? SystemSettingsOutputParser.ParseEligibleSwapDisks(dfRes.StdOut)
            : Array.Empty<SwapTargetDiskDto>();
    }

    private async Task<(string ServiceUnit, string? SocketUnit, bool IsInstalled)> DetectSshUnitsAsync(UserExecutionSession session, CancellationToken ct)
    {
        bool hasSshd = await CommandExistsAsync("sshd", session, ct).ConfigureAwait(false);
        string serviceUnit = "ssh.service";
        if (await IsUnitKnownAsync("ssh.service", session, ct).ConfigureAwait(false))
        {
            serviceUnit = "ssh.service";
        }
        else if (await IsUnitKnownAsync("sshd.service", session, ct).ConfigureAwait(false))
        {
            serviceUnit = "sshd.service";
        }

        string? socketUnit = await IsUnitKnownAsync("ssh.socket", session, ct).ConfigureAwait(false)
            ? "ssh.socket"
            : null;

        bool isInstalled = hasSshd ||
                           socketUnit is not null ||
                           await IsUnitKnownAsync(serviceUnit, session, ct).ConfigureAwait(false);
        return (serviceUnit, socketUnit, isInstalled);
    }

    private async Task<int> CountUserAuthorizedKeysAsync(string username, UserExecutionSession session, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(username) || username == "nobody")
        {
            return 0;
        }

        CommandResult passwdRes = await RunAsync("getent", ["passwd", username], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (!passwdRes.IsSuccess || string.IsNullOrWhiteSpace(passwdRes.StdOut))
        {
            return 0;
        }

        string[] parts = passwdRes.StdOut.Trim().Split(':');
        if (parts.Length < 6 || string.IsNullOrWhiteSpace(parts[5]))
        {
            return 0;
        }

        string authKeysPath = $"{parts[5].TrimEnd('/')}/.ssh/authorized_keys";
        CommandPrivilegeMode priv = CanRunSudo(session) ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.CurrentProcess;
        string? text = await ReadTextSafeAsync(authKeysPath, session, priv, ct).ConfigureAwait(false);
        return SystemSettingsOutputParser.CountAuthorizedKeys(text);
    }

    private async Task<(bool IsUfwActive, bool IsPortAllowed)> CheckUfwPortAsync(int port, UserExecutionSession session, CancellationToken ct)
    {
        if (!CanRunSudo(session) || !await CommandExistsAsync("ufw", session, ct).ConfigureAwait(false))
        {
            return (false, true);
        }

        CommandResult statusRes = await RunAsync("ufw", ["status"], session, CommandPrivilegeMode.RequireSudo, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (!statusRes.IsSuccess)
        {
            return (false, true);
        }

        bool isActive = statusRes.StdOut.Contains("Status: active", StringComparison.OrdinalIgnoreCase);
        if (!isActive)
        {
            return (false, true);
        }

        string portToken = port.ToString(CultureInfo.InvariantCulture);
        bool allowed = false;
        foreach (string line in statusRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.Contains("ALLOW", StringComparison.OrdinalIgnoreCase) &&
                (line.Contains($"{portToken}/tcp", StringComparison.OrdinalIgnoreCase) ||
                 line.Contains($"{portToken} ", StringComparison.Ordinal) ||
                 line.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && port == 22))
            {
                allowed = true;
                break;
            }
        }

        return (true, allowed);
    }

    private async Task<bool> IsUToolsServiceUnitInstalledAsync(UserExecutionSession session, CancellationToken ct)
    {
        return await IsFilePresentAsync($"/lib/systemd/system/{UToolsServiceUnitName}", session, ct).ConfigureAwait(false) ||
               await IsFilePresentAsync($"/etc/systemd/system/{UToolsServiceUnitName}", session, ct).ConfigureAwait(false) ||
               await IsUnitKnownAsync(UToolsServiceUnitName, session, ct).ConfigureAwait(false);
    }

    private async Task<bool> IsUnitKnownAsync(string unitName, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await RunAsync("systemctl", ["show", "-p", "LoadState", "--value", unitName], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        if (!res.IsSuccess)
        {
            return false;
        }

        string loadState = res.StdOut.Trim();
        return loadState.Length > 0 && !loadState.Equals("not-found", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> IsUnitActiveAsync(string unitName, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await RunAsync("systemctl", ["is-active", unitName], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        return res.IsSuccess && res.StdOut.Trim().Equals("active", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> IsUnitEnabledAsync(string unitName, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await RunAsync("systemctl", ["is-enabled", unitName], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        string state = res.StdOut.Trim();
        return state.Equals("enabled", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("enabled-runtime", StringComparison.OrdinalIgnoreCase) ||
               state.Equals("static", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> CommandExistsAsync(string commandName, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await RunAsync("which", [commandName], session, CommandPrivilegeMode.CurrentProcess, TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
        return res.IsSuccess && !string.IsNullOrWhiteSpace(res.StdOut);
    }

    private async Task<bool> IsFilePresentAsync(string path, UserExecutionSession session, CancellationToken ct)
    {
        LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        return meta.Exists;
    }

    private async Task<string?> ReadTextSafeAsync(string path, UserExecutionSession session, CommandPrivilegeMode privilegeMode, CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.ReadTextFileAsync(path, session, privilegeMode, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private Task<CommandResult> RunAsync(
        string executable,
        IReadOnlyList<string> args,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = args,
                PrivilegeMode = privilegeMode,
                Timeout = timeout ?? TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    private IDisposable TrackOperation(string title)
    {
        Guid id = Guid.NewGuid();
        _activeOperations[id] = title;
        return new OperationScope(_activeOperations, id);
    }

    private static bool CanRunSudo(UserExecutionSession session) =>
        session.Capabilities is { IsRoot: true } or { CanSudo: true };

    private static ModuleResult PermissionDenied(string message) =>
        ModuleResult.Fail(ModuleErrorCode.PermissionDenied, message);

    private static bool IsRealSystemPath(string path, string prefix) =>
        path.StartsWith(prefix, StringComparison.Ordinal);

    private static string? GetParentDirectory(string path)
    {
        int idx = path.LastIndexOf('/');
        return idx switch
        {
            < 0 => null,
            0 => "/",
            _ => path[..idx]
        };
    }

    private static string GetUToolsVersionString()
    {
        Assembly asm = Assembly.GetEntryAssembly() ?? typeof(LinuxSystemSettingsService).Assembly;
        string? infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            int plus = infoVer.IndexOf('+');
            return plus > 0 ? infoVer[..plus] : infoVer;
        }

        Version? ver = asm.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}" : "0.1.0";
    }

    private sealed class OperationScope(ConcurrentDictionary<Guid, string> map, Guid id) : IDisposable
    {
        public void Dispose() => map.TryRemove(id, out _);
    }
}
