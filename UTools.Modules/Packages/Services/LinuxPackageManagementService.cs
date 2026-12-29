using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Packages.Internal;

namespace UTools.Modules.Packages;

/// <summary>
/// Manages APT/dpkg packages, previews, local .deb inspection, repositories, cleanup, history, and unattended-upgrades.
/// </summary>
public sealed class LinuxPackageManagementService : IPackageManagementService
{
    private const string DpkgListFormat = "${Package}\\t${Version}\\t${Architecture}\\t${Installed-Size}\\t${db:Status-Abbrev}\\t${binary:Summary}\\n";
    private const string DpkgDetailsFormat = "${Package}\\t${Version}\\t${Architecture}\\t${Installed-Size}\\t${db:Status-Abbrev}\\t${Section}\\t${Priority}\\t${Maintainer}\\t${Homepage}\\t${binary:Summary}\\n";
    private const int MaxGpgKeyBytes = 512 * 1024;
    private const string AptKeyringsDir = "/etc/apt/keyrings";
    private static readonly HttpClient KeyDownloadHttpClient = CreateKeyDownloadHttpClient();

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;

    public LinuxPackageManagementService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
    }

    public async Task<ModuleResult<PackageSystemStatusDto>> GetSystemStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var rebootFlagTask = GetPathExistsSafeAsync("/var/run/reboot-required", session, ct);
        var rebootPkgsTask = ReadTextFileSafeAsync("/var/run/reboot-required.pkgs", session, ct);
        var psTask = RunReadCommandAsync("ps", ["-eo", "pid=,comm=,args="], session, ct);
        var auditTask = RunReadCommandAsync(
            "dpkg-query",
            ["-W", "-f=${Package}\\t${db:Status-Abbrev}\\t${Status}\\n"],
            session,
            ct);
        var timestampTask = ReadLastUpdateListTimestampAsync(session, ct);
        var upgradableTask = GetUpgradablePackagesAsync(UpgradableFilter.All, session, ct);
        var heldTask = RunReadCommandAsync("apt-mark", ["showhold"], session, ct);

        await Task.WhenAll(
            rebootFlagTask,
            rebootPkgsTask,
            psTask,
            auditTask,
            timestampTask,
            upgradableTask,
            heldTask).ConfigureAwait(false);

        bool rebootRequired = await rebootFlagTask.ConfigureAwait(false);
        string? rebootPkgsRaw = await rebootPkgsTask.ConfigureAwait(false);
        IReadOnlyList<string> rebootPackages = rebootRequired
            ? AptParsers.ParseNameList(rebootPkgsRaw)
            : Array.Empty<string>();

        CommandResult psResult = await psTask.ConfigureAwait(false);
        string? lockHolder = psResult.IsSuccess
            ? AptParsers.DetectAptLockHolderProcess(psResult.StdOut)
            : null;

        CommandResult auditResult = await auditTask.ConfigureAwait(false);
        bool needsRepair = false;
        string? brokenReason = null;

        if (!auditResult.IsSuccess)
        {
            needsRepair = true;
            brokenReason = !string.IsNullOrWhiteSpace(auditResult.StdErr)
                ? auditResult.StdErr.Trim()
                : "dpkg-query сообщил об ошибке чтения базы пакетов.";
        }
        else
        {
            var brokenPackages = new List<string>();
            foreach (string rawLine in auditResult.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = rawLine.Split('\t', 3);
                if (parts.Length < 2)
                {
                    continue;
                }

                string pkgName = parts[0].Trim();
                string abbrev = parts[1];
                string statusText = parts.Length >= 3 ? parts[2].Trim() : string.Empty;

                if (AptParsers.ParseDpkgStatusAbbrev(abbrev, out _) == PackageInstallState.HalfConfigured)
                {
                    brokenPackages.Add(string.IsNullOrWhiteSpace(statusText) ? pkgName : $"{pkgName} ({statusText})");
                }
            }

            if (brokenPackages.Count > 0)
            {
                needsRepair = true;
                brokenReason = $"Незавершённая установка/настройка пакетов ({brokenPackages.Count}): {string.Join(", ", brokenPackages.Take(12))}{(brokenPackages.Count > 12 ? ", …" : string.Empty)}";
            }
        }

        DateTimeOffset? lastUpdateListAt = await timestampTask.ConfigureAwait(false);

        ModuleResult<IReadOnlyList<UpgradablePackageDto>> upgradableResult = await upgradableTask.ConfigureAwait(false);
        if (!upgradableResult.Succeeded)
        {
            return ModuleResult<PackageSystemStatusDto>.Fail(upgradableResult.ErrorCode, upgradableResult.ErrorMessage!);
        }

        IReadOnlyList<UpgradablePackageDto> upgradable = upgradableResult.Value!;
        int securityCount = upgradable.Count(p => p.IsSecurityUpdate);

        CommandResult heldResult = await heldTask.ConfigureAwait(false);
        int heldCount = heldResult.IsSuccess
            ? AptParsers.ParseNameSet(heldResult.StdOut).Count
            : 0;

        return ModuleResult<PackageSystemStatusDto>.Ok(new PackageSystemStatusDto(
            RebootRequired: rebootRequired,
            RebootRequiredPackages: rebootPackages,
            IsAptLocked: lockHolder is not null,
            LockHolderProcess: lockHolder,
            NeedsDpkgRepair: needsRepair,
            BrokenStateReason: brokenReason,
            LastUpdateListAt: lastUpdateListAt,
            UpgradableCount: upgradable.Count,
            SecurityUpgradableCount: securityCount,
            HeldCount: heldCount));
    }

    public async Task<ModuleResult<IReadOnlyList<UpgradablePackageDto>>> GetUpgradablePackagesAsync(
        UpgradableFilter filter,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var listTask = RunReadCommandAsync("apt", ["list", "--upgradable"], session, ct, TimeSpan.FromSeconds(30));
        var heldTask = RunReadCommandAsync("apt-mark", ["showhold"], session, ct);
        await Task.WhenAll(listTask, heldTask).ConfigureAwait(false);

        CommandResult listResult = await listTask.ConfigureAwait(false);
        if (!listResult.IsSuccess)
        {
            return ModuleResult<IReadOnlyList<UpgradablePackageDto>>.FromCommandResult(
                listResult,
                "Не удалось получить список доступных обновлений APT.");
        }

        CommandResult heldResult = await heldTask.ConfigureAwait(false);
        HashSet<string> heldSet = heldResult.IsSuccess
            ? AptParsers.ParseNameSet(heldResult.StdOut)
            : new HashSet<string>(StringComparer.Ordinal);

        IReadOnlyList<AptListUpgradableRecord> parsedUpgradable = AptParsers.ParseAptListUpgradable(listResult.StdOut);
        if (parsedUpgradable.Count == 0)
        {
            return ModuleResult<IReadOnlyList<UpgradablePackageDto>>.Ok(Array.Empty<UpgradablePackageDto>());
        }

        string[] pkgNames = parsedUpgradable.Select(p => p.Name).Distinct(StringComparer.Ordinal).ToArray();
        var policyTask = FetchPoliciesBatchedAsync(pkgNames, session, ct);
        var summariesTask = FetchDpkgSummariesBatchedAsync(pkgNames, session, ct);
        await Task.WhenAll(policyTask, summariesTask).ConfigureAwait(false);

        Dictionary<string, AptPolicyRecord> policyMap = await policyTask.ConfigureAwait(false);
        Dictionary<string, string?> summaryMap = await summariesTask.ConfigureAwait(false);

        var items = new List<UpgradablePackageDto>(parsedUpgradable.Count);
        foreach (AptListUpgradableRecord row in parsedUpgradable)
        {
            policyMap.TryGetValue(row.Name, out AptPolicyRecord? policy);
            summaryMap.TryGetValue(row.Name, out string? summary);

            bool isHeld = AptParsers.ContainsPackage(heldSet, row.Name, row.Architecture);
            bool isSecurity = AptParsers.IsSecurityOriginText(row.Suites) || (policy?.IsSecurityOrigin ?? false);
            bool isKernelOrSystem = AptParsers.IsKernelOrSystemPackage(row.Name);
            bool isPhased = policy?.IsPhased ?? false;
            string? origin = !string.IsNullOrWhiteSpace(policy?.OriginRepository)
                ? policy.OriginRepository
                : row.Suites;

            var dto = new UpgradablePackageDto(
                Name: row.Name,
                InstalledVersion: row.InstalledVersion,
                CandidateVersion: row.CandidateVersion,
                Architecture: row.Architecture,
                Origin: origin,
                IsSecurityUpdate: isSecurity,
                IsKernelOrSystem: isKernelOrSystem,
                IsHeld: isHeld,
                IsPhased: isPhased,
                Summary: summary);

            bool include = filter switch
            {
                UpgradableFilter.All => true,
                UpgradableFilter.Security => dto.IsSecurityUpdate,
                UpgradableFilter.SystemAndKernel => dto.IsKernelOrSystem,
                UpgradableFilter.Held => dto.IsHeld,
                _ => true
            };

            if (include)
            {
                items.Add(dto);
            }
        }

        return ModuleResult<IReadOnlyList<UpgradablePackageDto>>.Ok(items);
    }

    public async Task<ModuleResult<IReadOnlyList<PackageSummaryDto>>> QueryPackagesAsync(
        PackageQuery query,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(session);

        if (query.Mode == PackageQueryMode.RepositorySearch)
        {
            return await SearchRepositoryPackagesAsync(query.SearchText, session, ct).ConfigureAwait(false);
        }

        var manualTask = RunReadCommandAsync("apt-mark", ["showmanual"], session, ct);
        var heldTask = RunReadCommandAsync("apt-mark", ["showhold"], session, ct);
        var dpkgTask = RunReadCommandAsync("dpkg-query", ["-W", $"-f={DpkgListFormat}"], session, ct, TimeSpan.FromSeconds(30));

        await Task.WhenAll(manualTask, heldTask, dpkgTask).ConfigureAwait(false);

        CommandResult dpkgResult = await dpkgTask.ConfigureAwait(false);
        if (!dpkgResult.IsSuccess)
        {
            return ModuleResult<IReadOnlyList<PackageSummaryDto>>.FromCommandResult(
                dpkgResult,
                "Не удалось получить список пакетов из базы dpkg.");
        }

        CommandResult manualResult = await manualTask.ConfigureAwait(false);
        HashSet<string> manualSet = manualResult.IsSuccess
            ? AptParsers.ParseNameSet(manualResult.StdOut)
            : new HashSet<string>(StringComparer.Ordinal);

        CommandResult heldResult = await heldTask.ConfigureAwait(false);
        HashSet<string> heldSet = heldResult.IsSuccess
            ? AptParsers.ParseNameSet(heldResult.StdOut)
            : new HashSet<string>(StringComparer.Ordinal);

        IReadOnlyList<DpkgPackageRecord> records = AptParsers.ParseDpkgQueryLines(dpkgResult.StdOut, detailedFormat: false);
        string? search = string.IsNullOrWhiteSpace(query.SearchText) ? null : query.SearchText.Trim();

        var results = new List<PackageSummaryDto>();
        foreach (DpkgPackageRecord rec in records)
        {
            if (rec.InstallState is PackageInstallState.NotInstalled or PackageInstallState.ResidualConfig)
            {
                continue;
            }

            bool isManual = AptParsers.ContainsPackage(manualSet, rec.Name, rec.Architecture);
            bool isHeld = rec.IsHeldFromDpkg || AptParsers.ContainsPackage(heldSet, rec.Name, rec.Architecture);

            bool matchesMode = query.Mode switch
            {
                PackageQueryMode.ManualInstalled => isManual,
                PackageQueryMode.Held => isHeld,
                PackageQueryMode.AllInstalled => true,
                _ => true
            };

            if (!matchesMode)
            {
                continue;
            }

            if (search is not null &&
                !rec.Name.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                (rec.Summary is null || !rec.Summary.Contains(search, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            results.Add(new PackageSummaryDto(
                Name: rec.Name,
                Version: rec.Version,
                Architecture: rec.Architecture,
                InstalledSizeKb: rec.InstalledSizeKb,
                InstallState: rec.InstallState,
                IsManual: isManual,
                IsHeld: isHeld,
                Summary: rec.Summary,
                CandidateVersion: null));
        }

        return ModuleResult<IReadOnlyList<PackageSummaryDto>>.Ok(results);
    }

    private async Task<ModuleResult<IReadOnlyList<PackageSummaryDto>>> SearchRepositoryPackagesAsync(
        string? searchText,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!PackageValidation.ValidateSearchQuery(searchText, out string[] patterns, out string? error))
        {
            return ModuleResult<IReadOnlyList<PackageSummaryDto>>.Fail(ModuleErrorCode.ValidationError, error!);
        }

        var args = new List<string>(patterns.Length + 2) { "search", "--" };
        args.AddRange(patterns);

        CommandResult searchResult = await RunReadCommandAsync("apt-cache", args, session, ct, TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        if (!searchResult.IsSuccess)
        {
            return ModuleResult<IReadOnlyList<PackageSummaryDto>>.FromCommandResult(
                searchResult,
                "Ошибка поиска пакетов через apt-cache search.");
        }

        IReadOnlyList<(string Name, string Summary)> rawMatches = AptParsers.ParseAptCacheSearch(searchResult.StdOut);
        if (rawMatches.Count == 0)
        {
            return ModuleResult<IReadOnlyList<PackageSummaryDto>>.Ok(Array.Empty<PackageSummaryDto>());
        }

        string normalizedQuery = searchText!.Trim();
        var topMatches = rawMatches
            .OrderByDescending(m => string.Equals(m.Name, normalizedQuery, StringComparison.OrdinalIgnoreCase))
            .ThenByDescending(m => m.Name.StartsWith(normalizedQuery, StringComparison.OrdinalIgnoreCase))
            .ThenBy(m => m.Name, StringComparer.Ordinal)
            .Take(100)
            .ToArray();

        string[] validNames = topMatches
            .Select(m => m.Name)
            .Where(name => PackageValidation.ValidatePackageName(name, out _))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var manualTask = RunReadCommandAsync("apt-mark", ["showmanual"], session, ct);
        var heldTask = RunReadCommandAsync("apt-mark", ["showhold"], session, ct);
        var dpkgMapTask = FetchDpkgRecordsBatchedAsync(validNames, session, ct);
        var policyMapTask = FetchPoliciesBatchedAsync(validNames, session, ct);

        await Task.WhenAll(manualTask, heldTask, dpkgMapTask, policyMapTask).ConfigureAwait(false);

        CommandResult manualResult = await manualTask.ConfigureAwait(false);
        HashSet<string> manualSet = manualResult.IsSuccess ? AptParsers.ParseNameSet(manualResult.StdOut) : new HashSet<string>(StringComparer.Ordinal);

        CommandResult heldResult = await heldTask.ConfigureAwait(false);
        HashSet<string> heldSet = heldResult.IsSuccess ? AptParsers.ParseNameSet(heldResult.StdOut) : new HashSet<string>(StringComparer.Ordinal);

        Dictionary<string, DpkgPackageRecord> dpkgMap = await dpkgMapTask.ConfigureAwait(false);
        Dictionary<string, AptPolicyRecord> policyMap = await policyMapTask.ConfigureAwait(false);

        var items = new List<PackageSummaryDto>(topMatches.Length);
        foreach ((string name, string searchSummary) in topMatches)
        {
            dpkgMap.TryGetValue(name, out DpkgPackageRecord? dpkgRec);
            policyMap.TryGetValue(name, out AptPolicyRecord? policyRec);

            PackageInstallState state = dpkgRec?.InstallState ?? PackageInstallState.NotInstalled;
            bool isManual = dpkgRec is not null && AptParsers.ContainsPackage(manualSet, name, dpkgRec.Architecture);
            bool isHeld = (dpkgRec?.IsHeldFromDpkg ?? false) || AptParsers.ContainsPackage(heldSet, name, dpkgRec?.Architecture);
            string? candidate = policyRec?.CandidateVersion;
            string version = dpkgRec is not null && state != PackageInstallState.NotInstalled && !string.IsNullOrWhiteSpace(dpkgRec.Version)
                ? dpkgRec.Version
                : (candidate ?? string.Empty);

            items.Add(new PackageSummaryDto(
                Name: name,
                Version: version,
                Architecture: dpkgRec?.Architecture,
                InstalledSizeKb: dpkgRec?.InstalledSizeKb ?? 0,
                InstallState: state,
                IsManual: isManual,
                IsHeld: isHeld,
                Summary: dpkgRec?.Summary ?? searchSummary,
                CandidateVersion: candidate));
        }

        return ModuleResult<IReadOnlyList<PackageSummaryDto>>.Ok(items);
    }

    public async Task<ModuleResult<PackageDetailsDto>> GetPackageDetailsAsync(
        string packageName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!PackageValidation.ValidatePackageName(packageName, out string? error))
        {
            return ModuleResult<PackageDetailsDto>.Fail(ModuleErrorCode.ValidationError, error!);
        }

        var dpkgTask = RunReadCommandAsync("dpkg-query", ["-W", $"-f={DpkgDetailsFormat}", "--", packageName], session, ct);
        var showTask = RunReadCommandAsync("apt-cache", ["show", "--", packageName], session, ct);
        var policyTask = RunReadCommandAsync("apt-cache", ["policy", "--", packageName], session, ct);
        var manualTask = RunReadCommandAsync("apt-mark", ["showmanual"], session, ct);
        var heldTask = RunReadCommandAsync("apt-mark", ["showhold"], session, ct);

        await Task.WhenAll(dpkgTask, showTask, policyTask, manualTask, heldTask).ConfigureAwait(false);

        CommandResult dpkgResult = await dpkgTask.ConfigureAwait(false);
        CommandResult showResult = await showTask.ConfigureAwait(false);
        CommandResult policyResult = await policyTask.ConfigureAwait(false);

        if (policyResult.FailureKind is CommandFailureKind.TimedOut or CommandFailureKind.Cancelled or CommandFailureKind.CommandNotFound)
        {
            return ModuleResult<PackageDetailsDto>.FromCommandResult(policyResult, $"Не удалось получить информацию о пакете '{packageName}'.");
        }

        DpkgPackageRecord? dpkgRec = dpkgResult.IsSuccess
            ? AptParsers.ParseDpkgQueryLines(dpkgResult.StdOut, detailedFormat: true).FirstOrDefault()
            : null;

        Dictionary<string, AptPolicyRecord> policies = policyResult.IsSuccess
            ? AptParsers.ParseAptCachePolicy(policyResult.StdOut)
            : new Dictionary<string, AptPolicyRecord>(StringComparer.Ordinal);
        policies.TryGetValue(packageName, out AptPolicyRecord? policyRec);
        policyRec ??= policies.Values.FirstOrDefault();

        IReadOnlyList<Dictionary<string, string>> showStanzas = showResult.IsSuccess
            ? AptParsers.ParseDebianControlStanzas(showResult.StdOut)
            : Array.Empty<Dictionary<string, string>>();

        if (dpkgRec is null && showStanzas.Count == 0 && policyRec is null)
        {
            return ModuleResult<PackageDetailsDto>.Fail(ModuleErrorCode.NotFound, $"Пакет '{packageName}' не найден.");
        }

        string? targetVersion = policyRec?.CandidateVersion ?? policyRec?.InstalledVersion ?? dpkgRec?.Version;
        Dictionary<string, string>? showStanza = null;
        if (targetVersion is not null)
        {
            showStanza = showStanzas.FirstOrDefault(s =>
                s.TryGetValue("Version", out string? ver) &&
                string.Equals(ver.Trim(), targetVersion, StringComparison.Ordinal));
        }

        showStanza ??= showStanzas.FirstOrDefault();

        string? showDescriptionRaw = showStanza is not null && showStanza.TryGetValue("Description", out string? descVal)
            ? descVal
            : null;
        (string? showSummary, string? fullDescription) = AptParsers.SplitDebianDescription(showDescriptionRaw);

        string? arch = dpkgRec?.Architecture;
        if (arch is null && showStanza is not null && showStanza.TryGetValue("Architecture", out string? sArch))
        {
            arch = sArch.Trim();
        }

        long sizeKb = dpkgRec?.InstalledSizeKb ?? 0;
        if (sizeKb == 0 && showStanza is not null && showStanza.TryGetValue("Installed-Size", out string? sSize))
        {
            long.TryParse(sSize.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out sizeKb);
        }

        string? section = dpkgRec?.Section ?? GetField(showStanza, "Section");
        string? priority = dpkgRec?.Priority ?? GetField(showStanza, "Priority");
        string? maintainer = dpkgRec?.Maintainer ?? GetField(showStanza, "Maintainer");
        string? homepage = dpkgRec?.Homepage ?? GetField(showStanza, "Homepage");
        string? dependsRaw = GetField(showStanza, "Depends");
        IReadOnlyList<string> depends = AptParsers.ParseDependsList(dependsRaw);

        CommandResult manualResult = await manualTask.ConfigureAwait(false);
        HashSet<string> manualSet = manualResult.IsSuccess ? AptParsers.ParseNameSet(manualResult.StdOut) : new HashSet<string>(StringComparer.Ordinal);

        CommandResult heldResult = await heldTask.ConfigureAwait(false);
        HashSet<string> heldSet = heldResult.IsSuccess ? AptParsers.ParseNameSet(heldResult.StdOut) : new HashSet<string>(StringComparer.Ordinal);

        PackageInstallState installState = dpkgRec?.InstallState ?? PackageInstallState.NotInstalled;
        string? installedVersion = installState != PackageInstallState.NotInstalled
            ? (string.IsNullOrWhiteSpace(dpkgRec?.Version) ? policyRec?.InstalledVersion : dpkgRec.Version)
            : null;

        bool isManual = dpkgRec is not null && AptParsers.ContainsPackage(manualSet, packageName, arch);
        bool isHeld = (dpkgRec?.IsHeldFromDpkg ?? false) || AptParsers.ContainsPackage(heldSet, packageName, arch);

        return ModuleResult<PackageDetailsDto>.Ok(new PackageDetailsDto(
            Name: packageName,
            InstalledVersion: installedVersion,
            CandidateVersion: policyRec?.CandidateVersion,
            Architecture: arch,
            InstalledSizeKb: sizeKb,
            InstallState: installState,
            IsManual: isManual,
            IsHeld: isHeld,
            Section: section,
            Priority: priority,
            Maintainer: maintainer,
            Homepage: homepage,
            OriginRepository: policyRec?.OriginRepository,
            Summary: dpkgRec?.Summary ?? showSummary,
            Description: fullDescription ?? dpkgRec?.Summary,
            Depends: depends,
            PolicyText: policyRec?.PolicyText));
    }

    public async Task<ModuleResult<IReadOnlyList<PackageFileEntryDto>>> GetPackageFilesAsync(
        string packageName,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!PackageValidation.ValidatePackageName(packageName, out string? error))
        {
            return ModuleResult<IReadOnlyList<PackageFileEntryDto>>.Fail(ModuleErrorCode.ValidationError, error!);
        }

        CommandResult result = await RunReadCommandAsync("dpkg", ["-L", "--", packageName], session, ct).ConfigureAwait(false);
        if (!result.IsSuccess)
        {
            if (result.StdErr.Contains("is not installed", StringComparison.OrdinalIgnoreCase))
            {
                return ModuleResult<IReadOnlyList<PackageFileEntryDto>>.Fail(
                    ModuleErrorCode.NotFound,
                    $"Пакет '{packageName}' не установлен.");
            }

            return ModuleResult<IReadOnlyList<PackageFileEntryDto>>.FromCommandResult(
                result,
                $"Не удалось получить список файлов пакета '{packageName}'.");
        }

        return ModuleResult<IReadOnlyList<PackageFileEntryDto>>.Ok(AptParsers.ParseDpkgListFiles(result.StdOut));
    }

    public async Task<ModuleResult<PackageOperationPreviewDto>> PreviewOperationAsync(
        PackageOperationPreviewRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        var args = new List<string> { "-s", "-y", "-o", "Debug::NoLocking=true" };
        bool isDebInstall = false;

        switch (request.Action)
        {
            case PackageOperationPreviewAction.Install:
                if (!PackageValidation.ValidatePackageList(request.Packages, out IReadOnlyList<string> installPkgs, out string? installErr))
                {
                    return ModuleResult<PackageOperationPreviewDto>.Fail(ModuleErrorCode.ValidationError, installErr!);
                }

                args.Add("install");
                args.Add("--");
                args.AddRange(installPkgs);
                break;

            case PackageOperationPreviewAction.Upgrade:
                if (!PackageValidation.ValidatePackageList(request.Packages, out IReadOnlyList<string> upgradePkgs, out string? upgradeErr))
                {
                    return ModuleResult<PackageOperationPreviewDto>.Fail(ModuleErrorCode.ValidationError, upgradeErr!);
                }

                args.Add("install");
                args.Add("--only-upgrade");
                args.Add("--");
                args.AddRange(upgradePkgs);
                break;

            case PackageOperationPreviewAction.UpgradeAll:
                args.Add("--with-new-pkgs");
                args.Add("upgrade");
                break;

            case PackageOperationPreviewAction.FullUpgrade:
                args.Add("dist-upgrade");
                break;

            case PackageOperationPreviewAction.Remove:
                if (!PackageValidation.ValidatePackageList(request.Packages, out IReadOnlyList<string> removePkgs, out string? removeErr))
                {
                    return ModuleResult<PackageOperationPreviewDto>.Fail(ModuleErrorCode.ValidationError, removeErr!);
                }

                args.Add("remove");
                args.Add("--");
                args.AddRange(removePkgs);
                break;

            case PackageOperationPreviewAction.Purge:
                if (!PackageValidation.ValidatePackageList(request.Packages, out IReadOnlyList<string> purgePkgs, out string? purgeErr))
                {
                    return ModuleResult<PackageOperationPreviewDto>.Fail(ModuleErrorCode.ValidationError, purgeErr!);
                }

                args.Add("purge");
                args.Add("--");
                args.AddRange(purgePkgs);
                break;

            case PackageOperationPreviewAction.Autoremove:
                args.Add("autoremove");
                break;

            case PackageOperationPreviewAction.InstallDeb:
                if (!PackageValidation.ValidateDebFilePath(request.DebFilePath, out string? debErr))
                {
                    return ModuleResult<PackageOperationPreviewDto>.Fail(ModuleErrorCode.ValidationError, debErr!);
                }

                isDebInstall = true;
                args.Add("install");
                args.Add("--");
                args.Add(request.DebFilePath!);
                break;

            default:
                return ModuleResult<PackageOperationPreviewDto>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Неизвестный тип предпросмотра операции: {request.Action}.");
        }

        CommandResult simResult = await RunReadCommandAsync("apt-get", args, session, ct, TimeSpan.FromSeconds(45)).ConfigureAwait(false);
        if (!simResult.IsSuccess && simResult.FailureKind == CommandFailureKind.PermissionDenied)
        {
            if (isDebInstall && session.Mode == ExecutionContextMode.UserSession)
            {
                simResult = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "apt-get",
                        Arguments = args,
                        PrivilegeMode = CommandPrivilegeMode.AsSessionUser,
                        ForceEnglishLocale = true,
                        Timeout = TimeSpan.FromSeconds(45)
                    },
                    session,
                    ct).ConfigureAwait(false);
            }

            if (!simResult.IsSuccess &&
                simResult.FailureKind == CommandFailureKind.PermissionDenied &&
                (session.Mode == ExecutionContextMode.CurrentProcess ||
                 session.Capabilities is null ||
                 session.Capabilities.CanSudo))
            {
                simResult = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "apt-get",
                        Arguments = args,
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                        ForceEnglishLocale = true,
                        Timeout = TimeSpan.FromSeconds(45)
                    },
                    session,
                    ct).ConfigureAwait(false);
            }
        }

        if (simResult.FailureKind is CommandFailureKind.TimedOut or CommandFailureKind.Cancelled or CommandFailureKind.CommandNotFound or CommandFailureKind.AuthenticationFailed)
        {
            return ModuleResult<PackageOperationPreviewDto>.FromCommandResult(
                simResult,
                "Не удалось выполнить симуляцию операции apt-get -s.");
        }

        string combined = string.IsNullOrWhiteSpace(simResult.StdErr)
            ? simResult.StdOut
            : (string.IsNullOrWhiteSpace(simResult.StdOut) ? simResult.StdErr : $"{simResult.StdOut.TrimEnd()}\n{simResult.StdErr.TrimStart()}");

        PackageOperationPreviewDto preview = AptParsers.ParseSimulationOutput(combined, simResult.IsSuccess);
        return ModuleResult<PackageOperationPreviewDto>.Ok(preview);
    }

    public async Task<ModuleResult<DebPackageInfoDto>> InspectDebFileAsync(
        string debFilePath,
        bool includeInstallPreview,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!PackageValidation.ValidateDebFilePath(debFilePath, out string? error))
        {
            return ModuleResult<DebPackageInfoDto>.Fail(ModuleErrorCode.ValidationError, error!);
        }

        LinuxPathMetadata meta;
        try
        {
            meta = await _fileAccessor.GetPathMetadataAsync(debFilePath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException) when (session.Mode == ExecutionContextMode.UserSession)
        {
            meta = await _fileAccessor.GetPathMetadataAsync(debFilePath, session, CommandPrivilegeMode.AsSessionUser, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ModuleResult<DebPackageInfoDto>.Fail(ModuleErrorCode.PermissionDenied, ex.Message);
        }

        if (!meta.Exists)
        {
            return ModuleResult<DebPackageInfoDto>.Fail(ModuleErrorCode.NotFound, $"Файл '{debFilePath}' не найден.");
        }

        if (meta.Kind != LinuxPathKind.RegularFile)
        {
            return ModuleResult<DebPackageInfoDto>.Fail(ModuleErrorCode.ValidationError, $"Путь '{debFilePath}' не является обычным файлом.");
        }

        CommandResult fieldsResult = await RunReadCommandAsync("dpkg-deb", ["-f", "--", debFilePath], session, ct).ConfigureAwait(false);
        if (!fieldsResult.IsSuccess &&
            fieldsResult.FailureKind == CommandFailureKind.PermissionDenied &&
            session.Mode == ExecutionContextMode.UserSession)
        {
            fieldsResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "dpkg-deb",
                    Arguments = ["-f", "--", debFilePath],
                    PrivilegeMode = CommandPrivilegeMode.AsSessionUser,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(15)
                },
                session,
                ct).ConfigureAwait(false);
        }

        if (!fieldsResult.IsSuccess)
        {
            return ModuleResult<DebPackageInfoDto>.FromCommandResult(fieldsResult, $"Не удалось прочитать метаданные файла '{debFilePath}'.");
        }

        PackageOperationPreviewDto? installPreview = null;
        if (includeInstallPreview)
        {
            ModuleResult<PackageOperationPreviewDto> previewRes = await PreviewOperationAsync(
                new PackageOperationPreviewRequest(PackageOperationPreviewAction.InstallDeb, DebFilePath: debFilePath),
                session,
                ct).ConfigureAwait(false);

            if (previewRes.Succeeded)
            {
                installPreview = previewRes.Value;
            }
            else
            {
                installPreview = new PackageOperationPreviewDto(
                    false,
                    Array.Empty<string>(),
                    Array.Empty<string>(),
                    Array.Empty<string>(),
                    Array.Empty<string>(),
                    Array.Empty<string>(),
                    null,
                    null,
                    previewRes.ErrorMessage ?? "Simulation failed.",
                    previewRes.ErrorMessage ?? string.Empty);
            }
        }

        DebPackageInfoDto? info = AptParsers.ParseDebPackageInfo(debFilePath, fieldsResult.StdOut, installPreview);
        if (info is null)
        {
            return ModuleResult<DebPackageInfoDto>.Fail(
                ModuleErrorCode.ValidationError,
                $"Файл '{debFilePath}' не является корректным Debian-пакетом.");
        }

        return ModuleResult<DebPackageInfoDto>.Ok(info);
    }

    public async Task<ModuleResult> SetPackageHoldAsync(
        string packageName,
        bool hold,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!PackageValidation.ValidatePackageName(packageName, out string? error))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, error!);
        }

        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "apt-mark",
                Arguments = [hold ? "hold" : "unhold", "--", packageName],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(
            result,
            hold
                ? $"Не удалось зафиксировать версию пакета '{packageName}'."
                : $"Не удалось снять фиксацию версии пакета '{packageName}'.");
    }

    public async Task<ModuleResult> SetPackageManualAsync(
        string packageName,
        bool manual,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!PackageValidation.ValidatePackageName(packageName, out string? error))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, error!);
        }

        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "apt-mark",
                Arguments = [manual ? "manual" : "auto", "--", packageName],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromCommandResult(
            result,
            manual
                ? $"Не удалось пометить пакет '{packageName}' как установленный вручную."
                : $"Не удалось пометить пакет '{packageName}' как автоматическую зависимость.");
    }

    public async Task<ModuleResult<PackageCleanupSummaryDto>> GetCleanupSummaryAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var autoremoveTask = PreviewOperationAsync(
            new PackageOperationPreviewRequest(PackageOperationPreviewAction.Autoremove),
            session,
            ct);
        var cacheTask = RunReadCommandAsync(
            "find",
            ["/var/cache/apt/archives", "-maxdepth", "1", "-type", "f", "-name", "*.deb", "-printf", "%s\\n"],
            session,
            ct);
        var dpkgTask = RunReadCommandAsync(
            "dpkg-query",
            ["-W", "-f=${Package}\\t${db:Status-Abbrev}\\n"],
            session,
            ct);

        await Task.WhenAll(autoremoveTask, cacheTask, dpkgTask).ConfigureAwait(false);

        ModuleResult<PackageOperationPreviewDto> autoremoveResult = await autoremoveTask.ConfigureAwait(false);
        IReadOnlyList<string> autoremovePackages = autoremoveResult.Succeeded && autoremoveResult.Value is not null
            ? autoremoveResult.Value.ToRemove.Concat(autoremoveResult.Value.ToPurge).Distinct(StringComparer.Ordinal).ToArray()
            : Array.Empty<string>();

        CommandResult cacheResult = await cacheTask.ConfigureAwait(false);
        long cacheBytes = 0;
        int cacheDebCount = 0;
        if (cacheResult.IsSuccess && !string.IsNullOrWhiteSpace(cacheResult.StdOut))
        {
            foreach (string line in cacheResult.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (long.TryParse(line, NumberStyles.Integer, CultureInfo.InvariantCulture, out long fileBytes))
                {
                    cacheBytes += fileBytes;
                    cacheDebCount++;
                }
            }
        }

        CommandResult dpkgResult = await dpkgTask.ConfigureAwait(false);
        var residualConfigs = new List<string>();
        if (dpkgResult.IsSuccess && !string.IsNullOrWhiteSpace(dpkgResult.StdOut))
        {
            foreach (string line in dpkgResult.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = line.Split('\t', 2);
                if (parts.Length == 2 &&
                    AptParsers.ParseDpkgStatusAbbrev(parts[1], out _) == PackageInstallState.ResidualConfig)
                {
                    string pkg = parts[0].Trim();
                    if (!string.IsNullOrEmpty(pkg))
                    {
                        residualConfigs.Add(pkg);
                    }
                }
            }
        }

        return ModuleResult<PackageCleanupSummaryDto>.Ok(new PackageCleanupSummaryDto(
            AutoremovePackages: autoremovePackages,
            CacheBytes: cacheBytes,
            CacheDebCount: cacheDebCount,
            ResidualConfigPackages: residualConfigs));
    }

    public async Task<ModuleResult<IReadOnlyList<AptRepositoryDto>>> GetRepositoriesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var filePaths = new List<string>();
        if (await GetPathExistsSafeAsync("/etc/apt/sources.list", session, ct).ConfigureAwait(false))
        {
            filePaths.Add("/etc/apt/sources.list");
        }

        CommandResult findResult = await RunReadCommandAsync(
            "find",
            ["/etc/apt/sources.list.d", "-maxdepth", "1", "-type", "f", "(", "-name", "*.list", "-o", "-name", "*.sources", ")"],
            session,
            ct).ConfigureAwait(false);

        if (findResult.IsSuccess && !string.IsNullOrWhiteSpace(findResult.StdOut))
        {
            string[] extraFiles = findResult.StdOut
                .Replace("\r\n", "\n", StringComparison.Ordinal)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .OrderBy(p => p, StringComparer.Ordinal)
                .ToArray();
            filePaths.AddRange(extraFiles);
        }

        var entries = new List<AptRepositoryDto>();
        foreach (string path in filePaths)
        {
            string? content = await ReadTextFileSafeAsync(path, session, ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(content))
            {
                entries.AddRange(AptParsers.ParseAptSourceFile(path, content));
            }
        }

        return ModuleResult<IReadOnlyList<AptRepositoryDto>>.Ok(entries);
    }

    public async Task<ModuleResult> SetRepositoryEnabledAsync(
        string entryId,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!AptParsers.TryParseRepositoryEntryId(entryId, out string filePath, out _, out _))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, $"Некорректный идентификатор репозитория '{entryId}'.");
        }

        string? content;
        try
        {
            content = await _fileAccessor.ReadTextFileAsync(filePath, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            try
            {
                content = await _fileAccessor.ReadTextFileAsync(filePath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException ex)
            {
                return ModuleResult.Fail(ModuleErrorCode.PermissionDenied, ex.Message);
            }
        }

        if (content is null)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Файл репозитория '{filePath}' не найден.");
        }

        if (!AptParsers.TryToggleAptSourceEntry(filePath, content, entryId, enabled, out string updatedContent, out string? toggleErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, toggleErr!);
        }

        FileWriteResult writeResult = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: filePath,
                Content: updatedContent,
                OctalPermissions: "0644",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromFileWriteResult(writeResult, $"Не удалось обновить файл репозитория '{filePath}'.");
    }

    public async Task<ModuleResult<AptRepositoryDto>> AddCustomRepositoryAsync(
        AddAptRepositoryRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!PackageValidation.ValidateAddRepositoryRequest(request, out string? error))
        {
            return ModuleResult<AptRepositoryDto>.Fail(ModuleErrorCode.ValidationError, error!);
        }

        string targetPath = PackageValidation.BuildCustomUtoolsRepoPath(request.NameSlug);
        string legacyPath = PackageValidation.BuildCustomUtoolsLegacyListPath(request.NameSlug);
        if (await GetPathExistsSafeAsync(targetPath, session, ct).ConfigureAwait(false) ||
            await GetPathExistsSafeAsync(legacyPath, session, ct).ConfigureAwait(false))
        {
            return ModuleResult<AptRepositoryDto>.Fail(
                ModuleErrorCode.AlreadyExists,
                $"Пользовательский репозиторий '{request.NameSlug}' уже существует.");
        }

        string? resolvedSignedByPath = null;
        string? managedKeyringPath = null;

        if (!string.IsNullOrWhiteSpace(request.GpgKeySource))
        {
            string keySource = request.GpgKeySource.Trim();
            if (keySource.StartsWith('/'))
            {
                LinuxPathMetadata keyMeta;
                try
                {
                    keyMeta = await GetPathMetadataWithSudoFallbackAsync(keySource, session, ct).ConfigureAwait(false);
                }
                catch (UnauthorizedAccessException ex)
                {
                    return ModuleResult<AptRepositoryDto>.Fail(ModuleErrorCode.PermissionDenied, ex.Message);
                }

                if (!keyMeta.Exists || keyMeta.Kind is not (LinuxPathKind.RegularFile or LinuxPathKind.Symlink))
                {
                    return ModuleResult<AptRepositoryDto>.Fail(
                        ModuleErrorCode.NotFound,
                        $"Файл GPG-ключа '{keySource}' не найден.");
                }

                resolvedSignedByPath = keySource;
            }
            else
            {
                (byte[]? keyBytes, ModuleErrorCode? dlErrCode, string? dlErrMsg) =
                    await DownloadKeyBytesAsync(keySource, ct).ConfigureAwait(false);
                if (keyBytes is null)
                {
                    return ModuleResult<AptRepositoryDto>.Fail(
                        dlErrCode ?? ModuleErrorCode.CommandFailed,
                        dlErrMsg ?? "Не удалось загрузить GPG-ключ.");
                }

                if (!AptParsers.TryClassifyOpenPgpPublicKey(
                        keyBytes,
                        out bool isAsciiArmored,
                        out string? normalizedArmoredText,
                        out string? keyErr))
                {
                    return ModuleResult<AptRepositoryDto>.Fail(
                        ModuleErrorCode.ValidationError,
                        keyErr ?? "Загруженный файл не является корректным публичным GPG-ключом.");
                }

                FileWriteResult dirResult = await _fileAccessor.EnsureDirectoryAsync(
                    AptKeyringsDir,
                    "0755",
                    "root",
                    "root",
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    ct).ConfigureAwait(false);

                if (!dirResult.Success)
                {
                    return ModuleResult<AptRepositoryDto>.FromFileWriteResult(
                        dirResult,
                        $"Не удалось создать каталог '{AptKeyringsDir}'.");
                }

                string keyringPath = PackageValidation.BuildCustomUtoolsKeyringPath(request.NameSlug, isAsciiArmored);
                FileWriteResult keyWriteResult = isAsciiArmored
                    ? await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(
                            TargetPath: keyringPath,
                            Content: normalizedArmoredText!,
                            OctalPermissions: "0644",
                            OwnerUser: "root",
                            OwnerGroup: "root",
                            PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                        session,
                        ct).ConfigureAwait(false)
                    : await WriteBinaryFileAtomicAsync(keyringPath, keyBytes, session, ct).ConfigureAwait(false);

                if (!keyWriteResult.Success)
                {
                    return ModuleResult<AptRepositoryDto>.FromFileWriteResult(
                        keyWriteResult,
                        $"Не удалось сохранить GPG-ключ в '{keyringPath}'.");
                }

                managedKeyringPath = keyringPath;
                resolvedSignedByPath = keyringPath;
            }
        }

        string content = AptParsers.BuildCustomSourcesFileContent(request, resolvedSignedByPath);
        FileWriteResult writeResult = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: targetPath,
                Content: content,
                OctalPermissions: "0644",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!writeResult.Success)
        {
            if (managedKeyringPath is not null)
            {
                await TryDeleteFileBestEffortAsync(managedKeyringPath, session).ConfigureAwait(false);
            }

            return ModuleResult<AptRepositoryDto>.FromFileWriteResult(
                writeResult,
                $"Не удалось создать файл репозитория '{targetPath}'.");
        }

        AptRepositoryDto created = AptParsers.ParseAptSourceFile(targetPath, content).First();
        return ModuleResult<AptRepositoryDto>.Ok(created);
    }

    public async Task<ModuleResult> RemoveCustomRepositoryAsync(
        string filePath,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (string.IsNullOrWhiteSpace(filePath) || filePath.Contains("..", StringComparison.Ordinal))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Некорректный путь к файлу репозитория.");
        }

        foreach (char c in filePath)
        {
            if (char.IsControl(c))
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Путь к файлу содержит управляющие символы.");
            }
        }

        if (!PackageValidation.IsCustomUtoolsRepoPath(filePath))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ProtectedResource,
                "Удаление разрешено только для пользовательских файлов /etc/apt/sources.list.d/utools-<slug>.sources/.list.");
        }

        bool exists = await GetPathExistsSafeAsync(filePath, session, ct).ConfigureAwait(false);
        if (!exists)
        {
            return ModuleResult.Fail(ModuleErrorCode.NotFound, $"Файл репозитория '{filePath}' не найден.");
        }

        FileWriteResult deleteResult = await _fileAccessor.DeleteFileAsync(
            filePath,
            session,
            CommandPrivilegeMode.RequireSudo,
            ct).ConfigureAwait(false);

        if (!deleteResult.Success)
        {
            return ModuleResult.FromFileWriteResult(deleteResult, $"Не удалось удалить файл репозитория '{filePath}'.");
        }

        if (PackageValidation.TryExtractCustomUtoolsRepoSlug(filePath, out string slug))
        {
            await TryDeleteManagedKeyringIfExistsAsync(
                PackageValidation.BuildCustomUtoolsKeyringPath(slug, isAsciiArmored: false),
                session,
                ct).ConfigureAwait(false);
            await TryDeleteManagedKeyringIfExistsAsync(
                PackageValidation.BuildCustomUtoolsKeyringPath(slug, isAsciiArmored: true),
                session,
                ct).ConfigureAwait(false);
        }

        return ModuleResult.Ok();
    }

    public async Task<ModuleResult<AutoUpdateSettingsDto>> GetAutoUpdateSettingsAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var installedTask = IsPackageInstalledAsync("unattended-upgrades", session, ct);
        var conf20Task = ReadTextFileSafeAsync("/etc/apt/apt.conf.d/20auto-upgrades", session, ct);
        var conf50Task = ReadTextFileSafeAsync("/etc/apt/apt.conf.d/50unattended-upgrades", session, ct);
        var conf52Task = ReadTextFileSafeAsync("/etc/apt/apt.conf.d/52utools-unattended", session, ct);
        var timerTask = RunReadCommandAsync("systemctl", ["is-active", "apt-daily.timer", "apt-daily-upgrade.timer"], session, ct);

        await Task.WhenAll(installedTask, conf20Task, conf50Task, conf52Task, timerTask).ConfigureAwait(false);

        bool isInstalled = await installedTask.ConfigureAwait(false);
        string? conf20 = await conf20Task.ConfigureAwait(false);
        string? conf50 = await conf50Task.ConfigureAwait(false);
        string? conf52 = await conf52Task.ConfigureAwait(false);

        CommandResult timerRes = await timerTask.ConfigureAwait(false);
        bool timersActive = timerRes.StdOut
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(line => string.Equals(line, "active", StringComparison.OrdinalIgnoreCase));

        AutoUpdateSettingsDto settings = AptParsers.ParseAutoUpdateSettings(
            isInstalled,
            timersActive,
            conf20,
            conf50,
            conf52);

        return ModuleResult<AutoUpdateSettingsDto>.Ok(settings);
    }

    public async Task<ModuleResult> UpdateAutoUpdateSettingsAsync(
        UpdateAutoUpdateSettingsRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (request.UpdatePackageListsDays < 0 || request.UpdatePackageListsDays > 365 ||
            request.DownloadUpgradeableDays < 0 || request.DownloadUpgradeableDays > 365)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.ValidationError,
                "Интервал обновления списков и загрузки пакетов должен быть от 0 до 365 дней.");
        }

        if (!PackageValidation.ValidateRebootTime(request.AutomaticRebootTime, out string normalizedTime, out string? timeErr))
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, timeErr!);
        }

        bool isInstalled = await IsPackageInstalledAsync("unattended-upgrades", session, ct).ConfigureAwait(false);
        if (!isInstalled)
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                "Пакет unattended-upgrades не установлен в системе.");
        }

        string conf20Content = AptParsers.Serialize20AutoUpgrades(request);
        string conf52Content = AptParsers.Serialize52UtoolsUnattended(request, normalizedTime);

        FileWriteResult write20 = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: "/etc/apt/apt.conf.d/20auto-upgrades",
                Content: conf20Content,
                OctalPermissions: "0644",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        if (!write20.Success)
        {
            return ModuleResult.FromFileWriteResult(write20, "Не удалось обновить /etc/apt/apt.conf.d/20auto-upgrades.");
        }

        FileWriteResult write52 = await _fileAccessor.WriteTextFileAtomicAsync(
            new AtomicFileWriteRequest(
                TargetPath: "/etc/apt/apt.conf.d/52utools-unattended",
                Content: conf52Content,
                OctalPermissions: "0644",
                OwnerUser: "root",
                OwnerGroup: "root",
                PrivilegeMode: CommandPrivilegeMode.RequireSudo),
            session,
            ct).ConfigureAwait(false);

        return ModuleResult.FromFileWriteResult(write52, "Не удалось обновить /etc/apt/apt.conf.d/52utools-unattended.");
    }

    public async Task<ModuleResult<IReadOnlyList<AptHistoryEntryDto>>> GetHistoryAsync(
        int maxEntries,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (maxEntries <= 0)
        {
            return ModuleResult<IReadOnlyList<AptHistoryEntryDto>>.Fail(
                ModuleErrorCode.ValidationError,
                "Количество записей истории должно быть положительным.");
        }

        string? content;
        try
        {
            content = await _fileAccessor.ReadTextFileAsync("/var/log/apt/history.log", session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            try
            {
                content = await _fileAccessor.ReadTextFileAsync("/var/log/apt/history.log", session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException ex)
            {
                return ModuleResult<IReadOnlyList<AptHistoryEntryDto>>.Fail(ModuleErrorCode.PermissionDenied, ex.Message);
            }
        }
        catch (TimeoutException ex)
        {
            return ModuleResult<IReadOnlyList<AptHistoryEntryDto>>.Fail(ModuleErrorCode.TimedOut, ex.Message);
        }
        catch (OperationCanceledException ex)
        {
            return ModuleResult<IReadOnlyList<AptHistoryEntryDto>>.Fail(ModuleErrorCode.Cancelled, ex.Message);
        }

        if (string.IsNullOrWhiteSpace(content))
        {
            return ModuleResult<IReadOnlyList<AptHistoryEntryDto>>.Ok(Array.Empty<AptHistoryEntryDto>());
        }

        return ModuleResult<IReadOnlyList<AptHistoryEntryDto>>.Ok(AptParsers.ParseAptHistoryLog(content, maxEntries));
    }

    private async Task<Dictionary<string, AptPolicyRecord>> FetchPoliciesBatchedAsync(
        string[] pkgNames,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var map = new Dictionary<string, AptPolicyRecord>(StringComparer.Ordinal);
        foreach (string[] batch in pkgNames.Chunk(100))
        {
            var args = new List<string>(batch.Length + 2) { "policy", "--" };
            args.AddRange(batch);
            CommandResult result = await RunReadCommandAsync("apt-cache", args, session, ct, TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            if (!result.IsSuccess)
            {
                continue;
            }

            foreach (var (key, value) in AptParsers.ParseAptCachePolicy(result.StdOut))
            {
                map[key] = value;
            }
        }

        return map;
    }

    private async Task<Dictionary<string, string?>> FetchDpkgSummariesBatchedAsync(
        string[] pkgNames,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var map = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (string[] batch in pkgNames.Chunk(100))
        {
            var args = new List<string>(batch.Length + 3) { "-W", "-f=${Package}\\t${binary:Summary}\\n", "--" };
            args.AddRange(batch);
            CommandResult result = await RunReadCommandAsync("dpkg-query", args, session, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(result.StdOut))
            {
                continue;
            }

            foreach (string line in result.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = line.Split('\t', 2);
                if (parts.Length >= 1 && !string.IsNullOrWhiteSpace(parts[0]))
                {
                    map[parts[0].Trim()] = parts.Length == 2 && !string.IsNullOrWhiteSpace(parts[1]) ? parts[1].Trim() : null;
                }
            }
        }

        return map;
    }

    private async Task<Dictionary<string, DpkgPackageRecord>> FetchDpkgRecordsBatchedAsync(
        string[] pkgNames,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var map = new Dictionary<string, DpkgPackageRecord>(StringComparer.Ordinal);
        foreach (string[] batch in pkgNames.Chunk(100))
        {
            var args = new List<string>(batch.Length + 3) { "-W", $"-f={DpkgListFormat}", "--" };
            args.AddRange(batch);
            CommandResult result = await RunReadCommandAsync("dpkg-query", args, session, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(result.StdOut))
            {
                continue;
            }

            foreach (DpkgPackageRecord rec in AptParsers.ParseDpkgQueryLines(result.StdOut, detailedFormat: false))
            {
                map[rec.Name] = rec;
            }
        }

        return map;
    }

    private async Task<bool> IsPackageInstalledAsync(string packageName, UserExecutionSession session, CancellationToken ct)
    {
        CommandResult res = await RunReadCommandAsync(
            "dpkg-query",
            ["-W", "-f=${db:Status-Abbrev}\\n", "--", packageName],
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return false;
        }

        return AptParsers.ParseDpkgStatusAbbrev(res.StdOut.Trim(), out _) == PackageInstallState.Installed;
    }

    private async Task<DateTimeOffset?> ReadLastUpdateListTimestampAsync(UserExecutionSession session, CancellationToken ct)
    {
        foreach (string candidatePath in new[] { "/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists" })
        {
            CommandResult statRes = await RunReadCommandAsync("stat", ["-c", "%Y", "--", candidatePath], session, ct).ConfigureAwait(false);
            if (statRes.IsSuccess &&
                long.TryParse(statRes.StdOut.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long unixSeconds) &&
                unixSeconds > 0)
            {
                return DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
            }
        }

        return null;
    }

    private static HttpClient CreateKeyDownloadHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5
        };
        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(20)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("UTools-APT-Client");
        return client;
    }

    private static async Task<(byte[]? Bytes, ModuleErrorCode? ErrorCode, string? ErrorMessage)> DownloadKeyBytesAsync(
        string keyUrl,
        CancellationToken ct)
    {
        try
        {
            using HttpResponseMessage response = await KeyDownloadHttpClient
                .GetAsync(keyUrl, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return (
                    null,
                    ModuleErrorCode.CommandFailed,
                    $"Не удалось загрузить GPG-ключ: HTTP {(int)response.StatusCode} ({response.ReasonPhrase}).");
            }

            if (response.Content.Headers.ContentLength is long contentLength && contentLength > MaxGpgKeyBytes)
            {
                return (
                    null,
                    ModuleErrorCode.ValidationError,
                    "Файл GPG-ключа превышает допустимый размер (512 КБ).");
            }

            await using Stream stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            byte[] chunk = new byte[8192];
            int total = 0;

            while (true)
            {
                int read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > MaxGpgKeyBytes)
                {
                    return (
                        null,
                        ModuleErrorCode.ValidationError,
                        "Файл GPG-ключа превышает допустимый размер (512 КБ).");
                }

                buffer.Write(chunk, 0, read);
            }

            return (buffer.ToArray(), null, null);
        }
        catch (HttpRequestException ex)
        {
            return (null, ModuleErrorCode.CommandFailed, $"Ошибка загрузки GPG-ключа по URL: {ex.Message}");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, ModuleErrorCode.CommandFailed, "Превышено время ожидания загрузки GPG-ключа (20 с).");
        }
    }

    private async Task<LinuxPathMetadata> GetPathMetadataWithSudoFallbackAsync(
        string path,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch (UnauthorizedAccessException)
        {
            return await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
        }
    }

    private async Task<FileWriteResult> WriteBinaryFileAtomicAsync(
        string targetPath,
        byte[] bytes,
        UserExecutionSession session,
        CancellationToken ct)
    {
        const string script =
            "set -e\n" +
            "tmp=\"$(mktemp \"$1.utools.XXXXXX\")\"\n" +
            "trap 'rm -f \"$tmp\"' EXIT\n" +
            "base64 -d > \"$tmp\"\n" +
            "chown root:root \"$tmp\"\n" +
            "chmod 0644 \"$tmp\"\n" +
            "mv -f \"$tmp\" \"$1\"\n" +
            "trap - EXIT\n";

        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "sh",
                Arguments = ["-c", script, "--", targetPath],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                StandardInput = Convert.ToBase64String(bytes, Base64FormattingOptions.InsertLineBreaks) + "\n",
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(20)
            },
            session,
            ct).ConfigureAwait(false);

        if (result.IsSuccess)
        {
            return new FileWriteResult(true, null, CommandFailureKind.None);
        }

        string diag = !string.IsNullOrWhiteSpace(result.StdErr)
            ? result.StdErr.Trim()
            : (!string.IsNullOrWhiteSpace(result.StdOut) ? result.StdOut.Trim() : $"Не удалось записать файл '{targetPath}'.");
        return new FileWriteResult(false, diag, result.FailureKind);
    }

    private async Task TryDeleteManagedKeyringIfExistsAsync(
        string keyringPath,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            LinuxPathMetadata meta = await GetPathMetadataWithSudoFallbackAsync(keyringPath, session, ct).ConfigureAwait(false);
            if (meta.Exists)
            {
                await _fileAccessor.DeleteFileAsync(keyringPath, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // Best-effort cleanup of UTools-managed keyring file.
        }
    }

    private async Task TryDeleteFileBestEffortAsync(string path, UserExecutionSession session)
    {
        try
        {
            await _fileAccessor.DeleteFileAsync(path, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort rollback cleanup.
        }
    }

    private async Task<bool> GetPathExistsSafeAsync(string path, UserExecutionSession session, CancellationToken ct)
    {
        try
        {
            LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            return meta.Exists;
        }
        catch
        {
            return false;
        }
    }

    private async Task<string?> ReadTextFileSafeAsync(string path, UserExecutionSession session, CancellationToken ct)
    {
        try
        {
            return await _fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private Task<CommandResult> RunReadCommandAsync(
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    private static string? GetField(Dictionary<string, string>? stanza, string key)
    {
        if (stanza is null || !stanza.TryGetValue(key, out string? val))
        {
            return null;
        }

        string trimmed = val.Trim();
        return string.IsNullOrEmpty(trimmed) ? null : trimmed;
    }
}
