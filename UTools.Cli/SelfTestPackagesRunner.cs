using System.Diagnostics;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Packages;
using UTools.Modules.Packages.Internal;

namespace UTools.Cli;

internal sealed class SelfTestPackagesRunner
{
    private readonly IPackageManagementService _packageService;
    private readonly IPackageJobCoordinator _jobCoordinator;

    public SelfTestPackagesRunner(
        IPackageManagementService packageService,
        IPackageJobCoordinator jobCoordinator)
    {
        _packageService = packageService;
        _jobCoordinator = jobCoordinator;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: Live GetSystemStatusAsync
        results.Add(await RunCaseAsync(1, "GetSystemStatusAsync (live OS health & counts)", async () =>
        {
            ModuleResult<PackageSystemStatusDto> res = await _packageService
                .GetSystemStatusAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetSystemStatusAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            PackageSystemStatusDto s = res.Value;
            if (s.UpgradableCount < 0 ||
                s.SecurityUpgradableCount < 0 ||
                s.HeldCount < 0 ||
                s.SecurityUpgradableCount > s.UpgradableCount)
            {
                return (false, $"Insane counts: Upgradable={s.UpgradableCount}, Security={s.SecurityUpgradableCount}, Held={s.HeldCount}.");
            }

            return (true, $"RebootRequired={s.RebootRequired}, Locked={s.IsAptLocked}, NeedsRepair={s.NeedsDpkgRepair}, Upgradable={s.UpgradableCount} (Security={s.SecurityUpgradableCount}), Held={s.HeldCount}.");
        }).ConfigureAwait(false));

        // Case 2: Live GetUpgradablePackagesAsync(UpgradableFilter.All)
        results.Add(await RunCaseAsync(2, "GetUpgradablePackagesAsync(All)", async () =>
        {
            ModuleResult<IReadOnlyList<UpgradablePackageDto>> res = await _packageService
                .GetUpgradablePackagesAsync(UpgradableFilter.All, session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetUpgradablePackagesAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            foreach (UpgradablePackageDto item in res.Value)
            {
                if (string.IsNullOrWhiteSpace(item.Name) ||
                    string.IsNullOrWhiteSpace(item.InstalledVersion) ||
                    string.IsNullOrWhiteSpace(item.CandidateVersion))
                {
                    return (false, $"Invalid upgradable entry: Name='{item.Name}', Inst='{item.InstalledVersion}', Cand='{item.CandidateVersion}'.");
                }
            }

            return (true, $"Returned {res.Value.Count} upgradable packages.");
        }).ConfigureAwait(false));

        // Case 3: Live QueryPackagesAsync(ManualInstalled vs AllInstalled)
        results.Add(await RunCaseAsync(3, "QueryPackagesAsync (ManualInstalled <= AllInstalled)", async () =>
        {
            ModuleResult<IReadOnlyList<PackageSummaryDto>> manualRes = await _packageService
                .QueryPackagesAsync(new PackageQuery(PackageQueryMode.ManualInstalled), session, ct)
                .ConfigureAwait(false);

            if (!manualRes.Succeeded || manualRes.Value is null)
            {
                return (false, $"ManualInstalled query failed: {manualRes.ErrorCode} {manualRes.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<PackageSummaryDto>> allRes = await _packageService
                .QueryPackagesAsync(new PackageQuery(PackageQueryMode.AllInstalled), session, ct)
                .ConfigureAwait(false);

            if (!allRes.Succeeded || allRes.Value is null)
            {
                return (false, $"AllInstalled query failed: {allRes.ErrorCode} {allRes.ErrorMessage}");
            }

            if (allRes.Value.Count == 0)
            {
                return (false, "Expected non-empty AllInstalled package list.");
            }

            if (manualRes.Value.Count > allRes.Value.Count)
            {
                return (false, $"ManualInstalled ({manualRes.Value.Count}) exceeded AllInstalled ({allRes.Value.Count}).");
            }

            return (true, $"ManualInstalled={manualRes.Value.Count}, AllInstalled={allRes.Value.Count}.");
        }).ConfigureAwait(false));

        // Case 4: Live RepositorySearch("bash") & < 2 chars ValidationError
        results.Add(await RunCaseAsync(4, "QueryPackagesAsync(RepositorySearch) & <2 chars validation", async () =>
        {
            ModuleResult<IReadOnlyList<PackageSummaryDto>> shortRes = await _packageService
                .QueryPackagesAsync(new PackageQuery(PackageQueryMode.RepositorySearch, "a"), session, ct)
                .ConfigureAwait(false);

            if (shortRes.Succeeded || shortRes.ErrorCode != ModuleErrorCode.ValidationError)
            {
                return (false, $"Expected ValidationError for 1-char RepositorySearch, got Succeeded={shortRes.Succeeded}, Code={shortRes.ErrorCode}.");
            }

            ModuleResult<IReadOnlyList<PackageSummaryDto>> emptyRes = await _packageService
                .QueryPackagesAsync(new PackageQuery(PackageQueryMode.RepositorySearch, " "), session, ct)
                .ConfigureAwait(false);

            if (emptyRes.Succeeded || emptyRes.ErrorCode != ModuleErrorCode.ValidationError)
            {
                return (false, $"Expected ValidationError for whitespace RepositorySearch, got Succeeded={emptyRes.Succeeded}, Code={emptyRes.ErrorCode}.");
            }

            ModuleResult<IReadOnlyList<PackageSummaryDto>> searchRes = await _packageService
                .QueryPackagesAsync(new PackageQuery(PackageQueryMode.RepositorySearch, "bash"), session, ct)
                .ConfigureAwait(false);

            if (!searchRes.Succeeded || searchRes.Value is null)
            {
                return (false, $"RepositorySearch('bash') failed: {searchRes.ErrorCode} {searchRes.ErrorMessage}");
            }

            if (!searchRes.Value.Any(p => string.Equals(p.Name, "bash", StringComparison.Ordinal)))
            {
                return (false, $"RepositorySearch('bash') returned {searchRes.Value.Count} items without 'bash'.");
            }

            return (true, $"Rejected <2 chars with ValidationError; RepositorySearch('bash') returned {searchRes.Value.Count} items including 'bash'.");
        }).ConfigureAwait(false));

        // Case 5: Live GetPackageDetailsAsync("bash") & GetPackageFilesAsync("bash")
        results.Add(await RunCaseAsync(5, "GetPackageDetailsAsync & GetPackageFilesAsync ('bash')", async () =>
        {
            ModuleResult<PackageDetailsDto> detailsRes = await _packageService
                .GetPackageDetailsAsync("bash", session, ct)
                .ConfigureAwait(false);

            if (!detailsRes.Succeeded || detailsRes.Value is null)
            {
                return (false, $"GetPackageDetailsAsync('bash') failed: {detailsRes.ErrorCode} {detailsRes.ErrorMessage}");
            }

            PackageDetailsDto d = detailsRes.Value;
            if (d.InstallState != PackageInstallState.Installed || string.IsNullOrWhiteSpace(d.InstalledVersion))
            {
                return (false, $"Expected 'bash' Installed with version, got State={d.InstallState}, Version='{d.InstalledVersion}'.");
            }

            ModuleResult<IReadOnlyList<PackageFileEntryDto>> filesRes = await _packageService
                .GetPackageFilesAsync("bash", session, ct)
                .ConfigureAwait(false);

            if (!filesRes.Succeeded || filesRes.Value is null || filesRes.Value.Count == 0)
            {
                return (false, $"GetPackageFilesAsync('bash') failed or returned empty: {filesRes.ErrorCode} {filesRes.ErrorMessage}");
            }

            int configOrExecCount = filesRes.Value.Count(f =>
                f.Category is PackageFileCategory.Config or PackageFileCategory.Executable);
            if (configOrExecCount == 0)
            {
                return (false, $"Expected Config or Executable files for 'bash', got {filesRes.Value.Count} entries with 0 matching.");
            }

            return (true, $"bash v{d.InstalledVersion}, Files={filesRes.Value.Count}, ConfigOrExec={configOrExecCount}.");
        }).ConfigureAwait(false));

        // Case 6: Live PreviewOperationAsync (dry-run simulations)
        results.Add(await RunCaseAsync(6, "PreviewOperationAsync (Install 'bash' & Autoremove dry-run)", async () =>
        {
            ModuleResult<PackageOperationPreviewDto> installPreview = await _packageService
                .PreviewOperationAsync(
                    new PackageOperationPreviewRequest(PackageOperationPreviewAction.Install, ["bash"]),
                    session,
                    ct)
                .ConfigureAwait(false);

            if (!installPreview.Succeeded || installPreview.Value is null || !installPreview.Value.Succeeded)
            {
                return (false, $"PreviewOperationAsync(Install, bash) failed: {installPreview.ErrorCode} {installPreview.ErrorMessage} | SimOk={installPreview.Value?.Succeeded}");
            }

            ModuleResult<PackageOperationPreviewDto> autoremovePreview = await _packageService
                .PreviewOperationAsync(
                    new PackageOperationPreviewRequest(PackageOperationPreviewAction.Autoremove),
                    session,
                    ct)
                .ConfigureAwait(false);

            if (!autoremovePreview.Succeeded || autoremovePreview.Value is null || !autoremovePreview.Value.Succeeded)
            {
                return (false, $"PreviewOperationAsync(Autoremove) failed: {autoremovePreview.ErrorCode} {autoremovePreview.ErrorMessage} | SimOk={autoremovePreview.Value?.Succeeded}");
            }

            ModuleResult<PackageOperationPreviewDto> upgradeAllPreview = await _packageService
                .PreviewOperationAsync(
                    new PackageOperationPreviewRequest(PackageOperationPreviewAction.UpgradeAll),
                    session,
                    ct)
                .ConfigureAwait(false);

            if (!upgradeAllPreview.Succeeded || upgradeAllPreview.Value is null)
            {
                return (false, $"PreviewOperationAsync(UpgradeAll) failed: {upgradeAllPreview.ErrorCode} {upgradeAllPreview.ErrorMessage}");
            }

            ModuleResult<PackageOperationPreviewDto> fullUpgradePreview = await _packageService
                .PreviewOperationAsync(
                    new PackageOperationPreviewRequest(PackageOperationPreviewAction.FullUpgrade),
                    session,
                    ct)
                .ConfigureAwait(false);

            if (!fullUpgradePreview.Succeeded || fullUpgradePreview.Value is null)
            {
                return (false, $"PreviewOperationAsync(FullUpgrade) failed: {fullUpgradePreview.ErrorCode} {fullUpgradePreview.ErrorMessage}");
            }

            return (true, $"InstallSim='{installPreview.Value.SummaryLine}'; AutoremoveSim='{autoremovePreview.Value.SummaryLine}'; UpgradeAllSim='{upgradeAllPreview.Value.SummaryLine}'; FullUpgradeSim='{fullUpgradePreview.Value.SummaryLine}'.");
        }).ConfigureAwait(false));

        // Case 7: Live CleanupSummary, Repositories, AutoUpdateSettings, History
        results.Add(await RunCaseAsync(7, "GetCleanupSummary, GetRepositories, GetAutoUpdateSettings, GetHistory(20)", async () =>
        {
            ModuleResult<PackageCleanupSummaryDto> cleanupRes = await _packageService.GetCleanupSummaryAsync(session, ct).ConfigureAwait(false);
            if (!cleanupRes.Succeeded || cleanupRes.Value is null)
            {
                return (false, $"GetCleanupSummaryAsync failed: {cleanupRes.ErrorCode} {cleanupRes.ErrorMessage}");
            }

            if (cleanupRes.Value.CacheBytes < 0 || cleanupRes.Value.CacheDebCount < 0)
            {
                return (false, $"Invalid cache stats: Bytes={cleanupRes.Value.CacheBytes}, Debs={cleanupRes.Value.CacheDebCount}.");
            }

            ModuleResult<IReadOnlyList<AptRepositoryDto>> reposRes = await _packageService.GetRepositoriesAsync(session, ct).ConfigureAwait(false);
            if (!reposRes.Succeeded || reposRes.Value is null)
            {
                return (false, $"GetRepositoriesAsync failed: {reposRes.ErrorCode} {reposRes.ErrorMessage}");
            }

            ModuleResult<AutoUpdateSettingsDto> autoRes = await _packageService.GetAutoUpdateSettingsAsync(session, ct).ConfigureAwait(false);
            if (!autoRes.Succeeded || autoRes.Value is null)
            {
                return (false, $"GetAutoUpdateSettingsAsync failed: {autoRes.ErrorCode} {autoRes.ErrorMessage}");
            }

            ModuleResult<IReadOnlyList<AptHistoryEntryDto>> historyRes = await _packageService.GetHistoryAsync(20, session, ct).ConfigureAwait(false);
            if (!historyRes.Succeeded || historyRes.Value is null)
            {
                return (false, $"GetHistoryAsync(20) failed: {historyRes.ErrorCode} {historyRes.ErrorMessage}");
            }

            return (true, $"Autoremove={cleanupRes.Value.AutoremovePackages.Count}, CacheDebs={cleanupRes.Value.CacheDebCount} ({cleanupRes.Value.CacheBytes}B), Residual={cleanupRes.Value.ResidualConfigPackages.Count}, Repos={reposRes.Value.Count}, UnattendedInstalled={autoRes.Value.IsUnattendedUpgradesInstalled}, History={historyRes.Value.Count}.");
        }).ConfigureAwait(false));

        // Case 8: Validation & security barriers
        results.Add(await RunCaseAsync(8, "Validation & security checks (invalid pkg name & protected repo)", async () =>
        {
            ModuleResult<PackageDetailsDto> badPkgDetails = await _packageService
                .GetPackageDetailsAsync("-bad;pkg", session, ct)
                .ConfigureAwait(false);

            ModuleResult<PackageOperationPreviewDto> badPkgPreview = await _packageService
                .PreviewOperationAsync(new PackageOperationPreviewRequest(PackageOperationPreviewAction.Install, ["-bad;pkg"]), session, ct)
                .ConfigureAwait(false);

            ModuleResult badPkgHold = await _packageService
                .SetPackageHoldAsync("-bad;pkg", true, session, ct)
                .ConfigureAwait(false);

            if (badPkgDetails.ErrorCode != ModuleErrorCode.ValidationError ||
                badPkgPreview.ErrorCode != ModuleErrorCode.ValidationError ||
                badPkgHold.ErrorCode != ModuleErrorCode.ValidationError)
            {
                return (false, $"Expected ValidationError for '-bad;pkg', got details={badPkgDetails.ErrorCode}, preview={badPkgPreview.ErrorCode}, hold={badPkgHold.ErrorCode}.");
            }

            ModuleResult removeSystemRepo = await _packageService
                .RemoveCustomRepositoryAsync("/etc/apt/sources.list", session, ct)
                .ConfigureAwait(false);

            if (removeSystemRepo.Succeeded ||
                removeSystemRepo.ErrorCode is not (ModuleErrorCode.ProtectedResource or ModuleErrorCode.ValidationError))
            {
                return (false, $"Expected ProtectedResource/ValidationError for removing sources.list, got {removeSystemRepo.ErrorCode}.");
            }

            ModuleResult removeTraversalRepo = await _packageService
                .RemoveCustomRepositoryAsync("/etc/apt/sources.list.d/../utools-test.list", session, ct)
                .ConfigureAwait(false);

            if (removeTraversalRepo.Succeeded || removeTraversalRepo.ErrorCode != ModuleErrorCode.ValidationError)
            {
                return (false, $"Expected ValidationError for traversal repo path, got {removeTraversalRepo.ErrorCode}.");
            }

            return (true, $"Rejected '-bad;pkg' ({badPkgDetails.ErrorCode}), '/etc/apt/sources.list' ({removeSystemRepo.ErrorCode}), and path traversal ({removeTraversalRepo.ErrorCode}).");
        }).ConfigureAwait(false));

        // Case 9: AptParsers in-memory round-trips
        results.Add(await RunCaseAsync(9, "AptParsers round-trips (DEB822, .list, history, Status-Fd, unattended)", () =>
        {
            // 1) DEB822 .sources toggle
            const string deb822Sample = """
                Types: deb
                URIs: http://ports.ubuntu.com/ubuntu-ports
                Suites: noble noble-updates
                Components: main universe
                """;
            const string deb822Path = "/etc/apt/sources.list.d/ubuntu.sources";
            IReadOnlyList<AptRepositoryDto> deb822Entries = AptParsers.ParseAptSourceFile(deb822Path, deb822Sample);
            if (deb822Entries.Count != 1 || !deb822Entries[0].Enabled || deb822Entries[0].Format != AptRepositoryFormat.Deb822Sources)
            {
                return Task.FromResult((false, "DEB822 initial parse failed."));
            }

            if (!AptParsers.TryToggleAptSourceEntry(deb822Path, deb822Sample, deb822Entries[0].EntryId, false, out string deb822Disabled, out string? err1))
            {
                return Task.FromResult((false, $"DEB822 disable failed: {err1}"));
            }

            IReadOnlyList<AptRepositoryDto> deb822AfterDisable = AptParsers.ParseAptSourceFile(deb822Path, deb822Disabled);
            if (deb822AfterDisable.Count != 1 || deb822AfterDisable[0].Enabled || !deb822Disabled.Contains("Enabled: no", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "DEB822 disable round-trip mismatch."));
            }

            if (!AptParsers.TryToggleAptSourceEntry(deb822Path, deb822Disabled, deb822AfterDisable[0].EntryId, true, out string deb822Reenabled, out string? err2))
            {
                return Task.FromResult((false, $"DEB822 re-enable failed: {err2}"));
            }

            IReadOnlyList<AptRepositoryDto> deb822AfterEnable = AptParsers.ParseAptSourceFile(deb822Path, deb822Reenabled);
            if (deb822AfterEnable.Count != 1 || !deb822AfterEnable[0].Enabled || !deb822Reenabled.Contains("Enabled: yes", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "DEB822 enable round-trip mismatch."));
            }

            // 2) .list # deb comment toggle
            const string listSample = "# Managed by UTools\ndeb https://example.org/apt stable main\n";
            const string listPath = "/etc/apt/sources.list.d/utools-example.list";
            IReadOnlyList<AptRepositoryDto> listEntries = AptParsers.ParseAptSourceFile(listPath, listSample);
            if (listEntries.Count != 1 || !listEntries[0].Enabled || !listEntries[0].IsCustomUtoolsFile)
            {
                return Task.FromResult((false, ".list initial parse failed."));
            }

            if (!AptParsers.TryToggleAptSourceEntry(listPath, listSample, listEntries[0].EntryId, false, out string listDisabled, out string? err3))
            {
                return Task.FromResult((false, $".list disable failed: {err3}"));
            }

            IReadOnlyList<AptRepositoryDto> listAfterDisable = AptParsers.ParseAptSourceFile(listPath, listDisabled);
            if (listAfterDisable.Count != 1 || listAfterDisable[0].Enabled || !listDisabled.Contains("# deb ", StringComparison.Ordinal))
            {
                return Task.FromResult((false, ".list disable round-trip mismatch."));
            }

            if (!AptParsers.TryToggleAptSourceEntry(listPath, listDisabled, listAfterDisable[0].EntryId, true, out string listReenabled, out string? err4))
            {
                return Task.FromResult((false, $".list re-enable failed: {err4}"));
            }

            IReadOnlyList<AptRepositoryDto> listAfterEnable = AptParsers.ParseAptSourceFile(listPath, listReenabled);
            if (listAfterEnable.Count != 1 || !listAfterEnable[0].Enabled || listReenabled != listSample)
            {
                return Task.FromResult((false, ".list re-enable round-trip mismatch."));
            }

            // 3) /var/log/apt/history.log parser
            const string historySample = """
                Start-Date: 2026-01-10  10:00:00
                Commandline: apt-get install -y htop
                Requested-By: admin (1000)
                Install: htop:arm64 (3.3.0-4build1), libnl-3-200:arm64 (3.7.0-0.3, automatic)
                End-Date: 2026-01-10  10:00:05

                Start-Date: 2026-01-11  12:30:00
                Commandline: apt-get upgrade -y
                Upgrade: bash:arm64 (5.2.21-2, 5.2.21-2ubuntu1)
                End-Date: 2026-01-11  12:30:10
                """;
            IReadOnlyList<AptHistoryEntryDto> history = AptParsers.ParseAptHistoryLog(historySample, 10);
            if (history.Count != 2 ||
                history[0].Operation != AptHistoryOperation.Upgrade ||
                history[0].Upgraded.Count != 1 ||
                history[0].Upgraded[0] != "bash:arm64" ||
                history[1].Operation != AptHistoryOperation.Install ||
                history[1].Installed.Count != 2 ||
                history[1].RequestedBy != "admin (1000)")
            {
                return Task.FromResult((false, $"History parser mismatch: Count={history.Count}."));
            }

            // 4) APT::Status-Fd=1 parser
            if (!AptParsers.TryParseAptStatusLine("dlstatus:1:42.5:Downloading file 1 of 2", out AptStatusProgress? dl) ||
                dl is null || dl.Kind != AptStatusKind.Download || dl.Percent != 42.5 ||
                !AptParsers.TryParseAptStatusLine("pmstatus:bash:75.0:Configuring bash", out AptStatusProgress? pm) ||
                pm is null || pm.Kind != AptStatusKind.PackageManager || pm.Target != "bash" || pm.Percent != 75.0 ||
                !AptParsers.TryParseAptStatusLine("pmerror:dpkg:0:Failure", out AptStatusProgress? pmErr) ||
                pmErr is null || pmErr.Kind != AptStatusKind.Error)
            {
                return Task.FromResult((false, "APT::Status-Fd parser failed."));
            }

            // 5) unattended-upgrades serializer round-trip
            var uuReq = new UpdateAutoUpdateSettingsRequest(
                Enabled: true,
                Mode: AutoUpdateMode.AllUpdates,
                RemoveUnusedDependencies: true,
                AutomaticReboot: true,
                AutomaticRebootTime: "03:30",
                UpdatePackageListsDays: 2,
                DownloadUpgradeableDays: 1);

            string conf20 = AptParsers.Serialize20AutoUpgrades(uuReq);
            string conf52 = AptParsers.Serialize52UtoolsUnattended(uuReq, "03:30");
            AutoUpdateSettingsDto uuParsed = AptParsers.ParseAutoUpdateSettings(
                isUnattendedUpgradesInstalled: true,
                timersActive: true,
                conf20,
                conf52);

            if (!uuParsed.Enabled ||
                uuParsed.Mode != AutoUpdateMode.AllUpdates ||
                !uuParsed.RemoveUnusedDependencies ||
                !uuParsed.AutomaticReboot ||
                uuParsed.AutomaticRebootTime != "03:30" ||
                uuParsed.UpdatePackageListsDays != 2 ||
                uuParsed.DownloadUpgradeableDays != 1)
            {
                return Task.FromResult((false, $"unattended-upgrades round-trip mismatch: {uuParsed}."));
            }

            // 6) Custom DEB822 .sources builder with Signed-By and Architectures round-trip
            var customReq = new AddAptRepositoryRequest(
                NameSlug: "utools",
                Uri: "https://hompain.github.io/UTools",
                Suite: "stable",
                Components: "main",
                IncludeSourcePackages: false,
                GpgKeySource: "https://hompain.github.io/UTools/utools-archive-keyring.gpg",
                Architectures: "amd64");
            string customSourcesContent = AptParsers.BuildCustomSourcesFileContent(customReq, "/etc/apt/keyrings/utools-utools.gpg");
            IReadOnlyList<AptRepositoryDto> customParsed = AptParsers.ParseAptSourceFile(
                "/etc/apt/sources.list.d/utools-utools.sources",
                customSourcesContent);
            if (customParsed.Count != 1 ||
                customParsed[0].Format != AptRepositoryFormat.Deb822Sources ||
                !customParsed[0].IsCustomUtoolsFile ||
                customParsed[0].SignedBy != "/etc/apt/keyrings/utools-utools.gpg" ||
                !customSourcesContent.Contains("Architectures: amd64", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "Custom DEB822 .sources round-trip failed."));
            }

            // 7) .list signed-by extraction
            const string signedListSample = "deb [arch=amd64 signed-by=/usr/share/keyrings/test.gpg] https://example.org/apt stable main\n";
            IReadOnlyList<AptRepositoryDto> signedListParsed = AptParsers.ParseAptSourceFile(
                "/etc/apt/sources.list.d/test.list",
                signedListSample);
            if (signedListParsed.Count != 1 || signedListParsed[0].SignedBy != "/usr/share/keyrings/test.gpg")
            {
                return Task.FromResult((false, ".list signed-by extraction failed."));
            }

            // 8) OpenPGP public key classification
            byte[] armoredBytes = System.Text.Encoding.UTF8.GetBytes("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nTESTDATA\n-----END PGP PUBLIC KEY BLOCK-----\n");
            if (!AptParsers.TryClassifyOpenPgpPublicKey(armoredBytes, out bool isArmored1, out string? normArmored, out string? keyErr1) ||
                !isArmored1 || normArmored is null)
            {
                return Task.FromResult((false, $"Armored public key rejected: {keyErr1}"));
            }

            byte[] binaryBytes = new byte[48];
            binaryBytes[0] = 0x99;
            if (!AptParsers.TryClassifyOpenPgpPublicKey(binaryBytes, out bool isArmored2, out _, out string? keyErr2) || isArmored2)
            {
                return Task.FromResult((false, $"Binary OpenPGP key rejected: {keyErr2}"));
            }

            byte[] privateBytes = System.Text.Encoding.UTF8.GetBytes("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nSECRET\n-----END PGP PRIVATE KEY BLOCK-----\n");
            if (AptParsers.TryClassifyOpenPgpPublicKey(privateBytes, out _, out _, out _))
            {
                return Task.FromResult((false, "Private key block must be rejected."));
            }

            byte[] htmlBytes = System.Text.Encoding.UTF8.GetBytes("<!DOCTYPE html><html><body>404 Not Found</body></html>");
            if (AptParsers.TryClassifyOpenPgpPublicKey(htmlBytes, out _, out _, out _))
            {
                return Task.FromResult((false, "HTML content must be rejected as GPG key."));
            }

            // 9) AddAptRepositoryRequest validation (GpgKeySource, Architectures) & slug extraction
            if (!PackageValidation.ValidateAddRepositoryRequest(
                    customReq with { GpgKeySource = "https://example.com/key.gpg", Architectures = "amd64 arm64" }, out string? vErr1))
            {
                return Task.FromResult((false, $"Valid HTTPS key/arch rejected: {vErr1}"));
            }

            if (!PackageValidation.ValidateAddRepositoryRequest(
                    customReq with { GpgKeySource = "/usr/share/keyrings/key.gpg", Architectures = null }, out string? vErr2))
            {
                return Task.FromResult((false, $"Valid local key path rejected: {vErr2}"));
            }

            if (PackageValidation.ValidateAddRepositoryRequest(
                    customReq with { GpgKeySource = "ftp://example.com/key.gpg" }, out _))
            {
                return Task.FromResult((false, "ftp:// GPG key URL must be rejected."));
            }

            if (PackageValidation.ValidateAddRepositoryRequest(
                    customReq with { GpgKeySource = "/etc/../key.gpg" }, out _))
            {
                return Task.FromResult((false, "Traversal GPG key path must be rejected."));
            }

            if (PackageValidation.ValidateAddRepositoryRequest(
                    customReq with { Architectures = "amd64;rm" }, out _))
            {
                return Task.FromResult((false, "Invalid Architectures value must be rejected."));
            }

            if (!PackageValidation.TryExtractCustomUtoolsRepoSlug("/etc/apt/sources.list.d/utools-my_repo.sources", out string slug1) || slug1 != "my_repo" ||
                !PackageValidation.TryExtractCustomUtoolsRepoSlug("/etc/apt/sources.list.d/utools-old-1.list", out string slug2) || slug2 != "old-1" ||
                PackageValidation.TryExtractCustomUtoolsRepoSlug("/etc/apt/sources.list", out _))
            {
                return Task.FromResult((false, "TryExtractCustomUtoolsRepoSlug check failed."));
            }

            // 10) Simulation output parsing: kept-back, phased, and modern APT headers
            const string classicSimSample = """
                Reading package lists...
                Building dependency tree...
                The following packages have been kept back:
                  linux-generic
                The following packages will be upgraded:
                  curl
                1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.
                Inst curl [8.5.0-1] (8.5.0-2 Ubuntu:24.04/noble [amd64])
                Conf curl (8.5.0-2 Ubuntu:24.04/noble [amd64])
                """;
            PackageOperationPreviewDto classicSim = AptParsers.ParseSimulationOutput(classicSimSample, succeeded: true);
            if (!classicSim.Succeeded ||
                classicSim.ToUpgrade.Count != 1 || classicSim.ToUpgrade[0] != "curl" ||
                classicSim.KeptBack.Count != 1 || classicSim.KeptBack[0] != "linux-generic")
            {
                return Task.FromResult((false, "Classic simulation kept-back parse failed."));
            }

            const string phasedSimSample = """
                The following upgrades have been deferred due to phasing:
                  openssl
                0 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.
                """;
            PackageOperationPreviewDto phasedSim = AptParsers.ParseSimulationOutput(phasedSimSample, succeeded: true);
            if (!phasedSim.Succeeded ||
                phasedSim.ToUpgrade.Count != 0 ||
                phasedSim.KeptBack.Count != 1 || phasedSim.KeptBack[0] != "openssl")
            {
                return Task.FromResult((false, "Phased simulation deferred parse failed."));
            }

            const string modernSimSample = """
                Upgrading:
                  bash
                Not upgrading:
                  systemd
                1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.
                """;
            PackageOperationPreviewDto modernSim = AptParsers.ParseSimulationOutput(modernSimSample, succeeded: true);
            if (!modernSim.Succeeded ||
                modernSim.ToUpgrade.Count != 1 || modernSim.ToUpgrade[0] != "bash" ||
                modernSim.KeptBack.Count != 1 || modernSim.KeptBack[0] != "systemd")
            {
                return Task.FromResult((false, "Modern APT simulation parse failed."));
            }

            return Task.FromResult((true, "Verified DEB822, .list, history.log, Status-Fd, unattended-upgrades, GPG key, simulation parsers, and validation round-trips."));
        }).ConfigureAwait(false));

        // Case 10: IPackageJobCoordinator background DryRunSimulation + lock + session clone independence
        results.Add(await RunCaseAsync(10, "IPackageJobCoordinator (DryRunSimulation, lock & independent session)", async () =>
        {
            var completionTcs = new TaskCompletionSource<PackageJobSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
            Guid? targetJobId = null;
            var lockObj = new object();

            void OnJobChanged(PackageJobSnapshot snapshot)
            {
                lock (lockObj)
                {
                    if (targetJobId.HasValue &&
                        snapshot.JobId == targetJobId.Value &&
                        snapshot.State is PackageJobState.Succeeded or PackageJobState.Failed or PackageJobState.Cancelled)
                    {
                        completionTcs.TrySetResult(snapshot);
                    }
                }
            }

            _jobCoordinator.JobChanged += OnJobChanged;
            try
            {
                UserExecutionSession tempCallerSession = session.CloneIndependent();
                ModuleResult<PackageJobSnapshot> startRes;
                try
                {
                    startRes = await _jobCoordinator.StartJobAsync(
                        new PackageJobRequest(PackageJobKind.DryRunSimulation, Packages: ["bash"], Description: "Self-test dry-run"),
                        tempCallerSession,
                        ct).ConfigureAwait(false);
                }
                finally
                {
                    // Dispose immediately after StartJobAsync to prove background job independence.
                    tempCallerSession.Dispose();
                }

                if (!startRes.Succeeded || startRes.Value is null)
                {
                    return (false, $"First DryRunSimulation StartJobAsync failed: {startRes.ErrorCode} {startRes.ErrorMessage}");
                }

                lock (lockObj)
                {
                    targetJobId = startRes.Value.JobId;
                    PackageJobSnapshot? current = _jobCoordinator.CurrentJob;
                    if (current is not null &&
                        current.JobId == targetJobId.Value &&
                        current.State is PackageJobState.Succeeded or PackageJobState.Failed or PackageJobState.Cancelled)
                    {
                        completionTcs.TrySetResult(current);
                    }
                }

                ModuleResult<PackageJobSnapshot> secondStart = await _jobCoordinator.StartJobAsync(
                    new PackageJobRequest(PackageJobKind.DryRunSimulation, Packages: ["bash"]),
                    session,
                    ct).ConfigureAwait(false);

                if (secondStart.Succeeded || secondStart.ErrorCode != ModuleErrorCode.DependencyConflict)
                {
                    return (false, $"Expected DependencyConflict for concurrent job, got Succeeded={secondStart.Succeeded}, Code={secondStart.ErrorCode}.");
                }

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));

                PackageJobSnapshot finalSnapshot = await completionTcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
                if (finalSnapshot.State != PackageJobState.Succeeded)
                {
                    return (false, $"DryRunSimulation finished with State={finalSnapshot.State}, Error='{finalSnapshot.ErrorMessage}'.");
                }

                if (finalSnapshot.ProgressPercent != 100 || finalSnapshot.LogLines.Count == 0)
                {
                    return (false, $"Expected ProgressPercent=100 and non-empty LogLines, got Progress={finalSnapshot.ProgressPercent}, Logs={finalSnapshot.LogLines.Count}.");
                }

                if (_jobCoordinator.IsJobDismissed(finalSnapshot.JobId))
                {
                    return (false, $"Expected job {finalSnapshot.JobId} not to be dismissed initially.");
                }

                _jobCoordinator.DismissJob(finalSnapshot.JobId);
                if (!_jobCoordinator.IsJobDismissed(finalSnapshot.JobId))
                {
                    return (false, $"Expected job {finalSnapshot.JobId} to remain dismissed after DismissJob.");
                }

                return (true, $"DryRunSimulation succeeded after caller dispose (ConcurrencyLock=DependencyConflict, Progress=100%, LogLines={finalSnapshot.LogLines.Count}).");
            }
            finally
            {
                _jobCoordinator.JobChanged -= OnJobChanged;
            }
        }).ConfigureAwait(false));

        int passed = results.Count(r => r.Passed);
        int failed = results.Count - passed;
        return new SelfTestOutput(
            AllPassed: failed == 0,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: failed,
            Cases: results);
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
