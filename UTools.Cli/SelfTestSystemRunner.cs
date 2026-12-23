using System.Diagnostics;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.SystemSettings;
using UTools.Modules.SystemSettings.Internal;

namespace UTools.Cli;

internal sealed class SelfTestSystemRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly ISystemSettingsService _systemService;

    public SelfTestSystemRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        ISystemSettingsService systemService)
    {
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _systemService = systemService;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: Validators
        results.Add(await RunCaseAsync(1, "SystemSettingsValidators (ports, bind, locale, tz, ntp, date, swap, limits)", () =>
        {
            if (!SystemSettingsValidators.ValidateSshPort(22).Succeeded || SystemSettingsValidators.ValidateSshPort(70000).Succeeded)
                return Task.FromResult((false, "SSH port validation mismatch."));
            if (SystemSettingsValidators.ValidateUToolsPort(80).Succeeded || !SystemSettingsValidators.ValidateUToolsPort(5080).Succeeded)
                return Task.FromResult((false, "UTools port validation mismatch."));
            if (!SystemSettingsValidators.ValidateBindAddress("0.0.0.0").Succeeded ||
                !SystemSettingsValidators.ValidateBindAddress("::").Succeeded ||
                SystemSettingsValidators.ValidateBindAddress("bad host!").Succeeded)
                return Task.FromResult((false, "Bind address validation mismatch."));
            if (!SystemSettingsValidators.ValidateLocaleName("ru_RU.UTF-8").Succeeded ||
                !SystemSettingsValidators.ValidateLocaleName("C.UTF-8").Succeeded ||
                SystemSettingsValidators.ValidateLocaleName("ru;rm -rf /").Succeeded)
                return Task.FromResult((false, "Locale validation mismatch."));
            if (!SystemSettingsValidators.ValidateTimezone("Europe/Moscow").Succeeded ||
                SystemSettingsValidators.ValidateTimezone("../etc/passwd").Succeeded)
                return Task.FromResult((false, "Timezone validation mismatch."));
            if (!SystemSettingsValidators.ValidateNtpServers(["pool.ntp.org", "192.168.1.1"]).Succeeded ||
                SystemSettingsValidators.ValidateNtpServers(["bad;host"]).Succeeded)
                return Task.FromResult((false, "NTP server validation mismatch."));
            if (!SystemSettingsValidators.ValidateManualDateTime("2026-12-23 14:30:00").Succeeded ||
                SystemSettingsValidators.ValidateManualDateTime("1999-01-01 00:00").Succeeded)
                return Task.FromResult((false, "Manual datetime validation mismatch."));
            if (!SystemSettingsValidators.ValidateSwapSizeMegabytes(0).Succeeded ||
                SystemSettingsValidators.ValidateSwapSizeMegabytes(32).Succeeded ||
                !SystemSettingsValidators.ValidateSwapSizeMegabytes(1024).Succeeded)
                return Task.FromResult((false, "Swap size validation mismatch."));
            if (!SystemSettingsValidators.ValidateSwappiness(10).Succeeded || SystemSettingsValidators.ValidateSwappiness(101).Succeeded)
                return Task.FromResult((false, "Swappiness validation mismatch."));
            if (!SystemSettingsValidators.ValidateJournaldLimits(200, 64, 14).Succeeded ||
                SystemSettingsValidators.ValidateJournaldLimits(4, null, null).Succeeded)
                return Task.FromResult((false, "Journald limit validation mismatch."));
            if (!SystemSettingsValidators.ValidateCoredumpMaxUse(128).Succeeded ||
                SystemSettingsValidators.ValidateCoredumpMaxUse(4).Succeeded)
                return Task.FromResult((false, "Coredump limit validation mismatch."));

            return Task.FromResult((true, "All validator checks passed."));
        }).ConfigureAwait(false));

        // Case 2: SSH Codec
        results.Add(await RunCaseAsync(2, "SystemSettingsConfigCodec (SSH Include, drop-in render, parse)", () =>
        {
            const string raw = "Port 22\nPermitRootLogin yes\n";
            if (SystemSettingsConfigCodec.HasSshIncludeDirective(raw))
                return Task.FromResult((false, "False positive Include detection."));
            string withInc = SystemSettingsConfigCodec.EnsureSshIncludeDirective(raw);
            if (!SystemSettingsConfigCodec.HasSshIncludeDirective(withInc) || !withInc.Contains("Port 22", StringComparison.Ordinal))
                return Task.FromResult((false, "EnsureSshIncludeDirective failed."));
            string dropIn = SystemSettingsConfigCodec.RenderSshDropIn(SshAuthMode.KeyOnly, SshRootLoginPolicy.Disabled, 2222);
            ParsedSshEffectiveConfig parsed = SystemSettingsConfigCodec.ParseSshConfigText(dropIn);
            if (parsed.Port != 2222 || parsed.AuthMode != SshAuthMode.KeyOnly || parsed.RootLoginPolicy != SshRootLoginPolicy.Disabled)
                return Task.FromResult((false, $"Parsed SSH mismatch: port={parsed.Port}, auth={parsed.AuthMode}, root={parsed.RootLoginPolicy}"));

            return Task.FromResult((true, "SSH codec round-trip passed."));
        }).ConfigureAwait(false));

        // Case 3: Locale Codec
        results.Add(await RunCaseAsync(3, "SystemSettingsConfigCodec (locale.gen lossless uncomment & default locale)", () =>
        {
            const string lg = "# Keep comment\nen_US.UTF-8 UTF-8\n# ru_RU.UTF-8 UTF-8\n# fr_FR.UTF-8 UTF-8\n";
            string updated = SystemSettingsConfigCodec.EnableLocalesInLocaleGenLossless(lg, ["ru_RU.UTF-8"], out bool changed);
            if (!changed || !updated.Contains("# Keep comment", StringComparison.Ordinal) ||
                !updated.Contains("\nru_RU.UTF-8 UTF-8\n", StringComparison.Ordinal) ||
                !updated.Contains("# fr_FR.UTF-8 UTF-8", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "Lossless locale.gen update failed."));
            }

            string defLoc = SystemSettingsConfigCodec.UpsertDefaultLocaleLang("LC_TIME=en_US.UTF-8\n", "ru_RU.UTF-8");
            if (SystemSettingsConfigCodec.ParseDefaultLocaleLang(defLoc) != "ru_RU.UTF-8" ||
                !defLoc.Contains("LC_TIME=en_US.UTF-8", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "Default locale upsert failed."));
            }

            return Task.FromResult((true, "Locale codec checks passed."));
        }).ConfigureAwait(false));

        // Case 4: Time & NTP Codec/Parser
        results.Add(await RunCaseAsync(4, "SystemSettingsOutputParser (timedatectl show & timesyncd drop-in)", () =>
        {
            ParsedTimedatectlShow td = SystemSettingsOutputParser.ParseTimedatectlShow("Timezone=Europe/Moscow\nCanNTP=yes\nNTP=yes\nNTPSynchronized=yes\n");
            if (td.Timezone != "Europe/Moscow" || !td.CanNtp || !td.NtpEnabled || !td.NtpSynchronized)
                return Task.FromResult((false, "timedatectl show parse mismatch."));
            string dropIn = SystemSettingsConfigCodec.RenderTimesyncdDropIn(["0.pool.ntp.org", "192.168.1.1"]);
            IReadOnlyList<string> parsed = SystemSettingsConfigCodec.ParseTimesyncdNtpServers(dropIn);
            if (parsed.Count != 2 || parsed[0] != "0.pool.ntp.org" || parsed[1] != "192.168.1.1")
                return Task.FromResult((false, "timesyncd drop-in round-trip failed."));
            return Task.FromResult((true, "Time and NTP codec/parser checks passed."));
        }).ConfigureAwait(false));

        // Case 5: Swap Codec/Parser
        results.Add(await RunCaseAsync(5, "SystemSettingsConfigCodec (meminfo, /proc/swaps, lossless fstab swap, sysctl)", () =>
        {
            ParsedMemInfo mem = SystemSettingsOutputParser.ParseMemInfo("MemTotal: 4096000 kB\nMemAvailable: 2048000 kB\nSwapTotal: 1024000 kB\nSwapFree: 512000 kB\n");
            if (mem.MemTotalBytes != 4096000L * 1024L || mem.SwapTotalBytes != 1024000L * 1024L)
                return Task.FromResult((false, "meminfo parse mismatch."));

            const string fstab = "# Root FS\nUUID=abc / ext4 defaults 0 1\n";
            string withSwap = SystemSettingsConfigCodec.UpsertManagedSwapInFstabLossless(fstab, "/utools.swap");
            if (!withSwap.Contains("UUID=abc / ext4 defaults 0 1", StringComparison.Ordinal) ||
                SystemSettingsConfigCodec.FindManagedSwapFileInFstab(withSwap) != "/utools.swap")
                return Task.FromResult((false, "Swap fstab insert failed."));

            string withoutSwap = SystemSettingsConfigCodec.UpsertManagedSwapInFstabLossless(withSwap, null);
            if (SystemSettingsConfigCodec.FindManagedSwapFileInFstab(withoutSwap) is not null ||
                !withoutSwap.Contains("UUID=abc / ext4 defaults 0 1", StringComparison.Ordinal))
                return Task.FromResult((false, "Swap fstab removal failed."));

            string sysctl = SystemSettingsConfigCodec.RenderSwappinessSysctl(10);
            if (SystemSettingsConfigCodec.ParseSwappinessConfig(sysctl) != 10)
                return Task.FromResult((false, "Swappiness sysctl round-trip failed."));

            return Task.FromResult((true, "Swap codec and parser checks passed."));
        }).ConfigureAwait(false));

        // Case 6: Journald & Coredump Codec/Parser
        results.Add(await RunCaseAsync(6, "SystemSettingsConfigCodec (journald, coredump, disk usage parser)", () =>
        {
            string jText = SystemSettingsConfigCodec.RenderJournaldDropIn(JournalStorageMode.Persistent, 256, 64, 30);
            ParsedJournaldConfig jParsed = SystemSettingsConfigCodec.ParseJournaldDropIn(jText);
            if (jParsed.StorageMode != JournalStorageMode.Persistent || jParsed.SystemMaxUseMegabytes != 256 ||
                jParsed.RuntimeMaxUseMegabytes != 64 || jParsed.MaxRetentionDays != 30)
                return Task.FromResult((false, "Journald drop-in round-trip failed."));

            string cText = SystemSettingsConfigCodec.RenderCoredumpDropIn(false, 128);
            ParsedCoredumpConfig cParsed = SystemSettingsConfigCodec.ParseCoredumpDropIn(cText);
            if (cParsed.Enabled || cParsed.MaxUseMegabytes != 128)
                return Task.FromResult((false, "Coredump drop-in round-trip failed."));

            long bytes = SystemSettingsOutputParser.ParseJournalDiskUsageBytes("Archived and active journals take up 48.0M in the file system.");
            if (bytes != 48L * 1024L * 1024L)
                return Task.FromResult((false, $"Unexpected journal usage bytes: {bytes}"));

            return Task.FromResult((true, "Journald and coredump checks passed."));
        }).ConfigureAwait(false));

        // Case 7: /etc/default/utools Codec
        results.Add(await RunCaseAsync(7, "SystemSettingsConfigCodec (/etc/default/utools legacy & 3 modes + HTTPS + IPv6)", () =>
        {
            const string legacy = "# UTools\nASPNETCORE_URLS=http://0.0.0.0:5080\nASPNETCORE_ENVIRONMENT=Production\n";
            ParsedUToolsConfig parsedLegacy = SystemSettingsConfigCodec.ParseUToolsDefaultConfig(legacy);
            if (parsedLegacy.BindAddress != "0.0.0.0" || parsedLegacy.Port != 5080 || parsedLegacy.UseHttps || parsedLegacy.Mode != UToolsOperatingMode.Service)
                return Task.FromResult((false, "Legacy config parse mismatch."));

            string updated = SystemSettingsConfigCodec.UpdateUToolsDefaultConfigLossless(legacy, "::", 8443, true, UToolsOperatingMode.OneShot);
            ParsedUToolsConfig parsedUpdated = SystemSettingsConfigCodec.ParseUToolsDefaultConfig(updated);
            if (parsedUpdated.BindAddress != "::" || parsedUpdated.Port != 8443 || !parsedUpdated.UseHttps || parsedUpdated.Mode != UToolsOperatingMode.OneShot ||
                !updated.Contains("ASPNETCORE_URLS=https://[::]:8443", StringComparison.Ordinal))
                return Task.FromResult((false, $"Updated config mismatch:\n{updated}"));

            return Task.FromResult((true, "UTools default config codec checks passed."));
        }).ConfigureAwait(false));

        // Case 8: Live read-only snapshot on Linux board
        results.Add(await RunCaseAsync(8, "Live GetWorkspaceSnapshotAsync (read-only)", async () =>
        {
            ModuleResult<SystemSettingsSnapshotDto> snapRes = await _systemService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
            if (!snapRes.Succeeded || snapRes.Value is null)
                return (false, $"Snapshot failed: {snapRes.ErrorCode} {snapRes.ErrorMessage}");

            SystemSettingsSnapshotDto s = snapRes.Value;
            if (s.Swap.MemTotalBytes <= 0 || s.Power.UptimeSeconds <= 0 || string.IsNullOrWhiteSpace(s.UToolsPanel.Version))
                return (false, $"Unexpected live metrics: mem={s.Swap.MemTotalBytes}, uptime={s.Power.UptimeSeconds}, ver='{s.UToolsPanel.Version}'");

            return (true, $"Snapshot OK: ssh={s.Ssh.IsActive}:{s.Ssh.Port}, tz={s.DateTime.Timezone}, lang={s.Locale.CurrentLang}, uptime={s.Power.UptimeSeconds}s, disks={s.Swap.EligibleDisks.Count}");
        }).ConfigureAwait(false));

        // Case 9: Isolated file mutation tests in /tmp/utools-debug/system-selftest-<id>/
        results.Add(await RunCaseAsync(9, "Isolated storage mutations (permission check & atomic drop-ins)", async () =>
        {
            bool canSudo = session.Capabilities is { IsRoot: true } or { CanSudo: true };
            string tempRoot = $"/tmp/utools-debug/system-selftest-{Guid.NewGuid():N}";
            var isoPaths = new SystemSettingsStoragePaths(
                SshdConfigPath: $"{tempRoot}/ssh/sshd_config",
                SshdDropInPath: $"{tempRoot}/ssh/sshd_config.d/99-utools.conf",
                LocaleGenPath: $"{tempRoot}/locale.gen",
                DefaultLocalePath: $"{tempRoot}/default-locale",
                LocaleConfPath: $"{tempRoot}/locale.conf",
                TimesyncdDropInPath: $"{tempRoot}/timesyncd.conf.d/99-utools.conf",
                FstabPath: $"{tempRoot}/fstab",
                SwapSysctlPath: $"{tempRoot}/sysctl.d/99-utools-swap.conf",
                JournaldDropInPath: $"{tempRoot}/journald.conf.d/99-utools.conf",
                CoredumpDropInPath: $"{tempRoot}/coredump.conf.d/99-utools.conf",
                CoredumpDirectory: $"{tempRoot}/coredumps",
                RebootRequiredFlagPath: $"{tempRoot}/reboot-required",
                RebootRequiredPackagesPath: $"{tempRoot}/reboot-required.pkgs",
                UToolsDefaultConfigPath: $"{tempRoot}/default-utools",
                UToolsStateDirectory: $"{tempRoot}/state");
            var isoService = new LinuxSystemSettingsService(_commandRunner, _fileAccessor, isoPaths);

            if (!canSudo)
            {
                ModuleResult denied = await isoService.UpdateJournaldSettingsAsync(
                    new JournaldUpdateRequest(JournalStorageMode.Persistent, 128, 32, 7),
                    session,
                    ct).ConfigureAwait(false);
                if (denied.Succeeded || denied.ErrorCode != ModuleErrorCode.PermissionDenied)
                    return (false, $"Expected PermissionDenied for non-sudo caller, got {denied.ErrorCode}.");
                return (true, "Non-sudo caller cleanly rejected with PermissionDenied.");
            }

            try
            {
                _ = await _fileAccessor.EnsureDirectoryAsync(isoPaths.CoredumpDirectory, "0755", null, null, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                _ = await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest($"{isoPaths.CoredumpDirectory}/core.test", "dump", "0644", null, null, CommandPrivilegeMode.RequireSudo),
                    session,
                    ct).ConfigureAwait(false);

                ModuleResult jRes = await isoService.UpdateJournaldSettingsAsync(
                    new JournaldUpdateRequest(JournalStorageMode.Persistent, 128, 32, 14, VacuumImmediately: false),
                    session,
                    ct).ConfigureAwait(false);
                if (!jRes.Succeeded) return (false, $"Isolated journald write failed: {jRes.ErrorMessage}");

                ModuleResult cRes = await isoService.UpdateCoredumpSettingsAsync(new CoredumpUpdateRequest(false, 64), session, ct).ConfigureAwait(false);
                if (!cRes.Succeeded) return (false, $"Isolated coredump write failed: {cRes.ErrorMessage}");

                ModuleResult clrRes = await isoService.ClearCoredumpsAsync(session, ct).ConfigureAwait(false);
                if (!clrRes.Succeeded) return (false, $"Isolated coredump clear failed: {clrRes.ErrorMessage}");

                ModuleResult swRes = await isoService.SetSwappinessAsync(15, session, ct).ConfigureAwait(false);
                if (!swRes.Succeeded) return (false, $"Isolated swappiness write failed: {swRes.ErrorMessage}");

                ModuleResult<UToolsPanelUpdateResultDto> uRes = await isoService.UpdateUToolsPanelSettingsAsync(
                    new UToolsPanelUpdateRequest("127.0.0.1", 5095, true, UToolsOperatingMode.OneShot, ApplyImmediately: false),
                    session,
                    ct).ConfigureAwait(false);
                if (!uRes.Succeeded || uRes.Value is null || !uRes.Value.Settings.UseHttps || uRes.Value.Settings.ConfiguredMode != UToolsOperatingMode.OneShot)
                    return (false, $"Isolated UTools config failed: {uRes.ErrorMessage}");

                return (true, "All isolated sudo mutations (journald, coredump, clear, swappiness, utools-config) succeeded.");
            }
            finally
            {
                _ = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "rm",
                        Arguments = ["-rf", tempRoot],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                        Timeout = TimeSpan.FromSeconds(10)
                    },
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }
        }).ConfigureAwait(false));

        int passed = results.Count(c => c.Passed);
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
            return new SelfTestCaseOutput(id, name, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), $"Exception: {ex.Message}");
        }
    }
}
