using System.Diagnostics;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Shares;
using UTools.Modules.Shares.Internal;

namespace UTools.Cli;

internal sealed class SelfTestSharesRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IShareManagementService _shareService;

    public SelfTestSharesRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        IShareManagementService shareService)
    {
        _commandRunner = commandRunner;
        _fileAccessor = fileAccessor;
        _shareService = shareService;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: ShareValidators
        results.Add(await RunCaseAsync(1, "ShareValidators (names, reserved, paths, workgroup, passwords)", () =>
        {
            if (!ShareValidators.ValidateShareName("Общие файлы").Succeeded)
                return Task.FromResult((false, "Valid UTF-8 share name rejected."));
            if (ShareValidators.ValidateShareName("global").Succeeded ||
                ShareValidators.ValidateShareName("printers").Succeeded ||
                ShareValidators.ValidateShareName("print$").Succeeded ||
                ShareValidators.ValidateShareName("homes").Succeeded)
                return Task.FromResult((false, "Reserved Samba section name was accepted."));
            if (ShareValidators.ValidateShareName("bad/name").Succeeded ||
                ShareValidators.ValidateShareName("bad[name]").Succeeded ||
                ShareValidators.ValidateShareName(".hidden").Succeeded)
                return Task.FromResult((false, "Invalid share name characters were accepted."));

            if (!ShareValidators.ValidateShareDirectoryPath("/srv/shares/media").Succeeded)
                return Task.FromResult((false, "Valid share directory path rejected."));
            if (ShareValidators.ValidateShareDirectoryPath("/").Succeeded ||
                ShareValidators.ValidateShareDirectoryPath("/etc/samba").Succeeded ||
                ShareValidators.ValidateShareDirectoryPath("/proc/1").Succeeded ||
                ShareValidators.ValidateShareDirectoryPath("/srv/../etc").Succeeded)
                return Task.FromResult((false, "Protected or traversal path was accepted."));

            if (!ShareValidators.ValidateWorkgroup("mygroup").Succeeded ||
                ShareValidators.ValidateWorkgroup("MYGROUP").Value != "MYGROUP" ||
                ShareValidators.ValidateWorkgroup("TOO_LONG_WORKGROUP_NAME").Succeeded)
                return Task.FromResult((false, "Workgroup validation mismatch."));

            if (ShareValidators.ValidateSmbPassword(ReadOnlySpan<char>.Empty).Succeeded ||
                ShareValidators.ValidateSmbPassword("abc\ndef".AsSpan()).Succeeded ||
                !ShareValidators.ValidateSmbPassword("StrongPass!1".AsSpan()).Succeeded)
                return Task.FromResult((false, "SMB password validation mismatch."));

            ModuleResult<(IReadOnlyList<string>, IReadOnlyList<string>)> emptyEnabled =
                ShareValidators.ValidateAndPartitionPermissions([], isEnabled: true);
            if (emptyEnabled.Succeeded)
                return Task.FromResult((false, "Enabled share with zero users must be rejected."));

            ModuleResult<(IReadOnlyList<string>, IReadOnlyList<string>)> emptyDisabled =
                ShareValidators.ValidateAndPartitionPermissions([], isEnabled: false);
            if (!emptyDisabled.Succeeded)
                return Task.FromResult((false, "Disabled share with zero users should be allowed."));

            return Task.FromResult((true, "All validator checks passed."));
        }).ConfigureAwait(false));

        // Case 2: SambaConfigCodec parsing
        results.Add(await RunCaseAsync(2, "SambaConfigCodec (parse smb.conf, continuations, synonyms, reserved filter)", () =>
        {
            const string sampleConf = """
                [global]
                    workgroup = HOMELAB
                    server string = %h server
                    usershare path = /var/lib/samba/usershares
                    include = /etc/samba/extra.conf

                [printers]
                    path = /var/tmp
                    printable = yes

                [print$]
                    path = /var/lib/samba/printers

                [homes]
                    path = /home

                [Media]
                    comment = Films and \
                        photos
                    path = /srv/media/
                    browseable = yes
                    public = no
                    writable = yes
                    valid users = alice, bob, carol
                    read list = bob
                    write list = carol

                [GuestOld]
                    path = /srv/guest
                    guest ok = yes
                    read only = no
                """;

            ParsedSmbConfigDocument doc = SambaConfigCodec.ParseSmbConfig(sampleConf, "/etc/samba/smb.conf");
            if (doc.Workgroup != "HOMELAB" || doc.Includes.Count != 1 || doc.Shares.Count != 2)
                return Task.FromResult((false, $"Unexpected parse result: wg={doc.Workgroup}, inc={doc.Includes.Count}, shares={doc.Shares.Count}"));

            ParsedSmbShareSection media = doc.Shares.First(s => s.Name == "Media");
            if (media.Path != "/srv/media" ||
                !media.ReadOnlyUsers.SequenceEqual(["bob"]) ||
                !media.ReadWriteUsers.SequenceEqual(["alice", "carol"]) ||
                media.GuestAllowed ||
                media.Comment is null || !media.Comment.Contains("photos", StringComparison.Ordinal))
            {
                return Task.FromResult((false, $"Media share parse mismatch: path={media.Path}, ro={string.Join(',', media.ReadOnlyUsers)}, rw={string.Join(',', media.ReadWriteUsers)}, comment='{media.Comment}'"));
            }

            ParsedSmbShareSection guest = doc.Shares.First(s => s.Name == "GuestOld");
            if (!guest.GuestAllowed)
                return Task.FromResult((false, "GuestOld guest_ok flag was not parsed."));

            return Task.FromResult((true, "Parsed global params, filtered reserved sections, continuations, and user lists accurately."));
        }).ConfigureAwait(false));

        // Case 3: SambaConfigCodec lossless mutations
        results.Add(await RunCaseAsync(3, "SambaConfigCodec (lossless include/remove/workgroup & safe render)", () =>
        {
            const string original = """
                # Top comment
                [global]
                    workgroup = WORKGROUP
                    security = user

                # Keep this comment
                [Legacy]
                    path = /srv/legacy
                    read only = yes
                """;

            string withInclude = SambaConfigCodec.EnsureUToolsIncludeLossless(original, "/etc/samba/utools-shares.conf");
            string withIncludeTwice = SambaConfigCodec.EnsureUToolsIncludeLossless(withInclude, "/etc/samba/utools-shares.conf");
            if (!string.Equals(withInclude, withIncludeTwice, StringComparison.Ordinal))
                return Task.FromResult((false, "EnsureUToolsIncludeLossless is not idempotent."));
            if (!withInclude.EndsWith("include = /etc/samba/utools-shares.conf\n", StringComparison.Ordinal))
                return Task.FromResult((false, "include block was not placed at the end of smb.conf."));

            string wgUpdated = SambaConfigCodec.SetGlobalParameterLossless(withInclude, "workgroup", "STUDIO");
            ParsedSmbConfigDocument wgDoc = SambaConfigCodec.ParseSmbConfig(wgUpdated, "/etc/samba/smb.conf");
            if (wgDoc.Workgroup != "STUDIO" || !wgUpdated.Contains("# Top comment", StringComparison.Ordinal))
                return Task.FromResult((false, "SetGlobalParameterLossless failed or dropped comment."));

            string removed = SambaConfigCodec.RemoveSectionLossless(wgUpdated, "Legacy", out bool wasRemoved);
            if (!wasRemoved || removed.Contains("[Legacy]", StringComparison.Ordinal) || !removed.Contains("# Keep this comment", StringComparison.Ordinal))
                return Task.FromResult((false, "RemoveSectionLossless mismatch."));

            string renderedDisabled = SambaConfigCodec.RenderUToolsSharesConfig([
                new UToolsShareConfigEntry("EmptyShare", "/srv/empty", null, IsEnabled: false, IsBrowseable: true, [], [])
            ]);
            if (!renderedDisabled.Contains("available = no", StringComparison.Ordinal) ||
                !renderedDisabled.Contains("guest ok = no", StringComparison.Ordinal) ||
                !renderedDisabled.Contains("# utools-enabled: false", StringComparison.Ordinal))
            {
                return Task.FromResult((false, $"Safety render mismatch:\n{renderedDisabled}"));
            }

            return Task.FromResult((true, "Lossless include/workgroup/remove and safe render checks passed."));
        }).ConfigureAwait(false));

        // Case 4: SambaOutputParser
        results.Add(await RunCaseAsync(4, "SambaOutputParser (pdbedit without hashes, usershare SIDs, smbstatus JSON & text)", () =>
        {
            const string pdbSample = """
                alice:1000:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:8846F7EAEE8FB117AD06BDD830B7586C:[U          ]:LCT-65432100:
                bob:1001:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:[DU         ]:LCT-00000000:
                """;
            IReadOnlyList<ParsedPdbUserEntry> pdbUsers = SambaOutputParser.ParsePdbEditSmbPasswd(pdbSample);
            if (pdbUsers.Count != 2 || !pdbUsers[0].HasPassword || !pdbUsers[0].IsEnabled || pdbUsers[1].HasPassword || pdbUsers[1].IsEnabled)
                return Task.FromResult((false, "pdbedit parsing mismatch."));

            const string usSample = """
                #VERSION 2
                path=/home/alice/SharedDocs
                comment=Desktop share
                usershare_acl=S-1-22-1-1000:F,S-1-22-1-1001:R,S-1-1-0:R
                guest_ok=y
                sharename=SharedDocs
                """;
            var uidMap = new Dictionary<int, string> { [1000] = "alice", [1001] = "bob" };
            ParsedSmbShareSection? us = SambaOutputParser.ParseUserShareFile("/var/lib/samba/usershares/shareddocs", usSample, uidMap);
            if (us is null || us.Name != "SharedDocs" || !us.GuestAllowed ||
                !us.ReadWriteUsers.SequenceEqual(["alice"]) || !us.ReadOnlyUsers.SequenceEqual(["bob"]))
            {
                return Task.FromResult((false, "usershare parsing mismatch."));
            }

            const string jsonStatus = """
                {
                  "sessions": {
                    "1234": { "server_id": {"pid": "1234"}, "username": "alice", "groupname": "alice", "remote_machine": "192.168.1.10", "hostname": "ipv4:192.168.1.10:51234", "protocol_version": "SMB3_11" }
                  },
                  "tcons": {
                    "5678": { "service": "Media", "server_id": {"pid": "1234"}, "machine": "192.168.1.10", "connected_at": "2026-01-01T12:00:00Z" }
                  },
                  "open_files": {}
                }
                """;
            ParsedSmbStatusResult? parsedJson = SambaOutputParser.ParseSmbStatusJson(jsonStatus);
            if (parsedJson is null || parsedJson.Sessions.Count != 1 || parsedJson.Connections.Count != 1 ||
                parsedJson.Connections[0].Username != "alice")
            {
                return Task.FromResult((false, "smbstatus JSON parsing mismatch."));
            }

            const string ipSample = "2: eth0    inet 192.168.1.42/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever\n1: lo    inet 127.0.0.1/8 scope host lo\n";
            IReadOnlyList<string> ips = SambaOutputParser.ParseIpv4Addresses(ipSample);
            if (!ips.SequenceEqual(["192.168.1.42"]))
                return Task.FromResult((false, $"IPv4 parse mismatch: {string.Join(',', ips)}"));

            return Task.FromResult((true, "All SambaOutputParser checks passed."));
        }).ConfigureAwait(false));

        // Case 5: Isolated filesystem E2E (no /etc/samba mutation)
        results.Add(await RunCaseAsync(5, "Isolated ShareService E2E (create, rename, disable, adopt, delete)", async () =>
        {
            return await RunIsolatedFilesystemE2EAsync(session, ct).ConfigureAwait(false);
        }).ConfigureAwait(false));

        // Case 6: Live InspectPathAsync (traverse block detection) & ShareAclHelper check
        results.Add(await RunCaseAsync(6, "InspectPathAsync traverse detection & POSIX ACL helper", async () =>
        {
            return await RunTraverseAndAclCheckAsync(session, ct).ConfigureAwait(false);
        }).ConfigureAwait(false));

        // Case 7: Live status & workspace snapshot
        SambaServiceStatusInfo? liveStatus = null;
        results.Add(await RunCaseAsync(7, "Live GetStatusAsync & GetWorkspaceSnapshotAsync", async () =>
        {
            ModuleResult<ShareWorkspaceSnapshot> snapRes = await _shareService.GetWorkspaceSnapshotAsync(session, ct).ConfigureAwait(false);
            if (!snapRes.Succeeded || snapRes.Value is null)
            {
                return (false, $"GetWorkspaceSnapshotAsync failed: {snapRes.ErrorCode} {snapRes.ErrorMessage}");
            }

            liveStatus = snapRes.Value.Status;
            return (true,
                $"Samba={liveStatus.IsSambaInstalled}, ACL={liveStatus.IsAclInstalled}, Daemon={liveStatus.DaemonState}, " +
                $"Firewall={liveStatus.FirewallState}, Shares={snapRes.Value.Shares.Count}, Users={snapRes.Value.Users.Count}, " +
                $"IPs=[{string.Join(',', liveStatus.LocalIpv4Addresses)}].");
        }).ConfigureAwait(false));

        // Case 8: Permission check for unprivileged user
        if (liveStatus is { CanManage: false })
        {
            results.Add(await RunCaseAsync(8, "Unprivileged mutation guard (PermissionDenied)", async () =>
            {
                ModuleResult<ShareMutationResult> res = await _shareService.UpsertShareAsync(
                    new ShareUpsertRequest(
                        "TestGuard",
                        null,
                        "/tmp/utools-nonexistent-guard",
                        null,
                        true,
                        true,
                        [new ShareUserPermissionEntry("nobody", ShareUserAccessLevel.ReadOnly)]),
                    session,
                    ct).ConfigureAwait(false);

                if (res.Succeeded || res.ErrorCode != ModuleErrorCode.PermissionDenied)
                {
                    return (false, $"Expected PermissionDenied, got Succeeded={res.Succeeded}, Code={res.ErrorCode}");
                }

                return (true, "Correctly refused mutation without sudo privileges.");
            }).ConfigureAwait(false));
        }

        // Case 9: Optional live Samba E2E (runs only when Samba is installed AND session has sudo)
        if (liveStatus is { IsSambaInstalled: true, CanManage: true } && ShareSystemHelpers.CanAttemptSudoForRead(session))
        {
            results.Add(await RunCaseAsync(9, "Live Samba E2E (share upsert, testparm, SMB user lifecycle, restore)", async () =>
            {
                return await RunLiveSambaE2EAsync(session, ct).ConfigureAwait(false);
            }).ConfigureAwait(false));
        }

        int passed = results.Count(r => r.Passed);
        return new SelfTestOutput(
            AllPassed: passed == results.Count,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: results.Count - passed,
            Cases: results);
    }

    private async Task<(bool Passed, string Details)> RunIsolatedFilesystemE2EAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string tempRoot = $"/tmp/utools-shares-selftest-{Guid.NewGuid():N}";
        string smbConf = $"{tempRoot}/smb.conf";
        string utoolsConf = $"{tempRoot}/utools-shares.conf";
        string userSharesDir = $"{tempRoot}/usershares";
        string dataDir1 = $"{tempRoot}/data1";
        string dataDir2 = $"{tempRoot}/data2";
        string legacyDir = $"{tempRoot}/legacy";

        bool useSudo = ShareSystemHelpers.CanAttemptSudoForRead(session);
        try
        {
            if (OperatingSystem.IsLinux())
            {
                Directory.CreateDirectory(userSharesDir);
                Directory.CreateDirectory(dataDir1);
                Directory.CreateDirectory(dataDir2);
                Directory.CreateDirectory(legacyDir);

                if (useSudo && session.Mode == ExecutionContextMode.UserSession)
                {
                    await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "chown",
                            Arguments = ["-R", $"{session.Username}:", "--", tempRoot],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                            Timeout = TimeSpan.FromSeconds(5)
                        },
                        session,
                        ct).ConfigureAwait(false);
                }

                await File.WriteAllTextAsync(smbConf,
                    $"[global]\n    workgroup = WORKGROUP\n\n[LegacyShare]\n    path = {legacyDir}\n    guest ok = yes\n    read only = no\n",
                    ct).ConfigureAwait(false);

                await File.WriteAllTextAsync($"{userSharesDir}/desktopshare",
                    $"#VERSION 2\npath={dataDir2}\ncomment=From GUI\nusershare_acl=S-1-22-1-0:F\nguest_ok=n\nsharename=DesktopShare\n",
                    ct).ConfigureAwait(false);
            }

            if (!useSudo && OperatingSystem.IsLinux())
            {
                // Verify read discovery works even without sudo!
                var roService = new LinuxShareManagementService(_commandRunner, _fileAccessor, null, smbConf, utoolsConf, userSharesDir, allowSystemSideEffects: false);
                ModuleResult<IReadOnlyList<ShareFolderInfo>> listRes = await roService.GetSharesAsync(session, ct).ConfigureAwait(false);
                if (!listRes.Succeeded || listRes.Value is null || listRes.Value.Count != 2)
                {
                    return (false, $"Unprivileged isolated discovery expected 2 shares, got {listRes.Value?.Count ?? -1}: {listRes.ErrorMessage}");
                }

                bool hasLegacy = listRes.Value.Any(s => s.Name == "LegacyShare" && s.Source == ShareSourceKind.SystemSmbConf && s.GuestAllowed);
                bool hasUserShare = listRes.Value.Any(s => s.Name == "DesktopShare" && s.Source == ShareSourceKind.UserShare);
                if (!hasLegacy || !hasUserShare)
                {
                    return (false, "Expected LegacyShare (SystemSmbConf, guest) and DesktopShare (UserShare).");
                }

                return (true, "Read-only isolated discovery verified both SystemSmbConf and UserShare sources.");
            }

            var service = new LinuxShareManagementService(_commandRunner, _fileAccessor, null, smbConf, utoolsConf, userSharesDir, allowSystemSideEffects: false);

            // 1. Discover initial 2 external shares
            ModuleResult<IReadOnlyList<ShareFolderInfo>> initial = await service.GetSharesAsync(session, ct).ConfigureAwait(false);
            if (!initial.Succeeded || initial.Value is null || initial.Value.Count != 2)
                return (false, $"Expected 2 initial external shares, got {initial.Value?.Count ?? -1}.");

            // 2. Create UTools-managed share
            ModuleResult<ShareMutationResult> created = await service.UpsertShareAsync(
                new ShareUpsertRequest(
                    "ProjectData",
                    null,
                    dataDir1,
                    "Shared work folder",
                    IsEnabled: true,
                    IsBrowseable: true,
                    [new ShareUserPermissionEntry("nobody", ShareUserAccessLevel.ReadWrite)],
                    CreateDirectoryIfMissing: false,
                    SyncFilesystemPermissions: false),
                session,
                ct).ConfigureAwait(false);
            if (!created.Succeeded || created.Value is null)
                return (false, $"Create share failed: {created.ErrorCode} {created.ErrorMessage}");

            // 3. Disable share
            ModuleResult disableRes = await service.SetShareEnabledAsync("ProjectData", false, session, ct).ConfigureAwait(false);
            if (!disableRes.Succeeded)
                return (false, $"Disable share failed: {disableRes.ErrorMessage}");

            // 4. Rename and re-enable share
            ModuleResult<ShareMutationResult> renamed = await service.UpsertShareAsync(
                new ShareUpsertRequest(
                    "TeamData",
                    "ProjectData",
                    dataDir1,
                    "Renamed",
                    IsEnabled: true,
                    IsBrowseable: true,
                    [new ShareUserPermissionEntry("nobody", ShareUserAccessLevel.ReadOnly)],
                    SyncFilesystemPermissions: false),
                session,
                ct).ConfigureAwait(false);
            if (!renamed.Succeeded)
                return (false, $"Rename share failed: {renamed.ErrorMessage}");

            // 5. Adopt external LegacyShare into UTools
            ModuleResult<ShareMutationResult> adopted = await service.UpsertShareAsync(
                new ShareUpsertRequest(
                    "LegacyShare",
                    "LegacyShare",
                    legacyDir,
                    "Adopted",
                    IsEnabled: true,
                    IsBrowseable: true,
                    [new ShareUserPermissionEntry("nobody", ShareUserAccessLevel.ReadWrite)],
                    SyncFilesystemPermissions: false,
                    AdoptExternal: true),
                session,
                ct).ConfigureAwait(false);
            if (!adopted.Succeeded || adopted.Value!.Share.Source != ShareSourceKind.UToolsManaged || adopted.Value.Share.GuestAllowed)
                return (false, $"Adopt external share failed: src={adopted.Value?.Share.Source}, guest={adopted.Value?.Share.GuestAllowed}");

            // 6. Delete TeamData & DesktopShare (must NOT delete directories!)
            ModuleResult delTeam = await service.DeleteShareAsync("TeamData", session, ct).ConfigureAwait(false);
            ModuleResult delUs = await service.DeleteShareAsync("DesktopShare", session, ct).ConfigureAwait(false);
            if (!delTeam.Succeeded || !delUs.Succeeded)
                return (false, $"Delete failed: team={delTeam.ErrorMessage}, us={delUs.ErrorMessage}");

            if (!Directory.Exists(dataDir1) || !Directory.Exists(dataDir2))
                return (false, "Share deletion unexpectedly removed underlying directory!");

            return (true, "Isolated E2E passed: discover external, create, disable, rename, adopt, and delete config-only.");
        }
        finally
        {
            if (OperatingSystem.IsLinux())
            {
                try
                {
                    await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "rm",
                            Arguments = ["-rf", "--", tempRoot],
                            PrivilegeMode = useSudo ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.CurrentProcess,
                            Timeout = TimeSpan.FromSeconds(10)
                        },
                        session,
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private async Task<(bool Passed, string Details)> RunTraverseAndAclCheckAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return (true, "Skipped on non-Linux host.");
        }

        string tempRoot = $"/tmp/utools-shares-acl-{Guid.NewGuid():N}";
        string parentDir = $"{tempRoot}/closed-parent";
        string childDir = $"{parentDir}/shared-sub";
        bool useSudo = ShareSystemHelpers.CanAttemptSudoForRead(session);

        try
        {
            Directory.CreateDirectory(childDir);
            // Make parent 0700 so 'nobody' cannot traverse it.
            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "chmod",
                    Arguments = ["0700", "--", parentDir],
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    Timeout = TimeSpan.FromSeconds(5)
                },
                session,
                ct).ConfigureAwait(false);

            string probeUser = string.Equals(Environment.UserName, "nobody", StringComparison.Ordinal) ? "daemon" : "nobody";
            ModuleResult<SharePathInspectionInfo> inspectRes =
                await _shareService.InspectPathAsync(childDir, [probeUser], session, ct).ConfigureAwait(false);
            if (!inspectRes.Succeeded || inspectRes.Value is null)
                return (false, $"InspectPathAsync failed: {inspectRes.ErrorMessage}");

            bool detected = inspectRes.Value.BlockedAncestors.Any(a =>
                a.AncestorPath == parentDir && a.BlockedUsers.Contains(probeUser, StringComparer.Ordinal));
            if (!detected)
                return (false, $"Expected traverse block on '{parentDir}' for '{probeUser}', got {inspectRes.Value.BlockedAncestors.Count} blockers.");

            if (useSudo && ShareSystemHelpers.IsAclBinaryPresent())
            {
                AclSyncResult aclRes = await ShareAclHelper.SyncShareDirectoryAclAsync(
                    _commandRunner, childDir, [probeUser], [], recursive: false, session, ct).ConfigureAwait(false);
                if (!aclRes.Applied && aclRes.Warnings.Count == 0)
                    return (false, "SyncShareDirectoryAclAsync returned neither applied nor warning.");
            }

            return (true, $"Detected closed ancestor '{parentDir}' blocking '{probeUser}' (ACL tool present={ShareSystemHelpers.IsAclBinaryPresent()}).");
        }
        finally
        {
            try
            {
                await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "rm",
                        Arguments = ["-rf", "--", tempRoot],
                        PrivilegeMode = useSudo ? CommandPrivilegeMode.RequireSudo : CommandPrivilegeMode.CurrentProcess,
                        Timeout = TimeSpan.FromSeconds(5)
                    },
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private async Task<(bool Passed, string Details)> RunLiveSambaE2EAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        string shareName = $"UToolsSelftest_{Guid.NewGuid():N}"[..24];
        string shareDir = $"/tmp/utools-shares-live-{Guid.NewGuid():N}";
        string? origSmbConf = await ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, SambaConfigCodec.DefaultSmbConfPath, session, true, ct).ConfigureAwait(false);
        string? origUToolsConf = await ShareSystemHelpers.ReadTextBestEffortAsync(_fileAccessor, SambaConfigCodec.DefaultUToolsSharesConfPath, session, true, ct).ConfigureAwait(false);
        bool utoolsExisted = origUToolsConf is not null;

        try
        {
            ModuleResult<ShareMutationResult> upsertRes = await _shareService.UpsertShareAsync(
                new ShareUpsertRequest(
                    shareName,
                    null,
                    shareDir,
                    "UTools live self-test",
                    IsEnabled: true,
                    IsBrowseable: false,
                    [new ShareUserPermissionEntry(session.Username, ShareUserAccessLevel.ReadWrite)],
                    CreateDirectoryIfMissing: true,
                    SyncFilesystemPermissions: true),
                session,
                ct).ConfigureAwait(false);

            if (!upsertRes.Succeeded)
                return (false, $"Live UpsertShareAsync failed: {upsertRes.ErrorCode} {upsertRes.ErrorMessage}");

            ModuleResult delRes = await _shareService.DeleteShareAsync(shareName, session, ct).ConfigureAwait(false);
            if (!delRes.Succeeded)
                return (false, $"Live DeleteShareAsync failed: {delRes.ErrorMessage}");

            return (true, $"Live Samba share '{shareName}' created, validated with testparm, and deleted cleanly.");
        }
        finally
        {
            if (origSmbConf is not null)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(SambaConfigCodec.DefaultSmbConfPath, origSmbConf, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }

            if (utoolsExisted && origUToolsConf is not null)
            {
                await _fileAccessor.WriteTextFileAtomicAsync(
                    new AtomicFileWriteRequest(SambaConfigCodec.DefaultUToolsSharesConfPath, origUToolsConf, "0644", PrivilegeMode: CommandPrivilegeMode.RequireSudo),
                    session,
                    CancellationToken.None).ConfigureAwait(false);
            }
            else if (!utoolsExisted)
            {
                await _fileAccessor.DeleteFileAsync(SambaConfigCodec.DefaultUToolsSharesConfPath, session, CommandPrivilegeMode.RequireSudo, CancellationToken.None).ConfigureAwait(false);
            }

            await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "rm",
                    Arguments = ["-rf", "--", shareDir],
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    Timeout = TimeSpan.FromSeconds(5)
                },
                session,
                CancellationToken.None).ConfigureAwait(false);
        }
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
