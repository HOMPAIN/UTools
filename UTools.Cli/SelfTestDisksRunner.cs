using System.Diagnostics;
using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Disks;
using UTools.Modules.Disks.Internal;

namespace UTools.Cli;

internal sealed class SelfTestDisksRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly IDiskManagementService _diskService;
    private readonly IDiskJobCoordinator _diskJobCoordinator;

    public SelfTestDisksRunner(
        ILinuxCommandRunner commandRunner,
        IDiskManagementService diskService,
        IDiskJobCoordinator diskJobCoordinator)
    {
        _commandRunner = commandRunner;
        _diskService = diskService;
        _diskJobCoordinator = diskJobCoordinator;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();
        DiskToolCapabilitiesDto? cachedCaps = null;
        IReadOnlyList<DiskSummaryDto>? cachedDisks = null;

        // Case 1: GetCapabilitiesAsync
        results.Add(await RunCaseAsync(1, "GetCapabilitiesAsync (ext4/vfat & partitioners)", async () =>
        {
            ModuleResult<DiskToolCapabilitiesDto> res = await _diskService
                .GetCapabilitiesAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetCapabilitiesAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            DiskToolCapabilitiesDto caps = res.Value;
            cachedCaps = caps;

            DiskFilesystemSupportDto? ext4 = caps.Filesystems.FirstOrDefault(f => f.Filesystem == "ext4");
            DiskFilesystemSupportDto? vfat = caps.Filesystems.FirstOrDefault(f => f.Filesystem == "vfat");

            if (ext4 is null || !ext4.CanFormat)
            {
                return (false, $"Expected ext4 with CanFormat == true (found={ext4 is not null}, CanFormat={ext4?.CanFormat}).");
            }

            if (vfat is null || !vfat.CanFormat)
            {
                return (false, $"Expected vfat with CanFormat == true (found={vfat is not null}, CanFormat={vfat?.CanFormat}).");
            }

            if (!caps.HasSfdisk && !caps.HasParted)
            {
                return (false, "Expected HasSfdisk || HasParted to be true.");
            }

            return (true, $"Sfdisk={caps.HasSfdisk}, Parted={caps.HasParted}, Smartctl={caps.HasSmartctl}, Mdadm={caps.HasMdadm}, Losetup={caps.HasLosetup}, Fuser={caps.HasFuser}, Lsof={caps.HasLsof}, MountCifs={caps.HasMountCifs}, MountNfs={caps.HasMountNfs}, Filesystems={caps.Filesystems.Count}.");
        }).ConfigureAwait(false));

        // Case 2: GetDisksAsync & GetDiskDetailsAsync
        results.Add(await RunCaseAsync(2, "GetDisksAsync & GetDiskDetailsAsync (layout, zram filter, root protection)", async () =>
        {
            ModuleResult<IReadOnlyList<DiskSummaryDto>> res = await _diskService
                .GetDisksAsync(session, forceRefresh: false, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null || res.Value.Count == 0)
            {
                return (false, $"GetDisksAsync failed or returned 0 disks: {res.ErrorCode} {res.ErrorMessage}");
            }

            IReadOnlyList<DiskSummaryDto> disks = res.Value;
            cachedDisks = disks;

            if (disks.Any(d => d.Name.StartsWith("zram", StringComparison.OrdinalIgnoreCase)))
            {
                return (false, "Found zram* device in GetDisksAsync results.");
            }

            bool hasSystemProtectedRoot = disks.Any(d =>
                d.IsSystemProtected ||
                d.Partitions.Any(p => p.IsSystemProtected));

            if (!hasSystemProtectedRoot)
            {
                return (false, "Expected at least one disk or partition with IsSystemProtected == true.");
            }

            foreach (DiskSummaryDto disk in disks)
            {
                if (disk.SizeBytes <= 0)
                {
                    continue;
                }

                if (disk.Segments.Count == 0)
                {
                    return (false, $"Disk '{disk.DevicePath}' has SizeBytes={disk.SizeBytes} but 0 segments.");
                }

                double widthSum = disk.Segments.Sum(s => s.DisplayWidthPercent);
                if (widthSum is < 99.5 or > 100.5)
                {
                    return (false, $"Disk '{disk.DevicePath}' DisplayWidthPercent sum {widthSum:F2} is outside 99.5..100.5.");
                }
            }

            DiskSummaryDto first = disks[0];
            ModuleResult<DiskSummaryDto> detailsRes = await _diskService
                .GetDiskDetailsAsync(first.DevicePath, session, forceRefresh: false, ct)
                .ConfigureAwait(false);

            if (!detailsRes.Succeeded || detailsRes.Value is null ||
                !string.Equals(detailsRes.Value.DevicePath, first.DevicePath, StringComparison.Ordinal))
            {
                return (false, $"GetDiskDetailsAsync('{first.DevicePath}') failed: {detailsRes.ErrorCode} {detailsRes.ErrorMessage}");
            }

            return (true, $"Disks={disks.Count}, First='{first.DevicePath}' ({first.MediaKind}, {first.Segments.Count} segments).");
        }).ConfigureAwait(false));

        // Case 3: Protected resource guards
        results.Add(await RunCaseAsync(3, "Protected resource guards (ProtectedResource on root/system disk & partition)", async () =>
        {
            IReadOnlyList<DiskSummaryDto>? disks = cachedDisks;
            if (disks is null || disks.Count == 0)
            {
                ModuleResult<IReadOnlyList<DiskSummaryDto>> disksRes = await _diskService.GetDisksAsync(session, false, ct).ConfigureAwait(false);
                disks = disksRes.Value;
            }

            ModuleResult unmountRootRes = await _diskService
                .UnmountAsync(new DiskUnmountRequest("/"), session, ct)
                .ConfigureAwait(false);

            if (unmountRootRes.Succeeded || unmountRootRes.ErrorCode != ModuleErrorCode.ProtectedResource)
            {
                return (false, $"Expected ProtectedResource for UnmountAsync('/'), got Succeeded={unmountRootRes.Succeeded}, Code={unmountRootRes.ErrorCode}.");
            }

            DiskSummaryDto? protectedDisk = disks?.FirstOrDefault(d => d.IsSystemProtected);
            if (protectedDisk is null)
            {
                return (false, "No system-protected disk found to test InitializePartitionTableAsync guard.");
            }

            ModuleResult initTableRes = await _diskService
                .InitializePartitionTableAsync(new DiskInitializeTableRequest(protectedDisk.DevicePath, PartitionTableKind.Gpt), session, ct)
                .ConfigureAwait(false);

            if (initTableRes.Succeeded || initTableRes.ErrorCode != ModuleErrorCode.ProtectedResource)
            {
                return (false, $"Expected ProtectedResource for InitializePartitionTableAsync('{protectedDisk.DevicePath}'), got Succeeded={initTableRes.Succeeded}, Code={initTableRes.ErrorCode}.");
            }

            DiskPartitionDto? protectedPart = disks!
                .SelectMany(d => d.Partitions)
                .FirstOrDefault(p => p.IsSystemProtected);

            if (protectedPart is not null)
            {
                ModuleResult delPartRes = await _diskService
                    .DeletePartitionAsync(protectedPart.DevicePath, session, ct)
                    .ConfigureAwait(false);

                if (delPartRes.Succeeded || delPartRes.ErrorCode != ModuleErrorCode.ProtectedResource)
                {
                    return (false, $"Expected ProtectedResource for DeletePartitionAsync('{protectedPart.DevicePath}'), got Succeeded={delPartRes.Succeeded}, Code={delPartRes.ErrorCode}.");
                }
            }

            return (true, $"Verified ProtectedResource on UnmountAsync('/'), InitializePartitionTableAsync('{protectedDisk.DevicePath}'), and DeletePartitionAsync('{protectedPart?.DevicePath ?? "N/A"}').");
        }).ConfigureAwait(false));

        // Case 4: GetMountsOverviewAsync
        results.Add(await RunCaseAsync(4, "GetMountsOverviewAsync (root '/' entry with TotalBytes > 0)", async () =>
        {
            ModuleResult<DiskMountsOverviewDto> res = await _diskService
                .GetMountsOverviewAsync(session, ct)
                .ConfigureAwait(false);

            if (!res.Succeeded || res.Value is null)
            {
                return (false, $"GetMountsOverviewAsync failed: {res.ErrorCode} {res.ErrorMessage}");
            }

            DiskMountEntryDto? root = res.Value.Entries.FirstOrDefault(e =>
                string.Equals(e.MountPoint, "/", StringComparison.Ordinal));

            if (root is null)
            {
                return (false, $"Root mount '/' not found among {res.Value.Entries.Count} mount entries.");
            }

            if (root.TotalBytes is not > 0)
            {
                return (false, $"Expected root '/' TotalBytes > 0, got {root.TotalBytes}.");
            }

            return (true, $"Entries={res.Value.Entries.Count}, FstabRecords={res.Value.FstabRecords.Count}, Root='{root.SourceDevice}' ({root.Filesystem}, TotalBytes={root.TotalBytes}).");
        }).ConfigureAwait(false));

        // Case 5: GetRaidOverviewAsync + MdstatParser.ParseProcMdstat unit checks
        results.Add(await RunCaseAsync(5, "GetRaidOverviewAsync & MdstatParser.ParseProcMdstat unit checks", async () =>
        {
            ModuleResult<DiskRaidOverviewDto> raidRes = await _diskService
                .GetRaidOverviewAsync(session, ct)
                .ConfigureAwait(false);

            if (!raidRes.Succeeded || raidRes.Value is null)
            {
                return (false, $"GetRaidOverviewAsync failed: {raidRes.ErrorCode} {raidRes.ErrorMessage}");
            }

            const string cleanRaid1Sample = """
                Personalities : [raid1]
                md0 : active raid1 sdb1[1] sda1[0]
                      1047552 blocks super 1.2 [2/2] [UU]

                unused devices: <none>
                """;

            IReadOnlyList<RaidArrayDto> cleanParsed = MdstatParser.ParseProcMdstat(cleanRaid1Sample);
            if (cleanParsed.Count != 1 ||
                cleanParsed[0].Name != "md0" ||
                cleanParsed[0].Level != "raid1" ||
                cleanParsed[0].State != RaidArrayState.Active ||
                cleanParsed[0].RaidDisksCount != 2 ||
                cleanParsed[0].ActiveDisksCount != 2 ||
                cleanParsed[0].DegradedCount != 0 ||
                cleanParsed[0].Members.Count != 2)
            {
                return (false, "MdstatParser failed clean RAID1 check.");
            }

            const string degradedRaid5Sample = """
                Personalities : [raid5]
                md1 : active raid5 sda1[0] sdb1[1] sdc1[2](F)
                      2095104 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]
                """;

            IReadOnlyList<RaidArrayDto> degradedParsed = MdstatParser.ParseProcMdstat(degradedRaid5Sample);
            if (degradedParsed.Count != 1 ||
                degradedParsed[0].Name != "md1" ||
                degradedParsed[0].Level != "raid5" ||
                degradedParsed[0].State != RaidArrayState.Degraded ||
                degradedParsed[0].RaidDisksCount != 3 ||
                degradedParsed[0].ActiveDisksCount != 2 ||
                degradedParsed[0].DegradedCount != 1 ||
                !degradedParsed[0].Members.Any(m => m.DevicePath == "/dev/sdc1" && m.Role == RaidMemberRole.Faulty))
            {
                return (false, "MdstatParser failed degraded RAID5 [UU_] check.");
            }

            const string recoverySample = """
                Personalities : [raid1]
                md2 : active raid1 sdb1[1] sda1[0]
                      1047552 blocks super 1.2 [2/1] [U_]
                      [===>.................]  recovery = 18.4% (193024/1047552) finish=1.2min speed=11900K/sec
                """;

            IReadOnlyList<RaidArrayDto> recoveryParsed = MdstatParser.ParseProcMdstat(recoverySample);
            if (recoveryParsed.Count != 1 ||
                recoveryParsed[0].State != RaidArrayState.Recovering ||
                recoveryParsed[0].SyncAction != "recovery" ||
                recoveryParsed[0].SyncProgressPercent is not 18.4 ||
                recoveryParsed[0].SyncEtaMinutes is not 1.2 ||
                recoveryParsed[0].SyncSpeedKbps != 11900)
            {
                return (false, "MdstatParser failed recovery progress % check.");
            }

            return (true, $"Live mdadm={raidRes.Value.IsMdadmInstalled}, Arrays={raidRes.Value.Arrays.Count}, Candidates={raidRes.Value.CandidateDevices.Count}; MdstatParser unit checks passed.");
        }).ConfigureAwait(false));

        // Case 6: FstabCodec lossless round-trip & protection checks
        results.Add(await RunCaseAsync(6, "FstabCodec lossless round-trip & '/' / swap protection", () =>
        {
            const string sampleFstab =
                "# /etc/fstab: static file system information.\n" +
                "# <file system> <mount point> <type> <options> <dump> <pass>\n" +
                "UUID=1111-2222-3333-4444\t/\text4\terrors=remount-ro\t0\t1\n" +
                "UUID=aaaa-bbbb\tnone\tswap\tsw\t0\t0\n";

            IReadOnlyList<FstabRecordDto> initial = FstabCodec.Parse(sampleFstab);
            if (initial.Count != 2 || !initial[0].IsSystemProtected || !initial[1].IsSystemProtected)
            {
                return Task.FromResult((false, $"Initial FstabCodec.Parse mismatch (count={initial.Count})."));
            }

            int rootLine = initial[0].LineNumber;
            int swapLine = initial[1].LineNumber;

            if (FstabCodec.SetEnabled(sampleFstab, rootLine, false).ErrorCode != ModuleErrorCode.ProtectedResource ||
                FstabCodec.Remove(sampleFstab, rootLine).ErrorCode != ModuleErrorCode.ProtectedResource ||
                FstabCodec.Upsert(sampleFstab, "UUID=9999-0000", "/", "ext4", "defaults,nofail").ErrorCode != ModuleErrorCode.ProtectedResource)
            {
                return Task.FromResult((false, "FstabCodec failed '/' protection check."));
            }

            if (FstabCodec.SetEnabled(sampleFstab, swapLine, false).ErrorCode != ModuleErrorCode.ProtectedResource ||
                FstabCodec.Remove(sampleFstab, swapLine).ErrorCode != ModuleErrorCode.ProtectedResource ||
                FstabCodec.Upsert(sampleFstab, "UUID=9999-0000", "/mnt/swap", "swap", "sw").ErrorCode != ModuleErrorCode.ProtectedResource)
            {
                return Task.FromResult((false, "FstabCodec failed swap protection check."));
            }

            FstabCodecMutationResult added = FstabCodec.Upsert(
                sampleFstab,
                "UUID=5555-6666-7777-8888",
                "/mnt/utools-data",
                "ext4",
                "defaults,nofail",
                dump: 0,
                pass: 2);

            if (!added.Succeeded || added.Records.Count != 3 ||
                !added.UpdatedContent.StartsWith("# /etc/fstab: static file system information.\n# <file system>", StringComparison.Ordinal) ||
                !added.Records[2].Options.Contains("nofail", StringComparison.Ordinal))
            {
                return Task.FromResult((false, "FstabCodec.Upsert failed to add UUID=... with nofail or preserve comments."));
            }

            int addedLine = added.Records[2].LineNumber;
            FstabCodecMutationResult disabled = FstabCodec.SetEnabled(added.UpdatedContent, addedLine, false);
            FstabCodecMutationResult reenabled = FstabCodec.SetEnabled(disabled.UpdatedContent, addedLine, true);
            FstabCodecMutationResult removed = FstabCodec.Remove(reenabled.UpdatedContent, addedLine);

            if (!disabled.Succeeded || disabled.Records[2].IsEnabled ||
                !reenabled.Succeeded || !reenabled.Records[2].IsEnabled ||
                !removed.Succeeded || removed.UpdatedContent != sampleFstab)
            {
                return Task.FromResult((false, "FstabCodec toggle/remove lossless round-trip mismatch."));
            }

            // Network mounts in /etc/fstab: SMB with spaces (\040 escaping), NFS IPv4, NFS IPv6, dump=0, pass=0
            FstabCodecMutationResult netSmb = FstabCodec.Upsert(
                sampleFstab,
                "//192.168.1.10/Media Share",
                "/mnt/net-media",
                "cifs",
                "credentials=/etc/utools/cifs-credentials/mnt-net-media-1234abcd.cred,_netdev,nofail,rw,iocharset=utf8",
                dump: 0,
                pass: 0);

            if (!netSmb.Succeeded || netSmb.Records.Count != 3 ||
                !netSmb.UpdatedContent.Contains(@"//192.168.1.10/Media\040Share", StringComparison.Ordinal) ||
                netSmb.Records[2].Spec != "//192.168.1.10/Media Share" ||
                netSmb.Records[2].Filesystem != "cifs" ||
                netSmb.Records[2].Dump != 0 ||
                netSmb.Records[2].Pass != 0)
            {
                return Task.FromResult((false, "FstabCodec failed SMB share with spaces round-trip check."));
            }

            FstabCodecMutationResult netNfs4 = FstabCodec.Upsert(
                netSmb.UpdatedContent,
                "192.168.1.10:/export/backups",
                "/mnt/net-backups",
                "nfs",
                "_netdev,nofail,rw",
                dump: 0,
                pass: 0);

            FstabCodecMutationResult netNfs6 = FstabCodec.Upsert(
                netNfs4.UpdatedContent,
                "[2001:db8::10]:/srv/nfs",
                "/mnt/net-ipv6",
                "nfs",
                "_netdev,nofail,ro,vers=4.1",
                dump: 0,
                pass: 0);

            if (!netNfs4.Succeeded || !netNfs6.Succeeded || netNfs6.Records.Count != 5 ||
                netNfs6.Records[3].Spec != "192.168.1.10:/export/backups" ||
                netNfs6.Records[4].Spec != "[2001:db8::10]:/srv/nfs")
            {
                return Task.FromResult((false, "FstabCodec failed NFS IPv4/IPv6 round-trip check."));
            }

            FstabCodecMutationResult netSmbDisabled = FstabCodec.SetEnabled(netNfs6.UpdatedContent, netNfs6.Records[2].LineNumber, false);
            FstabCodecMutationResult netSmbReenabled = FstabCodec.SetEnabled(netSmbDisabled.UpdatedContent, netSmbDisabled.Records[2].LineNumber, true);
            FstabCodecMutationResult netClean3 = FstabCodec.Remove(netSmbReenabled.UpdatedContent, netSmbReenabled.Records[4].LineNumber);
            FstabCodecMutationResult netClean2 = FstabCodec.Remove(netClean3.UpdatedContent, netClean3.Records[3].LineNumber);
            FstabCodecMutationResult netClean1 = FstabCodec.Remove(netClean2.UpdatedContent, netClean2.Records[2].LineNumber);

            if (!netSmbDisabled.Succeeded || netSmbDisabled.Records[2].IsEnabled ||
                !netSmbReenabled.Succeeded || !netSmbReenabled.Records[2].IsEnabled ||
                !netClean1.Succeeded || netClean1.UpdatedContent != sampleFstab)
            {
                return Task.FromResult((false, "FstabCodec network SMB/NFS toggle/remove lossless round-trip mismatch."));
            }

            return Task.FromResult((true, "Verified FstabCodec comment preservation, UUID+nofail and SMB/NFS add/toggle/remove round-trip, and '/' + swap protection."));
        }).ConfigureAwait(false));

        // Case 7: GetDiskHealthAsync on the first disk (works cleanly even when non-sudo)
        results.Add(await RunCaseAsync(7, "GetDiskHealthAsync (first disk, non-throwing as non-sudo)", async () =>
        {
            IReadOnlyList<DiskSummaryDto>? disks = cachedDisks;
            if (disks is null || disks.Count == 0)
            {
                ModuleResult<IReadOnlyList<DiskSummaryDto>> disksRes = await _diskService.GetDisksAsync(session, false, ct).ConfigureAwait(false);
                disks = disksRes.Value;
            }

            if (disks is null || disks.Count == 0)
            {
                return (false, "No disk available to inspect health.");
            }

            DiskSummaryDto first = disks[0];
            ModuleResult<DiskHealthDetailsDto> healthRes = await _diskService
                .GetDiskHealthAsync(first.DevicePath, session, ct)
                .ConfigureAwait(false);

            if (!healthRes.Succeeded || healthRes.Value is null)
            {
                return (false, $"GetDiskHealthAsync('{first.DevicePath}') failed: {healthRes.ErrorCode} {healthRes.ErrorMessage}");
            }

            DiskHealthDetailsDto h = healthRes.Value;
            return (true, $"Disk='{h.DevicePath}', Media={h.MediaKind}, Overall={h.OverallHealth}, RequiresSudo={h.RequiresSudoForSmart}, SmartSupported={h.SmartSupported}.");
        }).ConfigureAwait(false));

        // Case 8: IDiskJobCoordinator DryRunSimulation
        results.Add(await RunCaseAsync(8, "IDiskJobCoordinator DryRunSimulation", async () =>
        {
            string? targetDev = cachedDisks?.FirstOrDefault()?.DevicePath;
            (bool started, DiskJobSnapshot? finalSnap, string? err) = await RunJobAndWaitAsync(
                _diskJobCoordinator,
                new DiskJobRequest(
                    DiskJobKind.DryRunSimulation,
                    DevicePath: targetDev,
                    Description: "CLI self-test dry-run"),
                session,
                TimeSpan.FromSeconds(10),
                ct).ConfigureAwait(false);

            if (!started || finalSnap is null)
            {
                return (false, $"DryRunSimulation failed to start or finish: {err}");
            }

            if (finalSnap.State != DiskJobState.Succeeded)
            {
                return (false, $"Expected DiskJobState.Succeeded, got {finalSnap.State} ({finalSnap.ErrorMessage}).");
            }

            if (_diskJobCoordinator.IsJobDismissed(finalSnap.JobId))
            {
                return (false, $"Expected job {finalSnap.JobId} not to be dismissed initially.");
            }

            _diskJobCoordinator.DismissJob(finalSnap.JobId);
            if (!_diskJobCoordinator.IsJobDismissed(finalSnap.JobId))
            {
                return (false, $"Expected job {finalSnap.JobId} to remain dismissed after DismissJob.");
            }

            return (true, $"JobId={finalSnap.JobId}, State={finalSnap.State}, Progress={finalSnap.ProgressPercent}%, LogLines={finalSnap.LogLines.Count}.");
        }).ConfigureAwait(false));

        // Case 9: Network share validators, credentials builder & MountNetworkShareAsync guards (non-destructive)
        results.Add(await RunCaseAsync(9, "Network share validators, credentials builder & MountNetworkShareAsync guards", async () =>
        {
            if (!DiskPathValidator.ValidateNetworkServer("192.168.1.50", out string ipv4Norm, out _) || ipv4Norm != "192.168.1.50" ||
                !DiskPathValidator.ValidateNetworkServer("[2001:db8::1]", out string ipv6Norm, out _) || ipv6Norm != "2001:db8::1" ||
                !DiskPathValidator.ValidateNetworkServer("nas.local", out string fqdnNorm, out _) || fqdnNorm != "nas.local" ||
                DiskPathValidator.ValidateNetworkServer("bad/server", out _, out _) ||
                DiskPathValidator.ValidateNetworkServer("bad;host", out _, out _) ||
                DiskPathValidator.ValidateNetworkServer("bad host", out _, out _))
            {
                return (false, "ValidateNetworkServer checks failed.");
            }

            if (!DiskPathValidator.ValidateNetworkRemotePath(NetworkShareProtocol.Smb, @"\Public\Media Share\", out string smbNorm, out _) ||
                smbNorm != "Public/Media Share" ||
                DiskPathValidator.ValidateNetworkRemotePath(NetworkShareProtocol.Smb, "share/../secret", out _, out _) ||
                !DiskPathValidator.ValidateNetworkRemotePath(NetworkShareProtocol.Nfs, "/export/backups/", out string nfsNorm, out _) ||
                nfsNorm != "/export/backups" ||
                DiskPathValidator.ValidateNetworkRemotePath(NetworkShareProtocol.Nfs, "export/no-leading-slash", out _, out _) ||
                DiskPathValidator.ValidateNetworkRemotePath(NetworkShareProtocol.Nfs, "/export/with space", out _, out _) ||
                DiskPathValidator.ValidateNetworkRemotePath(NetworkShareProtocol.Nfs, "/export/../etc", out _, out _))
            {
                return (false, "ValidateNetworkRemotePath checks failed.");
            }

            if (DiskPathValidator.ValidateSmbCredentials("user", "pass\nwith-newline", null, guest: false, out _) ||
                DiskPathValidator.ValidateSmbCredentials("", null, null, guest: false, out _) ||
                !DiskPathValidator.ValidateSmbCredentials("", null, null, guest: true, out _) ||
                !DiskPathValidator.ValidateSmbCredentials("alice", "s3cr3t", "WORKGROUP", guest: false, out _))
            {
                return (false, "ValidateSmbCredentials checks failed.");
            }

            string credBody = DiskPathValidator.BuildSmbCredentialsFileContent("alice", "s3cr3t", "WORKGROUP");
            if (!credBody.Contains("username=alice\n", StringComparison.Ordinal) ||
                !credBody.Contains("password=s3cr3t\n", StringComparison.Ordinal) ||
                !credBody.Contains("domain=WORKGROUP\n", StringComparison.Ordinal))
            {
                return (false, "BuildSmbCredentialsFileContent format mismatch.");
            }

            string smbOpts = DiskPathValidator.BuildNetworkMountOptions(
                NetworkShareProtocol.Smb,
                guest: false,
                credentialsPath: "/etc/utools/cifs-credentials/mnt-nas-1234abcd.cred",
                protocolVersion: "3.0",
                readOnly: false,
                allowRegularUserWrite: true,
                forFstab: true);

            if (smbOpts.Contains("s3cr3t", StringComparison.Ordinal) ||
                smbOpts.Contains("password=", StringComparison.OrdinalIgnoreCase) ||
                !smbOpts.Contains("_netdev", StringComparison.Ordinal) ||
                !smbOpts.Contains("nofail", StringComparison.Ordinal) ||
                !smbOpts.Contains("credentials=/etc/utools/cifs-credentials/mnt-nas-1234abcd.cred", StringComparison.Ordinal) ||
                !smbOpts.Contains("file_mode=0666", StringComparison.Ordinal) ||
                !smbOpts.Contains("dir_mode=0777", StringComparison.Ordinal))
            {
                return (false, $"BuildNetworkMountOptions SMB mismatch: {smbOpts}");
            }

            if (DiskPathValidator.TryExtractManagedCifsCredentialsPath(smbOpts) != "/etc/utools/cifs-credentials/mnt-nas-1234abcd.cred" ||
                DiskPathValidator.TryExtractManagedCifsCredentialsPath("credentials=/tmp/other.cred") is not null ||
                DiskPathValidator.TryExtractManagedCifsCredentialsPath("credentials=/etc/utools/cifs-credentials/../evil.cred") is not null)
            {
                return (false, "TryExtractManagedCifsCredentialsPath security check failed.");
            }

            ModuleResult protRes = await _diskService
                .MountNetworkShareAsync(
                    new DiskNetworkMountRequest(NetworkShareProtocol.Nfs, "192.0.2.1", "/export", "/"),
                    session,
                    ct)
                .ConfigureAwait(false);
            if (protRes.Succeeded || protRes.ErrorCode != ModuleErrorCode.ProtectedResource)
            {
                return (false, $"Expected ProtectedResource for MountNetworkShareAsync onto '/', got {protRes.ErrorCode}.");
            }

            ModuleResult badSrvRes = await _diskService
                .MountNetworkShareAsync(
                    new DiskNetworkMountRequest(NetworkShareProtocol.Smb, "bad;host", "share", "/mnt/utools-test-net", Guest: true),
                    session,
                    ct)
                .ConfigureAwait(false);
            if (badSrvRes.Succeeded || badSrvRes.ErrorCode != ModuleErrorCode.ValidationError)
            {
                return (false, $"Expected ValidationError for malformed server, got {badSrvRes.ErrorCode}.");
            }

            return (true, "Verified SMB/NFS server/path/credentials validators, options builder, managed cred-path guard, and MountNetworkShareAsync validation/protection guards.");
        }).ConfigureAwait(false));

        bool hasPrivilegedAccess = string.Equals(session.Username, "root", StringComparison.Ordinal) ||
                                   (session.Capabilities?.CanSudo ?? false);

        if (hasPrivilegedAccess)
        {
            // Case 10: Live smartctl S.M.A.R.T. check on physical /dev/sd* or /dev/nvme* if present
            results.Add(await RunCaseAsync(10, "Live smartctl S.M.A.R.T. check (/dev/sd* or /dev/nvme* if present)", async () =>
            {
                IReadOnlyList<DiskSummaryDto>? disks = cachedDisks;
                if (disks is null)
                {
                    ModuleResult<IReadOnlyList<DiskSummaryDto>> disksRes = await _diskService.GetDisksAsync(session, false, ct).ConfigureAwait(false);
                    disks = disksRes.Value;
                }

                DiskSummaryDto? smartTarget = disks?.FirstOrDefault(d =>
                    d.DevicePath.StartsWith("/dev/sd", StringComparison.Ordinal) ||
                    d.DevicePath.StartsWith("/dev/nvme", StringComparison.Ordinal));

                if (smartTarget is null)
                {
                    DiskSummaryDto? mmcDisk = disks?.FirstOrDefault();
                    if (mmcDisk is not null)
                    {
                        ModuleResult<DiskHealthDetailsDto> mmcRes = await _diskService
                            .GetDiskHealthAsync(mmcDisk.DevicePath, session, ct)
                            .ConfigureAwait(false);

                        if (!mmcRes.Succeeded || mmcRes.Value is null)
                        {
                            return (false, $"Fallback health check on '{mmcDisk.DevicePath}' failed: {mmcRes.ErrorCode} {mmcRes.ErrorMessage}");
                        }

                        return (true, $"No /dev/sd* or /dev/nvme* present; verified '{mmcDisk.DevicePath}' ({mmcRes.Value.MediaKind}) -> {mmcRes.Value.OverallHealth}.");
                    }

                    return (true, "No /dev/sd* or /dev/nvme* disk present; skipped live smartctl check.");
                }

                ModuleResult<DiskHealthDetailsDto> res = await _diskService
                    .GetDiskHealthAsync(smartTarget.DevicePath, session, ct)
                    .ConfigureAwait(false);

                if (!res.Succeeded || res.Value is null)
                {
                    return (false, $"GetDiskHealthAsync('{smartTarget.DevicePath}') failed: {res.ErrorCode} {res.ErrorMessage}");
                }

                DiskHealthDetailsDto h = res.Value;
                bool hasSmartData = h.OverallHealth != DiskHealthState.Unknown || h.SmartSupported || h.Attributes.Count > 0;
                if (!hasSmartData && (cachedCaps?.HasSmartctl ?? true))
                {
                    return (false, $"smartctl check on '{smartTarget.DevicePath}' returned Overall={h.OverallHealth}, SmartSupported={h.SmartSupported}, Attrs={h.Attributes.Count}, Summary='{h.SummaryText}'.");
                }

                // Verify SmartctlJsonParser against SandForce, Crucial, and failed/active self-test fixtures.
                string? parserErr = VerifySmartctlParserFixtures();
                if (parserErr is not null)
                {
                    return (false, parserErr);
                }

                return (true, $"Target='{h.DevicePath}', Overall={h.OverallHealth}, SmartSupported={h.SmartSupported}, SmartPassed={h.SmartPassed}, Attrs={h.Attributes.Count}, Temp={h.TemperatureCelsius?.ToString(CultureInfo.InvariantCulture) ?? "-"}C, ParserFixtures=ok.");
            }).ConfigureAwait(false));

            // Case 11: Isolated Virtual Loop Disk End-to-End Test
            results.Add(await RunCaseAsync(11, "Isolated Virtual Loop Disk End-to-End Test (128 MiB)", async () =>
            {
                string tempDir = $"/tmp/utools-debug/disks-selftest-{Guid.NewGuid():N}";
                string imgPath = $"{tempDir}/virtual.img";
                string mntDir = $"{tempDir}/mnt";
                string? loopDev = null;
                Process? sleepProc = null;

                try
                {
                    CommandResult mkdirRes = await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "mkdir",
                            Arguments = ["-p", tempDir],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                            Timeout = TimeSpan.FromSeconds(10)
                        },
                        session,
                        ct).ConfigureAwait(false);
                    if (!mkdirRes.IsSuccess)
                    {
                        return (false, $"Failed to create '{tempDir}': {mkdirRes.StdErr}");
                    }

                    await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "chmod",
                            Arguments = ["0755", tempDir],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                            Timeout = TimeSpan.FromSeconds(10)
                        },
                        session,
                        ct).ConfigureAwait(false);

                    CommandResult truncRes = await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "truncate",
                            Arguments = ["-s", "128M", imgPath],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                            Timeout = TimeSpan.FromSeconds(10)
                        },
                        session,
                        ct).ConfigureAwait(false);
                    if (!truncRes.IsSuccess)
                    {
                        CommandResult ddRes = await _commandRunner.ExecuteAsync(
                            new CommandRequest
                            {
                                Executable = "dd",
                                Arguments = ["if=/dev/zero", $"of={imgPath}", "bs=1M", "count=0", "seek=128"],
                                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                                Timeout = TimeSpan.FromSeconds(15)
                            },
                            session,
                            ct).ConfigureAwait(false);
                        if (!ddRes.IsSuccess)
                        {
                            return (false, $"Failed to create sparse 128M image: {truncRes.StdErr} / {ddRes.StdErr}");
                        }
                    }

                    // 1. Attach loop image
                    ModuleResult<string> attachRes = await _diskService
                        .AttachLoopImageAsync(new DiskLoopAttachRequest(imgPath, MountAutomatically: false), session, ct)
                        .ConfigureAwait(false);
                    if (!attachRes.Succeeded || string.IsNullOrWhiteSpace(attachRes.Value))
                    {
                        return (false, $"AttachLoopImageAsync failed: {attachRes.ErrorCode} {attachRes.ErrorMessage}");
                    }

                    loopDev = attachRes.Value;

                    // 2. Initialize GPT partition table
                    ModuleResult initRes = await _diskService
                        .InitializePartitionTableAsync(new DiskInitializeTableRequest(loopDev, PartitionTableKind.Gpt), session, ct)
                        .ConfigureAwait(false);
                    if (!initRes.Succeeded)
                    {
                        return (false, $"InitializePartitionTableAsync('{loopDev}') failed: {initRes.ErrorCode} {initRes.ErrorMessage}");
                    }

                    // 3. Refresh details and locate Unallocated segment
                    ModuleResult<DiskSummaryDto> detailsRes = await _diskService
                        .GetDiskDetailsAsync(loopDev, session, forceRefresh: true, ct)
                        .ConfigureAwait(false);
                    if (!detailsRes.Succeeded || detailsRes.Value is null)
                    {
                        return (false, $"GetDiskDetailsAsync('{loopDev}') failed: {detailsRes.ErrorCode} {detailsRes.ErrorMessage}");
                    }

                    DiskLayoutSegmentDto? unalloc = detailsRes.Value.Segments.FirstOrDefault(s => s.Kind == DiskSegmentKind.Unallocated);
                    if (unalloc is null)
                    {
                        return (false, $"Expected Unallocated segment on freshly initialized '{loopDev}'.");
                    }

                    // 4. Create 64 MiB ext4 partition
                    ModuleResult<DiskPartitionDto> createRes = await _diskService
                        .CreatePartitionAsync(
                            new DiskCreatePartitionRequest(loopDev, unalloc.StartBytes, 64L * 1024 * 1024, "ext4", "UTOOLS_D1"),
                            session,
                            ct)
                        .ConfigureAwait(false);
                    if (!createRes.Succeeded || createRes.Value is null)
                    {
                        return (false, $"CreatePartitionAsync failed: {createRes.ErrorCode} {createRes.ErrorMessage}");
                    }

                    string partPath = createRes.Value.DevicePath;
                    ModuleResult<DiskSummaryDto> afterCreateDetails = await _diskService
                        .GetDiskDetailsAsync(loopDev, session, forceRefresh: true, ct)
                        .ConfigureAwait(false);
                    if (!afterCreateDetails.Succeeded || afterCreateDetails.Value is null)
                    {
                        return (false, $"GetDiskDetailsAsync after CreatePartition failed: {afterCreateDetails.ErrorCode} {afterCreateDetails.ErrorMessage}");
                    }

                    bool hasRemainingUnalloc = afterCreateDetails.Value.Segments.Any(s => s.Kind == DiskSegmentKind.Unallocated);
                    if (!hasRemainingUnalloc || !createRes.Value.CanGrow)
                    {
                        return (false, $"Expected remaining Unallocated space and CanGrow == true on '{partPath}' (Unalloc={hasRemainingUnalloc}, CanGrow={createRes.Value.CanGrow}).");
                    }

                    // 5. Update label
                    ModuleResult labelRes = await _diskService
                        .SetPartitionLabelAsync(new DiskSetLabelRequest(partPath, "UTOOLS_D2"), session, ct)
                        .ConfigureAwait(false);
                    if (!labelRes.Succeeded)
                    {
                        return (false, $"SetPartitionLabelAsync failed: {labelRes.ErrorCode} {labelRes.ErrorMessage}");
                    }

                    // 6. Mount without fstab persistence and verify in GetMountsOverviewAsync
                    ModuleResult mountRes = await _diskService
                        .MountPartitionAsync(new DiskMountRequest(partPath, mntDir, PersistInFstab: false), session, ct)
                        .ConfigureAwait(false);
                    if (!mountRes.Succeeded)
                    {
                        return (false, $"MountPartitionAsync('{partPath}', '{mntDir}') failed: {mountRes.ErrorCode} {mountRes.ErrorMessage}");
                    }

                    ModuleResult<DiskMountsOverviewDto> mountsRes = await _diskService
                        .GetMountsOverviewAsync(session, ct)
                        .ConfigureAwait(false);
                    if (!mountsRes.Succeeded || mountsRes.Value is null ||
                        !mountsRes.Value.Entries.Any(e => string.Equals(e.MountPoint, mntDir, StringComparison.Ordinal) && e.IsMounted))
                    {
                        return (false, $"Mounted path '{mntDir}' not found in GetMountsOverviewAsync.");
                    }

                    // 7. Spawn background sleep with cwd = mntDir, verify GetBusyProcessesAsync, kill, then UnmountAsync
                    sleepProc = Process.Start(new ProcessStartInfo
                    {
                        FileName = "sleep",
                        Arguments = "30",
                        WorkingDirectory = mntDir,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });

                    if (sleepProc is null)
                    {
                        return (false, "Failed to start background 'sleep 30' process.");
                    }

                    await Task.Delay(150, ct).ConfigureAwait(false);

                    ModuleResult<IReadOnlyList<DiskBusyProcessDto>> busyRes = await _diskService
                        .GetBusyProcessesAsync(mntDir, session, ct)
                        .ConfigureAwait(false);
                    if (!busyRes.Succeeded || busyRes.Value is null || busyRes.Value.Count == 0)
                    {
                        return (false, $"GetBusyProcessesAsync('{mntDir}') returned empty or failed: {busyRes.ErrorCode} {busyRes.ErrorMessage} (HasFuser={cachedCaps?.HasFuser}, HasLsof={cachedCaps?.HasLsof}).");
                    }

                    try
                    {
                        sleepProc.Kill(entireProcessTree: true);
                        sleepProc.WaitForExit(3000);
                    }
                    catch
                    {
                        // Ignore if already exited.
                    }
                    finally
                    {
                        sleepProc.Dispose();
                        sleepProc = null;
                    }

                    ModuleResult unmountRes = await _diskService
                        .UnmountAsync(new DiskUnmountRequest(mntDir), session, ct)
                        .ConfigureAwait(false);
                    if (!unmountRes.Succeeded)
                    {
                        return (false, $"UnmountAsync('{mntDir}') failed: {unmountRes.ErrorCode} {unmountRes.ErrorMessage}");
                    }

                    // 8. CheckFilesystem (read-only) via IDiskJobCoordinator
                    (bool fsckStarted, DiskJobSnapshot? fsckSnap, string? fsckErr) = await RunJobAndWaitAsync(
                        _diskJobCoordinator,
                        new DiskJobRequest(DiskJobKind.CheckFilesystem, DevicePath: partPath, Filesystem: "ext4", RepairErrors: false),
                        session,
                        TimeSpan.FromSeconds(30),
                        ct).ConfigureAwait(false);
                    if (!fsckStarted || fsckSnap is null || fsckSnap.State != DiskJobState.Succeeded || fsckSnap.FsckResult is not { Clean: true })
                    {
                        return (false, $"CheckFilesystem failed: Started={fsckStarted}, State={fsckSnap?.State}, Clean={fsckSnap?.FsckResult?.Clean}, Err={fsckErr ?? fsckSnap?.ErrorMessage}.");
                    }

                    // 9. GrowPartitionAsync
                    ModuleResult<DiskPartitionDto> growRes = await _diskService
                        .GrowPartitionAsync(new DiskGrowPartitionRequest(partPath), session, ct)
                        .ConfigureAwait(false);
                    if (!growRes.Succeeded || growRes.Value is null || growRes.Value.SizeBytes <= 100L * 1024 * 1024)
                    {
                        return (false, $"GrowPartitionAsync failed or size <= 100 MiB: Succeeded={growRes.Succeeded}, Size={growRes.Value?.SizeBytes}, Err={growRes.ErrorCode} {growRes.ErrorMessage}.");
                    }

                    // 10. ReadSpeedBenchmark (32 MiB) via IDiskJobCoordinator
                    (bool benchStarted, DiskJobSnapshot? benchSnap, string? benchErr) = await RunJobAndWaitAsync(
                        _diskJobCoordinator,
                        new DiskJobRequest(DiskJobKind.ReadSpeedBenchmark, DevicePath: partPath, SampleSizeMegabytes: 32),
                        session,
                        TimeSpan.FromSeconds(30),
                        ct).ConfigureAwait(false);
                    if (!benchStarted || benchSnap is null || benchSnap.State != DiskJobState.Succeeded ||
                        benchSnap.BenchmarkResult is not { MegabytesPerSecond: > 0 })
                    {
                        return (false, $"ReadSpeedBenchmark failed: Started={benchStarted}, State={benchSnap?.State}, MBps={benchSnap?.BenchmarkResult?.MegabytesPerSecond}, Err={benchErr ?? benchSnap?.ErrorMessage}.");
                    }

                    // 10b. Optional NTFS Format + CheckFilesystem (read-only & repair) E2E check
                    string ntfsSummary = "skipped";
                    if (cachedCaps?.Filesystems.Any(f => f.Filesystem == "ntfs" && f.CanFormat && f.CanCheck) == true)
                    {
                        (bool ntfsFmtStarted, DiskJobSnapshot? ntfsFmtSnap, string? ntfsFmtErr) = await RunJobAndWaitAsync(
                            _diskJobCoordinator,
                            new DiskJobRequest(DiskJobKind.FormatPartition, DevicePath: partPath, Filesystem: "ntfs", Label: "UTOOLS_NTFS"),
                            session,
                            TimeSpan.FromSeconds(60),
                            ct).ConfigureAwait(false);
                        if (!ntfsFmtStarted || ntfsFmtSnap is null || ntfsFmtSnap.State != DiskJobState.Succeeded)
                        {
                            return (false, $"NTFS FormatPartition failed: Started={ntfsFmtStarted}, State={ntfsFmtSnap?.State}, Err={ntfsFmtErr ?? ntfsFmtSnap?.ErrorMessage}.");
                        }

                        (bool ntfsRoStarted, DiskJobSnapshot? ntfsRoSnap, string? ntfsRoErr) = await RunJobAndWaitAsync(
                            _diskJobCoordinator,
                            new DiskJobRequest(DiskJobKind.CheckFilesystem, DevicePath: partPath, Filesystem: "ntfs", RepairErrors: false),
                            session,
                            TimeSpan.FromSeconds(30),
                            ct).ConfigureAwait(false);
                        if (!ntfsRoStarted || ntfsRoSnap is null || ntfsRoSnap.State != DiskJobState.Succeeded ||
                            ntfsRoSnap.FsckResult is not { Clean: true, ErrorsRemain: false, RawExitCode: 0 })
                        {
                            return (false, $"NTFS read-only CheckFilesystem failed: Started={ntfsRoStarted}, State={ntfsRoSnap?.State}, Result={ntfsRoSnap?.FsckResult}, Err={ntfsRoErr ?? ntfsRoSnap?.ErrorMessage}.");
                        }

                        (bool ntfsRepStarted, DiskJobSnapshot? ntfsRepSnap, string? ntfsRepErr) = await RunJobAndWaitAsync(
                            _diskJobCoordinator,
                            new DiskJobRequest(DiskJobKind.CheckFilesystem, DevicePath: partPath, Filesystem: "ntfs", RepairErrors: true),
                            session,
                            TimeSpan.FromSeconds(30),
                            ct).ConfigureAwait(false);
                        if (!ntfsRepStarted || ntfsRepSnap is null || ntfsRepSnap.State != DiskJobState.Succeeded ||
                            ntfsRepSnap.FsckResult is not { ErrorsRemain: false, RawExitCode: 0 })
                        {
                            return (false, $"NTFS repair CheckFilesystem failed: Started={ntfsRepStarted}, State={ntfsRepSnap?.State}, Result={ntfsRepSnap?.FsckResult}, Err={ntfsRepErr ?? ntfsRepSnap?.ErrorMessage}.");
                        }

                        ntfsSummary = "ok";
                    }

                    // 11. Delete partition & detach loop
                    ModuleResult delRes = await _diskService
                        .DeletePartitionAsync(partPath, session, ct)
                        .ConfigureAwait(false);
                    if (!delRes.Succeeded)
                    {
                        return (false, $"DeletePartitionAsync('{partPath}') failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
                    }

                    ModuleResult detachRes = await _diskService
                        .DetachLoopDeviceAsync(loopDev, session, ct)
                        .ConfigureAwait(false);
                    if (!detachRes.Succeeded)
                    {
                        return (false, $"DetachLoopDeviceAsync('{loopDev}') failed: {detachRes.ErrorCode} {detachRes.ErrorMessage}");
                    }

                    string detachedLoop = loopDev;
                    loopDev = null;

                    return (true, $"E2E loop='{detachedLoop}', part='{partPath}', busy={busyRes.Value.Count}, fsckClean=true, grownSize={growRes.Value.SizeBytes}B, readBench={benchSnap.BenchmarkResult.MegabytesPerSecond:F1}MB/s, ntfsCheck={ntfsSummary}.");
                }
                finally
                {
                    if (sleepProc is not null)
                    {
                        try
                        {
                            sleepProc.Kill(entireProcessTree: true);
                            sleepProc.WaitForExit(2000);
                        }
                        catch
                        {
                            // Best-effort cleanup.
                        }
                        finally
                        {
                            sleepProc.Dispose();
                        }
                    }

                    try
                    {
                        await _diskService.UnmountAsync(new DiskUnmountRequest(mntDir, Lazy: true), session, CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Ignore cleanup failure.
                    }

                    if (!string.IsNullOrEmpty(loopDev))
                    {
                        try
                        {
                            await _diskService.DetachLoopDeviceAsync(loopDev, session, CancellationToken.None).ConfigureAwait(false);
                        }
                        catch
                        {
                            // Ignore cleanup failure.
                        }
                    }

                    try
                    {
                        await _commandRunner.ExecuteAsync(
                            new CommandRequest
                            {
                                Executable = "rm",
                                Arguments = ["-rf", tempDir],
                                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                                Timeout = TimeSpan.FromSeconds(10)
                            },
                            session,
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Ignore cleanup failure.
                    }
                }
            }).ConfigureAwait(false));
        }

        int passed = results.Count(r => r.Passed);
        int failed = results.Count - passed;
        return new SelfTestOutput(
            AllPassed: failed == 0,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: failed,
            Cases: results);
    }

    private static async Task<(bool Started, DiskJobSnapshot? FinalSnapshot, string? Error)> RunJobAndWaitAsync(
        IDiskJobCoordinator coordinator,
        DiskJobRequest request,
        UserExecutionSession session,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var completedTcs = new TaskCompletionSource<DiskJobSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sync = new object();
        Guid? jobId = null;

        void OnJobChanged(DiskJobSnapshot snapshot)
        {
            lock (sync)
            {
                if (jobId.HasValue &&
                    snapshot.JobId == jobId.Value &&
                    snapshot.State is DiskJobState.Succeeded or DiskJobState.Failed or DiskJobState.Cancelled)
                {
                    completedTcs.TrySetResult(snapshot);
                }
            }
        }

        coordinator.JobChanged += OnJobChanged;
        try
        {
            ModuleResult<DiskJobSnapshot> startRes = await coordinator
                .StartJobAsync(request, session, ct)
                .ConfigureAwait(false);

            if (!startRes.Succeeded || startRes.Value is null)
            {
                return (false, null, $"{startRes.ErrorCode}: {startRes.ErrorMessage}");
            }

            lock (sync)
            {
                jobId = startRes.Value.JobId;
                DiskJobSnapshot? latest = coordinator.RecentJobs.FirstOrDefault(j => j.JobId == jobId.Value) ?? coordinator.CurrentJob;
                if (latest is not null &&
                    latest.JobId == jobId.Value &&
                    latest.State is DiskJobState.Succeeded or DiskJobState.Failed or DiskJobState.Cancelled)
                {
                    completedTcs.TrySetResult(latest);
                }
            }

            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            waitCts.CancelAfter(timeout);
            DiskJobSnapshot finalSnap = await completedTcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);
            return (true, finalSnap, null);
        }
        finally
        {
            coordinator.JobChanged -= OnJobChanged;
        }
    }

    private static string? VerifySmartctlParserFixtures()
    {
        const string sandForceJson = """
            {
              "logical_block_size": 512,
              "smart_support": { "available": true, "enabled": true },
              "smart_status": { "passed": true },
              "ata_smart_attributes": {
                "table": [
                  { "id": 177, "name": "Wear_Range_Delta", "value": 0, "worst": 0, "thresh": 0, "when_failed": "", "raw": { "value": 16, "string": "16" } },
                  { "id": 231, "name": "SSD_Life_Left", "value": 97, "worst": 97, "thresh": 10, "when_failed": "", "raw": { "value": 0, "string": "0" } },
                  { "id": 233, "name": "SandForce_Internal", "value": 0, "worst": 0, "thresh": 0, "when_failed": "", "raw": { "value": 21458, "string": "21458" } },
                  { "id": 241, "name": "Lifetime_Writes_GiB", "value": 0, "worst": 0, "thresh": 0, "when_failed": "", "raw": { "value": 10005, "string": "10005" } }
                ]
              }
            }
            """;

        DiskHealthDetailsDto sf = SmartctlJsonParser.ParseDetails("/dev/sda", "OCZ-AGILITY3", DiskMediaKind.Ssd, sandForceJson, null);
        if (sf.OverallHealth != DiskHealthState.Healthy ||
            sf.WearRemainingPercent != 97 ||
            sf.TotalBytesWritten != 10005L * 1_073_741_824L)
        {
            return $"SandForce fixture mismatch: Overall={sf.OverallHealth}, Wear={sf.WearRemainingPercent}, TBW={sf.TotalBytesWritten}, Summary='{sf.SummaryText}'.";
        }

        const string crucialJson = """
            {
              "logical_block_size": 512,
              "smart_support": { "available": true, "enabled": true },
              "smart_status": { "passed": true },
              "ata_smart_attributes": {
                "table": [
                  { "id": 202, "name": "Percent_Lifetime_Remain", "value": 83, "worst": 83, "thresh": 1, "when_failed": "", "raw": { "value": 83, "string": "83" } },
                  { "id": 246, "name": "Total_LBAs_Written", "value": 100, "worst": 100, "thresh": 50, "when_failed": "", "raw": { "value": 69646443341, "string": "69646443341" } }
                ]
              }
            }
            """;

        DiskHealthDetailsDto cr = SmartctlJsonParser.ParseDetails("/dev/sdc", "CT240BX500SSD1", DiskMediaKind.Ssd, crucialJson, null);
        if (cr.OverallHealth != DiskHealthState.Healthy ||
            cr.WearRemainingPercent != 83 ||
            cr.TotalBytesWritten != 69646443341L * 512L)
        {
            return $"Crucial fixture mismatch: Overall={cr.OverallHealth}, Wear={cr.WearRemainingPercent}, TBW={cr.TotalBytesWritten}, Summary='{cr.SummaryText}'.";
        }

        const string hddFailedTestJson = """
            {
              "logical_block_size": 512,
              "smart_support": { "available": true, "enabled": true },
              "smart_status": { "passed": true },
              "ata_smart_data": {
                "self_test": {
                  "status": { "value": 249, "string": "Self-test routine in progress", "remaining_percent": 90 }
                }
              },
              "ata_smart_attributes": {
                "table": [
                  { "id": 197, "name": "Current_Pending_Sector", "value": 200, "worst": 200, "thresh": 0, "when_failed": "", "raw": { "value": 2, "string": "2" } }
                ]
              },
              "ata_smart_self_test_log": {
                "standard": {
                  "table": [
                    { "type": { "string": "Extended offline" }, "status": { "string": "Completed: read failure", "remaining_percent": 90, "passed": false }, "lifetime_hours": 22663, "lba": 734388081 }
                  ]
                }
              }
            }
            """;

        DiskHealthDetailsDto hdd = SmartctlJsonParser.ParseDetails("/dev/sdd", "WDC WD5000AAKX", DiskMediaKind.Hdd, hddFailedTestJson, null);
        if (hdd.OverallHealth != DiskHealthState.Warning ||
            hdd.PendingSectors != 2 ||
            hdd.SelfTests.Count != 1 ||
            hdd.SelfTests[0].Passed != false ||
            hdd.SelfTests[0].LbaOfFirstError != 734388081 ||
            !hdd.SummaryText.Contains("734388081", StringComparison.Ordinal) ||
            hdd.ActiveSelfTestRemainingPercent != 90 ||
            string.IsNullOrWhiteSpace(hdd.ActiveSelfTestStatus))
        {
            return $"HDD failed-test fixture mismatch: Overall={hdd.OverallHealth}, Pending={hdd.PendingSectors}, Tests={hdd.SelfTests.Count}, ActiveRem={hdd.ActiveSelfTestRemainingPercent}, Summary='{hdd.SummaryText}'.";
        }

        return null;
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
