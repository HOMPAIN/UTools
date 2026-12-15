using System.Globalization;
using System.Text.Json;

namespace UTools.Modules.Disks.Internal;

internal sealed class LsblkRawNode
{
    public string Name { get; init; } = string.Empty;
    public string KName { get; init; } = string.Empty;
    public string Path { get; init; } = string.Empty;
    public string? PkName { get; init; }
    public string Type { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public string? Model { get; init; }
    public string? Vendor { get; init; }
    public string? Serial { get; init; }
    public string? Tran { get; init; }
    public bool Rota { get; init; }
    public bool Rm { get; init; }
    public bool Ro { get; init; }
    public bool Hotplug { get; init; }
    public string? PtType { get; init; }
    public string? PartType { get; init; }
    public string? PartLabel { get; init; }
    public string? PartUuid { get; init; }
    public string? FsType { get; init; }
    public string? FsVer { get; init; }
    public string? Label { get; init; }
    public string? Uuid { get; init; }
    public long? FsAvail { get; init; }
    public int? FsUsePercent { get; init; }
    public long? FsUsed { get; init; }
    public IReadOnlyList<string> MountPoints { get; init; } = Array.Empty<string>();
    public string? State { get; init; }
    public string? Subsystems { get; init; }
    public int PhysicalSectorSize { get; init; }
    public int LogicalSectorSize { get; init; }
    public long? StartSector { get; init; }
    public List<LsblkRawNode> Children { get; init; } = new();
}

internal sealed record DiskSysfsInfo(
    string? LoopBackingFile = null,
    string? MmcType = null,
    string? MmcName = null,
    string? MmcDate = null,
    string? MmcFwRev = null,
    string? MmcSerial = null,
    string? MmcPreEolInfo = null,
    string? MmcLifeTime = null,
    int? HwmonTemperatureCelsius = null);

internal sealed record DiskSmartSummary(
    int? TemperatureCelsius,
    DiskHealthState HealthState,
    int? RotationRateRpm,
    string? HealthReason = null);

internal static class LsblkJsonParser
{
    public const string FullColumns =
        "NAME,KNAME,PATH,PKNAME,TYPE,SIZE,MODEL,VENDOR,SERIAL,TRAN,ROTA,RM,RO,HOTPLUG,PTTYPE,PARTTYPE,PARTLABEL,PARTUUID,FSTYPE,FSVER,LABEL,UUID,FSAVAIL,FSUSE%,FSUSED,MOUNTPOINT,MOUNTPOINTS,STATE,SUBSYSTEMS,PHY-SEC,LOG-SEC,START";

    public const string LegacyColumns =
        "NAME,KNAME,PATH,PKNAME,TYPE,SIZE,MODEL,VENDOR,SERIAL,TRAN,ROTA,RM,RO,HOTPLUG,PTTYPE,PARTTYPE,PARTLABEL,PARTUUID,FSTYPE,FSVER,LABEL,UUID,FSAVAIL,FSUSE%,FSUSED,MOUNTPOINT,STATE,SUBSYSTEMS,PHY-SEC,LOG-SEC,START";

    public static IReadOnlyList<LsblkRawNode> ParseRawTree(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Array.Empty<LsblkRawNode>();
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("blockdevices", out JsonElement arr) ||
                arr.ValueKind != JsonValueKind.Array)
            {
                return Array.Empty<LsblkRawNode>();
            }

            var nodes = new List<LsblkRawNode>();
            foreach (JsonElement el in arr.EnumerateArray())
            {
                if (el.ValueKind == JsonValueKind.Object)
                {
                    nodes.Add(ParseNode(el));
                }
            }

            return nodes;
        }
        catch (JsonException)
        {
            return Array.Empty<LsblkRawNode>();
        }
    }

    public static IReadOnlyList<LsblkRawNode> FlattenUniqueNodes(IReadOnlyList<LsblkRawNode> roots)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new List<LsblkRawNode>();

        void Visit(LsblkRawNode node)
        {
            string key = !string.IsNullOrWhiteSpace(node.Path) ? node.Path : node.KName;
            if (!string.IsNullOrEmpty(key) && seen.Add(key))
            {
                list.Add(node);
            }

            foreach (LsblkRawNode child in node.Children)
            {
                Visit(child);
            }
        }

        foreach (LsblkRawNode root in roots)
        {
            Visit(root);
        }

        return list;
    }

    public static IReadOnlyList<LsblkRawNode> CollectTopLevelDiskNodes(IReadOnlyList<LsblkRawNode> roots)
    {
        var seenPaths = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<LsblkRawNode>();

        foreach (LsblkRawNode root in roots)
        {
            string kname = !string.IsNullOrEmpty(root.KName) ? root.KName : root.Name;
            if (IsIgnoredVirtualBlockName(kname))
            {
                continue;
            }

            string path = NormalizeDevicePath(root);
            if (seenPaths.Add(path))
            {
                result.Add(root);
            }

            CollectNestedRaidArrays(root, seenPaths, result);
        }

        return result;
    }

    private static void CollectNestedRaidArrays(
        LsblkRawNode parent,
        HashSet<string> seenPaths,
        List<LsblkRawNode> result)
    {
        foreach (LsblkRawNode child in parent.Children)
        {
            if (IsRaidNode(child))
            {
                string path = NormalizeDevicePath(child);
                if (seenPaths.Add(path))
                {
                    result.Add(child);
                }
            }

            CollectNestedRaidArrays(child, seenPaths, result);
        }
    }

    public static IReadOnlyList<DiskSummaryDto> BuildDiskSummaries(
        IReadOnlyList<LsblkRawNode> roots,
        IReadOnlyDictionary<string, DiskSysfsInfo> sysfsByKname,
        IReadOnlyDictionary<string, DiskSmartSummary> smartByPath,
        IReadOnlyList<FstabRecordDto> fstabRecords,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? extraMountsByDevice = null,
        bool canAttemptSudoForSmart = true,
        bool hasSmartctl = true)
    {
        IReadOnlyList<LsblkRawNode> candidates = CollectTopLevelDiskNodes(roots);
        var disks = new List<DiskSummaryDto>(candidates.Count);

        foreach (LsblkRawNode node in candidates)
        {
            string kname = !string.IsNullOrEmpty(node.KName) ? node.KName : node.Name;
            if (node.SizeBytes <= 0 || IsIgnoredVirtualBlockName(kname))
            {
                continue;
            }

            sysfsByKname.TryGetValue(kname, out DiskSysfsInfo? sysfs);
            bool isLoop = IsLoopNode(node, kname);
            if (isLoop && string.IsNullOrWhiteSpace(sysfs?.LoopBackingFile))
            {
                continue;
            }

            string diskPath = NormalizeDevicePath(node);
            smartByPath.TryGetValue(diskPath, out DiskSmartSummary? smart);

            DiskBusKind busKind = ResolveBusKind(node, kname);
            DiskMediaKind mediaKind = ResolveMediaKind(node, kname, busKind, sysfs, smart);
            PartitionTableKind ptKind = ParsePartitionTableKind(node.PtType);
            int logicalSec = node.LogicalSectorSize > 0 ? node.LogicalSectorSize : 512;
            int physicalSec = node.PhysicalSectorSize > 0 ? node.PhysicalSectorSize : logicalSec;

            var partitions = BuildPartitions(
                node,
                kname,
                diskPath,
                ptKind,
                logicalSec,
                fstabRecords,
                extraMountsByDevice);

            IReadOnlyList<DiskLayoutSegmentDto> segments = BuildSegments(
                kname,
                node.SizeBytes,
                partitions);

            List<string> diskSelfMounts = CollectMergedMounts(node, diskPath, extraMountsByDevice);
            string? diskProtectionReason = null;
            bool diskProtected = false;

            foreach (DiskPartitionDto part in partitions)
            {
                if (part.IsSystemProtected)
                {
                    diskProtected = true;
                    diskProtectionReason = $"Содержит защищённый системный раздел ({part.DevicePath}: {part.ProtectionReason ?? part.PrimaryMountPoint ?? "система"}).";
                    break;
                }
            }

            if (!diskProtected)
            {
                foreach (string mp in diskSelfMounts)
                {
                    if (DiskPathValidator.IsSystemProtectedMountPoint(mp))
                    {
                        diskProtected = true;
                        diskProtectionReason = DiskPathValidator.BuildMountProtectionReason(mp);
                        break;
                    }
                }
            }

            if (!diskProtected && HasProtectedDescendant(node, extraMountsByDevice, out string? descReason))
            {
                diskProtected = true;
                diskProtectionReason = descReason;
            }

            bool anyPartitionMounted = partitions.Any(p => p.IsMounted) || diskSelfMounts.Count > 0;
            bool isUsb = busKind == DiskBusKind.Usb ||
                         string.Equals(node.Tran, "usb", StringComparison.OrdinalIgnoreCase);

            int? temperature = smart?.TemperatureCelsius ?? sysfs?.HwmonTemperatureCelsius;
            (DiskHealthState healthState, string healthReason) = ResolveDiskHealth(
                mediaKind,
                sysfs,
                smart,
                canAttemptSudoForSmart,
                hasSmartctl);

            string displayName = BuildDisplayName(
                node,
                kname,
                diskPath,
                mediaKind,
                sysfs);

            bool canInitializeTable = !diskProtected && !node.Ro && !anyPartitionMounted;
            bool canEject = !diskProtected &&
                            (isUsb || node.Rm) &&
                            busKind is not (DiskBusKind.Loop or DiskBusKind.Raid);
            bool canDetachLoop = isLoop && !diskProtected && !anyPartitionMounted;

            disks.Add(new DiskSummaryDto(
                Name: kname,
                DevicePath: diskPath,
                DisplayName: displayName,
                Vendor: CleanOptionalString(node.Vendor),
                Model: CleanOptionalString(node.Model),
                Serial: CleanOptionalString(node.Serial),
                BusKind: busKind,
                MediaKind: mediaKind,
                SizeBytes: node.SizeBytes,
                LogicalSectorSize: logicalSec,
                PhysicalSectorSize: physicalSec,
                PartitionTable: ptKind,
                IsRemovable: node.Rm,
                IsReadOnly: node.Ro,
                IsUsb: isUsb,
                LoopBackingFile: sysfs?.LoopBackingFile,
                TemperatureCelsius: temperature,
                HealthState: healthState,
                HealthReason: healthReason,
                IsSystemProtected: diskProtected,
                ProtectionReason: diskProtectionReason,
                CanInitializeTable: canInitializeTable,
                CanEject: canEject,
                CanDetachLoop: canDetachLoop,
                Partitions: partitions,
                Segments: segments));
        }

        return disks
            .OrderBy(d => GetBusSortOrder(d.BusKind))
            .ThenBy(d => d.Name, StringComparer.Ordinal)
            .ToArray();
    }

    private static List<DiskPartitionDto> BuildPartitions(
        LsblkRawNode diskNode,
        string parentKname,
        string parentDiskPath,
        PartitionTableKind ptKind,
        int logicalSec,
        IReadOnlyList<FstabRecordDto> fstabRecords,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? extraMountsByDevice)
    {
        var partNodes = diskNode.Children
            .Where(c => string.Equals(c.Type, "part", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var rawEntries = new List<(
            LsblkRawNode Node,
            string KName,
            string DevPath,
            int PartNumber,
            long StartBytes,
            long SizeBytes,
            DiskPartitionRole Role,
            IReadOnlyList<string> MountPoints,
            bool IsMounted,
            bool IsProtected,
            string? ProtectionReason,
            FstabRecordDto? FstabMatch)>(partNodes.Count);

        foreach (LsblkRawNode child in partNodes)
        {
            string childKname = !string.IsNullOrEmpty(child.KName) ? child.KName : child.Name;
            string childPath = NormalizeDevicePath(child);
            int partNum = ParsePartitionNumber(parentKname, childKname);
            long startBytes = child.StartSector.HasValue ? Math.Max(0L, child.StartSector.Value * logicalSec) : 0L;
            long sizeBytes = Math.Max(0L, child.SizeBytes);

            List<string> mountPoints = CollectMergedMounts(child, childPath, extraMountsByDevice);
            bool isMounted = mountPoints.Count > 0;
            bool isExtended = IsExtendedPartType(child.PartType);

            bool isProtected = false;
            string? protectionReason = null;
            foreach (string mp in mountPoints)
            {
                if (DiskPathValidator.IsSystemProtectedMountPoint(mp))
                {
                    isProtected = true;
                    protectionReason = DiskPathValidator.BuildMountProtectionReason(mp);
                    break;
                }
            }

            if (!isProtected && HasProtectedDescendant(child, extraMountsByDevice, out string? descReason))
            {
                isProtected = true;
                protectionReason = descReason;
            }

            DiskPartitionRole role = ResolvePartitionRole(child, isExtended, mountPoints, isProtected);
            if (role == DiskPartitionRole.Swap && isProtected && protectionReason is null)
            {
                protectionReason = "Активный раздел подкачки ([SWAP]) защищён от изменения.";
            }

            FstabRecordDto? fstabMatch = FindMatchingFstabRecord(
                fstabRecords,
                childPath,
                child.Uuid,
                child.PartUuid,
                child.Label,
                child.PartLabel);

            rawEntries.Add((
                child,
                childKname,
                childPath,
                partNum,
                startBytes,
                sizeBytes,
                role,
                mountPoints,
                isMounted,
                isProtected,
                protectionReason,
                fstabMatch));
        }

        rawEntries.Sort((a, b) =>
        {
            int cmp = a.StartBytes.CompareTo(b.StartBytes);
            return cmp != 0 ? cmp : a.PartNumber.CompareTo(b.PartNumber);
        });

        var nonExtended = rawEntries
            .Where(e => e.Role != DiskPartitionRole.ExtendedContainer)
            .ToList();

        var extendedContainers = rawEntries
            .Where(e => e.Role == DiskPartitionRole.ExtendedContainer)
            .ToList();

        var result = new List<DiskPartitionDto>(rawEntries.Count);
        foreach (var item in rawEntries)
        {
            long maxGrowAdditional = 0;
            bool canGrow = false;

            if (!item.IsProtected && item.Role == DiskPartitionRole.Normal)
            {
                long itemEnd = item.StartBytes + item.SizeBytes;
                long limitEnd = ptKind == PartitionTableKind.Gpt
                    ? Math.Max(0L, diskNode.SizeBytes - 34L * logicalSec)
                    : diskNode.SizeBytes;

                foreach (var other in nonExtended)
                {
                    if (ReferenceEquals(other.Node, item.Node))
                    {
                        continue;
                    }

                    if (other.StartBytes >= itemEnd && other.StartBytes < limitEnd)
                    {
                        limitEnd = other.StartBytes;
                    }
                }

                if (item.PartNumber >= 5)
                {
                    foreach (var ext in extendedContainers)
                    {
                        long extEnd = ext.StartBytes + ext.SizeBytes;
                        if (item.StartBytes >= ext.StartBytes && itemEnd <= extEnd && extEnd < limitEnd)
                        {
                            limitEnd = extEnd;
                        }
                    }
                }

                long freeBytes = Math.Max(0L, limitEnd - itemEnd);
                if (freeBytes >= DiskPathValidator.MinPartitionOrGapBytes)
                {
                    maxGrowAdditional = freeBytes;
                    canGrow = IsGrowableFilesystem(item.Node.FsType, item.IsMounted);
                }
            }

            string? primaryMp = item.MountPoints.FirstOrDefault(m => !m.Equals("[SWAP]", StringComparison.OrdinalIgnoreCase))
                                ?? item.MountPoints.FirstOrDefault();

            result.Add(new DiskPartitionDto(
                Name: item.KName,
                DevicePath: item.DevPath,
                ParentDiskPath: parentDiskPath,
                PartitionNumber: item.PartNumber,
                StartBytes: item.StartBytes,
                SizeBytes: item.SizeBytes,
                Filesystem: CleanOptionalString(item.Node.FsType),
                Label: CleanOptionalString(item.Node.Label),
                PartLabel: CleanOptionalString(item.Node.PartLabel),
                Uuid: CleanOptionalString(item.Node.Uuid),
                PartUuid: CleanOptionalString(item.Node.PartUuid),
                PartType: CleanOptionalString(item.Node.PartType),
                Role: item.Role,
                IsMounted: item.IsMounted,
                PrimaryMountPoint: primaryMp,
                MountPoints: item.MountPoints,
                FsUsedBytes: item.Node.FsUsed,
                FsAvailableBytes: item.Node.FsAvail,
                FsUsePercent: item.Node.FsUsePercent,
                HasFstabEntry: item.FstabMatch is not null,
                FstabMountPoint: item.FstabMatch?.MountPoint,
                IsSystemProtected: item.IsProtected,
                ProtectionReason: item.ProtectionReason,
                CanGrow: canGrow,
                MaxGrowableAdditionalBytes: maxGrowAdditional));
        }

        return result;
    }

    public static IReadOnlyList<DiskLayoutSegmentDto> BuildSegments(
        string diskName,
        long diskSizeBytes,
        IReadOnlyList<DiskPartitionDto> partitions)
    {
        var nonExtended = partitions
            .Where(p => p.Role != DiskPartitionRole.ExtendedContainer)
            .OrderBy(p => p.StartBytes)
            .ThenBy(p => p.PartitionNumber)
            .ToList();

        var rawSegments = new List<(string Id, DiskSegmentKind Kind, long Start, long Size, DiskPartitionDto? Part)>();
        bool skipLeadingMmcGap = diskName.StartsWith("mmcblk", StringComparison.OrdinalIgnoreCase) &&
                                 nonExtended.Count > 0 &&
                                 nonExtended[0].StartBytes <= 16L * 1024 * 1024;

        long cursor = 0;
        for (int i = 0; i < nonExtended.Count; i++)
        {
            DiskPartitionDto part = nonExtended[i];
            if (part.StartBytes > cursor)
            {
                long gap = part.StartBytes - cursor;
                bool isSkippedMmcBootReserve = i == 0 && skipLeadingMmcGap;
                if (!isSkippedMmcBootReserve && gap >= DiskPathValidator.MinPartitionOrGapBytes)
                {
                    rawSegments.Add(($"unallocated-{cursor}", DiskSegmentKind.Unallocated, cursor, gap, null));
                }
            }

            rawSegments.Add((part.DevicePath, DiskSegmentKind.Partition, part.StartBytes, part.SizeBytes, part));
            long partEnd = part.StartBytes + part.SizeBytes;
            if (partEnd > cursor)
            {
                cursor = partEnd;
            }
        }

        if (diskSizeBytes > cursor)
        {
            long trailing = diskSizeBytes - cursor;
            if (trailing >= DiskPathValidator.MinPartitionOrGapBytes)
            {
                rawSegments.Add(($"unallocated-{cursor}", DiskSegmentKind.Unallocated, cursor, trailing, null));
            }
        }

        if (rawSegments.Count == 0)
        {
            return Array.Empty<DiskLayoutSegmentDto>();
        }

        int count = rawSegments.Count;
        double[] widths = new double[count];

        if (count * 8 >= 100)
        {
            double equal = Math.Round(100.0 / count, 2);
            Array.Fill(widths, equal);
        }
        else
        {
            const double minWidth = 8.0;
            double remaining = 100.0 - count * minWidth;
            long totalSize = 0;
            foreach (var seg in rawSegments)
            {
                totalSize += Math.Max(0L, seg.Size);
            }

            for (int i = 0; i < count; i++)
            {
                double share = totalSize > 0
                    ? remaining * ((double)Math.Max(0L, rawSegments[i].Size) / totalSize)
                    : remaining / count;
                widths[i] = Math.Round(minWidth + share, 2);
            }
        }

        // Normalize rounding delta onto the largest segment so DisplayWidthPercent always sums to 100.0.
        double sum = 0;
        int maxIdx = 0;
        for (int i = 0; i < count; i++)
        {
            sum += widths[i];
            if (widths[i] > widths[maxIdx])
            {
                maxIdx = i;
            }
        }

        widths[maxIdx] = Math.Round(widths[maxIdx] + (100.0 - sum), 2);

        var segments = new List<DiskLayoutSegmentDto>(count);
        for (int i = 0; i < count; i++)
        {
            var seg = rawSegments[i];
            segments.Add(new DiskLayoutSegmentDto(
                SegmentId: seg.Id,
                Kind: seg.Kind,
                StartBytes: seg.Start,
                SizeBytes: seg.Size,
                DisplayWidthPercent: widths[i],
                Partition: seg.Part));
        }

        return segments;
    }

    public static int ParsePartitionNumber(string parentKname, string childKname)
    {
        if (string.IsNullOrWhiteSpace(childKname))
        {
            return 0;
        }

        string suffix = childKname;
        if (!string.IsNullOrEmpty(parentKname) &&
            childKname.StartsWith(parentKname, StringComparison.Ordinal))
        {
            suffix = childKname[parentKname.Length..];
            if (suffix.StartsWith('p'))
            {
                suffix = suffix[1..];
            }

            if (int.TryParse(suffix, NumberStyles.Integer, CultureInfo.InvariantCulture, out int num))
            {
                return num;
            }
        }

        int i = childKname.Length - 1;
        while (i >= 0 && char.IsDigit(childKname[i]))
        {
            i--;
        }

        string tailDigits = childKname[(i + 1)..];
        return int.TryParse(tailDigits, NumberStyles.Integer, CultureInfo.InvariantCulture, out int fallbackNum)
            ? fallbackNum
            : 0;
    }

    public static FstabRecordDto? FindMatchingFstabRecord(
        IReadOnlyList<FstabRecordDto> records,
        string devicePath,
        string? uuid,
        string? partUuid,
        string? label,
        string? partLabel)
    {
        foreach (FstabRecordDto rec in records)
        {
            if (string.Equals(rec.Spec, devicePath, StringComparison.Ordinal))
            {
                return rec;
            }

            if (!string.IsNullOrWhiteSpace(uuid) &&
                string.Equals(rec.Spec, $"UUID={uuid}", StringComparison.OrdinalIgnoreCase))
            {
                return rec;
            }

            if (!string.IsNullOrWhiteSpace(partUuid) &&
                string.Equals(rec.Spec, $"PARTUUID={partUuid}", StringComparison.OrdinalIgnoreCase))
            {
                return rec;
            }

            if (!string.IsNullOrWhiteSpace(label) &&
                string.Equals(rec.Spec, $"LABEL={label}", StringComparison.Ordinal))
            {
                return rec;
            }

            if (!string.IsNullOrWhiteSpace(partLabel) &&
                string.Equals(rec.Spec, $"PARTLABEL={partLabel}", StringComparison.Ordinal))
            {
                return rec;
            }
        }

        return null;
    }

    public static string NormalizeDevicePath(LsblkRawNode node)
    {
        if (!string.IsNullOrWhiteSpace(node.Path))
        {
            return node.Path.Trim();
        }

        string name = !string.IsNullOrEmpty(node.KName) ? node.KName : node.Name;
        return name.StartsWith('/') ? name : "/dev/" + name;
    }

    public static bool IsIgnoredVirtualBlockName(string kname)
    {
        return string.IsNullOrWhiteSpace(kname) ||
               kname.StartsWith("zram", StringComparison.OrdinalIgnoreCase) ||
               kname.StartsWith("ram", StringComparison.OrdinalIgnoreCase) ||
               kname.StartsWith("dm-", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsLoopNode(LsblkRawNode node, string kname) =>
        string.Equals(node.Type, "loop", StringComparison.OrdinalIgnoreCase) ||
        kname.StartsWith("loop", StringComparison.OrdinalIgnoreCase);

    public static bool IsRaidNode(LsblkRawNode node)
    {
        string kname = !string.IsNullOrEmpty(node.KName) ? node.KName : node.Name;
        return kname.StartsWith("md", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(node.Type, "md", StringComparison.OrdinalIgnoreCase) ||
               node.Type.StartsWith("raid", StringComparison.OrdinalIgnoreCase);
    }

    private static DiskBusKind ResolveBusKind(LsblkRawNode node, string kname)
    {
        if (IsLoopNode(node, kname))
        {
            return DiskBusKind.Loop;
        }

        if (IsRaidNode(node))
        {
            return DiskBusKind.Raid;
        }

        string tran = node.Tran?.ToLowerInvariant() ?? string.Empty;
        string subsystems = node.Subsystems?.ToLowerInvariant() ?? string.Empty;

        if (tran == "nvme" || kname.StartsWith("nvme", StringComparison.OrdinalIgnoreCase))
        {
            return DiskBusKind.Nvme;
        }

        if (kname.StartsWith("mmcblk", StringComparison.OrdinalIgnoreCase) ||
            subsystems.Contains("mmc", StringComparison.Ordinal))
        {
            return DiskBusKind.Mmc;
        }

        if (tran == "usb" || subsystems.Contains("usb", StringComparison.Ordinal))
        {
            return DiskBusKind.Usb;
        }

        if (tran is "sata" or "ata" or "scsi" or "sas")
        {
            return DiskBusKind.Sata;
        }

        if (subsystems.Contains("virtio", StringComparison.Ordinal) ||
            subsystems.Contains("xen", StringComparison.Ordinal) ||
            subsystems.Contains("vmbus", StringComparison.Ordinal) ||
            kname.StartsWith("vd", StringComparison.OrdinalIgnoreCase) ||
            kname.StartsWith("xvd", StringComparison.OrdinalIgnoreCase))
        {
            return DiskBusKind.Virtual;
        }

        return DiskBusKind.Unknown;
    }

    private static DiskMediaKind ResolveMediaKind(
        LsblkRawNode node,
        string kname,
        DiskBusKind busKind,
        DiskSysfsInfo? sysfs,
        DiskSmartSummary? smart)
    {
        if (busKind == DiskBusKind.Loop)
        {
            return DiskMediaKind.LoopImage;
        }

        if (busKind == DiskBusKind.Raid)
        {
            return DiskMediaKind.RaidArray;
        }

        if (busKind == DiskBusKind.Nvme)
        {
            return DiskMediaKind.Nvme;
        }

        if (busKind == DiskBusKind.Mmc)
        {
            if (string.Equals(sysfs?.MmcType, "MMC", StringComparison.OrdinalIgnoreCase))
            {
                return DiskMediaKind.Emmc;
            }

            if (string.Equals(sysfs?.MmcType, "SD", StringComparison.OrdinalIgnoreCase))
            {
                return DiskMediaKind.SdCard;
            }

            return node.Rm ? DiskMediaKind.SdCard : DiskMediaKind.Emmc;
        }

        if (smart?.RotationRateRpm is int rpm)
        {
            return rpm == 0 ? DiskMediaKind.Ssd : DiskMediaKind.Hdd;
        }

        string combinedModel = $"{node.Vendor} {node.Model}";
        if (combinedModel.Contains("SSD", StringComparison.OrdinalIgnoreCase) ||
            combinedModel.Contains("NVME", StringComparison.OrdinalIgnoreCase) ||
            combinedModel.Contains("SOLID STATE", StringComparison.OrdinalIgnoreCase))
        {
            return DiskMediaKind.Ssd;
        }

        if (busKind == DiskBusKind.Usb && node.Rm)
        {
            return DiskMediaKind.UsbFlash;
        }

        if (!node.Rota)
        {
            return DiskMediaKind.Ssd;
        }

        if (node.Rota)
        {
            return DiskMediaKind.Hdd;
        }

        return DiskMediaKind.Unknown;
    }

    private static PartitionTableKind ParsePartitionTableKind(string? ptType)
    {
        if (string.IsNullOrWhiteSpace(ptType))
        {
            return PartitionTableKind.None;
        }

        return ptType.Trim().ToLowerInvariant() switch
        {
            "gpt" => PartitionTableKind.Gpt,
            "dos" or "mbr" => PartitionTableKind.Mbr,
            _ => PartitionTableKind.Other
        };
    }

    private static DiskPartitionRole ResolvePartitionRole(
        LsblkRawNode partNode,
        bool isExtended,
        IReadOnlyList<string> mountPoints,
        bool isProtected)
    {
        if (isExtended)
        {
            return DiskPartitionRole.ExtendedContainer;
        }

        bool isActiveSwap = mountPoints.Any(m => m.Equals("[SWAP]", StringComparison.OrdinalIgnoreCase));
        if (isActiveSwap || string.Equals(partNode.FsType, "swap", StringComparison.OrdinalIgnoreCase))
        {
            return DiskPartitionRole.Swap;
        }

        if (isProtected)
        {
            return DiskPartitionRole.SystemProtected;
        }

        if (string.Equals(partNode.FsType, "linux_raid_member", StringComparison.OrdinalIgnoreCase) ||
            partNode.Children.Any(IsRaidNode))
        {
            return DiskPartitionRole.RaidMember;
        }

        if (string.Equals(partNode.FsType, "LVM2_member", StringComparison.OrdinalIgnoreCase) ||
            partNode.Children.Any(c => string.Equals(c.Type, "lvm", StringComparison.OrdinalIgnoreCase)))
        {
            return DiskPartitionRole.LvmMember;
        }

        if (string.Equals(partNode.FsType, "crypto_LUKS", StringComparison.OrdinalIgnoreCase) ||
            partNode.Children.Any(c => string.Equals(c.Type, "crypt", StringComparison.OrdinalIgnoreCase)))
        {
            return DiskPartitionRole.LuksEncrypted;
        }

        return DiskPartitionRole.Normal;
    }

    private static bool HasProtectedDescendant(
        LsblkRawNode node,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? extraMountsByDevice,
        out string? reason)
    {
        foreach (LsblkRawNode child in node.Children)
        {
            string childPath = NormalizeDevicePath(child);
            foreach (string mp in CollectMergedMounts(child, childPath, extraMountsByDevice))
            {
                if (DiskPathValidator.IsSystemProtectedMountPoint(mp))
                {
                    reason = $"Содержит системный том ({childPath}: {mp}) через RAID/LVM/LUKS.";
                    return true;
                }
            }

            if (HasProtectedDescendant(child, extraMountsByDevice, out reason))
            {
                return true;
            }
        }

        reason = null;
        return false;
    }

    private static List<string> CollectMergedMounts(
        LsblkRawNode node,
        string devicePath,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? extraMountsByDevice)
    {
        var merged = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (string mp in node.MountPoints)
        {
            if (!string.IsNullOrWhiteSpace(mp) && seen.Add(mp))
            {
                merged.Add(mp);
            }
        }

        if (extraMountsByDevice is not null &&
            extraMountsByDevice.TryGetValue(devicePath, out IReadOnlyList<string>? extra))
        {
            foreach (string mp in extra)
            {
                if (!string.IsNullOrWhiteSpace(mp) && seen.Add(mp))
                {
                    merged.Add(mp);
                }
            }
        }

        return merged;
    }

    private static bool IsExtendedPartType(string? partType)
    {
        if (string.IsNullOrWhiteSpace(partType))
        {
            return false;
        }

        string norm = partType.Trim().ToLowerInvariant();
        if (norm.StartsWith("0x", StringComparison.Ordinal))
        {
            norm = norm[2..];
        }

        norm = norm.TrimStart('0');
        return norm is "5" or "f" or "85";
    }

    private static bool IsGrowableFilesystem(string? fsType, bool isMounted)
    {
        if (string.IsNullOrWhiteSpace(fsType))
        {
            return true;
        }

        string norm = DiskPathValidator.NormalizeFilesystemName(fsType);
        return norm switch
        {
            "ext2" or "ext3" or "ext4" => true,
            "btrfs" or "xfs" => isMounted,
            "ntfs" or "f2fs" => !isMounted,
            _ => false
        };
    }

    private static (DiskHealthState State, string Reason) ResolveDiskHealth(
        DiskMediaKind mediaKind,
        DiskSysfsInfo? sysfs,
        DiskSmartSummary? smart,
        bool canAttemptSudoForSmart,
        bool hasSmartctl)
    {
        if (smart is not null && smart.HealthState != DiskHealthState.Unknown)
        {
            return (smart.HealthState, smart.HealthReason ?? "Оценка получена по данным S.M.A.R.T.");
        }

        if (mediaKind is DiskMediaKind.Emmc or DiskMediaKind.SdCard)
        {
            DiskHealthState mmcState = sysfs is not null
                ? EvaluateMmcHealthState(sysfs.MmcPreEolInfo, sysfs.MmcLifeTime)
                : DiskHealthState.Unknown;

            string mmcReason = mmcState switch
            {
                DiskHealthState.Critical => "Критический износ ячеек флеш-памяти (>90% ресурса или резерв исчерпан).",
                DiskHealthState.Warning => "Повышенный износ ячеек флеш-памяти (>80% расчётного ресурса).",
                DiskHealthState.Healthy => "Показатели износа eMMC/MMC в пределах нормы.",
                _ => mediaKind == DiskMediaKind.SdCard
                    ? "SD-карта не поддерживает S.M.A.R.T. и не передаёт показатели износа."
                    : "Контроллер eMMC не передал показатели износа в sysfs."
            };

            return (mmcState, mmcReason);
        }

        if (mediaKind is DiskMediaKind.LoopImage or DiskMediaKind.RaidArray)
        {
            return (DiskHealthState.NotSupported, "Виртуальный образ или программный RAID-массив не имеет собственного S.M.A.R.T.");
        }

        if (!canAttemptSudoForSmart)
        {
            return (DiskHealthState.Unknown, "Статус неизвестен: для чтения S.M.A.R.T. требуются права sudo.");
        }

        if (!hasSmartctl)
        {
            return (DiskHealthState.Unknown, "Статус неизвестен: утилита smartctl (пакет smartmontools) не установлена.");
        }

        return (DiskHealthState.Unknown, smart?.HealthReason ?? "Контроллер накопителя не передаёт данные S.M.A.R.T.");
    }

    public static DiskHealthState EvaluateMmcHealthState(string? preEolRaw, string? lifeTimeRaw)
    {
        DiskHealthState state = DiskHealthState.Unknown;

        if (TryParseHexByte(preEolRaw, out int preEol))
        {
            state = preEol switch
            {
                1 => DiskHealthState.Healthy,
                2 => DiskHealthState.Warning,
                >= 3 => DiskHealthState.Critical,
                _ => DiskHealthState.Unknown
            };
        }

        if (TryParseLifeTimePair(lifeTimeRaw, out int typeA, out int typeB))
        {
            int worst = Math.Max(typeA, typeB);
            DiskHealthState wearState = worst switch
            {
                >= 10 => DiskHealthState.Critical,
                >= 8 => DiskHealthState.Warning,
                >= 1 => DiskHealthState.Healthy,
                _ => DiskHealthState.Unknown
            };

            if ((int)wearState > (int)state)
            {
                state = wearState;
            }
        }

        return state;
    }

    public static bool TryParseHexByte(string? raw, out int value)
    {
        value = 0;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return int.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }

        return int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    public static bool TryParseLifeTimePair(string? raw, out int typeA, out int typeB)
    {
        typeA = 0;
        typeB = 0;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string[] parts = raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return false;
        }

        return TryParseHexByte(parts[0], out typeA) && TryParseHexByte(parts[1], out typeB);
    }

    private static string BuildDisplayName(
        LsblkRawNode node,
        string kname,
        string diskPath,
        DiskMediaKind mediaKind,
        DiskSysfsInfo? sysfs)
    {
        if (mediaKind == DiskMediaKind.LoopImage && !string.IsNullOrWhiteSpace(sysfs?.LoopBackingFile))
        {
            string fileName = System.IO.Path.GetFileName(sysfs.LoopBackingFile);
            return $"Образ диска ({fileName})";
        }

        if (mediaKind == DiskMediaKind.RaidArray)
        {
            return $"RAID-массив ({kname})";
        }

        string? vendor = CleanOptionalString(node.Vendor);
        string? model = CleanOptionalString(node.Model);

        if (mediaKind is DiskMediaKind.SdCard or DiskMediaKind.Emmc && string.IsNullOrWhiteSpace(model))
        {
            string prefix = mediaKind == DiskMediaKind.SdCard ? "SD-карта" : "eMMC";
            string? mName = CleanOptionalString(sysfs?.MmcName);
            string? mDate = CleanOptionalString(sysfs?.MmcDate);
            string details = string.Join(' ', new[] { mName, mDate }.Where(s => !string.IsNullOrEmpty(s)));
            return string.IsNullOrEmpty(details) ? $"{prefix} ({kname})" : $"{prefix} ({details})";
        }

        if (!string.IsNullOrEmpty(vendor) && !string.IsNullOrEmpty(model))
        {
            if (model.StartsWith(vendor, StringComparison.OrdinalIgnoreCase))
            {
                return model;
            }

            return $"{vendor} {model}";
        }

        if (!string.IsNullOrEmpty(model))
        {
            return model;
        }

        if (!string.IsNullOrEmpty(vendor))
        {
            return $"{vendor} ({kname})";
        }

        return diskPath;
    }

    private static int GetBusSortOrder(DiskBusKind bus) => bus switch
    {
        DiskBusKind.Nvme => 0,
        DiskBusKind.Sata => 1,
        DiskBusKind.Mmc => 2,
        DiskBusKind.Usb => 3,
        DiskBusKind.Virtual => 4,
        DiskBusKind.Raid => 5,
        DiskBusKind.Loop => 6,
        _ => 7
    };

    private static LsblkRawNode ParseNode(JsonElement el)
    {
        var mountPoints = new List<string>();
        var seenMounts = new HashSet<string>(StringComparer.Ordinal);

        if (el.TryGetProperty("mountpoints", out JsonElement mpsEl) && mpsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement mpItem in mpsEl.EnumerateArray())
            {
                if (mpItem.ValueKind == JsonValueKind.String)
                {
                    string? mp = mpItem.GetString();
                    if (!string.IsNullOrWhiteSpace(mp) && seenMounts.Add(mp))
                    {
                        mountPoints.Add(mp);
                    }
                }
            }
        }

        string? singleMp = GetString(el, "mountpoint");
        if (!string.IsNullOrWhiteSpace(singleMp) && seenMounts.Add(singleMp))
        {
            mountPoints.Add(singleMp);
        }

        var children = new List<LsblkRawNode>();
        if (el.TryGetProperty("children", out JsonElement childrenEl) && childrenEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement childEl in childrenEl.EnumerateArray())
            {
                if (childEl.ValueKind == JsonValueKind.Object)
                {
                    children.Add(ParseNode(childEl));
                }
            }
        }

        return new LsblkRawNode
        {
            Name = GetString(el, "name") ?? string.Empty,
            KName = GetString(el, "kname") ?? string.Empty,
            Path = GetString(el, "path") ?? string.Empty,
            PkName = GetString(el, "pkname"),
            Type = GetString(el, "type") ?? string.Empty,
            SizeBytes = GetInt64(el, "size") ?? 0L,
            Model = GetString(el, "model"),
            Vendor = GetString(el, "vendor"),
            Serial = GetString(el, "serial"),
            Tran = GetString(el, "tran"),
            Rota = GetBool(el, "rota"),
            Rm = GetBool(el, "rm"),
            Ro = GetBool(el, "ro"),
            Hotplug = GetBool(el, "hotplug"),
            PtType = GetString(el, "pttype"),
            PartType = GetString(el, "parttype"),
            PartLabel = GetString(el, "partlabel"),
            PartUuid = GetString(el, "partuuid"),
            FsType = GetString(el, "fstype"),
            FsVer = GetString(el, "fsver"),
            Label = GetString(el, "label"),
            Uuid = GetString(el, "uuid"),
            FsAvail = GetInt64(el, "fsavail"),
            FsUsePercent = GetPercent(el, "fsuse%"),
            FsUsed = GetInt64(el, "fsused"),
            MountPoints = mountPoints,
            State = GetString(el, "state"),
            Subsystems = GetString(el, "subsystems"),
            PhysicalSectorSize = (int)(GetInt64(el, "phy-sec") ?? 512L),
            LogicalSectorSize = (int)(GetInt64(el, "log-sec") ?? 512L),
            StartSector = GetInt64(el, "start"),
            Children = children
        };
    }

    private static string? GetString(JsonElement el, string propName)
    {
        if (!el.TryGetProperty(propName, out JsonElement prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.String => prop.GetString(),
            JsonValueKind.Number => prop.GetRawText(),
            _ => null
        };
    }

    private static long? GetInt64(JsonElement el, string propName)
    {
        if (!el.TryGetProperty(propName, out JsonElement prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt64(out long num))
        {
            return num;
        }

        if (prop.ValueKind == JsonValueKind.String &&
            long.TryParse(prop.GetString()?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
        {
            return parsed;
        }

        return null;
    }

    private static int? GetPercent(JsonElement el, string propName)
    {
        if (!el.TryGetProperty(propName, out JsonElement prop))
        {
            return null;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out int num))
        {
            return num;
        }

        if (prop.ValueKind == JsonValueKind.String)
        {
            string? text = prop.GetString()?.Trim().TrimEnd('%').Trim();
            if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return parsed;
            }
        }

        return null;
    }

    private static bool GetBool(JsonElement el, string propName)
    {
        if (!el.TryGetProperty(propName, out JsonElement prop))
        {
            return false;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => prop.TryGetInt64(out long n) && n != 0,
            JsonValueKind.String => prop.GetString()?.Trim() is "1" or "true" or "TRUE" or "yes",
            _ => false
        };
    }

    private static string? CleanOptionalString(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }
}
