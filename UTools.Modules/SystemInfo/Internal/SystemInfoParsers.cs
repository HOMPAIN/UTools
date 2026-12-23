using System.Globalization;
using System.Text;

namespace UTools.Modules.SystemInfo.Internal;

internal readonly record struct CpuTickSample(ulong Total, ulong Idle);

internal sealed record ParsedCpuInfo(
    string ModelName,
    string? Vendor,
    int LogicalCores,
    int? PhysicalCores,
    int? Sockets,
    string? ClustersSummary,
    int? CurrentFrequencyMhz,
    int? MaxFrequencyMhz,
    string? CacheSummary);

internal sealed record ParsedLoadAvg(double Load1m, double Load5m, double Load15m);

internal sealed record ParsedMemoryInfo(
    long RamTotalBytes,
    long RamUsedBytes,
    long RamAvailableBytes,
    long RamBuffersCachedBytes,
    double RamUsagePercent,
    long SwapTotalBytes,
    long SwapUsedBytes,
    long SwapFreeBytes,
    double SwapUsagePercent,
    bool HasZram,
    long ZramTotalBytes,
    string? SwapSourcesSummary);

internal sealed record ParsedRootMount(
    string DeviceSource,
    string FilesystemType,
    bool IsReadOnly);

internal sealed record ParsedDfRoot(
    string DeviceSource,
    string FilesystemType,
    long TotalBytes,
    long UsedBytes,
    long AvailableBytes,
    double UsagePercent);

internal sealed record RawThermalSensor(
    string Id,
    string SourceKind,
    string RawName,
    string? Label,
    long RawValue,
    long? HighRawValue,
    long? CriticalRawValue);

internal static class SystemInfoParsers
{
    private static readonly HashSet<string> JunkDmiValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "to be filled by o.e.m.",
        "default string",
        "system product name",
        "system manufacturer",
        "base board product name",
        "base board version",
        "not specified",
        "not available",
        "undefined",
        "unknown",
        "none",
        "n/a",
        "invalid",
        "oem",
        "0",
        "x.x",
        "0.0",
        "1.0",
        "empty"
    };

    private static readonly Dictionary<string, string> ArmVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["0x41"] = "ARM",
        ["0x42"] = "Broadcom",
        ["0x43"] = "Cavium",
        ["0x46"] = "Fujitsu",
        ["0x48"] = "HiSilicon",
        ["0x4e"] = "NVIDIA",
        ["0x50"] = "Ampere",
        ["0x51"] = "Qualcomm",
        ["0x53"] = "Samsung",
        ["0x56"] = "Marvell",
        ["0x61"] = "Apple",
        ["0x69"] = "Intel",
        ["0xc0"] = "Ampere"
    };

    private static readonly Dictionary<(string Implementer, string Part), string> ArmCoreParts = new()
    {
        // ARM Ltd (0x41)
        [("0x41", "0xd03")] = "Cortex-A53",
        [("0x41", "0xd04")] = "Cortex-A35",
        [("0x41", "0xd05")] = "Cortex-A55",
        [("0x41", "0xd06")] = "Cortex-A65",
        [("0x41", "0xd07")] = "Cortex-A57",
        [("0x41", "0xd08")] = "Cortex-A72",
        [("0x41", "0xd09")] = "Cortex-A73",
        [("0x41", "0xd0a")] = "Cortex-A75",
        [("0x41", "0xd0b")] = "Cortex-A76",
        [("0x41", "0xd0c")] = "Neoverse-N1",
        [("0x41", "0xd0d")] = "Cortex-A77",
        [("0x41", "0xd0e")] = "Cortex-A76AE",
        [("0x41", "0xd40")] = "Neoverse-V1",
        [("0x41", "0xd41")] = "Cortex-A78",
        [("0x41", "0xd42")] = "Cortex-A78AE",
        [("0x41", "0xd44")] = "Cortex-X1",
        [("0x41", "0xd46")] = "Cortex-A510",
        [("0x41", "0xd47")] = "Cortex-A710",
        [("0x41", "0xd48")] = "Cortex-X2",
        [("0x41", "0xd49")] = "Neoverse-N2",
        [("0x41", "0xd4a")] = "Neoverse-E1",
        [("0x41", "0xd4b")] = "Cortex-A78C",
        [("0x41", "0xd4d")] = "Cortex-A715",
        [("0x41", "0xd4e")] = "Cortex-X3",
        [("0x41", "0xd4f")] = "Neoverse-V2",
        [("0x41", "0xd80")] = "Cortex-A520",
        [("0x41", "0xd81")] = "Cortex-A720",
        [("0x41", "0xd82")] = "Cortex-X4",
        [("0x41", "0xd84")] = "Neoverse-V3",
        [("0x41", "0xd85")] = "Cortex-X925",
        [("0x41", "0xd87")] = "Cortex-A725",
        [("0x41", "0xd8e")] = "Neoverse-N3",
        // Broadcom (0x42)
        [("0x42", "0x100")] = "Brahma-B53",
        [("0x42", "0x516")] = "ThunderX2",
        // NVIDIA (0x4e)
        [("0x4e", "0x004")] = "Carmel",
        // Ampere (0xc0)
        [("0xc0", "0xac3")] = "AmpereOne",
        // Qualcomm (0x51)
        [("0x51", "0x800")] = "Kryo 260/280 Gold",
        [("0x51", "0x801")] = "Kryo 260/280 Silver",
        [("0x51", "0x802")] = "Kryo 385 Gold",
        [("0x51", "0x803")] = "Kryo 385 Silver",
        [("0x51", "0x804")] = "Kryo 485 Gold",
        [("0x51", "0x805")] = "Kryo 485 Silver"
    };

    private static readonly Dictionary<string, string> PciVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["0x8086"] = "Intel",
        ["0x10de"] = "NVIDIA",
        ["0x1002"] = "AMD",
        ["0x1af4"] = "VirtIO",
        ["0x15ad"] = "VMware",
        ["0x1234"] = "QEMU",
        ["0x1b36"] = "Red Hat",
        ["0x1414"] = "Microsoft",
        ["0x1a03"] = "ASPEED",
        ["0x102b"] = "Matrox",
        ["0x1013"] = "Cirrus Logic",
        ["0x80ee"] = "VirtualBox"
    };

    private static readonly Dictionary<string, string> DrmDriverNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["panfrost"] = "ARM Mali (Panfrost)",
        ["panthor"] = "ARM Mali (Panthor)",
        ["lima"] = "ARM Mali (Lima)",
        ["v3d"] = "Broadcom VideoCore 3D",
        ["vc4"] = "Broadcom VideoCore IV",
        ["etnaviv"] = "Vivante (Etnaviv)",
        ["meson"] = "Amlogic Meson Display",
        ["meson-drm"] = "Amlogic Meson Display",
        ["rockchip"] = "Rockchip DRM",
        ["sun4i-drm"] = "Allwinner Display Engine",
        ["i915"] = "Intel Graphics",
        ["xe"] = "Intel Xe Graphics",
        ["amdgpu"] = "AMD Radeon",
        ["radeon"] = "AMD Radeon",
        ["nouveau"] = "NVIDIA (Nouveau)",
        ["nvidia"] = "NVIDIA",
        ["virtio_gpu"] = "VirtIO GPU",
        ["virtio-pci"] = "VirtIO GPU",
        ["vmwgfx"] = "VMware SVGA",
        ["qxl"] = "QEMU QXL",
        ["bochs-drm"] = "QEMU Bochs Display",
        ["bochs"] = "QEMU Bochs Display",
        ["hyperv_drm"] = "Hyper-V Display",
        ["ast"] = "ASPEED BMC Graphics",
        ["mgag200"] = "Matrox G200",
        ["vboxvideo"] = "VirtualBox Graphics",
        ["simpledrm"] = "SimpleDRM (framebuffer)",
        ["efifb"] = "EFI Framebuffer"
    };

    public static string ParseOsRelease(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return "Linux";
        }

        string? prettyName = null;
        string? name = null;
        string? version = null;
        string? versionId = null;

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string value = UnquoteOsReleaseValue(line[(eq + 1)..].Trim());
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            switch (key)
            {
                case "PRETTY_NAME":
                    prettyName = value;
                    break;
                case "NAME":
                    name = value;
                    break;
                case "VERSION":
                    version = value;
                    break;
                case "VERSION_ID":
                    versionId = value;
                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(prettyName))
        {
            return prettyName;
        }

        if (!string.IsNullOrWhiteSpace(name))
        {
            string? ver = !string.IsNullOrWhiteSpace(version) ? version : versionId;
            return string.IsNullOrWhiteSpace(ver) ? name : $"{name} {ver}";
        }

        return "Linux";
    }

    public static string? CleanDeviceTreeString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        int nullIdx = raw.IndexOf('\0');
        string clean = nullIdx >= 0 ? raw[..nullIdx] : raw;
        clean = clean.Trim();
        return clean.Length == 0 ? null : clean;
    }

    public static IReadOnlyList<string> ParseDeviceTreeStringList(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return Array.Empty<string>();
        }

        var list = new List<string>();
        foreach (string part in raw.Split('\0', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (part.Length > 0)
            {
                list.Add(part);
            }
        }

        return list;
    }

    public static string? CleanDmiValue(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string clean = raw.Replace("\0", string.Empty, StringComparison.Ordinal).Trim();
        if (clean.Length == 0 || JunkDmiValues.Contains(clean))
        {
            return null;
        }

        return clean;
    }

    public static string? CombineVendorAndModel(string? vendor, string? model)
    {
        if (string.IsNullOrWhiteSpace(vendor) && string.IsNullOrWhiteSpace(model))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(vendor))
        {
            return model!.Trim();
        }

        if (string.IsNullOrWhiteSpace(model))
        {
            return vendor!.Trim();
        }

        string v = vendor.Trim();
        string m = model.Trim();
        if (m.StartsWith(v, StringComparison.OrdinalIgnoreCase))
        {
            return m;
        }

        return $"{v} {m}";
    }

    public static string? BuildBoardAndFirmware(
        string? deviceModel,
        string? boardVendor,
        string? boardName,
        string? biosVersion,
        string? biosDate,
        IReadOnlyList<string>? dtCompatible = null)
    {
        var parts = new List<string>();

        string? board = CombineVendorAndModel(boardVendor, boardName);
        if (!string.IsNullOrWhiteSpace(board) &&
            !string.Equals(board, deviceModel, StringComparison.OrdinalIgnoreCase))
        {
            parts.Add(board);
        }

        if (!string.IsNullOrWhiteSpace(biosVersion))
        {
            string bios = string.IsNullOrWhiteSpace(biosDate)
                ? $"BIOS {biosVersion}"
                : $"BIOS {biosVersion} ({biosDate})";
            parts.Add(bios);
        }

        if (parts.Count == 0 && dtCompatible is { Count: > 0 })
        {
            // Usually last entry in /proc/device-tree/compatible is the SoC family (e.g. "amlogic,g12b").
            string soc = dtCompatible[^1];
            if (!string.IsNullOrWhiteSpace(soc) &&
                !string.Equals(soc, deviceModel, StringComparison.OrdinalIgnoreCase))
            {
                parts.Add($"SoC: {soc}");
            }
        }

        return parts.Count == 0 ? null : string.Join(" • ", parts);
    }

    public static string? MapVirtualizationLabel(string? rawVirtId)
    {
        if (string.IsNullOrWhiteSpace(rawVirtId))
        {
            return null;
        }

        string id = rawVirtId.Trim().ToLowerInvariant();
        return id switch
        {
            "" or "none" => null,
            "kvm" => "KVM / QEMU",
            "qemu" => "QEMU",
            "vmware" => "VMware",
            "microsoft" => "Hyper-V",
            "oracle" => "VirtualBox",
            "xen" => "Xen",
            "bochs" => "Bochs",
            "bhyve" => "bhyve",
            "zvm" => "IBM z/VM",
            "lxc" => "Контейнер LXC",
            "lxc-libvirt" => "Контейнер LXC",
            "docker" => "Контейнер Docker",
            "podman" => "Контейнер Podman",
            "systemd-nspawn" => "systemd-nspawn",
            "wsl" => "WSL",
            "openvz" => "OpenVZ",
            "container-other" => "Контейнер",
            "vm-other" => "Виртуальная машина",
            _ => rawVirtId.Trim()
        };
    }

    public static ParsedCpuInfo ParseCpuInfo(
        string? cpuInfoText,
        string? lscpuText = null,
        IReadOnlyDictionary<int, int>? maxFreqMhzByCpu = null,
        IReadOnlyDictionary<int, int>? curFreqMhzByCpu = null)
    {
        var blocks = new List<Dictionary<string, string>>();
        Dictionary<string, string>? current = null;
        string? globalHardware = null;

        if (!string.IsNullOrWhiteSpace(cpuInfoText))
        {
            foreach (string rawLine in cpuInfoText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.Length == 0)
                {
                    if (current is { Count: > 0 })
                    {
                        blocks.Add(current);
                        current = null;
                    }

                    continue;
                }

                int colon = line.IndexOf(':');
                if (colon <= 0)
                {
                    continue;
                }

                string key = line[..colon].Trim();
                string value = line[(colon + 1)..].Trim();

                if (key.Equals("processor", StringComparison.OrdinalIgnoreCase))
                {
                    if (current is { Count: > 0 })
                    {
                        blocks.Add(current);
                    }

                    current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [key] = value
                    };
                    continue;
                }

                if (current is null)
                {
                    if (key.Equals("Hardware", StringComparison.OrdinalIgnoreCase) && value.Length > 0)
                    {
                        globalHardware = value;
                    }

                    continue;
                }

                if (key.Equals("Hardware", StringComparison.OrdinalIgnoreCase) && value.Length > 0)
                {
                    globalHardware = value;
                }

                current.TryAdd(key, value);
            }

            if (current is { Count: > 0 })
            {
                blocks.Add(current);
            }
        }

        Dictionary<string, string> lsCpu = ParseKeyValueColonLines(lscpuText);

        int logicalCores = blocks.Count;
        if (logicalCores == 0 && lsCpu.TryGetValue("CPU(s)", out string? lsCpusStr) &&
            int.TryParse(lsCpusStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedLsCpus))
        {
            logicalCores = parsedLsCpus;
        }

        if (logicalCores <= 0)
        {
            logicalCores = Environment.ProcessorCount;
        }

        string? x86Model = null;
        string? vendor = null;
        string? cacheSummary = null;
        var cpuMhzValues = new List<double>();
        var physicalCorePairs = new HashSet<(string Socket, string Core)>();
        var socketSet = new HashSet<string>(StringComparer.Ordinal);
        int? cpuCoresField = null;
        var armCoreEntries = new List<(int CpuId, string Vendor, string CoreName, int? MaxFreqMhz)>();

        foreach (Dictionary<string, string> block in blocks)
        {
            if (x86Model is null && block.TryGetValue("model name", out string? mn) && !string.IsNullOrWhiteSpace(mn))
            {
                x86Model = mn.Trim();
            }

            if (vendor is null && block.TryGetValue("vendor_id", out string? vid) && !string.IsNullOrWhiteSpace(vid))
            {
                vendor = NormalizeCpuVendor(vid);
            }

            if (cacheSummary is null && block.TryGetValue("cache size", out string? cs) && !string.IsNullOrWhiteSpace(cs))
            {
                cacheSummary = cs.Trim();
            }

            if (block.TryGetValue("cpu MHz", out string? mhzStr) &&
                double.TryParse(mhzStr, NumberStyles.Float, CultureInfo.InvariantCulture, out double mhz) &&
                mhz > 0)
            {
                cpuMhzValues.Add(mhz);
            }

            if (block.TryGetValue("physical id", out string? physId))
            {
                socketSet.Add(physId);
                if (block.TryGetValue("core id", out string? coreId))
                {
                    physicalCorePairs.Add((physId, coreId));
                }
            }

            if (cpuCoresField is null && block.TryGetValue("cpu cores", out string? ccStr) &&
                int.TryParse(ccStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int cc) &&
                cc > 0)
            {
                cpuCoresField = cc;
            }

            if (block.TryGetValue("CPU implementer", out string? implRaw) &&
                block.TryGetValue("CPU part", out string? partRaw))
            {
                string impl = NormalizeHexId(implRaw);
                string part = NormalizeHexId(partRaw);
                string armVendor = ArmVendors.TryGetValue(impl, out string? vn) ? vn : impl;
                string coreName = ArmCoreParts.TryGetValue((impl, part), out string? cn)
                    ? cn
                    : $"Core {part}";
                int cpuId = -1;
                if (block.TryGetValue("processor", out string? pidStr))
                {
                    int.TryParse(pidStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out cpuId);
                }

                int? maxFreq = cpuId >= 0 && maxFreqMhzByCpu is not null && maxFreqMhzByCpu.TryGetValue(cpuId, out int mf)
                    ? mf
                    : null;
                armCoreEntries.Add((cpuId, armVendor, coreName, maxFreq));
            }
        }

        if (vendor is null && lsCpu.TryGetValue("Vendor ID", out string? lsVendor))
        {
            vendor = NormalizeCpuVendor(lsVendor);
        }

        if (cacheSummary is null)
        {
            cacheSummary = BuildCacheSummaryFromLscpu(lsCpu);
        }

        int? sockets = socketSet.Count > 0 ? socketSet.Count : null;
        if (sockets is null && lsCpu.TryGetValue("Socket(s)", out string? lsSock) &&
            int.TryParse(lsSock, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedSock) && parsedSock > 0)
        {
            sockets = parsedSock;
        }

        int? physicalCores = physicalCorePairs.Count > 0
            ? physicalCorePairs.Count
            : (armCoreEntries.Count > 0
                ? armCoreEntries.Count
                : (cpuCoresField.HasValue ? cpuCoresField.Value * (sockets ?? 1) : null));

        if (physicalCores is null && lsCpu.TryGetValue("Core(s) per socket", out string? lsCores) &&
            int.TryParse(lsCores, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedCores) && parsedCores > 0)
        {
            physicalCores = parsedCores * (sockets ?? 1);
        }

        string modelName;
        string? clustersSummary = null;

        if (armCoreEntries.Count > 0)
        {
            if (vendor is null)
            {
                string[] distinctVendors = armCoreEntries
                    .Select(e => e.Vendor)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                vendor = string.Join(" / ", distinctVendors);
            }

            var coreGroups = armCoreEntries
                .GroupBy(e => (e.CoreName, FreqKey: e.MaxFreqMhz.HasValue ? (e.MaxFreqMhz.Value + 5) / 10 * 10 : (int?)null))
                .OrderByDescending(g => g.Key.FreqKey ?? 0)
                .ThenBy(g => g.Key.CoreName, StringComparer.Ordinal)
                .ToArray();

            string[] distinctCoreNames = armCoreEntries
                .Select(e => e.CoreName)
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            string armSummary = string.Join(" / ", distinctCoreNames);
            if (!string.IsNullOrWhiteSpace(globalHardware))
            {
                modelName = $"{globalHardware} ({armSummary})";
            }
            else
            {
                string prefix = string.IsNullOrWhiteSpace(vendor) ? string.Empty : vendor + " ";
                modelName = $"{prefix}{armSummary}".Trim();
            }

            if (coreGroups.Length > 1)
            {
                var parts = new List<string>(coreGroups.Length);
                foreach (var g in coreGroups)
                {
                    int? exactMax = g.Where(x => x.MaxFreqMhz.HasValue).Select(x => x.MaxFreqMhz).Max();
                    string freqPart = exactMax.HasValue ? $" @ {FormatFreqGhzShort(exactMax.Value)}" : string.Empty;
                    parts.Add($"{g.Count()} × {g.Key.CoreName}{freqPart}");
                }

                clustersSummary = string.Join(" + ", parts);
            }

            physicalCores ??= armCoreEntries.Count;
        }
        else if (!string.IsNullOrWhiteSpace(x86Model))
        {
            modelName = x86Model;
        }
        else if (lsCpu.TryGetValue("Model name", out string? lsModel) && !string.IsNullOrWhiteSpace(lsModel) &&
                 !lsModel.Equals("-", StringComparison.Ordinal))
        {
            modelName = lsModel.Trim();
        }
        else if (!string.IsNullOrWhiteSpace(globalHardware))
        {
            modelName = globalHardware;
        }
        else
        {
            modelName = "Неизвестный процессор";
        }

        int? curFreqMhz = null;
        if (curFreqMhzByCpu is { Count: > 0 })
        {
            curFreqMhz = (int)Math.Round(curFreqMhzByCpu.Values.Average());
        }
        else if (cpuMhzValues.Count > 0)
        {
            curFreqMhz = (int)Math.Round(cpuMhzValues.Average());
        }

        int? maxFreqMhz = null;
        if (maxFreqMhzByCpu is { Count: > 0 })
        {
            maxFreqMhz = maxFreqMhzByCpu.Values.Max();
        }
        else if (lsCpu.TryGetValue("CPU max MHz", out string? lsMaxMhz) &&
                 double.TryParse(lsMaxMhz, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedMax) &&
                 parsedMax > 0)
        {
            maxFreqMhz = (int)Math.Round(parsedMax);
        }

        return new ParsedCpuInfo(
            ModelName: modelName,
            Vendor: vendor,
            LogicalCores: logicalCores,
            PhysicalCores: physicalCores,
            Sockets: sockets,
            ClustersSummary: clustersSummary,
            CurrentFrequencyMhz: curFreqMhz,
            MaxFrequencyMhz: maxFreqMhz,
            CacheSummary: cacheSummary);
    }

    public static CpuTickSample? ParseProcStatAggregate(string? procStatText)
    {
        if (string.IsNullOrWhiteSpace(procStatText))
        {
            return null;
        }

        foreach (string rawLine in procStatText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (!rawLine.StartsWith("cpu ", StringComparison.Ordinal))
            {
                continue;
            }

            string[] tokens = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 5)
            {
                return null;
            }

            // cpu user nice system idle [iowait irq softirq steal guest guest_nice]
            int count = Math.Min(tokens.Length, 9);
            ulong total = 0;
            ulong idle = 0;

            for (int i = 1; i < count; i++)
            {
                if (!ulong.TryParse(tokens[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong v))
                {
                    return null;
                }

                total += v;
                if (i is 4 or 5)
                {
                    idle += v;
                }
            }

            return new CpuTickSample(total, idle);
        }

        return null;
    }

    public static double ComputeCpuUsagePercent(CpuTickSample prev, CpuTickSample curr)
    {
        if (curr.Total <= prev.Total)
        {
            return 0.0;
        }

        ulong deltaTotal = curr.Total - prev.Total;
        if (deltaTotal == 0)
        {
            return 0.0;
        }

        ulong deltaIdle = curr.Idle >= prev.Idle ? curr.Idle - prev.Idle : 0;
        if (deltaIdle >= deltaTotal)
        {
            return 0.0;
        }

        double busyPercent = (deltaTotal - deltaIdle) * 100.0 / deltaTotal;
        return Math.Clamp(Math.Round(busyPercent, 1), 0.0, 100.0);
    }

    public static ParsedLoadAvg ParseLoadAvg(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new ParsedLoadAvg(0, 0, 0);
        }

        string[] tokens = text.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 3)
        {
            return new ParsedLoadAvg(0, 0, 0);
        }

        double.TryParse(tokens[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double l1);
        double.TryParse(tokens[1], NumberStyles.Float, CultureInfo.InvariantCulture, out double l5);
        double.TryParse(tokens[2], NumberStyles.Float, CultureInfo.InvariantCulture, out double l15);
        return new ParsedLoadAvg(l1, l5, l15);
    }

    public static long ParseUptimeSeconds(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return 0;
        }

        string firstToken = text.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        if (double.TryParse(firstToken, NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds) && seconds >= 0)
        {
            return (long)Math.Floor(seconds);
        }

        return 0;
    }

    public static ParsedMemoryInfo ParseMemInfoAndSwaps(string? memInfoText, string? procSwapsText)
    {
        long memTotal = 0;
        long memFree = 0;
        long memAvailable = -1;
        long buffers = 0;
        long cached = 0;
        long sReclaimable = 0;
        long swapTotal = 0;
        long swapFree = 0;

        if (!string.IsNullOrWhiteSpace(memInfoText))
        {
            foreach (string rawLine in memInfoText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                int colon = rawLine.IndexOf(':');
                if (colon <= 0)
                {
                    continue;
                }

                string key = rawLine[..colon].Trim();
                string rest = rawLine[(colon + 1)..].Trim();
                string numPart = rest.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
                if (!long.TryParse(numPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out long kb) || kb < 0)
                {
                    continue;
                }

                long bytes = kb * 1024L;
                switch (key)
                {
                    case "MemTotal": memTotal = bytes; break;
                    case "MemFree": memFree = bytes; break;
                    case "MemAvailable": memAvailable = bytes; break;
                    case "Buffers": buffers = bytes; break;
                    case "Cached": cached = bytes; break;
                    case "SReclaimable": sReclaimable = bytes; break;
                    case "SwapTotal": swapTotal = bytes; break;
                    case "SwapFree": swapFree = bytes; break;
                }
            }
        }

        long buffersCached = buffers + cached + sReclaimable;
        if (memAvailable < 0)
        {
            memAvailable = Math.Min(memTotal, memFree + buffersCached);
        }

        memAvailable = Math.Clamp(memAvailable, 0L, memTotal);
        long ramUsed = Math.Max(0L, memTotal - memAvailable);
        double ramPct = memTotal > 0 ? Math.Clamp(Math.Round(ramUsed * 100.0 / memTotal, 1), 0.0, 100.0) : 0.0;

        swapFree = Math.Clamp(swapFree, 0L, swapTotal);
        long swapUsed = Math.Max(0L, swapTotal - swapFree);
        double swapPct = swapTotal > 0 ? Math.Clamp(Math.Round(swapUsed * 100.0 / swapTotal, 1), 0.0, 100.0) : 0.0;

        bool hasZram = false;
        long zramTotal = 0;
        bool hasFile = false;
        bool hasPartition = false;

        if (!string.IsNullOrWhiteSpace(procSwapsText))
        {
            string[] lines = procSwapsText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            for (int i = 1; i < lines.Length; i++)
            {
                string[] cols = lines[i].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 4)
                {
                    continue;
                }

                string filename = cols[0];
                string type = cols[1];
                long.TryParse(cols[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long sizeKb);
                long sizeBytes = Math.Max(0L, sizeKb) * 1024L;

                if (filename.StartsWith("/dev/zram", StringComparison.OrdinalIgnoreCase))
                {
                    hasZram = true;
                    zramTotal += sizeBytes;
                }
                else if (type.Equals("file", StringComparison.OrdinalIgnoreCase))
                {
                    hasFile = true;
                }
                else
                {
                    hasPartition = true;
                }
            }
        }

        var sourceLabels = new List<string>();
        if (hasZram) sourceLabels.Add("ZRAM");
        if (hasPartition) sourceLabels.Add(sourceLabels.Count == 0 ? "Раздел подкачки" : "раздел");
        if (hasFile) sourceLabels.Add(sourceLabels.Count == 0 ? "Файл подкачки" : "файл");

        string? swapSourcesSummary = swapTotal > 0 && sourceLabels.Count > 0
            ? string.Join(" + ", sourceLabels)
            : null;

        return new ParsedMemoryInfo(
            RamTotalBytes: memTotal,
            RamUsedBytes: ramUsed,
            RamAvailableBytes: memAvailable,
            RamBuffersCachedBytes: buffersCached,
            RamUsagePercent: ramPct,
            SwapTotalBytes: swapTotal,
            SwapUsedBytes: swapUsed,
            SwapFreeBytes: swapFree,
            SwapUsagePercent: swapPct,
            HasZram: hasZram,
            ZramTotalBytes: zramTotal,
            SwapSourcesSummary: swapSourcesSummary);
    }

    public static ParsedRootMount? ParseRootMount(string? procMountsText)
    {
        if (string.IsNullOrWhiteSpace(procMountsText))
        {
            return null;
        }

        ParsedRootMount? fallbackRootFs = null;
        ParsedRootMount? realRoot = null;

        foreach (string rawLine in procMountsText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] cols = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 4)
            {
                continue;
            }

            string mountPoint = UnescapeMountPath(cols[1]);
            if (!mountPoint.Equals("/", StringComparison.Ordinal))
            {
                continue;
            }

            string source = UnescapeMountPath(cols[0]);
            string fsType = cols[2];
            string[] options = cols[3].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            bool isReadOnly = options.Any(o => o.Equals("ro", StringComparison.Ordinal));

            var candidate = new ParsedRootMount(source, fsType, isReadOnly);
            if (fsType.Equals("rootfs", StringComparison.OrdinalIgnoreCase))
            {
                fallbackRootFs = candidate;
            }
            else
            {
                realRoot = candidate;
            }
        }

        return realRoot ?? fallbackRootFs;
    }

    public static ParsedDfRoot? ParseDfRoot(string? dfOutput)
    {
        if (string.IsNullOrWhiteSpace(dfOutput))
        {
            return null;
        }

        string[] lines = dfOutput.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        for (int i = lines.Length - 1; i >= 1; i--)
        {
            string[] cols = lines[i].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 7)
            {
                continue;
            }

            string mountPoint = cols[6];
            if (!mountPoint.Equals("/", StringComparison.Ordinal))
            {
                continue;
            }

            if (!long.TryParse(cols[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long total) ||
                !long.TryParse(cols[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out long used) ||
                !long.TryParse(cols[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out long avail))
            {
                continue;
            }

            double pct = ComputeFilesystemUsagePercent(used, avail);
            return new ParsedDfRoot(cols[0], cols[1], total, used, avail, pct);
        }

        return null;
    }

    public static double ComputeFilesystemUsagePercent(long usedBytes, long availableBytes)
    {
        long denom = usedBytes + availableBytes;
        if (denom <= 0)
        {
            return 0.0;
        }

        return Math.Clamp(Math.Round(usedBytes * 100.0 / denom, 1), 0.0, 100.0);
    }

    public static IReadOnlyList<ThermalSensorDto> NormalizeAndDeduplicateThermalSensors(IReadOnlyList<RawThermalSensor> rawSensors)
    {
        if (rawSensors.Count == 0)
        {
            return Array.Empty<ThermalSensorDto>();
        }

        var normalized = new List<(ThermalSensorDto Dto, string SourceKind, string CanonicalKey)>();

        foreach (RawThermalSensor raw in rawSensors)
        {
            double tempC = raw.RawValue / 1000.0;
            if (tempC <= -40.0 || tempC >= 150.0)
            {
                continue;
            }

            tempC = Math.Round(tempC, 1);
            double? highC = NormalizeThresholdCelsius(raw.HighRawValue);
            double? critC = NormalizeThresholdCelsius(raw.CriticalRawValue);

            (string displayLabel, string canonicalKey, bool isPrimary) = ClassifyThermalSensor(raw.RawName, raw.Label);

            normalized.Add((
                new ThermalSensorDto(
                    Id: raw.Id,
                    Label: displayLabel,
                    TemperatureCelsius: tempC,
                    HighThresholdCelsius: highC,
                    CriticalThresholdCelsius: critC,
                    IsPrimaryCpu: isPrimary),
                raw.SourceKind,
                canonicalKey));
        }

        // Deduplicate mirror sensors between thermal_zone and hwmon (prefer hwmon when label/temp match closely).
        var kept = new List<(ThermalSensorDto Dto, string SourceKind, string CanonicalKey)>();
        foreach (var item in normalized.OrderByDescending(x => x.SourceKind == "hwmon").ThenByDescending(x => x.Dto.IsPrimaryCpu))
        {
            bool isDuplicate = kept.Any(existing =>
                string.Equals(existing.CanonicalKey, item.CanonicalKey, StringComparison.OrdinalIgnoreCase) &&
                existing.SourceKind != item.SourceKind &&
                Math.Abs(existing.Dto.TemperatureCelsius - item.Dto.TemperatureCelsius) <= 0.5);

            if (!isDuplicate)
            {
                kept.Add(item);
            }
        }

        // Guarantee at most one primary sensor flag only when clearly a CPU/SoC sensor, and sort primary first.
        return kept
            .Select(x => x.Dto)
            .OrderByDescending(x => x.IsPrimaryCpu)
            .ThenBy(x => x.Label, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.Id, StringComparer.Ordinal)
            .ToArray();
    }

    public static GraphicsAdapterDto FormatGpuAdapter(
        string? pciVendorHex,
        string? kernelDriver,
        string? lspciDescription,
        IReadOnlyList<string>? dtCompatible,
        string? busOrNode)
    {
        string? driver = string.IsNullOrWhiteSpace(kernelDriver) ? null : kernelDriver.Trim();
        string? vendor = null;
        if (!string.IsNullOrWhiteSpace(pciVendorHex))
        {
            string normHex = NormalizeHexId(pciVendorHex);
            if (PciVendors.TryGetValue(normHex, out string? pv))
            {
                vendor = pv;
            }
        }

        bool isVirtual = driver is not null && driver.ToLowerInvariant() is
            "virtio_gpu" or "virtio-pci" or "vmwgfx" or "qxl" or "bochs-drm" or "bochs" or
            "hyperv_drm" or "vboxvideo" or "simpledrm" or "efifb";

        if (!isVirtual && vendor is not null && vendor is "VirtIO" or "VMware" or "QEMU" or "Red Hat" or "Microsoft" or "VirtualBox")
        {
            isVirtual = true;
        }

        string name;
        if (!string.IsNullOrWhiteSpace(lspciDescription))
        {
            name = lspciDescription.Trim();
        }
        else if (driver is not null && DrmDriverNames.TryGetValue(driver, out string? mappedDriver))
        {
            name = mappedDriver;
        }
        else if (dtCompatible is { Count: > 0 })
        {
            string? mali = dtCompatible.FirstOrDefault(c => c.Contains("mali", StringComparison.OrdinalIgnoreCase));
            name = mali is not null ? $"ARM Mali ({mali})" : dtCompatible[0];
        }
        else if (!string.IsNullOrWhiteSpace(vendor))
        {
            name = $"{vendor} Graphics";
        }
        else
        {
            name = "Графический адаптер";
        }

        if (vendor is null)
        {
            if (name.Contains("ARM Mali", StringComparison.OrdinalIgnoreCase)) vendor = "ARM";
            else if (name.Contains("Intel", StringComparison.OrdinalIgnoreCase)) vendor = "Intel";
            else if (name.Contains("AMD", StringComparison.OrdinalIgnoreCase)) vendor = "AMD";
            else if (name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase)) vendor = "NVIDIA";
            else if (name.Contains("Broadcom", StringComparison.OrdinalIgnoreCase)) vendor = "Broadcom";
            else if (name.Contains("Amlogic", StringComparison.OrdinalIgnoreCase)) vendor = "Amlogic";
            else if (name.Contains("Rockchip", StringComparison.OrdinalIgnoreCase)) vendor = "Rockchip";
            else if (name.Contains("Allwinner", StringComparison.OrdinalIgnoreCase)) vendor = "Allwinner";
        }

        return new GraphicsAdapterDto(
            Name: name,
            Vendor: vendor,
            KernelDriver: driver,
            BusOrNode: string.IsNullOrWhiteSpace(busOrNode) ? null : busOrNode.Trim(),
            IsVirtual: isVirtual);
    }

    public static IReadOnlyDictionary<string, string> ParseLspciGpuMap(string? lspciOutput)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(lspciOutput))
        {
            return map;
        }

        foreach (string rawLine in lspciOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int firstSpace = rawLine.IndexOf(' ');
            if (firstSpace <= 0)
            {
                continue;
            }

            string slot = rawLine[..firstSpace].Trim();
            string rest = rawLine[(firstSpace + 1)..].Trim();
            int colon = rest.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string cls = rest[..colon].Trim();
            if (!cls.Contains("VGA", StringComparison.OrdinalIgnoreCase) &&
                !cls.Contains("3D controller", StringComparison.OrdinalIgnoreCase) &&
                !cls.Contains("Display controller", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string desc = rest[(colon + 1)..].Trim();
            if (desc.Length > 0)
            {
                map[slot] = desc;
            }
        }

        return map;
    }

    private static (string DisplayLabel, string CanonicalKey, bool IsPrimary) ClassifyThermalSensor(string rawName, string? label)
    {
        string effectiveRaw = !string.IsNullOrWhiteSpace(label) ? label.Trim() : rawName.Trim();
        string lower = effectiveRaw.ToLowerInvariant();
        string rawNameLower = rawName.Trim().ToLowerInvariant();

        if (lower.Contains("cpu-thermal", StringComparison.Ordinal) ||
            lower.Contains("cpu_thermal", StringComparison.Ordinal) ||
            rawNameLower.Contains("cpu-thermal", StringComparison.Ordinal) ||
            rawNameLower.Contains("cpu_thermal", StringComparison.Ordinal) ||
            rawNameLower == "coretemp" && (lower.Contains("package", StringComparison.Ordinal) || lower == "coretemp") ||
            rawNameLower == "k10temp" && (lower.Contains("tctl", StringComparison.Ordinal) || lower.Contains("tdie", StringComparison.Ordinal) || lower == "k10temp") ||
            lower.Contains("x86_pkg_temp", StringComparison.Ordinal))
        {
            string lbl = lower.Contains("package", StringComparison.Ordinal) ? "CPU (Package)" : "CPU";
            return (lbl, "cpu", true);
        }

        if (lower.Contains("soc-thermal", StringComparison.Ordinal) ||
            lower.Contains("soc_thermal", StringComparison.Ordinal) ||
            rawNameLower.Contains("soc-thermal", StringComparison.Ordinal) ||
            rawNameLower.Contains("soc_thermal", StringComparison.Ordinal))
        {
            return ("SoC", "soc", true);
        }

        if (lower.Contains("gpu", StringComparison.Ordinal) || rawNameLower.Contains("gpu", StringComparison.Ordinal))
        {
            return ("GPU", "gpu", false);
        }

        if (lower.Contains("ddr", StringComparison.Ordinal) || lower.Contains("mem", StringComparison.Ordinal))
        {
            return ("Память (DDR)", "ddr", false);
        }

        if (lower.Contains("npu", StringComparison.Ordinal))
        {
            return ("NPU", "npu", false);
        }

        if (lower.Contains("nvme", StringComparison.Ordinal) || rawNameLower.Contains("nvme", StringComparison.Ordinal))
        {
            return ("NVMe", effectiveRaw, false);
        }

        if (lower.Contains("acpitz", StringComparison.Ordinal))
        {
            return ("ACPI", "acpitz", false);
        }

        if (lower.Contains("core ", StringComparison.Ordinal))
        {
            return (effectiveRaw, effectiveRaw, false);
        }

        return (effectiveRaw, lower, false);
    }

    private static double? NormalizeThresholdCelsius(long? raw)
    {
        if (!raw.HasValue)
        {
            return null;
        }

        double c = raw.Value / 1000.0;
        if (c <= 0 || c >= 150.0)
        {
            return null;
        }

        return Math.Round(c, 0);
    }

    private static string UnquoteOsReleaseValue(string value)
    {
        if (value.Length >= 2 &&
            ((value[0] == '"' && value[^1] == '"') || (value[0] == '\'' && value[^1] == '\'')))
        {
            string inner = value[1..^1];
            if (value[0] == '"')
            {
                var sb = new StringBuilder(inner.Length);
                for (int i = 0; i < inner.Length; i++)
                {
                    if (inner[i] == '\\' && i + 1 < inner.Length)
                    {
                        sb.Append(inner[++i]);
                    }
                    else
                    {
                        sb.Append(inner[i]);
                    }
                }

                return sb.ToString();
            }

            return inner;
        }

        return value;
    }

    private static string UnescapeMountPath(string path) =>
        path.Replace("\\040", " ", StringComparison.Ordinal)
            .Replace("\\011", "\t", StringComparison.Ordinal)
            .Replace("\\012", "\n", StringComparison.Ordinal)
            .Replace("\\134", "\\", StringComparison.Ordinal);

    private static string NormalizeCpuVendor(string rawVendor) => rawVendor.Trim() switch
    {
        "GenuineIntel" => "Intel",
        "AuthenticAMD" => "AMD",
        "CentaurHauls" => "VIA",
        "HygonGenuine" => "Hygon",
        _ => rawVendor.Trim()
    };

    private static string NormalizeHexId(string raw)
    {
        string trimmed = raw.Trim().ToLowerInvariant();
        if (!trimmed.StartsWith("0x", StringComparison.Ordinal))
        {
            return "0x" + trimmed;
        }

        return trimmed;
    }

    private static string FormatFreqGhzShort(int mhz) =>
        $"{(mhz / 1000.0).ToString("0.00", CultureInfo.InvariantCulture)} ГГц";

    private static Dictionary<string, string> ParseKeyValueColonLines(string? text)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(text))
        {
            return map;
        }

        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = rawLine.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string key = rawLine[..colon].Trim();
            string val = rawLine[(colon + 1)..].Trim();
            if (key.Length > 0 && val.Length > 0)
            {
                map.TryAdd(key, val);
            }
        }

        return map;
    }

    private static string? BuildCacheSummaryFromLscpu(Dictionary<string, string> lsCpu)
    {
        var parts = new List<string>();
        if (lsCpu.TryGetValue("L3 cache", out string? l3) && l3 != "0") parts.Add($"L3 {l3}");
        if (lsCpu.TryGetValue("L2 cache", out string? l2) && l2 != "0") parts.Add($"L2 {l2}");
        return parts.Count > 0 ? string.Join(", ", parts) : null;
    }
}
