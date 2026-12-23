using System.Globalization;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Network;
using UTools.Modules.Network.Internal;
using UTools.Modules.SystemInfo.Internal;

namespace UTools.Modules.SystemInfo;

/// <summary>
/// Read-only Linux implementation of <see cref="ISystemInfoService"/> reading /proc, /sys, and standard unprivileged commands.
/// </summary>
public sealed partial class LinuxSystemInfoService : ISystemInfoService
{
    private static readonly TimeSpan StaticCacheTtl = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan NetworkCacheTtl = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan CpuSampleMaxAge = TimeSpan.FromSeconds(15);

    private readonly ILinuxCommandRunner _commandRunner;

    private readonly Lock _stateLock = new();
    private StaticSystemCache? _staticCache;
    private NetworkCache? _networkCache;
    private CpuTickSample? _lastCpuSample;
    private DateTimeOffset _lastCpuSampleUtc;

    [GeneratedRegex(@"\Acard[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex DrmCardRegex();

    [GeneratedRegex(@"\ArenderD[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex DrmRenderRegex();

    [GeneratedRegex(@"\Acpu[0-9]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex CpuDirRegex();

    public LinuxSystemInfoService(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(fileAccessor);

        _commandRunner = commandRunner;
    }

    public async Task<ModuleResult<SystemInfoSnapshotDto>> GetSnapshotAsync(
        UserExecutionSession session,
        bool forceStaticRefresh = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!OperatingSystem.IsLinux())
        {
            return ModuleResult<SystemInfoSnapshotDto>.Ok(BuildNonLinuxFallbackSnapshot());
        }

        try
        {
            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

            StaticSystemCache staticData = await GetOrRefreshStaticCacheAsync(session, nowUtc, forceStaticRefresh, ct)
                .ConfigureAwait(false);
            NetworkOverviewDto network = await GetOrRefreshNetworkCacheAsync(session, nowUtc, forceStaticRefresh, ct)
                .ConfigureAwait(false);

            double cpuUsagePercent = await SampleCpuUsageAsync(ct).ConfigureAwait(false);
            ParsedLoadAvg loadAvg = SystemInfoParsers.ParseLoadAvg(TryReadFileText("/proc/loadavg"));
            long uptimeSeconds = SystemInfoParsers.ParseUptimeSeconds(TryReadFileText("/proc/uptime"));
            DateTimeOffset bootTimeUtc = nowUtc.AddSeconds(-uptimeSeconds);

            string hostname = ReadHostname();
            string? fqdn = ReadFqdn(hostname);
            bool rebootRequired = File.Exists("/run/reboot-required");

            IReadOnlyDictionary<int, int> curFreqByCpu = ReadCpuFrequenciesMhz("scaling_cur_freq", "cpuinfo_cur_freq");
            int? curFreqMhz = curFreqByCpu.Count > 0
                ? (int)Math.Round(curFreqByCpu.Values.Average())
                : staticData.CpuInfo.CurrentFrequencyMhz;

            IReadOnlyList<ThermalSensorDto> thermalSensors = ReadThermalSensors();

            ParsedMemoryInfo mem = SystemInfoParsers.ParseMemInfoAndSwaps(
                TryReadFileText("/proc/meminfo"),
                TryReadFileText("/proc/swaps"));

            RootFilesystemDto rootFs = await ReadRootFilesystemAsync(session, ct).ConfigureAwait(false);

            var identity = new SystemIdentityDto(
                Hostname: hostname,
                Fqdn: fqdn,
                DeviceModel: staticData.DeviceModel,
                BoardAndFirmware: staticData.BoardAndFirmware,
                VirtualizationEnvironment: staticData.VirtualizationEnvironment,
                OsPrettyName: staticData.OsPrettyName,
                KernelRelease: staticData.KernelRelease,
                Architecture: staticData.Architecture,
                AddressBits: staticData.AddressBits,
                BootMode: staticData.BootMode,
                UptimeSeconds: uptimeSeconds,
                BootTimeUtc: bootTimeUtc,
                RebootRequired: rebootRequired,
                UToolsVersion: staticData.UToolsVersion);

            var cpu = new CpuOverviewDto(
                ModelName: staticData.CpuInfo.ModelName,
                Vendor: staticData.CpuInfo.Vendor,
                LogicalCores: staticData.CpuInfo.LogicalCores,
                PhysicalCores: staticData.CpuInfo.PhysicalCores,
                Sockets: staticData.CpuInfo.Sockets,
                ClustersSummary: staticData.CpuInfo.ClustersSummary,
                CurrentFrequencyMhz: curFreqMhz,
                MaxFrequencyMhz: staticData.CpuInfo.MaxFrequencyMhz,
                CacheSummary: staticData.CpuInfo.CacheSummary,
                UsagePercent: cpuUsagePercent,
                LoadAverage1m: loadAvg.Load1m,
                LoadAverage5m: loadAvg.Load5m,
                LoadAverage15m: loadAvg.Load15m);

            var memory = new MemoryOverviewDto(
                RamTotalBytes: mem.RamTotalBytes,
                RamUsedBytes: mem.RamUsedBytes,
                RamAvailableBytes: mem.RamAvailableBytes,
                RamBuffersCachedBytes: mem.RamBuffersCachedBytes,
                RamUsagePercent: mem.RamUsagePercent,
                SwapTotalBytes: mem.SwapTotalBytes,
                SwapUsedBytes: mem.SwapUsedBytes,
                SwapFreeBytes: mem.SwapFreeBytes,
                SwapUsagePercent: mem.SwapUsagePercent,
                HasZram: mem.HasZram,
                ZramTotalBytes: mem.ZramTotalBytes,
                SwapSourcesSummary: mem.SwapSourcesSummary);

            return ModuleResult<SystemInfoSnapshotDto>.Ok(new SystemInfoSnapshotDto(
                CapturedAtUtc: nowUtc,
                System: identity,
                Cpu: cpu,
                ThermalSensors: thermalSensors,
                Memory: memory,
                RootFilesystem: rootFs,
                Graphics: staticData.Graphics,
                Network: network));
        }
        catch (OperationCanceledException)
        {
            return ModuleResult<SystemInfoSnapshotDto>.Fail(ModuleErrorCode.Cancelled, "Чтение информации о системе отменено.");
        }
        catch (Exception ex)
        {
            return ModuleResult<SystemInfoSnapshotDto>.Fail(ModuleErrorCode.CommandFailed, $"Не удалось собрать информацию о системе: {ex.Message}");
        }
    }

    // ==================== Static Hardware & OS Cache ====================

    private async Task<StaticSystemCache> GetOrRefreshStaticCacheAsync(
        UserExecutionSession session,
        DateTimeOffset nowUtc,
        bool forceRefresh,
        CancellationToken ct)
    {
        if (!forceRefresh)
        {
            lock (_stateLock)
            {
                if (_staticCache is not null && nowUtc - _staticCache.CapturedAtUtc < StaticCacheTtl)
                {
                    return _staticCache;
                }
            }
        }

        string osPrettyName = SystemInfoParsers.ParseOsRelease(
            TryReadFileText("/etc/os-release") ?? TryReadFileText("/usr/lib/os-release"));

        string kernelRelease = TryReadFileText("/proc/sys/kernel/osrelease")?.Trim()
                               ?? RuntimeInformation.OSDescription;
        string architecture = RuntimeInformation.OSArchitecture switch
        {
            Architecture.Arm64 => "aarch64",
            Architecture.Arm => "armv7l",
            Architecture.X64 => "x86_64",
            Architecture.X86 => "i686",
            Architecture.RiscV64 => "riscv64",
            _ => RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()
        };
        int addressBits = Environment.Is64BitOperatingSystem ? 64 : 32;

        string bootMode = Directory.Exists("/sys/firmware/efi")
            ? "UEFI"
            : (Directory.Exists("/proc/device-tree") ? "DeviceTree" : "Legacy BIOS");

        string? dtModel = SystemInfoParsers.CleanDeviceTreeString(TryReadFileText("/proc/device-tree/model"));
        IReadOnlyList<string> dtCompatible = SystemInfoParsers.ParseDeviceTreeStringList(TryReadFileText("/proc/device-tree/compatible"));

        string? sysVendor = SystemInfoParsers.CleanDmiValue(TryReadFileText("/sys/class/dmi/id/sys_vendor"));
        string? productName = SystemInfoParsers.CleanDmiValue(TryReadFileText("/sys/class/dmi/id/product_name"));
        string? boardVendor = SystemInfoParsers.CleanDmiValue(TryReadFileText("/sys/class/dmi/id/board_vendor"));
        string? boardName = SystemInfoParsers.CleanDmiValue(TryReadFileText("/sys/class/dmi/id/board_name"));
        string? biosVersion = SystemInfoParsers.CleanDmiValue(TryReadFileText("/sys/class/dmi/id/bios_version"));
        string? biosDate = SystemInfoParsers.CleanDmiValue(TryReadFileText("/sys/class/dmi/id/bios_date"));

        string? deviceModel = dtModel ?? SystemInfoParsers.CombineVendorAndModel(sysVendor, productName);
        string? boardAndFirmware = SystemInfoParsers.BuildBoardAndFirmware(
            deviceModel,
            boardVendor,
            boardName,
            biosVersion,
            biosDate,
            dtCompatible);

        string? virtRaw = null;
        CommandResult virtRes = await RunCurrentAsync("systemd-detect-virt", [], session, ct).ConfigureAwait(false);
        if (virtRes.FailureKind != CommandFailureKind.CommandNotFound)
        {
            virtRaw = virtRes.StdOut;
        }

        string? virtualizationEnv = SystemInfoParsers.MapVirtualizationLabel(virtRaw);

        string? cpuInfoText = TryReadFileText("/proc/cpuinfo");
        string? lscpuText = null;
        CommandResult lscpuRes = await RunCurrentAsync("lscpu", [], session, ct).ConfigureAwait(false);
        if (lscpuRes.IsSuccess)
        {
            lscpuText = lscpuRes.StdOut;
        }

        IReadOnlyDictionary<int, int> maxFreqs = ReadCpuFrequenciesMhz("cpuinfo_max_freq", "scaling_max_freq");
        IReadOnlyDictionary<int, int> curFreqs = ReadCpuFrequenciesMhz("scaling_cur_freq", "cpuinfo_cur_freq");
        ParsedCpuInfo cpuInfo = SystemInfoParsers.ParseCpuInfo(cpuInfoText, lscpuText, maxFreqs, curFreqs);

        IReadOnlyList<GraphicsAdapterDto> graphics = await ReadGraphicsAdaptersAsync(session, ct).ConfigureAwait(false);

        var cache = new StaticSystemCache(
            CapturedAtUtc: nowUtc,
            DeviceModel: deviceModel,
            BoardAndFirmware: boardAndFirmware,
            VirtualizationEnvironment: virtualizationEnv,
            OsPrettyName: osPrettyName,
            KernelRelease: kernelRelease,
            Architecture: architecture,
            AddressBits: addressBits,
            BootMode: bootMode,
            UToolsVersion: ReadUToolsVersion(),
            CpuInfo: cpuInfo,
            Graphics: graphics);

        lock (_stateLock)
        {
            _staticCache = cache;
        }

        return cache;
    }

    // ==================== Network Cache ====================

    private async Task<NetworkOverviewDto> GetOrRefreshNetworkCacheAsync(
        UserExecutionSession session,
        DateTimeOffset nowUtc,
        bool forceRefresh,
        CancellationToken ct)
    {
        if (!forceRefresh)
        {
            lock (_stateLock)
            {
                if (_networkCache is not null && nowUtc - _networkCache.CapturedAtUtc < NetworkCacheTtl)
                {
                    return _networkCache.Overview;
                }
            }
        }

        Task<CommandResult> linkTask = RunCurrentAsync("ip", ["-j", "-d", "link"], session, ct);
        Task<CommandResult> addrTask = RunCurrentAsync("ip", ["-j", "addr"], session, ct);
        Task<CommandResult> route4Task = RunCurrentAsync("ip", ["-j", "route"], session, ct);
        Task<CommandResult> route6Task = RunCurrentAsync("ip", ["-6", "-j", "route"], session, ct);

        await Task.WhenAll(linkTask, addrTask, route4Task, route6Task).ConfigureAwait(false);

        IReadOnlyList<ParsedIpLink> links = linkTask.Result.IsSuccess
            ? IpRouteJsonParser.ParseLinks(linkTask.Result.StdOut)
            : Array.Empty<ParsedIpLink>();

        IReadOnlyDictionary<string, IReadOnlyList<NetworkAddressInfo>> addrMap = addrTask.Result.IsSuccess
            ? IpRouteJsonParser.ParseAddresses(addrTask.Result.StdOut)
            : new Dictionary<string, IReadOnlyList<NetworkAddressInfo>>(StringComparer.Ordinal);

        IReadOnlyList<ParsedIpRoute> routes4 = route4Task.Result.IsSuccess
            ? IpRouteJsonParser.ParseRoutes(route4Task.Result.StdOut, isIpv6: false)
            : Array.Empty<ParsedIpRoute>();

        IReadOnlyList<ParsedIpRoute> routes6 = route6Task.Result.IsSuccess
            ? IpRouteJsonParser.ParseRoutes(route6Task.Result.StdOut, isIpv6: true)
            : Array.Empty<ParsedIpRoute>();

        ParsedIpRoute? defaultRoute4 = routes4
            .Where(r => r.IsDefault)
            .OrderBy(r => r.Metric ?? int.MaxValue)
            .FirstOrDefault();

        ParsedIpRoute? defaultRoute6 = routes6
            .Where(r => r.IsDefault)
            .OrderBy(r => r.Metric ?? int.MaxValue)
            .FirstOrDefault();

        var defaultIfaces = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(defaultRoute4?.InterfaceName))
        {
            defaultIfaces.Add(defaultRoute4.InterfaceName);
        }

        if (!string.IsNullOrWhiteSpace(defaultRoute6?.InterfaceName))
        {
            defaultIfaces.Add(defaultRoute6.InterfaceName);
        }

        var activeInterfaces = new List<NetworkInterfaceSummaryDto>();
        foreach (ParsedIpLink link in links)
        {
            if (link.Kind == NetworkInterfaceKind.Loopback)
            {
                continue;
            }

            addrMap.TryGetValue(link.Name, out IReadOnlyList<NetworkAddressInfo>? addresses);
            string[] ipv4 = (addresses ?? Array.Empty<NetworkAddressInfo>())
                .Where(a => string.Equals(a.Family, "inet", StringComparison.OrdinalIgnoreCase))
                .Select(a => a.Cidr)
                .ToArray();

            string[] ipv6 = (addresses ?? Array.Empty<NetworkAddressInfo>())
                .Where(a => string.Equals(a.Family, "inet6", StringComparison.OrdinalIgnoreCase) &&
                            !a.Address.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase))
                .Select(a => a.Cidr)
                .ToArray();

            bool isDefault = defaultIfaces.Contains(link.Name);
            if (link.State != OperationalState.Up && ipv4.Length == 0 && ipv6.Length == 0 && !isDefault)
            {
                continue;
            }

            int? speedMbps = ReadLinkSpeedMbps(link.Name);
            activeInterfaces.Add(new NetworkInterfaceSummaryDto(
                Name: link.Name,
                Kind: link.Kind,
                State: link.State,
                HasCarrier: link.HasCarrier,
                SpeedMbps: speedMbps,
                MacAddress: link.MacAddress,
                Ipv4Addresses: ipv4,
                Ipv6Addresses: ipv6,
                IsDefaultRoute: isDefault));
        }

        activeInterfaces = activeInterfaces
            .OrderByDescending(i => i.IsDefaultRoute)
            .ThenByDescending(i => i.State == OperationalState.Up)
            .ThenBy(i => i.Name, StringComparer.Ordinal)
            .ToList();

        IReadOnlyList<string> dnsServers = await ReadDnsServersAsync(session, ct).ConfigureAwait(false);

        var overview = new NetworkOverviewDto(
            DefaultGatewayIpv4: defaultRoute4?.Gateway,
            DefaultGatewayInterfaceIpv4: defaultRoute4?.InterfaceName,
            DefaultGatewayIpv6: defaultRoute6?.Gateway,
            DnsServers: dnsServers,
            ActiveInterfaces: activeInterfaces);

        lock (_stateLock)
        {
            _networkCache = new NetworkCache(nowUtc, overview);
        }

        return overview;
    }

    private async Task<IReadOnlyList<string>> ReadDnsServersAsync(UserExecutionSession session, CancellationToken ct)
    {
        ParsedDnsState resolvConf = NetworkSystemParsers.ParseResolvConf(TryReadFileText("/etc/resolv.conf"));
        bool onlyLocalStub = resolvConf.DnsServers.Count > 0 &&
                             resolvConf.DnsServers.All(s => s is "127.0.0.53" or "::1" or "127.0.0.1");

        if (resolvConf.DnsServers.Count > 0 && !onlyLocalStub)
        {
            return resolvConf.DnsServers;
        }

        // systemd-resolved keeps real upstream nameservers in a world-readable file without needing any subprocess.
        ParsedDnsState systemdResolv = NetworkSystemParsers.ParseResolvConf(TryReadFileText("/run/systemd/resolve/resolv.conf"));
        if (systemdResolv.DnsServers.Count > 0)
        {
            return systemdResolv.DnsServers;
        }

        CommandResult resolvectlRes = await RunCurrentAsync("resolvectl", ["status"], session, ct).ConfigureAwait(false);
        if (resolvectlRes.IsSuccess)
        {
            ParsedDnsState parsed = NetworkSystemParsers.ParseResolvectlStatus(resolvectlRes.StdOut);
            if (parsed.DnsServers.Count > 0)
            {
                return parsed.DnsServers;
            }
        }

        return resolvConf.DnsServers;
    }

    // ==================== Live Metrics ====================

    private async Task<double> SampleCpuUsageAsync(CancellationToken ct)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        CpuTickSample? prev;
        DateTimeOffset prevUtc;

        lock (_stateLock)
        {
            prev = _lastCpuSample;
            prevUtc = _lastCpuSampleUtc;
        }

        CpuTickSample? curr = SystemInfoParsers.ParseProcStatAggregate(TryReadFileText("/proc/stat"));
        if (!curr.HasValue)
        {
            return 0.0;
        }

        if (!prev.HasValue || nowUtc - prevUtc > CpuSampleMaxAge || curr.Value.Total <= prev.Value.Total)
        {
            CpuTickSample first = curr.Value;
            await Task.Delay(120, ct).ConfigureAwait(false);
            CpuTickSample? second = SystemInfoParsers.ParseProcStatAggregate(TryReadFileText("/proc/stat"));
            nowUtc = DateTimeOffset.UtcNow;

            if (second.HasValue)
            {
                lock (_stateLock)
                {
                    _lastCpuSample = second.Value;
                    _lastCpuSampleUtc = nowUtc;
                }

                return SystemInfoParsers.ComputeCpuUsagePercent(first, second.Value);
            }

            lock (_stateLock)
            {
                _lastCpuSample = first;
                _lastCpuSampleUtc = nowUtc;
            }

            return 0.0;
        }

        lock (_stateLock)
        {
            _lastCpuSample = curr.Value;
            _lastCpuSampleUtc = nowUtc;
        }

        return SystemInfoParsers.ComputeCpuUsagePercent(prev.Value, curr.Value);
    }

    private static IReadOnlyDictionary<int, int> ReadCpuFrequenciesMhz(string primaryFile, string fallbackFile)
    {
        var result = new Dictionary<int, int>();
        const string basePath = "/sys/devices/system/cpu";
        if (!Directory.Exists(basePath))
        {
            return result;
        }

        try
        {
            foreach (string dir in Directory.EnumerateDirectories(basePath))
            {
                string name = Path.GetFileName(dir);
                if (!CpuDirRegex().IsMatch(name))
                {
                    continue;
                }

                if (!int.TryParse(name.AsSpan(3), NumberStyles.Integer, CultureInfo.InvariantCulture, out int cpuId))
                {
                    continue;
                }

                string? raw = TryReadFileText(Path.Combine(dir, "cpufreq", primaryFile)) ??
                              TryReadFileText(Path.Combine(dir, "cpufreq", fallbackFile));
                if (raw is not null &&
                    long.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long khz) &&
                    khz > 0)
                {
                    result[cpuId] = (int)Math.Round(khz / 1000.0);
                }
            }
        }
        catch
        {
            // Ignore sysfs enumeration failures.
        }

        return result;
    }

    private static IReadOnlyList<ThermalSensorDto> ReadThermalSensors()
    {
        var raw = new List<RawThermalSensor>();

        // 1. /sys/class/thermal/thermal_zone*
        const string thermalRoot = "/sys/class/thermal";
        if (Directory.Exists(thermalRoot))
        {
            try
            {
                foreach (string zoneDir in Directory.EnumerateDirectories(thermalRoot, "thermal_zone*"))
                {
                    string id = Path.GetFileName(zoneDir);
                    string? tempStr = TryReadFileText(Path.Combine(zoneDir, "temp"));
                    if (tempStr is null ||
                        !long.TryParse(tempStr.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long tempVal))
                    {
                        continue;
                    }

                    string rawName = TryReadFileText(Path.Combine(zoneDir, "type"))?.Trim() ?? id;
                    long? crit = ReadTripPointTemp(zoneDir, "critical");
                    long? high = ReadTripPointTemp(zoneDir, "hot") ?? ReadTripPointTemp(zoneDir, "passive");

                    raw.Add(new RawThermalSensor(id, "thermal_zone", rawName, null, tempVal, high, crit));
                }
            }
            catch
            {
                // Ignore sysfs errors.
            }
        }

        // 2. /sys/class/hwmon/hwmon*
        const string hwmonRoot = "/sys/class/hwmon";
        if (Directory.Exists(hwmonRoot))
        {
            try
            {
                foreach (string hwDir in Directory.EnumerateDirectories(hwmonRoot, "hwmon*"))
                {
                    string hwId = Path.GetFileName(hwDir);
                    string hwName = TryReadFileText(Path.Combine(hwDir, "name"))?.Trim() ?? hwId;

                    foreach (string inputFile in Directory.EnumerateFiles(hwDir, "temp*_input"))
                    {
                        string fileName = Path.GetFileName(inputFile);
                        string prefix = fileName[..^"_input".Length];
                        string? tempStr = TryReadFileText(inputFile);
                        if (tempStr is null ||
                            !long.TryParse(tempStr.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long tempVal))
                        {
                            continue;
                        }

                        string? label = TryReadFileText(Path.Combine(hwDir, $"{prefix}_label"))?.Trim();
                        long? high = TryReadLong(Path.Combine(hwDir, $"{prefix}_max"));
                        long? crit = TryReadLong(Path.Combine(hwDir, $"{prefix}_crit"));

                        raw.Add(new RawThermalSensor($"{hwId}:{prefix}", "hwmon", hwName, label, tempVal, high, crit));
                    }
                }
            }
            catch
            {
                // Ignore sysfs errors.
            }
        }

        return SystemInfoParsers.NormalizeAndDeduplicateThermalSensors(raw);
    }

    private static long? ReadTripPointTemp(string zoneDir, string desiredType)
    {
        for (int i = 0; i < 8; i++)
        {
            string typePath = Path.Combine(zoneDir, $"trip_point_{i}_type");
            string? tripType = TryReadFileText(typePath)?.Trim();
            if (tripType is null)
            {
                break;
            }

            if (string.Equals(tripType, desiredType, StringComparison.OrdinalIgnoreCase))
            {
                return TryReadLong(Path.Combine(zoneDir, $"trip_point_{i}_temp"));
            }
        }

        return null;
    }

    private async Task<RootFilesystemDto> ReadRootFilesystemAsync(UserExecutionSession session, CancellationToken ct)
    {
        ParsedRootMount? mount = SystemInfoParsers.ParseRootMount(TryReadFileText("/proc/mounts"));
        string device = mount?.DeviceSource ?? "/";
        string fsType = mount?.FilesystemType ?? "unknown";
        bool isReadOnly = mount?.IsReadOnly ?? false;

        long totalBytes = 0;
        long availableBytes = 0;
        long usedBytes = 0;

        try
        {
            var rootDrive = new DriveInfo("/");
            if (rootDrive.IsReady && rootDrive.TotalSize > 0)
            {
                totalBytes = rootDrive.TotalSize;
                availableBytes = Math.Max(0L, rootDrive.AvailableFreeSpace);
                usedBytes = Math.Max(0L, totalBytes - rootDrive.TotalFreeSpace);
                if (string.Equals(fsType, "unknown", StringComparison.Ordinal))
                {
                    fsType = rootDrive.DriveFormat;
                }
            }
        }
        catch
        {
            // Fallback to df below.
        }

        if (totalBytes <= 0 || device == "/dev/root")
        {
            CommandResult dfRes = await RunCurrentAsync("df", ["-B1", "-PT", "/"], session, ct).ConfigureAwait(false);
            if (dfRes.IsSuccess)
            {
                ParsedDfRoot? df = SystemInfoParsers.ParseDfRoot(dfRes.StdOut);
                if (df is not null)
                {
                    if (totalBytes <= 0)
                    {
                        totalBytes = df.TotalBytes;
                        usedBytes = df.UsedBytes;
                        availableBytes = df.AvailableBytes;
                    }

                    if (device is "/" or "/dev/root")
                    {
                        device = df.DeviceSource;
                    }

                    if (string.Equals(fsType, "unknown", StringComparison.Ordinal))
                    {
                        fsType = df.FilesystemType;
                    }
                }
            }
        }

        double usagePct = SystemInfoParsers.ComputeFilesystemUsagePercent(usedBytes, availableBytes);
        return new RootFilesystemDto(
            MountPoint: "/",
            DeviceSource: device,
            FilesystemType: fsType,
            IsReadOnly: isReadOnly,
            TotalBytes: totalBytes,
            UsedBytes: usedBytes,
            AvailableBytes: availableBytes,
            UsagePercent: usagePct);
    }

    private async Task<IReadOnlyList<GraphicsAdapterDto>> ReadGraphicsAdaptersAsync(
        UserExecutionSession session,
        CancellationToken ct)
    {
        const string drmRoot = "/sys/class/drm";
        if (!Directory.Exists(drmRoot))
        {
            return Array.Empty<GraphicsAdapterDto>();
        }

        IReadOnlyDictionary<string, string> lspciMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        CommandResult lspciRes = await RunCurrentAsync("lspci", ["-D"], session, ct).ConfigureAwait(false);
        if (lspciRes.IsSuccess)
        {
            lspciMap = SystemInfoParsers.ParseLspciGpuMap(lspciRes.StdOut);
        }

        var seenDeviceTargets = new HashSet<string>(StringComparer.Ordinal);
        var adapters = new List<GraphicsAdapterDto>();

        try
        {
            string[] entries = Directory.EnumerateDirectories(drmRoot)
                .Select(p => (Path: p, Name: Path.GetFileName(p)))
                .Where(x => DrmCardRegex().IsMatch(x.Name) || DrmRenderRegex().IsMatch(x.Name))
                .OrderBy(x => DrmCardRegex().IsMatch(x.Name) ? 0 : 1)
                .ThenBy(x => x.Name, StringComparer.Ordinal)
                .Select(x => x.Path)
                .ToArray();

            foreach (string entry in entries)
            {
                string nodeName = Path.GetFileName(entry);
                string deviceLink = Path.Combine(entry, "device");
                if (!Directory.Exists(deviceLink))
                {
                    continue;
                }

                Dictionary<string, string> uevent = ParseUeventFile(TryReadFileText(Path.Combine(deviceLink, "uevent")));
                string? dedupKey = null;
                if (uevent.TryGetValue("PCI_SLOT_NAME", out string? pciSlot) && !string.IsNullOrWhiteSpace(pciSlot))
                {
                    dedupKey = $"pci:{pciSlot}";
                }
                else if (uevent.TryGetValue("OF_FULLNAME", out string? ofFullName) && !string.IsNullOrWhiteSpace(ofFullName))
                {
                    dedupKey = $"of:{ofFullName}";
                }
                else if (uevent.TryGetValue("MODALIAS", out string? modalias) && !string.IsNullOrWhiteSpace(modalias))
                {
                    dedupKey = $"mod:{modalias}";
                }
                else
                {
                    dedupKey = ResolveRealPath(deviceLink) ?? deviceLink;
                }

                if (!seenDeviceTargets.Add(dedupKey))
                {
                    continue;
                }

                string? driver = uevent.TryGetValue("DRIVER", out string? ueventDriver) && !string.IsNullOrWhiteSpace(ueventDriver)
                    ? ueventDriver
                    : ResolveSymlinkName(Path.Combine(deviceLink, "driver"));
                string? pciVendor = TryReadFileText(Path.Combine(deviceLink, "vendor"))?.Trim();
                IReadOnlyList<string> dtCompatible = SystemInfoParsers.ParseDeviceTreeStringList(
                    TryReadFileText(Path.Combine(deviceLink, "of_node", "compatible")));

                string busName = pciSlot ?? Path.GetFileName(ResolveRealPath(deviceLink) ?? deviceLink);
                string? lspciDesc = lspciMap.TryGetValue(busName, out string? desc) ? desc : null;
                string busOrNode = lspciDesc is not null ? busName : nodeName;

                adapters.Add(SystemInfoParsers.FormatGpuAdapter(pciVendor, driver, lspciDesc, dtCompatible, busOrNode));
            }
        }
        catch
        {
            // Ignore sysfs errors.
        }

        // Hide simple framebuffer fallback when real hardware/virtual GPU exists.
        if (adapters.Any(a => a.KernelDriver is not "simpledrm" and not "efifb"))
        {
            adapters = adapters
                .Where(a => a.KernelDriver is not "simpledrm" and not "efifb")
                .ToList();
        }

        return adapters
            .OrderBy(a => a.IsVirtual)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    // ==================== Helpers ====================

    private static string ReadHostname()
    {
        string? fromProc = TryReadFileText("/proc/sys/kernel/hostname")?.Trim();
        if (!string.IsNullOrWhiteSpace(fromProc))
        {
            return fromProc;
        }

        try
        {
            return Dns.GetHostName();
        }
        catch
        {
            return Environment.MachineName;
        }
    }

    private static string? ReadFqdn(string hostname)
    {
        string? domain = TryReadFileText("/proc/sys/kernel/domainname")?.Trim();
        if (!string.IsNullOrWhiteSpace(domain) &&
            !string.Equals(domain, "(none)", StringComparison.OrdinalIgnoreCase))
        {
            string fqdn = hostname.Contains('.', StringComparison.Ordinal)
                ? hostname
                : $"{hostname}.{domain}";
            return string.Equals(fqdn, hostname, StringComparison.OrdinalIgnoreCase) ? null : fqdn;
        }

        return null;
    }

    private static int? ReadLinkSpeedMbps(string ifaceName)
    {
        string? text = TryReadFileText($"/sys/class/net/{ifaceName}/speed");
        if (text is null)
        {
            return null;
        }

        if (int.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int speed) &&
            speed > 0 && speed < 1_000_000)
        {
            return speed;
        }

        return null;
    }

    private async Task<CommandResult> RunCurrentAsync(
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct)
    {
        return await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);
    }

    private static string? TryReadFileText(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static long? TryReadLong(string path)
    {
        string? text = TryReadFileText(path);
        if (text is null)
        {
            return null;
        }

        return long.TryParse(text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long val)
            ? val
            : null;
    }

    private static Dictionary<string, string> ParseUeventFile(string? content)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(content))
        {
            return map;
        }

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = rawLine.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = rawLine[..eq].Trim();
            string val = rawLine[(eq + 1)..].Trim();
            if (key.Length > 0 && val.Length > 0)
            {
                map[key] = val;
            }
        }

        return map;
    }

    private static string? ResolveRealPath(string path)
    {
        try
        {
            FileSystemInfo? target = Directory.ResolveLinkTarget(path, returnFinalTarget: true);
            return target?.FullName ?? Path.GetFullPath(path);
        }
        catch
        {
            return null;
        }
    }

    private static string? ResolveSymlinkName(string path)
    {
        try
        {
            if (!Directory.Exists(path) && !File.Exists(path))
            {
                return null;
            }

            FileSystemInfo? target = Directory.ResolveLinkTarget(path, returnFinalTarget: true);
            return target?.Name;
        }
        catch
        {
            return null;
        }
    }

    private static string ReadUToolsVersion()
    {
        Assembly asm = typeof(LinuxSystemInfoService).Assembly;
        string? infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            int plus = infoVer.IndexOf('+');
            return plus > 0 ? infoVer[..plus] : infoVer;
        }

        return asm.GetName().Version?.ToString(3) ?? "0.0.0";
    }

    private static SystemInfoSnapshotDto BuildNonLinuxFallbackSnapshot()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        long uptimeSec = Environment.TickCount64 / 1000L;
        return new SystemInfoSnapshotDto(
            CapturedAtUtc: now,
            System: new SystemIdentityDto(
                Hostname: Environment.MachineName,
                Fqdn: null,
                DeviceModel: null,
                BoardAndFirmware: null,
                VirtualizationEnvironment: null,
                OsPrettyName: RuntimeInformation.OSDescription,
                KernelRelease: Environment.OSVersion.VersionString,
                Architecture: RuntimeInformation.OSArchitecture.ToString(),
                AddressBits: Environment.Is64BitOperatingSystem ? 64 : 32,
                BootMode: "—",
                UptimeSeconds: uptimeSec,
                BootTimeUtc: now.AddSeconds(-uptimeSec),
                RebootRequired: false,
                UToolsVersion: ReadUToolsVersion()),
            Cpu: new CpuOverviewDto(
                ModelName: "N/A (не Linux)",
                Vendor: null,
                LogicalCores: Environment.ProcessorCount,
                PhysicalCores: null,
                Sockets: null,
                ClustersSummary: null,
                CurrentFrequencyMhz: null,
                MaxFrequencyMhz: null,
                CacheSummary: null,
                UsagePercent: 0,
                LoadAverage1m: 0,
                LoadAverage5m: 0,
                LoadAverage15m: 0),
            ThermalSensors: Array.Empty<ThermalSensorDto>(),
            Memory: new MemoryOverviewDto(0, 0, 0, 0, 0, 0, 0, 0, 0, false, 0, null),
            RootFilesystem: new RootFilesystemDto("/", "—", "—", false, 0, 0, 0, 0),
            Graphics: Array.Empty<GraphicsAdapterDto>(),
            Network: new NetworkOverviewDto(null, null, null, Array.Empty<string>(), Array.Empty<NetworkInterfaceSummaryDto>()));
    }

    private sealed record StaticSystemCache(
        DateTimeOffset CapturedAtUtc,
        string? DeviceModel,
        string? BoardAndFirmware,
        string? VirtualizationEnvironment,
        string OsPrettyName,
        string KernelRelease,
        string Architecture,
        int AddressBits,
        string BootMode,
        string UToolsVersion,
        ParsedCpuInfo CpuInfo,
        IReadOnlyList<GraphicsAdapterDto> Graphics);

    private sealed record NetworkCache(
        DateTimeOffset CapturedAtUtc,
        NetworkOverviewDto Overview);
}
