using System.Diagnostics;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.SystemInfo;
using UTools.Modules.SystemInfo.Internal;

namespace UTools.Cli;

internal sealed class SelfTestAboutRunner
{
    private readonly ISystemInfoService _systemInfoService;

    public SelfTestAboutRunner(ISystemInfoService systemInfoService)
    {
        _systemInfoService = systemInfoService;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();

        // Case 1: /etc/os-release parsing
        results.Add(await RunCaseAsync(1, "SystemInfoParsers.ParseOsRelease (quotes, comments, fallback)", () =>
        {
            const string ubuntu = "# Comment\nPRETTY_NAME=\"Ubuntu 26.04 \\\"Resolute\\\"\"\nNAME=\"Ubuntu\"\n";
            if (SystemInfoParsers.ParseOsRelease(ubuntu) != "Ubuntu 26.04 \"Resolute\"")
                return Task.FromResult((false, "Failed to parse quoted PRETTY_NAME with escape."));

            const string fallback = "NAME='Debian GNU/Linux'\nVERSION_ID=\"13\"\n";
            if (SystemInfoParsers.ParseOsRelease(fallback) != "Debian GNU/Linux 13")
                return Task.FromResult((false, "Failed fallback to NAME + VERSION_ID."));

            if (SystemInfoParsers.ParseOsRelease(string.Empty) != "Linux")
                return Task.FromResult((false, "Empty os-release should fallback to 'Linux'."));

            return Task.FromResult((true, "os-release parsing passed."));
        }).ConfigureAwait(false));

        // Case 2: CPU info parsing (x86_64 + ARM64 big.LITTLE)
        results.Add(await RunCaseAsync(2, "SystemInfoParsers.ParseCpuInfo (x86_64 and ARM64 big.LITTLE)", () =>
        {
            const string x86 = """
                processor	: 0
                vendor_id	: GenuineIntel
                model name	: Intel(R) Core(TM) i7-12700
                cpu MHz		: 3200.500
                cache size	: 25600 KB
                physical id	: 0
                core id		: 0
                cpu cores	: 2

                processor	: 1
                vendor_id	: GenuineIntel
                model name	: Intel(R) Core(TM) i7-12700
                cpu MHz		: 3400.500
                cache size	: 25600 KB
                physical id	: 0
                core id		: 0
                cpu cores	: 2

                processor	: 2
                vendor_id	: GenuineIntel
                model name	: Intel(R) Core(TM) i7-12700
                cpu MHz		: 3000.000
                cache size	: 25600 KB
                physical id	: 0
                core id		: 1
                cpu cores	: 2
                """;
            ParsedCpuInfo x86Parsed = SystemInfoParsers.ParseCpuInfo(x86);
            if (x86Parsed.Vendor != "Intel" || x86Parsed.LogicalCores != 3 || x86Parsed.PhysicalCores != 2 || x86Parsed.Sockets != 1 || x86Parsed.ClustersSummary is not null)
                return Task.FromResult((false, $"x86 parse mismatch: vendor={x86Parsed.Vendor}, log={x86Parsed.LogicalCores}, phys={x86Parsed.PhysicalCores}, clusters={x86Parsed.ClustersSummary}"));

            const string arm = """
                processor	: 0
                CPU implementer	: 0x41
                CPU part	: 0xd03

                processor	: 1
                CPU implementer	: 0x41
                CPU part	: 0xd03

                processor	: 2
                CPU implementer	: 0x41
                CPU part	: 0xd09

                processor	: 3
                CPU implementer	: 0x41
                CPU part	: 0xd09

                processor	: 4
                CPU implementer	: 0x41
                CPU part	: 0xd09

                processor	: 5
                CPU implementer	: 0x41
                CPU part	: 0xd09
                """;
            var maxFreqs = new Dictionary<int, int>
            {
                [0] = 1800,
                [1] = 1800,
                [2] = 2208,
                [3] = 2208,
                [4] = 2208,
                [5] = 2208
            };
            ParsedCpuInfo armParsed = SystemInfoParsers.ParseCpuInfo(arm, maxFreqMhzByCpu: maxFreqs);
            if (!armParsed.ModelName.Contains("Cortex-A73", StringComparison.Ordinal) ||
                !armParsed.ModelName.Contains("Cortex-A53", StringComparison.Ordinal) ||
                armParsed.ClustersSummary is null ||
                !armParsed.ClustersSummary.Contains("4 × Cortex-A73", StringComparison.Ordinal) ||
                !armParsed.ClustersSummary.Contains("2 × Cortex-A53", StringComparison.Ordinal))
            {
                return Task.FromResult((false, $"ARM big.LITTLE parse mismatch: model='{armParsed.ModelName}', clusters='{armParsed.ClustersSummary}'"));
            }

            return Task.FromResult((true, $"CPU parsing OK: x86={x86Parsed.PhysicalCores}/{x86Parsed.LogicalCores}, arm='{armParsed.ClustersSummary}'."));
        }).ConfigureAwait(false));

        // Case 3: /proc/stat delta, loadavg, uptime
        results.Add(await RunCaseAsync(3, "SystemInfoParsers (/proc/stat CPU%, loadavg, uptime)", () =>
        {
            CpuTickSample? s1 = SystemInfoParsers.ParseProcStatAggregate("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0\n");
            CpuTickSample? s2 = SystemInfoParsers.ParseProcStatAggregate("cpu  200 0 200 1200 0 0 0 0 0 0\n");
            if (!s1.HasValue || !s2.HasValue)
                return Task.FromResult((false, "Failed to parse /proc/stat cpu line."));

            double zero = SystemInfoParsers.ComputeCpuUsagePercent(s1.Value, s1.Value);
            double fifty = SystemInfoParsers.ComputeCpuUsagePercent(s1.Value, s2.Value);
            double hundred = SystemInfoParsers.ComputeCpuUsagePercent(new CpuTickSample(100, 50), new CpuTickSample(200, 50));
            double allIdle = SystemInfoParsers.ComputeCpuUsagePercent(new CpuTickSample(100, 50), new CpuTickSample(200, 150));

            if (zero != 0.0 || Math.Abs(fifty - 33.3) > 0.1 || hundred != 100.0 || allIdle != 0.0)
                return Task.FromResult((false, $"CPU delta mismatch: zero={zero}, sample={fifty}, hundred={hundred}, idle={allIdle}"));

            ParsedLoadAvg la = SystemInfoParsers.ParseLoadAvg("0.42 1.15 0.98 1/320 4512");
            if (Math.Abs(la.Load1m - 0.42) > 0.001 || Math.Abs(la.Load5m - 1.15) > 0.001 || Math.Abs(la.Load15m - 0.98) > 0.001)
                return Task.FromResult((false, "loadavg parse mismatch."));

            long up = SystemInfoParsers.ParseUptimeSeconds("12345.67 98765.43");
            if (up != 12345)
                return Task.FromResult((false, $"uptime parse mismatch: {up}"));

            return Task.FromResult((true, "CPU delta, loadavg, and uptime checks passed."));
        }).ConfigureAwait(false));

        // Case 4: /proc/meminfo and /proc/swaps
        results.Add(await RunCaseAsync(4, "SystemInfoParsers.ParseMemInfoAndSwaps (RAM, buffers/cache, ZRAM)", () =>
        {
            const string memInfo = """
                MemTotal:        4000000 kB
                MemFree:          500000 kB
                MemAvailable:    2000000 kB
                Buffers:          100000 kB
                Cached:           800000 kB
                SReclaimable:     100000 kB
                SwapTotal:       2000000 kB
                SwapFree:        1500000 kB
                """;
            const string swaps = """
                Filename				Type		Size		Used		Priority
                /dev/zram0                              partition	1000000		250000		100
                /utools.swap                            file		1000000		250000		-2
                """;
            ParsedMemoryInfo mem = SystemInfoParsers.ParseMemInfoAndSwaps(memInfo, swaps);
            if (mem.RamTotalBytes != 4000000L * 1024L ||
                mem.RamUsedBytes != 2000000L * 1024L ||
                Math.Abs(mem.RamUsagePercent - 50.0) > 0.1 ||
                mem.RamBuffersCachedBytes != 1000000L * 1024L ||
                !mem.HasZram ||
                mem.ZramTotalBytes != 1000000L * 1024L ||
                mem.SwapSourcesSummary is null ||
                !mem.SwapSourcesSummary.Contains("ZRAM", StringComparison.Ordinal))
            {
                return Task.FromResult((false, $"meminfo/swaps mismatch: ramPct={mem.RamUsagePercent}, zram={mem.HasZram}, src='{mem.SwapSourcesSummary}'"));
            }

            return Task.FromResult((true, $"Memory parsing OK: ram={mem.RamUsagePercent}%, swap='{mem.SwapSourcesSummary}'."));
        }).ConfigureAwait(false));

        // Case 5: Thermal sensors, DeviceTree null-stripping, DMI junk filtering
        results.Add(await RunCaseAsync(5, "SystemInfoParsers (thermal dedup, DeviceTree NUL, DMI junk, virt)", () =>
        {
            RawThermalSensor[] rawSensors =
            [
                new("thermal_zone0", "thermal_zone", "cpu-thermal", null, 48200, null, 105000),
                new("hwmon0:temp1", "hwmon", "cpu_thermal", null, 48300, null, 105000),
                new("thermal_zone1", "thermal_zone", "gpu-thermal", null, 45000, null, null),
                new("thermal_zone2", "thermal_zone", "bogus", null, 200000, null, null),
                new("thermal_zone3", "thermal_zone", "neg", null, -50000, null, null)
            ];
            IReadOnlyList<ThermalSensorDto> sensors = SystemInfoParsers.NormalizeAndDeduplicateThermalSensors(rawSensors);
            if (sensors.Count != 2 || !sensors[0].IsPrimaryCpu || sensors[0].Label != "CPU" || Math.Abs(sensors[0].TemperatureCelsius - 48.3) > 0.1)
                return Task.FromResult((false, $"Thermal dedup mismatch: count={sensors.Count}, first={sensors.FirstOrDefault()}"));

            if (SystemInfoParsers.CleanDeviceTreeString("Radxa Zero 2\0\0") != "Radxa Zero 2")
                return Task.FromResult((false, "DeviceTree NUL trimming failed."));

            if (SystemInfoParsers.CleanDmiValue("To Be Filled By O.E.M.") is not null ||
                SystemInfoParsers.CleanDmiValue("Default string") is not null ||
                SystemInfoParsers.CleanDmiValue("Dell Inc.") != "Dell Inc.")
            {
                return Task.FromResult((false, "DMI junk filtering mismatch."));
            }

            if (SystemInfoParsers.MapVirtualizationLabel("none") is not null ||
                SystemInfoParsers.MapVirtualizationLabel("kvm") != "KVM / QEMU" ||
                SystemInfoParsers.MapVirtualizationLabel("lxc") != "Контейнер LXC")
            {
                return Task.FromResult((false, "Virtualization mapping mismatch."));
            }

            return Task.FromResult((true, "Thermal dedup, DeviceTree, DMI, and virtualization checks passed."));
        }).ConfigureAwait(false));

        // Case 6: Root mount (/proc/mounts + df -B1 -PT /)
        results.Add(await RunCaseAsync(6, "SystemInfoParsers (root mount over rootfs, ro, \\040, df)", () =>
        {
            const string mounts = """
                rootfs / rootfs rw 0 0
                /dev/mmcblk1p2 / ext4 rw,noatime 0 0
                /dev/sda1 /mnt/my\040disk ext4 rw 0 0
                """;
            ParsedRootMount? m = SystemInfoParsers.ParseRootMount(mounts);
            if (m is null || m.DeviceSource != "/dev/mmcblk1p2" || m.FilesystemType != "ext4" || m.IsReadOnly)
                return Task.FromResult((false, $"Root mount mismatch: {m}"));

            ParsedRootMount? roMount = SystemInfoParsers.ParseRootMount("/dev/mapper/root\\040vg / btrfs ro,relatime 0 0\n");
            if (roMount is null || !roMount.IsReadOnly || roMount.DeviceSource != "/dev/mapper/root vg")
                return Task.FromResult((false, $"RO/escape mount mismatch: {roMount}"));

            const string dfOut = """
                Filesystem     Type  1B-blocks        Used   Available Use% Mounted on
                /dev/mmcblk1p2 ext4 1000000000   250000000   750000000  25% /
                """;
            ParsedDfRoot? df = SystemInfoParsers.ParseDfRoot(dfOut);
            if (df is null || df.TotalBytes != 1000000000L || Math.Abs(df.UsagePercent - 25.0) > 0.1)
                return Task.FromResult((false, $"df root parse mismatch: {df}"));

            return Task.FromResult((true, "Root mount and df parsing checks passed."));
        }).ConfigureAwait(false));

        // Case 7: Live read-only snapshot + second fast poll on Linux board
        results.Add(await RunCaseAsync(7, "Live GetSnapshotAsync (read-only, twice for CPU delta)", async () =>
        {
            ModuleResult<SystemInfoSnapshotDto> first = await _systemInfoService.GetSnapshotAsync(session, forceStaticRefresh: true, ct).ConfigureAwait(false);
            if (!first.Succeeded || first.Value is null)
                return (false, $"First snapshot failed: {first.ErrorCode} {first.ErrorMessage}");

            SystemInfoSnapshotDto s = first.Value;
            if (string.IsNullOrWhiteSpace(s.System.Hostname) ||
                string.IsNullOrWhiteSpace(s.System.OsPrettyName) ||
                string.IsNullOrWhiteSpace(s.System.KernelRelease) ||
                s.System.UptimeSeconds <= 0 ||
                string.IsNullOrWhiteSpace(s.Cpu.ModelName) ||
                s.Cpu.LogicalCores <= 0 ||
                s.Memory.RamTotalBytes <= 0 ||
                s.RootFilesystem.MountPoint != "/" ||
                s.RootFilesystem.TotalBytes <= 0)
            {
                return (false, $"Incomplete snapshot: host='{s.System.Hostname}', os='{s.System.OsPrettyName}', cpu='{s.Cpu.ModelName}', ram={s.Memory.RamTotalBytes}, root={s.RootFilesystem.TotalBytes}");
            }

            await Task.Delay(200, ct).ConfigureAwait(false);
            ModuleResult<SystemInfoSnapshotDto> second = await _systemInfoService.GetSnapshotAsync(session, forceStaticRefresh: false, ct).ConfigureAwait(false);
            if (!second.Succeeded || second.Value is null)
                return (false, $"Second snapshot failed: {second.ErrorCode} {second.ErrorMessage}");

            return (true, $"Snapshot OK: model='{s.System.DeviceModel ?? "-"}', cpu='{s.Cpu.ModelName}' ({s.Cpu.LogicalCores}c), usage={second.Value.Cpu.UsagePercent}%, temps={s.ThermalSensors.Count}, gpus={s.Graphics.Count}, net={s.Network.ActiveInterfaces.Count}, root={s.RootFilesystem.DeviceSource} ({s.RootFilesystem.UsagePercent}%).");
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
