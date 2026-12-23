using UTools.Modules.Network;

namespace UTools.Modules.SystemInfo;

/// <summary>
/// Full read-only snapshot of operating system, hardware, live utilization, root filesystem, graphics, and network summary.
/// </summary>
public sealed record SystemInfoSnapshotDto(
    DateTimeOffset CapturedAtUtc,
    SystemIdentityDto System,
    CpuOverviewDto Cpu,
    IReadOnlyList<ThermalSensorDto> ThermalSensors,
    MemoryOverviewDto Memory,
    RootFilesystemDto RootFilesystem,
    IReadOnlyList<GraphicsAdapterDto> Graphics,
    NetworkOverviewDto Network);

public sealed record SystemIdentityDto(
    string Hostname,
    string? Fqdn,
    string? DeviceModel,
    string? BoardAndFirmware,
    string? VirtualizationEnvironment,
    string OsPrettyName,
    string KernelRelease,
    string Architecture,
    int AddressBits,
    string BootMode,
    long UptimeSeconds,
    DateTimeOffset BootTimeUtc,
    bool RebootRequired,
    string UToolsVersion);

public sealed record CpuOverviewDto(
    string ModelName,
    string? Vendor,
    int LogicalCores,
    int? PhysicalCores,
    int? Sockets,
    string? ClustersSummary,
    int? CurrentFrequencyMhz,
    int? MaxFrequencyMhz,
    string? CacheSummary,
    double UsagePercent,
    double LoadAverage1m,
    double LoadAverage5m,
    double LoadAverage15m);

public sealed record ThermalSensorDto(
    string Id,
    string Label,
    double TemperatureCelsius,
    double? HighThresholdCelsius,
    double? CriticalThresholdCelsius,
    bool IsPrimaryCpu);

public sealed record MemoryOverviewDto(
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

public sealed record RootFilesystemDto(
    string MountPoint,
    string DeviceSource,
    string FilesystemType,
    bool IsReadOnly,
    long TotalBytes,
    long UsedBytes,
    long AvailableBytes,
    double UsagePercent);

public sealed record GraphicsAdapterDto(
    string Name,
    string? Vendor,
    string? KernelDriver,
    string? BusOrNode,
    bool IsVirtual);

public sealed record NetworkOverviewDto(
    string? DefaultGatewayIpv4,
    string? DefaultGatewayInterfaceIpv4,
    string? DefaultGatewayIpv6,
    IReadOnlyList<string> DnsServers,
    IReadOnlyList<NetworkInterfaceSummaryDto> ActiveInterfaces);

public sealed record NetworkInterfaceSummaryDto(
    string Name,
    NetworkInterfaceKind Kind,
    OperationalState State,
    bool HasCarrier,
    int? SpeedMbps,
    string? MacAddress,
    IReadOnlyList<string> Ipv4Addresses,
    IReadOnlyList<string> Ipv6Addresses,
    bool IsDefaultRoute);
