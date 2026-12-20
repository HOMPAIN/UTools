namespace UTools.Modules.Disks;

/// <summary>
/// Parsed ATA/NVMe S.M.A.R.T. attribute with human-friendly translation and threshold assessment.
/// </summary>
public sealed record DiskSmartAttributeDto(
    int Id,
    string Name,
    string HumanName,
    int Value,
    int Worst,
    int Threshold,
    string RawText,
    long RawValue,
    bool PreFailure,
    bool IsProblematic);

/// <summary>
/// Parsed S.M.A.R.T. self-test log entry.
/// </summary>
public sealed record DiskSmartSelfTestDto(
    int Number,
    string Type,
    string Status,
    int RemainingPercent,
    long LifetimeHours,
    bool? Passed = null,
    long? LbaOfFirstError = null);

/// <summary>
/// Comprehensive health, temperature, wear, and S.M.A.R.T. details for a storage device.
/// </summary>
public sealed record DiskHealthDetailsDto(
    string DevicePath,
    string DisplayName,
    DiskMediaKind MediaKind,
    DiskHealthState OverallHealth,
    string SummaryText,
    bool RequiresSudoForSmart,
    bool SmartSupported,
    bool SmartEnabled,
    bool? SmartPassed,
    int? TemperatureCelsius,
    long? PowerOnHours,
    long? PowerCycleCount,
    int? WearRemainingPercent,
    string? EmmcPreEolStatus,
    string? EmmcLifeTimeStatus,
    long? ReallocatedSectors,
    long? PendingSectors,
    long? UncorrectableErrors,
    long? TotalBytesWritten,
    string? ModelFamily,
    string? SerialNumber,
    string? FirmwareVersion,
    int? RotationRateRpm,
    string? InterfaceSpeed,
    IReadOnlyList<DiskSmartAttributeDto> Attributes,
    IReadOnlyList<DiskSmartSelfTestDto> SelfTests,
    string? ActiveSelfTestStatus = null,
    int? ActiveSelfTestRemainingPercent = null);
