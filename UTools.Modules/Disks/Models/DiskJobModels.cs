namespace UTools.Modules.Disks;

/// <summary>
/// Qualitative speed tier classification for sequential read benchmarks.
/// </summary>
public enum DiskSpeedTier
{
    Unknown,
    Usb2OrBasicSd,
    Usb3OrHdd,
    SataSsd,
    NvmeSsd
}

/// <summary>
/// Result of a sequential read speed benchmark executed via dd.
/// </summary>
public sealed record DiskBenchmarkResultDto(
    string DevicePath,
    long BytesRead,
    double ElapsedSeconds,
    double MegabytesPerSecond,
    DiskSpeedTier Tier,
    string HumanTierComparison);

/// <summary>
/// Result of a filesystem check or repair job.
/// </summary>
public sealed record DiskFsckResultDto(
    string DevicePath,
    bool ReadOnlyCheck,
    bool Clean,
    bool ErrorsCorrected,
    bool ErrorsRemain,
    int RawExitCode,
    string Summary);

/// <summary>
/// Request describing an asynchronous long-running disk operation.
/// </summary>
public sealed record DiskJobRequest(
    DiskJobKind Kind,
    string? DevicePath = null,
    string? Filesystem = null,
    string? Label = null,
    bool ForceOverwriteSpecialSignature = false,
    bool RepairErrors = false,
    int SampleSizeMegabytes = 256,
    string? RaidArrayName = null,
    string? RaidLevel = null,
    IReadOnlyList<string>? RaidMemberDevices = null,
    string? Description = null);

/// <summary>
/// Immutable point-in-time snapshot of an asynchronous disk job.
/// </summary>
public sealed record DiskJobSnapshot(
    Guid JobId,
    DiskJobKind Kind,
    string Title,
    string TargetDevice,
    string InitiatedBy,
    DiskJobState State,
    int ProgressPercent,
    string StatusMessage,
    bool CanCancel,
    DateTimeOffset StartedAt,
    DateTimeOffset? FinishedAt,
    string? ErrorMessage,
    DiskBenchmarkResultDto? BenchmarkResult,
    DiskFsckResultDto? FsckResult,
    IReadOnlyList<string> LogLines);
