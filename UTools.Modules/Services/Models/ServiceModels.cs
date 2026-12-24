namespace UTools.Modules.Services;

public sealed record ServicesWorkspaceSnapshotDto(
    bool HasSystemd,
    int TotalCount,
    int ActiveCount,
    int FailedCount,
    int TimerCount,
    int ManagedCustomCount,
    long RamTotalBytes,
    DateTimeOffset CapturedAtUtc,
    IReadOnlyList<ServiceSummaryDto> Services);

public sealed record ServiceSummaryDto(
    string UnitName,
    string ShortName,
    string Description,
    string LoadState,
    string ActiveState,
    string SubState,
    string UnitFileState,
    ServiceActiveCategory ActiveCategory,
    ServiceEnablementCategory EnablementCategory,
    int? MainPid,
    long? UptimeSeconds,
    int? ExecMainStatus,
    double CpuUsagePercent,
    double? CpuTotalSeconds,
    long? MemoryCurrentBytes,
    long? MemoryMaxBytes,
    int? ProcessCount,
    bool IsTemplate,
    bool IsProtectedCritical,
    string? ProtectionReason,
    bool IsManagedByUTools,
    bool HasUToolsOverride,
    bool CanReload);

public sealed record ServiceTelemetryDto(
    double CpuUsagePercent,
    double? CpuTotalSeconds,
    double? CpuUserSeconds,
    double? CpuSystemSeconds,
    long? CpuThrottledCount,
    int? CpuQuotaPercent,
    long MemoryCurrentBytes,
    long? MemoryPeakBytes,
    long? MemorySwapBytes,
    long? MemoryMaxBytes,
    long RamTotalBytes,
    long? OomKillCount,
    int ProcessCount,
    int? TasksCurrent,
    int? TasksMax,
    long? IoReadBytes,
    long? IoWriteBytes,
    double? IoReadBytesPerSec,
    double? IoWriteBytesPerSec);

public sealed record ServiceProcessDto(
    int Pid,
    int ParentPid,
    int Depth,
    bool IsMainPid,
    string Name,
    string CommandLine,
    string User,
    int Threads,
    long RssBytes,
    double CpuUsagePercent,
    IReadOnlyList<string> ListeningEndpoints);

public sealed record ServiceDetailsDto(
    ServiceSummaryDto Summary,
    ServiceTelemetryDto Telemetry,
    string? UnitType,
    string? RunAsUser,
    string? RunAsGroup,
    string? WorkingDirectory,
    string? ExecStartSummary,
    string? ResultText,
    int NRestarts,
    string? FragmentPath,
    IReadOnlyList<string> DropInPaths,
    IReadOnlyList<string> DocumentationUrls,
    IReadOnlyList<string> Requires,
    IReadOnlyList<string> Wants,
    IReadOnlyList<string> After,
    IReadOnlyList<string> TriggeredBy,
    IReadOnlyList<ServiceProcessDto> Processes,
    string UnitFileContent,
    ServiceOverrideConfigDto CurrentOverride);

public sealed record ServiceLogQueryRequest(
    string UnitName,
    int Lines = 200,
    bool CurrentBootOnly = true,
    ServiceLogPriority MaxPriority = ServiceLogPriority.All,
    string? SearchText = null);

public sealed record ServiceLogsDto(
    string UnitName,
    string RawText,
    int LineCount,
    bool RequiresSudoHint);

public sealed record ServiceControlRequest(
    string UnitName,
    ServiceControlAction Action,
    bool ConfirmProtectedCritical = false);

public sealed record ServiceEnvVarDto(
    string Key,
    string Value);

public sealed record ServiceOverrideConfigDto(
    bool Exists,
    ServiceRestartPolicy RestartPolicy,
    int? RestartSec,
    int? MemoryMaxMegabytes,
    int? CpuQuotaPercent,
    int? TasksMax,
    int? Nice,
    IReadOnlyList<ServiceEnvVarDto> EnvironmentVariables);

public sealed record SaveServiceOverrideRequest(
    string UnitName,
    ServiceOverrideConfigDto Config,
    bool RestartAfterSave = false);

public sealed record CustomServiceSpecDto(
    string ServiceSlug,
    string UnitName,
    string Description,
    string ExecStart,
    string? WorkingDirectory,
    string? RunAsUser,
    string? RunAsGroup,
    CustomServiceType ServiceType,
    ServiceRestartPolicy RestartPolicy,
    int RestartSec,
    bool AfterNetworkOnline,
    int? MemoryMaxMegabytes,
    int? CpuQuotaPercent,
    IReadOnlyList<ServiceEnvVarDto> EnvironmentVariables,
    bool AttachTimer,
    string? TimerOnCalendar,
    bool TimerPersistent);

public sealed record SaveCustomServiceRequest(
    CustomServiceSpecDto Spec,
    bool IsUpdate,
    bool EnableAndStartNow = true);

public sealed record TimerSummaryDto(
    string TimerUnitName,
    string Description,
    string TargetServiceUnit,
    string ActiveState,
    string SubState,
    string UnitFileState,
    ServiceEnablementCategory EnablementCategory,
    string ScheduleExpression,
    bool IsPersistent,
    DateTimeOffset? LastTriggerUtc,
    DateTimeOffset? NextElapseUtc,
    long? NextElapseSeconds,
    string? TargetActiveState,
    int? TargetLastExitStatus,
    TimerOriginKind OriginKind);

public sealed record BootBlameEntryDto(
    string UnitName,
    double DurationSeconds,
    string? Description,
    ServiceEnablementCategory? EnablementCategory,
    bool IsServiceUnit);

public sealed record BootAnalysisDto(
    bool IsBootFinished,
    string SummaryLine,
    double? KernelSeconds,
    double? InitrdSeconds,
    double? UserspaceSeconds,
    double? TotalSeconds,
    IReadOnlyList<BootBlameEntryDto> BlameEntries,
    string CriticalChainText);
