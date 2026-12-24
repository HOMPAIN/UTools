namespace UTools.Modules.Logs;

/// <summary>
/// Defines configurable system file and directory paths used by the logs module.
/// Overridable in self-tests so mutations stay inside an isolated temporary directory.
/// </summary>
public sealed record LogsStoragePaths(
    string JournaldDropInPath = "/etc/systemd/journald.conf.d/99-utools.conf",
    string JournaldMainConfigPath = "/etc/systemd/journald.conf",
    string CoredumpDropInPath = "/etc/systemd/coredump.conf.d/99-utools.conf",
    string CoredumpMainConfigPath = "/etc/systemd/coredump.conf",
    string CoredumpDirectory = "/var/lib/systemd/coredump");

/// <summary>
/// Metadata describing a recorded system boot in systemd-journald.
/// </summary>
public sealed record JournalBootEntryDto(
    int Offset,
    string BootId,
    DateTimeOffset? FirstEntryUtc,
    DateTimeOffset? LastEntryUtc);

/// <summary>
/// Settings and disk usage metrics for systemd-journald and systemd-coredump.
/// </summary>
public sealed record LogsAndDumpsSettingsDto(
    long CurrentJournalUsageBytes,
    JournalStorageMode StorageMode,
    JournalLogLevel MaxLevelStore,
    int? SystemMaxUseMegabytes,
    int? RuntimeMaxUseMegabytes,
    int? MaxRetentionDays,
    bool IsCoredumpInstalled,
    bool CoredumpEnabled,
    int? CoredumpMaxUseMegabytes,
    int CurrentCoredumpCount,
    long CurrentCoredumpBytes);

/// <summary>
/// Snapshot returned when opening the Logs & Diagnostics workspace.
/// </summary>
public sealed record LogsWorkspaceDto(
    LogsAndDumpsSettingsDto Settings,
    IReadOnlyList<string> AvailableUnits,
    IReadOnlyList<JournalBootEntryDto> Boots,
    bool RequiresSudoForFullLogs,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Filter parameters for querying journal entries.
/// </summary>
public sealed record LogQueryRequest(
    LogFilterPreset Preset = LogFilterPreset.All,
    JournalLogLevel MaxPriority = JournalLogLevel.Debug,
    string? UnitOrSource = null,
    LogTimeScope TimeScope = LogTimeScope.CurrentBoot,
    string? SearchText = null,
    int Limit = 500);

/// <summary>
/// Parsed single entry from systemd-journald JSON output.
/// </summary>
public sealed record JournalLogEntryDto(
    DateTimeOffset TimestampUtc,
    JournalLogLevel Priority,
    string SourceDisplay,
    string? UnitName,
    string? SyslogIdentifier,
    int? Pid,
    int? Uid,
    string? ExecutablePath,
    string? CommandLine,
    string? BootId,
    string? Cursor,
    string Message);

/// <summary>
/// Result of querying journal entries (ordered newest-first for the UI).
/// </summary>
public sealed record LogQueryResultDto(
    IReadOnlyList<JournalLogEntryDto> Entries,
    int ReturnedCount,
    bool LimitReached,
    bool RequiresSudoHint,
    string? InfoNotice = null);

/// <summary>
/// Parameters for loading surrounding system log entries around a specific event.
/// </summary>
public sealed record LogContextRequest(
    DateTimeOffset CenterTimestampUtc,
    string? Cursor = null,
    string? BootId = null,
    int SurroundingLines = 25);

/// <summary>
/// Chronological slice of system log entries centered around a target event.
/// </summary>
public sealed record LogContextResultDto(
    JournalLogEntryDto? TargetEntry,
    IReadOnlyList<JournalLogEntryDto> Entries);

/// <summary>
/// Summary row for a single application crash dump reported by coredumpctl.
/// </summary>
public sealed record CoredumpEntryDto(
    DateTimeOffset TimestampUtc,
    int Pid,
    int? Uid,
    int? Gid,
    string Signal,
    string Executable,
    string? UnitName,
    string CoredumpState,
    long? SizeBytes);

/// <summary>
/// Detailed crash dump inspection report returned by coredumpctl info.
/// </summary>
public sealed record CoredumpDetailsDto(
    CoredumpEntryDto Summary,
    string RawInfoText);

/// <summary>
/// Update request for systemd-journald storage, verbosity level, and retention limits.
/// </summary>
public sealed record JournaldSettingsUpdateRequest(
    JournalStorageMode StorageMode,
    JournalLogLevel MaxLevelStore,
    int? SystemMaxUseMegabytes,
    int? RuntimeMaxUseMegabytes,
    int? MaxRetentionDays,
    bool VacuumImmediately = true);

/// <summary>
/// Update request for systemd-coredump storage settings.
/// </summary>
public sealed record CoredumpSettingsUpdateRequest(
    bool Enabled,
    int? MaxUseMegabytes);

/// <summary>
/// Parameters describing which diagnostic ZIP archive to generate.
/// </summary>
public sealed record LogArchiveExportRequest(
    LogExportMode Mode,
    LogQueryRequest? FilterQuery = null,
    LogContextRequest? ContextQuery = null,
    int? CoredumpPid = null,
    DateTimeOffset? CoredumpTimestampUtc = null,
    string? CoredumpExecutable = null);

/// <summary>
/// Metadata describing the generated ZIP archive written to a destination stream.
/// </summary>
public sealed record LogArchiveMetaDto(
    string FileName,
    long SizeBytes,
    int IncludedFilesCount,
    int TotalLogLines);
