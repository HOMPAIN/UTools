namespace UTools.Modules.Logs;

/// <summary>
/// Controls systemd-journald storage mode.
/// </summary>
public enum JournalStorageMode
{
    Auto,
    Persistent,
    Volatile,
    None
}

/// <summary>
/// Syslog / systemd-journald priority levels (0 = most severe, 7 = most verbose).
/// Used both for filtering logs and configuring journald MaxLevelStore.
/// </summary>
public enum JournalLogLevel
{
    Emergency = 0,
    Alert = 1,
    Critical = 2,
    Error = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7
}

/// <summary>
/// User-friendly quick filter presets for the log viewer.
/// </summary>
public enum LogFilterPreset
{
    All,
    ErrorsOnly,
    KernelAndHardware,
    SecurityAndAuth,
    PreviousBoot
}

/// <summary>
/// Time window / boot scope for querying journal entries.
/// </summary>
public enum LogTimeScope
{
    CurrentBoot,
    PreviousBoot,
    Last15Minutes,
    Last1Hour,
    Last24Hours,
    Last7Days,
    AllTime
}

/// <summary>
/// Determines the contents of an exported diagnostic ZIP archive.
/// </summary>
public enum LogExportMode
{
    FilteredList,
    AiDiagnosticBundle,
    EntryContext,
    CoredumpReport
}
