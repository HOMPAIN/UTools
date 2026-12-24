namespace UTools.Modules.Services;

public enum ServiceActiveCategory
{
    ActiveRunning,
    ActiveExited,
    ReloadingOrTransitioning,
    Failed,
    Inactive,
    Unknown
}

public enum ServiceEnablementCategory
{
    Enabled,
    Disabled,
    Static,
    Masked,
    Indirect,
    Generated,
    Other
}

public enum ServiceControlAction
{
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    EnableNow,
    Disable,
    DisableNow,
    Mask,
    Unmask,
    ResetFailed,
    DaemonReload
}

public enum ServiceLogPriority
{
    All,
    Info,
    Warning,
    Error
}

public enum ServiceRestartPolicy
{
    Unspecified,
    No,
    OnFailure,
    Always,
    OnAbnormal
}

public enum CustomServiceType
{
    Simple,
    Oneshot,
    Forking,
    Notify
}

public enum TimerSchedulePreset
{
    Hourly,
    Daily,
    Every15Minutes,
    Weekly,
    CustomOnCalendar
}

public enum TimerOriginKind
{
    System,
    UToolsService,
    UToolsBackup
}
