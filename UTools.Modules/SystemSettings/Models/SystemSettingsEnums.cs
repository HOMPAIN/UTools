namespace UTools.Modules.SystemSettings;

/// <summary>
/// Controls SSH authentication methods allowed by sshd.
/// </summary>
public enum SshAuthMode
{
    PasswordAndKey,
    KeyOnly
}

/// <summary>
/// Controls PermitRootLogin policy in sshd.
/// </summary>
public enum SshRootLoginPolicy
{
    Disabled,
    KeyOnly,
    Allowed
}

/// <summary>
/// Controls systemd-journald storage mode.
/// </summary>
public enum JournalStorageMode
{
    Auto,
    Persistent,
    Volatile
}

/// <summary>
/// Controls how the UTools web interface runs and stops.
/// </summary>
public enum UToolsOperatingMode
{
    Service,
    Manual,
    OneShot
}

/// <summary>
/// Power actions supported by the system settings module.
/// </summary>
public enum SystemPowerAction
{
    RebootNow,
    PowerOffNow,
    CancelScheduled
}
