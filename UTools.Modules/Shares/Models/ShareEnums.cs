namespace UTools.Modules.Shares;

/// <summary>
/// Runtime state of the Samba (smbd) daemon.
/// </summary>
public enum SambaDaemonState
{
    NotInstalled,
    Running,
    Stopped,
    Failed
}

/// <summary>
/// Origin configuration source of a shared folder.
/// </summary>
public enum ShareSourceKind
{
    UToolsManaged,
    SystemSmbConf,
    UserShare
}

/// <summary>
/// Per-user access permission level for a shared folder.
/// </summary>
public enum ShareUserAccessLevel
{
    None,
    ReadOnly,
    ReadWrite
}

/// <summary>
/// Overall health classification of a shared folder configuration.
/// </summary>
public enum ShareHealthState
{
    Healthy,
    Disabled,
    MissingDirectory,
    TraverseBlocked,
    NoUsersAssigned,
    UsersMissingSmbPassword
}

/// <summary>
/// UFW firewall accessibility status for Samba traffic.
/// </summary>
public enum ShareFirewallState
{
    UfwNotInstalled,
    UfwInactive,
    Allowed,
    Blocked
}

/// <summary>
/// Lifecycle control actions for the Samba (smbd) systemd service.
/// </summary>
public enum SambaServiceAction
{
    Start,
    Stop,
    Restart,
    Reload,
    EnableBoot,
    DisableBoot
}
