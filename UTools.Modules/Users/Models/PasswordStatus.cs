namespace UTools.Modules.Users;

/// <summary>
/// Represents the password state of a Linux account from /etc/shadow.
/// </summary>
public enum PasswordStatus
{
    HasPassword,
    LockedByPasswd,
    EmptyPassword,
    Unknown
}
