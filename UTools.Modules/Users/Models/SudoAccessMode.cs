namespace UTools.Modules.Users;

/// <summary>
/// Effective sudo privilege mode for a Linux user.
/// </summary>
public enum SudoAccessMode
{
    None,
    RequirePassword,
    NoPassword
}
