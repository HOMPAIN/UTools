namespace UTools.CommandRunner.Models;

/// <summary>
/// Specifies the privilege context under which a Linux command should be executed.
/// </summary>
public enum CommandPrivilegeMode
{
    /// <summary>
    /// Execute directly under the current host process identity.
    /// </summary>
    CurrentProcess,

    /// <summary>
    /// Execute under the target user's session identity without elevation.
    /// </summary>
    AsSessionUser,

    /// <summary>
    /// Execute as root by elevating from the session user via sudo (or directly if already root).
    /// </summary>
    RequireSudo
}
