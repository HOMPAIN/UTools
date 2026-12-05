namespace UTools.CommandRunner.Models;

/// <summary>
/// Classifies the outcome of a Linux command execution or authentication attempt.
/// </summary>
public enum CommandFailureKind
{
    None,
    AuthenticationFailed,
    PermissionDenied,
    CommandNotFound,
    TimedOut,
    Cancelled,
    NonZeroExit
}
