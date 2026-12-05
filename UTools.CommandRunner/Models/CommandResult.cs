namespace UTools.CommandRunner.Models;

/// <summary>
/// Represents the completed result of a Linux command execution.
/// </summary>
public sealed record CommandResult(
    int ExitCode,
    string StdOut,
    string StdErr,
    TimeSpan Duration,
    CommandFailureKind FailureKind)
{
    public bool IsSuccess => FailureKind == CommandFailureKind.None && ExitCode == 0;
}
