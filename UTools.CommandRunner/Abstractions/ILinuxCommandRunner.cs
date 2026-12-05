using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Abstractions;

/// <summary>
/// Executes Linux system utilities safely under the specified execution session and privilege mode.
/// </summary>
public interface ILinuxCommandRunner
{
    Task<CommandResult> ExecuteAsync(
        CommandRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);
}
