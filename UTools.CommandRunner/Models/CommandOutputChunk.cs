namespace UTools.CommandRunner.Models;

/// <summary>
/// Represents a decoded output chunk emitted incrementally during command execution.
/// </summary>
public readonly record struct CommandOutputChunk(string Text, bool IsStdErr);
