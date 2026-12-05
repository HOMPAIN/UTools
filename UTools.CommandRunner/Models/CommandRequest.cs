namespace UTools.CommandRunner.Models;

/// <summary>
/// Describes a Linux process execution request with separated executable and arguments.
/// </summary>
public sealed record CommandRequest
{
    public required string Executable { get; init; }

    public IReadOnlyList<string> Arguments { get; init; } = Array.Empty<string>();

    public CommandPrivilegeMode PrivilegeMode { get; init; } = CommandPrivilegeMode.CurrentProcess;

    public string? StandardInput { get; init; }

    public bool IsSensitiveInput { get; init; }

    public string? WorkingDirectory { get; init; }

    public IReadOnlyDictionary<string, string>? Environment { get; init; }

    public bool ForceEnglishLocale { get; init; } = true;

    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(15);

    public Action<CommandOutputChunk>? OnOutput { get; init; }

    public override string ToString()
    {
        string inputDisplay = StandardInput is null
            ? "null"
            : (IsSensitiveInput ? "[REDACTED]" : $"({StandardInput.Length} chars)");

        return $"CommandRequest {{ Executable = {Executable}, ArgCount = {Arguments.Count}, PrivilegeMode = {PrivilegeMode}, StandardInput = {inputDisplay}, Timeout = {Timeout} }}";
    }
}
