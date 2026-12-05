using System.Text.Json;
using System.Text.Json.Serialization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Cli;

internal static class CliJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static void Write<T>(T value)
    {
        Console.WriteLine(JsonSerializer.Serialize(value, Options));
    }
}

internal sealed record PingOutput(
    bool Ok,
    string Os,
    string Architecture,
    bool IsLinux,
    string Username,
    bool IsRoot,
    int? Uid);

internal sealed record AuthOutput(
    bool IsAuthenticated,
    CommandFailureKind FailureKind,
    string? ErrorMessage,
    SessionCapabilities? Capabilities);

internal sealed record ExecOutput(
    bool IsSuccess,
    int ExitCode,
    CommandFailureKind FailureKind,
    double DurationMs,
    string StdOut,
    string StdErr);

internal sealed record FileStatOutput(
    string Path,
    bool Exists,
    LinuxPathKind Kind,
    string? OctalPermissions,
    int? OwnerUid,
    int? OwnerGid,
    long? SizeBytes);

internal sealed record SelfTestCaseOutput(
    int Id,
    string Name,
    bool Passed,
    double DurationMs,
    string Details);

internal sealed record SelfTestOutput(
    bool AllPassed,
    int TotalCases,
    int PassedCases,
    int FailedCases,
    IReadOnlyList<SelfTestCaseOutput> Cases);

internal sealed record CliErrorOutput(string Error);
