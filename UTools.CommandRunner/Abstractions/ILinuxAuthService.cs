using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Abstractions;

public sealed record AuthResult(
    bool IsAuthenticated,
    UserExecutionSession? Session,
    SessionCapabilities? Capabilities,
    string? ErrorMessage,
    CommandFailureKind FailureKind);

/// <summary>
/// Authenticates Linux system users against PAM/su and discovers sudo capabilities.
/// </summary>
public interface ILinuxAuthService
{
    Task<AuthResult> AuthenticateAsync(
        string username,
        ReadOnlyMemory<char> password,
        CancellationToken ct = default);

    Task<SessionCapabilities?> GetCapabilitiesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);
}
