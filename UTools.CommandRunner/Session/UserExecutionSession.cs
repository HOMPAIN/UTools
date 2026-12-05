using UTools.CommandRunner.Internal;

namespace UTools.CommandRunner.Session;

public enum ExecutionContextMode
{
    CurrentProcess,
    UserSession
}

/// <summary>
/// Represents the active execution identity and credentials scope for Linux commands.
/// </summary>
public sealed class UserExecutionSession : IDisposable
{
    private readonly bool _ownsCredentials;
    private bool _disposed;

    private UserExecutionSession(
        ExecutionContextMode mode,
        string username,
        ProtectedCredentials? credentials,
        SessionCapabilities? capabilities,
        bool ownsCredentials = true)
    {
        Mode = mode;
        Username = username;
        Credentials = credentials;
        Capabilities = capabilities;
        _ownsCredentials = ownsCredentials;
    }

    public ExecutionContextMode Mode { get; }

    public string Username { get; }

    public SessionCapabilities? Capabilities { get; internal set; }

    public ProtectedCredentials? Credentials { get; }

    public static UserExecutionSession CurrentProcess()
    {
        string currentUser = LinuxIdentityHelper.GetCurrentUsername();
        return new UserExecutionSession(ExecutionContextMode.CurrentProcess, currentUser, null, null);
    }

    public static UserExecutionSession ForUser(
        string username,
        ProtectedCredentials credentials,
        SessionCapabilities? capabilities = null)
    {
        PosixShellEscaper.ValidateUsername(username);
        ArgumentNullException.ThrowIfNull(credentials);
        credentials.ThrowIfDisposed();

        return new UserExecutionSession(ExecutionContextMode.UserSession, username, credentials, capabilities);
    }

    internal static UserExecutionSession CreateNonOwningView(
        string username,
        ProtectedCredentials credentials,
        SessionCapabilities capabilities)
    {
        return new UserExecutionSession(ExecutionContextMode.UserSession, username, credentials, capabilities, ownsCredentials: false);
    }

    /// <summary>
    /// Creates an independent owned clone of this session (including cloned credentials and capabilities)
    /// so background jobs can outlive caller session disposal.
    /// </summary>
    public UserExecutionSession CloneIndependent()
    {
        ThrowIfDisposed();

        if (Mode == ExecutionContextMode.CurrentProcess)
        {
            UserExecutionSession currentClone = CurrentProcess();
            if (Capabilities is not null)
            {
                currentClone.Capabilities = Capabilities with { };
            }

            return currentClone;
        }

        ProtectedCredentials? clonedCredentials = Credentials?.Clone();
        SessionCapabilities? copiedCapabilities = Capabilities is null ? null : Capabilities with { };
        return new UserExecutionSession(
            Mode,
            Username,
            clonedCredentials,
            copiedCapabilities,
            ownsCredentials: clonedCredentials is not null);
    }

    internal void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Credentials?.ThrowIfDisposed();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        if (_ownsCredentials)
        {
            Credentials?.Dispose();
        }

        _disposed = true;
    }

    public override string ToString() => $"{Mode}:{Username}";
}
