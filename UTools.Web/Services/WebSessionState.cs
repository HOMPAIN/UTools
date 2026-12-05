using UTools.CommandRunner.Session;

namespace UTools.Web.Services;

/// <summary>
/// Holds the authenticated Linux session of a single Blazor Server circuit.
/// Registered as scoped, so it lives exactly as long as the circuit; the password buffer is
/// zeroed on sign-out and when the circuit is disposed.
/// </summary>
public sealed class WebSessionState : IDisposable
{
    private readonly Lock _sync = new();
    private UserExecutionSession? _session;
    private SessionCapabilities? _capabilities;
    private bool _disposed;

    public event Action? Changed;

    public UserExecutionSession? Session
    {
        get { lock (_sync) { return _session; } }
    }

    public SessionCapabilities? Capabilities
    {
        get { lock (_sync) { return _capabilities; } }
    }

    public bool IsAuthenticated => Session is not null;

    public string? Username => Session?.Username;

    /// <summary>
    /// Takes ownership of an authenticated session. Any previous session is disposed.
    /// </summary>
    public void SignIn(UserExecutionSession session, SessionCapabilities? capabilities)
    {
        ArgumentNullException.ThrowIfNull(session);

        UserExecutionSession? previous;
        lock (_sync)
        {
            if (_disposed)
            {
                session.Dispose();
                throw new ObjectDisposedException(nameof(WebSessionState));
            }

            previous = _session;
            _session = session;
            _capabilities = capabilities ?? session.Capabilities;
        }

        if (!ReferenceEquals(previous, session))
        {
            previous?.Dispose();
        }

        Changed?.Invoke();
    }

    public void SignOut()
    {
        if (ClearSession())
        {
            Changed?.Invoke();
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        ClearSession();
        Changed = null;
    }

    private bool ClearSession()
    {
        UserExecutionSession? previous;
        lock (_sync)
        {
            previous = _session;
            _session = null;
            _capabilities = null;
        }

        previous?.Dispose();
        return previous is not null;
    }
}
