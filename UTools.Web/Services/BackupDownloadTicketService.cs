using System.Buffers.Text;
using System.Security.Cryptography;
using UTools.CommandRunner.Session;

namespace UTools.Web.Services;

/// <summary>
/// Issues short-lived, single-use URL-safe download tickets carrying an independent cloned execution session.
/// </summary>
public sealed class BackupDownloadTicketService : IDisposable
{
    public static readonly TimeSpan TicketTtl = TimeSpan.FromMinutes(2);

    private readonly Lock _sync = new();
    private readonly Dictionary<string, TicketEntry> _tickets = new(StringComparer.Ordinal);
    private int _activeDownloadsCount;
    private bool _disposed;

    public int ActiveDownloadsCount => Volatile.Read(ref _activeDownloadsCount);

    public IDisposable BeginDownloadScope()
    {
        Interlocked.Increment(ref _activeDownloadsCount);
        return new DownloadScope(this);
    }

    /// <summary>
    /// Issues a single-use download ticket for the given backup item and clones the caller's execution session.
    /// </summary>
    public string IssueTicket(UserExecutionSession callerSession, string backupId)
    {
        ArgumentNullException.ThrowIfNull(callerSession);
        ArgumentException.ThrowIfNullOrWhiteSpace(backupId);

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
        }

        List<UserExecutionSession>? expiredSessions = null;
        UserExecutionSession clonedSession = callerSession.CloneIndependent();

        try
        {
            Span<byte> randomBytes = stackalloc byte[32];
            RandomNumberGenerator.Fill(randomBytes);
            string token = Base64Url.EncodeToString(randomBytes);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var entry = new TicketEntry(clonedSession, backupId.Trim(), now + TicketTtl);

            lock (_sync)
            {
                if (_disposed)
                {
                    throw new ObjectDisposedException(nameof(BackupDownloadTicketService));
                }

                expiredSessions = CollectExpiredLocked(now);
                _tickets[token] = entry;
            }

            clonedSession = null!;
            return token;
        }
        finally
        {
            clonedSession?.Dispose();
            DisposeSessions(expiredSessions);
        }
    }

    /// <summary>
    /// Atomically removes and returns the ticket payload if valid and unexpired; otherwise returns null.
    /// </summary>
    public (UserExecutionSession ClonedSession, string BackupId)? ConsumeTicket(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        TicketEntry? entry = null;
        List<UserExecutionSession>? expiredSessions = null;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        lock (_sync)
        {
            if (_disposed)
            {
                return null;
            }

            if (_tickets.Remove(token.Trim(), out TicketEntry? found))
            {
                entry = found;
            }

            expiredSessions = CollectExpiredLocked(now);
        }

        DisposeSessions(expiredSessions);

        if (entry is null)
        {
            return null;
        }

        if (entry.ExpiresAtUtc <= now)
        {
            entry.ClonedSession.Dispose();
            return null;
        }

        return (entry.ClonedSession, entry.BackupId);
    }

    public void Dispose()
    {
        List<UserExecutionSession> remaining;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            remaining = new List<UserExecutionSession>(_tickets.Count);
            foreach (TicketEntry entry in _tickets.Values)
            {
                remaining.Add(entry.ClonedSession);
            }

            _tickets.Clear();
        }

        DisposeSessions(remaining);
    }

    private List<UserExecutionSession>? CollectExpiredLocked(DateTimeOffset now)
    {
        if (_tickets.Count == 0)
        {
            return null;
        }

        List<string>? expiredKeys = null;
        List<UserExecutionSession>? expiredSessions = null;

        foreach ((string key, TicketEntry entry) in _tickets)
        {
            if (entry.ExpiresAtUtc <= now)
            {
                expiredKeys ??= [];
                expiredSessions ??= [];
                expiredKeys.Add(key);
                expiredSessions.Add(entry.ClonedSession);
            }
        }

        if (expiredKeys is not null)
        {
            foreach (string key in expiredKeys)
            {
                _tickets.Remove(key);
            }
        }

        return expiredSessions;
    }

    private static void DisposeSessions(List<UserExecutionSession>? sessions)
    {
        if (sessions is null)
        {
            return;
        }

        foreach (UserExecutionSession session in sessions)
        {
            session.Dispose();
        }
    }

    private sealed class DownloadScope(BackupDownloadTicketService owner) : IDisposable
    {
        private int _disposedFlag;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposedFlag, 1) == 0)
            {
                Interlocked.Decrement(ref owner._activeDownloadsCount);
            }
        }
    }

    private sealed record TicketEntry(
        UserExecutionSession ClonedSession,
        string BackupId,
        DateTimeOffset ExpiresAtUtc);
}
