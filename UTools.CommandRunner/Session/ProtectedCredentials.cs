using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace UTools.CommandRunner.Session;

/// <summary>
/// Holds sensitive password characters in an in-memory buffer and zeroes them on disposal.
/// </summary>
public sealed class ProtectedCredentials : IDisposable
{
    private readonly Lock _sync = new();
    private readonly char[] _chars;
    private bool _disposed;

    public ProtectedCredentials(ReadOnlySpan<char> password)
    {
        _chars = new char[password.Length];
        password.CopyTo(_chars);
    }

    public ProtectedCredentials(string password)
        : this(ValidateAndGetSpan(password))
    {
    }

    private static ReadOnlySpan<char> ValidateAndGetSpan(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        return password.AsSpan();
    }

    public int GetUtf8ByteCountWithNewline()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return Encoding.UTF8.GetByteCount(_chars) + 1;
        }
    }

    /// <summary>
    /// Copies the stored password as UTF-8 bytes followed by a single '\n' byte.
    /// The caller is responsible for zeroing the returned buffer with CryptographicOperations.ZeroMemory.
    /// </summary>
    public byte[] CopyUtf8BytesWithNewline()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            int byteCount = Encoding.UTF8.GetByteCount(_chars);
            byte[] buffer = new byte[byteCount + 1];
            int written = Encoding.UTF8.GetBytes(_chars, buffer);
            buffer[written] = (byte)'\n';
            return buffer;
        }
    }

    /// <summary>
    /// Creates an independent copy of the protected credentials buffer for long-lived background tasks.
    /// </summary>
    public ProtectedCredentials Clone()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new ProtectedCredentials(_chars.AsSpan());
        }
    }

    public void ThrowIfDisposed()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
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

            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_chars.AsSpan()));
            _disposed = true;
        }
    }

    public override string ToString() => "[REDACTED]";
}
