namespace UTools.Web.Services;

/// <summary>
/// Server-wide brake for login attempts: limits concurrent PAM/su checks and delays failed attempts.
/// Per-circuit delays alone are trivially bypassed by opening new browser tabs.
/// </summary>
public sealed class LoginThrottle : IDisposable
{
    private static readonly TimeSpan FailureDelay = TimeSpan.FromSeconds(1.5);
    private readonly SemaphoreSlim _concurrency = new(2, 2);

    public async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> attempt, Func<T, bool> isSuccess, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        ArgumentNullException.ThrowIfNull(isSuccess);

        await _concurrency.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            T result = await attempt(ct).ConfigureAwait(false);
            if (!isSuccess(result))
            {
                // Hold the slot during the delay so brute force cannot be parallelised beyond the semaphore.
                await Task.Delay(FailureDelay, CancellationToken.None).ConfigureAwait(false);
            }

            return result;
        }
        finally
        {
            _concurrency.Release();
        }
    }

    public void Dispose() => _concurrency.Dispose();
}
