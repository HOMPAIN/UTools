using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Internal;

internal sealed record PtyExecutionOutcome(
    int ExitCode,
    bool MarkerSeen,
    string PreMarkerOutput,
    string PostMarkerOutput,
    string StdErr,
    TimeSpan Duration,
    bool TimedOut,
    bool Cancelled,
    bool StartCommandNotFound = false,
    bool StartPermissionDenied = false,
    string? StartErrorMessage = null);

internal sealed record PipeExecutionOutcome(
    int ExitCode,
    string StdOut,
    string StdErr,
    TimeSpan Duration,
    bool TimedOut,
    bool Cancelled,
    bool StartCommandNotFound = false,
    bool StartPermissionDenied = false,
    string? StartErrorMessage = null);

internal static class PtyCommandExecutor
{
    public const string SudoPromptMarker = "__UTOOLS_SUDO__:";
    public const string BeginMarker = "__UTOOLS_BEGIN__";
    public const string AuthOkMarker = "__UTOOLS_AUTH_OK__";

    public static async Task<PipeExecutionOutcome> ExecutePipeAsync(
        ProcessStartInfo psi,
        string? standardInput,
        bool isSensitiveInput,
        ProtectedCredentials? sudoCredentials,
        TimeSpan timeout,
        Action<CommandOutputChunk>? onOutput,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        using var process = new Process { StartInfo = psi };

        try
        {
            if (!process.Start())
            {
                return new PipeExecutionOutcome(-1, string.Empty, "Failed to start process.", sw.Elapsed, false, false);
            }
        }
        catch (Win32Exception ex)
        {
            sw.Stop();
            return new PipeExecutionOutcome(
                ex.NativeErrorCode == 2 ? 127 : (ex.NativeErrorCode == 13 ? 126 : -1),
                string.Empty,
                ex.Message,
                sw.Elapsed,
                false,
                false,
                StartCommandNotFound: ex.NativeErrorCode == 2,
                StartPermissionDenied: ex.NativeErrorCode == 13,
                StartErrorMessage: ex.Message);
        }
        catch (FileNotFoundException ex)
        {
            sw.Stop();
            return new PipeExecutionOutcome(127, string.Empty, ex.Message, sw.Elapsed, false, false, StartCommandNotFound: true, StartErrorMessage: ex.Message);
        }

        using var linkedCts = CreateExecutionCts(timeout, ct);
        CancellationToken linkedToken = linkedCts.Token;

        var sudoPromptTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var outSb = new StringBuilder();
        var errSb = new StringBuilder();

        Task readOutTask = ReadStreamToStringBuilderAsync(
            process.StandardOutput.BaseStream,
            outSb,
            markerToWatch: null,
            markerTcs: null,
            onOutput,
            isStdErr: false,
            stripMarker: null,
            linkedToken);
        Task readErrTask = ReadStreamToStringBuilderAsync(
            process.StandardError.BaseStream,
            errSb,
            sudoCredentials is not null ? SudoPromptMarker : null,
            sudoCredentials is not null ? sudoPromptTcs : null,
            onOutput,
            isStdErr: true,
            stripMarker: sudoCredentials is not null ? SudoPromptMarker : null,
            linkedToken);

        Task writeStdinTask = WritePipeStdinAsync(
            process,
            standardInput,
            isSensitiveInput,
            sudoCredentials,
            sudoPromptTcs,
            linkedToken);

        bool timedOut = false;
        bool cancelled = false;

        try
        {
            await process.WaitForExitAsync(linkedToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
            }
            else
            {
                timedOut = true;
            }

            TryKillProcessTree(process);
        }

        await DrainStreamTasksAsync(timedOut || cancelled, readOutTask, readErrTask, writeStdinTask).ConfigureAwait(false);
        sw.Stop();

        int exitCode = timedOut || cancelled ? -1 : SafeGetExitCode(process);
        return new PipeExecutionOutcome(
            exitCode,
            outSb.ToString(),
            errSb.ToString(),
            sw.Elapsed,
            timedOut,
            cancelled);
    }

    public static async Task<PtyExecutionOutcome> ExecutePtyAsync(
        string scriptCommand,
        ProtectedCredentials suCredentials,
        string readyMarker,
        ProtectedCredentials? sudoCredentials,
        string? standardInput,
        bool isSensitiveInput,
        IReadOnlyDictionary<string, string>? environment,
        bool forceEnglishLocale,
        TimeSpan timeout,
        Action<CommandOutputChunk>? onOutput,
        CancellationToken ct)
    {
        string scriptBinary = LinuxIdentityHelper.ResolveSystemBinary("script", "/usr/bin/script", "/bin/script");
        var psi = new ProcessStartInfo
        {
            FileName = scriptBinary,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("-q");
        psi.ArgumentList.Add("-e");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(scriptCommand);
        psi.ArgumentList.Add("/dev/null");

        ApplyEnvironment(psi, environment, forceEnglishLocale, defaultTermDumb: true);

        var sw = Stopwatch.StartNew();
        using var process = new Process { StartInfo = psi };

        try
        {
            if (!process.Start())
            {
                return new PtyExecutionOutcome(-1, false, string.Empty, string.Empty, "Failed to start /usr/bin/script.", sw.Elapsed, false, false);
            }
        }
        catch (Win32Exception ex)
        {
            sw.Stop();
            return new PtyExecutionOutcome(
                ex.NativeErrorCode == 2 ? 127 : (ex.NativeErrorCode == 13 ? 126 : -1),
                false,
                string.Empty,
                string.Empty,
                ex.Message,
                sw.Elapsed,
                false,
                false,
                StartCommandNotFound: ex.NativeErrorCode == 2,
                StartPermissionDenied: ex.NativeErrorCode == 13,
                StartErrorMessage: ex.Message);
        }
        catch (FileNotFoundException ex)
        {
            sw.Stop();
            return new PtyExecutionOutcome(127, false, string.Empty, string.Empty, ex.Message, sw.Elapsed, false, false, StartCommandNotFound: true, StartErrorMessage: ex.Message);
        }

        using var linkedCts = CreateExecutionCts(timeout, ct);
        CancellationToken linkedToken = linkedCts.Token;

        int promptTimeoutMs = timeout == Timeout.InfiniteTimeSpan
            ? 5000
            : (int)Math.Min(5000, Math.Max(1, timeout.TotalMilliseconds));

        var suPromptTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var markerSeenTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var preMarkerSb = new StringBuilder();
        var postMarkerSb = new StringBuilder();
        var errSb = new StringBuilder();
        bool markerSeen = false;
        bool promptTimedOut = false;
        StreamingMarkerFilter? postMarkerFilter = onOutput is not null
            ? new StreamingMarkerFilter(
                sudoCredentials is not null ? SudoPromptMarker : null,
                text => SafeEmitOutput(onOutput, text, isStdErr: false))
            : null;

        Task readOutTask = Task.Run(async () =>
        {
            byte[] byteBuf = new byte[4096];
            char[] charBuf = new char[Encoding.UTF8.GetMaxCharCount(byteBuf.Length)];
            Decoder decoder = Encoding.UTF8.GetDecoder();
            bool suPromptSignaled = false;

            try
            {
                Stream stdoutStream = process.StandardOutput.BaseStream;
                while (true)
                {
                    int bytesRead = await stdoutStream.ReadAsync(byteBuf, linkedToken).ConfigureAwait(false);
                    if (bytesRead == 0)
                    {
                        int finalChars = decoder.GetChars(Array.Empty<byte>(), 0, 0, charBuf, 0, flush: true);
                        if (finalChars > 0)
                        {
                            ProcessPtyDecodedChunk(
                                charBuf.AsSpan(0, finalChars),
                                readyMarker,
                                preMarkerSb,
                                postMarkerSb,
                                ref markerSeen,
                                ref suPromptSignaled,
                                suPromptTcs,
                                markerSeenTcs,
                                postMarkerFilter);
                        }

                        break;
                    }

                    int charsDecoded = decoder.GetChars(byteBuf, 0, bytesRead, charBuf, 0, flush: false);
                    if (charsDecoded > 0)
                    {
                        ProcessPtyDecodedChunk(
                            charBuf.AsSpan(0, charsDecoded),
                            readyMarker,
                            preMarkerSb,
                            postMarkerSb,
                            ref markerSeen,
                            ref suPromptSignaled,
                            suPromptTcs,
                            markerSeenTcs,
                            postMarkerFilter);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                // Stream closed or cancelled.
            }
            finally
            {
                if (markerSeen)
                {
                    postMarkerFilter?.Flush();
                }

                suPromptTcs.TrySetResult(false);
                markerSeenTcs.TrySetResult(markerSeen);
            }
        }, CancellationToken.None);

        Task readErrTask = ReadStreamToStringBuilderAsync(
            process.StandardError.BaseStream,
            errSb,
            markerToWatch: null,
            markerTcs: null,
            onOutput,
            isStdErr: true,
            stripMarker: sudoCredentials is not null ? SudoPromptMarker : null,
            linkedToken);

        Task stdinTask = Task.Run(async () =>
        {
            try
            {
                using var promptWaitCts = CancellationTokenSource.CreateLinkedTokenSource(linkedToken);
                promptWaitCts.CancelAfter(promptTimeoutMs);

                bool suPrompted;
                try
                {
                    suPrompted = await suPromptTcs.Task.WaitAsync(promptWaitCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!linkedToken.IsCancellationRequested)
                {
                    promptTimedOut = true;
                    TryKillProcessTree(process);
                    return;
                }

                if (suPrompted)
                {
                    byte[] suPassBytes = suCredentials.CopyUtf8BytesWithNewline();
                    try
                    {
                        await process.StandardInput.BaseStream.WriteAsync(suPassBytes, linkedToken).ConfigureAwait(false);
                        await process.StandardInput.BaseStream.FlushAsync(linkedToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(suPassBytes);
                    }
                }

                bool gotMarker = await markerSeenTcs.Task.WaitAsync(linkedToken).ConfigureAwait(false);
                if (!gotMarker)
                {
                    return;
                }

                if (sudoCredentials is not null)
                {
                    byte[] sudoPassBytes = sudoCredentials.CopyUtf8BytesWithNewline();
                    try
                    {
                        await process.StandardInput.BaseStream.WriteAsync(sudoPassBytes, linkedToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(sudoPassBytes);
                    }

                    if (standardInput is not null)
                    {
                        await WriteUtf8InputAsync(process.StandardInput.BaseStream, standardInput, isSensitiveInput, linkedToken).ConfigureAwait(false);
                    }

                    await process.StandardInput.BaseStream.FlushAsync(linkedToken).ConfigureAwait(false);
                }
                else if (standardInput is not null)
                {
                    await WriteUtf8InputAsync(process.StandardInput.BaseStream, standardInput, isSensitiveInput, linkedToken).ConfigureAwait(false);
                    await process.StandardInput.BaseStream.FlushAsync(linkedToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                // Process exited early or cancelled.
            }
        }, CancellationToken.None);

        bool timedOut = false;
        bool cancelled = false;

        try
        {
            await process.WaitForExitAsync(linkedToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            if (ct.IsCancellationRequested)
            {
                cancelled = true;
            }
            else
            {
                timedOut = true;
            }

            TryKillProcessTree(process);
        }

        await DrainStreamTasksAsync(timedOut || cancelled || promptTimedOut, readOutTask, readErrTask, stdinTask).ConfigureAwait(false);
        sw.Stop();

        if (promptTimedOut && !cancelled)
        {
            timedOut = true;
        }

        int exitCode = timedOut || cancelled ? -1 : SafeGetExitCode(process);
        return new PtyExecutionOutcome(
            exitCode,
            markerSeen,
            preMarkerSb.ToString(),
            postMarkerSb.ToString(),
            errSb.ToString(),
            sw.Elapsed,
            timedOut,
            cancelled);
    }

    public static void ApplyEnvironment(
        ProcessStartInfo psi,
        IReadOnlyDictionary<string, string>? environment,
        bool forceEnglishLocale,
        bool defaultTermDumb = false)
    {
        if (defaultTermDumb)
        {
            psi.Environment["TERM"] = "dumb";
        }

        if (forceEnglishLocale)
        {
            psi.Environment["LC_ALL"] = "C.UTF-8";
            psi.Environment["LANG"] = "C.UTF-8";
        }

        if (environment is not null)
        {
            foreach (var (key, value) in environment)
            {
                if (string.IsNullOrEmpty(key) || key.Contains('=') || key.Contains('\0'))
                {
                    throw new ArgumentException($"Invalid environment variable name '{key}'.", nameof(environment));
                }

                if (value.Contains('\0'))
                {
                    throw new ArgumentException($"Environment variable '{key}' value contains null character.", nameof(environment));
                }

                psi.Environment[key] = value;
            }
        }
    }

    private static void ProcessPtyDecodedChunk(
        ReadOnlySpan<char> chunk,
        string readyMarker,
        StringBuilder preMarkerSb,
        StringBuilder postMarkerSb,
        ref bool markerSeen,
        ref bool suPromptSignaled,
        TaskCompletionSource<bool> suPromptTcs,
        TaskCompletionSource<bool> markerSeenTcs,
        StreamingMarkerFilter? postMarkerFilter)
    {
        if (!markerSeen)
        {
            preMarkerSb.Append(chunk);

            if (TryExtractReadyMarker(preMarkerSb, readyMarker, out string preDiag, out string remainder))
            {
                preMarkerSb.Clear();
                preMarkerSb.Append(preDiag);
                markerSeen = true;
                postMarkerSb.Append(remainder);

                suPromptTcs.TrySetResult(false);
                markerSeenTcs.TrySetResult(true);

                if (remainder.Length > 0)
                {
                    postMarkerFilter?.Push(remainder.AsSpan());
                }

                return;
            }

            if (!suPromptSignaled && ContainsChar(preMarkerSb, ':'))
            {
                suPromptSignaled = true;
                suPromptTcs.TrySetResult(true);
            }
        }
        else
        {
            postMarkerSb.Append(chunk);
            postMarkerFilter?.Push(chunk);
        }
    }

    private static bool TryExtractReadyMarker(
        StringBuilder sb,
        string readyMarker,
        out string preDiag,
        out string remainder)
    {
        int idx = IndexOfOrdinal(sb, readyMarker, 0);
        if (idx < 0)
        {
            preDiag = string.Empty;
            remainder = string.Empty;
            return false;
        }

        int afterMarker = idx + readyMarker.Length;
        if (afterMarker >= sb.Length)
        {
            preDiag = string.Empty;
            remainder = string.Empty;
            return false;
        }

        int endIdx;
        if (sb[afterMarker] == '\r')
        {
            if (afterMarker + 1 >= sb.Length)
            {
                preDiag = string.Empty;
                remainder = string.Empty;
                return false;
            }

            endIdx = sb[afterMarker + 1] == '\n' ? afterMarker + 2 : afterMarker + 1;
        }
        else if (sb[afterMarker] == '\n')
        {
            endIdx = afterMarker + 1;
        }
        else
        {
            endIdx = afterMarker;
        }

        preDiag = sb.ToString(0, idx);
        remainder = sb.ToString(endIdx, sb.Length - endIdx);
        return true;
    }

    private static bool ContainsChar(StringBuilder sb, char c)
    {
        for (int i = 0; i < sb.Length; i++)
        {
            if (sb[i] == c)
            {
                return true;
            }
        }

        return false;
    }

    private static int IndexOfOrdinal(StringBuilder sb, string value, int startIndex)
    {
        if (value.Length == 0)
        {
            return startIndex;
        }

        int limit = sb.Length - value.Length;
        for (int i = startIndex; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < value.Length; j++)
            {
                if (sb[i + j] != value[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return i;
            }
        }

        return -1;
    }

    private static async Task ReadStreamToStringBuilderAsync(
        Stream stream,
        StringBuilder sb,
        string? markerToWatch,
        TaskCompletionSource<bool>? markerTcs,
        Action<CommandOutputChunk>? onOutput,
        bool isStdErr,
        string? stripMarker,
        CancellationToken ct)
    {
        byte[] byteBuf = new byte[4096];
        char[] charBuf = new char[Encoding.UTF8.GetMaxCharCount(byteBuf.Length)];
        Decoder decoder = Encoding.UTF8.GetDecoder();
        bool markerSignaled = false;
        StreamingMarkerFilter? outputFilter = onOutput is not null
            ? new StreamingMarkerFilter(stripMarker, text => SafeEmitOutput(onOutput, text, isStdErr))
            : null;

        try
        {
            while (true)
            {
                int bytesRead = await stream.ReadAsync(byteBuf, ct).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    int finalChars = decoder.GetChars(Array.Empty<byte>(), 0, 0, charBuf, 0, flush: true);
                    if (finalChars > 0)
                    {
                        ReadOnlySpan<char> finalSpan = charBuf.AsSpan(0, finalChars);
                        AppendAndCheckMarker(sb, finalSpan, markerToWatch, markerTcs, ref markerSignaled);
                        outputFilter?.Push(finalSpan);
                    }

                    break;
                }

                int charsDecoded = decoder.GetChars(byteBuf, 0, bytesRead, charBuf, 0, flush: false);
                if (charsDecoded > 0)
                {
                    ReadOnlySpan<char> decodedSpan = charBuf.AsSpan(0, charsDecoded);
                    AppendAndCheckMarker(sb, decodedSpan, markerToWatch, markerTcs, ref markerSignaled);
                    outputFilter?.Push(decodedSpan);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Stream closed or cancelled.
        }
        finally
        {
            outputFilter?.Flush();
            markerTcs?.TrySetResult(false);
        }
    }

    private static void SafeEmitOutput(Action<CommandOutputChunk>? onOutput, string text, bool isStdErr)
    {
        if (onOutput is null || string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            onOutput(new CommandOutputChunk(text, isStdErr));
        }
        catch
        {
            // Never let a faulty subscriber interrupt stream draining or credential cleanup.
        }
    }

    private sealed class StreamingMarkerFilter
    {
        private readonly string? _marker;
        private readonly Action<string> _emit;
        private readonly StringBuilder _buffer = new();

        public StreamingMarkerFilter(string? marker, Action<string> emit)
        {
            _marker = string.IsNullOrEmpty(marker) ? null : marker;
            _emit = emit;
        }

        public void Push(ReadOnlySpan<char> chunk)
        {
            if (chunk.IsEmpty)
            {
                return;
            }

            if (_marker is null)
            {
                _emit(chunk.ToString());
                return;
            }

            _buffer.Append(chunk);

            while (true)
            {
                int idx = IndexOfOrdinal(_buffer, _marker, 0);
                if (idx < 0)
                {
                    break;
                }

                if (idx > 0)
                {
                    _emit(_buffer.ToString(0, idx));
                }

                _buffer.Remove(0, idx + _marker.Length);
            }

            if (_buffer.Length == 0)
            {
                return;
            }

            int maxSuffixLen = Math.Min(_buffer.Length, _marker.Length - 1);
            int heldSuffixLen = 0;
            for (int k = maxSuffixLen; k >= 1; k--)
            {
                bool suffixMatches = true;
                int start = _buffer.Length - k;
                for (int i = 0; i < k; i++)
                {
                    if (_buffer[start + i] != _marker[i])
                    {
                        suffixMatches = false;
                        break;
                    }
                }

                if (suffixMatches)
                {
                    heldSuffixLen = k;
                    break;
                }
            }

            int emitLen = _buffer.Length - heldSuffixLen;
            if (emitLen > 0)
            {
                _emit(_buffer.ToString(0, emitLen));
                _buffer.Remove(0, emitLen);
            }
        }

        public void Flush()
        {
            if (_buffer.Length > 0)
            {
                _emit(_buffer.ToString());
                _buffer.Clear();
            }
        }
    }

    private static void AppendAndCheckMarker(
        StringBuilder sb,
        ReadOnlySpan<char> chars,
        string? markerToWatch,
        TaskCompletionSource<bool>? markerTcs,
        ref bool markerSignaled)
    {
        int prevLen = sb.Length;
        sb.Append(chars);

        if (markerToWatch is not null && markerTcs is not null && !markerSignaled)
        {
            int start = Math.Max(0, prevLen - markerToWatch.Length);
            if (IndexOfOrdinal(sb, markerToWatch, start) >= 0)
            {
                markerSignaled = true;
                markerTcs.TrySetResult(true);
            }
        }
    }

    private static async Task WritePipeStdinAsync(
        Process process,
        string? standardInput,
        bool isSensitiveInput,
        ProtectedCredentials? sudoCredentials,
        TaskCompletionSource<bool> promptTcs,
        CancellationToken ct)
    {
        try
        {
            if (sudoCredentials is not null)
            {
                bool prompted = await promptTcs.Task.WaitAsync(ct).ConfigureAwait(false);
                if (prompted)
                {
                    byte[] passBytes = sudoCredentials.CopyUtf8BytesWithNewline();
                    try
                    {
                        await process.StandardInput.BaseStream.WriteAsync(passBytes, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(passBytes);
                    }

                    if (standardInput is not null)
                    {
                        await WriteUtf8InputAsync(process.StandardInput.BaseStream, standardInput, isSensitiveInput, ct).ConfigureAwait(false);
                    }

                    await process.StandardInput.BaseStream.FlushAsync(ct).ConfigureAwait(false);
                }
            }
            else if (standardInput is not null)
            {
                await WriteUtf8InputAsync(process.StandardInput.BaseStream, standardInput, isSensitiveInput, ct).ConfigureAwait(false);
                await process.StandardInput.BaseStream.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Child exited early or operation was cancelled.
        }
        finally
        {
            TryCloseStdin(process);
        }
    }

    private static async Task WriteUtf8InputAsync(
        Stream stdinStream,
        string standardInput,
        bool isSensitiveInput,
        CancellationToken ct)
    {
        byte[] inputBytes = Encoding.UTF8.GetBytes(standardInput);
        try
        {
            if (inputBytes.Length > 0)
            {
                await stdinStream.WriteAsync(inputBytes, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            if (isSensitiveInput)
            {
                CryptographicOperations.ZeroMemory(inputBytes);
            }
        }
    }

    private static CancellationTokenSource CreateExecutionCts(TimeSpan timeout, CancellationToken ct)
    {
        var linkedCts = ct.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(ct)
            : new CancellationTokenSource();

        if (timeout != Timeout.InfiniteTimeSpan)
        {
            linkedCts.CancelAfter(timeout);
        }

        return linkedCts;
    }

    private static async Task DrainStreamTasksAsync(bool wasAborted, params Task[] tasks)
    {
        Task all = Task.WhenAll(tasks);
        if (wasAborted)
        {
            await Task.WhenAny(all, Task.Delay(500)).ConfigureAwait(false);
        }
        else
        {
            await all.ConfigureAwait(false);
        }
    }

    private static int SafeGetExitCode(Process process)
    {
        try
        {
            return process.ExitCode;
        }
        catch
        {
            return -1;
        }
    }

    private static void TryCloseStdin(Process process)
    {
        try
        {
            process.StandardInput.Close();
        }
        catch
        {
            // Ignore errors closing stdin on exited process.
        }
    }

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Ignore race if process already exited.
        }
    }
}
