using System.Diagnostics;
using System.Globalization;
using System.Text;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Internal;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Execution;

/// <summary>
/// Executes Linux utilities using direct ProcessStartInfo, runuser, su (via /usr/bin/script PTY), and sudo.
/// </summary>
public sealed class LinuxCommandRunner : ILinuxCommandRunner
{
    public async Task<CommandResult> ExecuteAsync(
        CommandRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        ValidateRequest(request);
        session.ThrowIfDisposed();

        if (!OperatingSystem.IsLinux())
        {
            return new CommandResult(
                -1,
                string.Empty,
                "LinuxCommandRunner requires Linux OS.",
                TimeSpan.Zero,
                CommandFailureKind.NonZeroExit);
        }

        if (ct.IsCancellationRequested)
        {
            return new CommandResult(
                -1,
                string.Empty,
                "Command execution was cancelled.",
                TimeSpan.Zero,
                CommandFailureKind.Cancelled);
        }

        bool isHostRoot = LinuxIdentityHelper.IsRunningAsRoot();
        string currentUser = LinuxIdentityHelper.GetCurrentUsername();

        return request.PrivilegeMode switch
        {
            CommandPrivilegeMode.CurrentProcess => await ExecuteDirectPipeAsync(
                request.Executable,
                request.Arguments,
                request,
                sudoCredentials: null,
                ct).ConfigureAwait(false),

            CommandPrivilegeMode.AsSessionUser => await ExecuteAsSessionUserAsync(
                request.Executable,
                request.Arguments,
                request,
                session,
                isHostRoot,
                currentUser,
                sudoCredentials: null,
                ct).ConfigureAwait(false),

            CommandPrivilegeMode.RequireSudo => await ExecuteWithSudoAsync(
                request,
                session,
                isHostRoot,
                currentUser,
                ct).ConfigureAwait(false),

            _ => throw new ArgumentOutOfRangeException(nameof(request), $"Unsupported privilege mode: {request.PrivilegeMode}.")
        };
    }

    private async Task<CommandResult> ExecuteAsSessionUserAsync(
        string executable,
        IReadOnlyList<string> arguments,
        CommandRequest request,
        UserExecutionSession session,
        bool isHostRoot,
        string currentUser,
        ProtectedCredentials? sudoCredentials,
        CancellationToken ct)
    {
        if (session.Mode == ExecutionContextMode.CurrentProcess ||
            string.Equals(session.Username, currentUser, StringComparison.Ordinal))
        {
            return await ExecuteDirectPipeAsync(
                executable,
                arguments,
                request,
                sudoCredentials,
                ct).ConfigureAwait(false);
        }

        PosixShellEscaper.ValidateUsername(session.Username);

        if (isHostRoot)
        {
            string runuserBinary = LinuxIdentityHelper.ResolveSystemBinary("runuser", "/usr/sbin/runuser", "/sbin/runuser");
            var runuserArgs = new List<string>(arguments.Count + 3)
            {
                "-u",
                session.Username,
                "--",
                executable
            };
            runuserArgs.AddRange(arguments);

            return await ExecuteDirectPipeAsync(
                runuserBinary,
                runuserArgs,
                request,
                sudoCredentials,
                ct).ConfigureAwait(false);
        }

        if (session.Credentials is null)
        {
            return new CommandResult(
                -1,
                string.Empty,
                $"Session credentials are required to switch to user '{session.Username}'.",
                TimeSpan.Zero,
                CommandFailureKind.AuthenticationFailed);
        }

        session.Credentials.ThrowIfDisposed();

        long totalInputBytes = 0;
        if (sudoCredentials is not null)
        {
            totalInputBytes += sudoCredentials.GetUtf8ByteCountWithNewline();
        }

        if (request.StandardInput is not null)
        {
            totalInputBytes += Encoding.UTF8.GetByteCount(request.StandardInput);
        }

        string suBinary = LinuxIdentityHelper.ResolveSystemBinary("su", "/bin/su", "/usr/bin/su");
        string shScript = BuildSuInnerScript(executable, arguments, request, totalInputBytes);
        string suCmd = $"{PosixShellEscaper.EscapeSingleQuoted(suBinary)} -s /bin/sh {PosixShellEscaper.EscapeSingleQuoted(session.Username)} -c {PosixShellEscaper.EscapeSingleQuoted(shScript)}";

        PtyExecutionOutcome pty = await PtyCommandExecutor.ExecutePtyAsync(
            suCmd,
            session.Credentials,
            PtyCommandExecutor.BeginMarker,
            sudoCredentials,
            request.StandardInput,
            request.IsSensitiveInput,
            request.Environment,
            request.ForceEnglishLocale,
            request.Timeout,
            request.OnOutput,
            ct).ConfigureAwait(false);

        return BuildResultFromPty(pty, request.PrivilegeMode);
    }

    private async Task<CommandResult> ExecuteWithSudoAsync(
        CommandRequest request,
        UserExecutionSession session,
        bool isHostRoot,
        string currentUser,
        CancellationToken ct)
    {
        string sudoBinary = LinuxIdentityHelper.ResolveSystemBinary("sudo", "/usr/bin/sudo", "/bin/sudo");

        if (session.Mode == ExecutionContextMode.CurrentProcess)
        {
            if (isHostRoot)
            {
                return await ExecuteDirectPipeAsync(
                    request.Executable,
                    request.Arguments,
                    request,
                    sudoCredentials: null,
                    ct).ConfigureAwait(false);
            }

            var sudoArgs = BuildSudoArguments(noPassword: true, request.Executable, request.Arguments);
            return await ExecuteDirectPipeAsync(
                sudoBinary,
                sudoArgs,
                request,
                sudoCredentials: null,
                ct).ConfigureAwait(false);
        }

        if (string.Equals(session.Username, "root", StringComparison.Ordinal))
        {
            if (isHostRoot)
            {
                return await ExecuteDirectPipeAsync(
                    request.Executable,
                    request.Arguments,
                    request,
                    sudoCredentials: null,
                    ct).ConfigureAwait(false);
            }

            return await ExecuteAsSessionUserAsync(
                request.Executable,
                request.Arguments,
                request,
                session,
                isHostRoot,
                currentUser,
                sudoCredentials: null,
                ct).ConfigureAwait(false);
        }

        bool canSudoNoPassword;
        if (session.Capabilities is not null)
        {
            canSudoNoPassword = session.Capabilities.CanSudoNoPassword;
        }
        else
        {
            TimeSpan probeTimeout = request.Timeout == Timeout.InfiniteTimeSpan
                ? TimeSpan.FromSeconds(5)
                : TimeSpan.FromMilliseconds(Math.Min(5000, Math.Max(500, request.Timeout.TotalMilliseconds)));

            var probeRequest = new CommandRequest
            {
                Executable = sudoBinary,
                Arguments = ["-n", "true"],
                PrivilegeMode = CommandPrivilegeMode.AsSessionUser,
                ForceEnglishLocale = true,
                Timeout = probeTimeout
            };

            CommandResult probe = await ExecuteAsSessionUserAsync(
                probeRequest.Executable,
                probeRequest.Arguments,
                probeRequest,
                session,
                isHostRoot,
                currentUser,
                sudoCredentials: null,
                ct).ConfigureAwait(false);

            if (probe.FailureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.TimedOut or CommandFailureKind.Cancelled)
            {
                return probe with { StdOut = string.Empty };
            }

            canSudoNoPassword = probe.IsSuccess;
        }

        if (canSudoNoPassword)
        {
            var sudoArgs = BuildSudoArguments(noPassword: true, request.Executable, request.Arguments);
            return await ExecuteAsSessionUserAsync(
                sudoBinary,
                sudoArgs,
                request,
                session,
                isHostRoot,
                currentUser,
                sudoCredentials: null,
                ct).ConfigureAwait(false);
        }

        if (session.Credentials is null)
        {
            return new CommandResult(
                -1,
                string.Empty,
                $"Session credentials are required to run sudo for user '{session.Username}'.",
                TimeSpan.Zero,
                CommandFailureKind.AuthenticationFailed);
        }

        session.Credentials.ThrowIfDisposed();

        var sudoPassArgs = BuildSudoArguments(noPassword: false, request.Executable, request.Arguments);
        return await ExecuteAsSessionUserAsync(
            sudoBinary,
            sudoPassArgs,
            request,
            session,
            isHostRoot,
            currentUser,
            sudoCredentials: session.Credentials,
            ct).ConfigureAwait(false);
    }

    private static async Task<CommandResult> ExecuteDirectPipeAsync(
        string executable,
        IReadOnlyList<string> arguments,
        CommandRequest request,
        ProtectedCredentials? sudoCredentials,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory))
        {
            psi.WorkingDirectory = request.WorkingDirectory;
        }

        foreach (string arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        PtyCommandExecutor.ApplyEnvironment(psi, request.Environment, request.ForceEnglishLocale);

        PipeExecutionOutcome outcome = await PtyCommandExecutor.ExecutePipeAsync(
            psi,
            request.StandardInput,
            request.IsSensitiveInput,
            sudoCredentials,
            request.Timeout,
            request.OnOutput,
            ct).ConfigureAwait(false);

        return BuildResultFromPipe(outcome, request.PrivilegeMode);
    }

    private static List<string> BuildSudoArguments(bool noPassword, string executable, IReadOnlyList<string> arguments)
    {
        var list = new List<string>(arguments.Count + 6);
        if (noPassword)
        {
            list.Add("-n");
        }
        else
        {
            list.Add("-S");
            list.Add("-k");
            list.Add("-p");
            list.Add(PtyCommandExecutor.SudoPromptMarker);
        }

        list.Add("--");
        list.Add(executable);
        list.AddRange(arguments);
        return list;
    }

    private static string BuildSuInnerScript(
        string executable,
        IReadOnlyList<string> arguments,
        CommandRequest request,
        long totalInputBytes)
    {
        var sb = new StringBuilder();
        sb.Append("stty raw -echo 2>/dev/null; ");

        if (request.ForceEnglishLocale)
        {
            sb.Append("export LC_ALL=C.UTF-8 LANG=C.UTF-8; ");
        }

        if (request.Environment is not null)
        {
            foreach (var (key, value) in request.Environment)
            {
                if (PosixShellEscaper.IsValidEnvironmentVariableName(key))
                {
                    sb.Append("export ");
                    sb.Append(key);
                    sb.Append('=');
                    sb.Append(PosixShellEscaper.EscapeSingleQuoted(value));
                    sb.Append("; ");
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory))
        {
            sb.Append("cd ");
            sb.Append(PosixShellEscaper.EscapeSingleQuoted(request.WorkingDirectory));
            sb.Append(" || exit $?; ");
        }

        sb.Append("printf '");
        sb.Append(PtyCommandExecutor.BeginMarker);
        sb.Append("\\n'; ");

        string escapedCmd = PosixShellEscaper.JoinCommand(executable, arguments);
        if (totalInputBytes == 0)
        {
            sb.Append("exec </dev/null ");
            sb.Append(escapedCmd);
        }
        else
        {
            sb.Append("head -c ");
            sb.Append(totalInputBytes.ToString(CultureInfo.InvariantCulture));
            sb.Append(" | exec ");
            sb.Append(escapedCmd);
        }

        return sb.ToString();
    }

    private static CommandResult BuildResultFromPipe(PipeExecutionOutcome outcome, CommandPrivilegeMode privilegeMode)
    {
        string stdErr = CleanSudoMarkers(outcome.StdErr);

        if (outcome.StartCommandNotFound)
        {
            return new CommandResult(127, string.Empty, stdErr, outcome.Duration, CommandFailureKind.CommandNotFound);
        }

        if (outcome.StartPermissionDenied)
        {
            return new CommandResult(126, string.Empty, stdErr, outcome.Duration, CommandFailureKind.PermissionDenied);
        }

        if (outcome.TimedOut)
        {
            return new CommandResult(outcome.ExitCode, outcome.StdOut, stdErr, outcome.Duration, CommandFailureKind.TimedOut);
        }

        if (outcome.Cancelled)
        {
            return new CommandResult(outcome.ExitCode, outcome.StdOut, stdErr, outcome.Duration, CommandFailureKind.Cancelled);
        }

        CommandFailureKind failureKind = ClassifyFailure(outcome.ExitCode, outcome.StdOut, stdErr, privilegeMode, isPty: false);
        return new CommandResult(outcome.ExitCode, outcome.StdOut, stdErr, outcome.Duration, failureKind);
    }

    private static CommandResult BuildResultFromPty(PtyExecutionOutcome outcome, CommandPrivilegeMode privilegeMode)
    {
        string stdErr = CleanSudoMarkers(outcome.StdErr);
        string stdOut = CleanSudoMarkers(outcome.PostMarkerOutput);

        if (outcome.StartCommandNotFound)
        {
            return new CommandResult(127, string.Empty, stdErr, outcome.Duration, CommandFailureKind.CommandNotFound);
        }

        if (outcome.StartPermissionDenied)
        {
            return new CommandResult(126, string.Empty, stdErr, outcome.Duration, CommandFailureKind.PermissionDenied);
        }

        if (outcome.TimedOut)
        {
            return new CommandResult(outcome.ExitCode, stdOut, stdErr, outcome.Duration, CommandFailureKind.TimedOut);
        }

        if (outcome.Cancelled)
        {
            return new CommandResult(outcome.ExitCode, stdOut, stdErr, outcome.Duration, CommandFailureKind.Cancelled);
        }

        if (!outcome.MarkerSeen && outcome.ExitCode != 0)
        {
            string diag = FormatPreMarkerDiagnostic(outcome.PreMarkerOutput, stdErr);
            return new CommandResult(outcome.ExitCode, string.Empty, diag, outcome.Duration, CommandFailureKind.AuthenticationFailed);
        }

        CommandFailureKind failureKind = ClassifyFailure(outcome.ExitCode, stdOut, stdErr, privilegeMode, isPty: true);

        if (failureKind is CommandFailureKind.AuthenticationFailed or CommandFailureKind.PermissionDenied &&
            string.IsNullOrWhiteSpace(stdErr) &&
            !string.IsNullOrWhiteSpace(stdOut))
        {
            stdErr = stdOut.TrimStart('\r', '\n');
            stdOut = string.Empty;
        }

        return new CommandResult(outcome.ExitCode, stdOut, stdErr, outcome.Duration, failureKind);
    }

    private static string CleanSudoMarkers(string text)
    {
        if (string.IsNullOrEmpty(text) || !text.Contains(PtyCommandExecutor.SudoPromptMarker, StringComparison.Ordinal))
        {
            return text;
        }

        string cleaned = text.Replace(PtyCommandExecutor.SudoPromptMarker, string.Empty, StringComparison.Ordinal);
        return cleaned.TrimStart('\r', '\n');
    }

    private static string FormatPreMarkerDiagnostic(string preMarkerOutput, string stdErr)
    {
        var lines = preMarkerOutput
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim('\r', ' '))
            .Where(line => !string.IsNullOrEmpty(line) &&
                           !string.Equals(line, "Password:", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        string preDiag = string.Join('\n', lines);
        if (string.IsNullOrWhiteSpace(stdErr))
        {
            return preDiag;
        }

        if (string.IsNullOrWhiteSpace(preDiag))
        {
            return stdErr;
        }

        return $"{preDiag}\n{stdErr}";
    }

    private static CommandFailureKind ClassifyFailure(
        int exitCode,
        string stdOut,
        string stdErr,
        CommandPrivilegeMode privilegeMode,
        bool isPty)
    {
        if (exitCode == 0)
        {
            return CommandFailureKind.None;
        }

        if (exitCode == 127)
        {
            return CommandFailureKind.CommandNotFound;
        }

        string diagnostic = isPty && privilegeMode == CommandPrivilegeMode.RequireSudo
            ? $"{stdErr}\n{stdOut}"
            : stdErr;

        if (ContainsAnyIgnoreCase(
                diagnostic,
                "incorrect password",
                "sorry, try again",
                "incorrect password attempts",
                "authentication failure"))
        {
            return CommandFailureKind.AuthenticationFailed;
        }

        if (ContainsAnyIgnoreCase(
                diagnostic,
                "is not in the sudoers file",
                "a password is required",
                "not allowed to execute",
                "may not run sudo",
                "permission denied",
                "operation not permitted"))
        {
            return CommandFailureKind.PermissionDenied;
        }

        if (ContainsAnyIgnoreCase(diagnostic, "command not found") ||
            (ContainsAnyIgnoreCase(diagnostic, "failed to execute") &&
             ContainsAnyIgnoreCase(diagnostic, "no such file or directory")))
        {
            return CommandFailureKind.CommandNotFound;
        }

        return CommandFailureKind.NonZeroExit;
    }

    private static bool ContainsAnyIgnoreCase(string text, params string[] patterns)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        foreach (string pattern in patterns)
        {
            if (text.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void ValidateRequest(CommandRequest request)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Executable);
        if (request.Executable.Contains('\0'))
        {
            throw new ArgumentException("Executable path cannot contain null characters.", nameof(request));
        }

        ArgumentNullException.ThrowIfNull(request.Arguments);
        foreach (string arg in request.Arguments)
        {
            if (arg is null)
            {
                throw new ArgumentException("Arguments collection cannot contain null elements.", nameof(request));
            }

            if (arg.Contains('\0'))
            {
                throw new ArgumentException("Command argument cannot contain null characters.", nameof(request));
            }
        }

        if (request.WorkingDirectory is not null && request.WorkingDirectory.Contains('\0'))
        {
            throw new ArgumentException("WorkingDirectory cannot contain null characters.", nameof(request));
        }

        if (request.Timeout <= TimeSpan.Zero && request.Timeout != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(request), "Timeout must be positive or Timeout.InfiniteTimeSpan.");
        }
    }
}
