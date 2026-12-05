using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Internal;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Auth;

/// <summary>
/// Verifies Linux user credentials using PAM/su inside a PTY and inspects sudo capabilities.
/// </summary>
public sealed class LinuxAuthService : ILinuxAuthService
{
    private readonly ILinuxCommandRunner _commandRunner;

    public LinuxAuthService(ILinuxCommandRunner commandRunner)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        _commandRunner = commandRunner;
    }

    public async Task<AuthResult> AuthenticateAsync(
        string username,
        ReadOnlyMemory<char> password,
        CancellationToken ct = default)
    {
        if (!OperatingSystem.IsLinux())
        {
            return new AuthResult(
                false,
                null,
                null,
                "Linux authentication requires Linux OS.",
                CommandFailureKind.NonZeroExit);
        }

        if (!PosixShellEscaper.IsValidUsername(username))
        {
            return new AuthResult(
                false,
                null,
                null,
                "Invalid Linux username format.",
                CommandFailureKind.AuthenticationFailed);
        }

        if (password.IsEmpty)
        {
            return new AuthResult(
                false,
                null,
                null,
                "Password cannot be empty.",
                CommandFailureKind.AuthenticationFailed);
        }

        if (ct.IsCancellationRequested)
        {
            return new AuthResult(
                false,
                null,
                null,
                "Authentication was cancelled.",
                CommandFailureKind.Cancelled);
        }

        (bool userFound, int uid, int primaryGid, CommandFailureKind lookupFailure) =
            await TryResolvePasswdEntryAsync(username, ct).ConfigureAwait(false);

        if (lookupFailure == CommandFailureKind.TimedOut)
        {
            return new AuthResult(false, null, null, "User lookup timed out.", CommandFailureKind.TimedOut);
        }

        if (lookupFailure == CommandFailureKind.Cancelled)
        {
            return new AuthResult(false, null, null, "Authentication was cancelled.", CommandFailureKind.Cancelled);
        }

        if (!userFound)
        {
            return new AuthResult(
                false,
                null,
                null,
                $"Invalid username or password.",
                CommandFailureKind.AuthenticationFailed);
        }

        var credentials = new ProtectedCredentials(password.Span);
        bool ownershipTransferred = false;

        try
        {
            string suBinary = LinuxIdentityHelper.ResolveSystemBinary("su", "/bin/su", "/usr/bin/su");
            string shScript = $"stty -echo -onlcr 2>/dev/null; printf '{PtyCommandExecutor.AuthOkMarker}\\n'";
            string suCmd = $"{PosixShellEscaper.EscapeSingleQuoted(suBinary)} -s /bin/sh {PosixShellEscaper.EscapeSingleQuoted(username)} -c {PosixShellEscaper.EscapeSingleQuoted(shScript)}";

            if (LinuxIdentityHelper.IsRunningAsRoot())
            {
                string runuserBinary = LinuxIdentityHelper.ResolveSystemBinary("runuser", "/usr/sbin/runuser", "/sbin/runuser");
                suCmd = $"{PosixShellEscaper.EscapeSingleQuoted(runuserBinary)} -u nobody -- {suCmd}";
            }

            PtyExecutionOutcome pty = await PtyCommandExecutor.ExecutePtyAsync(
                suCmd,
                credentials,
                PtyCommandExecutor.AuthOkMarker,
                sudoCredentials: null,
                standardInput: null,
                isSensitiveInput: true,
                environment: null,
                forceEnglishLocale: true,
                timeout: TimeSpan.FromSeconds(15),
                onOutput: null,
                ct: ct).ConfigureAwait(false);

            if (pty.TimedOut)
            {
                return new AuthResult(false, null, null, "Authentication timed out.", CommandFailureKind.TimedOut);
            }

            if (pty.Cancelled)
            {
                return new AuthResult(false, null, null, "Authentication was cancelled.", CommandFailureKind.Cancelled);
            }

            if (pty.StartCommandNotFound)
            {
                return new AuthResult(false, null, null, "Required authentication utility (/usr/bin/script or su) was not found.", CommandFailureKind.CommandNotFound);
            }

            if (pty.ExitCode != 0 || !pty.MarkerSeen)
            {
                return new AuthResult(false, null, null, "Invalid username or password.", CommandFailureKind.AuthenticationFailed);
            }

            var session = UserExecutionSession.ForUser(username, credentials);
            ownershipTransferred = true;

            try
            {
                SessionCapabilities? capabilities = await GetCapabilitiesInternalAsync(session, uid, primaryGid, ct).ConfigureAwait(false);
                session.Capabilities = capabilities;
                return new AuthResult(true, session, capabilities, null, CommandFailureKind.None);
            }
            catch
            {
                session.Dispose();
                throw;
            }
        }
        finally
        {
            if (!ownershipTransferred)
            {
                credentials.Dispose();
            }
        }
    }

    public async Task<SessionCapabilities?> GetCapabilitiesAsync(
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        session.ThrowIfDisposed();

        if (!OperatingSystem.IsLinux() || !PosixShellEscaper.IsValidUsername(session.Username))
        {
            return null;
        }

        (bool userFound, int uid, int primaryGid, _) =
            await TryResolvePasswdEntryAsync(session.Username, ct).ConfigureAwait(false);

        if (!userFound)
        {
            return null;
        }

        return await GetCapabilitiesInternalAsync(session, uid, primaryGid, ct).ConfigureAwait(false);
    }

    private async Task<SessionCapabilities?> GetCapabilitiesInternalAsync(
        UserExecutionSession session,
        int uid,
        int primaryGid,
        CancellationToken ct)
    {
        bool isRoot = uid == 0;
        if (isRoot)
        {
            return new SessionCapabilities
            {
                Username = session.Username,
                Uid = uid,
                PrimaryGid = primaryGid,
                IsRoot = true,
                CanSudoNoPassword = true,
                CanSudoWithPassword = false
            };
        }

        string sudoBinary = LinuxIdentityHelper.ResolveSystemBinary("sudo", "/usr/bin/sudo", "/bin/sudo");

        CommandResult noPassResult = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = sudoBinary,
                Arguments = ["-n", "true"],
                PrivilegeMode = CommandPrivilegeMode.AsSessionUser,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (noPassResult.FailureKind == CommandFailureKind.Cancelled)
        {
            return null;
        }

        bool canSudoNoPassword = noPassResult.IsSuccess;
        bool canSudoWithPassword = false;

        if (!canSudoNoPassword &&
            session.Mode == ExecutionContextMode.UserSession &&
            session.Credentials is not null)
        {
            var probeCapabilities = new SessionCapabilities
            {
                Username = session.Username,
                Uid = uid,
                PrimaryGid = primaryGid,
                IsRoot = false,
                CanSudoNoPassword = false,
                CanSudoWithPassword = false
            };

            UserExecutionSession probeSession = UserExecutionSession.CreateNonOwningView(
                session.Username,
                session.Credentials,
                probeCapabilities);

            CommandResult withPassResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "true",
                    Arguments = Array.Empty<string>(),
                    PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                    ForceEnglishLocale = true,
                    Timeout = TimeSpan.FromSeconds(10)
                },
                probeSession,
                ct).ConfigureAwait(false);

            canSudoWithPassword = withPassResult.IsSuccess;
        }

        return new SessionCapabilities
        {
            Username = session.Username,
            Uid = uid,
            PrimaryGid = primaryGid,
            IsRoot = false,
            CanSudoNoPassword = canSudoNoPassword,
            CanSudoWithPassword = canSudoWithPassword
        };
    }

    private async Task<(bool Found, int Uid, int PrimaryGid, CommandFailureKind FailureKind)> TryResolvePasswdEntryAsync(
        string username,
        CancellationToken ct)
    {
        string getentBinary = LinuxIdentityHelper.ResolveSystemBinary("getent", "/usr/bin/getent", "/bin/getent");
        using var currentSession = UserExecutionSession.CurrentProcess();

        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = getentBinary,
                Arguments = ["passwd", username],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            currentSession,
            ct).ConfigureAwait(false);

        if (!result.IsSuccess)
        {
            return (false, -1, -1, result.FailureKind);
        }

        string line = result.StdOut.Trim();
        string[] parts = line.Split(':');
        if (parts.Length < 4 ||
            !string.Equals(parts[0], username, StringComparison.Ordinal) ||
            !int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) ||
            !int.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid))
        {
            return (false, -1, -1, CommandFailureKind.NonZeroExit);
        }

        return (true, uid, gid, CommandFailureKind.None);
    }
}
