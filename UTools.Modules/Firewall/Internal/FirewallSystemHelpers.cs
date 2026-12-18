using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Modules.Firewall.Internal;

internal static class FirewallSystemHelpers
{
    public static string UfwExecutable =>
        ResolveBinary("ufw", "/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw", "/bin/ufw");

    public static string SsExecutable =>
        ResolveBinary("ss", "/usr/bin/ss", "/bin/ss", "/usr/sbin/ss", "/sbin/ss");

    public static string JournalctlExecutable =>
        ResolveBinary("journalctl", "/usr/bin/journalctl", "/bin/journalctl");

    public static string SystemctlExecutable =>
        ResolveBinary("systemctl", "/usr/bin/systemctl", "/bin/systemctl");

    public static string DpkgQueryExecutable =>
        ResolveBinary("dpkg-query", "/usr/bin/dpkg-query", "/bin/dpkg-query");

    public static string HeadExecutable =>
        ResolveBinary("head", "/usr/bin/head", "/bin/head");

    public static string? FindExistingBinary(params string[] candidatePaths)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        foreach (string path in candidatePaths)
        {
            if (File.Exists(path))
            {
                return path;
            }
        }

        return null;
    }

    public static string ResolveBinary(string fallbackName, params string[] candidatePaths)
    {
        return FindExistingBinary(candidatePaths) ?? fallbackName;
    }

    public static bool CanAttemptSudoForRead(UserExecutionSession session)
    {
        if (session.Mode == ExecutionContextMode.UserSession)
        {
            return session.Capabilities is null || session.Capabilities.IsRoot || session.Capabilities.CanSudo;
        }

        if (OperatingSystem.IsLinux())
        {
            return string.Equals(session.Username, "root", StringComparison.Ordinal) ||
                   (session.Capabilities?.CanSudoNoPassword ?? false);
        }

        return false;
    }

    public static bool CanAttemptSudoForMutation(UserExecutionSession session)
    {
        if (session.Mode == ExecutionContextMode.UserSession)
        {
            return session.Capabilities is null || session.Capabilities.IsRoot || session.Capabilities.CanSudo;
        }

        return true;
    }

    public static Task<CommandResult> RunReadCommandAsync(
        ILinuxCommandRunner commandRunner,
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        return commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    public static Task<CommandResult> RunPrivilegedCommandAsync(
        ILinuxCommandRunner commandRunner,
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        return commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(20)
            },
            session,
            ct);
    }

    public static async Task<string?> ReadPublicTextFastAsync(
        ILinuxFileAccessor fileAccessor,
        string path,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (!File.Exists(path))
                {
                    return null;
                }

                return await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                // Fall back to command runner / sudo below.
            }
            catch (IOException)
            {
                // Fall back to command runner below.
            }
        }

        return await ReadTextBestEffortAsync(fileAccessor, path, session, trySudoIfDenied: false, ct).ConfigureAwait(false);
    }

    public static async Task<string?> ReadTextBestEffortAsync(
        ILinuxFileAccessor fileAccessor,
        string path,
        UserExecutionSession session,
        bool trySudoIfDenied,
        CancellationToken ct)
    {
        try
        {
            string? content = await fileAccessor.ReadTextFileAsync(
                path,
                session,
                CommandPrivilegeMode.CurrentProcess,
                ct).ConfigureAwait(false);

            if (content is not null)
            {
                return content;
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Expected when UTools.Web runs as 'nobody' and attempts to read 0640 root-owned files (e.g. /etc/ufw/user.rules).
        }
        catch (IOException)
        {
            // Fallback to sudo if permitted.
        }

        if (trySudoIfDenied && CanAttemptSudoForRead(session))
        {
            try
            {
                return await fileAccessor.ReadTextFileAsync(
                    path,
                    session,
                    CommandPrivilegeMode.RequireSudo,
                    ct).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
            catch (IOException)
            {
                return null;
            }
        }

        return null;
    }
}
