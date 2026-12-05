using System.Diagnostics;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Cli;

internal sealed class SelfTestRunner
{
    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxAuthService _authService;
    private readonly ILinuxFileAccessor _fileAccessor;

    public SelfTestRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxAuthService authService,
        ILinuxFileAccessor fileAccessor)
    {
        _commandRunner = commandRunner;
        _authService = authService;
        _fileAccessor = fileAccessor;
    }

    public async Task<SelfTestOutput> RunAsync(
        string regularUser,
        ReadOnlyMemory<char> regularPassword,
        string sudoUser,
        ReadOnlyMemory<char> sudoPassword,
        CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();
        UserExecutionSession? regularSession = null;
        UserExecutionSession? sudoSession = null;

        try
        {
            // Case 1: ping / direct exec (id -un)
            results.Add(await RunCaseAsync(1, "Direct exec (id -un)", async () =>
            {
                using var current = UserExecutionSession.CurrentProcess();
                CommandResult res = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "id",
                        Arguments = ["-un"],
                        PrivilegeMode = CommandPrivilegeMode.CurrentProcess
                    },
                    current,
                    ct).ConfigureAwait(false);

                string actual = res.StdOut.Trim();
                if (!res.IsSuccess || !string.Equals(actual, current.Username, StringComparison.Ordinal))
                {
                    return (false, $"Expected '{current.Username}', got exit={res.ExitCode}, kind={res.FailureKind}, out='{actual}', err='{res.StdErr.Trim()}'.");
                }

                return (true, $"CurrentProcess id -un returned '{actual}'.");
            }).ConfigureAwait(false));

            // Case 4 prerequisites can be reused across cases, while Case 4 explicitly tests wrong + valid auth & capabilities.
            // Authenticate regularUser early for Case 2's AsSessionUser subcheck, then run Case 4 explicitly as well.
            // Case 2: Complex arguments without shell injection (CurrentProcess and AsSessionUser)
            results.Add(await RunCaseAsync(2, "Complex argument escaping (CurrentProcess & AsSessionUser)", async () =>
            {
                const string payload = "a b 'single' \"double\" $HOME $(uname) `id` ; rm -rf /";

                using var current = UserExecutionSession.CurrentProcess();
                CommandResult directRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "printf",
                        Arguments = ["%s", payload],
                        PrivilegeMode = CommandPrivilegeMode.CurrentProcess
                    },
                    current,
                    ct).ConfigureAwait(false);

                if (!directRes.IsSuccess || !string.Equals(directRes.StdOut, payload, StringComparison.Ordinal))
                {
                    return (false, $"CurrentProcess payload mismatch: exit={directRes.ExitCode}, out='{directRes.StdOut}', err='{directRes.StdErr}'.");
                }

                AuthResult tempAuth = await _authService.AuthenticateAsync(regularUser, regularPassword, ct).ConfigureAwait(false);
                if (!tempAuth.IsAuthenticated || tempAuth.Session is null)
                {
                    return (false, $"Failed to authenticate '{regularUser}' for AsSessionUser payload check: {tempAuth.FailureKind} {tempAuth.ErrorMessage}");
                }

                using UserExecutionSession tempSession = tempAuth.Session;
                CommandResult userRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "printf",
                        Arguments = ["%s", payload],
                        PrivilegeMode = CommandPrivilegeMode.AsSessionUser
                    },
                    tempSession,
                    ct).ConfigureAwait(false);

                if (!userRes.IsSuccess || !string.Equals(userRes.StdOut, payload, StringComparison.Ordinal))
                {
                    return (false, $"AsSessionUser payload mismatch: exit={userRes.ExitCode}, out='{userRes.StdOut}', err='{userRes.StdErr}'.");
                }

                return (true, "Both CurrentProcess and AsSessionUser preserved exact special characters without shell expansion.");
            }).ConfigureAwait(false));

            // Case 3: Timeout enforcement (sleep 5 with 400ms timeout -> TimedOut)
            results.Add(await RunCaseAsync(3, "Command timeout kills process tree (sleep 5 @ 400ms)", async () =>
            {
                using var current = UserExecutionSession.CurrentProcess();
                CommandResult res = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "sleep",
                        Arguments = ["5"],
                        PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                        Timeout = TimeSpan.FromMilliseconds(400)
                    },
                    current,
                    ct).ConfigureAwait(false);

                if (res.IsSuccess || res.FailureKind != CommandFailureKind.TimedOut)
                {
                    return (false, $"Expected TimedOut, got exit={res.ExitCode}, kind={res.FailureKind}, duration={res.Duration.TotalMilliseconds:F0}ms.");
                }

                if (res.Duration > TimeSpan.FromMilliseconds(4000))
                {
                    return (false, $"TimedOut took too long ({res.Duration.TotalMilliseconds:F0}ms), process tree may not have been killed immediately.");
                }

                return (true, $"TimedOut triggered in {res.Duration.TotalMilliseconds:F0}ms.");
            }).ConfigureAwait(false));

            // Case 4: AuthenticateAsync with wrong password and valid passwords + SessionCapabilities
            results.Add(await RunCaseAsync(4, "AuthenticateAsync (bad password rejection + capabilities)", async () =>
            {
                ReadOnlyMemory<char> wrongPassword = "__utools_invalid_password_check_999!".AsMemory();
                AuthResult badAuth = await _authService.AuthenticateAsync(regularUser, wrongPassword, ct).ConfigureAwait(false);
                if (badAuth.IsAuthenticated || badAuth.Session is not null || badAuth.FailureKind != CommandFailureKind.AuthenticationFailed)
                {
                    badAuth.Session?.Dispose();
                    return (false, $"Expected AuthenticationFailed for wrong password, got auth={badAuth.IsAuthenticated}, kind={badAuth.FailureKind}.");
                }

                AuthResult regAuth = await _authService.AuthenticateAsync(regularUser, regularPassword, ct).ConfigureAwait(false);
                if (!regAuth.IsAuthenticated || regAuth.Session is null || regAuth.Capabilities is null)
                {
                    regAuth.Session?.Dispose();
                    return (false, $"Regular user '{regularUser}' auth failed: {regAuth.FailureKind} {regAuth.ErrorMessage}");
                }

                regularSession = regAuth.Session;
                if (regAuth.Capabilities.CanSudo)
                {
                    return (false, $"Expected '{regularUser}'.CanSudo == false, got CanSudo=true (NoPass={regAuth.Capabilities.CanSudoNoPassword}, WithPass={regAuth.Capabilities.CanSudoWithPassword}).");
                }

                AuthResult sudoAuth = await _authService.AuthenticateAsync(sudoUser, sudoPassword, ct).ConfigureAwait(false);
                if (!sudoAuth.IsAuthenticated || sudoAuth.Session is null || sudoAuth.Capabilities is null)
                {
                    sudoAuth.Session?.Dispose();
                    return (false, $"Sudo user '{sudoUser}' auth failed: {sudoAuth.FailureKind} {sudoAuth.ErrorMessage}");
                }

                sudoSession = sudoAuth.Session;
                if (!sudoAuth.Capabilities.CanSudo)
                {
                    return (false, $"Expected '{sudoUser}'.CanSudo == true, got CanSudo=false.");
                }

                return (true, $"Auth passed: '{regularUser}' (uid={regAuth.Capabilities.Uid}, canSudo=false), '{sudoUser}' (uid={sudoAuth.Capabilities.Uid}, canSudo=true, noPass={sudoAuth.Capabilities.CanSudoNoPassword}).");
            }).ConfigureAwait(false));

            // Case 5: AsSessionUser for regularUser (id -un == regularUser, no \r, no Password:)
            results.Add(await RunCaseAsync(5, $"AsSessionUser ({regularUser}: id -un clean output)", async () =>
            {
                if (regularSession is null)
                {
                    return (false, "Skipped because regularUser session authentication failed in Case 4.");
                }

                CommandResult res = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "id",
                        Arguments = ["-un"],
                        PrivilegeMode = CommandPrivilegeMode.AsSessionUser
                    },
                    regularSession,
                    ct).ConfigureAwait(false);

                if (!res.IsSuccess)
                {
                    return (false, $"AsSessionUser failed: exit={res.ExitCode}, kind={res.FailureKind}, err='{res.StdErr}'.");
                }

                if (res.StdOut.Contains('\r'))
                {
                    return (false, $"StdOut contains carriage return (\\r): '{EscapeForDiag(res.StdOut)}'.");
                }

                if (res.StdOut.Contains("Password", StringComparison.OrdinalIgnoreCase))
                {
                    return (false, $"StdOut contains Password prompt text: '{EscapeForDiag(res.StdOut)}'.");
                }

                string trimmed = res.StdOut.TrimEnd('\n');
                if (!string.Equals(trimmed, regularUser, StringComparison.Ordinal))
                {
                    return (false, $"Expected '{regularUser}', got '{EscapeForDiag(res.StdOut)}'.");
                }

                return (true, $"AsSessionUser id -un returned clean '{trimmed}'.");
            }).ConfigureAwait(false));

            // Case 6: RequireSudo as regularUser (PermissionDenied) and sudoUser (id -u == 0)
            results.Add(await RunCaseAsync(6, $"RequireSudo ({regularUser} denied, {sudoUser} elevated to uid 0)", async () =>
            {
                if (regularSession is null || sudoSession is null)
                {
                    return (false, "Skipped because user authentication failed in Case 4.");
                }

                CommandResult deniedRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "id",
                        Arguments = ["-u"],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo
                    },
                    regularSession,
                    ct).ConfigureAwait(false);

                if (deniedRes.IsSuccess || deniedRes.FailureKind != CommandFailureKind.PermissionDenied)
                {
                    return (false, $"Expected PermissionDenied for '{regularUser}', got exit={deniedRes.ExitCode}, kind={deniedRes.FailureKind}, out='{deniedRes.StdOut.Trim()}', err='{deniedRes.StdErr.Trim()}'.");
                }

                CommandResult rootRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "id",
                        Arguments = ["-u"],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo
                    },
                    sudoSession,
                    ct).ConfigureAwait(false);

                if (!rootRes.IsSuccess || !string.Equals(rootRes.StdOut.Trim(), "0", StringComparison.Ordinal))
                {
                    return (false, $"Expected uid 0 for '{sudoUser}' with RequireSudo, got exit={rootRes.ExitCode}, kind={rootRes.FailureKind}, out='{rootRes.StdOut.Trim()}', err='{rootRes.StdErr.Trim()}'.");
                }

                return (true, $"'{regularUser}' returned PermissionDenied; '{sudoUser}' elevated to uid 0.");
            }).ConfigureAwait(false));

            // Case 7: ILinuxFileAccessor.WriteTextFileAtomicAsync with visudo -cf {tempFile}
            results.Add(await RunCaseAsync(7, "Atomic sudoers write + visudo validation + rollback + DeleteFileAsync", async () =>
            {
                if (sudoSession is null)
                {
                    return (false, "Skipped because sudoUser session authentication failed in Case 4.");
                }

                string suffix = Guid.NewGuid().ToString("N")[..12];
                string fileName = $"utools-selftest-{suffix}";
                string targetPath = $"/etc/sudoers.d/{fileName}";

                try
                {
                    // 7a: Invalid sudoers syntax -> must fail, target must not exist, temp file must be cleaned up.
                    FileWriteResult invalidWrite = await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(
                            TargetPath: targetPath,
                            Content: "INVALID SUDOERS SYNTAX !!!\n",
                            OctalPermissions: "0440",
                            OwnerUser: "root",
                            OwnerGroup: "root",
                            PrivilegeMode: CommandPrivilegeMode.RequireSudo,
                            ValidatorExecutable: "/usr/sbin/visudo",
                            ValidatorArguments: ["-cf", "{tempFile}"]),
                        sudoSession,
                        ct).ConfigureAwait(false);

                    if (invalidWrite.Success)
                    {
                        return (false, "Invalid sudoers content unexpectedly passed validation.");
                    }

                    LinuxPathMetadata afterInvalid = await _fileAccessor.GetPathMetadataAsync(
                        targetPath,
                        sudoSession,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);

                    if (afterInvalid.Exists)
                    {
                        return (false, $"Target file '{targetPath}' should not exist after failed validation.");
                    }

                    CommandResult lsResult = await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "ls",
                            Arguments = ["-a", "/etc/sudoers.d"],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo
                        },
                        sudoSession,
                        ct).ConfigureAwait(false);

                    if (!lsResult.IsSuccess)
                    {
                        return (false, $"Failed to list /etc/sudoers.d to verify temp cleanup: {lsResult.StdErr}");
                    }

                    if (lsResult.StdOut.Contains(fileName, StringComparison.Ordinal))
                    {
                        return (false, $"Leftover temporary file for '{fileName}' was found in /etc/sudoers.d after rollback.");
                    }

                    // 7b: Valid sudoers rule -> must succeed with 0440 permissions and root:root ownership.
                    string validContent = $"{sudoUser} ALL=(ALL) NOPASSWD: ALL\n";
                    FileWriteResult validWrite = await _fileAccessor.WriteTextFileAtomicAsync(
                        new AtomicFileWriteRequest(
                            TargetPath: targetPath,
                            Content: validContent,
                            OctalPermissions: "0440",
                            OwnerUser: "root",
                            OwnerGroup: "root",
                            PrivilegeMode: CommandPrivilegeMode.RequireSudo,
                            ValidatorExecutable: "/usr/sbin/visudo",
                            ValidatorArguments: ["-cf", "{tempFile}"]),
                        sudoSession,
                        ct).ConfigureAwait(false);

                    if (!validWrite.Success)
                    {
                        return (false, $"Valid sudoers write failed: {validWrite.FailureKind} {validWrite.ErrorMessage}");
                    }

                    LinuxPathMetadata meta = await _fileAccessor.GetPathMetadataAsync(
                        targetPath,
                        sudoSession,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);

                    if (!meta.Exists || meta.Kind != LinuxPathKind.RegularFile || meta.OctalPermissions != "0440" || meta.OwnerUid != 0 || meta.OwnerGid != 0)
                    {
                        return (false, $"Unexpected file metadata: Exists={meta.Exists}, Kind={meta.Kind}, Perms={meta.OctalPermissions}, Uid={meta.OwnerUid}, Gid={meta.OwnerGid}.");
                    }

                    string? readBack = await _fileAccessor.ReadTextFileAsync(
                        targetPath,
                        sudoSession,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);

                    if (!string.Equals(readBack, validContent, StringComparison.Ordinal))
                    {
                        return (false, $"Read back content mismatch: '{EscapeForDiag(readBack ?? "<null>")}'.");
                    }

                    // 7c: DeleteFileAsync removes test file cleanly.
                    FileWriteResult delRes = await _fileAccessor.DeleteFileAsync(
                        targetPath,
                        sudoSession,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);

                    if (!delRes.Success)
                    {
                        return (false, $"DeleteFileAsync failed: {delRes.FailureKind} {delRes.ErrorMessage}");
                    }

                    LinuxPathMetadata afterDelete = await _fileAccessor.GetPathMetadataAsync(
                        targetPath,
                        sudoSession,
                        CommandPrivilegeMode.RequireSudo,
                        ct).ConfigureAwait(false);

                    if (afterDelete.Exists)
                    {
                        return (false, $"File '{targetPath}' still exists after DeleteFileAsync.");
                    }

                    return (true, $"Rollback verified, valid file written with 0440 root:root, read back verified, and cleaned up.");
                }
                finally
                {
                    try
                    {
                        await _fileAccessor.DeleteFileAsync(
                            targetPath,
                            sudoSession,
                            CommandPrivilegeMode.RequireSudo,
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Best-effort cleanup.
                    }
                }
            }).ConfigureAwait(false));
        }
        finally
        {
            regularSession?.Dispose();
            sudoSession?.Dispose();
        }

        int passedCount = results.Count(r => r.Passed);
        int failedCount = results.Count - passedCount;
        return new SelfTestOutput(
            AllPassed: failedCount == 0,
            TotalCases: results.Count,
            PassedCases: passedCount,
            FailedCases: failedCount,
            Cases: results);
    }

    private static async Task<SelfTestCaseOutput> RunCaseAsync(
        int id,
        string name,
        Func<Task<(bool Passed, string Details)>> action)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            (bool passed, string details) = await action().ConfigureAwait(false);
            sw.Stop();
            return new SelfTestCaseOutput(id, name, passed, Math.Round(sw.Elapsed.TotalMilliseconds, 2), details);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new SelfTestCaseOutput(id, name, false, Math.Round(sw.Elapsed.TotalMilliseconds, 2), $"Unhandled exception: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static string EscapeForDiag(string value)
    {
        return value
            .Replace("\r", "\\r", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);
    }
}
