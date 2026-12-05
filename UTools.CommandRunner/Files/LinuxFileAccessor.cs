using System.Globalization;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Files;

/// <summary>
/// Performs privilege-aware Linux filesystem inspections and atomic file modifications via ILinuxCommandRunner.
/// </summary>
public sealed partial class LinuxFileAccessor : ILinuxFileAccessor
{
    private readonly ILinuxCommandRunner _commandRunner;

    [GeneratedRegex(@"\A[0-7]{3,4}\z", RegexOptions.CultureInvariant)]
    private static partial Regex OctalPermissionsRegex();

    [GeneratedRegex(@"\A([a-z_][a-z0-9_-]{0,31}\$?|[0-9]+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex OwnerOrGroupRegex();

    public LinuxFileAccessor(ILinuxCommandRunner commandRunner)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        _commandRunner = commandRunner;
    }

    public async Task<LinuxPathMetadata> GetPathMetadataAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.CurrentProcess,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidateLinuxPath(path, nameof(path));

        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "stat",
                Arguments = ["-c", "%F|%a|%u|%g|%s", "--", path],
                PrivilegeMode = privilegeMode,
                ForceEnglishLocale = true
            },
            session,
            ct).ConfigureAwait(false);

        if (!result.IsSuccess)
        {
            string diag = GetDiagnosticMessage(result, $"Failed to stat path '{path}'.");
            if (diag.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase) ||
                diag.Contains("Not a directory", StringComparison.OrdinalIgnoreCase))
            {
                return new LinuxPathMetadata(false, LinuxPathKind.Missing, null, null, null, null);
            }

            ThrowForFailedReadOperation(result.FailureKind, diag);
        }

        string line = result.StdOut.Trim();
        string[] parts = line.Split('|');
        if (parts.Length != 5)
        {
            throw new IOException($"Unexpected stat output format for '{path}': '{line}'.");
        }

        LinuxPathKind kind = ParsePathKind(parts[0].Trim());
        string octal = parts[1].Trim().PadLeft(4, '0');

        if (!int.TryParse(parts[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) ||
            !int.TryParse(parts[3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid) ||
            !long.TryParse(parts[4].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long size))
        {
            throw new IOException($"Failed to parse stat metadata numbers for '{path}': '{line}'.");
        }

        return new LinuxPathMetadata(true, kind, octal, uid, gid, size);
    }

    public async Task<string?> ReadTextFileAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.CurrentProcess,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidateLinuxPath(path, nameof(path));

        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "cat",
                Arguments = ["--", path],
                PrivilegeMode = privilegeMode,
                ForceEnglishLocale = true
            },
            session,
            ct).ConfigureAwait(false);

        if (result.IsSuccess)
        {
            return result.StdOut;
        }

        string diag = GetDiagnosticMessage(result, $"Failed to read file '{path}'.");
        if (result.FailureKind == CommandFailureKind.TimedOut)
        {
            throw new TimeoutException(diag);
        }

        if (result.FailureKind == CommandFailureKind.Cancelled)
        {
            throw new OperationCanceledException(diag);
        }

        if (diag.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ThrowForFailedReadOperation(result.FailureKind, diag);
        return null;
    }

    public async Task<FileWriteResult> WriteTextFileAtomicAsync(
        AtomicFileWriteRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        ValidateLinuxPath(request.TargetPath, nameof(request));
        ArgumentNullException.ThrowIfNull(request.Content);

        if (request.TargetPath.EndsWith('/'))
        {
            return new FileWriteResult(false, "Target file path cannot end with '/'.", CommandFailureKind.NonZeroExit);
        }

        ValidateOctalPermissions(request.OctalPermissions, nameof(request));
        ValidateOwnerOrGroup(request.OwnerUser, nameof(request));
        ValidateOwnerOrGroup(request.OwnerGroup, nameof(request));

        if (request.ValidatorExecutable is not null && request.ValidatorExecutable.Contains('\0'))
        {
            throw new ArgumentException("ValidatorExecutable cannot contain null characters.", nameof(request));
        }

        string parentDir = GetPosixParentDirectory(request.TargetPath);
        string fileName = GetPosixFileName(request.TargetPath);
        string safePrefix = fileName.Length > 100 ? fileName[..100] : fileName;
        string tempTemplate = (parentDir == "/" ? string.Empty : parentDir) + "/." + safePrefix + ".utools.XXXXXX";

        CommandResult mktempResult = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "mktemp",
                Arguments = [tempTemplate],
                PrivilegeMode = request.PrivilegeMode,
                ForceEnglishLocale = true
            },
            session,
            ct).ConfigureAwait(false);

        if (!mktempResult.IsSuccess)
        {
            return new FileWriteResult(
                false,
                GetDiagnosticMessage(mktempResult, "Failed to create temporary file."),
                mktempResult.FailureKind);
        }

        string tempFile = mktempResult.StdOut.TrimEnd('\r', '\n');
        if (string.IsNullOrWhiteSpace(tempFile))
        {
            return new FileWriteResult(false, "mktemp returned an empty file path.", CommandFailureKind.NonZeroExit);
        }

        bool cleanupTempFile = true;
        try
        {
            CommandResult writeResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "dd",
                    Arguments = ["status=none", $"of={tempFile}"],
                    PrivilegeMode = request.PrivilegeMode,
                    StandardInput = request.Content,
                    IsSensitiveInput = true,
                    ForceEnglishLocale = true
                },
                session,
                ct).ConfigureAwait(false);

            if (!writeResult.IsSuccess)
            {
                return new FileWriteResult(
                    false,
                    GetDiagnosticMessage(writeResult, "Failed to write content to temporary file."),
                    writeResult.FailureKind);
            }

            if (request.OwnerUser is not null || request.OwnerGroup is not null)
            {
                string ownerSpec = BuildOwnerSpec(request.OwnerUser, request.OwnerGroup);
                CommandResult chownResult = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "chown",
                        Arguments = [ownerSpec, "--", tempFile],
                        PrivilegeMode = request.PrivilegeMode,
                        ForceEnglishLocale = true
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!chownResult.IsSuccess)
                {
                    return new FileWriteResult(
                        false,
                        GetDiagnosticMessage(chownResult, "Failed to set owner on temporary file."),
                        chownResult.FailureKind);
                }
            }

            CommandResult chmodResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "chmod",
                    Arguments = [request.OctalPermissions, "--", tempFile],
                    PrivilegeMode = request.PrivilegeMode,
                    ForceEnglishLocale = true
                },
                session,
                ct).ConfigureAwait(false);

            if (!chmodResult.IsSuccess)
            {
                return new FileWriteResult(
                    false,
                    GetDiagnosticMessage(chmodResult, "Failed to set permissions on temporary file."),
                    chmodResult.FailureKind);
            }

            if (!string.IsNullOrWhiteSpace(request.ValidatorExecutable))
            {
                IReadOnlyList<string> validatorArgs = request.ValidatorArguments is not null
                    ? request.ValidatorArguments.Select(arg => arg.Replace("{tempFile}", tempFile, StringComparison.Ordinal)).ToArray()
                    : [tempFile];

                CommandResult validatorResult = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = request.ValidatorExecutable,
                        Arguments = validatorArgs,
                        PrivilegeMode = request.PrivilegeMode,
                        ForceEnglishLocale = true
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!validatorResult.IsSuccess)
                {
                    return new FileWriteResult(
                        false,
                        GetDiagnosticMessage(validatorResult, "File validation failed."),
                        validatorResult.FailureKind);
                }
            }

            CommandResult moveResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "mv",
                    Arguments = ["-f", "--", tempFile, request.TargetPath],
                    PrivilegeMode = request.PrivilegeMode,
                    ForceEnglishLocale = true
                },
                session,
                ct).ConfigureAwait(false);

            if (!moveResult.IsSuccess)
            {
                return new FileWriteResult(
                    false,
                    GetDiagnosticMessage(moveResult, "Failed to move temporary file to target path."),
                    moveResult.FailureKind);
            }

            cleanupTempFile = false;
            return new FileWriteResult(true, null, CommandFailureKind.None);
        }
        finally
        {
            if (cleanupTempFile)
            {
                try
                {
                    await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "rm",
                            Arguments = ["-f", "--", tempFile],
                            PrivilegeMode = request.PrivilegeMode,
                            ForceEnglishLocale = true,
                            Timeout = TimeSpan.FromSeconds(5)
                        },
                        session,
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup; preserve original error/result.
                }
            }
        }
    }

    public async Task<FileWriteResult> EnsureDirectoryAsync(
        string path,
        string? octalPermissions,
        string? ownerUser,
        string? ownerGroup,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.RequireSudo,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidateLinuxPath(path, nameof(path));

        if (!string.IsNullOrWhiteSpace(octalPermissions))
        {
            ValidateOctalPermissions(octalPermissions, nameof(octalPermissions));
        }

        ValidateOwnerOrGroup(ownerUser, nameof(ownerUser));
        ValidateOwnerOrGroup(ownerGroup, nameof(ownerGroup));

        CommandResult mkdirResult = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "mkdir",
                Arguments = ["-p", "--", path],
                PrivilegeMode = privilegeMode,
                ForceEnglishLocale = true
            },
            session,
            ct).ConfigureAwait(false);

        if (!mkdirResult.IsSuccess)
        {
            return new FileWriteResult(
                false,
                GetDiagnosticMessage(mkdirResult, $"Failed to create directory '{path}'."),
                mkdirResult.FailureKind);
        }

        if (ownerUser is not null || ownerGroup is not null)
        {
            string ownerSpec = BuildOwnerSpec(ownerUser, ownerGroup);
            CommandResult chownResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "chown",
                    Arguments = [ownerSpec, "--", path],
                    PrivilegeMode = privilegeMode,
                    ForceEnglishLocale = true
                },
                session,
                ct).ConfigureAwait(false);

            if (!chownResult.IsSuccess)
            {
                return new FileWriteResult(
                    false,
                    GetDiagnosticMessage(chownResult, $"Failed to set owner on directory '{path}'."),
                    chownResult.FailureKind);
            }
        }

        if (!string.IsNullOrWhiteSpace(octalPermissions))
        {
            CommandResult chmodResult = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = "chmod",
                    Arguments = [octalPermissions, "--", path],
                    PrivilegeMode = privilegeMode,
                    ForceEnglishLocale = true
                },
                session,
                ct).ConfigureAwait(false);

            if (!chmodResult.IsSuccess)
            {
                return new FileWriteResult(
                    false,
                    GetDiagnosticMessage(chmodResult, $"Failed to set permissions on directory '{path}'."),
                    chmodResult.FailureKind);
            }
        }

        return new FileWriteResult(true, null, CommandFailureKind.None);
    }

    public async Task<FileWriteResult> DeleteFileAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.RequireSudo,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidateLinuxPath(path, nameof(path));

        CommandResult rmResult = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "rm",
                Arguments = ["-f", "--", path],
                PrivilegeMode = privilegeMode,
                ForceEnglishLocale = true
            },
            session,
            ct).ConfigureAwait(false);

        if (!rmResult.IsSuccess)
        {
            return new FileWriteResult(
                false,
                GetDiagnosticMessage(rmResult, $"Failed to delete file '{path}'."),
                rmResult.FailureKind);
        }

        return new FileWriteResult(true, null, CommandFailureKind.None);
    }

    private static LinuxPathKind ParsePathKind(string statType)
    {
        return statType switch
        {
            "regular file" or "regular empty file" => LinuxPathKind.RegularFile,
            "directory" => LinuxPathKind.Directory,
            "symbolic link" => LinuxPathKind.Symlink,
            _ => LinuxPathKind.Other
        };
    }

    private static void ThrowForFailedReadOperation(CommandFailureKind failureKind, string message)
    {
        switch (failureKind)
        {
            case CommandFailureKind.AuthenticationFailed:
            case CommandFailureKind.PermissionDenied:
                throw new UnauthorizedAccessException(message);
            case CommandFailureKind.TimedOut:
                throw new TimeoutException(message);
            case CommandFailureKind.Cancelled:
                throw new OperationCanceledException(message);
            default:
                throw new IOException(message);
        }
    }

    private static string GetDiagnosticMessage(CommandResult result, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(result.StdErr))
        {
            return result.StdErr.Trim();
        }

        if (!string.IsNullOrWhiteSpace(result.StdOut))
        {
            return result.StdOut.Trim();
        }

        return fallback;
    }

    private static string BuildOwnerSpec(string? ownerUser, string? ownerGroup)
    {
        if (ownerUser is not null && ownerGroup is not null)
        {
            return $"{ownerUser}:{ownerGroup}";
        }

        if (ownerUser is not null)
        {
            return ownerUser;
        }

        return $":{ownerGroup}";
    }

    private static string GetPosixParentDirectory(string path)
    {
        int lastSlash = path.LastIndexOf('/');
        if (lastSlash < 0)
        {
            return ".";
        }

        if (lastSlash == 0)
        {
            return "/";
        }

        return path[..lastSlash];
    }

    private static string GetPosixFileName(string path)
    {
        int lastSlash = path.LastIndexOf('/');
        return lastSlash < 0 ? path : path[(lastSlash + 1)..];
    }

    private static void ValidateLinuxPath(string path, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, paramName);
        if (path.Contains('\0'))
        {
            throw new ArgumentException("Path cannot contain null characters.", paramName);
        }
    }

    private static void ValidateOctalPermissions(string octalPermissions, string paramName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(octalPermissions, paramName);
        if (!OctalPermissionsRegex().IsMatch(octalPermissions))
        {
            throw new ArgumentException($"Invalid octal permissions '{octalPermissions}'. Expected 3 or 4 octal digits.", paramName);
        }
    }

    private static void ValidateOwnerOrGroup(string? value, string paramName)
    {
        if (value is null)
        {
            return;
        }

        if (!OwnerOrGroupRegex().IsMatch(value))
        {
            throw new ArgumentException($"Invalid Linux owner or group identifier '{value}'.", paramName);
        }
    }
}
