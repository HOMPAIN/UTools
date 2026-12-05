using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.CommandRunner.Abstractions;

public enum LinuxPathKind
{
    Missing,
    RegularFile,
    Directory,
    Symlink,
    Other
}

public sealed record LinuxPathMetadata(
    bool Exists,
    LinuxPathKind Kind,
    string? OctalPermissions,
    int? OwnerUid,
    int? OwnerGid,
    long? SizeBytes);

public sealed record AtomicFileWriteRequest(
    string TargetPath,
    string Content,
    string OctalPermissions = "0600",
    string? OwnerUser = null,
    string? OwnerGroup = null,
    CommandPrivilegeMode PrivilegeMode = CommandPrivilegeMode.RequireSudo,
    string? ValidatorExecutable = null,
    IReadOnlyList<string>? ValidatorArguments = null);

public sealed record FileWriteResult(
    bool Success,
    string? ErrorMessage,
    CommandFailureKind FailureKind);

/// <summary>
/// Provides privilege-aware Linux filesystem operations layered over ILinuxCommandRunner.
/// </summary>
public interface ILinuxFileAccessor
{
    Task<LinuxPathMetadata> GetPathMetadataAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.CurrentProcess,
        CancellationToken ct = default);

    Task<string?> ReadTextFileAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.CurrentProcess,
        CancellationToken ct = default);

    Task<FileWriteResult> WriteTextFileAtomicAsync(
        AtomicFileWriteRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<FileWriteResult> EnsureDirectoryAsync(
        string path,
        string? octalPermissions,
        string? ownerUser,
        string? ownerGroup,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.RequireSudo,
        CancellationToken ct = default);

    Task<FileWriteResult> DeleteFileAsync(
        string path,
        UserExecutionSession session,
        CommandPrivilegeMode privilegeMode = CommandPrivilegeMode.RequireSudo,
        CancellationToken ct = default);
}
