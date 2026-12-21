using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Modules.Shares.Internal;

internal sealed record ParsedPosixAcl(
    bool HasExtendedAcl,
    Dictionary<string, string> NamedUsers,
    Dictionary<string, string> NamedGroups,
    Dictionary<string, string> DefaultNamedUsers,
    string? Mask,
    string? DefaultMask);

internal sealed record AclSyncResult(
    bool Applied,
    IReadOnlyList<string> Warnings);

internal static class ShareAclHelper
{
    public static ParsedPosixAcl ParseGetfaclOutput(string stdout)
    {
        var namedUsers = new Dictionary<string, string>(StringComparer.Ordinal);
        var namedGroups = new Dictionary<string, string>(StringComparer.Ordinal);
        var defaultNamedUsers = new Dictionary<string, string>(StringComparer.Ordinal);
        string? mask = null;
        string? defaultMask = null;
        bool hasExtended = false;

        if (string.IsNullOrWhiteSpace(stdout))
        {
            return new ParsedPosixAcl(false, namedUsers, namedGroups, defaultNamedUsers, null, null);
        }

        foreach (string rawLine in stdout.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r').Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            // Strip optional trailing "#effective:..." comment emitted by getfacl
            int hashIdx = line.IndexOf('\t');
            if (hashIdx >= 0)
            {
                line = line[..hashIdx].Trim();
            }

            int commentIdx = line.IndexOf('#');
            if (commentIdx >= 0)
            {
                line = line[..commentIdx].Trim();
            }

            string[] parts = line.Split(':');
            if (parts.Length == 3)
            {
                string type = parts[0];
                string qualifier = parts[1];
                string perms = parts[2];

                if (type == "user" && qualifier.Length > 0)
                {
                    namedUsers[qualifier] = perms;
                    hasExtended = true;
                }
                else if (type == "group" && qualifier.Length > 0)
                {
                    namedGroups[qualifier] = perms;
                    hasExtended = true;
                }
                else if (type == "mask")
                {
                    mask = perms;
                    hasExtended = true;
                }
            }
            else if (parts.Length == 4 && parts[0] == "default")
            {
                hasExtended = true;
                string type = parts[1];
                string qualifier = parts[2];
                string perms = parts[3];

                if (type == "user" && qualifier.Length > 0)
                {
                    defaultNamedUsers[qualifier] = perms;
                }
                else if (type == "mask")
                {
                    defaultMask = perms;
                }
            }
        }

        return new ParsedPosixAcl(hasExtended, namedUsers, namedGroups, defaultNamedUsers, mask, defaultMask);
    }

    public static bool CanUserTraverseDirectory(
        string username,
        BatchStatEntry stat,
        ParsedPosixAcl? acl,
        IReadOnlyDictionary<string, HashSet<string>> groupMembersByName)
    {
        if (string.Equals(username, "root", StringComparison.Ordinal))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(stat.OwnerUserName) &&
            string.Equals(stat.OwnerUserName, username, StringComparison.Ordinal))
        {
            return ShareSystemHelpers.HasOwnerExecuteBit(stat.OctalPermissions);
        }

        if (acl is not null && acl.NamedUsers.TryGetValue(username, out string? userPerm))
        {
            bool userHasX = userPerm.Contains('x', StringComparison.OrdinalIgnoreCase);
            bool maskAllowsX = acl.Mask is null || acl.Mask.Contains('x', StringComparison.OrdinalIgnoreCase);
            return userHasX && maskAllowsX;
        }

        bool inOwnerGroup = !string.IsNullOrWhiteSpace(stat.OwnerGroupName) &&
                            groupMembersByName.TryGetValue(stat.OwnerGroupName, out HashSet<string>? ownerGroupMembers) &&
                            ownerGroupMembers.Contains(username);

        bool inAnyAclGroupWithX = false;
        if (acl is not null && acl.NamedGroups.Count > 0)
        {
            bool maskAllowsX = acl.Mask is null || acl.Mask.Contains('x', StringComparison.OrdinalIgnoreCase);
            foreach ((string grpName, string grpPerm) in acl.NamedGroups)
            {
                if (groupMembersByName.TryGetValue(grpName, out HashSet<string>? members) &&
                    members.Contains(username) &&
                    grpPerm.Contains('x', StringComparison.OrdinalIgnoreCase) &&
                    maskAllowsX)
                {
                    inAnyAclGroupWithX = true;
                    break;
                }
            }
        }

        if (inOwnerGroup)
        {
            bool groupHasX = ShareSystemHelpers.HasGroupExecuteBit(stat.OctalPermissions);
            if (acl?.Mask is not null)
            {
                groupHasX = groupHasX && acl.Mask.Contains('x', StringComparison.OrdinalIgnoreCase);
            }

            return groupHasX || inAnyAclGroupWithX;
        }

        if (inAnyAclGroupWithX)
        {
            return true;
        }

        return ShareSystemHelpers.HasOtherExecuteBit(stat.OctalPermissions);
    }

    public static async Task<ParsedPosixAcl?> ReadAclAsync(
        ILinuxCommandRunner commandRunner,
        string path,
        UserExecutionSession session,
        bool preferSudo,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux() || !ShareSystemHelpers.IsAclBinaryPresent())
        {
            return null;
        }

        CommandPrivilegeMode mode = preferSudo && ShareSystemHelpers.CanAttemptSudoForRead(session)
            ? CommandPrivilegeMode.RequireSudo
            : CommandPrivilegeMode.CurrentProcess;

        CommandResult res = await commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = ShareSystemHelpers.GetfaclExecutable,
                Arguments = ["-p", "-c", "--", path],
                PrivilegeMode = mode,
                WorkingDirectory = "/",
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return null;
        }

        return ParseGetfaclOutput(res.StdOut);
    }

    public static async Task<AclSyncResult> SyncShareDirectoryAclAsync(
        ILinuxCommandRunner commandRunner,
        string path,
        IReadOnlyList<string> readOnlyUsers,
        IReadOnlyList<string> readWriteUsers,
        bool recursive,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var warnings = new List<string>();
        if (!OperatingSystem.IsLinux())
        {
            return new AclSyncResult(false, warnings);
        }

        if (!ShareSystemHelpers.IsAclBinaryPresent())
        {
            warnings.Add("Пакет acl (setfacl/getfacl) не установлен — права POSIX ACL на диске не синхронизированы.");
            return new AclSyncResult(false, warnings);
        }

        var desiredSet = new HashSet<string>(readOnlyUsers, StringComparer.Ordinal);
        foreach (string rw in readWriteUsers)
        {
            desiredSet.Add(rw);
        }

        // 1. Remove stale named user ACL entries that are no longer assigned to the share.
        ParsedPosixAcl? existingAcl = await ReadAclAsync(commandRunner, path, session, preferSudo: true, ct).ConfigureAwait(false);
        if (existingAcl is not null)
        {
            var staleUsers = existingAcl.NamedUsers.Keys
                .Concat(existingAcl.DefaultNamedUsers.Keys)
                .Where(u => !desiredSet.Contains(u))
                .Distinct(StringComparer.Ordinal)
                .ToList();

            if (staleUsers.Count > 0)
            {
                string removeSpec = string.Join(',', staleUsers.SelectMany(u => new[] { $"u:{u}", $"d:u:{u}" }));
                var removeArgs = new List<string>();
                if (recursive)
                {
                    removeArgs.Add("-R");
                }
                removeArgs.Add("-x");
                removeArgs.Add(removeSpec);
                removeArgs.Add("--");
                removeArgs.Add(path);

                CommandResult remRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                    commandRunner,
                    ShareSystemHelpers.SetfaclExecutable,
                    removeArgs,
                    session,
                    ct,
                    recursive ? TimeSpan.FromMinutes(2) : TimeSpan.FromSeconds(15)).ConfigureAwait(false);

                if (!remRes.IsSuccess && IsAclUnsupportedError(remRes))
                {
                    warnings.Add("Файловая система не поддерживает POSIX ACL (например, exFAT/NTFS/FAT32); разграничение прав выполняется на уровне службы Samba.");
                    return new AclSyncResult(false, warnings);
                }

                if (!remRes.IsSuccess)
                {
                    warnings.Add($"Не удалось удалить устаревшие ACL-записи: {ExtractError(remRes)}");
                }
            }
        }

        // 2. Apply desired user ACLs and inheritable defaults + mask=rwx so group/mask never strips write bit.
        var specs = new List<string>();
        foreach (string rw in readWriteUsers)
        {
            specs.Add($"u:{rw}:rwx");
            specs.Add($"d:u:{rw}:rwx");
        }

        foreach (string ro in readOnlyUsers)
        {
            specs.Add($"u:{ro}:r-x");
            specs.Add($"d:u:{ro}:r-x");
        }

        specs.Add("d:u::rwx");
        specs.Add("d:g::rwx");
        specs.Add("d:o::---");
        specs.Add("m::rwx");
        specs.Add("d:m::rwx");

        var args = new List<string>();
        if (recursive)
        {
            args.Add("-R");
        }
        args.Add("-m");
        args.Add(string.Join(',', specs));
        args.Add("--");
        args.Add(path);

        CommandResult applyRes = await ShareSystemHelpers.RunPrivilegedCommandAsync(
            commandRunner,
            ShareSystemHelpers.SetfaclExecutable,
            args,
            session,
            ct,
            recursive ? TimeSpan.FromMinutes(2) : TimeSpan.FromSeconds(15)).ConfigureAwait(false);

        if (!applyRes.IsSuccess)
        {
            if (IsAclUnsupportedError(applyRes))
            {
                warnings.Add("Файловая система не поддерживает POSIX ACL (например, exFAT/NTFS/FAT32); разграничение прав выполняется на уровне службы Samba.");
                return new AclSyncResult(false, warnings);
            }

            warnings.Add($"Не удалось применить POSIX ACL к '{path}': {ExtractError(applyRes)}");
            return new AclSyncResult(false, warnings);
        }

        return new AclSyncResult(true, warnings);
    }

    public static async Task<IReadOnlyList<string>> GrantAncestorTraverseAclAsync(
        ILinuxCommandRunner commandRunner,
        IReadOnlyList<ShareBlockedAncestorInfo> blockedAncestors,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var warnings = new List<string>();
        if (!OperatingSystem.IsLinux() || blockedAncestors.Count == 0)
        {
            return warnings;
        }

        if (!ShareSystemHelpers.IsAclBinaryPresent())
        {
            warnings.Add("Пакет acl (setfacl) не установлен — не удалось автоматически выдать право прохода (--x) на родительские каталоги.");
            return warnings;
        }

        foreach (ShareBlockedAncestorInfo ancestor in blockedAncestors)
        {
            if (ancestor.BlockedUsers.Count == 0)
            {
                continue;
            }

            string spec = string.Join(',', ancestor.BlockedUsers.Distinct(StringComparer.Ordinal).Select(u => $"u:{u}:--x"));
            CommandResult res = await ShareSystemHelpers.RunPrivilegedCommandAsync(
                commandRunner,
                ShareSystemHelpers.SetfaclExecutable,
                ["-m", spec, "--", ancestor.AncestorPath],
                session,
                ct,
                TimeSpan.FromSeconds(15)).ConfigureAwait(false);

            if (!res.IsSuccess)
            {
                if (IsAclUnsupportedError(res))
                {
                    warnings.Add($"Файловая система родительского каталога '{ancestor.AncestorPath}' не поддерживает POSIX ACL.");
                }
                else
                {
                    warnings.Add($"Не удалось выдать право прохода (--x) на '{ancestor.AncestorPath}': {ExtractError(res)}");
                }
            }
        }

        return warnings;
    }

    private static bool IsAclUnsupportedError(CommandResult result)
    {
        string text = $"{result.StdErr}\n{result.StdOut}";
        return text.Contains("Operation not supported", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("Not supported", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("Read-only file system", StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractError(CommandResult result)
    {
        if (!string.IsNullOrWhiteSpace(result.StdErr))
        {
            return result.StdErr.Trim();
        }

        if (!string.IsNullOrWhiteSpace(result.StdOut))
        {
            return result.StdOut.Trim();
        }

        return $"код {result.ExitCode}";
    }
}
