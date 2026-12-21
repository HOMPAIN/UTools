using System.Globalization;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Modules.Shares.Internal;

internal sealed record LinuxPasswdEntry(
    string Username,
    int Uid,
    int Gid,
    string HomePath,
    string Shell);

internal sealed record BatchStatEntry(
    bool Exists,
    LinuxPathKind Kind,
    string OctalPermissions,
    int OwnerUid,
    int OwnerGid,
    string? OwnerUserName,
    string? OwnerGroupName);

internal static class ShareSystemHelpers
{
    public static string SmbdExecutable =>
        ResolveBinary("smbd", "/usr/sbin/smbd", "/sbin/smbd", "/usr/bin/smbd", "/bin/smbd");

    public static string PdbEditExecutable =>
        ResolveBinary("pdbedit", "/usr/bin/pdbedit", "/usr/sbin/pdbedit", "/bin/pdbedit", "/sbin/pdbedit");

    public static string SmbPasswdExecutable =>
        ResolveBinary("smbpasswd", "/usr/bin/smbpasswd", "/usr/sbin/smbpasswd", "/bin/smbpasswd", "/sbin/smbpasswd");

    public static string TestParmExecutable =>
        ResolveBinary("testparm", "/usr/bin/testparm", "/usr/sbin/testparm", "/bin/testparm", "/sbin/testparm");

    public static string SmbStatusExecutable =>
        ResolveBinary("smbstatus", "/usr/bin/smbstatus", "/usr/sbin/smbstatus", "/bin/smbstatus", "/sbin/smbstatus");

    public static string SmbControlExecutable =>
        ResolveBinary("smbcontrol", "/usr/bin/smbcontrol", "/usr/sbin/smbcontrol", "/bin/smbcontrol", "/sbin/smbcontrol");

    public static string NetExecutable =>
        ResolveBinary("net", "/usr/bin/net", "/usr/sbin/net", "/bin/net", "/sbin/net");

    public static string SetfaclExecutable =>
        ResolveBinary("setfacl", "/usr/bin/setfacl", "/bin/setfacl", "/usr/sbin/setfacl");

    public static string GetfaclExecutable =>
        ResolveBinary("getfacl", "/usr/bin/getfacl", "/bin/getfacl", "/usr/sbin/getfacl");

    public static string SystemctlExecutable =>
        ResolveBinary("systemctl", "/usr/bin/systemctl", "/bin/systemctl");

    public static string DpkgQueryExecutable =>
        ResolveBinary("dpkg-query", "/usr/bin/dpkg-query", "/bin/dpkg-query");

    public static string IpExecutable =>
        ResolveBinary("ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip");

    public static string StatExecutable =>
        ResolveBinary("stat", "/usr/bin/stat", "/bin/stat");

    public static string FindExecutable =>
        ResolveBinary("find", "/usr/bin/find", "/bin/find");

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

    public static bool IsSambaBinaryPresent() =>
        FindExistingBinary("/usr/sbin/smbd", "/sbin/smbd", "/usr/bin/smbd", "/bin/smbd") is not null;

    public static bool IsAclBinaryPresent() =>
        FindExistingBinary("/usr/bin/setfacl", "/bin/setfacl", "/usr/sbin/setfacl") is not null &&
        FindExistingBinary("/usr/bin/getfacl", "/bin/getfacl", "/usr/sbin/getfacl") is not null;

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
        TimeSpan? timeout = null,
        string? standardInput = null,
        bool isSensitiveInput = false)
    {
        return commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                StandardInput = standardInput,
                IsSensitiveInput = isSensitiveInput,
                Timeout = timeout ?? TimeSpan.FromSeconds(20)
            },
            session,
            ct);
    }

    public static async Task<string?> ReadPublicTextFastAsync(string path, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            return await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    public static async Task<string?> ReadTextBestEffortAsync(
        ILinuxFileAccessor fileAccessor,
        string path,
        UserExecutionSession session,
        bool allowSudoFallback,
        CancellationToken ct)
    {
        string? fast = await ReadPublicTextFastAsync(path, ct).ConfigureAwait(false);
        if (fast is not null)
        {
            return fast;
        }

        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            string? current = await fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct)
                .ConfigureAwait(false);
            if (current is not null)
            {
                return current;
            }
        }
        catch
        {
            // Fall through to sudo if permitted.
        }

        if (allowSudoFallback && CanAttemptSudoForRead(session))
        {
            try
            {
                return await fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
        }

        return null;
    }

    public static async Task<IReadOnlyList<LinuxPasswdEntry>> ReadPasswdEntriesAsync(CancellationToken ct)
    {
        string? content = await ReadPublicTextFastAsync("/etc/passwd", ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<LinuxPasswdEntry>();
        }

        var entries = new List<LinuxPasswdEntry>();
        foreach (string rawLine in content.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] parts = line.Split(':');
            if (parts.Length < 7)
            {
                continue;
            }

            if (!int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) ||
                !int.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid))
            {
                continue;
            }

            entries.Add(new LinuxPasswdEntry(parts[0], uid, gid, parts[5], parts[6]));
        }

        return entries;
    }

    public static async Task<Dictionary<int, string>> ReadGroupNamesByGidAsync(CancellationToken ct)
    {
        var map = new Dictionary<int, string>();
        string? content = await ReadPublicTextFastAsync("/etc/group", ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(content))
        {
            return map;
        }

        foreach (string rawLine in content.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] parts = line.Split(':');
            if (parts.Length < 3)
            {
                continue;
            }

            if (int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid) &&
                !map.ContainsKey(gid))
            {
                map[gid] = parts[0];
            }
        }

        return map;
    }

    public static async Task<Dictionary<string, HashSet<string>>> ReadGroupMembersByNameAsync(
        IReadOnlyList<LinuxPasswdEntry> passwdEntries,
        CancellationToken ct)
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var groupNameByGid = new Dictionary<int, string>();

        string? content = await ReadPublicTextFastAsync("/etc/group", ct).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(content))
        {
            foreach (string rawLine in content.Split('\n'))
            {
                string line = rawLine.TrimEnd('\r');
                if (line.Length == 0 || line.StartsWith('#'))
                {
                    continue;
                }

                string[] parts = line.Split(':');
                if (parts.Length < 4)
                {
                    continue;
                }

                string groupName = parts[0];
                if (int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid))
                {
                    groupNameByGid[gid] = groupName;
                }

                if (!map.TryGetValue(groupName, out HashSet<string>? members))
                {
                    members = new HashSet<string>(StringComparer.Ordinal);
                    map[groupName] = members;
                }

                foreach (string m in parts[3].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    members.Add(m);
                }
            }
        }

        foreach (LinuxPasswdEntry p in passwdEntries)
        {
            if (groupNameByGid.TryGetValue(p.Gid, out string? primaryGroup))
            {
                if (!map.TryGetValue(primaryGroup, out HashSet<string>? members))
                {
                    members = new HashSet<string>(StringComparer.Ordinal);
                    map[primaryGroup] = members;
                }

                members.Add(p.Username);
            }
        }

        return map;
    }

    public static async Task<int> ReadUidMinAsync(CancellationToken ct)
    {
        string? content = await ReadPublicTextFastAsync("/etc/login.defs", ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(content))
        {
            return 1000;
        }

        foreach (string rawLine in content.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            if (line.StartsWith("UID_MIN", StringComparison.Ordinal))
            {
                string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int minUid) && minUid > 0)
                {
                    return minUid;
                }
            }
        }

        return 1000;
    }

    public static async Task<Dictionary<string, BatchStatEntry>> StatBatchAsync(
        ILinuxCommandRunner commandRunner,
        IReadOnlyCollection<string> paths,
        UserExecutionSession session,
        bool preferSudo,
        CancellationToken ct)
    {
        var result = new Dictionary<string, BatchStatEntry>(StringComparer.Ordinal);
        if (!OperatingSystem.IsLinux() || paths.Count == 0)
        {
            return result;
        }

        var distinctPaths = paths
            .Where(p => !string.IsNullOrWhiteSpace(p) && p.StartsWith('/'))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (distinctPaths.Count == 0)
        {
            return result;
        }

        var args = new List<string>(distinctPaths.Count + 3)
        {
            "-c",
            "%n\t%F\t%a\t%u\t%g\t%U\t%G",
            "--"
        };
        args.AddRange(distinctPaths);

        CommandPrivilegeMode mode = preferSudo && CanAttemptSudoForRead(session)
            ? CommandPrivilegeMode.RequireSudo
            : CommandPrivilegeMode.CurrentProcess;

        CommandResult cmdRes = await commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = StatExecutable,
                Arguments = args,
                PrivilegeMode = mode,
                WorkingDirectory = "/",
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(cmdRes.StdOut))
        {
            return result;
        }

        foreach (string rawLine in cmdRes.StdOut.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            if (line.Length == 0)
            {
                continue;
            }

            string[] parts = line.Split('\t');
            if (parts.Length < 7)
            {
                continue;
            }

            string name = parts[0];
            LinuxPathKind kind = parts[1].Trim() switch
            {
                "directory" => LinuxPathKind.Directory,
                "regular file" or "regular empty file" => LinuxPathKind.RegularFile,
                "symbolic link" => LinuxPathKind.Symlink,
                _ => LinuxPathKind.Other
            };
            string octal = parts[2].Trim().PadLeft(4, '0');
            int.TryParse(parts[3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid);
            int.TryParse(parts[4].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid);
            string? ownerUser = parts[5].Trim();
            string? ownerGroup = parts[6].Trim();

            if (ownerUser == "UNKNOWN")
            {
                ownerUser = null;
            }

            if (ownerGroup == "UNKNOWN")
            {
                ownerGroup = null;
            }

            result[name] = new BatchStatEntry(true, kind, octal, uid, gid, ownerUser, ownerGroup);
        }

        return result;
    }

    public static async Task<string?> QueryDpkgVersionAsync(
        ILinuxCommandRunner commandRunner,
        string packageName,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        CommandResult res = await RunReadCommandAsync(
            commandRunner,
            DpkgQueryExecutable,
            ["-W", "-f=${Status}|${Version}", packageName],
            session,
            ct,
            TimeSpan.FromSeconds(5)).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return null;
        }

        string line = res.StdOut.Trim();
        int sepIdx = line.IndexOf('|');
        if (sepIdx <= 0)
        {
            return null;
        }

        string status = line[..sepIdx];
        string version = line[(sepIdx + 1)..].Trim();
        if (!status.Contains("install ok installed", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return string.IsNullOrWhiteSpace(version) ? null : version;
    }

    public static async Task<IReadOnlyList<string>> ReadLocalIpv4AddressesAsync(
        ILinuxCommandRunner commandRunner,
        UserExecutionSession session,
        CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux())
        {
            return Array.Empty<string>();
        }

        CommandResult res = await RunReadCommandAsync(
            commandRunner,
            IpExecutable,
            ["-4", "-o", "addr", "show", "scope", "global"],
            session,
            ct,
            TimeSpan.FromSeconds(5)).ConfigureAwait(false);

        if (!res.IsSuccess || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return Array.Empty<string>();
        }

        return SambaOutputParser.ParseIpv4Addresses(res.StdOut);
    }

    public static bool HasOtherExecuteBit(string? octalPermissions)
    {
        if (string.IsNullOrWhiteSpace(octalPermissions))
        {
            return false;
        }

        string digits = octalPermissions.Trim();
        if (digits.Length == 0 || !char.IsBetween(digits[^1], '0', '7'))
        {
            return false;
        }

        int other = digits[^1] - '0';
        return (other & 1) != 0;
    }

    public static bool HasGroupExecuteBit(string? octalPermissions)
    {
        if (string.IsNullOrWhiteSpace(octalPermissions))
        {
            return false;
        }

        string digits = octalPermissions.Trim();
        if (digits.Length < 2 || !char.IsBetween(digits[^2], '0', '7'))
        {
            return false;
        }

        int group = digits[^2] - '0';
        return (group & 1) != 0;
    }

    public static bool HasOwnerExecuteBit(string? octalPermissions)
    {
        if (string.IsNullOrWhiteSpace(octalPermissions))
        {
            return false;
        }

        string digits = octalPermissions.Trim();
        if (digits.Length < 3 || !char.IsBetween(digits[^3], '0', '7'))
        {
            return false;
        }

        int owner = digits[^3] - '0';
        return (owner & 1) != 0;
    }
}
