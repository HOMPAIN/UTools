using System.Globalization;
using UTools.CommandRunner.Abstractions;

namespace UTools.Modules.Users.Internal;

internal sealed record ParsedPasswdEntry(
    string Username,
    int Uid,
    int PrimaryGid,
    string? DisplayName,
    string HomePath,
    string Shell);

internal sealed record ParsedGroupEntry(
    string Name,
    int Gid,
    IReadOnlyList<string> SecondaryMembers);

internal sealed record LoginDefsInfo(
    int UidMin,
    int UidMax,
    int GidMin,
    int GidMax);

internal sealed record ParsedShadowEntry(
    string Username,
    PasswordStatus PasswordStatus,
    bool HasStoredPasswordHash,
    bool IsAccountLocked);

internal sealed record ParsedSshdConfig(
    bool PasswordAuthentication,
    bool PubkeyAuthentication,
    bool PermitEmptyPasswords,
    string PermitRootLogin,
    bool StrictModes,
    IReadOnlyList<string> AllowUsers,
    IReadOnlyList<string> DenyUsers,
    IReadOnlyList<string> AllowGroups,
    IReadOnlyList<string> DenyGroups);

internal sealed record ParsedSudoersSummary(
    IReadOnlyDictionary<string, SudoAccessMode> UserModes,
    IReadOnlyDictionary<string, SudoAccessMode> GroupModes,
    IReadOnlySet<string> CustomUtoolsUsers);

internal sealed record ParsedPsEntry(
    int Uid,
    UserProcessDto Process);

internal static class LinuxUserParsers
{
    public static IReadOnlyList<ParsedPasswdEntry> ParsePasswd(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return [];
        }

        var list = new List<ParsedPasswdEntry>();
        var seenUsers = new HashSet<string>(StringComparer.Ordinal);

        foreach (string rawLine in EnumerateLines(content))
        {
            if (rawLine.StartsWith('#'))
            {
                continue;
            }

            string[] parts = rawLine.Split(':');
            if (parts.Length < 7)
            {
                continue;
            }

            string username = parts[0].Trim();
            if (username.Length == 0 || !seenUsers.Add(username))
            {
                continue;
            }

            if (!int.TryParse(parts[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) ||
                !int.TryParse(parts[3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid))
            {
                continue;
            }

            string gecosRaw = parts[4];
            int commaIdx = gecosRaw.IndexOf(',');
            string displayPart = (commaIdx >= 0 ? gecosRaw[..commaIdx] : gecosRaw).Trim();
            string? displayName = displayPart.Length > 0 ? displayPart : null;

            string homePath = parts[5].Trim();
            string shell = parts[6].Trim();

            list.Add(new ParsedPasswdEntry(username, uid, gid, displayName, homePath, shell));
        }

        return list;
    }

    public static IReadOnlyList<ParsedGroupEntry> ParseGroups(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return [];
        }

        var list = new List<ParsedGroupEntry>();
        var seenGroups = new HashSet<string>(StringComparer.Ordinal);

        foreach (string rawLine in EnumerateLines(content))
        {
            if (rawLine.StartsWith('#'))
            {
                continue;
            }

            string[] parts = rawLine.Split(':');
            if (parts.Length < 4)
            {
                continue;
            }

            string name = parts[0].Trim();
            if (name.Length == 0 || !seenGroups.Add(name))
            {
                continue;
            }

            if (!int.TryParse(parts[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid))
            {
                continue;
            }

            string[] members = parts[3]
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(m => m.Length > 0)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(m => m, StringComparer.Ordinal)
                .ToArray();

            list.Add(new ParsedGroupEntry(name, gid, members));
        }

        return list;
    }

    public static LoginDefsInfo ParseLoginDefs(string? content)
    {
        int uidMin = 1000;
        int uidMax = 60000;
        int gidMin = 1000;
        int gidMax = 60000;

        if (string.IsNullOrWhiteSpace(content))
        {
            return new LoginDefsInfo(uidMin, uidMax, gidMin, gidMax);
        }

        foreach (string rawLine in EnumerateLines(content))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            int commentIdx = line.IndexOf('#');
            if (commentIdx >= 0)
            {
                line = line[..commentIdx].Trim();
            }

            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2 || !int.TryParse(tokens[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int value))
            {
                continue;
            }

            switch (tokens[0])
            {
                case "UID_MIN":
                    uidMin = value;
                    break;
                case "UID_MAX":
                    uidMax = value;
                    break;
                case "GID_MIN":
                    gidMin = value;
                    break;
                case "GID_MAX":
                    gidMax = value;
                    break;
            }
        }

        return new LoginDefsInfo(uidMin, uidMax, gidMin, gidMax);
    }

    public static IReadOnlyList<string> ParseShells(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return [];
        }

        var shells = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (string rawLine in EnumerateLines(content))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || !line.StartsWith('/'))
            {
                continue;
            }

            if (seen.Add(line))
            {
                shells.Add(line);
            }
        }

        return shells;
    }

    public static Dictionary<string, ParsedShadowEntry> ParseShadow(string? content, DateTimeOffset utcNow)
    {
        var map = new Dictionary<string, ParsedShadowEntry>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(content))
        {
            return map;
        }

        long todayDaysSinceEpoch = utcNow.ToUnixTimeSeconds() / 86400;

        foreach (string rawLine in EnumerateLines(content))
        {
            if (rawLine.StartsWith('#'))
            {
                continue;
            }

            string[] parts = rawLine.Split(':');
            if (parts.Length < 8)
            {
                continue;
            }

            string username = parts[0].Trim();
            if (username.Length == 0)
            {
                continue;
            }

            string hash = parts[1].Trim();
            PasswordStatus passwordStatus;
            bool hasStoredHash;

            if (hash.Length == 0)
            {
                passwordStatus = PasswordStatus.EmptyPassword;
                hasStoredHash = false;
            }
            else if (hash.StartsWith('!') || hash.StartsWith('*'))
            {
                passwordStatus = PasswordStatus.LockedByPasswd;
                string stripped = hash.TrimStart('!', '*');
                hasStoredHash = stripped.Length > 0;
            }
            else
            {
                passwordStatus = PasswordStatus.HasPassword;
                hasStoredHash = true;
            }

            bool isAccountLocked = false;
            string expireField = parts[7].Trim();
            if (expireField.Length > 0 &&
                long.TryParse(expireField, NumberStyles.Integer, CultureInfo.InvariantCulture, out long expireDays) &&
                expireDays >= 0 &&
                expireDays <= todayDaysSinceEpoch)
            {
                isAccountLocked = true;
            }

            map[username] = new ParsedShadowEntry(username, passwordStatus, hasStoredHash, isAccountLocked);
        }

        return map;
    }

    public static ParsedSshdConfig ParseSshdT(string? content)
    {
        bool passwordAuth = true;
        bool pubkeyAuth = true;
        bool permitEmptyPasswords = false;
        string permitRootLogin = "prohibit-password";
        bool strictModes = true;
        var allowUsers = new List<string>();
        var denyUsers = new List<string>();
        var allowGroups = new List<string>();
        var denyGroups = new List<string>();

        if (string.IsNullOrWhiteSpace(content))
        {
            return new ParsedSshdConfig(
                passwordAuth,
                pubkeyAuth,
                permitEmptyPasswords,
                permitRootLogin,
                strictModes,
                allowUsers,
                denyUsers,
                allowGroups,
                denyGroups);
        }

        foreach (string rawLine in EnumerateLines(content))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int spaceIdx = line.IndexOfAny([' ', '\t']);
            if (spaceIdx <= 0)
            {
                continue;
            }

            string key = line[..spaceIdx].ToLowerInvariant();
            string val = line[(spaceIdx + 1)..].Trim();
            if (val.Length == 0)
            {
                continue;
            }

            switch (key)
            {
                case "passwordauthentication":
                    passwordAuth = string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase);
                    break;
                case "pubkeyauthentication":
                    pubkeyAuth = string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase);
                    break;
                case "permitemptypasswords":
                    permitEmptyPasswords = string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase);
                    break;
                case "permitrootlogin":
                    permitRootLogin = val.ToLowerInvariant();
                    break;
                case "strictmodes":
                    strictModes = string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase);
                    break;
                case "allowusers":
                    allowUsers.AddRange(val.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    break;
                case "denyusers":
                    denyUsers.AddRange(val.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    break;
                case "allowgroups":
                    allowGroups.AddRange(val.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    break;
                case "denygroups":
                    denyGroups.AddRange(val.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    break;
            }
        }

        return new ParsedSshdConfig(
            passwordAuth,
            pubkeyAuth,
            permitEmptyPasswords,
            permitRootLogin,
            strictModes,
            allowUsers,
            denyUsers,
            allowGroups,
            denyGroups);
    }

    public static bool IsAllowedBySshdConfig(
        ParsedSshdConfig config,
        string username,
        IReadOnlyCollection<string> userGroups)
    {
        if (string.Equals(username, "root", StringComparison.Ordinal) &&
            string.Equals(config.PermitRootLogin, "no", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (string pattern in config.DenyUsers)
        {
            if (MatchesSshdUserPattern(username, pattern))
            {
                return false;
            }
        }

        if (config.AllowUsers.Count > 0 &&
            !config.AllowUsers.Any(pattern => MatchesSshdUserPattern(username, pattern)))
        {
            return false;
        }

        foreach (string pattern in config.DenyGroups)
        {
            if (userGroups.Any(g => MatchesWildcard(g, pattern)))
            {
                return false;
            }
        }

        if (config.AllowGroups.Count > 0 &&
            !config.AllowGroups.Any(pattern => userGroups.Any(g => MatchesWildcard(g, pattern))))
        {
            return false;
        }

        return true;
    }

    public static ParsedSudoersSummary ParseSudoersDirectoryGrep(string? content)
    {
        var userModes = new Dictionary<string, SudoAccessMode>(StringComparer.Ordinal);
        var groupModes = new Dictionary<string, SudoAccessMode>(StringComparer.Ordinal);
        var customUtoolsUsers = new HashSet<string>(StringComparer.Ordinal);

        if (string.IsNullOrWhiteSpace(content))
        {
            return new ParsedSudoersSummary(userModes, groupModes, customUtoolsUsers);
        }

        foreach (string rawLine in EnumerateLines(content))
        {
            int colonIdx = rawLine.IndexOf(':');
            if (colonIdx <= 0)
            {
                continue;
            }

            string filePath = rawLine[..colonIdx];
            string fileName = filePath.Contains('/') ? filePath[(filePath.LastIndexOf('/') + 1)..] : filePath;

            // Sudo ignores backup files ending with ~ or containing a dot.
            if (fileName.Length == 0 || fileName.EndsWith('~') || fileName.Contains('.'))
            {
                continue;
            }

            string ruleLine = rawLine[(colonIdx + 1)..].Trim();
            if (ruleLine.Length == 0 || ruleLine.StartsWith('#'))
            {
                continue;
            }

            if (fileName.StartsWith("utools-", StringComparison.Ordinal))
            {
                string utoolsUser = fileName["utools-".Length..];
                if (utoolsUser.Length > 0)
                {
                    customUtoolsUsers.Add(utoolsUser);
                }
            }

            // Ignore Defaults and Alias declarations.
            if (ruleLine.StartsWith("Defaults", StringComparison.OrdinalIgnoreCase) ||
                ruleLine.StartsWith("User_Alias", StringComparison.OrdinalIgnoreCase) ||
                ruleLine.StartsWith("Runas_Alias", StringComparison.OrdinalIgnoreCase) ||
                ruleLine.StartsWith("Host_Alias", StringComparison.OrdinalIgnoreCase) ||
                ruleLine.StartsWith("Cmnd_Alias", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int wsIdx = ruleLine.IndexOfAny([' ', '\t']);
            if (wsIdx <= 0)
            {
                continue;
            }

            string subject = ruleLine[..wsIdx];
            string rest = ruleLine[(wsIdx + 1)..];
            if (!rest.Contains('='))
            {
                continue;
            }

            SudoAccessMode mode = rest.Contains("NOPASSWD:", StringComparison.Ordinal)
                ? SudoAccessMode.NoPassword
                : SudoAccessMode.RequirePassword;

            if (subject.StartsWith('%'))
            {
                string groupName = subject[1..];
                if (groupName.Length > 0)
                {
                    MergeSudoMode(groupModes, groupName, mode);
                }
            }
            else
            {
                MergeSudoMode(userModes, subject, mode);
            }
        }

        return new ParsedSudoersSummary(userModes, groupModes, customUtoolsUsers);
    }

    public static Dictionary<string, LinuxPathMetadata> ParseStatBatch(string? stdOut)
    {
        var map = new Dictionary<string, LinuxPathMetadata>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return map;
        }

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string[] parts = rawLine.Split('|');
            if (parts.Length < 6)
            {
                continue;
            }

            string path = parts.Length == 6
                ? parts[0]
                : string.Join('|', parts[..^5]);

            LinuxPathKind kind = ParsePathKind(parts[^5].Trim());
            string octal = parts[^4].Trim().PadLeft(4, '0');

            if (!int.TryParse(parts[^3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) ||
                !int.TryParse(parts[^2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int gid) ||
                !long.TryParse(parts[^1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long size))
            {
                continue;
            }

            map[path] = new LinuxPathMetadata(true, kind, octal, uid, gid, size);
        }

        return map;
    }

    public static Dictionary<string, string> ParseGrepFilesBatch(
        string? stdOut,
        IReadOnlyList<string> requestedFiles)
    {
        var contents = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut) || requestedFiles.Count == 0)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        string[] orderedFiles = requestedFiles
            .Distinct(StringComparer.Ordinal)
            .OrderByDescending(f => f.Length)
            .ToArray();

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            foreach (string filePath in orderedFiles)
            {
                if (rawLine.Length > filePath.Length &&
                    rawLine.StartsWith(filePath, StringComparison.Ordinal) &&
                    rawLine[filePath.Length] == ':')
                {
                    if (!contents.TryGetValue(filePath, out List<string>? lines))
                    {
                        lines = [];
                        contents[filePath] = lines;
                    }

                    lines.Add(rawLine[(filePath.Length + 1)..]);
                    break;
                }
            }
        }

        var result = new Dictionary<string, string>(contents.Count, StringComparer.Ordinal);
        foreach (var (filePath, lines) in contents)
        {
            result[filePath] = string.Join('\n', lines);
        }

        return result;
    }

    public static Dictionary<string, List<ActiveLoginSessionDto>> ParseWho(string? stdOut)
    {
        var map = new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return map;
        }

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int idx = 0;
            string? username = ReadNextToken(line, ref idx);
            string? terminal = ReadNextToken(line, ref idx);
            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(terminal))
            {
                continue;
            }

            string remainder = idx < line.Length ? line[idx..].Trim() : string.Empty;
            string? remoteHost = null;

            if (remainder.EndsWith(')'))
            {
                int openParen = remainder.LastIndexOf('(');
                if (openParen >= 0)
                {
                    string host = remainder[(openParen + 1)..^1].Trim();
                    remoteHost = host.Length > 0 ? host : null;
                    remainder = remainder[..openParen].Trim();
                }
            }

            DateTimeOffset? startedAt = TryParseFlexibleTimestamp(remainder);
            if (!map.TryGetValue(username, out List<ActiveLoginSessionDto>? sessions))
            {
                sessions = [];
                map[username] = sessions;
            }

            sessions.Add(new ActiveLoginSessionDto(terminal, remoteHost, startedAt));
        }

        return map;
    }

    public static IReadOnlyList<string> ParseLoginctlSessionIds(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return [];
        }

        var ids = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int idx = 0;
            string? id = ReadNextToken(line, ref idx);
            if (!IsValidLoginctlSessionId(id))
            {
                continue;
            }

            if (seen.Add(id!))
            {
                ids.Add(id!);
            }
        }

        return ids;
    }

    public static Dictionary<string, List<ActiveLoginSessionDto>> ParseLoginctlShowSessions(string? stdOut)
    {
        var map = new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return map;
        }

        var stanza = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                FlushLoginctlStanza(stanza, map);
                stanza.Clear();
                continue;
            }

            int eqIdx = line.IndexOf('=');
            if (eqIdx <= 0)
            {
                continue;
            }

            string key = line[..eqIdx].Trim();
            string value = line[(eqIdx + 1)..].Trim();
            stanza[key] = value;
        }

        FlushLoginctlStanza(stanza, map);
        return map;
    }

    public static Dictionary<string, List<ActiveLoginSessionDto>> MergeActiveSessions(
        Dictionary<string, List<ActiveLoginSessionDto>> primary,
        Dictionary<string, List<ActiveLoginSessionDto>> secondary)
    {
        var merged = new Dictionary<string, List<ActiveLoginSessionDto>>(StringComparer.Ordinal);

        void AddRange(Dictionary<string, List<ActiveLoginSessionDto>> source)
        {
            foreach ((string username, List<ActiveLoginSessionDto> sessions) in source)
            {
                if (!merged.TryGetValue(username, out List<ActiveLoginSessionDto>? target))
                {
                    target = [];
                    merged[username] = target;
                }

                foreach (ActiveLoginSessionDto session in sessions)
                {
                    MergeSingleActiveSession(target, session);
                }
            }
        }

        AddRange(primary);
        AddRange(secondary);
        return merged;
    }

    private static void FlushLoginctlStanza(
        Dictionary<string, string> stanza,
        Dictionary<string, List<ActiveLoginSessionDto>> map)
    {
        if (stanza.Count == 0)
        {
            return;
        }

        if (!stanza.TryGetValue("Name", out string? username) || string.IsNullOrWhiteSpace(username))
        {
            return;
        }

        if (stanza.TryGetValue("State", out string? state) &&
            string.Equals(state, "closing", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string sessionClass = stanza.GetValueOrDefault("Class") ?? string.Empty;
        if (!IsTrackedLoginctlSessionClass(sessionClass))
        {
            return;
        }

        string tty = (stanza.GetValueOrDefault("TTY") ?? string.Empty).Trim();
        string service = (stanza.GetValueOrDefault("Service") ?? string.Empty).Trim();
        string type = (stanza.GetValueOrDefault("Type") ?? string.Empty).Trim();
        string id = (stanza.GetValueOrDefault("Id") ?? string.Empty).Trim();

        string terminal;
        if (tty.Length > 0)
        {
            terminal = tty.StartsWith("/dev/", StringComparison.Ordinal)
                ? tty["/dev/".Length..]
                : tty;
        }
        else if (service.Length > 0)
        {
            terminal = service;
        }
        else if (type.Length > 0)
        {
            terminal = type;
        }
        else
        {
            terminal = id.Length > 0 ? $"session-{id}" : "session";
        }

        string rawRemoteHost = (stanza.GetValueOrDefault("RemoteHost") ?? string.Empty).Trim();
        string? remoteHost = rawRemoteHost.Length > 0
            ? rawRemoteHost
            : (stanza.TryGetValue("Remote", out string? remoteFlag) &&
               string.Equals(remoteFlag, "yes", StringComparison.OrdinalIgnoreCase)
                ? "remote"
                : null);

        DateTimeOffset? startedAt = TryParseLoginctlTimestamp(stanza.GetValueOrDefault("Timestamp"));

        if (!map.TryGetValue(username, out List<ActiveLoginSessionDto>? sessions))
        {
            sessions = [];
            map[username] = sessions;
        }

        sessions.Add(new ActiveLoginSessionDto(terminal, remoteHost, startedAt));
    }

    private static bool IsTrackedLoginctlSessionClass(string sessionClass) =>
        sessionClass.Length == 0 ||
        string.Equals(sessionClass, "user", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(sessionClass, "user-early", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(sessionClass, "user-incomplete", StringComparison.OrdinalIgnoreCase);

    private static bool IsValidLoginctlSessionId(string? id)
    {
        if (string.IsNullOrEmpty(id))
        {
            return false;
        }

        foreach (char ch in id)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static void MergeSingleActiveSession(
        List<ActiveLoginSessionDto> target,
        ActiveLoginSessionDto candidate)
    {
        for (int i = 0; i < target.Count; i++)
        {
            ActiveLoginSessionDto existing = target[i];
            if (!IsSameActiveSession(existing, candidate))
            {
                continue;
            }

            string? mergedHost = !string.IsNullOrWhiteSpace(existing.RemoteHost)
                ? existing.RemoteHost
                : candidate.RemoteHost;
            DateTimeOffset? mergedStarted = existing.StartedAt ?? candidate.StartedAt;

            target[i] = new ActiveLoginSessionDto(existing.Terminal, mergedHost, mergedStarted);
            return;
        }

        target.Add(candidate);
    }

    private static bool IsSameActiveSession(ActiveLoginSessionDto existing, ActiveLoginSessionDto candidate)
    {
        if (string.Equals(existing.Terminal, candidate.Terminal, StringComparison.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrWhiteSpace(existing.RemoteHost) &&
                !string.IsNullOrWhiteSpace(candidate.RemoteHost) &&
                !string.Equals(existing.RemoteHost, candidate.RemoteHost, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return true;
        }

        // Avoid duplicate graphical display entry when `who` reports `:0` alongside an active loginctl session.
        if (candidate.Terminal.StartsWith(':') &&
            (string.Equals(existing.RemoteHost, candidate.Terminal, StringComparison.OrdinalIgnoreCase) ||
             (!string.IsNullOrWhiteSpace(candidate.RemoteHost) &&
              string.Equals(existing.RemoteHost, candidate.RemoteHost, StringComparison.OrdinalIgnoreCase)) ||
             (existing.StartedAt.HasValue && candidate.StartedAt.HasValue &&
              Math.Abs((existing.StartedAt.Value - candidate.StartedAt.Value).TotalSeconds) <= 5 &&
              string.IsNullOrWhiteSpace(existing.RemoteHost))))
        {
            return true;
        }

        return false;
    }

    public static IReadOnlyList<ParsedPsEntry> ParsePsWithUid(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return [];
        }

        var list = new List<ParsedPsEntry>();
        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int idx = 0;
            string? uidStr = ReadNextToken(line, ref idx);
            string? pidStr = ReadNextToken(line, ref idx);
            string? stat = ReadNextToken(line, ref idx);
            string? etimesStr = ReadNextToken(line, ref idx);
            string comm = idx < line.Length ? line[idx..].Trim() : string.Empty;

            if (!int.TryParse(uidStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) ||
                !int.TryParse(pidStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid) ||
                string.IsNullOrEmpty(stat))
            {
                continue;
            }

            long seconds = long.TryParse(etimesStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSec) && parsedSec >= 0
                ? parsedSec
                : 0;

            list.Add(new ParsedPsEntry(uid, new UserProcessDto(pid, comm, TimeSpan.FromSeconds(seconds), stat)));
        }

        return list;
    }

    public static Dictionary<string, DateTimeOffset?> ParseLastlog(string? stdOut)
    {
        var map = new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return map;
        }

        bool isFirst = true;
        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string line = rawLine.TrimEnd();
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            if (isFirst && line.StartsWith("Username", StringComparison.OrdinalIgnoreCase))
            {
                isFirst = false;
                continue;
            }
            isFirst = false;

            int wsIdx = line.IndexOfAny([' ', '\t']);
            if (wsIdx <= 0)
            {
                continue;
            }

            string username = line[..wsIdx];
            string rest = line[(wsIdx + 1)..].Trim();

            if (rest.Contains("Never logged in", StringComparison.OrdinalIgnoreCase))
            {
                map[username] = null;
                continue;
            }

            // Typical formats after Port/From:
            // "Sat Dec  5 16:40:00 +0300 2026" or "2026-12-05 16:40:00 +0000"
            DateTimeOffset? parsed = TryParseLastlogTail(rest);
            map[username] = parsed;
        }

        return map;
    }

    public static DateTimeOffset? ParseWtmpdbSingleUser(string? stdOut)
    {
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return null;
        }

        foreach (string rawLine in EnumerateLines(stdOut))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("wtmp", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            DateTimeOffset? parsed = TryParseLastlogTail(line);
            if (parsed.HasValue)
            {
                return parsed;
            }
        }

        return null;
    }

    private static void MergeSudoMode(
        Dictionary<string, SudoAccessMode> map,
        string key,
        SudoAccessMode mode)
    {
        if (!map.TryGetValue(key, out SudoAccessMode existing) || mode > existing)
        {
            map[key] = mode;
        }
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

    private static bool MatchesSshdUserPattern(string username, string pattern)
    {
        int atIdx = pattern.IndexOf('@');
        string userPattern = atIdx >= 0 ? pattern[..atIdx] : pattern;
        return MatchesWildcard(username, userPattern);
    }

    private static bool MatchesWildcard(string text, string pattern)
    {
        if (pattern == "*")
        {
            return true;
        }

        if (!pattern.Contains('*') && !pattern.Contains('?'))
        {
            return string.Equals(text, pattern, StringComparison.Ordinal);
        }

        int ti = 0;
        int pi = 0;
        int starIdx = -1;
        int matchIdx = 0;

        while (ti < text.Length)
        {
            if (pi < pattern.Length && (pattern[pi] == '?' || pattern[pi] == text[ti]))
            {
                ti++;
                pi++;
            }
            else if (pi < pattern.Length && pattern[pi] == '*')
            {
                starIdx = pi++;
                matchIdx = ti;
            }
            else if (starIdx >= 0)
            {
                pi = starIdx + 1;
                ti = ++matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (pi < pattern.Length && pattern[pi] == '*')
        {
            pi++;
        }

        return pi == pattern.Length;
    }

    private static DateTimeOffset? TryParseLoginctlTimestamp(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string normalized = CollapseSpaces(text.Trim());
        bool hasUtcSuffix = normalized.EndsWith(" UTC", StringComparison.OrdinalIgnoreCase);
        string core = hasUtcSuffix ? normalized[..^4].TrimEnd() : normalized;

        DateTimeStyles styles = DateTimeStyles.AllowWhiteSpaces |
                                (hasUtcSuffix
                                    ? DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal
                                    : DateTimeStyles.AssumeLocal);

        string[] formats =
        [
            "ddd yyyy-MM-dd HH:mm:ss",
            "yyyy-MM-dd HH:mm:ss",
            "ddd yyyy-MM-dd HH:mm:ss zzz",
            "yyyy-MM-dd HH:mm:ss zzz",
            "ddd MMM d HH:mm:ss yyyy",
            "MMM d HH:mm:ss yyyy"
        ];

        if (DateTimeOffset.TryParseExact(core, formats, CultureInfo.InvariantCulture, styles, out DateTimeOffset exact))
        {
            return exact;
        }

        // Strip optional 3-letter weekday prefix (e.g. "Sat 2026-11-21 03:11:05") if weekday validation differs.
        int firstSpace = core.IndexOf(' ');
        if (firstSpace == 3 && core[..3].All(char.IsAsciiLetter))
        {
            string withoutWeekday = core[(firstSpace + 1)..].TrimStart();
            if (DateTimeOffset.TryParseExact(withoutWeekday, formats, CultureInfo.InvariantCulture, styles, out DateTimeOffset strippedExact))
            {
                return strippedExact;
            }
        }

        if (hasUtcSuffix && DateTimeOffset.TryParse(core, CultureInfo.InvariantCulture, styles, out DateTimeOffset utcParsed))
        {
            return utcParsed;
        }

        return TryParseFlexibleTimestamp(normalized);
    }

    private static DateTimeOffset? TryParseFlexibleTimestamp(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string normalized = CollapseSpaces(text);
        string[] formats =
        [
            "yyyy-MM-dd HH:mm",
            "yyyy-MM-dd HH:mm:ss",
            "yyyy-MM-dd HH:mm:ss zzz",
            "yyyy-MM-ddTHH:mm:ss",
            "MMM d HH:mm",
            "MMM d HH:mm:ss",
            "ddd MMM d HH:mm:ss zzz yyyy",
            "ddd MMM d HH:mm:ss yyyy"
        ];

        if (DateTimeOffset.TryParseExact(
                normalized,
                formats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeLocal,
                out DateTimeOffset exact))
        {
            return exact;
        }

        if (DateTimeOffset.TryParse(
                normalized,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeLocal,
                out DateTimeOffset fallback))
        {
            return fallback;
        }

        return null;
    }

    private static DateTimeOffset? TryParseLastlogTail(string text)
    {
        string normalized = CollapseSpaces(text);
        string[] tokens = normalized.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        // Try suffixes of length 6, 5, 4, 3, 2 to locate the timestamp tail cleanly after Port/From columns.
        for (int take = Math.Min(6, tokens.Length); take >= 2; take--)
        {
            string candidate = string.Join(' ', tokens[^take..]);
            DateTimeOffset? parsed = TryParseFlexibleTimestamp(candidate);
            if (parsed.HasValue)
            {
                return parsed;
            }
        }

        return null;
    }

    private static string CollapseSpaces(string text)
    {
        return string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }

    private static string? ReadNextToken(string text, ref int index)
    {
        while (index < text.Length && char.IsWhiteSpace(text[index]))
        {
            index++;
        }

        if (index >= text.Length)
        {
            return null;
        }

        int start = index;
        while (index < text.Length && !char.IsWhiteSpace(text[index]))
        {
            index++;
        }

        return text[start..index];
    }

    private static IEnumerable<string> EnumerateLines(string content)
    {
        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            yield return line;
        }
    }
}
