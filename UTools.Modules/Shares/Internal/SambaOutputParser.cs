using System.Globalization;
using System.Text.Json;

namespace UTools.Modules.Shares.Internal;

/// <summary>
/// Parsed Samba user entry from pdbedit -L -w without retaining any password hash bytes.
/// </summary>
internal sealed record ParsedPdbUserEntry(
    string Username,
    int Uid,
    bool HasPassword,
    bool IsEnabled,
    DateTimeOffset? PasswordLastChangedUtc);

internal sealed record ParsedSmbStatusResult(
    IReadOnlyList<SmbActiveSessionInfo> Sessions,
    IReadOnlyList<SmbOpenShareConnectionInfo> Connections,
    IReadOnlyList<SmbLockedFileInfo> LockedFiles);

internal static class SambaOutputParser
{
    private const string EmptyNtHash = "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";

    public static IReadOnlyList<ParsedPdbUserEntry> ParsePdbEditSmbPasswd(string stdout)
    {
        var results = new List<ParsedPdbUserEntry>();
        if (string.IsNullOrWhiteSpace(stdout))
        {
            return results;
        }

        foreach (string rawLine in stdout.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r').Trim();
            if (line.Length == 0)
            {
                continue;
            }

            // Format: username:uid:LM_HASH:NT_HASH:[flags]:LCT-HEX:
            string[] parts = line.Split(':');
            if (parts.Length < 6)
            {
                continue;
            }

            string username = parts[0].Trim();
            if (username.Length == 0)
            {
                continue;
            }

            int.TryParse(parts[1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid);

            // Only check whether NT hash (field 3) is populated; NEVER store or emit the hash itself.
            string ntHashField = parts[3].Trim();
            bool hasPassword = ntHashField.Length > 0 &&
                               !string.Equals(ntHashField, EmptyNtHash, StringComparison.OrdinalIgnoreCase);

            string flags = parts[4].Trim();
            bool isDisabled = flags.Contains('D', StringComparison.OrdinalIgnoreCase);
            bool isEnabled = !isDisabled;

            DateTimeOffset? lctUtc = null;
            string lctField = parts[5].Trim();
            if (lctField.StartsWith("LCT-", StringComparison.OrdinalIgnoreCase))
            {
                string hexPart = lctField[4..];
                if (long.TryParse(hexPart, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long unixSeconds) &&
                    unixSeconds > 0 && unixSeconds < 4102444800L)
                {
                    lctUtc = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
                }
            }

            results.Add(new ParsedPdbUserEntry(username, uid, hasPassword, isEnabled, lctUtc));
        }

        return results;
    }

    public static ParsedSmbShareSection? ParseUserShareFile(
        string filePath,
        string content,
        IReadOnlyDictionary<int, string> usernameByUid)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        string fallbackName = Path.GetFileName(filePath);
        string? shareName = null;
        string? path = null;
        string? comment = null;
        bool guestOk = false;
        string? aclRaw = null;

        foreach (string rawLine in content.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r').Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            int eqIdx = line.IndexOf('=');
            if (eqIdx <= 0)
            {
                continue;
            }

            string key = line[..eqIdx].Trim().ToLowerInvariant();
            string value = line[(eqIdx + 1)..].Trim();

            switch (key)
            {
                case "sharename":
                    if (value.Length > 0)
                    {
                        shareName = value;
                    }
                    break;
                case "path":
                    if (value.Length > 0)
                    {
                        path = value;
                    }
                    break;
                case "comment":
                    comment = value.Length > 0 ? value : null;
                    break;
                case "guest_ok":
                    guestOk = value is "y" or "Y" or "yes" or "true" or "1";
                    break;
                case "usershare_acl":
                    aclRaw = value;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string finalName = string.IsNullOrWhiteSpace(shareName) ? fallbackName : shareName;
        if (string.IsNullOrWhiteSpace(finalName))
        {
            return null;
        }

        var roUsers = new SortedSet<string>(StringComparer.Ordinal);
        var rwUsers = new SortedSet<string>(StringComparer.Ordinal);

        if (!string.IsNullOrWhiteSpace(aclRaw))
        {
            foreach (string entry in aclRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                int colonIdx = entry.LastIndexOf(':');
                if (colonIdx <= 0 || colonIdx == entry.Length - 1)
                {
                    continue;
                }

                string principal = entry[..colonIdx].Trim();
                string mode = entry[(colonIdx + 1)..].Trim().ToUpperInvariant();

                if (principal is "S-1-1-0" || string.Equals(principal, "Everyone", StringComparison.OrdinalIgnoreCase))
                {
                    if (guestOk && mode is "R" or "F" or "D")
                    {
                        continue;
                    }

                    continue;
                }

                string? resolvedUser = ResolveUserSharePrincipal(principal, usernameByUid);
                if (string.IsNullOrWhiteSpace(resolvedUser))
                {
                    continue;
                }

                if (mode == "F")
                {
                    roUsers.Remove(resolvedUser);
                    rwUsers.Add(resolvedUser);
                }
                else if (mode == "R" && !rwUsers.Contains(resolvedUser))
                {
                    roUsers.Add(resolvedUser);
                }
            }
        }

        var validUsers = roUsers.Concat(rwUsers).Distinct(StringComparer.Ordinal).OrderBy(u => u, StringComparer.Ordinal).ToList();
        string normalizedPath = path.StartsWith('/') ? ShareValidators.NormalizeLinuxPath(path) : path;

        return new ParsedSmbShareSection(
            Name: finalName,
            Path: normalizedPath,
            Comment: comment,
            IsEnabled: true,
            IsBrowseable: true,
            GuestAllowed: guestOk,
            ReadOnlyUsers: roUsers.ToList(),
            ReadWriteUsers: rwUsers.ToList(),
            ValidUsers: validUsers,
            ReadOnlyDefault: rwUsers.Count == 0,
            SourceLocation: filePath);
    }

    public static ParsedSmbStatusResult? ParseSmbStatusJson(string jsonStdout)
    {
        if (string.IsNullOrWhiteSpace(jsonStdout))
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(jsonStdout);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var sessions = new List<SmbActiveSessionInfo>();
            var usernameByPid = new Dictionary<string, string>(StringComparer.Ordinal);
            if (root.TryGetProperty("sessions", out JsonElement sessionsEl) && sessionsEl.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty prop in sessionsEl.EnumerateObject())
                {
                    JsonElement item = prop.Value;
                    string pid = GetJsonString(item, "server_id", "pid") ?? prop.Name;
                    string username = GetJsonString(item, "username") ?? "-";
                    string group = GetJsonString(item, "groupname") ?? "-";
                    string machine = GetJsonString(item, "remote_machine") ?? "-";
                    string address = GetJsonString(item, "hostname") ?? machine;
                    string? protocol = GetJsonString(item, "protocol_version");
                    string? encryption = null;

                    if (item.TryGetProperty("encryption", out JsonElement encEl) && encEl.ValueKind == JsonValueKind.Object)
                    {
                        encryption = GetJsonString(encEl, "cipher");
                    }

                    sessions.Add(new SmbActiveSessionInfo(pid, username, group, machine, address, protocol, encryption));
                    if (!string.IsNullOrWhiteSpace(username) && username != "-")
                    {
                        usernameByPid[pid] = username;
                    }
                }
            }

            var connections = new List<SmbOpenShareConnectionInfo>();
            if (root.TryGetProperty("tcons", out JsonElement tconsEl) && tconsEl.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty prop in tconsEl.EnumerateObject())
                {
                    JsonElement item = prop.Value;
                    string share = GetJsonString(item, "service") ?? "-";
                    string pid = GetJsonString(item, "server_id", "pid") ?? prop.Name;
                    string machine = GetJsonString(item, "machine") ?? "-";
                    string? connectedAt = GetJsonString(item, "connected_at");
                    usernameByPid.TryGetValue(pid, out string? username);

                    connections.Add(new SmbOpenShareConnectionInfo(share, pid, username, machine, connectedAt));
                }
            }

            var lockedFiles = new List<SmbLockedFileInfo>();
            if (root.TryGetProperty("open_files", out JsonElement openFilesEl) && openFilesEl.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty prop in openFilesEl.EnumerateObject())
                {
                    JsonElement item = prop.Value;
                    string servicePath = GetJsonString(item, "service_path") ?? "-";
                    string fileName = GetJsonString(item, "filename") ?? prop.Name;
                    string? uid = GetJsonString(item, "uid");

                    string? pid = null;
                    string? accessMode = null;
                    string? openedAt = null;
                    if (item.TryGetProperty("opens", out JsonElement opensEl) && opensEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (JsonProperty openProp in opensEl.EnumerateObject())
                        {
                            JsonElement openItem = openProp.Value;
                            pid = GetJsonString(openItem, "server_id", "pid") ?? openProp.Name;
                            accessMode = GetJsonString(openItem, "share_mode") ??
                                         (openItem.TryGetProperty("access_mask", out JsonElement amEl) ? GetJsonString(amEl, "raw") : null);
                            openedAt = GetJsonString(openItem, "opened_at");
                            break;
                        }
                    }

                    lockedFiles.Add(new SmbLockedFileInfo(servicePath, fileName, pid, uid, accessMode, openedAt));
                }
            }

            return new ParsedSmbStatusResult(sessions, connections, lockedFiles);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static ParsedSmbStatusResult ParseSmbStatusText(
        string? briefStdout,
        string? sharesStdout,
        string? locksStdout)
    {
        var sessions = new List<SmbActiveSessionInfo>();
        var usernameByPid = new Dictionary<string, string>(StringComparer.Ordinal);

        if (!string.IsNullOrWhiteSpace(briefStdout))
        {
            bool inTable = false;
            foreach (string raw in briefStdout.Split('\n'))
            {
                string line = raw.TrimEnd('\r').Trim();
                if (line.StartsWith("---", StringComparison.Ordinal))
                {
                    inTable = true;
                    continue;
                }

                if (!inTable || line.Length == 0)
                {
                    continue;
                }

                string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 4 || !char.IsDigit(cols[0][0]))
                {
                    continue;
                }

                string pid = cols[0];
                string username = cols[1];
                string group = cols[2];
                string machine = cols[3];
                string address = cols.Length >= 5 ? cols[4].Trim('(', ')') : machine;
                string? protocol = cols.Length >= 6 ? cols[5] : null;
                string? encryption = cols.Length >= 7 && cols[6] != "-" ? cols[6] : null;

                sessions.Add(new SmbActiveSessionInfo(pid, username, group, machine, address, protocol, encryption));
                usernameByPid[pid] = username;
            }
        }

        var connections = new List<SmbOpenShareConnectionInfo>();
        if (!string.IsNullOrWhiteSpace(sharesStdout))
        {
            bool inTable = false;
            foreach (string raw in sharesStdout.Split('\n'))
            {
                string line = raw.TrimEnd('\r').Trim();
                if (line.StartsWith("---", StringComparison.Ordinal))
                {
                    inTable = true;
                    continue;
                }

                if (!inTable || line.Length == 0)
                {
                    continue;
                }

                string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 3)
                {
                    continue;
                }

                string share = cols[0];
                string pid = cols[1];
                string machine = cols[2];
                string? connectedAt = cols.Length > 3 ? string.Join(' ', cols[3..]) : null;
                usernameByPid.TryGetValue(pid, out string? username);

                connections.Add(new SmbOpenShareConnectionInfo(share, pid, username, machine, connectedAt));
            }
        }

        var lockedFiles = new List<SmbLockedFileInfo>();
        if (!string.IsNullOrWhiteSpace(locksStdout) && !locksStdout.Contains("No locked files", StringComparison.OrdinalIgnoreCase))
        {
            bool inTable = false;
            foreach (string raw in locksStdout.Split('\n'))
            {
                string line = raw.TrimEnd('\r').Trim();
                if (line.StartsWith("---", StringComparison.Ordinal))
                {
                    inTable = true;
                    continue;
                }

                if (!inTable || line.Length == 0)
                {
                    continue;
                }

                string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 8 || !char.IsDigit(cols[0][0]))
                {
                    continue;
                }

                string pid = cols[0];
                string uid = cols[1];
                string accessMode = cols[3];
                string sharePath = cols[6];
                string fileName = cols[7];
                string? openedAt = cols.Length > 8 ? string.Join(' ', cols[8..]) : null;

                lockedFiles.Add(new SmbLockedFileInfo(sharePath, fileName, pid, uid, accessMode, openedAt));
            }
        }

        return new ParsedSmbStatusResult(sessions, connections, lockedFiles);
    }

    public static IReadOnlyList<string> ParseIpv4Addresses(string stdout)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(stdout))
        {
            return result;
        }

        foreach (string raw in stdout.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (line.Length == 0)
            {
                continue;
            }

            // ip -4 -o addr show scope global
            // 2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0\ ...
            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < tokens.Length - 1; i++)
            {
                if (string.Equals(tokens[i], "inet", StringComparison.Ordinal))
                {
                    string addrWithCidr = tokens[i + 1];
                    int slashIdx = addrWithCidr.IndexOf('/');
                    string ip = slashIdx > 0 ? addrWithCidr[..slashIdx] : addrWithCidr;
                    if (!string.IsNullOrWhiteSpace(ip) && !ip.StartsWith("127.", StringComparison.Ordinal))
                    {
                        result.Add(ip);
                    }
                    break;
                }
            }
        }

        return result.Distinct(StringComparer.Ordinal).ToList();
    }

    private static string? ResolveUserSharePrincipal(
        string principal,
        IReadOnlyDictionary<int, string> usernameByUid)
    {
        if (principal.StartsWith("S-1-22-1-", StringComparison.OrdinalIgnoreCase))
        {
            string uidPart = principal["S-1-22-1-".Length..];
            if (int.TryParse(uidPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int uid) &&
                usernameByUid.TryGetValue(uid, out string? name))
            {
                return name;
            }

            return null;
        }

        if (principal.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        int slashIdx = principal.LastIndexOf('\\');
        return slashIdx >= 0 && slashIdx < principal.Length - 1
            ? principal[(slashIdx + 1)..]
            : principal;
    }

    private static string? GetJsonString(JsonElement obj, params string[] keys)
    {
        foreach (string key in keys)
        {
            if (obj.TryGetProperty(key, out JsonElement val))
            {
                return val.ValueKind switch
                {
                    JsonValueKind.String => val.GetString(),
                    JsonValueKind.Number => val.GetRawText(),
                    JsonValueKind.Object => GetJsonString(val, "pid"),
                    _ => null
                };
            }
        }

        return null;
    }
}
