using System.Text;

namespace UTools.Modules.Shares.Internal;

internal sealed record ParsedSmbShareSection(
    string Name,
    string Path,
    string? Comment,
    bool IsEnabled,
    bool IsBrowseable,
    bool GuestAllowed,
    IReadOnlyList<string> ReadOnlyUsers,
    IReadOnlyList<string> ReadWriteUsers,
    IReadOnlyList<string> ValidUsers,
    bool ReadOnlyDefault,
    string SourceLocation);

internal sealed record ParsedSmbConfigDocument(
    string Workgroup,
    string? ServerString,
    string UserSharePath,
    IReadOnlyList<string> Includes,
    IReadOnlyList<ParsedSmbShareSection> Shares);

internal sealed record UToolsShareConfigEntry(
    string Name,
    string Path,
    string? Comment,
    bool IsEnabled,
    bool IsBrowseable,
    IReadOnlyList<string> ReadOnlyUsers,
    IReadOnlyList<string> ReadWriteUsers);

internal static class SambaConfigCodec
{
    public const string DefaultSmbConfPath = "/etc/samba/smb.conf";
    public const string DefaultUToolsSharesConfPath = "/etc/samba/utools-shares.conf";
    public const string DefaultUserSharesDirPath = "/var/lib/samba/usershares";
    public const string ManagedIncludeHeaderComment = "# Managed by UTools — network folder shares";
    private const string EnabledMetaPrefix = "# utools-enabled:";

    public static ParsedSmbConfigDocument ParseSmbConfig(string content, string sourceLocation)
    {
        string workgroup = "WORKGROUP";
        string? serverString = null;
        string userSharePath = DefaultUserSharesDirPath;
        var includes = new List<string>();
        var sections = new Dictionary<string, MutableSection>(StringComparer.OrdinalIgnoreCase);
        var sectionOrder = new List<string>();

        string? currentSectionName = null;
        bool? pendingMetaEnabled = null;

        foreach (string logicalLine in ReadLogicalLines(content ?? string.Empty))
        {
            string trimmed = logicalLine.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (trimmed.StartsWith(EnabledMetaPrefix, StringComparison.OrdinalIgnoreCase))
            {
                string val = trimmed[EnabledMetaPrefix.Length..].Trim();
                pendingMetaEnabled = ParseSambaBool(val, defaultValue: true);
                continue;
            }

            if (trimmed.StartsWith('#') || trimmed.StartsWith(';'))
            {
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 3)
            {
                string sectionName = trimmed[1..^1].Trim();
                currentSectionName = sectionName;

                if (!sections.TryGetValue(sectionName, out MutableSection? existing))
                {
                    existing = new MutableSection(sectionName);
                    sections[sectionName] = existing;
                    sectionOrder.Add(sectionName);
                }

                if (pendingMetaEnabled.HasValue && !string.Equals(sectionName, "global", StringComparison.OrdinalIgnoreCase))
                {
                    existing.MetaEnabled = pendingMetaEnabled.Value;
                }

                pendingMetaEnabled = null;
                continue;
            }

            pendingMetaEnabled = null;
            int eqIdx = trimmed.IndexOf('=');
            if (eqIdx <= 0)
            {
                continue;
            }

            string key = NormalizeKey(trimmed[..eqIdx]);
            string value = trimmed[(eqIdx + 1)..].Trim();

            if (currentSectionName is null || string.Equals(currentSectionName, "global", StringComparison.OrdinalIgnoreCase))
            {
                switch (key)
                {
                    case "workgroup":
                        if (!string.IsNullOrWhiteSpace(value))
                        {
                            workgroup = value.Trim();
                        }
                        break;
                    case "server string":
                        serverString = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
                        break;
                    case "usershare path":
                        if (!string.IsNullOrWhiteSpace(value))
                        {
                            userSharePath = value.Trim();
                        }
                        break;
                    case "include":
                        if (!string.IsNullOrWhiteSpace(value))
                        {
                            includes.Add(value.Trim());
                        }
                        break;
                }
            }
            else if (sections.TryGetValue(currentSectionName, out MutableSection? sec))
            {
                ApplySectionParameter(sec, key, value);
            }
        }

        var shares = new List<ParsedSmbShareSection>();
        foreach (string name in sectionOrder)
        {
            if (ShareValidators.ReservedSectionNames.Contains(name))
            {
                continue;
            }

            MutableSection sec = sections[name];
            if (string.IsNullOrWhiteSpace(sec.Path))
            {
                continue;
            }

            shares.Add(BuildShareSection(sec, sourceLocation));
        }

        return new ParsedSmbConfigDocument(workgroup, serverString, userSharePath, includes, shares);
    }

    public static string RenderUToolsSharesConfig(IReadOnlyList<UToolsShareConfigEntry> entries)
    {
        var sb = new StringBuilder();
        sb.Append(ManagedIncludeHeaderComment).Append('\n');
        sb.Append("# Do not edit this file manually; changes will be overwritten by UTools.\n");

        foreach (UToolsShareConfigEntry entry in entries.OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
        {
            var roUsers = entry.ReadOnlyUsers
                .Where(u => !string.IsNullOrWhiteSpace(u))
                .Distinct(StringComparer.Ordinal)
                .OrderBy(u => u, StringComparer.Ordinal)
                .ToList();

            var rwUsers = entry.ReadWriteUsers
                .Where(u => !string.IsNullOrWhiteSpace(u))
                .Distinct(StringComparer.Ordinal)
                .OrderBy(u => u, StringComparer.Ordinal)
                .ToList();

            var allUsers = roUsers
                .Concat(rwUsers)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(u => u, StringComparer.Ordinal)
                .ToList();

            bool effectiveAvailable = entry.IsEnabled && allUsers.Count > 0;

            sb.Append('\n');
            sb.Append(EnabledMetaPrefix).Append(' ').Append(entry.IsEnabled ? "true" : "false").Append('\n');
            sb.Append('[').Append(entry.Name).Append("]\n");
            sb.Append("    path = ").Append(ShareValidators.NormalizeLinuxPath(entry.Path)).Append('\n');

            if (!string.IsNullOrWhiteSpace(entry.Comment))
            {
                sb.Append("    comment = ").Append(SanitizeConfigValue(entry.Comment)).Append('\n');
            }

            sb.Append("    browseable = ").Append(entry.IsBrowseable ? "yes" : "no").Append('\n');
            sb.Append("    available = ").Append(effectiveAvailable ? "yes" : "no").Append('\n');
            sb.Append("    guest ok = no\n");
            sb.Append("    read only = yes\n");

            if (allUsers.Count > 0)
            {
                sb.Append("    valid users = ").Append(string.Join(", ", allUsers)).Append('\n');
            }

            if (roUsers.Count > 0)
            {
                sb.Append("    read list = ").Append(string.Join(", ", roUsers)).Append('\n');
            }

            if (rwUsers.Count > 0)
            {
                sb.Append("    write list = ").Append(string.Join(", ", rwUsers)).Append('\n');
            }

            sb.Append("    create mask = 0664\n");
            sb.Append("    force create mode = 0660\n");
            sb.Append("    directory mask = 2775\n");
            sb.Append("    force directory mode = 2770\n");
            sb.Append("    inherit permissions = yes\n");
            sb.Append("    inherit acls = yes\n");
        }

        return sb.ToString();
    }

    public static bool HasIncludePath(string smbConfContent, string targetIncludePath)
    {
        ParsedSmbConfigDocument doc = ParseSmbConfig(smbConfContent, DefaultSmbConfPath);
        string normalizedTarget = ShareValidators.NormalizeLinuxPath(targetIncludePath);
        return doc.Includes.Any(inc =>
            string.Equals(ShareValidators.NormalizeLinuxPath(inc), normalizedTarget, StringComparison.Ordinal));
    }

    public static string EnsureUToolsIncludeLossless(string smbConfContent, string utoolsSharesConfPath)
    {
        string normalizedTarget = ShareValidators.NormalizeLinuxPath(utoolsSharesConfPath);
        if (HasIncludePath(smbConfContent, normalizedTarget))
        {
            return smbConfContent;
        }

        var sb = new StringBuilder(smbConfContent.Length + 160);
        sb.Append(smbConfContent);

        if (smbConfContent.Length > 0 && !smbConfContent.EndsWith('\n'))
        {
            sb.Append('\n');
        }

        if (smbConfContent.Length > 0 && !smbConfContent.EndsWith("\n\n", StringComparison.Ordinal))
        {
            sb.Append('\n');
        }

        sb.Append(ManagedIncludeHeaderComment).Append('\n');
        sb.Append("[global]\n");
        sb.Append("    include = ").Append(normalizedTarget).Append('\n');

        return sb.ToString();
    }

    public static string RemoveSectionLossless(string smbConfContent, string sectionName, out bool removed)
    {
        removed = false;
        string[] lines = SplitLinesPreserveOrder(smbConfContent);
        var output = new List<string>(lines.Length);

        bool skipping = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string trimmed = line.Trim();

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 3)
            {
                string header = trimmed[1..^1].Trim();
                if (string.Equals(header, sectionName, StringComparison.OrdinalIgnoreCase))
                {
                    // Drop an immediately preceding UTools metadata comment belonging to this section.
                    while (output.Count > 0 && output[^1].Trim().StartsWith(EnabledMetaPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        output.RemoveAt(output.Count - 1);
                    }

                    skipping = true;
                    removed = true;
                    continue;
                }

                skipping = false;
            }

            if (!skipping)
            {
                output.Add(line);
            }
        }

        if (!removed)
        {
            return smbConfContent;
        }

        // Collapse excessive trailing blank lines while keeping a single trailing LF.
        while (output.Count > 0 && string.IsNullOrWhiteSpace(output[^1]))
        {
            output.RemoveAt(output.Count - 1);
        }

        return output.Count == 0 ? string.Empty : string.Join('\n', output) + "\n";
    }

    public static string SetGlobalParameterLossless(string smbConfContent, string key, string value)
    {
        string normalizedKey = NormalizeKey(key);
        string cleanValue = SanitizeConfigValue(value);
        string[] lines = SplitLinesPreserveOrder(smbConfContent);
        var output = new List<string>(lines.Length + 4);

        bool inGlobal = false;
        bool seenGlobal = false;
        bool updated = false;
        int insertAfterGlobalIndex = -1;

        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            string trimmed = line.Trim();

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 3)
            {
                if (inGlobal && !updated && insertAfterGlobalIndex < 0)
                {
                    insertAfterGlobalIndex = output.Count;
                }

                string header = trimmed[1..^1].Trim();
                inGlobal = string.Equals(header, "global", StringComparison.OrdinalIgnoreCase);
                if (inGlobal)
                {
                    seenGlobal = true;
                    if (insertAfterGlobalIndex < 0)
                    {
                        insertAfterGlobalIndex = output.Count + 1;
                    }
                }

                output.Add(line);
                continue;
            }

            if (inGlobal && !updated && !trimmed.StartsWith('#') && !trimmed.StartsWith(';'))
            {
                int eqIdx = trimmed.IndexOf('=');
                if (eqIdx > 0 && NormalizeKey(trimmed[..eqIdx]) == normalizedKey)
                {
                    int leadingLen = 0;
                    while (leadingLen < line.Length && (line[leadingLen] == ' ' || line[leadingLen] == '\t'))
                    {
                        leadingLen++;
                    }

                    string indent = leadingLen > 0 ? line[..leadingLen] : "    ";
                    output.Add($"{indent}{key.Trim()} = {cleanValue}");
                    updated = true;
                    continue;
                }
            }

            output.Add(line);
        }

        if (!updated)
        {
            if (seenGlobal && insertAfterGlobalIndex >= 0 && insertAfterGlobalIndex <= output.Count)
            {
                output.Insert(insertAfterGlobalIndex, $"    {key.Trim()} = {cleanValue}");
            }
            else
            {
                output.Insert(0, $"    {key.Trim()} = {cleanValue}");
                output.Insert(0, "[global]");
            }
        }

        return string.Join('\n', output) + "\n";
    }

    public static IReadOnlyList<string> ParseUserList(string? rawValue)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return Array.Empty<string>();
        }

        var result = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        foreach (char c in rawValue)
        {
            if (c == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (!inQuotes && (c == ',' || char.IsWhiteSpace(c)))
            {
                FlushToken(current, result);
                continue;
            }

            current.Append(c);
        }

        FlushToken(current, result);
        return result.Distinct(StringComparer.Ordinal).ToList();
    }

    private static void FlushToken(StringBuilder sb, List<string> tokens)
    {
        if (sb.Length == 0)
        {
            return;
        }

        string token = sb.ToString().Trim();
        sb.Clear();
        if (token.Length > 0)
        {
            tokens.Add(token);
        }
    }

    private static void ApplySectionParameter(MutableSection sec, string key, string value)
    {
        switch (key)
        {
            case "path":
            case "directory":
                sec.Path = value;
                break;
            case "comment":
                sec.Comment = string.IsNullOrWhiteSpace(value) ? null : value;
                break;
            case "browseable":
            case "browsable":
                sec.IsBrowseable = ParseSambaBool(value, defaultValue: true);
                break;
            case "available":
                sec.Available = ParseSambaBool(value, defaultValue: true);
                break;
            case "guest ok":
            case "public":
                sec.GuestAllowed = ParseSambaBool(value, defaultValue: false);
                break;
            case "read only":
                sec.ReadOnly = ParseSambaBool(value, defaultValue: true);
                break;
            case "writable":
            case "writeable":
            case "write ok":
                sec.ReadOnly = !ParseSambaBool(value, defaultValue: false);
                break;
            case "valid users":
                sec.ValidUsers = ParseUserList(value);
                break;
            case "read list":
                sec.ReadList = ParseUserList(value);
                break;
            case "write list":
                sec.WriteList = ParseUserList(value);
                break;
        }
    }

    private static ParsedSmbShareSection BuildShareSection(MutableSection sec, string sourceLocation)
    {
        var readWrite = new SortedSet<string>(StringComparer.Ordinal);
        var readOnly = new SortedSet<string>(StringComparer.Ordinal);

        if (sec.ValidUsers.Count > 0)
        {
            if (sec.ReadOnly)
            {
                foreach (string u in sec.ValidUsers)
                {
                    readOnly.Add(u);
                }
            }
            else
            {
                foreach (string u in sec.ValidUsers)
                {
                    readWrite.Add(u);
                }
            }
        }

        // In Samba, write list overrides read only / read list; read list restricts to read-only.
        foreach (string u in sec.ReadList)
        {
            if (sec.ValidUsers.Count > 0 && !sec.ValidUsers.Contains(u, StringComparer.Ordinal))
            {
                continue;
            }

            readWrite.Remove(u);
            readOnly.Add(u);
        }

        foreach (string u in sec.WriteList)
        {
            if (sec.ValidUsers.Count > 0 && !sec.ValidUsers.Contains(u, StringComparer.Ordinal))
            {
                continue;
            }

            readOnly.Remove(u);
            readWrite.Add(u);
        }

        bool isEnabled = sec.MetaEnabled ?? sec.Available;
        string normalizedPath = sec.Path.StartsWith('/')
            ? ShareValidators.NormalizeLinuxPath(sec.Path)
            : sec.Path.Trim();

        return new ParsedSmbShareSection(
            Name: sec.Name,
            Path: normalizedPath,
            Comment: sec.Comment,
            IsEnabled: isEnabled,
            IsBrowseable: sec.IsBrowseable,
            GuestAllowed: sec.GuestAllowed,
            ReadOnlyUsers: readOnly.ToList(),
            ReadWriteUsers: readWrite.ToList(),
            ValidUsers: sec.ValidUsers,
            ReadOnlyDefault: sec.ReadOnly,
            SourceLocation: sourceLocation);
    }

    private static IEnumerable<string> ReadLogicalLines(string content)
    {
        string normalized = content.Replace("\r\n", "\n").Replace('\r', '\n');
        string[] rawLines = normalized.Split('\n');
        var sb = new StringBuilder();

        foreach (string raw in rawLines)
        {
            if (raw.EndsWith('\\'))
            {
                sb.Append(raw[..^1]);
                continue;
            }

            if (sb.Length > 0)
            {
                sb.Append(raw);
                yield return sb.ToString();
                sb.Clear();
            }
            else
            {
                yield return raw;
            }
        }

        if (sb.Length > 0)
        {
            yield return sb.ToString();
        }
    }

    private static string[] SplitLinesPreserveOrder(string content)
    {
        string normalized = (content ?? string.Empty).Replace("\r\n", "\n").Replace('\r', '\n');
        if (normalized.Length == 0)
        {
            return [];
        }

        if (normalized.EndsWith('\n'))
        {
            normalized = normalized[..^1];
        }

        return normalized.Split('\n');
    }

    private static string NormalizeKey(string rawKey)
    {
        string trimmed = rawKey.Trim().ToLowerInvariant();
        var sb = new StringBuilder(trimmed.Length);
        bool prevSpace = false;

        foreach (char c in trimmed)
        {
            if (char.IsWhiteSpace(c))
            {
                if (!prevSpace)
                {
                    sb.Append(' ');
                    prevSpace = true;
                }
            }
            else
            {
                sb.Append(c);
                prevSpace = false;
            }
        }

        return sb.ToString();
    }

    private static bool ParseSambaBool(string value, bool defaultValue)
    {
        return value.Trim().ToLowerInvariant() switch
        {
            "yes" or "true" or "1" or "on" => true,
            "no" or "false" or "0" or "off" => false,
            _ => defaultValue
        };
    }

    private static string SanitizeConfigValue(string value)
    {
        return value.Replace('\r', ' ').Replace('\n', ' ').Replace('\0', ' ').Trim();
    }

    private sealed class MutableSection(string name)
    {
        public string Name { get; } = name;
        public string Path { get; set; } = string.Empty;
        public string? Comment { get; set; }
        public bool IsBrowseable { get; set; } = true;
        public bool Available { get; set; } = true;
        public bool? MetaEnabled { get; set; }
        public bool GuestAllowed { get; set; }
        public bool ReadOnly { get; set; } = true;
        public IReadOnlyList<string> ValidUsers { get; set; } = Array.Empty<string>();
        public IReadOnlyList<string> ReadList { get; set; } = Array.Empty<string>();
        public IReadOnlyList<string> WriteList { get; set; } = Array.Empty<string>();
    }
}
