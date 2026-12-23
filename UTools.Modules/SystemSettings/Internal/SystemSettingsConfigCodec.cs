using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace UTools.Modules.SystemSettings.Internal;

internal sealed record ParsedSshEffectiveConfig(
    int Port,
    SshAuthMode AuthMode,
    SshRootLoginPolicy RootLoginPolicy);

internal sealed record ParsedLocaleEntry(
    string Locale,
    bool IsEnabled);

internal sealed record ParsedJournaldConfig(
    JournalStorageMode StorageMode,
    int? SystemMaxUseMegabytes,
    int? RuntimeMaxUseMegabytes,
    int? MaxRetentionDays);

internal sealed record ParsedCoredumpConfig(
    bool Enabled,
    int? MaxUseMegabytes);

internal sealed record ParsedUToolsConfig(
    string BindAddress,
    int Port,
    bool UseHttps,
    UToolsOperatingMode Mode);

internal static partial class SystemSettingsConfigCodec
{
    public const string SshIncludeLine = "Include /etc/ssh/sshd_config.d/*.conf";

    // -------------------- SSH --------------------

    public static bool HasSshIncludeDirective(string? sshdConfigContent, string dropInGlob = "/etc/ssh/sshd_config.d/*.conf")
    {
        if (string.IsNullOrWhiteSpace(sshdConfigContent))
        {
            return false;
        }

        foreach (string rawLine in SplitLines(sshdConfigContent))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.StartsWith('#') || trimmed.Length == 0)
            {
                continue;
            }

            if (trimmed.StartsWith("Include", StringComparison.OrdinalIgnoreCase) &&
                trimmed.Length > 7 &&
                char.IsWhiteSpace(trimmed[7]))
            {
                string target = trimmed[7..].Trim();
                if (string.Equals(target, dropInGlob, StringComparison.Ordinal) ||
                    target.Contains("/etc/ssh/sshd_config.d/", StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static string EnsureSshIncludeDirective(string? sshdConfigContent)
    {
        if (HasSshIncludeDirective(sshdConfigContent))
        {
            return sshdConfigContent ?? string.Empty;
        }

        string existing = (sshdConfigContent ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);
        var sb = new StringBuilder();
        sb.Append("# Managed by UTools: load drop-in overrides\n");
        sb.Append(SshIncludeLine);
        sb.Append('\n');
        if (!string.IsNullOrEmpty(existing))
        {
            sb.Append('\n');
            sb.Append(existing);
            if (!existing.EndsWith('\n'))
            {
                sb.Append('\n');
            }
        }

        return sb.ToString();
    }

    public static string RenderSshDropIn(SshAuthMode authMode, SshRootLoginPolicy rootLoginPolicy, int port)
    {
        string passwordAuth = authMode == SshAuthMode.KeyOnly ? "no" : "yes";
        string permitRoot = rootLoginPolicy switch
        {
            SshRootLoginPolicy.Allowed => "yes",
            SshRootLoginPolicy.KeyOnly => "prohibit-password",
            _ => "no"
        };

        var sb = new StringBuilder();
        sb.Append("# Managed by UTools System Settings\n");
        sb.Append($"Port {port.ToString(CultureInfo.InvariantCulture)}\n");
        sb.Append("PubkeyAuthentication yes\n");
        sb.Append($"PasswordAuthentication {passwordAuth}\n");
        sb.Append($"KbdInteractiveAuthentication {passwordAuth}\n");
        sb.Append($"PermitRootLogin {permitRoot}\n");
        return sb.ToString();
    }

    public static ParsedSshEffectiveConfig ParseSshConfigText(string? text, ParsedSshEffectiveConfig? fallback = null)
    {
        int port = fallback?.Port ?? 22;
        bool passwordAuth = (fallback?.AuthMode ?? SshAuthMode.PasswordAndKey) == SshAuthMode.PasswordAndKey;
        SshRootLoginPolicy rootPolicy = fallback?.RootLoginPolicy ?? SshRootLoginPolicy.KeyOnly;

        if (string.IsNullOrWhiteSpace(text))
        {
            return new ParsedSshEffectiveConfig(port, passwordAuth ? SshAuthMode.PasswordAndKey : SshAuthMode.KeyOnly, rootPolicy);
        }

        bool sawPort = false;
        foreach (string rawLine in SplitLines(text))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (trimmed.StartsWith("Match ", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            int splitIdx = trimmed.IndexOfAny([' ', '\t', '=']);
            if (splitIdx <= 0)
            {
                continue;
            }

            string key = trimmed[..splitIdx].Trim().ToLowerInvariant();
            string value = trimmed[(splitIdx + 1)..].Trim().TrimStart('=').Trim();
            if (value.Length == 0)
            {
                continue;
            }

            switch (key)
            {
                case "port":
                    if (!sawPort && int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPort) &&
                        parsedPort is >= 1 and <= 65535)
                    {
                        port = parsedPort;
                        sawPort = true;
                    }
                    break;
                case "passwordauthentication":
                    passwordAuth = ParseYesNo(value, passwordAuth);
                    break;
                case "permitrootlogin":
                    rootPolicy = ParseRootLoginPolicy(value, rootPolicy);
                    break;
            }
        }

        return new ParsedSshEffectiveConfig(
            port,
            passwordAuth ? SshAuthMode.PasswordAndKey : SshAuthMode.KeyOnly,
            rootPolicy);
    }

    // -------------------- Locale --------------------

    public static IReadOnlyList<ParsedLocaleEntry> ParseLocaleGenUtf8(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<ParsedLocaleEntry>();
        }

        var result = new List<ParsedLocaleEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in SplitLines(content))
        {
            string trimmed = rawLine.Trim();
            bool enabled = true;
            string body = trimmed;

            if (trimmed.StartsWith('#'))
            {
                enabled = false;
                body = trimmed[1..].TrimStart();
            }

            Match m = LocaleGenLineRegex().Match(body);
            if (!m.Success)
            {
                continue;
            }

            string locale = m.Groups["loc"].Value;
            string charset = m.Groups["cs"].Value;
            if (!charset.Equals("UTF-8", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (seen.Add(locale))
            {
                result.Add(new ParsedLocaleEntry(locale, enabled));
            }
            else if (enabled)
            {
                int idx = result.FindIndex(e => string.Equals(e.Locale, locale, StringComparison.OrdinalIgnoreCase));
                if (idx >= 0)
                {
                    result[idx] = result[idx] with { IsEnabled = true };
                }
            }
        }

        return result
            .OrderBy(e => e.Locale, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static string EnableLocalesInLocaleGenLossless(string? content, IReadOnlyCollection<string> localesToEnable, out bool changed)
    {
        changed = false;
        if (localesToEnable.Count == 0)
        {
            return content ?? string.Empty;
        }

        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string loc in localesToEnable)
        {
            if (loc is "C" or "C.UTF-8" or "POSIX")
            {
                continue;
            }

            targets.Add(loc.Trim());
        }

        if (targets.Count == 0)
        {
            return content ?? string.Empty;
        }

        string normalized = (content ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);
        var lines = normalized.Length == 0
            ? new List<string>()
            : new List<string>(normalized.TrimEnd('\n').Split('\n'));
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < lines.Count; i++)
        {
            string trimmed = lines[i].Trim();
            bool commented = trimmed.StartsWith('#');
            string body = commented ? trimmed[1..].TrimStart() : trimmed;
            Match m = LocaleGenLineRegex().Match(body);
            if (!m.Success)
            {
                continue;
            }

            string loc = m.Groups["loc"].Value;
            if (!targets.Contains(loc))
            {
                continue;
            }

            found.Add(loc);
            if (commented)
            {
                lines[i] = body;
                changed = true;
            }
        }

        foreach (string loc in targets.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (!found.Contains(loc) && loc.Contains("UTF-8", StringComparison.OrdinalIgnoreCase))
            {
                lines.Add($"{loc} UTF-8");
                changed = true;
            }
        }

        return lines.Count == 0 ? string.Empty : string.Join('\n', lines) + '\n';
    }

    public static string? ParseDefaultLocaleLang(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        foreach (string rawLine in SplitLines(content))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.StartsWith("LANG=", StringComparison.Ordinal))
            {
                return UnquoteValue(trimmed[5..]);
            }
        }

        return null;
    }

    public static string UpsertDefaultLocaleLang(string? content, string lang)
    {
        string normalized = (content ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);
        var lines = normalized.Length == 0
            ? new List<string>()
            : new List<string>(normalized.TrimEnd('\n').Split('\n'));

        bool updated = false;
        for (int i = 0; i < lines.Count; i++)
        {
            if (lines[i].TrimStart().StartsWith("LANG=", StringComparison.Ordinal))
            {
                lines[i] = $"LANG={lang}";
                updated = true;
            }
        }

        if (!updated)
        {
            lines.Insert(0, $"LANG={lang}");
        }

        return string.Join('\n', lines) + '\n';
    }

    // -------------------- Timesyncd --------------------

    public static IReadOnlyList<string> ParseTimesyncdNtpServers(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<string>();
        }

        string section = string.Empty;
        foreach (string rawLine in SplitLines(content))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith(';'))
            {
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
            {
                section = trimmed[1..^1].Trim();
                continue;
            }

            if (!section.Equals("Time", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = trimmed[..eq].Trim();
            if (key.Equals("NTP", StringComparison.OrdinalIgnoreCase))
            {
                string val = trimmed[(eq + 1)..].Trim();
                return val.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            }
        }

        return Array.Empty<string>();
    }

    public static string RenderTimesyncdDropIn(IReadOnlyList<string> servers)
    {
        var sb = new StringBuilder();
        sb.Append("# Managed by UTools System Settings\n");
        sb.Append("[Time]\n");
        sb.Append($"NTP={string.Join(' ', servers)}\n");
        return sb.ToString();
    }

    // -------------------- Swap (/etc/fstab & sysctl) --------------------

    public static string? FindManagedSwapFileInFstab(string? fstabContent)
    {
        if (string.IsNullOrWhiteSpace(fstabContent))
        {
            return null;
        }

        foreach (string rawLine in SplitLines(fstabContent))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            string[] tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length >= 3 &&
                tokens[2].Equals("swap", StringComparison.OrdinalIgnoreCase) &&
                IsManagedSwapPath(tokens[0]))
            {
                return tokens[0];
            }
        }

        return null;
    }

    public static string UpsertManagedSwapInFstabLossless(string? fstabContent, string? newSwapFilePath)
    {
        string newline = fstabContent?.Contains("\r\n", StringComparison.Ordinal) == true ? "\r\n" : "\n";
        string normalized = (fstabContent ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);
        var lines = normalized.Length == 0
            ? new List<string>()
            : new List<string>(normalized.TrimEnd('\n').Split('\n'));

        var kept = new List<string>(lines.Count + 1);
        for (int i = 0; i < lines.Count; i++)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.Length > 0 && !trimmed.StartsWith('#'))
            {
                string[] tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (tokens.Length >= 3 &&
                    tokens[2].Equals("swap", StringComparison.OrdinalIgnoreCase) &&
                    IsManagedSwapPath(tokens[0]))
                {
                    continue;
                }
            }

            kept.Add(lines[i]);
        }

        if (!string.IsNullOrWhiteSpace(newSwapFilePath))
        {
            kept.Add($"{newSwapFilePath}\tnone\tswap\tsw,nofail\t0\t0");
        }

        return kept.Count == 0 ? string.Empty : string.Join(newline, kept) + newline;
    }

    public static bool IsManagedSwapPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string trimmed = path.Trim();
        return trimmed.EndsWith("/" + SystemSettingsStoragePaths.ManagedSwapFileName, StringComparison.Ordinal) ||
               trimmed.Equals("/" + SystemSettingsStoragePaths.ManagedSwapFileName, StringComparison.Ordinal);
    }

    public static int? ParseSwappinessConfig(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        foreach (string rawLine in SplitLines(content))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith(';'))
            {
                continue;
            }

            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            if (trimmed[..eq].Trim().Equals("vm.swappiness", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(trimmed[(eq + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int val) &&
                val is >= 0 and <= 100)
            {
                return val;
            }
        }

        return null;
    }

    public static string RenderSwappinessSysctl(int swappiness) =>
        $"# Managed by UTools System Settings\nvm.swappiness = {swappiness.ToString(CultureInfo.InvariantCulture)}\n";

    // -------------------- Journald & Coredump --------------------

    public static ParsedJournaldConfig ParseJournaldDropIn(string? content)
    {
        var storage = JournalStorageMode.Auto;
        int? systemMaxMb = null;
        int? runtimeMaxMb = null;
        int? maxRetentionDays = null;

        if (!string.IsNullOrWhiteSpace(content))
        {
            foreach ((string key, string value) in ParseIniSectionEntries(content, "Journal"))
            {
                switch (key.ToLowerInvariant())
                {
                    case "storage":
                        storage = value.ToLowerInvariant() switch
                        {
                            "persistent" => JournalStorageMode.Persistent,
                            "volatile" => JournalStorageMode.Volatile,
                            _ => JournalStorageMode.Auto
                        };
                        break;
                    case "systemmaxuse":
                        systemMaxMb = ParseSystemdSizeToMegabytes(value);
                        break;
                    case "runtimemaxuse":
                        runtimeMaxMb = ParseSystemdSizeToMegabytes(value);
                        break;
                    case "maxretentionsec":
                        maxRetentionDays = ParseSystemdDurationToDays(value);
                        break;
                }
            }
        }

        return new ParsedJournaldConfig(storage, systemMaxMb, runtimeMaxMb, maxRetentionDays);
    }

    public static string RenderJournaldDropIn(
        JournalStorageMode storageMode,
        int? systemMaxUseMegabytes,
        int? runtimeMaxUseMegabytes,
        int? maxRetentionDays)
    {
        string storageText = storageMode switch
        {
            JournalStorageMode.Persistent => "persistent",
            JournalStorageMode.Volatile => "volatile",
            _ => "auto"
        };

        var sb = new StringBuilder();
        sb.Append("# Managed by UTools System Settings\n");
        sb.Append("[Journal]\n");
        sb.Append($"Storage={storageText}\n");
        if (systemMaxUseMegabytes is { } sysMb)
        {
            sb.Append($"SystemMaxUse={sysMb.ToString(CultureInfo.InvariantCulture)}M\n");
        }
        if (runtimeMaxUseMegabytes is { } rtMb)
        {
            sb.Append($"RuntimeMaxUse={rtMb.ToString(CultureInfo.InvariantCulture)}M\n");
        }
        if (maxRetentionDays is { } days)
        {
            sb.Append($"MaxRetentionSec={days.ToString(CultureInfo.InvariantCulture)}day\n");
        }

        return sb.ToString();
    }

    public static ParsedCoredumpConfig ParseCoredumpDropIn(string? content)
    {
        bool enabled = true;
        int? maxUseMb = null;

        if (!string.IsNullOrWhiteSpace(content))
        {
            foreach ((string key, string value) in ParseIniSectionEntries(content, "Coredump"))
            {
                switch (key.ToLowerInvariant())
                {
                    case "storage":
                        enabled = !value.Equals("none", StringComparison.OrdinalIgnoreCase);
                        break;
                    case "maxuse":
                        maxUseMb = ParseSystemdSizeToMegabytes(value);
                        break;
                }
            }
        }

        return new ParsedCoredumpConfig(enabled, maxUseMb);
    }

    public static string RenderCoredumpDropIn(bool enabled, int? maxUseMegabytes)
    {
        var sb = new StringBuilder();
        sb.Append("# Managed by UTools System Settings\n");
        sb.Append("[Coredump]\n");
        sb.Append($"Storage={(enabled ? "external" : "none")}\n");
        if (maxUseMegabytes is { } mb)
        {
            sb.Append($"MaxUse={mb.ToString(CultureInfo.InvariantCulture)}M\n");
        }

        return sb.ToString();
    }

    public static int? ParseSystemdSizeToMegabytes(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        Match m = SystemdSizeRegex().Match(raw.Trim());
        if (!m.Success || !double.TryParse(m.Groups["num"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double num))
        {
            return null;
        }

        string unit = m.Groups["unit"].Value.ToUpperInvariant();
        double bytes = unit switch
        {
            "" or "B" => num,
            "K" or "KB" or "KI" or "KIB" => num * 1024d,
            "M" or "MB" or "MI" or "MIB" => num * 1024d * 1024d,
            "G" or "GB" or "GI" or "GIB" => num * 1024d * 1024d * 1024d,
            "T" or "TB" or "TI" or "TIB" => num * 1024d * 1024d * 1024d * 1024d,
            _ => -1d
        };

        if (bytes <= 0)
        {
            return null;
        }

        return Math.Max(1, (int)Math.Round(bytes / (1024d * 1024d)));
    }

    public static int? ParseSystemdDurationToDays(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        Match m = SystemdDurationRegex().Match(raw.Trim());
        if (!m.Success || !double.TryParse(m.Groups["num"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double num))
        {
            return null;
        }

        string unit = m.Groups["unit"].Value.ToLowerInvariant();
        double days = unit switch
        {
            "s" or "sec" or "second" or "seconds" => num / 86400d,
            "m" or "min" or "minute" or "minutes" => num / 1440d,
            "h" or "hr" or "hour" or "hours" => num / 24d,
            "" or "d" or "day" or "days" => num,
            "w" or "week" or "weeks" => num * 7d,
            "month" or "months" => num * 30d,
            "y" or "year" or "years" => num * 365d,
            _ => -1d
        };

        if (days <= 0)
        {
            return null;
        }

        return Math.Max(1, (int)Math.Round(days));
    }

    // -------------------- /etc/default/utools --------------------

    public static ParsedUToolsConfig ParseUToolsDefaultConfig(string? content)
    {
        string bindAddress = "0.0.0.0";
        int port = 5080;
        bool useHttps = false;
        var mode = UToolsOperatingMode.Service;
        string? rawUrls = null;
        bool hasExplicitHost = false;
        bool hasExplicitPort = false;
        bool hasExplicitHttps = false;

        if (!string.IsNullOrWhiteSpace(content))
        {
            foreach (string rawLine in SplitLines(content))
            {
                string trimmed = rawLine.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith('#'))
                {
                    continue;
                }

                int eq = trimmed.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                string key = trimmed[..eq].Trim();
                string value = UnquoteValue(trimmed[(eq + 1)..].Trim());

                switch (key)
                {
                    case "UTOOLS_BIND_ADDRESS":
                        if (!string.IsNullOrWhiteSpace(value))
                        {
                            bindAddress = value.Trim('[', ']');
                            hasExplicitHost = true;
                        }
                        break;
                    case "UTOOLS_PORT":
                        if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) && p is >= 1 and <= 65535)
                        {
                            port = p;
                            hasExplicitPort = true;
                        }
                        break;
                    case "UTOOLS_HTTPS":
                        if (TryParseBool(value, out bool h))
                        {
                            useHttps = h;
                            hasExplicitHttps = true;
                        }
                        break;
                    case "UTOOLS_MODE":
                        mode = ParseUToolsMode(value);
                        break;
                    case "ASPNETCORE_URLS":
                        rawUrls = value;
                        break;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(rawUrls))
        {
            string firstUrl = rawUrls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[0];
            if (Uri.TryCreate(firstUrl, UriKind.Absolute, out Uri? uri))
            {
                if (!hasExplicitHttps)
                {
                    useHttps = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
                }

                if (!hasExplicitHost && !string.IsNullOrWhiteSpace(uri.Host))
                {
                    bindAddress = uri.Host.Trim('[', ']');
                }

                if (!hasExplicitPort && uri.Port > 0)
                {
                    port = uri.Port;
                }
            }
        }

        return new ParsedUToolsConfig(bindAddress, port, useHttps, mode);
    }

    public static string UpdateUToolsDefaultConfigLossless(
        string? existingContent,
        string bindAddress,
        int port,
        bool useHttps,
        UToolsOperatingMode mode)
    {
        string modeToken = mode switch
        {
            UToolsOperatingMode.Manual => "manual",
            UToolsOperatingMode.OneShot => "oneshot",
            _ => "service"
        };

        string url = SystemSettingsValidators.FormatUToolsUrl(bindAddress, port, useHttps);

        var updates = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["UTOOLS_BIND_ADDRESS"] = bindAddress,
            ["UTOOLS_PORT"] = port.ToString(CultureInfo.InvariantCulture),
            ["UTOOLS_HTTPS"] = useHttps ? "true" : "false",
            ["UTOOLS_MODE"] = modeToken,
            ["ASPNETCORE_URLS"] = url
        };

        string normalized = (existingContent ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);
        var lines = normalized.Length == 0
            ? new List<string> { "# UTools web service configuration" }
            : new List<string>(normalized.TrimEnd('\n').Split('\n'));

        var writtenKeys = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < lines.Count; i++)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = trimmed[..eq].Trim();
            if (updates.TryGetValue(key, out string? newVal))
            {
                lines[i] = $"{key}={newVal}";
                writtenKeys.Add(key);
            }
        }

        foreach (string key in new[] { "UTOOLS_BIND_ADDRESS", "UTOOLS_PORT", "UTOOLS_HTTPS", "UTOOLS_MODE", "ASPNETCORE_URLS" })
        {
            if (!writtenKeys.Contains(key))
            {
                lines.Add($"{key}={updates[key]}");
            }
        }

        if (!lines.Any(l => l.TrimStart().StartsWith("ASPNETCORE_ENVIRONMENT=", StringComparison.Ordinal)))
        {
            lines.Add("ASPNETCORE_ENVIRONMENT=Production");
        }

        return string.Join('\n', lines) + '\n';
    }

    public static UToolsOperatingMode ParseUToolsMode(string? raw) => (raw ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "manual" or "app" or "application" => UToolsOperatingMode.Manual,
        "oneshot" or "one-shot" or "single" => UToolsOperatingMode.OneShot,
        _ => UToolsOperatingMode.Service
    };

    // -------------------- Helpers --------------------

    private static IEnumerable<(string Key, string Value)> ParseIniSectionEntries(string content, string targetSection)
    {
        string section = string.Empty;
        foreach (string rawLine in SplitLines(content))
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith(';'))
            {
                continue;
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
            {
                section = trimmed[1..^1].Trim();
                continue;
            }

            if (!section.Equals(targetSection, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            yield return (trimmed[..eq].Trim(), trimmed[(eq + 1)..].Trim());
        }
    }

    private static bool ParseYesNo(string value, bool fallback)
    {
        if (value.Equals("yes", StringComparison.OrdinalIgnoreCase) || value.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (value.Equals("no", StringComparison.OrdinalIgnoreCase) || value.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return fallback;
    }

    private static bool TryParseBool(string value, out bool result)
    {
        if (value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
            value == "1")
        {
            result = true;
            return true;
        }

        if (value.Equals("false", StringComparison.OrdinalIgnoreCase) ||
            value.Equals("no", StringComparison.OrdinalIgnoreCase) ||
            value == "0")
        {
            result = false;
            return true;
        }

        result = false;
        return false;
    }

    private static SshRootLoginPolicy ParseRootLoginPolicy(string value, SshRootLoginPolicy fallback)
    {
        return value.ToLowerInvariant() switch
        {
            "no" => SshRootLoginPolicy.Disabled,
            "prohibit-password" or "without-password" or "forced-commands-only" => SshRootLoginPolicy.KeyOnly,
            "yes" => SshRootLoginPolicy.Allowed,
            _ => fallback
        };
    }

    private static string UnquoteValue(string value)
    {
        string trimmed = value.Trim();
        if (trimmed.Length >= 2 &&
            ((trimmed[0] == '"' && trimmed[^1] == '"') ||
             (trimmed[0] == '\'' && trimmed[^1] == '\'')))
        {
            return trimmed[1..^1];
        }

        return trimmed;
    }

    private static string[] SplitLines(string content) =>
        content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

    [GeneratedRegex(@"^(?<loc>[a-zA-Z]{2,3}(?:_[a-zA-Z]{2,4})?(?:\.[a-zA-Z0-9\-]+)?(?:@[a-zA-Z0-9_]+)?)\s+(?<cs>\S+)$")]
    private static partial Regex LocaleGenLineRegex();

    [GeneratedRegex(@"^(?<num>\d+(?:\.\d+)?)\s*(?<unit>[KMGTP]?i?B?)?$", RegexOptions.IgnoreCase)]
    private static partial Regex SystemdSizeRegex();

    [GeneratedRegex(@"^(?<num>\d+(?:\.\d+)?)\s*(?<unit>seconds?|sec|s|minutes?|min|m|hours?|hr|h|days?|d|weeks?|w|months?|years?|y)?$", RegexOptions.IgnoreCase)]
    private static partial Regex SystemdDurationRegex();
}
