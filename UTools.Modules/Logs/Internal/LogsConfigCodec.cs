using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace UTools.Modules.Logs.Internal;

internal sealed record ParsedJournaldConfig(
    JournalStorageMode StorageMode,
    JournalLogLevel MaxLevelStore,
    int? SystemMaxUseMegabytes,
    int? RuntimeMaxUseMegabytes,
    int? MaxRetentionDays);

internal sealed record ParsedCoredumpConfig(
    bool Enabled,
    int? MaxUseMegabytes);

internal static partial class LogsConfigCodec
{
    public static ParsedJournaldConfig ParseJournaldConfigs(string? mainConfigContent, string? dropInContent)
    {
        ParsedJournaldConfig current = ParseJournaldDropIn(mainConfigContent);
        if (!string.IsNullOrWhiteSpace(dropInContent))
        {
            current = ApplyJournaldLayer(current, dropInContent);
        }

        return current;
    }

    public static ParsedJournaldConfig ParseJournaldDropIn(string? content)
    {
        var defaults = new ParsedJournaldConfig(
            StorageMode: JournalStorageMode.Auto,
            MaxLevelStore: JournalLogLevel.Debug,
            SystemMaxUseMegabytes: null,
            RuntimeMaxUseMegabytes: null,
            MaxRetentionDays: null);

        return string.IsNullOrWhiteSpace(content)
            ? defaults
            : ApplyJournaldLayer(defaults, content);
    }

    private static ParsedJournaldConfig ApplyJournaldLayer(ParsedJournaldConfig current, string content)
    {
        JournalStorageMode storage = current.StorageMode;
        JournalLogLevel maxLevelStore = current.MaxLevelStore;
        int? systemMaxMb = current.SystemMaxUseMegabytes;
        int? runtimeMaxMb = current.RuntimeMaxUseMegabytes;
        int? maxRetentionDays = current.MaxRetentionDays;

        foreach ((string key, string value) in ParseIniSectionEntries(content, "Journal"))
        {
            switch (key.ToLowerInvariant())
            {
                case "storage":
                    storage = ParseStorageMode(value);
                    break;
                case "maxlevelstore":
                    if (TryParseLogLevel(value, out JournalLogLevel parsedLevel))
                    {
                        maxLevelStore = parsedLevel;
                    }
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

        return new ParsedJournaldConfig(storage, maxLevelStore, systemMaxMb, runtimeMaxMb, maxRetentionDays);
    }

    public static string RenderJournaldDropIn(
        JournalStorageMode storageMode,
        JournalLogLevel maxLevelStore,
        int? systemMaxUseMegabytes,
        int? runtimeMaxUseMegabytes,
        int? maxRetentionDays)
    {
        var sb = new StringBuilder();
        sb.Append("# Managed by UTools Logs\n");
        sb.Append("[Journal]\n");
        sb.Append($"Storage={FormatStorageMode(storageMode)}\n");
        sb.Append($"MaxLevelStore={FormatLogLevel(maxLevelStore)}\n");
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

    public static ParsedCoredumpConfig ParseCoredumpConfigs(string? mainConfigContent, string? dropInContent)
    {
        ParsedCoredumpConfig current = ParseCoredumpDropIn(mainConfigContent);
        if (!string.IsNullOrWhiteSpace(dropInContent))
        {
            current = ApplyCoredumpLayer(current, dropInContent);
        }

        return current;
    }

    public static ParsedCoredumpConfig ParseCoredumpDropIn(string? content)
    {
        var defaults = new ParsedCoredumpConfig(Enabled: true, MaxUseMegabytes: null);
        return string.IsNullOrWhiteSpace(content)
            ? defaults
            : ApplyCoredumpLayer(defaults, content);
    }

    private static ParsedCoredumpConfig ApplyCoredumpLayer(ParsedCoredumpConfig current, string content)
    {
        bool enabled = current.Enabled;
        int? maxUseMb = current.MaxUseMegabytes;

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

        return new ParsedCoredumpConfig(enabled, maxUseMb);
    }

    public static string RenderCoredumpDropIn(bool enabled, int? maxUseMegabytes)
    {
        var sb = new StringBuilder();
        sb.Append("# Managed by UTools Logs\n");
        sb.Append("[Coredump]\n");
        sb.Append($"Storage={(enabled ? "external" : "none")}\n");
        if (maxUseMegabytes is { } mb)
        {
            sb.Append($"MaxUse={mb.ToString(CultureInfo.InvariantCulture)}M\n");
        }

        return sb.ToString();
    }

    public static JournalStorageMode ParseStorageMode(string? raw) => (raw ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "persistent" => JournalStorageMode.Persistent,
        "volatile" => JournalStorageMode.Volatile,
        "none" => JournalStorageMode.None,
        _ => JournalStorageMode.Auto
    };

    public static string FormatStorageMode(JournalStorageMode mode) => mode switch
    {
        JournalStorageMode.Persistent => "persistent",
        JournalStorageMode.Volatile => "volatile",
        JournalStorageMode.None => "none",
        _ => "auto"
    };

    public static bool TryParseLogLevel(string? raw, out JournalLogLevel level)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            level = JournalLogLevel.Debug;
            return false;
        }

        string token = raw.Trim().ToLowerInvariant();
        switch (token)
        {
            case "0" or "emerg" or "emergency":
                level = JournalLogLevel.Emergency;
                return true;
            case "1" or "alert":
                level = JournalLogLevel.Alert;
                return true;
            case "2" or "crit" or "critical":
                level = JournalLogLevel.Critical;
                return true;
            case "3" or "err" or "error":
                level = JournalLogLevel.Error;
                return true;
            case "4" or "warning" or "warn":
                level = JournalLogLevel.Warning;
                return true;
            case "5" or "notice":
                level = JournalLogLevel.Notice;
                return true;
            case "6" or "info":
                level = JournalLogLevel.Info;
                return true;
            case "7" or "debug":
                level = JournalLogLevel.Debug;
                return true;
            default:
                level = JournalLogLevel.Debug;
                return false;
        }
    }

    public static string FormatLogLevel(JournalLogLevel level) => level switch
    {
        JournalLogLevel.Emergency => "emerg",
        JournalLogLevel.Alert => "alert",
        JournalLogLevel.Critical => "crit",
        JournalLogLevel.Error => "err",
        JournalLogLevel.Warning => "warning",
        JournalLogLevel.Notice => "notice",
        JournalLogLevel.Info => "info",
        _ => "debug"
    };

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

    private static IEnumerable<(string Key, string Value)> ParseIniSectionEntries(string content, string targetSection)
    {
        string section = string.Empty;
        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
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

    [GeneratedRegex(@"^(?<num>\d+(?:\.\d+)?)\s*(?<unit>[KMGTP]?i?B?)?$", RegexOptions.IgnoreCase)]
    private static partial Regex SystemdSizeRegex();

    [GeneratedRegex(@"^(?<num>\d+(?:\.\d+)?)\s*(?<unit>seconds?|sec|s|minutes?|min|m|hours?|hr|h|days?|d|weeks?|w|months?|years?|y)?$", RegexOptions.IgnoreCase)]
    private static partial Regex SystemdDurationRegex();
}
