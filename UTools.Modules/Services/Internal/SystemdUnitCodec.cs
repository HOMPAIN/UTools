using System.Globalization;
using System.Text;

namespace UTools.Modules.Services.Internal;

internal static class SystemdUnitCodec
{
    public const string ManagedOverrideFileName = "99-utools-override.conf";
    public const string ManagedOverrideHeader = "# Managed-By: UTools-Services-Override";
    public const string ManagedCustomUnitHeader = "# Managed-By: UTools-Services";

    public static bool HasEffectiveOverrideSettings(ServiceOverrideConfigDto cfg) =>
        cfg.RestartPolicy != ServiceRestartPolicy.Unspecified ||
        cfg.RestartSec.HasValue ||
        cfg.MemoryMaxMegabytes.HasValue ||
        cfg.CpuQuotaPercent.HasValue ||
        cfg.TasksMax.HasValue ||
        cfg.Nice.HasValue ||
        (cfg.EnvironmentVariables is { Count: > 0 });

    public static bool IsManagedOverrideFile(string? content) =>
        ContainsExactHeaderLine(content, ManagedOverrideHeader);

    public static bool IsManagedCustomUnit(string? content) =>
        ContainsExactHeaderLine(content, ManagedCustomUnitHeader);

    public static string RenderOverrideDropIn(ServiceOverrideConfigDto cfg)
    {
        var sb = new StringBuilder();
        sb.Append(ManagedOverrideHeader).Append('\n');
        sb.Append("[Service]\n");

        if (cfg.RestartPolicy != ServiceRestartPolicy.Unspecified)
        {
            sb.Append("Restart=").Append(FormatRestartPolicy(cfg.RestartPolicy)).Append('\n');
        }

        if (cfg.RestartSec is { } rs)
        {
            sb.Append("RestartSec=").Append(rs.ToString(CultureInfo.InvariantCulture)).Append("s\n");
        }

        if (cfg.MemoryMaxMegabytes is { } memMb)
        {
            sb.Append("MemoryMax=").Append(memMb.ToString(CultureInfo.InvariantCulture)).Append("M\n");
        }

        if (cfg.CpuQuotaPercent is { } cpuPct)
        {
            sb.Append("CPUQuota=").Append(cpuPct.ToString(CultureInfo.InvariantCulture)).Append("%\n");
        }

        if (cfg.TasksMax is { } tasks)
        {
            sb.Append("TasksMax=").Append(tasks.ToString(CultureInfo.InvariantCulture)).Append('\n');
        }

        if (cfg.Nice is { } nice)
        {
            sb.Append("Nice=").Append(nice.ToString(CultureInfo.InvariantCulture)).Append('\n');
        }

        foreach (ServiceEnvVarDto env in cfg.EnvironmentVariables ?? [])
        {
            sb.Append("Environment=\"").Append(EscapeEnvEntry(env.Key.Trim(), env.Value ?? string.Empty)).Append("\"\n");
        }

        return sb.ToString();
    }

    public static ServiceOverrideConfigDto ParseOverrideDropIn(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new ServiceOverrideConfigDto(false, ServiceRestartPolicy.Unspecified, null, null, null, null, null, []);
        }

        ServiceRestartPolicy restartPolicy = ServiceRestartPolicy.Unspecified;
        int? restartSec = null;
        int? memoryMaxMb = null;
        int? cpuQuotaPct = null;
        int? tasksMax = null;
        int? nice = null;
        var envVars = new List<ServiceEnvVarDto>();
        string section = string.Empty;

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line;
                continue;
            }

            if (!string.Equals(section, "[Service]", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string val = line[(eq + 1)..].Trim();

            switch (key)
            {
                case "Restart":
                    restartPolicy = ParseRestartPolicy(val);
                    break;
                case "RestartSec":
                    restartSec = (int)Math.Round(SystemdOutputParser.ParseDurationSeconds(val));
                    if (restartSec <= 0 && int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int rsInt))
                    {
                        restartSec = rsInt;
                    }
                    break;
                case "MemoryMax":
                    memoryMaxMb = ParseMemoryToMegabytes(val);
                    break;
                case "CPUQuota":
                    cpuQuotaPct = ParsePercentInt(val);
                    break;
                case "TasksMax":
                    if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int tVal))
                    {
                        tasksMax = tVal;
                    }
                    break;
                case "Nice":
                    if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int nVal))
                    {
                        nice = nVal;
                    }
                    break;
                case "Environment":
                    if (TryParseEnvDirective(val, out ServiceEnvVarDto? parsedEnv) && parsedEnv is not null)
                    {
                        envVars.Add(parsedEnv);
                    }
                    break;
            }
        }

        return new ServiceOverrideConfigDto(
            Exists: true,
            RestartPolicy: restartPolicy,
            RestartSec: restartSec,
            MemoryMaxMegabytes: memoryMaxMb,
            CpuQuotaPercent: cpuQuotaPct,
            TasksMax: tasksMax,
            Nice: nice,
            EnvironmentVariables: envVars);
    }

    public static string RenderCustomServiceUnit(CustomServiceSpecDto spec)
    {
        var sb = new StringBuilder();
        sb.Append(ManagedCustomUnitHeader).Append('\n');
        sb.Append("[Unit]\n");
        string desc = string.IsNullOrWhiteSpace(spec.Description) ? $"Custom service {spec.ServiceSlug}" : spec.Description.Trim();
        sb.Append("Description=").Append(desc).Append('\n');
        if (spec.AfterNetworkOnline)
        {
            sb.Append("Wants=network-online.target\n");
            sb.Append("After=network-online.target\n");
        }

        sb.Append("\n[Service]\n");
        sb.Append("Type=").Append(FormatServiceType(spec.ServiceType)).Append('\n');
        sb.Append("ExecStart=").Append(spec.ExecStart.Trim()).Append('\n');

        if (!string.IsNullOrWhiteSpace(spec.WorkingDirectory))
        {
            sb.Append("WorkingDirectory=").Append(spec.WorkingDirectory.Trim()).Append('\n');
        }

        if (!string.IsNullOrWhiteSpace(spec.RunAsUser))
        {
            sb.Append("User=").Append(spec.RunAsUser.Trim()).Append('\n');
        }

        if (!string.IsNullOrWhiteSpace(spec.RunAsGroup))
        {
            sb.Append("Group=").Append(spec.RunAsGroup.Trim()).Append('\n');
        }

        if (spec.RestartPolicy != ServiceRestartPolicy.Unspecified)
        {
            sb.Append("Restart=").Append(FormatRestartPolicy(spec.RestartPolicy)).Append('\n');
        }

        if (spec.RestartSec > 0 && spec.RestartPolicy != ServiceRestartPolicy.No && spec.RestartPolicy != ServiceRestartPolicy.Unspecified)
        {
            sb.Append("RestartSec=").Append(spec.RestartSec.ToString(CultureInfo.InvariantCulture)).Append("s\n");
        }

        if (spec.MemoryMaxMegabytes is { } memMb)
        {
            sb.Append("MemoryMax=").Append(memMb.ToString(CultureInfo.InvariantCulture)).Append("M\n");
        }

        if (spec.CpuQuotaPercent is { } cpuPct)
        {
            sb.Append("CPUQuota=").Append(cpuPct.ToString(CultureInfo.InvariantCulture)).Append("%\n");
        }

        foreach (ServiceEnvVarDto env in spec.EnvironmentVariables ?? [])
        {
            sb.Append("Environment=\"").Append(EscapeEnvEntry(env.Key.Trim(), env.Value ?? string.Empty)).Append("\"\n");
        }

        sb.Append("\n[Install]\n");
        sb.Append("WantedBy=multi-user.target\n");
        return sb.ToString();
    }

    public static string RenderCustomTimerUnit(CustomServiceSpecDto spec)
    {
        string slug = ServiceValidators.NormalizeSlug(spec.ServiceSlug);
        var sb = new StringBuilder();
        sb.Append(ManagedCustomUnitHeader).Append('\n');
        sb.Append("[Unit]\n");
        string desc = string.IsNullOrWhiteSpace(spec.Description)
            ? $"Schedule for {slug}.service"
            : $"Timer: {spec.Description.Trim()}";
        sb.Append("Description=").Append(desc).Append('\n');

        sb.Append("\n[Timer]\n");
        sb.Append("OnCalendar=").Append(spec.TimerOnCalendar!.Trim()).Append('\n');
        sb.Append("Persistent=").Append(spec.TimerPersistent ? "true" : "false").Append('\n');
        sb.Append("Unit=").Append(slug).Append(".service\n");

        sb.Append("\n[Install]\n");
        sb.Append("WantedBy=timers.target\n");
        return sb.ToString();
    }

    public static CustomServiceSpecDto ParseCustomServiceUnits(string slug, string serviceContent, string? timerContent)
    {
        string description = string.Empty;
        string execStart = string.Empty;
        string? workingDir = null;
        string? runAsUser = null;
        string? runAsGroup = null;
        CustomServiceType serviceType = CustomServiceType.Simple;
        ServiceRestartPolicy restartPolicy = ServiceRestartPolicy.OnFailure;
        int restartSec = 5;
        bool afterNetworkOnline = false;
        int? memMaxMb = null;
        int? cpuQuotaPct = null;
        var envVars = new List<ServiceEnvVarDto>();
        string section = string.Empty;

        foreach (string rawLine in serviceContent.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line;
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string val = line[(eq + 1)..].Trim();

            if (string.Equals(section, "[Unit]", StringComparison.OrdinalIgnoreCase))
            {
                if (key == "Description") description = val;
                else if (key is "After" or "Wants" && val.Contains("network-online.target", StringComparison.OrdinalIgnoreCase))
                {
                    afterNetworkOnline = true;
                }
            }
            else if (string.Equals(section, "[Service]", StringComparison.OrdinalIgnoreCase))
            {
                switch (key)
                {
                    case "Type": serviceType = ParseServiceType(val); break;
                    case "ExecStart": execStart = val; break;
                    case "WorkingDirectory": workingDir = val; break;
                    case "User": runAsUser = val; break;
                    case "Group": runAsGroup = val; break;
                    case "Restart": restartPolicy = ParseRestartPolicy(val); break;
                    case "RestartSec":
                        int parsedRs = (int)Math.Round(SystemdOutputParser.ParseDurationSeconds(val));
                        restartSec = parsedRs > 0 ? parsedRs : (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int rInt) ? rInt : 5);
                        break;
                    case "MemoryMax": memMaxMb = ParseMemoryToMegabytes(val); break;
                    case "CPUQuota": cpuQuotaPct = ParsePercentInt(val); break;
                    case "Environment":
                        if (TryParseEnvDirective(val, out ServiceEnvVarDto? env) && env is not null)
                        {
                            envVars.Add(env);
                        }
                        break;
                }
            }
        }

        bool attachTimer = false;
        string? timerOnCalendar = null;
        bool timerPersistent = true;

        if (!string.IsNullOrWhiteSpace(timerContent) && IsManagedCustomUnit(timerContent))
        {
            string tSection = string.Empty;
            foreach (string rawLine in timerContent.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
                {
                    continue;
                }

                if (line.StartsWith('[') && line.EndsWith(']'))
                {
                    tSection = line;
                    continue;
                }

                if (!string.Equals(tSection, "[Timer]", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                int eq = line.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                string key = line[..eq].Trim();
                string val = line[(eq + 1)..].Trim();
                if (key == "OnCalendar" && !string.IsNullOrWhiteSpace(val))
                {
                    attachTimer = true;
                    timerOnCalendar = val;
                }
                else if (key == "Persistent")
                {
                    timerPersistent = string.Equals(val, "true", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        string normalizedSlug = ServiceValidators.NormalizeSlug(slug);
        return new CustomServiceSpecDto(
            ServiceSlug: normalizedSlug,
            UnitName: $"{normalizedSlug}.service",
            Description: description,
            ExecStart: execStart,
            WorkingDirectory: workingDir,
            RunAsUser: runAsUser,
            RunAsGroup: runAsGroup,
            ServiceType: serviceType,
            RestartPolicy: restartPolicy,
            RestartSec: restartSec,
            AfterNetworkOnline: afterNetworkOnline,
            MemoryMaxMegabytes: memMaxMb,
            CpuQuotaPercent: cpuQuotaPct,
            EnvironmentVariables: envVars,
            AttachTimer: attachTimer,
            TimerOnCalendar: timerOnCalendar,
            TimerPersistent: timerPersistent);
    }

    public static string FormatRestartPolicy(ServiceRestartPolicy policy) => policy switch
    {
        ServiceRestartPolicy.No => "no",
        ServiceRestartPolicy.OnFailure => "on-failure",
        ServiceRestartPolicy.Always => "always",
        ServiceRestartPolicy.OnAbnormal => "on-abnormal",
        _ => "no"
    };

    public static ServiceRestartPolicy ParseRestartPolicy(string? raw) => raw?.Trim().ToLowerInvariant() switch
    {
        "no" => ServiceRestartPolicy.No,
        "on-failure" => ServiceRestartPolicy.OnFailure,
        "always" => ServiceRestartPolicy.Always,
        "on-abnormal" => ServiceRestartPolicy.OnAbnormal,
        _ => ServiceRestartPolicy.Unspecified
    };

    public static string FormatServiceType(CustomServiceType type) => type switch
    {
        CustomServiceType.Simple => "simple",
        CustomServiceType.Oneshot => "oneshot",
        CustomServiceType.Forking => "forking",
        CustomServiceType.Notify => "notify",
        _ => "simple"
    };

    public static CustomServiceType ParseServiceType(string? raw) => raw?.Trim().ToLowerInvariant() switch
    {
        "oneshot" => CustomServiceType.Oneshot,
        "forking" => CustomServiceType.Forking,
        "notify" => CustomServiceType.Notify,
        _ => CustomServiceType.Simple
    };

    private static bool ContainsExactHeaderLine(string? content, string headerLine)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return false;
        }

        foreach (string rawLine in content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (string.Equals(rawLine.Trim(), headerLine, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string EscapeEnvEntry(string key, string value)
    {
        string escapedVal = value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal)
            .Replace("%", "%%", StringComparison.Ordinal);
        return $"{key}={escapedVal}";
    }

    private static bool TryParseEnvDirective(string rawValue, out ServiceEnvVarDto? result)
    {
        result = null;
        string trimmed = rawValue.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
        {
            trimmed = trimmed[1..^1];
        }

        int eq = trimmed.IndexOf('=');
        if (eq <= 0)
        {
            return false;
        }

        string key = trimmed[..eq].Trim();
        string val = trimmed[(eq + 1)..]
            .Replace("%%", "%", StringComparison.Ordinal)
            .Replace("\\\"", "\"", StringComparison.Ordinal)
            .Replace("\\\\", "\\", StringComparison.Ordinal);

        result = new ServiceEnvVarDto(key, val);
        return true;
    }

    private static int? ParseMemoryToMegabytes(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.Length == 0 || string.Equals(trimmed, "infinity", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        char last = char.ToUpperInvariant(trimmed[^1]);
        double multiplierMb = last switch
        {
            'K' => 1.0 / 1024.0,
            'M' => 1.0,
            'G' => 1024.0,
            'T' => 1024.0 * 1024.0,
            _ => 0.0
        };

        if (multiplierMb > 0)
        {
            string numPart = trimmed[..^1].Trim();
            if (double.TryParse(numPart, NumberStyles.Float, CultureInfo.InvariantCulture, out double val))
            {
                return Math.Max(1, (int)Math.Round(val * multiplierMb));
            }

            return null;
        }

        if (double.TryParse(trimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out double bytes))
        {
            return Math.Max(1, (int)Math.Round(bytes / (1024.0 * 1024.0)));
        }

        return null;
    }

    private static int? ParsePercentInt(string raw)
    {
        string trimmed = raw.Trim().TrimEnd('%').Trim();
        if (double.TryParse(trimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out double pct))
        {
            return (int)Math.Round(pct);
        }

        return null;
    }
}
