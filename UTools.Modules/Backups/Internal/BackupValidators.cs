using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Backups.Internal;

internal static partial class BackupValidators
{
    public const int MaxExcludePatterns = 64;
    public const int MaxExcludePatternLength = 256;
    public const int MaxTitleLength = 120;

    private static readonly HashSet<string> ProtectedDeletePaths = new(StringComparer.Ordinal)
    {
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/srv",
        "/sys",
        "/tmp",
        "/usr",
        "/var"
    };

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9_-]{3,79}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeIdRegex();

    [GeneratedRegex(@"\A/dev/[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.:-]*){0,2}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeDevicePathRegex();

    public static bool ValidateId(string? id, string label) =>
        ValidateId(id, label, out _, out _);

    public static bool ValidateId(string? id, string label, out string normalized, out string? error)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            normalized = string.Empty;
            error = $"Поле '{label}' не может быть пустым.";
            return false;
        }

        string trimmed = id.Trim();
        if (!SafeIdRegex().IsMatch(trimmed))
        {
            normalized = string.Empty;
            error = $"Идентификатор '{label}' должен содержать от 4 до 80 символов [a-z0-9_-] и начинаться с буквы или цифры.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateScheduleId(string? id, string label, out string normalized, out string? error)
    {
        if (!ValidateId(id, label, out normalized, out error))
        {
            return false;
        }

        if (normalized.Length > 48)
        {
            normalized = string.Empty;
            error = $"Идентификатор '{label}' не должен превышать 48 символов.";
            return false;
        }

        return true;
    }

    public static string BuildSourceSlug(BackupKind kind, string? sourcePath, string? sourceDiskDevice)
    {
        string fallback = kind == BackupKind.SystemDiskImage ? "sysdisk" : "folder";
        string rawSegment;

        if (kind == BackupKind.SystemDiskImage)
        {
            string trimmedDev = (sourceDiskDevice ?? string.Empty).Trim().TrimEnd('/');
            int slash = trimmedDev.LastIndexOf('/');
            string leaf = slash >= 0 ? trimmedDev[(slash + 1)..] : trimmedDev;
            rawSegment = string.IsNullOrWhiteSpace(leaf) ? fallback : leaf;
        }
        else
        {
            string trimmedPath = (sourcePath ?? string.Empty).Trim().TrimEnd('/');
            if (kind == BackupKind.SystemSnapshot && trimmedPath.Length == 0)
            {
                return "rootfs";
            }

            if (trimmedPath.Length == 0)
            {
                return fallback;
            }

            int slash = trimmedPath.LastIndexOf('/');
            rawSegment = slash >= 0 ? trimmedPath[(slash + 1)..] : trimmedPath;
        }

        var sb = new StringBuilder(rawSegment.Length);
        foreach (char rawCh in rawSegment.ToLowerInvariant())
        {
            string? mapped = TransliterateCyrillicChar(rawCh);
            if (mapped is not null)
            {
                sb.Append(mapped);
            }
            else if ((rawCh >= 'a' && rawCh <= 'z') || (rawCh >= '0' && rawCh <= '9'))
            {
                sb.Append(rawCh);
            }
            else if (sb.Length > 0 && sb[^1] != '-')
            {
                sb.Append('-');
            }
        }

        string slug = sb.ToString().Trim('-');
        if (slug.Length > 28)
        {
            slug = slug[..28].TrimEnd('-');
        }

        return string.IsNullOrEmpty(slug) ? fallback : slug;
    }

    public static string BuildBackupPrefix(BackupKind kind, string? sourcePath, string? sourceDiskDevice) =>
        $"bkp_{BuildSourceSlug(kind, sourcePath, sourceDiskDevice)}";

    public static string GenerateBackupId(BackupKind kind, string? sourcePath, string? sourceDiskDevice)
    {
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
        Span<byte> randBytes = stackalloc byte[3];
        RandomNumberGenerator.Fill(randBytes);
        string randHex = Convert.ToHexString(randBytes).ToLowerInvariant();
        return $"{BuildBackupPrefix(kind, sourcePath, sourceDiskDevice)}_{stamp}_{randHex}";
    }

    private static string? TransliterateCyrillicChar(char ch) => ch switch
    {
        'а' => "a",
        'б' => "b",
        'в' => "v",
        'г' => "g",
        'д' => "d",
        'е' => "e",
        'ё' => "yo",
        'ж' => "zh",
        'з' => "z",
        'и' => "i",
        'й' => "y",
        'к' => "k",
        'л' => "l",
        'м' => "m",
        'н' => "n",
        'о' => "o",
        'п' => "p",
        'р' => "r",
        'с' => "s",
        'т' => "t",
        'у' => "u",
        'ф' => "f",
        'х' => "kh",
        'ц' => "ts",
        'ч' => "ch",
        'ш' => "sh",
        'щ' => "shch",
        'ъ' => string.Empty,
        'ы' => "y",
        'ь' => string.Empty,
        'э' => "e",
        'ю' => "yu",
        'я' => "ya",
        _ => null
    };

    public static string GenerateId(string prefix)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(prefix))
        {
            foreach (char ch in prefix.Trim().ToLowerInvariant())
            {
                if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-')
                {
                    sb.Append(ch);
                }
            }
        }

        while (sb.Length > 0 && sb[0] is '_' or '-')
        {
            sb.Remove(0, 1);
        }

        string safePrefix = sb.Length > 0 ? sb.ToString() : "bkp";
        if (safePrefix.Length > 12)
        {
            safePrefix = safePrefix[..12];
        }

        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
        Span<byte> randBytes = stackalloc byte[3];
        RandomNumberGenerator.Fill(randBytes);
        string randHex = Convert.ToHexString(randBytes).ToLowerInvariant();
        return $"{safePrefix}_{stamp}_{randHex}";
    }

    public static bool NormalizeAndValidateAbsolutePath(
        string? path,
        string label,
        out string normalized,
        out string? error)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            normalized = string.Empty;
            error = $"Путь '{label}' не указан.";
            return false;
        }

        if (path.Contains('\0') || path.Contains('\r') || path.Contains('\n'))
        {
            normalized = string.Empty;
            error = $"Путь '{label}' содержит недопустимые управляющие символы.";
            return false;
        }

        string trimmed = path.Trim();
        if (!trimmed.StartsWith('/'))
        {
            normalized = string.Empty;
            error = $"Путь '{label}' должен быть абсолютным (начинаться с '/').";
            return false;
        }

        string[] rawSegments = trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in rawSegments)
        {
            if (seg == "..")
            {
                normalized = string.Empty;
                error = $"Путь '{label}' не может содержать сегмент '..'.";
                return false;
            }
        }

        normalized = rawSegments.Length == 0 ? "/" : "/" + string.Join('/', rawSegments);
        error = null;
        return true;
    }

    public static bool IsVirtualSystemPath(string path)
    {
        string norm = NormalizeSimplePath(path);
        return norm is "/proc" or "/sys" or "/dev" or "/run" ||
               norm.StartsWith("/proc/", StringComparison.Ordinal) ||
               norm.StartsWith("/sys/", StringComparison.Ordinal) ||
               norm.StartsWith("/dev/", StringComparison.Ordinal) ||
               norm.StartsWith("/run/", StringComparison.Ordinal);
    }

    public static bool IsSameOrNestedPath(string candidate, string parent)
    {
        string normCandidate = NormalizeSimplePath(candidate);
        string normParent = NormalizeSimplePath(parent);

        if (normParent == "/")
        {
            return normCandidate == "/" || normCandidate.StartsWith('/');
        }

        return string.Equals(normCandidate, normParent, StringComparison.Ordinal) ||
               normCandidate.StartsWith(normParent + "/", StringComparison.Ordinal);
    }

    public static bool ValidateDevicePath(string? path, out string normalized, out string? error)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            normalized = string.Empty;
            error = "Путь блочного устройства не указан.";
            return false;
        }

        if (path.Contains('\0') || path.Contains('\r') || path.Contains('\n'))
        {
            normalized = string.Empty;
            error = "Путь блочного устройства содержит недопустимые символы.";
            return false;
        }

        string trimmed = path.Trim();
        if (trimmed.Contains("..", StringComparison.Ordinal) ||
            !SafeDevicePathRegex().IsMatch(trimmed))
        {
            normalized = string.Empty;
            error = $"Недопустимый путь блочного устройства '{trimmed}'. Ожидается путь вида /dev/sda или /dev/mmcblk0.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateExcludePatterns(
        IReadOnlyList<string>? patterns,
        out IReadOnlyList<string> cleaned,
        out string? error)
    {
        if (patterns is null || patterns.Count == 0)
        {
            cleaned = Array.Empty<string>();
            error = null;
            return true;
        }

        var result = new List<string>(Math.Min(patterns.Count, MaxExcludePatterns));
        foreach (string? raw in patterns)
        {
            if (raw is null)
            {
                continue;
            }

            if (raw.Contains('\0') || raw.Contains('\r') || raw.Contains('\n') ||
                raw.Contains('\'') || raw.Contains('"') || raw.Contains('`') || raw.Contains('$'))
            {
                cleaned = Array.Empty<string>();
                error = "Шаблон исключения содержит запрещённые символы (', \", `, $, переводы строк или NUL).";
                return false;
            }

            string trimmed = raw.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (trimmed.Length > MaxExcludePatternLength)
            {
                cleaned = Array.Empty<string>();
                error = $"Длина шаблона исключения не должна превышать {MaxExcludePatternLength} символов.";
                return false;
            }

            if (result.Count >= MaxExcludePatterns)
            {
                cleaned = Array.Empty<string>();
                error = $"Максимальное количество шаблонов исключения — {MaxExcludePatterns}.";
                return false;
            }

            result.Add(trimmed);
        }

        cleaned = result;
        error = null;
        return true;
    }

    public static string ValidateTitle(string? title, string fallback)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return fallback;
        }

        string cleaned = title
            .Replace('\0', ' ')
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();

        if (cleaned.Length == 0)
        {
            return fallback;
        }

        return cleaned.Length > MaxTitleLength ? cleaned[..MaxTitleLength].TrimEnd() : cleaned;
    }

    public static IReadOnlyList<string> BuildSystemExcludes(
        string? targetDirectory,
        IEnumerable<string>? additionalTargets,
        BackupStoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        void Add(string pattern)
        {
            if (seen.Add(pattern))
            {
                result.Add(pattern);
            }
        }

        Add("/dev/*");
        Add("/proc/*");
        Add("/sys/*");
        Add("/tmp/*");
        Add("/run/*");
        Add("/mnt/*");
        Add("/media/*");
        Add("/lost+found");
        Add("/swapfile");
        Add("/var/swap*");
        Add("/etc/utools/backups/**");
        Add("/var/lib/utools/backups/**");
        Add("**/utools-debug/**");

        string cfgRoot = paths.ConfigRoot.TrimEnd('/');
        if (!string.IsNullOrEmpty(cfgRoot))
        {
            Add($"{cfgRoot}/**");
        }

        string stateRoot = paths.StateRoot.TrimEnd('/');
        if (!string.IsNullOrEmpty(stateRoot))
        {
            Add($"{stateRoot}/**");
        }

        void AddTarget(string? rawTarget)
        {
            if (string.IsNullOrWhiteSpace(rawTarget))
            {
                return;
            }

            if (NormalizeAndValidateAbsolutePath(rawTarget, "target", out string norm, out _) && norm != "/")
            {
                Add($"{norm}/**");
            }
        }

        AddTarget(targetDirectory);
        if (additionalTargets is not null)
        {
            foreach (string extra in additionalTargets)
            {
                AddTarget(extra);
            }
        }

        return result;
    }

    public static bool IsProtectedDeletePath(string path)
    {
        string norm = NormalizeSimplePath(path);
        return ProtectedDeletePaths.Contains(norm);
    }

    public static string SanitizeDownloadFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return "backup.bin";
        }

        int lastSlash = Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\'));
        string baseName = lastSlash >= 0 ? name[(lastSlash + 1)..] : name;

        var sb = new StringBuilder(baseName.Length);
        foreach (char ch in baseName)
        {
            if (ch < 0x20 || ch is '"' or ';' or '*' or '?' or '<' or '>' or '|' or ':' or '/' or '\\')
            {
                sb.Append('_');
            }
            else
            {
                sb.Append(ch);
            }
        }

        string cleaned = sb.ToString().Trim(' ', '.');
        return string.IsNullOrEmpty(cleaned) ? "backup.bin" : cleaned;
    }

    public static bool CanAttemptSudoForMutation(UserExecutionSession session)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (session.Mode == ExecutionContextMode.UserSession)
        {
            return session.Capabilities is null || session.Capabilities.IsRoot || session.Capabilities.CanSudo;
        }

        return true;
    }

    public static string EscapeSingleQuoted(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Contains('\0'))
        {
            throw new ArgumentException("Shell argument cannot contain null characters.", nameof(value));
        }

        return "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }

    private static string NormalizeSimplePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim().TrimEnd('/');
        return trimmed.Length == 0 ? "/" : trimmed;
    }
}

internal static class BackupSystemTools
{
    public const string FullSystemPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    private static readonly string[] StandardBinaryDirs =
    [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin"
    ];

    public static readonly IReadOnlyDictionary<string, string> FullPathEnv =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["PATH"] = FullSystemPath
        };

    public static string? FindExistingLinuxBinary(string toolName)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        foreach (string dir in StandardBinaryDirs)
        {
            string candidate = $"{dir}/{toolName}";
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    public static async Task<string?> ResolveToolAsync(
        ILinuxCommandRunner runner,
        string toolName,
        UserExecutionSession session,
        CancellationToken ct)
    {
        string? local = FindExistingLinuxBinary(toolName);
        if (local is not null)
        {
            return local;
        }

        CommandResult res = await runner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "which",
                Arguments = [toolName],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        if (res.FailureKind == CommandFailureKind.None && !string.IsNullOrWhiteSpace(res.StdOut))
        {
            string firstLine = res.StdOut
                .Replace("\r\n", "\n", StringComparison.Ordinal)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .FirstOrDefault()?.Trim() ?? string.Empty;

            if (firstLine.StartsWith('/'))
            {
                return firstLine;
            }
        }

        return null;
    }

    public static async Task<Dictionary<string, string?>> ProbeToolsAsync(
        ILinuxCommandRunner runner,
        IReadOnlyList<string> toolNames,
        UserExecutionSession session,
        CancellationToken ct)
    {
        var result = new Dictionary<string, string?>(toolNames.Count, StringComparer.Ordinal);
        var missingLocally = new List<string>();

        foreach (string tool in toolNames)
        {
            string? local = FindExistingLinuxBinary(tool);
            result[tool] = local;
            if (local is null)
            {
                missingLocally.Add(tool);
            }
        }

        if (missingLocally.Count == 0)
        {
            return result;
        }

        CommandResult whichRes = await runner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "which",
                Arguments = missingLocally,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(8)
            },
            session,
            ct).ConfigureAwait(false);

        if (whichRes.FailureKind == CommandFailureKind.CommandNotFound || string.IsNullOrWhiteSpace(whichRes.StdOut))
        {
            return result;
        }

        foreach (string raw in whichRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal)
                     .Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = raw.Trim();
            if (!line.StartsWith('/'))
            {
                continue;
            }

            int slash = line.LastIndexOf('/');
            string name = slash >= 0 ? line[(slash + 1)..] : line;
            if (result.ContainsKey(name))
            {
                result[name] = line;
            }
        }

        return result;
    }

    public static async Task<ModuleResult> EnsureTargetIsNotOnSourceDiskAsync(
        ILinuxCommandRunner commandRunner,
        string targetDir,
        string sourceDiskDevice,
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult findmntRes = await commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "/bin/sh",
                Arguments =
                [
                    "-c",
                    "p=\"$1\"; while [ ! -e \"$p\" ] && [ \"$p\" != \"/\" ]; do p=$(dirname \"$p\"); done; findmnt -no SOURCE --target \"$p\"",
                    "sh",
                    targetDir
                ],
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                Environment = FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(10)
            },
            session,
            ct).ConfigureAwait(false);

        if (!findmntRes.IsSuccess || string.IsNullOrWhiteSpace(findmntRes.StdOut))
        {
            return ModuleResult.Ok();
        }

        string targetMountSource = findmntRes.StdOut.Trim().Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? string.Empty;
        int subvolIdx = targetMountSource.IndexOf('[');
        if (subvolIdx > 0)
        {
            targetMountSource = targetMountSource[..subvolIdx];
        }

        if (!targetMountSource.StartsWith('/'))
        {
            return ModuleResult.Ok();
        }

        string targetDiskPath = targetMountSource;
        CommandResult pkRes = await commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "lsblk",
                Arguments = ["-no", "PKNAME", targetMountSource],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Environment = FullPathEnv,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        if (pkRes.IsSuccess && !string.IsNullOrWhiteSpace(pkRes.StdOut))
        {
            string pk = pkRes.StdOut.Trim().Split('\n', StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Trim() ?? string.Empty;
            if (!string.IsNullOrEmpty(pk))
            {
                targetDiskPath = pk.StartsWith('/') ? pk : $"/dev/{pk}";
            }
        }

        string normSourceDisk = await ResolveCanonicalPathAsync(commandRunner, sourceDiskDevice, session, ct).ConfigureAwait(false);
        string normTargetDisk = await ResolveCanonicalPathAsync(commandRunner, targetDiskPath, session, ct).ConfigureAwait(false);

        if (string.Equals(normSourceDisk, normTargetDisk, StringComparison.Ordinal))
        {
            return ModuleResult.Fail(
                ModuleErrorCode.DependencyConflict,
                $"Целевой каталог '{targetDir}' находится на том же физическом диске ('{normSourceDisk}'), с которого снимается образ.");
        }

        return ModuleResult.Ok();
    }

    private static async Task<string> ResolveCanonicalPathAsync(
        ILinuxCommandRunner commandRunner,
        string path,
        UserExecutionSession session,
        CancellationToken ct)
    {
        CommandResult res = await commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "readlink",
                Arguments = ["-f", "--", path],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session,
            ct).ConfigureAwait(false);

        return res.IsSuccess && !string.IsNullOrWhiteSpace(res.StdOut) ? res.StdOut.Trim() : path;
    }
}
