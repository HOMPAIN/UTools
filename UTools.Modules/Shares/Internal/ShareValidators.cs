using System.Text.RegularExpressions;
using UTools.Modules.Common;

namespace UTools.Modules.Shares.Internal;

internal static partial class ShareValidators
{
    public static readonly HashSet<string> ReservedSectionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "global",
        "homes",
        "printers",
        "print$"
    };

    private static readonly string[] ForbiddenExactPaths =
    [
        "/",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/boot",
        "/bin",
        "/sbin",
        "/usr",
        "/lib",
        "/lib64",
        "/etc",
        "/var/lib/samba/private"
    ];

    private static readonly string[] ForbiddenSubtreePrefixes =
    [
        "/proc/",
        "/sys/",
        "/dev/",
        "/run/",
        "/boot/",
        "/etc/samba/",
        "/var/lib/samba/private/"
    ];

    private static readonly char[] ForbiddenShareNameChars =
        ['[', ']', '/', '\\', ':', ';', '"', '<', '>', '*', '?', '=', '|'];

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{1,15}\z", RegexOptions.CultureInvariant)]
    private static partial Regex WorkgroupRegex();

    [GeneratedRegex(@"\A[a-zA-Z0-9._][a-zA-Z0-9._-]{0,63}\$?\z", RegexOptions.CultureInvariant)]
    private static partial Regex LinuxUsernameRegex();

    public static ModuleResult<string> ValidateShareName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя общей папки не может быть пустым.");
        }

        string trimmed = name.Trim();
        if (trimmed.Length > 80)
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя общей папки не должно превышать 80 символов.");
        }

        if (trimmed.StartsWith('.') || trimmed.EndsWith('.'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя общей папки не должно начинаться или заканчиваться точкой.");
        }

        foreach (char c in trimmed)
        {
            if (char.IsControl(c) || Array.IndexOf(ForbiddenShareNameChars, c) >= 0)
            {
                return ModuleResult<string>.Fail(
                    ModuleErrorCode.ValidationError,
                    $"Имя общей папки содержит недопустимый символ '{c}'.");
            }
        }

        if (ReservedSectionNames.Contains(trimmed))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                $"Имя '{trimmed}' зарезервировано службой Samba и не может использоваться.");
        }

        return ModuleResult<string>.Ok(trimmed);
    }

    public static ModuleResult<string> ValidateShareDirectoryPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь к папке не может быть пустым.");
        }

        if (path.Contains('\0') || path.Contains('\r') || path.Contains('\n'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь содержит недопустимые управляющие символы.");
        }

        string trimmed = path.Trim();
        if (!trimmed.StartsWith('/'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь к общей папке должен быть абсолютным (начинаться с '/').");
        }

        if (ContainsDotDotSegment(trimmed))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь не должен содержать сегменты '..'.");
        }

        string normalized = NormalizeLinuxPath(trimmed);

        foreach (string exact in ForbiddenExactPaths)
        {
            if (string.Equals(normalized, exact, StringComparison.Ordinal))
            {
                return ModuleResult<string>.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Путь '{normalized}' является защищённым системным каталогом и не может быть расшарен.");
            }
        }

        if (string.Equals(normalized, "/etc/samba", StringComparison.Ordinal))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ProtectedResource,
                "Каталог '/etc/samba' защищён и не может быть расшарен.");
        }

        foreach (string prefix in ForbiddenSubtreePrefixes)
        {
            if (normalized.StartsWith(prefix, StringComparison.Ordinal))
            {
                return ModuleResult<string>.Fail(
                    ModuleErrorCode.ProtectedResource,
                    $"Путь '{normalized}' находится внутри защищённого системного каталога '{prefix.TrimEnd('/')}'.");
            }
        }

        return ModuleResult<string>.Ok(normalized);
    }

    public static ModuleResult<string> ValidateBrowsePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return ModuleResult<string>.Ok("/");
        }

        if (path.Contains('\0') || path.Contains('\r') || path.Contains('\n'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь содержит недопустимые управляющие символы.");
        }

        string trimmed = path.Trim();
        if (!trimmed.StartsWith('/'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь должен начинаться с '/'.");
        }

        if (ContainsDotDotSegment(trimmed))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Путь не должен содержать сегменты '..'.");
        }

        return ModuleResult<string>.Ok(NormalizeLinuxPath(trimmed));
    }

    public static ModuleResult<string> ValidateDirectoryName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя папки не может быть пустым.");
        }

        string trimmed = name.Trim();
        if (trimmed is "." or ".." || trimmed.Contains('/') || trimmed.Contains('\\') || trimmed.Contains('\0') || trimmed.Contains('\r') || trimmed.Contains('\n'))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя папки содержит недопустимые символы.");
        }

        if (trimmed.Length > 255)
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя папки слишком длинное.");
        }

        return ModuleResult<string>.Ok(trimmed);
    }

    public static ModuleResult<string> ValidateWorkgroup(string? workgroup)
    {
        if (string.IsNullOrWhiteSpace(workgroup))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя рабочей группы не может быть пустым.");
        }

        string normalized = workgroup.Trim().ToUpperInvariant();
        if (!WorkgroupRegex().IsMatch(normalized))
        {
            return ModuleResult<string>.Fail(
                ModuleErrorCode.ValidationError,
                "Имя рабочей группы должно содержать от 1 до 15 символов (латинские буквы, цифры, '.', '_' или '-').");
        }

        return ModuleResult<string>.Ok(normalized);
    }

    public static ModuleResult ValidateSmbPassword(ReadOnlySpan<char> password)
    {
        if (password.Length == 0)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Пароль SMB не может быть пустым.");
        }

        if (password.Length > 128)
        {
            return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Пароль SMB не должен превышать 128 символов.");
        }

        foreach (char c in password)
        {
            if (c is '\0' or '\r' or '\n')
            {
                return ModuleResult.Fail(ModuleErrorCode.ValidationError, "Пароль SMB содержит недопустимые управляющие символы.");
            }
        }

        return ModuleResult.Ok();
    }

    public static ModuleResult<string> ValidateUsername(string? username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, "Имя пользователя не может быть пустым.");
        }

        string trimmed = username.Trim();
        if (!LinuxUsernameRegex().IsMatch(trimmed))
        {
            return ModuleResult<string>.Fail(ModuleErrorCode.ValidationError, $"Некорректное имя пользователя '{trimmed}'.");
        }

        return ModuleResult<string>.Ok(trimmed);
    }

    public static ModuleResult<string?> ValidateComment(string? comment)
    {
        if (string.IsNullOrWhiteSpace(comment))
        {
            return ModuleResult<string?>.Ok(null);
        }

        string cleaned = comment.Replace('\r', ' ').Replace('\n', ' ').Replace('\0', ' ').Trim();
        if (cleaned.Length > 200)
        {
            return ModuleResult<string?>.Fail(ModuleErrorCode.ValidationError, "Комментарий не должен превышать 200 символов.");
        }

        return ModuleResult<string?>.Ok(cleaned);
    }

    public static ModuleResult<(IReadOnlyList<string> ReadOnlyUsers, IReadOnlyList<string> ReadWriteUsers)> ValidateAndPartitionPermissions(
        IReadOnlyList<ShareUserPermissionEntry>? entries,
        bool isEnabled)
    {
        var readOnlySet = new SortedSet<string>(StringComparer.Ordinal);
        var readWriteSet = new SortedSet<string>(StringComparer.Ordinal);

        if (entries is not null)
        {
            foreach (ShareUserPermissionEntry entry in entries)
            {
                if (entry.AccessLevel == ShareUserAccessLevel.None)
                {
                    continue;
                }

                ModuleResult<string> userRes = ValidateUsername(entry.Username);
                if (!userRes.Succeeded)
                {
                    return ModuleResult<(IReadOnlyList<string>, IReadOnlyList<string>)>.FromFailure(
                        ModuleResult.Fail(userRes.ErrorCode, userRes.ErrorMessage!));
                }

                string username = userRes.Value!;
                if (entry.AccessLevel == ShareUserAccessLevel.ReadWrite)
                {
                    readOnlySet.Remove(username);
                    readWriteSet.Add(username);
                }
                else if (entry.AccessLevel == ShareUserAccessLevel.ReadOnly && !readWriteSet.Contains(username))
                {
                    readOnlySet.Add(username);
                }
            }
        }

        if (isEnabled && readOnlySet.Count == 0 && readWriteSet.Count == 0)
        {
            return ModuleResult<(IReadOnlyList<string>, IReadOnlyList<string>)>.Fail(
                ModuleErrorCode.ValidationError,
                "Для активной общей папки выберите хотя бы одного пользователя (Чтение или Чтение и запись). Гостевой доступ отключён.");
        }

        return ModuleResult<(IReadOnlyList<string>, IReadOnlyList<string>)>.Ok((readOnlySet.ToList(), readWriteSet.ToList()));
    }

    public static string NormalizeLinuxPath(string path)
    {
        var parts = new List<string>();
        foreach (string segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == ".")
            {
                continue;
            }

            parts.Add(segment);
        }

        return parts.Count == 0 ? "/" : "/" + string.Join('/', parts);
    }

    public static string? GetParentDirectory(string normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath) || normalizedPath == "/")
        {
            return null;
        }

        int idx = normalizedPath.LastIndexOf('/');
        return idx <= 0 ? "/" : normalizedPath[..idx];
    }

    public static IReadOnlyList<string> GetAncestorPaths(string normalizedPath)
    {
        var ancestors = new List<string>();
        string? current = GetParentDirectory(normalizedPath);
        while (current is not null && current != "/")
        {
            ancestors.Add(current);
            current = GetParentDirectory(current);
        }

        ancestors.Reverse();
        return ancestors;
    }

    public static string SuggestShareNameFromPath(string path)
    {
        string normalized = NormalizeLinuxPath(path);
        int idx = normalized.LastIndexOf('/');
        string leaf = idx >= 0 ? normalized[(idx + 1)..] : normalized;
        if (string.IsNullOrWhiteSpace(leaf))
        {
            return "Share";
        }

        var chars = leaf.Select(c =>
            char.IsControl(c) || Array.IndexOf(ForbiddenShareNameChars, c) >= 0 ? '_' : c).ToArray();
        string cleaned = new string(chars).Trim().Trim('.');
        if (cleaned.Length > 80)
        {
            cleaned = cleaned[..80].TrimEnd('.');
        }

        if (string.IsNullOrWhiteSpace(cleaned) || ReservedSectionNames.Contains(cleaned))
        {
            return "Share";
        }

        return cleaned;
    }

    private static bool ContainsDotDotSegment(string path)
    {
        foreach (string segment in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == "..")
            {
                return true;
            }
        }

        return false;
    }
}
