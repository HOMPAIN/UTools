using System.Text;
using System.Text.RegularExpressions;

namespace UTools.Modules.Packages.Internal;

internal static partial class PackageValidation
{
    [GeneratedRegex(@"\A[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9-]+)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex DebianPackageNameRegex();

    [GeneratedRegex(@"\A[a-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RepoSlugRegex();

    [GeneratedRegex(@"\A/etc/apt/sources\.list\.d/utools-(?<slug>[a-z0-9_-]{1,64})\.(list|sources)\z", RegexOptions.CultureInvariant)]
    private static partial Regex CustomUtoolsRepoPathRegex();

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9-]{0,31}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RepoArchRegex();

    [GeneratedRegex(@"\A[a-zA-Z0-9._:/-]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RepoSuiteRegex();

    [GeneratedRegex(@"\A[a-zA-Z0-9._-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RepoComponentRegex();

    [GeneratedRegex(@"\A([01][0-9]|2[0-3]):[0-5][0-9]\z", RegexOptions.CultureInvariant)]
    private static partial Regex RebootTimeRegex();

    public static bool ValidatePackageName(string? name, out string? error)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            error = "Имя пакета не может быть пустым.";
            return false;
        }

        if (!DebianPackageNameRegex().IsMatch(name))
        {
            error = $"Недопустимое имя Debian-пакета '{name}'.";
            return false;
        }

        error = null;
        return true;
    }

    public static bool ValidatePackageList(
        IReadOnlyList<string>? packages,
        out IReadOnlyList<string> validated,
        out string? error)
    {
        if (packages is null || packages.Count == 0)
        {
            validated = Array.Empty<string>();
            error = "Не указан ни один пакет.";
            return false;
        }

        var distinct = new List<string>(packages.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string pkg in packages)
        {
            if (!ValidatePackageName(pkg, out error))
            {
                validated = Array.Empty<string>();
                return false;
            }

            if (seen.Add(pkg))
            {
                distinct.Add(pkg);
            }
        }

        validated = distinct;
        error = null;
        return true;
    }

    public static bool ValidateDebFilePath(string? debFilePath, out string? error)
    {
        if (string.IsNullOrWhiteSpace(debFilePath))
        {
            error = "Путь к .deb файлу не может быть пустым.";
            return false;
        }

        if (debFilePath.Length > 4096)
        {
            error = "Путь к .deb файлу слишком длинный.";
            return false;
        }

        foreach (char c in debFilePath)
        {
            if (char.IsControl(c))
            {
                error = "Путь к .deb файлу содержит недопустимые управляющие символы.";
                return false;
            }
        }

        if (!debFilePath.StartsWith('/'))
        {
            error = "Путь к .deb файлу должен быть абсолютным (начинаться с '/').";
            return false;
        }

        string[] segments = debFilePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            error = "Некорректный путь к .deb файлу.";
            return false;
        }

        foreach (string seg in segments)
        {
            if (seg is "." or "..")
            {
                error = "Путь к .deb файлу не может содержать переходы '.' или '..'.";
                return false;
            }
        }

        string fileName = segments[^1];
        if (fileName.Length <= 4 || !fileName.EndsWith(".deb", StringComparison.OrdinalIgnoreCase))
        {
            error = "Файл должен иметь расширение .deb.";
            return false;
        }

        error = null;
        return true;
    }

    public static bool ValidateRepositorySlug(string? slug, out string? error)
    {
        if (string.IsNullOrWhiteSpace(slug) || !RepoSlugRegex().IsMatch(slug))
        {
            error = "Идентификатор репозитория должен содержать только символы [a-z0-9_-] (от 1 до 64 символов).";
            return false;
        }

        error = null;
        return true;
    }

    public static bool IsCustomUtoolsRepoPath(string? filePath)
    {
        return !string.IsNullOrEmpty(filePath) && CustomUtoolsRepoPathRegex().IsMatch(filePath);
    }

    public static bool TryExtractCustomUtoolsRepoSlug(string? filePath, out string slug)
    {
        slug = string.Empty;
        if (string.IsNullOrEmpty(filePath))
        {
            return false;
        }

        Match match = CustomUtoolsRepoPathRegex().Match(filePath);
        if (!match.Success)
        {
            return false;
        }

        slug = match.Groups["slug"].Value;
        return !string.IsNullOrEmpty(slug);
    }

    public static string BuildCustomUtoolsRepoPath(string validSlug)
    {
        return $"/etc/apt/sources.list.d/utools-{validSlug}.sources";
    }

    public static string BuildCustomUtoolsLegacyListPath(string validSlug)
    {
        return $"/etc/apt/sources.list.d/utools-{validSlug}.list";
    }

    public static string BuildCustomUtoolsKeyringPath(string validSlug, bool isAsciiArmored)
    {
        return $"/etc/apt/keyrings/utools-{validSlug}.{(isAsciiArmored ? "asc" : "gpg")}";
    }

    public static bool ValidateAddRepositoryRequest(AddAptRepositoryRequest? request, out string? error)
    {
        if (request is null)
        {
            error = "Запрос на добавление репозитория не может быть пустым.";
            return false;
        }

        if (!ValidateRepositorySlug(request.NameSlug, out error))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(request.Uri) || ContainsControlOrLineBreak(request.Uri))
        {
            error = "URI репозитория не может быть пустым или содержать управляющие символы.";
            return false;
        }

        foreach (char c in request.Uri)
        {
            if (char.IsWhiteSpace(c) || c is '#' or '[' or ']' or '"' or '\'')
            {
                error = "URI репозитория содержит недопустимые символы.";
                return false;
            }
        }

        if (!Uri.TryCreate(request.Uri, UriKind.Absolute, out Uri? parsedUri) ||
            (parsedUri.Scheme != Uri.UriSchemeHttp && parsedUri.Scheme != Uri.UriSchemeHttps))
        {
            error = "URI репозитория должен быть корректным http:// или https:// адресом.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(request.Suite) ||
            ContainsControlOrLineBreak(request.Suite) ||
            request.Suite.StartsWith('/') ||
            request.Suite.Contains("..", StringComparison.Ordinal) ||
            !RepoSuiteRegex().IsMatch(request.Suite))
        {
            error = $"Недопустимый параметр Suite '{request.Suite}'.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(request.Components) || ContainsControlOrLineBreak(request.Components))
        {
            error = "Параметр Components не может быть пустым.";
            return false;
        }

        string[] components = request.Components.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (components.Length == 0)
        {
            error = "Необходимо указать хотя бы один компонент (например, main).";
            return false;
        }

        foreach (string comp in components)
        {
            if (comp.Contains("..", StringComparison.Ordinal) || !RepoComponentRegex().IsMatch(comp))
            {
                error = $"Недопустимый компонент репозитория '{comp}'.";
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(request.GpgKeySource))
        {
            string keySource = request.GpgKeySource.Trim();
            if (keySource.Length > 2048 || ContainsControlOrLineBreak(keySource))
            {
                error = "Источник GPG-ключа слишком длинный или содержит управляющие символы.";
                return false;
            }

            foreach (char c in keySource)
            {
                if (char.IsWhiteSpace(c) || c is '#' or '[' or ']' or '"' or '\'')
                {
                    error = "Источник GPG-ключа содержит недопустимые символы.";
                    return false;
                }
            }

            if (keySource.StartsWith('/'))
            {
                string[] segments = keySource.Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length == 0)
                {
                    error = "Некорректный путь к файлу GPG-ключа.";
                    return false;
                }

                foreach (string seg in segments)
                {
                    if (seg is "." or "..")
                    {
                        error = "Путь к файлу GPG-ключа не может содержать '.' или '..'.";
                        return false;
                    }
                }

                string fileName = segments[^1];
                if (fileName.Length <= 4 ||
                    (!fileName.EndsWith(".gpg", StringComparison.OrdinalIgnoreCase) &&
                     !fileName.EndsWith(".asc", StringComparison.OrdinalIgnoreCase)))
                {
                    error = "Файл GPG-ключа должен иметь расширение .gpg или .asc.";
                    return false;
                }
            }
            else if (!Uri.TryCreate(keySource, UriKind.Absolute, out Uri? keyUri) ||
                     (keyUri.Scheme != Uri.UriSchemeHttp && keyUri.Scheme != Uri.UriSchemeHttps))
            {
                error = "Источник GPG-ключа должен быть корректным http:// / https:// URL или абсолютным путём к файлу .gpg/.asc.";
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(request.Architectures))
        {
            if (ContainsControlOrLineBreak(request.Architectures))
            {
                error = "Поле архитектур содержит недопустимые управляющие символы.";
                return false;
            }

            string[] archTokens = request.Architectures.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (string arch in archTokens)
            {
                if (!RepoArchRegex().IsMatch(arch))
                {
                    error = $"Недопустимая архитектура '{arch}'.";
                    return false;
                }
            }
        }

        error = null;
        return true;
    }

    public static bool ValidateRebootTime(string? time, out string normalized, out string? error)
    {
        if (string.IsNullOrWhiteSpace(time))
        {
            normalized = string.Empty;
            error = "Время автоматической перезагрузки не может быть пустым.";
            return false;
        }

        string trimmed = time.Trim();
        if (string.Equals(trimmed, "now", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "now";
            error = null;
            return true;
        }

        if (!RebootTimeRegex().IsMatch(trimmed))
        {
            normalized = string.Empty;
            error = "Время автоматической перезагрузки должно быть в формате HH:mm (00:00–23:59) или 'now'.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateSearchQuery(string? searchText, out string[] escapedPatterns, out string? error)
    {
        if (string.IsNullOrWhiteSpace(searchText))
        {
            escapedPatterns = Array.Empty<string>();
            error = "Строка поиска не может быть пустой.";
            return false;
        }

        string trimmed = searchText.Trim();
        if (trimmed.Length < 2)
        {
            escapedPatterns = Array.Empty<string>();
            error = "Строка поиска должна содержать минимум 2 символа.";
            return false;
        }

        if (trimmed.Length > 128)
        {
            escapedPatterns = Array.Empty<string>();
            error = "Строка поиска не должна превышать 128 символов.";
            return false;
        }

        if (ContainsControlOrLineBreak(trimmed))
        {
            escapedPatterns = Array.Empty<string>();
            error = "Строка поиска содержит недопустимые управляющие символы.";
            return false;
        }

        string[] tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0)
        {
            escapedPatterns = Array.Empty<string>();
            error = "Строка поиска не может быть пустой.";
            return false;
        }

        escapedPatterns = new string[tokens.Length];
        for (int i = 0; i < tokens.Length; i++)
        {
            escapedPatterns[i] = EscapePosixRegexLiteral(tokens[i]);
        }

        error = null;
        return true;
    }

    private static string EscapePosixRegexLiteral(string token)
    {
        var sb = new StringBuilder(token.Length * 2);
        foreach (char c in token)
        {
            if (c is '\\' or '.' or '+' or '*' or '?' or '^' or '$' or '(' or ')' or '[' or ']' or '{' or '}' or '|')
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static bool ContainsControlOrLineBreak(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }
}
