using System.Text.Json;

namespace UTools.Web.Services;

/// <summary>
/// Supported UTools Web UI languages.
/// </summary>
public enum UiLanguage
{
    En,
    Ru
}

/// <summary>
/// Fast, zero-allocation, trim-safe UI localization helper.
/// Defaults to English until <see cref="UiLanguageService"/> loads persisted preferences.
/// </summary>
public static class UiLang
{
    private static volatile int _current = (int)UiLanguage.En;

    public static UiLanguage Current => (UiLanguage)_current;

    public static bool IsRu => Current == UiLanguage.Ru;

    public static string CurrentCode => Current == UiLanguage.Ru ? "ru" : "en";

    public static readonly IReadOnlyList<UiLanguage> SupportedLanguages =
    [
        UiLanguage.En,
        UiLanguage.Ru
    ];

    public static string T(string en, string ru) => IsRu ? ru : en;

    public static string NativeName(UiLanguage language) => language == UiLanguage.Ru ? "Русский" : "English";

    public static UiLanguage ParseOrDefault(string? raw, UiLanguage fallback = UiLanguage.En)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return fallback;
        }

        string norm = raw.Trim().ToLowerInvariant();
        if (norm is "ru" or "russian" || norm.StartsWith("ru-", StringComparison.Ordinal) || norm.StartsWith("ru_", StringComparison.Ordinal))
        {
            return UiLanguage.Ru;
        }

        if (norm is "en" or "english" || norm.StartsWith("en-", StringComparison.Ordinal) || norm.StartsWith("en_", StringComparison.Ordinal))
        {
            return UiLanguage.En;
        }

        return fallback;
    }

    internal static void SetCurrent(UiLanguage language) => _current = (int)language;
}

/// <summary>
/// Singleton service managing the active UI language and persisting it to ui-preferences.json.
/// </summary>
public sealed class UiLanguageService
{
    private const string PreferencesFileName = "ui-preferences.json";

    private readonly Lock _sync = new();
    private readonly ILogger<UiLanguageService>? _logger;
    private readonly string? _preferencesFilePath;
    private UiLanguage _currentLanguage;

    public UiLanguageService(ILogger<UiLanguageService>? logger = null)
    {
        _logger = logger;
        _preferencesFilePath = ResolvePreferencesFilePath();
        _currentLanguage = LoadInitialLanguage(_preferencesFilePath);
        UiLang.SetCurrent(_currentLanguage);
    }

    public event Action? Changed;

    public UiLanguage CurrentLanguage
    {
        get { lock (_sync) { return _currentLanguage; } }
    }

    public string CurrentCode => CurrentLanguage == UiLanguage.Ru ? "ru" : "en";

    public string? PreferencesFilePath => _preferencesFilePath;

    public void SetLanguage(UiLanguage language)
    {
        bool changed;
        lock (_sync)
        {
            changed = _currentLanguage != language;
            _currentLanguage = language;
            UiLang.SetCurrent(language);
            TrySavePreferences(language);
        }

        if (changed)
        {
            Changed?.Invoke();
        }
    }

    private UiLanguage LoadInitialLanguage(string? filePath)
    {
        if (!string.IsNullOrWhiteSpace(filePath) && File.Exists(filePath))
        {
            try
            {
                string json = File.ReadAllText(filePath);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("language", out JsonElement langProp) &&
                    langProp.ValueKind == JsonValueKind.String)
                {
                    string? raw = langProp.GetString();
                    if (!string.IsNullOrWhiteSpace(raw))
                    {
                        return UiLang.ParseOrDefault(raw, UiLanguage.En);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed to read UI language preference from {Path}; falling back to defaults.", filePath);
            }
        }

        string? envLang = Environment.GetEnvironmentVariable("UTOOLS_LANG");
        if (!string.IsNullOrWhiteSpace(envLang))
        {
            return UiLang.ParseOrDefault(envLang, UiLanguage.En);
        }

        return UiLanguage.En;
    }

    private void TrySavePreferences(UiLanguage language)
    {
        if (string.IsNullOrWhiteSpace(_preferencesFilePath))
        {
            return;
        }

        string code = language == UiLanguage.Ru ? "ru" : "en";
        string payload = $"{{\"language\":\"{code}\"}}\n";
        string tempPath = _preferencesFilePath + $".tmp-{Guid.NewGuid():N}";

        try
        {
            string? dir = Path.GetDirectoryName(_preferencesFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(tempPath, payload);
            File.Move(tempPath, _preferencesFilePath, overwrite: true);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to persist UI language preference to {Path}.", _preferencesFilePath);
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
                // Ignore cleanup errors.
            }
        }
    }

    private string? ResolvePreferencesFilePath()
    {
        var candidates = new List<string>();

        string? envDir = Environment.GetEnvironmentVariable("UTOOLS_STATE_DIR");
        if (!string.IsNullOrWhiteSpace(envDir))
        {
            candidates.Add(envDir.Trim());
        }

        // Only reuse /var/lib/utools if it already exists (created by deb postinst); never create it on dev/debug hosts.
        if (Directory.Exists("/var/lib/utools"))
        {
            candidates.Add("/var/lib/utools");
        }

        string? home = OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : Environment.GetEnvironmentVariable("HOME");
        if (string.IsNullOrWhiteSpace(home))
        {
            home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            candidates.Add(Path.Combine(home, ".local", "share", "utools"));
        }

        string safeUser = string.Concat(Environment.UserName.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
        candidates.Add(Path.Combine(Path.GetTempPath(), $"utools-state-{(string.IsNullOrEmpty(safeUser) ? "user" : safeUser)}"));

        foreach (string dir in candidates)
        {
            try
            {
                Directory.CreateDirectory(dir);
                string probe = Path.Combine(dir, $".probe-{Guid.NewGuid():N}");
                File.WriteAllBytes(probe, []);
                File.Delete(probe);
                return Path.Combine(dir, PreferencesFileName);
            }
            catch
            {
                // Try next fallback candidate.
            }
        }

        _logger?.LogWarning("No writable directory found for UI language preferences; changes will apply in memory only.");
        return null;
    }
}
