using System.Text;
using System.Text.RegularExpressions;

namespace UTools.CommandRunner.Internal;

internal static partial class PosixShellEscaper
{
    [GeneratedRegex(@"\A[a-z_][a-z0-9_-]{0,31}\$?\z", RegexOptions.CultureInvariant)]
    private static partial Regex UsernameRegex();

    [GeneratedRegex(@"\A[A-Za-z_][A-Za-z0-9_]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex EnvVarNameRegex();

    public static bool IsValidUsername(string? username)
    {
        return !string.IsNullOrEmpty(username) && UsernameRegex().IsMatch(username);
    }

    public static void ValidateUsername(string username)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        if (!UsernameRegex().IsMatch(username))
        {
            throw new ArgumentException($"Invalid Linux username '{username}'.", nameof(username));
        }
    }

    public static bool IsValidEnvironmentVariableName(string? name)
    {
        return !string.IsNullOrEmpty(name) && EnvVarNameRegex().IsMatch(name);
    }

    public static string EscapeSingleQuoted(string arg)
    {
        ArgumentNullException.ThrowIfNull(arg);
        if (arg.Contains('\0'))
        {
            throw new ArgumentException("Shell argument cannot contain null characters.", nameof(arg));
        }

        return "'" + arg.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }

    public static string JoinCommand(string executable, IEnumerable<string> arguments)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executable);
        ArgumentNullException.ThrowIfNull(arguments);

        var sb = new StringBuilder();
        sb.Append(EscapeSingleQuoted(executable));
        foreach (string arg in arguments)
        {
            sb.Append(' ');
            sb.Append(EscapeSingleQuoted(arg));
        }

        return sb.ToString();
    }
}
