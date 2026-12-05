using System.Security.Cryptography;

namespace UTools.Modules.Users.Internal;

internal sealed record ParsedAuthorizedKeyLine(
    SshPublicKeyDto Dto,
    string Base64Blob,
    int RawLineIndex);

internal sealed record ParsedAuthorizedKeysFile(
    IReadOnlyList<ParsedAuthorizedKeyLine> Keys,
    IReadOnlyList<string> RawLines);

internal static class SshKeyHelper
{
    private static readonly HashSet<string> StrictlyAllowedKeyTypes =
        new(StringComparer.Ordinal)
        {
            "ssh-ed25519",
            "ssh-rsa",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com"
        };

    private static readonly HashSet<string> RecognizableKeyTypes =
        new(StrictlyAllowedKeyTypes, StringComparer.Ordinal)
        {
            "ssh-dss",
            "sk-ssh-rsa@openssh.com"
        };

    public static bool TryValidateSingleKeyLine(
        string? input,
        out string normalizedLine,
        out string keyType,
        out string base64Blob,
        out string? comment,
        out string? error)
    {
        normalizedLine = string.Empty;
        keyType = string.Empty;
        base64Blob = string.Empty;
        comment = null;

        if (string.IsNullOrWhiteSpace(input))
        {
            error = "Публичный SSH-ключ не может быть пустым.";
            return false;
        }

        if (input.IndexOfAny(['\r', '\n', '\0']) >= 0)
        {
            error = "SSH-ключ должен состоять из одной строки без символов перевода строки.";
            return false;
        }

        string trimmed = input.Trim();
        foreach (char ch in trimmed)
        {
            if (char.IsControl(ch) && ch != '\t')
            {
                error = "SSH-ключ содержит недопустимые управляющие символы.";
                return false;
            }
        }

        string[] tokens = SplitFirstTwoTokensAndRemainder(trimmed);
        if (tokens.Length < 2)
        {
            error = "Некорректный формат SSH-ключа. Ожидается: <тип_ключа> <Base64> [комментарий].";
            return false;
        }

        string candidateType = tokens[0];
        if (!StrictlyAllowedKeyTypes.Contains(candidateType))
        {
            error = $"Неподдерживаемый или небезопасный тип SSH-ключа '{candidateType}'.";
            return false;
        }

        string candidateBlob = tokens[1];
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(candidateBlob);
        }
        catch (FormatException)
        {
            error = "Некорректное Base64-содержимое SSH-ключа.";
            return false;
        }

        if (decoded.Length < 16)
        {
            error = "Содержимое SSH-ключа слишком короткое и не является корректным ключом.";
            return false;
        }

        string? candidateComment = tokens.Length == 3 && !string.IsNullOrWhiteSpace(tokens[2])
            ? tokens[2].Trim()
            : null;

        keyType = candidateType;
        base64Blob = candidateBlob;
        comment = candidateComment;
        normalizedLine = candidateComment is null
            ? $"{keyType} {base64Blob}"
            : $"{keyType} {base64Blob} {candidateComment}";
        error = null;
        return true;
    }

    public static ParsedAuthorizedKeysFile ParseAuthorizedKeys(string? content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return new ParsedAuthorizedKeysFile([], []);
        }

        string[] rawLines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        // Remove trailing empty line produced by final newline so appending stays clean.
        if (rawLines.Length > 0 && rawLines[^1].Length == 0)
        {
            rawLines = rawLines[..^1];
        }

        var keys = new List<ParsedAuthorizedKeyLine>();
        for (int i = 0; i < rawLines.Length; i++)
        {
            string line = rawLines[i];
            string trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (TryParseAuthorizedKeyLine(trimmed, out string keyType, out string base64Blob, out string? comment))
            {
                string fingerprint = ComputeFingerprintOrPreview(base64Blob);
                var dto = new SshPublicKeyDto(keys.Count, keyType, fingerprint, comment, line);
                keys.Add(new ParsedAuthorizedKeyLine(dto, base64Blob, i));
            }
        }

        return new ParsedAuthorizedKeysFile(keys, rawLines);
    }

    public static bool ContainsDuplicate(IReadOnlyList<ParsedAuthorizedKeyLine> keys, string keyType, string base64Blob)
    {
        foreach (ParsedAuthorizedKeyLine key in keys)
        {
            if (string.Equals(key.Dto.KeyType, keyType, StringComparison.Ordinal) &&
                string.Equals(key.Base64Blob, base64Blob, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static string ComputeFingerprintOrPreview(string base64Blob)
    {
        try
        {
            byte[] decoded = Convert.FromBase64String(base64Blob);
            if (decoded.Length > 0)
            {
                byte[] hash = SHA256.HashData(decoded);
                return "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');
            }
        }
        catch (FormatException)
        {
            // Fall through to shortened text preview.
        }

        return base64Blob.Length <= 24
            ? base64Blob
            : $"{base64Blob[..12]}...{base64Blob[^8..]}";
    }

    private static bool TryParseAuthorizedKeyLine(
        string trimmedLine,
        out string keyType,
        out string base64Blob,
        out string? comment)
    {
        keyType = string.Empty;
        base64Blob = string.Empty;
        comment = null;

        // Walk whitespace-delimited tokens while respecting quotes in optional key options prefix.
        int index = 0;
        while (index < trimmedLine.Length)
        {
            while (index < trimmedLine.Length && char.IsWhiteSpace(trimmedLine[index]))
            {
                index++;
            }

            if (index >= trimmedLine.Length)
            {
                break;
            }

            int tokenStart = index;
            bool inQuotes = false;
            while (index < trimmedLine.Length)
            {
                char c = trimmedLine[index];
                if (c == '"' && (index == 0 || trimmedLine[index - 1] != '\\'))
                {
                    inQuotes = !inQuotes;
                }
                else if (!inQuotes && char.IsWhiteSpace(c))
                {
                    break;
                }

                index++;
            }

            string token = trimmedLine[tokenStart..index];
            if (RecognizableKeyTypes.Contains(token))
            {
                while (index < trimmedLine.Length && char.IsWhiteSpace(trimmedLine[index]))
                {
                    index++;
                }

                if (index >= trimmedLine.Length)
                {
                    return false;
                }

                int blobStart = index;
                while (index < trimmedLine.Length && !char.IsWhiteSpace(trimmedLine[index]))
                {
                    index++;
                }

                keyType = token;
                base64Blob = trimmedLine[blobStart..index];
                if (base64Blob.Length == 0)
                {
                    return false;
                }

                string rem = trimmedLine[index..].Trim();
                comment = rem.Length > 0 ? rem : null;
                return true;
            }
        }

        return false;
    }

    private static string[] SplitFirstTwoTokensAndRemainder(string trimmed)
    {
        int firstWs = -1;
        for (int i = 0; i < trimmed.Length; i++)
        {
            if (char.IsWhiteSpace(trimmed[i]))
            {
                firstWs = i;
                break;
            }
        }

        if (firstWs < 0)
        {
            return [trimmed];
        }

        string first = trimmed[..firstWs];
        int secondStart = firstWs + 1;
        while (secondStart < trimmed.Length && char.IsWhiteSpace(trimmed[secondStart]))
        {
            secondStart++;
        }

        if (secondStart >= trimmed.Length)
        {
            return [first];
        }

        int secondWs = -1;
        for (int i = secondStart; i < trimmed.Length; i++)
        {
            if (char.IsWhiteSpace(trimmed[i]))
            {
                secondWs = i;
                break;
            }
        }

        if (secondWs < 0)
        {
            return [first, trimmed[secondStart..]];
        }

        string second = trimmed[secondStart..secondWs];
        string remainder = trimmed[(secondWs + 1)..].Trim();
        return remainder.Length == 0 ? [first, second] : [first, second, remainder];
    }
}
