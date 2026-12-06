using System.Net;
using System.Text;
using UTools.Modules.Common;

namespace UTools.Modules.Network.Internal;

internal sealed record HostsCodecMutationResult(
    bool Succeeded,
    string UpdatedContent,
    IReadOnlyList<HostEntryRecord> Entries,
    ModuleErrorCode ErrorCode,
    string? ErrorMessage);

internal static class HostsFileCodec
{
    public static IReadOnlyList<HostEntryRecord> Parse(string? content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return Array.Empty<HostEntryRecord>();
        }

        string[] lines = SplitRawLines(content);
        var entries = new List<HostEntryRecord>();
        for (int i = 0; i < lines.Length; i++)
        {
            if (TryParseHostLine(lines[i], i + 1, out HostEntryRecord? record))
            {
                entries.Add(record!);
            }
        }

        return entries;
    }

    public static HostsCodecMutationResult Upsert(string? content, HostEntryUpsertRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!NetworkValidators.ValidateIpAddress(request.IpAddress, out IPAddress parsedIp, out _, out string? ipError))
        {
            return Fail(content, ModuleErrorCode.ValidationError, ipError!);
        }

        string normIp = parsedIp.ToString();
        if (request.Hostnames is null || request.Hostnames.Count == 0)
        {
            return Fail(content, ModuleErrorCode.ValidationError, "Необходимо указать хотя бы одно имя хоста.");
        }

        var validatedHosts = new List<string>(request.Hostnames.Count);
        foreach (string rawHost in request.Hostnames)
        {
            if (!NetworkValidators.ValidateHostname(rawHost, out string normHost, out string? hostError))
            {
                return Fail(content, ModuleErrorCode.ValidationError, hostError!);
            }

            if (!validatedHosts.Contains(normHost, StringComparer.OrdinalIgnoreCase))
            {
                validatedHosts.Add(normHost);
            }
        }

        string? cleanComment = null;
        if (!string.IsNullOrWhiteSpace(request.Comment))
        {
            if (NetworkValidators.ContainsControl(request.Comment))
            {
                return Fail(content, ModuleErrorCode.ValidationError, "Комментарий содержит недопустимые управляющие символы.");
            }

            cleanComment = request.Comment.Trim().TrimStart('#').Trim();
            if (cleanComment.Length == 0)
            {
                cleanComment = null;
            }
        }

        (string newline, bool hadTrailingNewline) = DetectLineStyle(content);
        var lines = SplitRawLinesToList(content);

        if (request.LineNumber.HasValue)
        {
            int idx = request.LineNumber.Value - 1;
            if (idx < 0 || idx >= lines.Count || !TryParseHostLine(lines[idx], request.LineNumber.Value, out HostEntryRecord? existing))
            {
                return Fail(content, ModuleErrorCode.NotFound, $"Запись /etc/hosts на строке {request.LineNumber.Value} не найдена.");
            }

            if (existing!.IsMandatoryLoopback)
            {
                bool keepsSameLoopbackIp = string.Equals(existing.IpAddress, normIp, StringComparison.OrdinalIgnoreCase);
                bool keepsLocalhost = validatedHosts.Any(h =>
                    h.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                    (existing.IpAddress == "::1" && h.Equals("ip6-localhost", StringComparison.OrdinalIgnoreCase)));

                if (!request.IsEnabled || !keepsSameLoopbackIp || !keepsLocalhost)
                {
                    return Fail(
                        content,
                        ModuleErrorCode.ProtectedResource,
                        $"Системная loopback-запись ({existing.IpAddress} localhost) защищена от отключения и критического изменения.");
                }
            }

            lines[idx] = FormatHostLine(normIp, validatedHosts, cleanComment, request.IsEnabled);
        }
        else
        {
            lines.Add(FormatHostLine(normIp, validatedHosts, cleanComment, request.IsEnabled));
        }

        string updated = JoinLines(lines, newline, hadTrailingNewline || lines.Count > 0);
        return new HostsCodecMutationResult(true, updated, Parse(updated), ModuleErrorCode.None, null);
    }

    public static HostsCodecMutationResult SetEnabled(string? content, int lineNumber, bool enabled)
    {
        (string newline, bool hadTrailingNewline) = DetectLineStyle(content);
        var lines = SplitRawLinesToList(content);

        int idx = lineNumber - 1;
        if (idx < 0 || idx >= lines.Count || !TryParseHostLine(lines[idx], lineNumber, out HostEntryRecord? existing))
        {
            return Fail(content, ModuleErrorCode.NotFound, $"Запись /etc/hosts на строке {lineNumber} не найдена.");
        }

        if (!enabled && existing!.IsMandatoryLoopback)
        {
            return Fail(
                content,
                ModuleErrorCode.ProtectedResource,
                $"Системную loopback-запись ({existing.IpAddress} localhost) нельзя отключать.");
        }

        if (existing!.IsEnabled == enabled)
        {
            string current = content ?? string.Empty;
            return new HostsCodecMutationResult(true, current, Parse(current), ModuleErrorCode.None, null);
        }

        string raw = lines[idx];
        if (enabled)
        {
            int hashIdx = raw.IndexOf('#');
            if (hashIdx >= 0)
            {
                string prefix = raw[..hashIdx];
                string afterHash = raw[(hashIdx + 1)..];
                if (afterHash.StartsWith(' '))
                {
                    afterHash = afterHash[1..];
                }

                lines[idx] = prefix + afterHash;
            }
            else
            {
                lines[idx] = FormatHostLine(existing.IpAddress, existing.Hostnames, existing.Comment, enabled: true);
            }
        }
        else
        {
            int firstNonWs = 0;
            while (firstNonWs < raw.Length && char.IsWhiteSpace(raw[firstNonWs]))
            {
                firstNonWs++;
            }

            lines[idx] = raw[..firstNonWs] + "# " + raw[firstNonWs..];
        }

        string updated = JoinLines(lines, newline, hadTrailingNewline || lines.Count > 0);
        return new HostsCodecMutationResult(true, updated, Parse(updated), ModuleErrorCode.None, null);
    }

    public static HostsCodecMutationResult Remove(string? content, int lineNumber)
    {
        (string newline, bool hadTrailingNewline) = DetectLineStyle(content);
        var lines = SplitRawLinesToList(content);

        int idx = lineNumber - 1;
        if (idx < 0 || idx >= lines.Count || !TryParseHostLine(lines[idx], lineNumber, out HostEntryRecord? existing))
        {
            return Fail(content, ModuleErrorCode.NotFound, $"Запись /etc/hosts на строке {lineNumber} не найдена.");
        }

        if (existing!.IsMandatoryLoopback)
        {
            return Fail(
                content,
                ModuleErrorCode.ProtectedResource,
                $"Системную loopback-запись ({existing.IpAddress} localhost) нельзя удалять.");
        }

        lines.RemoveAt(idx);
        string updated = JoinLines(lines, newline, hadTrailingNewline || lines.Count > 0);
        return new HostsCodecMutationResult(true, updated, Parse(updated), ModuleErrorCode.None, null);
    }

    internal static bool TryParseHostLine(string rawLine, int lineNumber, out HostEntryRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(rawLine))
        {
            return false;
        }

        string trimmed = rawLine.Trim();
        bool isEnabled = true;
        string body = trimmed;

        if (trimmed.StartsWith('#'))
        {
            isEnabled = false;
            body = trimmed[1..].TrimStart();
            if (body.Length == 0 || body.StartsWith('#'))
            {
                return false;
            }
        }

        int inlineCommentIdx = body.IndexOf('#');
        string? inlineComment = null;
        string dataPart = body;
        if (inlineCommentIdx >= 0)
        {
            dataPart = body[..inlineCommentIdx].TrimEnd();
            string rawComment = body[(inlineCommentIdx + 1)..].Trim();
            if (rawComment.Length > 0)
            {
                inlineComment = rawComment;
            }
        }

        string[] tokens = dataPart.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length < 2)
        {
            return false;
        }

        if (!NetworkValidators.ValidateIpAddress(tokens[0], out IPAddress parsedIp, out _, out _))
        {
            return false;
        }

        var hostnames = new List<string>(tokens.Length - 1);
        for (int i = 1; i < tokens.Length; i++)
        {
            if (!IsPlausibleHostsEntryToken(tokens[i]))
            {
                return false;
            }

            hostnames.Add(tokens[i]);
        }

        string normIp = parsedIp.ToString();
        bool isMandatory = IsMandatoryLoopbackRecord(normIp, hostnames);

        record = new HostEntryRecord(
            LineNumber: lineNumber,
            IpAddress: normIp,
            Hostnames: hostnames,
            Comment: inlineComment,
            IsEnabled: isEnabled,
            IsMandatoryLoopback: isMandatory);
        return true;
    }

    private static bool IsPlausibleHostsEntryToken(string token)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 253)
        {
            return false;
        }

        // Prose comments like "# Example: 127.0.0.1 is used for..." should not parse as hostnames.
        if (token.Contains(':') || token.Contains(',') || token.Contains(';') || token.Contains('='))
        {
            return false;
        }

        foreach (char c in token)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_'))
            {
                return false;
            }
        }

        return char.IsAsciiLetterOrDigit(token[0]) && char.IsAsciiLetterOrDigit(token[^1]);
    }

    private static bool IsMandatoryLoopbackRecord(string normalizedIp, IReadOnlyList<string> hostnames)
    {
        if (normalizedIp == "127.0.0.1")
        {
            return hostnames.Any(h => h.Equals("localhost", StringComparison.OrdinalIgnoreCase));
        }

        if (normalizedIp == "::1")
        {
            return hostnames.Any(h =>
                h.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                h.Equals("ip6-localhost", StringComparison.OrdinalIgnoreCase) ||
                h.Equals("ip6-loopback", StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }

    private static string FormatHostLine(
        string ip,
        IReadOnlyList<string> hostnames,
        string? comment,
        bool enabled)
    {
        var sb = new StringBuilder();
        if (!enabled)
        {
            sb.Append("# ");
        }

        sb.Append(ip);
        sb.Append('\t');
        sb.Append(string.Join(' ', hostnames));
        if (!string.IsNullOrWhiteSpace(comment))
        {
            sb.Append(" # ");
            sb.Append(comment);
        }

        return sb.ToString();
    }

    private static HostsCodecMutationResult Fail(string? content, ModuleErrorCode code, string message)
    {
        return new HostsCodecMutationResult(
            false,
            content ?? string.Empty,
            Parse(content),
            code,
            message);
    }

    private static string[] SplitRawLines(string content)
    {
        string normalized = content.Replace("\r\n", "\n", StringComparison.Ordinal);
        if (normalized.EndsWith('\n'))
        {
            normalized = normalized[..^1];
        }

        return normalized.Length == 0 ? Array.Empty<string>() : normalized.Split('\n');
    }

    private static List<string> SplitRawLinesToList(string? content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return new List<string>();
        }

        return new List<string>(SplitRawLines(content));
    }

    private static (string Newline, bool HadTrailingNewline) DetectLineStyle(string? content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return ("\n", true);
        }

        string newline = content.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        bool hadTrailing = content.EndsWith('\n');
        return (newline, hadTrailing);
    }

    private static string JoinLines(List<string> lines, string newline, bool trailingNewline)
    {
        if (lines.Count == 0)
        {
            return string.Empty;
        }

        string joined = string.Join(newline, lines);
        return trailingNewline ? joined + newline : joined;
    }
}
