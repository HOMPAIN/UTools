using System.Globalization;
using System.Text;
using UTools.Modules.Common;

namespace UTools.Modules.Disks.Internal;

internal sealed record FstabCodecMutationResult(
    bool Succeeded,
    string UpdatedContent,
    IReadOnlyList<FstabRecordDto> Records,
    ModuleErrorCode ErrorCode,
    string? ErrorMessage);

internal static class FstabCodec
{
    public static IReadOnlyList<FstabRecordDto> Parse(string? content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return Array.Empty<FstabRecordDto>();
        }

        string[] lines = SplitRawLines(content);
        var records = new List<FstabRecordDto>();
        for (int i = 0; i < lines.Length; i++)
        {
            if (TryParseLine(lines[i], i + 1, out FstabRecordDto? record) && record is not null)
            {
                records.Add(record);
            }
        }

        return records;
    }

    public static FstabCodecMutationResult Upsert(
        string? content,
        string spec,
        string mountPoint,
        string filesystem,
        string options,
        int dump = 0,
        int pass = 2)
    {
        if (!DiskPathValidator.ValidateFstabSpec(spec, out string normSpec, out string? specErr))
        {
            return Fail(content, ModuleErrorCode.ValidationError, specErr!);
        }

        if (!DiskPathValidator.ValidateMountPoint(mountPoint, out string normMount, out string? mpErr))
        {
            return Fail(content, ModuleErrorCode.ValidationError, mpErr!);
        }

        if (DiskPathValidator.IsSystemProtectedMountPoint(normMount))
        {
            return Fail(
                content,
                ModuleErrorCode.ProtectedResource,
                $"Точка монтирования '{normMount}' является системной и защищена от перезаписи в /etc/fstab.");
        }

        string cleanFs = string.IsNullOrWhiteSpace(filesystem) ? "auto" : filesystem.Trim();
        if (DiskPathValidator.ContainsControlOrWhitespace(cleanFs))
        {
            return Fail(content, ModuleErrorCode.ValidationError, "Имя файловой системы для /etc/fstab содержит недопустимые символы.");
        }

        if (cleanFs.Equals("swap", StringComparison.OrdinalIgnoreCase))
        {
            return Fail(content, ModuleErrorCode.ProtectedResource, "Управление записями подкачки (swap) запрещено.");
        }

        string cleanOpts = string.IsNullOrWhiteSpace(options) ? "defaults,nofail" : options.Trim();
        if (DiskPathValidator.ContainsControlOrWhitespace(cleanOpts))
        {
            return Fail(content, ModuleErrorCode.ValidationError, "Параметры монтирования для /etc/fstab не должны содержать пробелы.");
        }

        (string newline, bool hadTrailingNewline) = DetectLineStyle(content);
        List<string> lines = SplitRawLinesToList(content);

        int existingIndex = -1;
        for (int i = 0; i < lines.Count; i++)
        {
            if (!TryParseLine(lines[i], i + 1, out FstabRecordDto? existing) || existing is null)
            {
                continue;
            }

            if (string.Equals(existing.MountPoint, normMount, StringComparison.Ordinal))
            {
                if (existing.IsSystemProtected)
                {
                    return Fail(
                        content,
                        ModuleErrorCode.ProtectedResource,
                        $"Системная запись /etc/fstab для '{existing.MountPoint}' защищена от изменения.");
                }

                existingIndex = i;
                break;
            }
        }

        string formattedLine = FormatFstabLine(normSpec, normMount, cleanFs, cleanOpts, dump, pass);
        if (existingIndex >= 0)
        {
            lines[existingIndex] = formattedLine;
        }
        else
        {
            lines.Add(formattedLine);
        }

        string updated = JoinLines(lines, newline, hadTrailingNewline || lines.Count > 0);
        return new FstabCodecMutationResult(true, updated, Parse(updated), ModuleErrorCode.None, null);
    }

    public static FstabCodecMutationResult SetEnabled(string? content, int lineNumber, bool enabled)
    {
        (string newline, bool hadTrailingNewline) = DetectLineStyle(content);
        List<string> lines = SplitRawLinesToList(content);

        int idx = lineNumber - 1;
        if (idx < 0 || idx >= lines.Count || !TryParseLine(lines[idx], lineNumber, out FstabRecordDto? existing) || existing is null)
        {
            return Fail(content, ModuleErrorCode.NotFound, $"Запись /etc/fstab на строке {lineNumber} не найдена.");
        }

        if (!enabled && existing.IsSystemProtected)
        {
            return Fail(
                content,
                ModuleErrorCode.ProtectedResource,
                $"Системную запись /etc/fstab ({existing.MountPoint}) нельзя отключать.");
        }

        if (existing.IsEnabled == enabled)
        {
            string current = content ?? string.Empty;
            return new FstabCodecMutationResult(true, current, Parse(current), ModuleErrorCode.None, null);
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
                lines[idx] = FormatFstabLine(existing.Spec, existing.MountPoint, existing.Filesystem, existing.Options, existing.Dump, existing.Pass);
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
        return new FstabCodecMutationResult(true, updated, Parse(updated), ModuleErrorCode.None, null);
    }

    public static FstabCodecMutationResult Remove(string? content, int lineNumber)
    {
        (string newline, bool hadTrailingNewline) = DetectLineStyle(content);
        List<string> lines = SplitRawLinesToList(content);

        int idx = lineNumber - 1;
        if (idx < 0 || idx >= lines.Count || !TryParseLine(lines[idx], lineNumber, out FstabRecordDto? existing) || existing is null)
        {
            return Fail(content, ModuleErrorCode.NotFound, $"Запись /etc/fstab на строке {lineNumber} не найдена.");
        }

        if (existing.IsSystemProtected)
        {
            return Fail(
                content,
                ModuleErrorCode.ProtectedResource,
                $"Системную запись /etc/fstab ({existing.MountPoint}) нельзя удалять.");
        }

        lines.RemoveAt(idx);
        string updated = JoinLines(lines, newline, hadTrailingNewline || lines.Count > 0);
        return new FstabCodecMutationResult(true, updated, Parse(updated), ModuleErrorCode.None, null);
    }

    internal static bool TryParseLine(string rawLine, int lineNumber, out FstabRecordDto? record)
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
        string dataPart = inlineCommentIdx >= 0 ? body[..inlineCommentIdx].TrimEnd() : body;
        string[] tokens = dataPart.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length is < 4 or > 6)
        {
            return false;
        }

        string spec = UnescapeFstabToken(tokens[0]);
        string mountPoint = UnescapeFstabToken(tokens[1]);
        string fs = tokens[2];
        string options = tokens[3];

        if (!IsPlausibleFstabSpec(spec) || !IsPlausibleFstabMountPoint(mountPoint) || !IsPlausibleFsToken(fs))
        {
            return false;
        }

        int dump = 0;
        int pass = 0;
        if (tokens.Length >= 5 &&
            !int.TryParse(tokens[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out dump))
        {
            return false;
        }

        if (tokens.Length >= 6 &&
            !int.TryParse(tokens[5], NumberStyles.Integer, CultureInfo.InvariantCulture, out pass))
        {
            return false;
        }

        if (dump < 0 || pass < 0)
        {
            return false;
        }

        bool isProtected = DiskPathValidator.IsSystemProtectedMountPoint(mountPoint) ||
                           fs.Equals("swap", StringComparison.OrdinalIgnoreCase) ||
                           mountPoint.Equals("none", StringComparison.OrdinalIgnoreCase);

        record = new FstabRecordDto(
            LineNumber: lineNumber,
            Spec: spec,
            MountPoint: mountPoint,
            Filesystem: fs,
            Options: options,
            Dump: dump,
            Pass: pass,
            IsEnabled: isEnabled,
            IsSystemProtected: isProtected);
        return true;
    }

    private static bool IsPlausibleFstabSpec(string spec)
    {
        if (string.IsNullOrWhiteSpace(spec))
        {
            return false;
        }

        if (spec.StartsWith('/') ||
            spec.StartsWith("UUID=", StringComparison.OrdinalIgnoreCase) ||
            spec.StartsWith("PARTUUID=", StringComparison.OrdinalIgnoreCase) ||
            spec.StartsWith("LABEL=", StringComparison.OrdinalIgnoreCase) ||
            spec.StartsWith("PARTLABEL=", StringComparison.OrdinalIgnoreCase) ||
            spec.Contains(":/", StringComparison.Ordinal))
        {
            return true;
        }

        return spec is "proc" or "tmpfs" or "sysfs" or "devpts" or "devtmpfs" or "none" or "swap" or "udev";
    }

    private static bool IsPlausibleFstabMountPoint(string mp)
    {
        return mp.StartsWith('/') ||
               mp.Equals("none", StringComparison.OrdinalIgnoreCase) ||
               mp.Equals("swap", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPlausibleFsToken(string fs)
    {
        if (string.IsNullOrWhiteSpace(fs) || fs.Length > 32)
        {
            return false;
        }

        foreach (char c in fs)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '+'))
            {
                return false;
            }
        }

        return true;
    }

    private static string UnescapeFstabToken(string token)
    {
        if (!token.Contains('\\', StringComparison.Ordinal))
        {
            return token;
        }

        return token
            .Replace("\\040", " ", StringComparison.Ordinal)
            .Replace("\\011", "\t", StringComparison.Ordinal);
    }

    private static string EscapeFstabToken(string token)
    {
        if (!token.Contains(' ', StringComparison.Ordinal) && !token.Contains('\t', StringComparison.Ordinal))
        {
            return token;
        }

        return token
            .Replace(" ", "\\040", StringComparison.Ordinal)
            .Replace("\t", "\\011", StringComparison.Ordinal);
    }

    private static string FormatFstabLine(
        string spec,
        string mountPoint,
        string filesystem,
        string options,
        int dump,
        int pass)
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{EscapeFstabToken(spec)}\t{EscapeFstabToken(mountPoint)}\t{filesystem}\t{options}\t{dump}\t{pass}");
    }

    private static FstabCodecMutationResult Fail(string? content, ModuleErrorCode code, string message)
    {
        return new FstabCodecMutationResult(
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
