using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Modules.Disks.Internal;

internal sealed record DiskFilesystemDescriptor(
    string Filesystem,
    string DisplayName,
    string Description,
    string MkfsBinary,
    string? FallbackMkfsBinary,
    string[] LabelBinaries,
    string[] CheckBinaries,
    string? GrowBinary,
    bool SupportsOnlineGrow,
    bool SupportsOfflineGrow,
    bool RequiresUnmountToLabel,
    int MaxLabelLength,
    bool LabelIsByteLength,
    bool AllowSpacesInLabel);

internal static partial class DiskPathValidator
{
    public const long MinPartitionOrGapBytes = 4_194_304; // 4 MiB
    public const string FullSystemPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    public const string ManagedCifsCredentialsDir = "/etc/utools/cifs-credentials";

    private static readonly string[] ExactProtectedMountPoints =
    [
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
        "[SWAP]"
    ];

    private static readonly string[] PrefixProtectedMountPoints =
    [
        "/bin/",
        "/boot/",
        "/dev/",
        "/etc/",
        "/lib/",
        "/lib32/",
        "/lib64/",
        "/libx32/",
        "/proc/",
        "/sbin/",
        "/sys/",
        "/usr/",
        "/var/"
    ];

    [GeneratedRegex(@"\A/dev/[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex BlockDevicePathRegex();

    [GeneratedRegex(@"\A/[a-zA-Z0-9._/-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex MountPointRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{1,32}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RaidShortNameRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeFstabValueRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9._+-]{1,32}\z", RegexOptions.CultureInvariant)]
    private static partial Regex FilesystemNameRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostnameRegex();

    [GeneratedRegex(@"\A[A-Za-z0-9._-]+\.cred\z", RegexOptions.CultureInvariant)]
    private static partial Regex ManagedCredFileNameRegex();

    public static bool ContainsControlChars(string value)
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

    public static bool ContainsControlOrWhitespace(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ValidateBlockDevicePath(string? devicePath, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(devicePath))
        {
            error = "Путь к блочному устройству не может быть пустым.";
            return false;
        }

        string trimmed = devicePath.Trim();
        if (ContainsControlOrWhitespace(trimmed) ||
            trimmed.EndsWith('/') ||
            trimmed.Contains("//", StringComparison.Ordinal) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            !BlockDevicePathRegex().IsMatch(trimmed))
        {
            error = $"Недопустимый путь к устройству '{devicePath}'. Ожидается путь вида /dev/sdX, /dev/nvme0n1 или /dev/mmcblk0.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateMountPoint(string? mountPoint, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(mountPoint))
        {
            error = "Точка монтирования не может быть пустой.";
            return false;
        }

        string trimmed = mountPoint.Trim();
        if (ContainsControlOrWhitespace(trimmed))
        {
            error = "Точка монтирования содержит недопустимые пробелы или управляющие символы.";
            return false;
        }

        if (trimmed.Length > 1)
        {
            trimmed = trimmed.TrimEnd('/');
        }

        if (trimmed == "/")
        {
            normalized = "/";
            error = null;
            return true;
        }

        if (trimmed.Contains("//", StringComparison.Ordinal) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            trimmed.Length > 512 ||
            !MountPointRegex().IsMatch(trimmed))
        {
            error = $"Недопустимый путь точки монтирования '{mountPoint}'. Разрешён только абсолютный путь из символов [a-zA-Z0-9._/-].";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateTargetOrDevicePath(
        string? targetOrDevicePath,
        out string normalized,
        out bool isDevicePath,
        out string? error)
    {
        normalized = string.Empty;
        isDevicePath = false;

        if (string.IsNullOrWhiteSpace(targetOrDevicePath))
        {
            error = "Укажите путь к устройству или точку монтирования.";
            return false;
        }

        string trimmed = targetOrDevicePath.Trim();
        if (trimmed.StartsWith("/dev/", StringComparison.Ordinal))
        {
            isDevicePath = true;
            return ValidateBlockDevicePath(trimmed, out normalized, out error);
        }

        return ValidateMountPoint(trimmed, out normalized, out error);
    }

    public static bool ValidateImageFilePath(string? imageFilePath, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(imageFilePath))
        {
            error = "Путь к файлу образа не может быть пустым.";
            return false;
        }

        string trimmed = imageFilePath.Trim();
        if (ContainsControlChars(trimmed) ||
            !trimmed.StartsWith('/') ||
            trimmed.EndsWith('/') ||
            trimmed.Contains("//", StringComparison.Ordinal) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            trimmed.Length > 1024)
        {
            error = $"Недопустимый путь к файлу образа '{imageFilePath}'.";
            return false;
        }

        normalized = trimmed;
        error = null;
        return true;
    }

    public static bool ValidateFstabSpec(string? spec, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(spec))
        {
            error = "Идентификатор устройства или UUID не может быть пустым.";
            return false;
        }

        string trimmed = spec.Trim();
        if (ContainsControlChars(trimmed))
        {
            error = "Идентификатор устройства для fstab не должен содержать управляющие символы.";
            return false;
        }

        if (trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            string unescaped = trimmed.Replace("\\040", " ", StringComparison.Ordinal);
            if (unescaped.Contains("\\011", StringComparison.Ordinal))
            {
                error = "Идентификатор SMB для fstab не должен содержать табуляцию.";
                return false;
            }

            if (TryParseNetworkSourceSpec(unescaped, out NetworkShareProtocol proto, out string srv, out string rem) &&
                proto == NetworkShareProtocol.Smb)
            {
                normalized = BuildNetworkSourceSpec(NetworkShareProtocol.Smb, srv, rem);
                error = null;
                return true;
            }

            error = $"Недопустимый SMB-путь '{spec}'. Ожидается //server/share.";
            return false;
        }

        if (trimmed.Contains(":/", StringComparison.Ordinal) && !trimmed.StartsWith('/'))
        {
            if (ContainsControlOrWhitespace(trimmed))
            {
                error = "Идентификатор NFS для fstab не должен содержать пробелы или управляющие символы.";
                return false;
            }

            if (TryParseNetworkSourceSpec(trimmed, out NetworkShareProtocol proto, out string srv, out string rem) &&
                proto == NetworkShareProtocol.Nfs)
            {
                normalized = BuildNetworkSourceSpec(NetworkShareProtocol.Nfs, srv, rem);
                error = null;
                return true;
            }

            error = $"Недопустимый NFS-путь '{spec}'. Ожидается server:/export/path.";
            return false;
        }

        if (ContainsControlOrWhitespace(trimmed))
        {
            error = "Идентификатор устройства для fstab не должен содержать пробелы или управляющие символы.";
            return false;
        }

        if (trimmed.StartsWith('/'))
        {
            return ValidateBlockDevicePath(trimmed, out normalized, out error);
        }

        int eqIdx = trimmed.IndexOf('=');
        if (eqIdx > 0)
        {
            string prefix = trimmed[..eqIdx];
            string val = trimmed[(eqIdx + 1)..];
            if (prefix is "UUID" or "PARTUUID" or "LABEL" or "PARTLABEL" &&
                SafeFstabValueRegex().IsMatch(val))
            {
                normalized = trimmed;
                error = null;
                return true;
            }
        }

        error = $"Недопустимый идентификатор '{spec}'. Ожидается путь /dev/..., //server/share, server:/path либо UUID=..., PARTUUID=..., LABEL=....";
        return false;
    }

    public static bool IsNetworkFilesystem(string? fsType)
    {
        if (string.IsNullOrWhiteSpace(fsType))
        {
            return false;
        }

        string trimmed = fsType.Trim();
        return trimmed.Equals("cifs", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("smb3", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("nfs", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("nfs4", StringComparison.OrdinalIgnoreCase);
    }

    public static NetworkShareProtocol? TryGetNetworkProtocol(string? fsType)
    {
        if (string.IsNullOrWhiteSpace(fsType))
        {
            return null;
        }

        string trimmed = fsType.Trim();
        if (trimmed.Equals("cifs", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("smb3", StringComparison.OrdinalIgnoreCase))
        {
            return NetworkShareProtocol.Smb;
        }

        if (trimmed.Equals("nfs", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("nfs4", StringComparison.OrdinalIgnoreCase))
        {
            return NetworkShareProtocol.Nfs;
        }

        return null;
    }

    public static bool ValidateNetworkServer(string? server, out string normalized, out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(server))
        {
            error = "Укажите адрес сервера (IP или имя хоста).";
            return false;
        }

        string trimmed = server.Trim();
        if (trimmed.Length > 253 ||
            ContainsControlOrWhitespace(trimmed) ||
            trimmed.IndexOfAny(['/', '\\', ',', ';', '\'', '"']) >= 0)
        {
            error = $"Недопустимое имя или адрес сервера '{server}'.";
            return false;
        }

        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            string inner = trimmed[1..^1];
            if (inner.Length > 0 &&
                IPAddress.TryParse(inner, out IPAddress? bracketedIp) &&
                bracketedIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                normalized = inner;
                error = null;
                return true;
            }

            error = $"Недопустимый IPv6-адрес сервера '{server}'.";
            return false;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? ip))
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork && trimmed.Contains('.', StringComparison.Ordinal))
            {
                normalized = trimmed;
                error = null;
                return true;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                normalized = trimmed;
                error = null;
                return true;
            }
        }

        if (HostnameRegex().IsMatch(trimmed))
        {
            normalized = trimmed;
            error = null;
            return true;
        }

        error = $"Недопустимое имя или адрес сервера '{server}'.";
        return false;
    }

    public static bool ValidateNetworkRemotePath(
        NetworkShareProtocol protocol,
        string? remotePath,
        out string normalized,
        out string? error)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(remotePath))
        {
            error = protocol == NetworkShareProtocol.Smb
                ? "Укажите имя общей папки (share) на сервере."
                : "Укажите путь экспорта NFS (например, /export/data).";
            return false;
        }

        string trimmed = remotePath.Trim();
        if (trimmed.Length > 512 || ContainsControlChars(trimmed))
        {
            error = "Удалённый путь содержит недопустимые управляющие символы или слишком длинный.";
            return false;
        }

        if (protocol == NetworkShareProtocol.Smb)
        {
            string slashed = trimmed.Replace('\\', '/').Trim('/');
            if (slashed.Length == 0)
            {
                error = "Укажите имя общей папки (share) на сервере.";
                return false;
            }

            if (slashed.StartsWith('-') || slashed.Contains("//", StringComparison.Ordinal))
            {
                error = $"Недопустимый путь общей папки SMB '{remotePath}'.";
                return false;
            }

            foreach (string seg in slashed.Split('/'))
            {
                if (seg == "..")
                {
                    error = "Удалённый путь SMB не может содержать сегмент '..'.";
                    return false;
                }
            }

            normalized = slashed;
            error = null;
            return true;
        }

        if (ContainsControlOrWhitespace(trimmed))
        {
            error = "Путь экспорта NFS не должен содержать пробелы или управляющие символы.";
            return false;
        }

        if (!trimmed.StartsWith('/'))
        {
            error = "Путь экспорта NFS должен начинаться с '/'.";
            return false;
        }

        if (trimmed.Contains("//", StringComparison.Ordinal))
        {
            error = $"Недопустимый путь экспорта NFS '{remotePath}'.";
            return false;
        }

        string cleanNfs = trimmed.Length > 1 ? trimmed.TrimEnd('/') : "/";
        foreach (string seg in cleanNfs.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == "..")
            {
                error = "Путь экспорта NFS не может содержать сегмент '..'.";
                return false;
            }
        }

        normalized = cleanNfs;
        error = null;
        return true;
    }

    public static bool ValidateNetworkProtocolVersion(
        NetworkShareProtocol protocol,
        string? version,
        out string? normalized,
        out string? error)
    {
        normalized = null;
        error = null;
        if (string.IsNullOrWhiteSpace(version))
        {
            return true;
        }

        string trimmed = version.Trim();
        bool valid = protocol switch
        {
            NetworkShareProtocol.Smb => trimmed is "1.0" or "2.0" or "2.1" or "3.0" or "3.1.1",
            NetworkShareProtocol.Nfs => trimmed is "3" or "4" or "4.0" or "4.1" or "4.2",
            _ => false
        };

        if (!valid)
        {
            error = protocol == NetworkShareProtocol.Smb
                ? $"Неподдерживаемая версия SMB '{version}'. Допустимые: 1.0, 2.0, 2.1, 3.0, 3.1.1."
                : $"Неподдерживаемая версия NFS '{version}'. Допустимые: 3, 4, 4.0, 4.1, 4.2.";
            return false;
        }

        normalized = trimmed;
        return true;
    }

    public static bool ValidateSmbCredentials(
        string? username,
        string? password,
        string? domain,
        bool guest,
        out string? error)
    {
        error = null;
        if (guest)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(username))
        {
            error = "Укажите имя пользователя для SMB или включите гостевой доступ.";
            return false;
        }

        string trimmedUser = username.Trim();
        if (trimmedUser.Length > 256 || ContainsControlChars(trimmedUser))
        {
            error = "Имя пользователя SMB содержит недопустимые символы или слишком длинное.";
            return false;
        }

        if (!string.IsNullOrEmpty(password))
        {
            if (password.Length > 1024 || ContainsControlChars(password))
            {
                error = "Пароль SMB содержит недопустимые управляющие символы (перевод строки и т.п.) или слишком длинный.";
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(domain))
        {
            string trimmedDomain = domain.Trim();
            if (trimmedDomain.Length > 256 || ContainsControlChars(trimmedDomain))
            {
                error = "Имя домена/рабочей группы SMB содержит недопустимые символы или слишком длинное.";
                return false;
            }
        }

        return true;
    }

    public static string BuildNetworkSourceSpec(
        NetworkShareProtocol protocol,
        string normalizedServer,
        string normalizedRemotePath)
    {
        if (protocol == NetworkShareProtocol.Smb)
        {
            return $"//{normalizedServer}/{normalizedRemotePath}";
        }

        return normalizedServer.Contains(':', StringComparison.Ordinal)
            ? $"[{normalizedServer}]:{normalizedRemotePath}"
            : $"{normalizedServer}:{normalizedRemotePath}";
    }

    public static bool TryParseNetworkSourceSpec(
        string? spec,
        out NetworkShareProtocol protocol,
        out string server,
        out string remotePath)
    {
        protocol = default;
        server = string.Empty;
        remotePath = string.Empty;

        if (string.IsNullOrWhiteSpace(spec))
        {
            return false;
        }

        string trimmed = spec.Trim();
        if (ContainsControlChars(trimmed))
        {
            return false;
        }

        if (trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            string body = trimmed[2..];
            int slashIdx = body.IndexOf('/');
            if (slashIdx <= 0)
            {
                return false;
            }

            string rawServer = body[..slashIdx];
            string rawRemote = body[(slashIdx + 1)..];
            if (ValidateNetworkServer(rawServer, out server, out _) &&
                ValidateNetworkRemotePath(NetworkShareProtocol.Smb, rawRemote, out remotePath, out _))
            {
                protocol = NetworkShareProtocol.Smb;
                return true;
            }

            server = string.Empty;
            remotePath = string.Empty;
            return false;
        }

        if (trimmed.Contains(":/", StringComparison.Ordinal) && !trimmed.StartsWith('/'))
        {
            string rawServer;
            string rawRemote;
            if (trimmed.StartsWith('['))
            {
                int closeIdx = trimmed.IndexOf("]:/", StringComparison.Ordinal);
                if (closeIdx <= 1)
                {
                    return false;
                }

                rawServer = trimmed[..(closeIdx + 1)];
                rawRemote = trimmed[(closeIdx + 2)..];
            }
            else
            {
                int colonSlashIdx = trimmed.IndexOf(":/", StringComparison.Ordinal);
                if (colonSlashIdx <= 0)
                {
                    return false;
                }

                rawServer = trimmed[..colonSlashIdx];
                rawRemote = trimmed[(colonSlashIdx + 1)..];
            }

            if (ValidateNetworkServer(rawServer, out server, out _) &&
                ValidateNetworkRemotePath(NetworkShareProtocol.Nfs, rawRemote, out remotePath, out _))
            {
                protocol = NetworkShareProtocol.Nfs;
                return true;
            }

            server = string.Empty;
            remotePath = string.Empty;
            return false;
        }

        return false;
    }

    public static string BuildManagedCifsCredentialsPath(string normalizedMountPoint)
    {
        string slug = SanitizeSegmentForPath(normalizedMountPoint.TrimStart('/').Replace('/', '-'), "share");
        if (slug.Length > 48)
        {
            slug = slug[..48].Trim('.', '-', '_');
            if (string.IsNullOrEmpty(slug))
            {
                slug = "share";
            }
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalizedMountPoint));
        string hash8 = Convert.ToHexString(hash)[..8].ToLowerInvariant();
        return $"{ManagedCifsCredentialsDir}/{slug}-{hash8}.cred";
    }

    public static string? TryExtractManagedCifsCredentialsPath(string? fstabOptions)
    {
        if (string.IsNullOrWhiteSpace(fstabOptions))
        {
            return null;
        }

        string requiredPrefix = ManagedCifsCredentialsDir + "/";
        foreach (string opt in fstabOptions.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string? candidate = null;
            if (opt.StartsWith("credentials=", StringComparison.OrdinalIgnoreCase))
            {
                candidate = opt["credentials=".Length..];
            }
            else if (opt.StartsWith("cred=", StringComparison.OrdinalIgnoreCase))
            {
                candidate = opt["cred=".Length..];
            }

            if (candidate is null || !candidate.StartsWith(requiredPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            string fileName = candidate[requiredPrefix.Length..];
            if (!fileName.Contains('/', StringComparison.Ordinal) &&
                !fileName.Contains("..", StringComparison.Ordinal) &&
                ManagedCredFileNameRegex().IsMatch(fileName))
            {
                return candidate;
            }
        }

        return null;
    }

    public static string BuildSmbCredentialsFileContent(string username, string? password, string? domain)
    {
        var sb = new StringBuilder();
        sb.Append("username=").Append(username.Trim()).Append('\n');
        sb.Append("password=").Append(password ?? string.Empty).Append('\n');
        if (!string.IsNullOrWhiteSpace(domain))
        {
            sb.Append("domain=").Append(domain.Trim()).Append('\n');
        }

        return sb.ToString();
    }

    public static string BuildNetworkMountOptions(
        NetworkShareProtocol protocol,
        bool guest,
        string? credentialsPath,
        string? protocolVersion,
        bool readOnly,
        bool allowRegularUserWrite,
        bool forFstab)
    {
        var opts = new List<string>(8);
        if (forFstab)
        {
            opts.Add("_netdev");
            opts.Add("nofail");
        }

        opts.Add(readOnly ? "ro" : "rw");

        if (protocol == NetworkShareProtocol.Smb)
        {
            if (guest)
            {
                opts.Add("guest");
            }
            else if (!string.IsNullOrWhiteSpace(credentialsPath))
            {
                opts.Add($"credentials={credentialsPath}");
            }

            if (!string.IsNullOrWhiteSpace(protocolVersion))
            {
                opts.Add($"vers={protocolVersion}");
            }

            opts.Add("iocharset=utf8");
            if (allowRegularUserWrite && !readOnly)
            {
                opts.Add("file_mode=0666");
                opts.Add("dir_mode=0777");
            }
        }
        else if (!string.IsNullOrWhiteSpace(protocolVersion))
        {
            opts.Add($"vers={protocolVersion}");
        }

        return string.Join(',', opts);
    }

    public static bool ValidateFilesystemName(
        string? filesystem,
        out string canonical,
        out string? error)
    {
        canonical = string.Empty;
        if (string.IsNullOrWhiteSpace(filesystem))
        {
            error = "Имя файловой системы не может быть пустым.";
            return false;
        }

        string norm = NormalizeFilesystemName(filesystem.Trim());
        if (!FilesystemNameRegex().IsMatch(norm) ||
            !DiskFilesystemCatalog.TryGet(norm, out _))
        {
            error = $"Неподдерживаемая файловая система '{filesystem}'.";
            return false;
        }

        canonical = norm;
        error = null;
        return true;
    }

    public static string NormalizeFilesystemName(string filesystem)
    {
        string lower = filesystem.Trim().ToLowerInvariant();
        return lower switch
        {
            "fat32" or "fat" or "msdos" => "vfat",
            "ntfs3" or "fuseblk" => "ntfs",
            _ => lower
        };
    }

    public static bool ValidateLabel(
        string canonicalFilesystem,
        string? rawLabel,
        out string? normalizedLabel,
        out string? error)
    {
        normalizedLabel = null;
        error = null;

        if (string.IsNullOrEmpty(rawLabel))
        {
            return true;
        }

        if (ContainsControlChars(rawLabel) || rawLabel.Contains('/'))
        {
            error = "Метка тома не должна содержать управляющие символы или '/'.";
            return false;
        }

        string trimmed = rawLabel.Trim();
        if (trimmed.Length == 0)
        {
            return true;
        }

        if (!DiskFilesystemCatalog.TryGet(canonicalFilesystem, out DiskFilesystemDescriptor? desc) || desc is null)
        {
            error = $"Неподдерживаемая файловая система '{canonicalFilesystem}' для задания метки.";
            return false;
        }

        if (!desc.AllowSpacesInLabel && trimmed.Any(char.IsWhiteSpace))
        {
            error = $"Файловая система {canonicalFilesystem} не допускает пробелы в метке тома.";
            return false;
        }

        if (canonicalFilesystem == "vfat" && trimmed.Any(c => c > 127))
        {
            error = "Для FAT32 (vfat) метка тома должна содержать только символы ASCII.";
            return false;
        }

        int len = desc.LabelIsByteLength
            ? Encoding.UTF8.GetByteCount(trimmed)
            : trimmed.Length;
        if (len > desc.MaxLabelLength)
        {
            string unit = desc.LabelIsByteLength ? "байт" : "символов";
            error = $"Метка для {canonicalFilesystem} слишком длинная ({len} > {desc.MaxLabelLength} {unit}).";
            return false;
        }

        normalizedLabel = trimmed;
        return true;
    }

    public static bool ValidateRaidArrayName(
        string? arrayName,
        out string devicePath,
        out string shortName,
        out string? error)
    {
        devicePath = string.Empty;
        shortName = string.Empty;

        if (string.IsNullOrWhiteSpace(arrayName))
        {
            error = "Укажите имя RAID-массива (например, md0 или data).";
            return false;
        }

        string trimmed = arrayName.Trim();
        if (ContainsControlOrWhitespace(trimmed) || trimmed.Contains("..", StringComparison.Ordinal))
        {
            error = "Имя RAID-массива содержит недопустимые символы.";
            return false;
        }

        if (trimmed.StartsWith("/dev/md/", StringComparison.Ordinal))
        {
            string sub = trimmed["/dev/md/".Length..];
            if (!RaidShortNameRegex().IsMatch(sub))
            {
                error = $"Недопустимое имя RAID-массива '{arrayName}'.";
                return false;
            }

            devicePath = trimmed;
            shortName = sub;
            error = null;
            return true;
        }

        if (trimmed.StartsWith("/dev/", StringComparison.Ordinal))
        {
            string devName = trimmed["/dev/".Length..];
            if (!devName.StartsWith("md", StringComparison.Ordinal) || !RaidShortNameRegex().IsMatch(devName))
            {
                error = $"Недопустимый путь RAID-массива '{arrayName}'. Ожидается /dev/md0 или /dev/md/name.";
                return false;
            }

            devicePath = trimmed;
            shortName = devName;
            error = null;
            return true;
        }

        if (trimmed.StartsWith("md/", StringComparison.Ordinal))
        {
            string sub = trimmed["md/".Length..];
            if (!RaidShortNameRegex().IsMatch(sub))
            {
                error = $"Недопустимое имя RAID-массива '{arrayName}'.";
                return false;
            }

            devicePath = $"/dev/md/{sub}";
            shortName = sub;
            error = null;
            return true;
        }

        if (!RaidShortNameRegex().IsMatch(trimmed))
        {
            error = $"Недопустимое имя RAID-массива '{arrayName}'. Допустимы латинские буквы, цифры, '-' и '_'.";
            return false;
        }

        if (trimmed.Length >= 3 && trimmed.StartsWith("md", StringComparison.Ordinal) && char.IsDigit(trimmed[2]))
        {
            devicePath = $"/dev/{trimmed}";
            shortName = trimmed;
        }
        else
        {
            devicePath = $"/dev/md/{trimmed}";
            shortName = trimmed;
        }

        error = null;
        return true;
    }

    public static bool ValidateRaidLevel(
        string? rawLevel,
        out string normalizedLevel,
        out int minMembers,
        out string? error)
    {
        normalizedLevel = string.Empty;
        minMembers = 0;

        if (string.IsNullOrWhiteSpace(rawLevel))
        {
            error = "Укажите уровень RAID (0, 1, 5, 6 или 10).";
            return false;
        }

        string lower = rawLevel.Trim().ToLowerInvariant();
        if (lower.StartsWith("raid", StringComparison.Ordinal))
        {
            lower = lower[4..];
        }

        switch (lower)
        {
            case "0":
                normalizedLevel = "0";
                minMembers = 2;
                break;
            case "1":
                normalizedLevel = "1";
                minMembers = 2;
                break;
            case "5":
                normalizedLevel = "5";
                minMembers = 3;
                break;
            case "6":
                normalizedLevel = "6";
                minMembers = 4;
                break;
            case "10":
                normalizedLevel = "10";
                minMembers = 2;
                break;
            default:
                error = $"Неподдерживаемый уровень RAID '{rawLevel}'. Поддерживаются: 0, 1, 5, 6, 10.";
                return false;
        }

        error = null;
        return true;
    }

    public static bool IsSystemProtectedMountPoint(string? mountPoint)
    {
        if (string.IsNullOrWhiteSpace(mountPoint))
        {
            return false;
        }

        string trimmed = mountPoint.Trim();
        if (trimmed.Equals("[SWAP]", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (trimmed.Length > 1)
        {
            trimmed = trimmed.TrimEnd('/');
        }

        foreach (string exact in ExactProtectedMountPoints)
        {
            if (trimmed.Equals(exact, StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach (string prefix in PrefixProtectedMountPoints)
        {
            if (trimmed.StartsWith(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static string BuildMountProtectionReason(string mountPoint)
    {
        if (mountPoint.Trim().Equals("[SWAP]", StringComparison.OrdinalIgnoreCase))
        {
            return "Используется как активный раздел подкачки ([SWAP]).";
        }

        return $"Содержит системную точку монтирования ({mountPoint}).";
    }

    public static string SanitizeSegmentForPath(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            if (char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')
            {
                sb.Append(c);
            }
            else if (c == ' ')
            {
                sb.Append('-');
            }
        }

        string cleaned = sb.ToString().Trim('.', '-', '_');
        return string.IsNullOrEmpty(cleaned) ? fallback : cleaned;
    }
}

internal static class DiskFilesystemCatalog
{
    private static readonly IReadOnlyList<DiskFilesystemDescriptor> AllDescriptors =
    [
        new(
            Filesystem: "ext4",
            DisplayName: "ext4",
            Description: "Основная журналируемая ФС Linux с онлайн-расширением",
            MkfsBinary: "mkfs.ext4",
            FallbackMkfsBinary: null,
            LabelBinaries: ["e2label", "tune2fs"],
            CheckBinaries: ["e2fsck", "fsck.ext4"],
            GrowBinary: "resize2fs",
            SupportsOnlineGrow: true,
            SupportsOfflineGrow: true,
            RequiresUnmountToLabel: false,
            MaxLabelLength: 16,
            LabelIsByteLength: true,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "ext3",
            DisplayName: "ext3",
            Description: "Журналируемая ФС Linux совместимости",
            MkfsBinary: "mkfs.ext3",
            FallbackMkfsBinary: null,
            LabelBinaries: ["e2label", "tune2fs"],
            CheckBinaries: ["e2fsck", "fsck.ext3"],
            GrowBinary: "resize2fs",
            SupportsOnlineGrow: true,
            SupportsOfflineGrow: true,
            RequiresUnmountToLabel: false,
            MaxLabelLength: 16,
            LabelIsByteLength: true,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "ext2",
            DisplayName: "ext2",
            Description: "Нежурналируемая ФС Linux (подходит для небольших boot/flash разделов)",
            MkfsBinary: "mkfs.ext2",
            FallbackMkfsBinary: null,
            LabelBinaries: ["e2label", "tune2fs"],
            CheckBinaries: ["e2fsck", "fsck.ext2"],
            GrowBinary: "resize2fs",
            SupportsOnlineGrow: true,
            SupportsOfflineGrow: true,
            RequiresUnmountToLabel: false,
            MaxLabelLength: 16,
            LabelIsByteLength: true,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "vfat",
            DisplayName: "FAT32 (vfat)",
            Description: "Универсальная ФС для USB-флешек, SD-карт и EFI-разделов (файлы до 4 ГБ)",
            MkfsBinary: "mkfs.vfat",
            FallbackMkfsBinary: "mkfs.fat",
            LabelBinaries: ["fatlabel", "dosfslabel"],
            CheckBinaries: ["fsck.vfat", "dosfsck"],
            GrowBinary: null,
            SupportsOnlineGrow: false,
            SupportsOfflineGrow: false,
            RequiresUnmountToLabel: true,
            MaxLabelLength: 11,
            LabelIsByteLength: false,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "exfat",
            DisplayName: "exFAT",
            Description: "Кроссплатформенная ФС для флешек и внешних дисков (файлы > 4 ГБ)",
            MkfsBinary: "mkfs.exfat",
            FallbackMkfsBinary: null,
            LabelBinaries: ["exfatlabel", "tune.exfat"],
            CheckBinaries: ["fsck.exfat"],
            GrowBinary: null,
            SupportsOnlineGrow: false,
            SupportsOfflineGrow: false,
            RequiresUnmountToLabel: true,
            MaxLabelLength: 15,
            LabelIsByteLength: false,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "ntfs",
            DisplayName: "NTFS",
            Description: "Файловая система Windows для совместимости с внешними дисками",
            MkfsBinary: "mkfs.ntfs",
            FallbackMkfsBinary: "mkntfs",
            LabelBinaries: ["ntfslabel"],
            CheckBinaries: ["ntfsfix"],
            GrowBinary: "ntfsresize",
            SupportsOnlineGrow: false,
            SupportsOfflineGrow: true,
            RequiresUnmountToLabel: true,
            MaxLabelLength: 32,
            LabelIsByteLength: false,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "btrfs",
            DisplayName: "Btrfs",
            Description: "Современная CoW ФС со снимками, сжатием и онлайн-расширением",
            MkfsBinary: "mkfs.btrfs",
            FallbackMkfsBinary: null,
            LabelBinaries: ["btrfs"],
            CheckBinaries: ["btrfs"],
            GrowBinary: "btrfs",
            SupportsOnlineGrow: true,
            SupportsOfflineGrow: false,
            RequiresUnmountToLabel: false,
            MaxLabelLength: 255,
            LabelIsByteLength: true,
            AllowSpacesInLabel: true),
        new(
            Filesystem: "xfs",
            DisplayName: "XFS",
            Description: "Высокопроизводительная ФС для больших томов (расширяется только онлайн)",
            MkfsBinary: "mkfs.xfs",
            FallbackMkfsBinary: null,
            LabelBinaries: ["xfs_admin"],
            CheckBinaries: ["xfs_repair"],
            GrowBinary: "xfs_growfs",
            SupportsOnlineGrow: true,
            SupportsOfflineGrow: false,
            RequiresUnmountToLabel: true,
            MaxLabelLength: 12,
            LabelIsByteLength: false,
            AllowSpacesInLabel: false),
        new(
            Filesystem: "f2fs",
            DisplayName: "F2FS",
            Description: "Файловая система, оптимизированная для флеш-памяти (eMMC/SD/SSD)",
            MkfsBinary: "mkfs.f2fs",
            FallbackMkfsBinary: null,
            LabelBinaries: [],
            CheckBinaries: ["fsck.f2fs"],
            GrowBinary: "resize.f2fs",
            SupportsOnlineGrow: false,
            SupportsOfflineGrow: true,
            RequiresUnmountToLabel: true,
            MaxLabelLength: 64,
            LabelIsByteLength: false,
            AllowSpacesInLabel: true)
    ];

    private static readonly Dictionary<string, DiskFilesystemDescriptor> ByName =
        AllDescriptors.ToDictionary(d => d.Filesystem, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<DiskFilesystemDescriptor> All => AllDescriptors;

    public static bool TryGet(string? filesystem, out DiskFilesystemDescriptor? descriptor)
    {
        if (string.IsNullOrWhiteSpace(filesystem))
        {
            descriptor = null;
            return false;
        }

        string norm = DiskPathValidator.NormalizeFilesystemName(filesystem);
        return ByName.TryGetValue(norm, out descriptor);
    }

    public static IReadOnlyList<string> GetAllProbeBinaries()
    {
        var tools = new HashSet<string>(StringComparer.Ordinal)
        {
            "parted",
            "sfdisk",
            "smartctl",
            "mdadm",
            "losetup",
            "fuser",
            "lsof",
            "udisksctl",
            "mount.cifs",
            "mount.nfs",
            "mount.nfs4"
        };

        foreach (DiskFilesystemDescriptor fs in AllDescriptors)
        {
            tools.Add(fs.MkfsBinary);
            if (!string.IsNullOrEmpty(fs.FallbackMkfsBinary))
            {
                tools.Add(fs.FallbackMkfsBinary);
            }

            foreach (string l in fs.LabelBinaries)
            {
                tools.Add(l);
            }

            foreach (string c in fs.CheckBinaries)
            {
                tools.Add(c);
            }

            if (!string.IsNullOrEmpty(fs.GrowBinary))
            {
                tools.Add(fs.GrowBinary);
            }
        }

        return tools.OrderBy(t => t, StringComparer.Ordinal).ToArray();
    }

    public static IReadOnlyList<DiskFilesystemSupportDto> BuildSupportList(
        IReadOnlyDictionary<string, string?> resolvedTools)
    {
        var list = new List<DiskFilesystemSupportDto>(AllDescriptors.Count);
        foreach (DiskFilesystemDescriptor fs in AllDescriptors)
        {
            bool canFormat = HasAny(resolvedTools, fs.MkfsBinary) ||
                             (!string.IsNullOrEmpty(fs.FallbackMkfsBinary) && HasAny(resolvedTools, fs.FallbackMkfsBinary));
            bool canLabel = fs.LabelBinaries.Any(b => HasAny(resolvedTools, b));
            bool canCheck = fs.CheckBinaries.Any(b => HasAny(resolvedTools, b));
            bool hasGrowTool = !string.IsNullOrEmpty(fs.GrowBinary) && HasAny(resolvedTools, fs.GrowBinary);

            list.Add(new DiskFilesystemSupportDto(
                Filesystem: fs.Filesystem,
                DisplayName: fs.DisplayName,
                Description: fs.Description,
                CanFormat: canFormat,
                CanLabel: canLabel,
                CanCheck: canCheck,
                CanGrowOnline: fs.SupportsOnlineGrow && hasGrowTool,
                CanGrowOffline: fs.SupportsOfflineGrow && hasGrowTool,
                MaxLabelLength: fs.MaxLabelLength));
        }

        return list;
    }

    public static IReadOnlyList<string> BuildFormatArguments(
        string canonicalFilesystem,
        string devicePath,
        string? label)
    {
        var args = new List<string>(5);
        switch (canonicalFilesystem)
        {
            case "ext4":
            case "ext3":
            case "ext2":
                args.Add("-F");
                if (!string.IsNullOrEmpty(label))
                {
                    args.Add("-L");
                    args.Add(label);
                }

                args.Add(devicePath);
                return args;

            case "vfat":
                args.Add("-F");
                args.Add("32");
                if (!string.IsNullOrEmpty(label))
                {
                    args.Add("-n");
                    args.Add(label);
                }

                args.Add(devicePath);
                return args;

            case "exfat":
                if (!string.IsNullOrEmpty(label))
                {
                    args.Add("-L");
                    args.Add(label);
                }

                args.Add(devicePath);
                return args;

            case "ntfs":
            case "btrfs":
                args.Add("-f");
                if (canonicalFilesystem == "ntfs")
                {
                    args.Add("-F");
                }

                if (!string.IsNullOrEmpty(label))
                {
                    args.Add("-L");
                    args.Add(label);
                }

                args.Add(devicePath);
                return args;

            case "xfs":
                args.Add("-f");
                if (!string.IsNullOrEmpty(label))
                {
                    args.Add("-L");
                    args.Add(label);
                }

                args.Add(devicePath);
                return args;

            case "f2fs":
                args.Add("-f");
                if (!string.IsNullOrEmpty(label))
                {
                    args.Add("-l");
                    args.Add(label);
                }

                args.Add(devicePath);
                return args;

            default:
                throw new ArgumentException($"Unsupported filesystem: {canonicalFilesystem}", nameof(canonicalFilesystem));
        }
    }

    private static bool HasAny(IReadOnlyDictionary<string, string?> resolvedTools, string tool) =>
        resolvedTools.TryGetValue(tool, out string? path) && !string.IsNullOrEmpty(path);
}

internal static class DiskSystemTools
{
    private static readonly string[] StandardBinaryDirs =
    [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/bin"
    ];

    private static readonly IReadOnlyDictionary<string, string> FullPathEnv =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["PATH"] = DiskPathValidator.FullSystemPath
        };

    public static bool CanAttemptSudoForRead(UserExecutionSession session)
    {
        if (session.Mode == ExecutionContextMode.UserSession)
        {
            return session.Capabilities is null || session.Capabilities.IsRoot || session.Capabilities.CanSudo;
        }

        if (OperatingSystem.IsLinux())
        {
            return string.Equals(session.Username, "root", StringComparison.Ordinal) ||
                   (session.Capabilities?.CanSudoNoPassword ?? false);
        }

        return session.Capabilities?.CanSudo ?? true;
    }

    public static bool CanAttemptSudoForMutation(UserExecutionSession session)
    {
        if (session.Mode == ExecutionContextMode.UserSession)
        {
            return session.Capabilities is null || session.Capabilities.IsRoot || session.Capabilities.CanSudo;
        }

        return true;
    }

    public static string ResolveLocalBinaryOrFallback(string toolName)
    {
        string? existing = FindExistingLinuxBinary(toolName);
        return existing ?? toolName;
    }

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

        if (whichRes.FailureKind == CommandFailureKind.CommandNotFound)
        {
            return result;
        }

        if (!string.IsNullOrWhiteSpace(whichRes.StdOut))
        {
            foreach (string raw in whichRes.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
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
        }

        return result;
    }
}
