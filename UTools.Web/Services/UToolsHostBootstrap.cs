using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using UTools.Modules.SystemSettings;
using UTools.Modules.SystemSettings.Internal;

namespace UTools.Web.Services;

public sealed record UToolsStartupConfig(
    string BindAddress,
    int Port,
    bool UseHttps,
    UToolsOperatingMode Mode,
    string Url,
    TimeSpan OneShotIdleTimeout);

/// <summary>
/// Resolves startup endpoint/mode settings from environment variables and /etc/default/utools,
/// and provisions a persistent self-signed ECDSA TLS certificate when HTTPS is enabled.
/// </summary>
public static class UToolsHostBootstrap
{
    private const string CertificateFileName = "utools-selfsigned.pfx";
    private const int LinuxPrSetThpDisable = 41;

    [DllImport("libc", EntryPoint = "prctl", SetLastError = true)]
    private static extern int LinuxPrctl(int option, ulong arg2, ulong arg3, ulong arg4, ulong arg5);

    /// <summary>
    /// Best-effort per-process disable of Transparent Huge Pages on Linux to prevent 2 MiB rounding inflation.
    /// </summary>
    public static void TryDisableTransparentHugePages()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        try
        {
            _ = LinuxPrctl(LinuxPrSetThpDisable, 1, 0, 0, 0);
        }
        catch
        {
            // Ignore if libc/prctl is unavailable or blocked by seccomp.
        }
    }

    public static UToolsStartupConfig ResolveStartupConfig(string[] args)
    {
        string configPath = Environment.GetEnvironmentVariable("UTOOLS_CONFIG_PATH") ?? "/etc/default/utools";
        string? fileContent = TryReadFile(configPath);
        ParsedUToolsConfig cfg = SystemSettingsConfigCodec.ParseUToolsDefaultConfig(fileContent);

        string bindAddress = cfg.BindAddress;
        int port = cfg.Port;
        bool useHttps = cfg.UseHttps;
        UToolsOperatingMode mode = cfg.Mode;

        string? envUrls = Environment.GetEnvironmentVariable("ASPNETCORE_URLS");
        if (!string.IsNullOrWhiteSpace(envUrls))
        {
            string first = envUrls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)[0];
            if (Uri.TryCreate(first, UriKind.Absolute, out Uri? uri))
            {
                useHttps = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
                if (!string.IsNullOrWhiteSpace(uri.Host))
                {
                    bindAddress = uri.Host.Trim('[', ']');
                }
                if (uri.Port > 0)
                {
                    port = uri.Port;
                }
            }
        }

        string? envBind = Environment.GetEnvironmentVariable("UTOOLS_BIND_ADDRESS");
        if (!string.IsNullOrWhiteSpace(envBind))
        {
            bindAddress = envBind.Trim().Trim('[', ']');
        }

        string? envPort = Environment.GetEnvironmentVariable("UTOOLS_PORT");
        if (int.TryParse(envPort, out int parsedPort) && parsedPort is >= 1 and <= 65535)
        {
            port = parsedPort;
        }

        string? envHttps = Environment.GetEnvironmentVariable("UTOOLS_HTTPS");
        if (!string.IsNullOrWhiteSpace(envHttps))
        {
            useHttps = envHttps.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                       envHttps.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
                       envHttps == "1";
        }

        string? envMode = Environment.GetEnvironmentVariable("UTOOLS_MODE");
        if (!string.IsNullOrWhiteSpace(envMode))
        {
            mode = SystemSettingsConfigCodec.ParseUToolsMode(envMode);
        }

        string? cliUrl = ExtractCliUrl(args);
        if (!string.IsNullOrWhiteSpace(cliUrl) && Uri.TryCreate(cliUrl, UriKind.Absolute, out Uri? cliUri))
        {
            useHttps = cliUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(cliUri.Host))
            {
                bindAddress = cliUri.Host.Trim('[', ']');
            }
            if (cliUri.Port > 0)
            {
                port = cliUri.Port;
            }
        }

        TimeSpan idleTimeout = TimeSpan.FromMinutes(10);
        string? envIdleSec = Environment.GetEnvironmentVariable("UTOOLS_ONESHOT_IDLE_SECONDS");
        if (int.TryParse(envIdleSec, out int idleSeconds) && idleSeconds is >= 2 and <= 86400)
        {
            idleTimeout = TimeSpan.FromSeconds(idleSeconds);
        }

        string url = SystemSettingsValidators.FormatUToolsUrl(bindAddress, port, useHttps);
        return new UToolsStartupConfig(bindAddress, port, useHttps, mode, url, idleTimeout);
    }

    public static X509Certificate2 LoadOrCreateSelfSignedCertificate(string bindAddress, ILogger? logger = null)
    {
        string tlsDir = ResolveWritableTlsDirectory();
        string pfxPath = Path.Combine(tlsDir, CertificateFileName);

        if (File.Exists(pfxPath))
        {
            try
            {
                X509Certificate2 existing = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, password: null);
                if (existing.HasPrivateKey && existing.NotAfter.ToUniversalTime() > DateTime.UtcNow.AddDays(7))
                {
                    logger?.LogInformation("Loaded existing UTools self-signed TLS certificate from {Path}", pfxPath);
                    return existing;
                }

                existing.Dispose();
            }
            catch (Exception ex)
            {
                logger?.LogWarning(ex, "Existing TLS certificate at {Path} could not be loaded; regenerating.", pfxPath);
            }
        }

        byte[] pfxBytes = GenerateSelfSignedPfx(bindAddress);
        WritePfxAtomic(pfxPath, pfxBytes);
        logger?.LogInformation("Generated new UTools self-signed TLS certificate at {Path}", pfxPath);

        return X509CertificateLoader.LoadPkcs12(pfxBytes, password: null);
    }

    private static byte[] GenerateSelfSignedPfx(string bindAddress)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = new X500DistinguishedName("CN=UTools");
        var req = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1")], // TLS Server Authentication
            critical: false));

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        string hostName = Environment.MachineName;
        if (!string.IsNullOrWhiteSpace(hostName) && !hostName.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            san.AddDnsName(hostName);
        }

        var addedIps = new HashSet<IPAddress>();
        void AddIp(IPAddress ip)
        {
            if (!ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any) && addedIps.Add(ip))
            {
                san.AddIpAddress(ip);
            }
        }

        AddIp(IPAddress.Loopback);
        AddIp(IPAddress.IPv6Loopback);

        if (IPAddress.TryParse(bindAddress, out IPAddress? parsedBind))
        {
            AddIp(parsedBind);
        }

        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation addr in ni.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    {
                        AddIp(addr.Address);
                    }
                }
            }
        }
        catch
        {
            // Keep localhost and loopback SANs if interface enumeration is restricted.
        }

        req.CertificateExtensions.Add(san.Build());

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 cert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        return cert.Export(X509ContentType.Pfx);
    }

    private static string ResolveWritableTlsDirectory()
    {
        var candidates = new List<string>();
        string? envDir = Environment.GetEnvironmentVariable("UTOOLS_TLS_DIR");
        if (!string.IsNullOrWhiteSpace(envDir))
        {
            candidates.Add(envDir.Trim());
        }

        candidates.Add("/var/lib/utools/tls");

        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            candidates.Add(Path.Combine(home, ".local", "share", "utools", "tls"));
        }

        string safeUser = string.Concat(Environment.UserName.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
        candidates.Add(Path.Combine(Path.GetTempPath(), $"utools-tls-{(string.IsNullOrEmpty(safeUser) ? "user" : safeUser)}"));

        foreach (string dir in candidates)
        {
            try
            {
                Directory.CreateDirectory(dir);
                if (OperatingSystem.IsLinux())
                {
                    try
                    {
                        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    }
                    catch
                    {
                    }
                }

                string probe = Path.Combine(dir, $".probe-{Guid.NewGuid():N}");
                File.WriteAllBytes(probe, []);
                File.Delete(probe);
                return dir;
            }
            catch
            {
                // Try next fallback candidate.
            }
        }

        throw new IOException(UiLang.T("Could not find a writable directory for the UTools self-signed TLS certificate.", "Не удалось найти доступный для записи каталог для самоподписанного TLS-сертификата UTools."));
    }

    private static void WritePfxAtomic(string targetPath, byte[] pfxBytes)
    {
        string tempPath = targetPath + $".tmp-{Guid.NewGuid():N}";
        File.WriteAllBytes(tempPath, pfxBytes);
        if (OperatingSystem.IsLinux())
        {
            try
            {
                File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch
            {
            }
        }

        File.Move(tempPath, targetPath, overwrite: true);
    }

    private static string? ExtractCliUrl(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (a.StartsWith("--urls=", StringComparison.OrdinalIgnoreCase))
            {
                return a["--urls=".Length..].Trim().Split(';', StringSplitOptions.RemoveEmptyEntries)[0];
            }

            if (a.Equals("--urls", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1].Trim().Split(';', StringSplitOptions.RemoveEmptyEntries)[0];
            }
        }

        return null;
    }

    private static string? TryReadFile(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch
        {
            return null;
        }
    }
}
