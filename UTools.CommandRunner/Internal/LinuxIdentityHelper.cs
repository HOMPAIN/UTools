using System.Diagnostics;
using System.Runtime.InteropServices;

namespace UTools.CommandRunner.Internal;

internal static partial class LinuxIdentityHelper
{
    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEuidNative();

    public static uint? GetCurrentEuid()
    {
        return OperatingSystem.IsLinux() ? GetEuidNative() : null;
    }

    public static bool IsRunningAsRoot()
    {
        return OperatingSystem.IsLinux() && GetEuidNative() == 0;
    }

    public static string GetCurrentUsername()
    {
        if (!OperatingSystem.IsLinux())
        {
            return Environment.UserName;
        }

        string? envUser = Environment.UserName;
        if (!string.IsNullOrWhiteSpace(envUser))
        {
            return envUser;
        }

        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = ResolveSystemBinary("id", "/usr/bin/id", "/bin/id"),
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                }
            };
            process.StartInfo.ArgumentList.Add("-un");
            if (process.Start())
            {
                string output = process.StandardOutput.ReadToEnd().Trim();
                process.WaitForExit(2000);
                if (!string.IsNullOrWhiteSpace(output))
                {
                    return output;
                }
            }
        }
        catch
        {
            // Fall through to fallback value.
        }

        return IsRunningAsRoot() ? "root" : "unknown";
    }

    public static string ResolveSystemBinary(string fallbackName, params string[] candidatePaths)
    {
        if (OperatingSystem.IsLinux())
        {
            foreach (string path in candidatePaths)
            {
                if (File.Exists(path))
                {
                    return path;
                }
            }
        }

        return fallbackName;
    }
}
