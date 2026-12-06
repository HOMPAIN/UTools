using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

namespace UTools.Modules.Network.Internal;

internal sealed record DetectedBackendContext(
    NetworkBackendStatusInfo Status,
    IReadOnlyList<string> NetplanFiles,
    IReadOnlyDictionary<string, NetplanYamlDocument> NetplanDocuments,
    bool NetplanReadPermissionDenied);

internal static class NetworkBackendHelpers
{
    public static string IpExecutable =>
        NetworkSystemParsers.ResolveSystemBinary("ip", "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip");

    public static string EthtoolExecutable =>
        NetworkSystemParsers.ResolveSystemBinary("ethtool", "/usr/sbin/ethtool", "/sbin/ethtool", "/usr/bin/ethtool", "/bin/ethtool");

    public static string NmcliExecutable =>
        NetworkSystemParsers.ResolveSystemBinary("nmcli", "/usr/bin/nmcli", "/bin/nmcli");

    public static string NetplanExecutable =>
        NetworkSystemParsers.ResolveSystemBinary("netplan", "/usr/sbin/netplan", "/sbin/netplan", "/usr/bin/netplan", "/bin/netplan");

    public static string HostnamectlExecutable =>
        NetworkSystemParsers.ResolveSystemBinary("hostnamectl", "/usr/bin/hostnamectl", "/bin/hostnamectl");

    public static string ResolvectlExecutable =>
        NetworkSystemParsers.ResolveSystemBinary("resolvectl", "/usr/bin/resolvectl", "/bin/resolvectl");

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

        return false;
    }

    public static bool CanAttemptSudoForMutation(UserExecutionSession session)
    {
        if (session.Mode == ExecutionContextMode.UserSession)
        {
            return session.Capabilities is null || session.Capabilities.IsRoot || session.Capabilities.CanSudo;
        }

        return true;
    }

    public static Task<CommandResult> RunReadCommandAsync(
        ILinuxCommandRunner commandRunner,
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        return commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    public static Task<CommandResult> RunPrivilegedCommandAsync(
        ILinuxCommandRunner commandRunner,
        string executable,
        IReadOnlyList<string> arguments,
        UserExecutionSession session,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        return commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = arguments,
                PrivilegeMode = CommandPrivilegeMode.RequireSudo,
                ForceEnglishLocale = true,
                Timeout = timeout ?? TimeSpan.FromSeconds(30)
            },
            session,
            ct);
    }

    public static async Task<(string? Content, bool PermissionDenied)> ReadTextFileWithOptionalSudoAsync(
        ILinuxFileAccessor fileAccessor,
        string path,
        UserExecutionSession session,
        CancellationToken ct)
    {
        try
        {
            string? content = await fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.CurrentProcess, ct).ConfigureAwait(false);
            return (content, false);
        }
        catch (UnauthorizedAccessException)
        {
            if (!CanAttemptSudoForRead(session))
            {
                return (null, true);
            }

            try
            {
                string? content = await fileAccessor.ReadTextFileAsync(path, session, CommandPrivilegeMode.RequireSudo, ct).ConfigureAwait(false);
                return (content, false);
            }
            catch (UnauthorizedAccessException)
            {
                return (null, true);
            }
            catch
            {
                return (null, false);
            }
        }
        catch
        {
            return (null, false);
        }
    }

    public static async Task<IReadOnlyList<string>> ListFilesInDirectoryAsync(
        ILinuxCommandRunner commandRunner,
        string directoryPath,
        string[] extensions,
        UserExecutionSession session,
        CancellationToken ct,
        bool allowSudoFallback = false)
    {
        CommandResult result = await RunReadCommandAsync(
            commandRunner,
            "ls",
            ["-1", "--", directoryPath],
            session,
            ct).ConfigureAwait(false);

        if (!result.IsSuccess &&
            result.FailureKind == CommandFailureKind.PermissionDenied &&
            allowSudoFallback &&
            CanAttemptSudoForRead(session))
        {
            result = await RunPrivilegedCommandAsync(
                commandRunner,
                "ls",
                ["-1", "--", directoryPath],
                session,
                ct).ConfigureAwait(false);
        }

        if (!result.IsSuccess || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return Array.Empty<string>();
        }

        var files = new List<string>();
        string prefix = directoryPath.TrimEnd('/') + "/";
        foreach (string rawLine in result.StdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string fileName = rawLine.Trim();
            if (fileName.Length == 0 || fileName.StartsWith('.'))
            {
                continue;
            }

            if (extensions.Length > 0 &&
                !extensions.Any(ext => fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            files.Add(prefix + fileName);
        }

        files.Sort(StringComparer.Ordinal);
        return files;
    }

    public static async Task<DetectedBackendContext> DetectBackendAsync(
        ILinuxCommandRunner commandRunner,
        ILinuxFileAccessor fileAccessor,
        UserExecutionSession session,
        CancellationToken ct)
    {
        Task<CommandResult> nmStatusTask = RunReadCommandAsync(
            commandRunner,
            NmcliExecutable,
            ["-t", "-f", "RUNNING", "general"],
            session,
            ct,
            TimeSpan.FromSeconds(5));

        Task<IReadOnlyList<string>> netplanFilesTask = ListFilesInDirectoryAsync(
            commandRunner,
            "/etc/netplan",
            [".yaml", ".yml"],
            session,
            ct);

        await Task.WhenAll(nmStatusTask, netplanFilesTask).ConfigureAwait(false);

        CommandResult nmRes = await nmStatusTask.ConfigureAwait(false);
        bool isNmRunning = nmRes.IsSuccess &&
                           nmRes.StdOut.Trim().Equals("running", StringComparison.OrdinalIgnoreCase);

        IReadOnlyList<string> netplanFiles = await netplanFilesTask.ConfigureAwait(false);
        bool hasNetplanBinary = NetworkSystemParsers.FindExistingLinuxBinary(
            "/usr/sbin/netplan", "/sbin/netplan", "/usr/bin/netplan", "/bin/netplan") is not null;

        if (!hasNetplanBinary && netplanFiles.Count > 0 && !OperatingSystem.IsLinux())
        {
            CommandResult whichRes = await RunReadCommandAsync(commandRunner, "which", ["netplan"], session, ct, TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            hasNetplanBinary = whichRes.IsSuccess;
        }

        bool hasNetplan = netplanFiles.Count > 0 && hasNetplanBinary;

        var netplanDocs = new Dictionary<string, NetplanYamlDocument>(StringComparer.Ordinal);
        bool netplanReadDenied = false;
        string? netplanRenderer = null;
        bool netplanHasInterfaces = false;

        if (netplanFiles.Count > 0)
        {
            foreach (string filePath in netplanFiles)
            {
                (string? content, bool denied) = await ReadTextFileWithOptionalSudoAsync(fileAccessor, filePath, session, ct).ConfigureAwait(false);
                if (denied)
                {
                    netplanReadDenied = true;
                    continue;
                }

                if (content is null)
                {
                    continue;
                }

                try
                {
                    NetplanYamlDocument doc = NetplanYamlDocument.Parse(content);
                    netplanDocs[filePath] = doc;
                    if (!string.IsNullOrWhiteSpace(doc.Renderer))
                    {
                        netplanRenderer = doc.Renderer;
                    }

                    if (doc.HasAnyInterfaceDefinitions())
                    {
                        netplanHasInterfaces = true;
                    }
                }
                catch
                {
                    // Skip malformed custom YAML without breaking backend detection.
                }
            }
        }

        NetworkBackendKind kind;
        string? note = null;

        if (isNmRunning)
        {
            if (!hasNetplan)
            {
                kind = NetworkBackendKind.NetworkManager;
            }
            else if (netplanReadDenied && netplanDocs.Count == 0)
            {
                // Cannot read 0600 Netplan files without sudo; check whether NM connections are netplan-generated.
                CommandResult connRes = await RunReadCommandAsync(
                    commandRunner,
                    NmcliExecutable,
                    ["-t", "-f", "UUID,NAME,TYPE,DEVICE,ACTIVE,FILENAME", "connection", "show"],
                    session,
                    ct,
                    TimeSpan.FromSeconds(8)).ConfigureAwait(false);

                IReadOnlyList<NmConnectionSummary> conns = NmcliParser.ParseConnectionList(connRes.StdOut);
                bool hasNetplanGeneratedNm = conns.Any(c =>
                    !string.IsNullOrWhiteSpace(c.Filename) &&
                    c.Filename.Contains("/run/NetworkManager/system-connections/netplan-", StringComparison.Ordinal));

                kind = hasNetplanGeneratedNm ? NetworkBackendKind.Netplan : NetworkBackendKind.NetworkManager;
                if (kind == NetworkBackendKind.Netplan)
                {
                    note = "Конфигурация управляется Netplan (файлы /etc/netplan/*.yaml требуют sudo для чтения).";
                }
            }
            else if (string.Equals(netplanRenderer, "NetworkManager", StringComparison.OrdinalIgnoreCase) && !netplanHasInterfaces)
            {
                // Armbian / Ubuntu Desktop default: stub netplan YAML delegates all interface profiles directly to NetworkManager.
                kind = NetworkBackendKind.NetworkManager;
            }
            else if (netplanHasInterfaces)
            {
                kind = NetworkBackendKind.Netplan;
            }
            else
            {
                kind = NetworkBackendKind.NetworkManager;
            }
        }
        else if (hasNetplan)
        {
            kind = NetworkBackendKind.Netplan;
            if (netplanReadDenied)
            {
                note = "Файлы /etc/netplan/*.yaml защищены правами 0600 — для полного чтения конфигурации требуются права sudo.";
            }
        }
        else
        {
            kind = NetworkBackendKind.ReadOnlyFallback;
            note = "Не обнаружен активный NetworkManager или Netplan; доступен только просмотр состояния ядра (read-only).";
        }

        var status = new NetworkBackendStatusInfo(
            Backend: kind,
            NetplanRenderer: netplanRenderer,
            IsNetworkManagerRunning: isNmRunning,
            HasNetplan: hasNetplan,
            NetplanConfigFiles: netplanFiles,
            CanPersistChanges: kind != NetworkBackendKind.ReadOnlyFallback,
            DiagnosticNote: note);

        return new DetectedBackendContext(status, netplanFiles, netplanDocs, netplanReadDenied);
    }
}
