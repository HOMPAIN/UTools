using System.Globalization;
using System.Runtime.InteropServices;
using UTools.Cli;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Auth;
using UTools.CommandRunner.Execution;
using UTools.CommandRunner.Files;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups;
using UTools.Modules.Common;
using UTools.Modules.Disks;
using UTools.Modules.Firewall;
using UTools.Modules.Logs;
using UTools.Modules.Network;
using UTools.Modules.Packages;
using UTools.Modules.Services;
using UTools.Modules.Shares;
using UTools.Modules.SystemInfo;
using UTools.Modules.SystemSettings;
using UTools.Modules.Users;

namespace UTools.Cli;

public static class UToolsCliHost
{
    public static Task<int> Main(string[] args) => RunAsync(args);

    public static async Task<int> RunAsync(string[] args)
    {
        ILinuxCommandRunner commandRunner = new LinuxCommandRunner();
ILinuxAuthService authService = new LinuxAuthService(commandRunner);
ILinuxFileAccessor fileAccessor = new LinuxFileAccessor(commandRunner);
IUserManagementService userService = new LinuxUserManagementService(commandRunner, fileAccessor);
IGroupManagementService groupService = new LinuxGroupManagementService(commandRunner, fileAccessor);
IPackageManagementService packageService = new LinuxPackageManagementService(commandRunner, fileAccessor);
using IPackageJobCoordinator packageJobCoordinator = new PackageJobCoordinator(commandRunner);
INetworkManagementService networkService = new LinuxNetworkManagementService(commandRunner, fileAccessor);
INetworkDiagnosticService networkDiagnosticService = new LinuxNetworkDiagnosticService(commandRunner);
using INetworkChangeCoordinator networkChangeCoordinator = new NetworkChangeCoordinator(commandRunner, fileAccessor);
IDiskManagementService diskService = new LinuxDiskManagementService(commandRunner, fileAccessor);
using IDiskJobCoordinator diskJobCoordinator = new DiskJobCoordinator(commandRunner);
IFirewallManagementService firewallService = new LinuxFirewallManagementService(commandRunner, fileAccessor);
using IFirewallChangeCoordinator firewallChangeCoordinator = new FirewallChangeCoordinator(commandRunner, fileAccessor);
IBackupManagementService backupService = new LinuxBackupManagementService(commandRunner, fileAccessor);
using IBackupJobCoordinator backupJobCoordinator = new BackupJobCoordinator(commandRunner, fileAccessor, backupService);
IShareManagementService shareService = new LinuxShareManagementService(commandRunner, fileAccessor, firewallService);
ISystemSettingsService systemService = new LinuxSystemSettingsService(commandRunner, fileAccessor);
ILogManagementService logService = new LinuxLogManagementService(commandRunner, fileAccessor);
ISystemInfoService systemInfoService = new LinuxSystemInfoService(commandRunner, fileAccessor);
IServiceManagementService serviceManagementService = new LinuxServiceManagementService(commandRunner, fileAccessor);

if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
{
    PrintUsage();
    return args.Length == 0 ? 1 : 0;
}

string subcommand = args[0];
string[] subArgs = args[1..];

try
{
    return subcommand switch
    {
        "ping" => await HandlePingAsync(subArgs, commandRunner).ConfigureAwait(false),
        "auth" => await HandleAuthAsync(subArgs, authService).ConfigureAwait(false),
        "exec" => await HandleExecAsync(subArgs, commandRunner, authService).ConfigureAwait(false),
        "file-stat" => await HandleFileStatAsync(subArgs, fileAccessor, authService).ConfigureAwait(false),
        "self-test-runner" => await HandleSelfTestAsync(subArgs, commandRunner, authService, fileAccessor).ConfigureAwait(false),
        "users" => await HandleUsersCommandAsync(subArgs, userService, authService).ConfigureAwait(false),
        "groups" => await HandleGroupsCommandAsync(subArgs, groupService, authService).ConfigureAwait(false),
        "self-test-users" => await HandleSelfTestUsersAsync(subArgs, commandRunner, authService, fileAccessor, userService, groupService).ConfigureAwait(false),
        "packages" => await HandlePackagesCommandAsync(subArgs, packageService, authService).ConfigureAwait(false),
        "self-test-packages" => await HandleSelfTestPackagesAsync(subArgs, authService, packageService, packageJobCoordinator).ConfigureAwait(false),
        "network" => await HandleNetworkCommandAsync(subArgs, networkService, networkDiagnosticService, authService).ConfigureAwait(false),
        "self-test-network" => await HandleSelfTestNetworkAsync(subArgs, authService, networkService, networkDiagnosticService, networkChangeCoordinator).ConfigureAwait(false),
        "disks" => await HandleDisksCommandAsync(subArgs, diskService, diskJobCoordinator, authService).ConfigureAwait(false),
        "self-test-disks" => await HandleSelfTestDisksAsync(subArgs, commandRunner, authService, diskService, diskJobCoordinator).ConfigureAwait(false),
        "firewall" => await FirewallCliCommands.HandleFirewallAsync(subArgs, firewallService, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-firewall" => await FirewallCliCommands.HandleSelfTestFirewallAsync(subArgs, commandRunner, fileAccessor, authService, firewallService, firewallChangeCoordinator, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        "backups" => await BackupsCliCommands.HandleBackupsAsync(subArgs, backupService, backupJobCoordinator, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-backups" => await BackupsCliCommands.HandleSelfTestBackupsAsync(subArgs, commandRunner, fileAccessor, authService, backupService, backupJobCoordinator, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        "shares" => await SharesCliCommands.HandleSharesAsync(subArgs, shareService, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-shares" => await SharesCliCommands.HandleSelfTestSharesAsync(subArgs, commandRunner, fileAccessor, authService, shareService, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        "system" => await SystemCliCommands.HandleSystemAsync(subArgs, systemService, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-system" => await SystemCliCommands.HandleSelfTestSystemAsync(subArgs, commandRunner, fileAccessor, authService, systemService, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        "logs" => await LogsCliCommands.HandleLogsAsync(subArgs, logService, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-logs" => await LogsCliCommands.HandleSelfTestLogsAsync(subArgs, commandRunner, fileAccessor, authService, logService, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        "about" => await AboutCliCommands.HandleAboutAsync(subArgs, systemInfoService, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-about" => await AboutCliCommands.HandleSelfTestAboutAsync(subArgs, authService, systemInfoService, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        "services" => await ServicesCliCommands.HandleServicesAsync(subArgs, serviceManagementService, authService, ResolveOptionalUserSessionAsync, WriteUsageError, WriteModuleFailure, PrintUsage).ConfigureAwait(false),
        "self-test-services" => await ServicesCliCommands.HandleSelfTestServicesAsync(subArgs, commandRunner, fileAccessor, authService, serviceManagementService, ResolveOptionalUserSessionAsync, WriteUsageError).ConfigureAwait(false),
        _ => WriteUsageError($"Unknown command '{subcommand}'.", subArgs.Contains("--json"))
    };
}
catch (Exception ex)
{
    bool json = subArgs.Contains("--json");
    if (json)
    {
        CliJson.Write(new CliErrorOutput(ex.Message));
    }

    Console.Error.WriteLine($"Error: {ex.Message}");
    return 1;
}
    }

static async Task<int> HandlePingAsync(string[] subArgs, ILinuxCommandRunner runner)
{
    bool json = false;
    foreach (string arg in subArgs)
    {
        if (arg == "--json")
        {
            json = true;
        }
        else if (arg is "-h" or "--help")
        {
            PrintUsage();
            return 0;
        }
        else
        {
            return WriteUsageError($"Unknown option '{arg}' for ping.", json);
        }
    }

    using var session = UserExecutionSession.CurrentProcess();
    int? uid = null;
    bool isRoot = false;

    if (OperatingSystem.IsLinux())
    {
        CommandResult uidRes = await runner.ExecuteAsync(
            new CommandRequest
            {
                Executable = "id",
                Arguments = ["-u"],
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                Timeout = TimeSpan.FromSeconds(5)
            },
            session).ConfigureAwait(false);

        if (uidRes.IsSuccess && int.TryParse(uidRes.StdOut.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedUid))
        {
            uid = parsedUid;
            isRoot = parsedUid == 0;
        }
    }

    var output = new PingOutput(
        Ok: true,
        Os: RuntimeInformation.OSDescription,
        Architecture: RuntimeInformation.ProcessArchitecture.ToString(),
        IsLinux: OperatingSystem.IsLinux(),
        Username: session.Username,
        IsRoot: isRoot,
        Uid: uid);

    if (json)
    {
        CliJson.Write(output);
    }
    else
    {
        Console.WriteLine($"OK | OS={output.Os} | Arch={output.Architecture} | IsLinux={output.IsLinux} | User={output.Username} | Uid={output.Uid?.ToString(CultureInfo.InvariantCulture) ?? "N/A"} | IsRoot={output.IsRoot}");
    }

    return 0;
}

static async Task<int> HandleAuthAsync(string[] subArgs, ILinuxAuthService authService)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        string arg = subArgs[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--user":
                if (!TryReadOptionValue(subArgs, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(subArgs, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{arg}' for auth.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(user))
    {
        return WriteUsageError("--user <name> is required for auth.", json);
    }

    if ((passEnv is null && !passStdin) || (passEnv is not null && passStdin))
    {
        return WriteUsageError("Specify exactly one of --pass-env <VAR> or --pass-stdin.", json);
    }

    char[]? passwordChars = TryReadPasswordChars(passEnv, passStdin, out string? readError);
    if (passwordChars is null)
    {
        return WriteUsageError(readError ?? "Failed to read password.", json);
    }

    AuthResult? authResult = null;
    try
    {
        authResult = await authService.AuthenticateAsync(user, passwordChars.AsMemory()).ConfigureAwait(false);
    }
    finally
    {
        Array.Clear(passwordChars);
        authResult?.Session?.Dispose();
    }

    var output = new AuthOutput(
        authResult.IsAuthenticated,
        authResult.FailureKind,
        authResult.ErrorMessage,
        authResult.Capabilities);

    if (json)
    {
        CliJson.Write(output);
    }
    else if (authResult.IsAuthenticated)
    {
        Console.WriteLine($"Authenticated '{user}' (Uid={authResult.Capabilities?.Uid}, Gid={authResult.Capabilities?.PrimaryGid}, CanSudo={authResult.Capabilities?.CanSudo}, NoPass={authResult.Capabilities?.CanSudoNoPassword}, WithPass={authResult.Capabilities?.CanSudoWithPassword}).");
    }
    else
    {
        Console.Error.WriteLine($"Authentication failed ({authResult.FailureKind}): {authResult.ErrorMessage}");
    }

    return authResult.IsAuthenticated ? 0 : 1;
}

static async Task<int> HandleExecAsync(
    string[] subArgs,
    ILinuxCommandRunner runner,
    ILinuxAuthService authService)
{
    string modeStr = "current";
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    int timeoutMs = 15000;
    bool json = false;
    string? executable = null;
    var cmdArgs = new List<string>();

    for (int i = 0; i < subArgs.Length; i++)
    {
        string arg = subArgs[i];
        if (arg == "--")
        {
            if (i + 1 < subArgs.Length)
            {
                executable = subArgs[i + 1];
                for (int j = i + 2; j < subArgs.Length; j++)
                {
                    cmdArgs.Add(subArgs[j]);
                }
            }
            break;
        }

        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--mode":
                if (!TryReadOptionValue(subArgs, ref i, out string? parsedMode))
                    return WriteUsageError("Missing value for --mode.", json);
                modeStr = parsedMode;
                break;
            case "--user":
                if (!TryReadOptionValue(subArgs, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(subArgs, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "--timeout-ms":
                if (!TryReadOptionValue(subArgs, ref i, out string? timeoutStr) ||
                    !int.TryParse(timeoutStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out timeoutMs) ||
                    timeoutMs <= 0)
                    return WriteUsageError("--timeout-ms must be a positive integer.", json);
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                if (arg.StartsWith('-'))
                {
                    return WriteUsageError($"Unknown option '{arg}' for exec.", json);
                }

                executable = arg;
                for (int j = i + 1; j < subArgs.Length; j++)
                {
                    cmdArgs.Add(subArgs[j]);
                }
                i = subArgs.Length;
                break;
        }
    }

    if (string.IsNullOrWhiteSpace(executable))
    {
        return WriteUsageError("Missing command to execute after '--'.", json);
    }

    if (!TryParsePrivilegeMode(modeStr, out CommandPrivilegeMode privilegeMode))
    {
        return WriteUsageError($"Invalid --mode '{modeStr}'. Expected: current, user, or sudo.", json);
    }

    (UserExecutionSession? session, string? sessionErr, CommandFailureKind authFailure) =
        await ResolveSessionAsync(privilegeMode, user, passEnv, passStdin, authService).ConfigureAwait(false);

    if (session is null)
    {
        if (json)
        {
            CliJson.Write(new ExecOutput(false, -1, authFailure, 0, string.Empty, sessionErr ?? "Failed to establish session."));
        }

        Console.Error.WriteLine(sessionErr ?? "Failed to establish session.");
        return 1;
    }

    using (session)
    {
        CommandResult res = await runner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = cmdArgs,
                PrivilegeMode = privilegeMode,
                Timeout = TimeSpan.FromMilliseconds(timeoutMs)
            },
            session).ConfigureAwait(false);

        if (json)
        {
            CliJson.Write(new ExecOutput(
                res.IsSuccess,
                res.ExitCode,
                res.FailureKind,
                Math.Round(res.Duration.TotalMilliseconds, 2),
                res.StdOut,
                res.StdErr));
        }
        else
        {
            if (!string.IsNullOrEmpty(res.StdOut))
            {
                Console.Write(res.StdOut);
            }

            if (!string.IsNullOrEmpty(res.StdErr))
            {
                Console.Error.Write(res.StdErr);
                if (!res.StdErr.EndsWith('\n'))
                {
                    Console.Error.WriteLine();
                }
            }

            if (!res.IsSuccess && string.IsNullOrWhiteSpace(res.StdErr))
            {
                Console.Error.WriteLine($"Command failed with {res.FailureKind} (ExitCode={res.ExitCode}).");
            }
        }

        return res.IsSuccess ? 0 : (res.ExitCode > 0 ? res.ExitCode : 1);
    }
}

static async Task<int> HandleFileStatAsync(
    string[] subArgs,
    ILinuxFileAccessor fileAccessor,
    ILinuxAuthService authService)
{
    string? path = null;
    string modeStr = "current";
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        string arg = subArgs[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--path":
                if (!TryReadOptionValue(subArgs, ref i, out path))
                    return WriteUsageError("Missing value for --path.", json);
                break;
            case "--mode":
                if (!TryReadOptionValue(subArgs, ref i, out string? parsedMode))
                    return WriteUsageError("Missing value for --mode.", json);
                modeStr = parsedMode;
                break;
            case "--user":
                if (!TryReadOptionValue(subArgs, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(subArgs, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{arg}' for file-stat.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(path))
    {
        return WriteUsageError("--path <p> is required for file-stat.", json);
    }

    if (!TryParsePrivilegeMode(modeStr, out CommandPrivilegeMode privilegeMode))
    {
        return WriteUsageError($"Invalid --mode '{modeStr}'. Expected: current, user, or sudo.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveSessionAsync(privilegeMode, user, passEnv, passStdin, authService).ConfigureAwait(false);

    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        LinuxPathMetadata meta = await fileAccessor.GetPathMetadataAsync(path, session, privilegeMode).ConfigureAwait(false);
        var output = new FileStatOutput(
            path,
            meta.Exists,
            meta.Kind,
            meta.OctalPermissions,
            meta.OwnerUid,
            meta.OwnerGid,
            meta.SizeBytes);

        if (json)
        {
            CliJson.Write(output);
        }
        else if (!meta.Exists)
        {
            Console.WriteLine($"Path '{path}' does not exist (Kind={meta.Kind}).");
        }
        else
        {
            Console.WriteLine($"Path={path} | Kind={meta.Kind} | Perms={meta.OctalPermissions} | Owner={meta.OwnerUid}:{meta.OwnerGid} | Size={meta.SizeBytes}");
        }

        return 0;
    }
}

static async Task<int> HandleSelfTestAsync(
    string[] subArgs,
    ILinuxCommandRunner runner,
    ILinuxAuthService authService,
    ILinuxFileAccessor fileAccessor)
{
    string? regularUser = null;
    string? regularPassEnv = null;
    string? sudoUser = null;
    string? sudoPassEnv = null;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        string arg = subArgs[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--regular-user":
                if (!TryReadOptionValue(subArgs, ref i, out regularUser))
                    return WriteUsageError("Missing value for --regular-user.", json);
                break;
            case "--regular-pass-env":
                if (!TryReadOptionValue(subArgs, ref i, out regularPassEnv))
                    return WriteUsageError("Missing value for --regular-pass-env.", json);
                break;
            case "--sudo-user":
                if (!TryReadOptionValue(subArgs, ref i, out sudoUser))
                    return WriteUsageError("Missing value for --sudo-user.", json);
                break;
            case "--sudo-pass-env":
                if (!TryReadOptionValue(subArgs, ref i, out sudoPassEnv))
                    return WriteUsageError("Missing value for --sudo-pass-env.", json);
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{arg}' for self-test-runner.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(regularUser) ||
        string.IsNullOrWhiteSpace(regularPassEnv) ||
        string.IsNullOrWhiteSpace(sudoUser) ||
        string.IsNullOrWhiteSpace(sudoPassEnv))
    {
        return WriteUsageError("--regular-user, --regular-pass-env, --sudo-user, and --sudo-pass-env are all required.", json);
    }

    char[]? regPassChars = TryReadPasswordChars(regularPassEnv, fromStdin: false, out string? regErr);
    if (regPassChars is null)
    {
        return WriteUsageError(regErr ?? $"Missing regular user password environment variable '{regularPassEnv}'.", json);
    }

    char[]? sudoPassChars = TryReadPasswordChars(sudoPassEnv, fromStdin: false, out string? sudoErr);
    if (sudoPassChars is null)
    {
        Array.Clear(regPassChars);
        return WriteUsageError(sudoErr ?? $"Missing sudo user password environment variable '{sudoPassEnv}'.", json);
    }

    try
    {
        var selfTest = new SelfTestRunner(runner, authService, fileAccessor);
        SelfTestOutput output = await selfTest.RunAsync(
            regularUser,
            regPassChars.AsMemory(),
            sudoUser,
            sudoPassChars.AsMemory()).ConfigureAwait(false);

        if (json)
        {
            CliJson.Write(output);
        }
        else
        {
            foreach (SelfTestCaseOutput c in output.Cases)
            {
                string status = c.Passed ? "PASS" : "FAIL";
                Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
            }

            Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
        }

        return output.AllPassed ? 0 : 1;
    }
    finally
    {
        Array.Clear(regPassChars);
        Array.Clear(sudoPassChars);
    }
}

static async Task<int> HandleUsersCommandAsync(
    string[] subArgs,
    IUserManagementService userService,
    ILinuxAuthService authService)
{
    bool json = subArgs.Contains("--json");
    if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
    {
        PrintUsage();
        return subArgs.Length == 0 ? 2 : 0;
    }

    string action = subArgs[0];
    string[] actionArgs = subArgs[1..];

    return action switch
    {
        "list" => await HandleUsersListAsync(actionArgs, userService, authService).ConfigureAwait(false),
        "get" => await HandleUsersGetAsync(actionArgs, userService, authService).ConfigureAwait(false),
        _ => WriteUsageError($"Unknown users subcommand '{action}'. Expected: list or get.", json)
    };
}

static async Task<int> HandleUsersListAsync(
    string[] args,
    IUserManagementService userService,
    ILinuxAuthService authService)
{
    UserFilterPreset preset = UserFilterPreset.Regular;
    string? search = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        string arg = args[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--preset":
                if (!TryReadOptionValue(args, ref i, out string? presetStr) ||
                    !TryParseUserPreset(presetStr, out preset))
                    return WriteUsageError("Invalid --preset value. Expected: regular|ssh|admins|system|locked|online|all.", json);
                break;
            case "--search":
                if (!TryReadOptionValue(args, ref i, out search))
                    return WriteUsageError("Missing value for --search.", json);
                break;
            case "--user":
                if (!TryReadOptionValue(args, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(args, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{arg}' for users list.", json);
        }
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<IReadOnlyList<UserSummaryDto>> res = await userService
            .GetUsersAsync(new UserFilterQuery(preset, search), session)
            .ConfigureAwait(false);

        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list users.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (UserSummaryDto u in res.Value)
            {
                Console.WriteLine($"{u.Username} (UID={u.Uid}) | Sudo={u.SudoMode} | Locked={u.IsAccountLocked} | PwdLocked={u.IsPasswordLocked} | Ssh={u.SshAccess.CanLoginViaSsh} (keys={u.SshAccess.AuthorizedKeysCount}) | Online={u.IsOnline} | Priv={u.HasPrivilegedDetails}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleUsersGetAsync(
    string[] args,
    IUserManagementService userService,
    ILinuxAuthService authService)
{
    string? targetUsername = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        string arg = args[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--user":
                if (!TryReadOptionValue(args, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(args, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                if (arg.StartsWith('-'))
                    return WriteUsageError($"Unknown option '{arg}' for users get.", json);
                if (targetUsername is not null)
                    return WriteUsageError($"Unexpected positional argument '{arg}'.", json);
                targetUsername = arg;
                break;
        }
    }

    if (string.IsNullOrWhiteSpace(targetUsername))
    {
        return WriteUsageError("Username is required for users get <username>.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<UserDetailsDto> res = await userService.GetUserDetailsAsync(targetUsername, session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? $"Failed to inspect user '{targetUsername}'.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            UserDetailsDto d = res.Value;
            Console.WriteLine($"User: {d.Profile.Username} (UID={d.Profile.Uid}, PrimaryGroup={d.Profile.PrimaryGroupName}, Display='{d.Profile.DisplayName}')");
            Console.WriteLine($"Home: {d.Profile.HomePath} (Exists={d.Profile.HomeHealth.Exists}, Perms={d.Profile.HomeHealth.OctalPermissions}, Healthy={d.Profile.HomeHealth.IsHealthy}) | Shell={d.Profile.Shell}");
            Console.WriteLine($"Auth: Password={d.AuthAndSsh.PasswordStatus}, AccountLocked={d.Profile.IsAccountLocked}, SshLogin={d.AuthAndSsh.EffectiveSshStatus.CanLogin} ({d.AuthAndSsh.EffectiveSshStatus.SummaryReason})");
            Console.WriteLine($"Sudo: {d.GroupsAndSudo.SudoMode} (CustomFile={d.GroupsAndSudo.HasCustomSudoersFile}) | Processes={d.ActivityAndMaintenance.ActiveProcesses.Count} | Sessions={d.ActivityAndMaintenance.ActiveSessions.Count} | Priv={d.HasPrivilegedDetails}");
        }

        return 0;
    }
}

static async Task<int> HandleGroupsCommandAsync(
    string[] subArgs,
    IGroupManagementService groupService,
    ILinuxAuthService authService)
{
    bool json = subArgs.Contains("--json");
    if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
    {
        PrintUsage();
        return subArgs.Length == 0 ? 2 : 0;
    }

    if (subArgs[0] != "list")
    {
        return WriteUsageError($"Unknown groups subcommand '{subArgs[0]}'. Expected: list.", json);
    }

    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    json = false;

    string[] args = subArgs[1..];
    for (int i = 0; i < args.Length; i++)
    {
        string arg = args[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--user":
                if (!TryReadOptionValue(args, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(args, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{arg}' for groups list.", json);
        }
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<IReadOnlyList<GroupDetailsDto>> res = await groupService.GetGroupsAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list groups.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (GroupDetailsDto g in res.Value)
            {
                Console.WriteLine($"{g.Name} (GID={g.Gid}, {g.Category}, System={g.IsSystemGroup}, CanDelete={g.CanDelete}) | Primary=[{string.Join(',', g.PrimaryUsers)}] | Secondary=[{string.Join(',', g.SecondaryMembers)}]");
            }
        }

        return 0;
    }
}

static async Task<int> HandleSelfTestUsersAsync(
    string[] subArgs,
    ILinuxCommandRunner runner,
    ILinuxAuthService authService,
    ILinuxFileAccessor fileAccessor,
    IUserManagementService userService,
    IGroupManagementService groupService)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        string arg = subArgs[i];
        switch (arg)
        {
            case "--json":
                json = true;
                break;
            case "--user":
                if (!TryReadOptionValue(subArgs, ref i, out user))
                    return WriteUsageError("Missing value for --user.", json);
                break;
            case "--pass-env":
                if (!TryReadOptionValue(subArgs, ref i, out passEnv))
                    return WriteUsageError("Missing value for --pass-env.", json);
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{arg}' for self-test-users.", json);
        }
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        var selfTest = new SelfTestUsersRunner(runner, authService, fileAccessor, userService, groupService);
        SelfTestOutput output = await selfTest.RunAsync(session).ConfigureAwait(false);

        if (json)
        {
            CliJson.Write(output);
        }
        else
        {
            foreach (SelfTestCaseOutput c in output.Cases)
            {
                string status = c.Passed ? "PASS" : "FAIL";
                Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
            }

            Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
        }

        return output.AllPassed ? 0 : 1;
    }
}

static async Task<int> HandleNetworkCommandAsync(
    string[] subArgs,
    INetworkManagementService networkService,
    INetworkDiagnosticService diagnosticService,
    ILinuxAuthService authService)
{
    bool json = subArgs.Contains("--json");
    if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
    {
        PrintUsage();
        return subArgs.Length == 0 ? 2 : 0;
    }

    string action = subArgs[0];
    string[] actionArgs = subArgs[1..];

    return action switch
    {
        "backend" => await HandleNetworkBackendAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "interfaces" => await HandleNetworkInterfacesAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "bridges" => await HandleNetworkBridgesAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "vlans" => await HandleNetworkVlansAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "bonds" => await HandleNetworkBondsAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "routes" => await HandleNetworkRoutesAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "neighbors" => await HandleNetworkNeighborsAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "hostname" => await HandleNetworkHostnameAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "hosts" => await HandleNetworkHostsAsync(actionArgs, networkService, authService).ConfigureAwait(false),
        "ping" => await HandleNetworkPingAsync(actionArgs, diagnosticService, authService).ConfigureAwait(false),
        "traceroute" => await HandleNetworkTracerouteAsync(actionArgs, diagnosticService, authService).ConfigureAwait(false),
        "dns" => await HandleNetworkDnsAsync(actionArgs, diagnosticService, authService).ConfigureAwait(false),
        "tcp" => await HandleNetworkTcpAsync(actionArgs, diagnosticService).ConfigureAwait(false),
        _ => WriteUsageError($"Unknown network subcommand '{action}'.", json)
    };
}

static async Task<(UserExecutionSession? Session, int? EarlyExit)> ParseSessionOnlyArgsAsync(
    string[] args,
    string subcommandName,
    ILinuxAuthService authService,
    Action<bool> setJson)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue)
            {
                setJson(json);
                return (null, earlyExit.Value);
            }
            continue;
        }

        setJson(json);
        return (null, WriteUsageError($"Unknown option '{args[i]}' for {subcommandName}.", json));
    }

    setJson(json);
    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return (null, WriteUsageError(sessionErr ?? "Failed to establish session.", json));
    }

    return (session, null);
}

static async Task<int> HandleNetworkBackendAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network backend", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<NetworkBackendStatusInfo> res = await networkService.GetBackendStatusAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to detect network backend.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            NetworkBackendStatusInfo s = res.Value;
            Console.WriteLine($"Backend={s.Backend} | Renderer={s.NetplanRenderer ?? "-"} | NM={s.IsNetworkManagerRunning} | Netplan={s.HasNetplan} ({s.NetplanConfigFiles.Count}) | CanPersist={s.CanPersistChanges}");
            if (!string.IsNullOrWhiteSpace(s.DiagnosticNote))
            {
                Console.WriteLine($"Note: {s.DiagnosticNote}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkInterfacesAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    string? ifaceName = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        if (args[i] == "--name")
        {
            if (!TryReadOptionValue(args, ref i, out ifaceName))
                return WriteUsageError("Missing value for --name.", json);
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for network interfaces.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        if (!string.IsNullOrWhiteSpace(ifaceName))
        {
            ModuleResult<NetworkInterfaceInfo> detRes = await networkService.GetInterfaceDetailsAsync(ifaceName, session).ConfigureAwait(false);
            if (!detRes.Succeeded || detRes.Value is null)
            {
                return WriteModuleFailure(detRes.ErrorCode, detRes.ErrorMessage ?? $"Failed to inspect interface '{ifaceName}'.", json);
            }

            if (json)
            {
                CliJson.Write(detRes.Value);
            }
            else
            {
                NetworkInterfaceInfo i = detRes.Value;
                string addrs = string.Join(", ", i.Addresses.Select(a => a.Cidr));
                Console.WriteLine($"{i.Name} ({i.Kind}) | State={i.State} | AdminUp={i.IsAdminUp} | Carrier={i.HasCarrier} | MTU={i.Mtu} | MAC={i.MacAddress ?? "-"} | Addrs=[{addrs}]");
            }

            return 0;
        }

        ModuleResult<IReadOnlyList<NetworkInterfaceInfo>> res = await networkService.GetInterfacesAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list interfaces.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (NetworkInterfaceInfo i in res.Value)
            {
                string addrs = string.Join(", ", i.Addresses.Select(a => a.Cidr));
                Console.WriteLine($"{i.Name} ({i.Kind}) | {i.State} | MTU={i.Mtu} | MAC={i.MacAddress ?? "-"} | Addrs=[{addrs}] | Default={i.IsDefaultRouteInterface}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkBridgesAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network bridges", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<IReadOnlyList<NetworkBridgeInfo>> res = await networkService.GetBridgesAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list bridges.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (NetworkBridgeInfo b in res.Value)
            {
                Console.WriteLine($"{b.Name} | {b.State} | STP={b.StpEnabled?.ToString() ?? "-"} | Members=[{string.Join(',', b.MemberInterfaces)}] | Addrs=[{string.Join(',', b.Addresses.Select(a => a.Cidr))}]");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkVlansAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network vlans", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<IReadOnlyList<NetworkVlanInfo>> res = await networkService.GetVlansAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list VLANs.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (NetworkVlanInfo v in res.Value)
            {
                Console.WriteLine($"{v.Name} | Parent={v.ParentInterface} | ID={v.VlanId} | {v.State} | Addrs=[{string.Join(',', v.Addresses.Select(a => a.Cidr))}]");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkBondsAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network bonds", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<IReadOnlyList<NetworkBondInfo>> res = await networkService.GetBondsAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list bonds.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (NetworkBondInfo b in res.Value)
            {
                Console.WriteLine($"{b.Name} | Mode={b.Mode} ({b.RawMode}) | {b.State} | Members=[{string.Join(',', b.MemberInterfaces)}] | Addrs=[{string.Join(',', b.Addresses.Select(a => a.Cidr))}]");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkRoutesAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network routes", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<IReadOnlyList<NetworkRouteInfo>> res = await networkService.GetRoutesAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list routes.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (NetworkRouteInfo r in res.Value)
            {
                Console.WriteLine($"{(r.IsIpv6 ? "IPv6" : "IPv4")} | {r.Destination} via {r.Gateway ?? "-"} dev {r.InterfaceName ?? "-"} | Metric={r.Metric?.ToString(CultureInfo.InvariantCulture) ?? "-"} | Persistent={r.IsPersistent}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkNeighborsAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network neighbors", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<IReadOnlyList<NetworkNeighborInfo>> res = await networkService.GetNeighborsAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list neighbors.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (NetworkNeighborInfo n in res.Value)
            {
                Console.WriteLine($"{n.IpAddress} dev {n.InterfaceName} lladdr {n.MacAddress ?? "-"} | {n.State}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkHostnameAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network hostname", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<NetworkHostnameDnsInfo> res = await networkService.GetHostnameAndDnsAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read hostname and DNS.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            NetworkHostnameDnsInfo h = res.Value;
            Console.WriteLine($"Static={h.StaticHostname} | Transient={h.TransientHostname ?? "-"} | Pretty={h.PrettyHostname ?? "-"} | DNS=[{string.Join(',', h.EffectiveDnsServers)}] | Search=[{string.Join(',', h.SearchDomains)}] | Source={h.DnsResolverSource}");
        }

        return 0;
    }
}

static async Task<int> HandleNetworkHostsAsync(
    string[] args,
    INetworkManagementService networkService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "network hosts", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<IReadOnlyList<HostEntryRecord>> res = await networkService.GetHostsEntriesAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read /etc/hosts.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (HostEntryRecord e in res.Value)
            {
                Console.WriteLine($"L{e.LineNumber} [{(e.IsEnabled ? "ON" : "OFF")}] {e.IpAddress} -> {string.Join(' ', e.Hostnames)}{(e.IsMandatoryLoopback ? " (mandatory)" : "")}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkPingAsync(
    string[] args,
    INetworkDiagnosticService diagnosticService,
    ILinuxAuthService authService)
{
    string? target = null;
    int count = 4;
    int timeoutSec = 2;
    int? packetSize = null;
    string? iface = null;
    bool? forceIpv6 = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--target":
                if (!TryReadOptionValue(args, ref i, out target))
                    return WriteUsageError("Missing value for --target.", json);
                break;
            case "--count":
                if (!TryReadOptionValue(args, ref i, out string? cStr) ||
                    !int.TryParse(cStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out count))
                    return WriteUsageError("--count must be an integer.", json);
                break;
            case "--timeout":
                if (!TryReadOptionValue(args, ref i, out string? tStr) ||
                    !int.TryParse(tStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out timeoutSec))
                    return WriteUsageError("--timeout must be an integer.", json);
                break;
            case "--size":
                if (!TryReadOptionValue(args, ref i, out string? sStr) ||
                    !int.TryParse(sStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedSize))
                    return WriteUsageError("--size must be an integer.", json);
                packetSize = parsedSize;
                break;
            case "--iface":
                if (!TryReadOptionValue(args, ref i, out iface))
                    return WriteUsageError("Missing value for --iface.", json);
                break;
            case "--ipv4":
                forceIpv6 = false;
                break;
            case "--ipv6":
                forceIpv6 = true;
                break;
            default:
                if (!args[i].StartsWith('-') && target is null)
                {
                    target = args[i];
                    break;
                }
                return WriteUsageError($"Unknown option '{args[i]}' for network ping.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(target))
    {
        return WriteUsageError("--target <host> is required for network ping.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        var chunks = new List<string>();
        var chunkLock = new object();

        ModuleResult<DiagnosticCommandSummary> res = await diagnosticService.PingAsync(
            new PingRequest(target, count, timeoutSec, packetSize, iface, forceIpv6),
            session,
            chunk =>
            {
                lock (chunkLock)
                {
                    chunks.Add(chunk.Text);
                }

                if (!json)
                {
                    Console.Write(chunk.Text);
                }
            }).ConfigureAwait(false);

        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Ping failed.", json);
        }

        if (json)
        {
            CliJson.Write(new { summary = res.Value, output = string.Concat(chunks) });
        }

        return res.Value.Succeeded ? 0 : 1;
    }
}

static async Task<int> HandleNetworkTracerouteAsync(
    string[] args,
    INetworkDiagnosticService diagnosticService,
    ILinuxAuthService authService)
{
    string? target = null;
    int maxHops = 30;
    int waitSec = 2;
    bool resolve = false;
    bool? forceIpv6 = null;
    bool preferTracepath = false;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--target":
                if (!TryReadOptionValue(args, ref i, out target))
                    return WriteUsageError("Missing value for --target.", json);
                break;
            case "--max-hops":
                if (!TryReadOptionValue(args, ref i, out string? hStr) ||
                    !int.TryParse(hStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out maxHops))
                    return WriteUsageError("--max-hops must be an integer.", json);
                break;
            case "--wait":
                if (!TryReadOptionValue(args, ref i, out string? wStr) ||
                    !int.TryParse(wStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out waitSec))
                    return WriteUsageError("--wait must be an integer.", json);
                break;
            case "--resolve":
                resolve = true;
                break;
            case "--ipv4":
                forceIpv6 = false;
                break;
            case "--ipv6":
                forceIpv6 = true;
                break;
            case "--tracepath":
                preferTracepath = true;
                break;
            default:
                if (!args[i].StartsWith('-') && target is null)
                {
                    target = args[i];
                    break;
                }
                return WriteUsageError($"Unknown option '{args[i]}' for network traceroute.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(target))
    {
        return WriteUsageError("--target <host> is required for network traceroute.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        var chunks = new List<string>();
        var chunkLock = new object();

        ModuleResult<DiagnosticCommandSummary> res = await diagnosticService.TracerouteAsync(
            new TracerouteRequest(target, maxHops, waitSec, resolve, forceIpv6, preferTracepath),
            session,
            chunk =>
            {
                lock (chunkLock)
                {
                    chunks.Add(chunk.Text);
                }

                if (!json)
                {
                    Console.Write(chunk.Text);
                }
            }).ConfigureAwait(false);

        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Traceroute failed.", json);
        }

        if (json)
        {
            CliJson.Write(new { summary = res.Value, output = string.Concat(chunks) });
        }

        return res.Value.Succeeded ? 0 : 1;
    }
}

static async Task<int> HandleNetworkDnsAsync(
    string[] args,
    INetworkDiagnosticService diagnosticService,
    ILinuxAuthService authService)
{
    string? query = null;
    string recordType = "A";
    string? server = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--query":
                if (!TryReadOptionValue(args, ref i, out query))
                    return WriteUsageError("Missing value for --query.", json);
                break;
            case "--type":
                if (!TryReadOptionValue(args, ref i, out recordType))
                    return WriteUsageError("Missing value for --type.", json);
                break;
            case "--server":
                if (!TryReadOptionValue(args, ref i, out server))
                    return WriteUsageError("Missing value for --server.", json);
                break;
            default:
                if (!args[i].StartsWith('-') && query is null)
                {
                    query = args[i];
                    break;
                }
                return WriteUsageError($"Unknown option '{args[i]}' for network dns.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(query))
    {
        return WriteUsageError("--query <name> is required for network dns.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        ModuleResult<DnsLookupResult> res = await diagnosticService
            .DnsLookupAsync(new DnsLookupRequest(query, recordType, server), session)
            .ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "DNS lookup failed.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            DnsLookupResult r = res.Value;
            Console.WriteLine($"Query={r.Query} ({r.RecordType}) | Tool={r.ToolUsed} | Server={r.DnsServerUsed ?? "system"} | Elapsed={r.ElapsedMs:F1}ms | Records={r.Records.Count}");
            foreach (DnsRecordEntry rec in r.Records)
            {
                Console.WriteLine($"  {rec.Name} {rec.TtlSeconds?.ToString(CultureInfo.InvariantCulture) ?? "-"} {rec.RecordType} {rec.Value}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleNetworkTcpAsync(
    string[] args,
    INetworkDiagnosticService diagnosticService)
{
    string? host = null;
    int? port = null;
    int timeoutMs = 3000;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--json":
                json = true;
                break;
            case "--host":
                if (!TryReadOptionValue(args, ref i, out host))
                    return WriteUsageError("Missing value for --host.", json);
                break;
            case "--port":
                if (!TryReadOptionValue(args, ref i, out string? pStr) ||
                    !int.TryParse(pStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPort))
                    return WriteUsageError("--port must be an integer.", json);
                port = parsedPort;
                break;
            case "--timeout-ms":
                if (!TryReadOptionValue(args, ref i, out string? tStr) ||
                    !int.TryParse(tStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out timeoutMs))
                    return WriteUsageError("--timeout-ms must be an integer.", json);
                break;
            case "-h":
            case "--help":
                PrintUsage();
                return 0;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for network tcp.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(host) || !port.HasValue)
    {
        return WriteUsageError("--host <host> and --port <N> are required for network tcp.", json);
    }

    ModuleResult<TcpCheckResult> res = await diagnosticService
        .CheckTcpPortAsync(new TcpCheckRequest(host, port.Value, timeoutMs))
        .ConfigureAwait(false);
    if (!res.Succeeded || res.Value is null)
    {
        return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "TCP check failed.", json);
    }

    if (json)
    {
        CliJson.Write(res.Value);
    }
    else
    {
        TcpCheckResult t = res.Value;
        Console.WriteLine($"{t.Host}:{t.Port} | Reachable={t.Reachable} | IP={t.ResolvedAddress ?? "-"} | Latency={t.LatencyMs:F2}ms{(string.IsNullOrWhiteSpace(t.ErrorMessage) ? "" : $" | Error={t.ErrorMessage}")}");
    }

    return res.Value.Reachable ? 0 : 1;
}

static async Task<int> HandleSelfTestNetworkAsync(
    string[] subArgs,
    ILinuxAuthService authService,
    INetworkManagementService networkService,
    INetworkDiagnosticService diagnosticService,
    INetworkChangeCoordinator changeCoordinator)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        if (TryConsumeSessionOption(subArgs, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{subArgs[i]}' for self-test-network.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        var selfTest = new SelfTestNetworkRunner(networkService, diagnosticService, changeCoordinator);
        SelfTestOutput output = await selfTest.RunAsync(session).ConfigureAwait(false);

        if (json)
        {
            CliJson.Write(output);
        }
        else
        {
            foreach (SelfTestCaseOutput c in output.Cases)
            {
                string status = c.Passed ? "PASS" : "FAIL";
                Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
            }

            Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
        }

        return output.AllPassed ? 0 : 1;
    }
}

static async Task<int> HandleDisksCommandAsync(
    string[] subArgs,
    IDiskManagementService diskService,
    IDiskJobCoordinator diskJobCoordinator,
    ILinuxAuthService authService)
{
    bool json = subArgs.Contains("--json");
    if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
    {
        PrintUsage();
        return subArgs.Length == 0 ? 2 : 0;
    }

    string action = subArgs[0];
    string[] actionArgs = subArgs[1..];

    return action switch
    {
        "capabilities" => await HandleDisksCapabilitiesAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "list" => await HandleDisksListAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "details" => await HandleDisksDetailsAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "mounts" => await HandleDisksMountsAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "raid" => await HandleDisksRaidAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "health" => await HandleDisksHealthAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "busy" => await HandleDisksBusyAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "mount-network" => await HandleDisksMountNetworkAsync(actionArgs, diskService, authService).ConfigureAwait(false),
        "check" => await HandleDisksCheckAsync(actionArgs, diskJobCoordinator, authService).ConfigureAwait(false),
        _ => WriteUsageError($"Unknown disks subcommand '{action}'.", json)
    };
}

static async Task<int> HandleDisksCapabilitiesAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "disks capabilities", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<DiskToolCapabilitiesDto> res = await diskService.GetCapabilitiesAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to probe disk tool capabilities.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            DiskToolCapabilitiesDto c = res.Value;
            Console.WriteLine($"Parted={c.HasParted} | Sfdisk={c.HasSfdisk} | Smartctl={c.HasSmartctl} | Mdadm={c.HasMdadm} | Losetup={c.HasLosetup} | Fuser={c.HasFuser} | Lsof={c.HasLsof} | Udisksctl={c.HasUdisksctl} | MountCifs={c.HasMountCifs} | MountNfs={c.HasMountNfs}");
            foreach (DiskFilesystemSupportDto fs in c.Filesystems)
            {
                Console.WriteLine($"  {fs.Filesystem} | Format={fs.CanFormat} | Label={fs.CanLabel} | Check={fs.CanCheck} | GrowOnline={fs.CanGrowOnline} | GrowOffline={fs.CanGrowOffline}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleDisksListAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    bool refresh = false;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        if (args[i] == "--refresh")
        {
            refresh = true;
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for disks list.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        ModuleResult<IReadOnlyList<DiskSummaryDto>> res = await diskService.GetDisksAsync(session, refresh).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list disks.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (DiskSummaryDto d in res.Value)
            {
                Console.WriteLine($"{d.DevicePath} | {d.DisplayName} | Bus={d.BusKind} | Media={d.MediaKind} | Size={d.SizeBytes} | Table={d.PartitionTable} | Health={d.HealthState} | Protected={d.IsSystemProtected} | Partitions={d.Partitions.Count}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleDisksDetailsAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    string? device = null;
    bool refresh = false;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--device":
                if (!TryReadOptionValue(args, ref i, out device))
                    return WriteUsageError("Missing value for --device.", json);
                break;
            case "--refresh":
                refresh = true;
                break;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for disks details.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(device))
    {
        return WriteUsageError("--device <path> is required for disks details.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        ModuleResult<DiskSummaryDto> res = await diskService.GetDiskDetailsAsync(device, session, refresh).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? $"Failed to inspect disk '{device}'.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            DiskSummaryDto d = res.Value;
            Console.WriteLine($"{d.DevicePath} | {d.DisplayName} | Bus={d.BusKind} | Media={d.MediaKind} | Size={d.SizeBytes} | Sector={d.LogicalSectorSize}/{d.PhysicalSectorSize} | Table={d.PartitionTable} | Health={d.HealthState} | Protected={d.IsSystemProtected}");
            foreach (DiskPartitionDto p in d.Partitions)
            {
                Console.WriteLine($"  Part: {p.DevicePath} | Fs={p.Filesystem ?? "-"} | Label={p.Label ?? "-"} | Size={p.SizeBytes} | Mount={p.PrimaryMountPoint ?? "-"} | Role={p.Role} | Protected={p.IsSystemProtected} | CanGrow={p.CanGrow}");
            }
            foreach (DiskLayoutSegmentDto s in d.Segments)
            {
                Console.WriteLine($"  Seg: {s.Kind} | Start={s.StartBytes} | Size={s.SizeBytes} | Width={s.DisplayWidthPercent:F1}% | Part={s.Partition?.DevicePath ?? "-"}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleDisksMountsAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "disks mounts", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<DiskMountsOverviewDto> res = await diskService.GetMountsOverviewAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read mounts overview.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (DiskMountEntryDto e in res.Value.Entries)
            {
                Console.WriteLine($"{e.SourceDevice} -> {e.MountPoint ?? "-"} | Fs={e.Filesystem ?? "-"} | Mounted={e.IsMounted} | Fstab={e.HasFstabEntry} | Net={e.IsNetworkMount}{(e.NetworkProtocol is { } np ? $"({np})" : "")} | Protected={e.IsSystemProtected}");
            }
            Console.WriteLine($"FstabRecords={res.Value.FstabRecords.Count}");
        }

        return 0;
    }
}

static async Task<int> HandleDisksRaidAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    bool json = false;
    (UserExecutionSession? session, int? earlyExit) = await ParseSessionOnlyArgsAsync(args, "disks raid", authService, j => json = j).ConfigureAwait(false);
    if (session is null) return earlyExit ?? 1;

    using (session)
    {
        ModuleResult<DiskRaidOverviewDto> res = await diskService.GetRaidOverviewAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read RAID overview.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            DiskRaidOverviewDto r = res.Value;
            Console.WriteLine($"MdadmInstalled={r.IsMdadmInstalled} | Arrays={r.Arrays.Count} | Candidates={r.CandidateDevices.Count}");
            foreach (RaidArrayDto a in r.Arrays)
            {
                Console.WriteLine($"  {a.DevicePath} | {a.Level} | State={a.State} | Disks={a.ActiveDisksCount}/{a.RaidDisksCount} | Degraded={a.DegradedCount} | Mount={a.MountPoint ?? "-"}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleDisksHealthAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    string? device = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        if (args[i] == "--device")
        {
            if (!TryReadOptionValue(args, ref i, out device))
                return WriteUsageError("Missing value for --device.", json);
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for disks health.", json);
    }

    if (string.IsNullOrWhiteSpace(device))
    {
        return WriteUsageError("--device <path> is required for disks health.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        ModuleResult<DiskHealthDetailsDto> res = await diskService.GetDiskHealthAsync(device, session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? $"Failed to inspect health for '{device}'.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            DiskHealthDetailsDto h = res.Value;
            string wearPart = h.WearRemainingPercent is { } w ? $" | Wear={w}%" : string.Empty;
            string tbwPart = h.TotalBytesWritten is { } tbw ? $" | TBW={tbw}" : string.Empty;
            Console.WriteLine($"{h.DevicePath} ({h.MediaKind}) | Overall={h.OverallHealth} | SmartSupported={h.SmartSupported} | SmartEnabled={h.SmartEnabled} | Temp={h.TemperatureCelsius?.ToString(CultureInfo.InvariantCulture) ?? "-"}C{wearPart}{tbwPart} | Attrs={h.Attributes.Count} | {h.SummaryText}");
        }

        return 0;
    }
}

static async Task<int> HandleDisksBusyAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    string? path = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        if (args[i] == "--path")
        {
            if (!TryReadOptionValue(args, ref i, out path))
                return WriteUsageError("Missing value for --path.", json);
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for disks busy.", json);
    }

    if (string.IsNullOrWhiteSpace(path))
    {
        return WriteUsageError("--path <mountOrDevice> is required for disks busy.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        ModuleResult<IReadOnlyList<DiskBusyProcessDto>> res = await diskService.GetBusyProcessesAsync(path, session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? $"Failed to inspect busy processes for '{path}'.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else if (res.Value.Count == 0)
        {
            Console.WriteLine($"No busy processes holding '{path}'.");
        }
        else
        {
            foreach (DiskBusyProcessDto p in res.Value)
            {
                Console.WriteLine($"PID={p.Pid} | User={p.User} | Access={p.AccessKind} | Process={p.ProcessName}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleDisksMountNetworkAsync(
    string[] args,
    IDiskManagementService diskService,
    ILinuxAuthService authService)
{
    string? protocolRaw = null;
    string? server = null;
    string? remotePath = null;
    string? mountPoint = null;
    string? username = null;
    string? passwordEnv = null;
    string? domain = null;
    bool guest = false;
    string? version = null;
    bool readOnly = false;
    bool allowRegularUserWrite = true;
    bool persist = false;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--protocol":
                if (!TryReadOptionValue(args, ref i, out protocolRaw))
                    return WriteUsageError("Missing value for --protocol.", json);
                break;
            case "--server":
                if (!TryReadOptionValue(args, ref i, out server))
                    return WriteUsageError("Missing value for --server.", json);
                break;
            case "--remote":
                if (!TryReadOptionValue(args, ref i, out remotePath))
                    return WriteUsageError("Missing value for --remote.", json);
                break;
            case "--mount-point":
                if (!TryReadOptionValue(args, ref i, out mountPoint))
                    return WriteUsageError("Missing value for --mount-point.", json);
                break;
            case "--username":
                if (!TryReadOptionValue(args, ref i, out username))
                    return WriteUsageError("Missing value for --username.", json);
                break;
            case "--password-env":
                if (!TryReadOptionValue(args, ref i, out passwordEnv))
                    return WriteUsageError("Missing value for --password-env.", json);
                break;
            case "--domain":
                if (!TryReadOptionValue(args, ref i, out domain))
                    return WriteUsageError("Missing value for --domain.", json);
                break;
            case "--guest":
                guest = true;
                break;
            case "--version":
                if (!TryReadOptionValue(args, ref i, out version))
                    return WriteUsageError("Missing value for --version.", json);
                break;
            case "--ro":
                readOnly = true;
                break;
            case "--no-user-write":
                allowRegularUserWrite = false;
                break;
            case "--persist":
                persist = true;
                break;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for disks mount-network.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(protocolRaw) ||
        string.IsNullOrWhiteSpace(server) ||
        string.IsNullOrWhiteSpace(remotePath) ||
        string.IsNullOrWhiteSpace(mountPoint))
    {
        return WriteUsageError("--protocol <smb|nfs>, --server <host>, --remote <path>, and --mount-point <path> are required.", json);
    }

    NetworkShareProtocol protocol;
    switch (protocolRaw.Trim().ToLowerInvariant())
    {
        case "smb":
        case "cifs":
            protocol = NetworkShareProtocol.Smb;
            break;
        case "nfs":
            protocol = NetworkShareProtocol.Nfs;
            break;
        default:
            return WriteUsageError($"Unsupported protocol '{protocolRaw}'. Expected 'smb' or 'nfs'.", json);
    }

    string? smbPassword = null;
    if (!string.IsNullOrWhiteSpace(passwordEnv))
    {
        smbPassword = Environment.GetEnvironmentVariable(passwordEnv);
        if (smbPassword is null)
        {
            return WriteUsageError($"Environment variable '{passwordEnv}' is not set.", json);
        }
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null) return WriteUsageError(sessionErr ?? "Failed to establish session.", json);

    using (session)
    {
        var req = new DiskNetworkMountRequest(
            Protocol: protocol,
            Server: server,
            RemotePath: remotePath,
            MountPoint: mountPoint,
            Username: username,
            Password: smbPassword,
            Domain: domain,
            Guest: guest,
            ProtocolVersion: version,
            ReadOnly: readOnly,
            AllowRegularUserWrite: allowRegularUserWrite,
            PersistInFstab: persist);

        ModuleResult res = await diskService.MountNetworkShareAsync(req, session).ConfigureAwait(false);
        if (!res.Succeeded)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to mount network share.", json);
        }

        if (json)
        {
            CliJson.Write(new { ok = true, protocol = protocol.ToString(), server, remotePath, mountPoint, persist });
        }
        else
        {
            Console.WriteLine($"Mounted {protocol} share '{server}' ({remotePath}) -> {mountPoint}{(persist ? " [persisted in /etc/fstab]" : "")}.");
        }

        return 0;
    }
}

static async Task<int> HandleDisksCheckAsync(
    string[] args,
    IDiskJobCoordinator diskJobCoordinator,
    ILinuxAuthService authService)
{
    bool json = args.Contains("--json");
    string? device = null;
    string? fs = null;
    bool repair = false;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;

    for (int i = 0; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--json":
                break;
            case "--device" when i + 1 < args.Length:
                device = args[++i];
                break;
            case "--fs" when i + 1 < args.Length:
                fs = args[++i];
                break;
            case "--repair":
                repair = true;
                break;
            case "--user" when i + 1 < args.Length:
                user = args[++i];
                break;
            case "--pass-env" when i + 1 < args.Length:
                passEnv = args[++i];
                break;
            case "--pass-stdin":
                passStdin = true;
                break;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for disks check.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(device))
    {
        return WriteUsageError("--device <path> is required for disks check.", json);
    }

    (UserExecutionSession? session, string? sessionErr, CommandFailureKind _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        var completedTcs = new TaskCompletionSource<DiskJobSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sync = new object();
        Guid? jobId = null;

        void OnJobChanged(DiskJobSnapshot snapshot)
        {
            lock (sync)
            {
                if (jobId.HasValue &&
                    snapshot.JobId == jobId.Value &&
                    snapshot.State is DiskJobState.Succeeded or DiskJobState.Failed or DiskJobState.Cancelled)
                {
                    completedTcs.TrySetResult(snapshot);
                }
            }
        }

        diskJobCoordinator.JobChanged += OnJobChanged;
        try
        {
            var req = new DiskJobRequest(
                Kind: DiskJobKind.CheckFilesystem,
                DevicePath: device,
                Filesystem: fs,
                RepairErrors: repair);

            ModuleResult<DiskJobSnapshot> startRes = await diskJobCoordinator
                .StartJobAsync(req, session)
                .ConfigureAwait(false);

            if (!startRes.Succeeded || startRes.Value is null)
            {
                return WriteModuleFailure(startRes.ErrorCode, startRes.ErrorMessage ?? "Failed to start filesystem check.", json);
            }

            lock (sync)
            {
                jobId = startRes.Value.JobId;
                DiskJobSnapshot? latest = diskJobCoordinator.RecentJobs.FirstOrDefault(j => j.JobId == jobId.Value) ?? diskJobCoordinator.CurrentJob;
                if (latest is not null &&
                    latest.JobId == jobId.Value &&
                    latest.State is DiskJobState.Succeeded or DiskJobState.Failed or DiskJobState.Cancelled)
                {
                    completedTcs.TrySetResult(latest);
                }
            }

            using var waitCts = new CancellationTokenSource(TimeSpan.FromMinutes(10));
            DiskJobSnapshot finalSnap = await completedTcs.Task.WaitAsync(waitCts.Token).ConfigureAwait(false);

            if (json)
            {
                CliJson.Write(finalSnap);
            }
            else
            {
                Console.WriteLine($"State={finalSnap.State} | Device={finalSnap.TargetDevice} | Message={finalSnap.StatusMessage}");
                if (finalSnap.FsckResult is { } fr)
                {
                    Console.WriteLine($"FsckResult: Clean={fr.Clean} | Corrected={fr.ErrorsCorrected} | ErrorsRemain={fr.ErrorsRemain} | ExitCode={fr.RawExitCode} | {fr.Summary}");
                }
                if (!string.IsNullOrWhiteSpace(finalSnap.ErrorMessage))
                {
                    Console.WriteLine($"Error: {finalSnap.ErrorMessage}");
                }
                foreach (string line in finalSnap.LogLines)
                {
                    Console.WriteLine($"  {line}");
                }
            }

            return finalSnap.State == DiskJobState.Succeeded ? 0 : 1;
        }
        finally
        {
            diskJobCoordinator.JobChanged -= OnJobChanged;
        }
    }
}

static async Task<int> HandleSelfTestDisksAsync(
    string[] subArgs,
    ILinuxCommandRunner commandRunner,
    ILinuxAuthService authService,
    IDiskManagementService diskService,
    IDiskJobCoordinator diskJobCoordinator)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        if (TryConsumeSessionOption(subArgs, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{subArgs[i]}' for self-test-disks.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        var selfTest = new SelfTestDisksRunner(commandRunner, diskService, diskJobCoordinator);
        SelfTestOutput output = await selfTest.RunAsync(session).ConfigureAwait(false);

        if (json)
        {
            CliJson.Write(output);
        }
        else
        {
            foreach (SelfTestCaseOutput c in output.Cases)
            {
                string status = c.Passed ? "PASS" : "FAIL";
                Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
            }

            Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
        }

        return output.AllPassed ? 0 : 1;
    }
}

static async Task<int> HandlePackagesCommandAsync(
    string[] subArgs,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    bool json = subArgs.Contains("--json");
    if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
    {
        PrintUsage();
        return subArgs.Length == 0 ? 2 : 0;
    }

    string action = subArgs[0];
    string[] actionArgs = subArgs[1..];

    return action switch
    {
        "status" => await HandlePackagesStatusAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "updates" => await HandlePackagesUpdatesAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "list" => await HandlePackagesListAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "show" => await HandlePackagesShowAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "preview" => await HandlePackagesPreviewAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "cleanup-summary" => await HandlePackagesCleanupSummaryAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "repos" => await HandlePackagesReposAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "auto-updates" => await HandlePackagesAutoUpdatesAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        "history" => await HandlePackagesHistoryAsync(actionArgs, packageService, authService).ConfigureAwait(false),
        _ => WriteUsageError($"Unknown packages subcommand '{action}'.", json)
    };
}

static bool TryConsumeSessionOption(
    string[] args,
    ref int i,
    ref string? user,
    ref string? passEnv,
    ref bool passStdin,
    ref bool json,
    out int? errorExitCode)
{
    errorExitCode = null;
    switch (args[i])
    {
        case "--json":
            json = true;
            return true;
        case "--user":
            if (!TryReadOptionValue(args, ref i, out user))
            {
                errorExitCode = WriteUsageError("Missing value for --user.", json);
            }
            return true;
        case "--pass-env":
            if (!TryReadOptionValue(args, ref i, out passEnv))
            {
                errorExitCode = WriteUsageError("Missing value for --pass-env.", json);
            }
            return true;
        case "--pass-stdin":
            passStdin = true;
            return true;
        case "-h":
        case "--help":
            PrintUsage();
            errorExitCode = 0;
            return true;
        default:
            return false;
    }
}

static async Task<int> HandlePackagesStatusAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for packages status.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<PackageSystemStatusDto> res = await packageService.GetSystemStatusAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to get package system status.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            PackageSystemStatusDto s = res.Value;
            Console.WriteLine($"Upgradable={s.UpgradableCount} (Security={s.SecurityUpgradableCount}) | Held={s.HeldCount} | RebootRequired={s.RebootRequired} | Locked={s.IsAptLocked} ({s.LockHolderProcess ?? "-"}) | NeedsRepair={s.NeedsDpkgRepair}");
        }

        return 0;
    }
}

static async Task<int> HandlePackagesUpdatesAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    UpgradableFilter filter = UpgradableFilter.All;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        if (args[i] == "--filter")
        {
            if (!TryReadOptionValue(args, ref i, out string? filterStr) ||
                !TryParseUpgradableFilter(filterStr, out filter))
            {
                return WriteUsageError("Invalid --filter value. Expected: all|security|system|held.", json);
            }
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for packages updates.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<IReadOnlyList<UpgradablePackageDto>> res =
            await packageService.GetUpgradablePackagesAsync(filter, session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list upgradable packages.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (UpgradablePackageDto p in res.Value)
            {
                Console.WriteLine($"{p.Name}: {p.InstalledVersion} -> {p.CandidateVersion} | Sec={p.IsSecurityUpdate} | Sys={p.IsKernelOrSystem} | Held={p.IsHeld} | Phased={p.IsPhased}");
            }
        }

        return 0;
    }
}

static async Task<int> HandlePackagesListAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    PackageQueryMode mode = PackageQueryMode.ManualInstalled;
    string? search = null;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--mode":
                if (!TryReadOptionValue(args, ref i, out string? modeStr) ||
                    !TryParsePackageQueryMode(modeStr, out mode))
                {
                    return WriteUsageError("Invalid --mode value. Expected: manual|held|all|search.", json);
                }
                break;
            case "--search":
                if (!TryReadOptionValue(args, ref i, out search))
                {
                    return WriteUsageError("Missing value for --search.", json);
                }
                break;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for packages list.", json);
        }
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<IReadOnlyList<PackageSummaryDto>> res =
            await packageService.QueryPackagesAsync(new PackageQuery(mode, search), session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to query packages.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (PackageSummaryDto p in res.Value)
            {
                Console.WriteLine($"{p.Name} ({p.Version}) | {p.InstallState} | Manual={p.IsManual} | Held={p.IsHeld} | SizeKb={p.InstalledSizeKb}");
            }
        }

        return 0;
    }
}

static async Task<int> HandlePackagesShowAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    string? name = null;
    bool includeFiles = false;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--name":
                if (!TryReadOptionValue(args, ref i, out name))
                {
                    return WriteUsageError("Missing value for --name.", json);
                }
                break;
            case "--files":
                includeFiles = true;
                break;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for packages show.", json);
        }
    }

    if (string.IsNullOrWhiteSpace(name))
    {
        return WriteUsageError("--name <pkg> is required for packages show.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<PackageDetailsDto> detailsRes = await packageService.GetPackageDetailsAsync(name, session).ConfigureAwait(false);
        if (!detailsRes.Succeeded || detailsRes.Value is null)
        {
            return WriteModuleFailure(detailsRes.ErrorCode, detailsRes.ErrorMessage ?? $"Failed to show package '{name}'.", json);
        }

        IReadOnlyList<PackageFileEntryDto>? files = null;
        if (includeFiles)
        {
            ModuleResult<IReadOnlyList<PackageFileEntryDto>> filesRes = await packageService.GetPackageFilesAsync(name, session).ConfigureAwait(false);
            if (!filesRes.Succeeded || filesRes.Value is null)
            {
                return WriteModuleFailure(filesRes.ErrorCode, filesRes.ErrorMessage ?? $"Failed to list files for '{name}'.", json);
            }

            files = filesRes.Value;
        }

        if (json)
        {
            if (includeFiles)
            {
                CliJson.Write(new { details = detailsRes.Value, files });
            }
            else
            {
                CliJson.Write(detailsRes.Value);
            }
        }
        else
        {
            PackageDetailsDto d = detailsRes.Value;
            Console.WriteLine($"{d.Name} | State={d.InstallState} | Installed={d.InstalledVersion ?? "-"} | Candidate={d.CandidateVersion ?? "-"} | Manual={d.IsManual} | Held={d.IsHeld} | Arch={d.Architecture ?? "-"}");
            if (!string.IsNullOrWhiteSpace(d.Summary))
            {
                Console.WriteLine($"Summary: {d.Summary}");
            }

            if (files is not null)
            {
                Console.WriteLine($"Files ({files.Count}):");
                foreach (PackageFileEntryDto f in files)
                {
                    Console.WriteLine($"  [{f.Category}] {f.Path}");
                }
            }
        }

        return 0;
    }
}

static async Task<int> HandlePackagesPreviewAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    PackageOperationPreviewAction? action = null;
    var packages = new List<string>();
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        switch (args[i])
        {
            case "--action":
                if (!TryReadOptionValue(args, ref i, out string? actionStr) ||
                    !TryParsePreviewAction(actionStr, out PackageOperationPreviewAction parsedAction))
                {
                    return WriteUsageError("Invalid --action value. Expected: install|upgrade|upgrade-all|remove|purge|autoremove.", json);
                }
                action = parsedAction;
                break;
            case "--pkg":
                if (!TryReadOptionValue(args, ref i, out string? pkg))
                {
                    return WriteUsageError("Missing value for --pkg.", json);
                }
                packages.Add(pkg);
                break;
            default:
                return WriteUsageError($"Unknown option '{args[i]}' for packages preview.", json);
        }
    }

    if (!action.HasValue)
    {
        return WriteUsageError("--action is required for packages preview.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<PackageOperationPreviewDto> res = await packageService
            .PreviewOperationAsync(new PackageOperationPreviewRequest(action.Value, packages.Count > 0 ? packages : null), session)
            .ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to preview package operation.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            PackageOperationPreviewDto p = res.Value;
            Console.WriteLine($"SimOk={p.Succeeded} | {p.SummaryLine}");
            Console.WriteLine($"Install={p.ToInstall.Count}, Upgrade={p.ToUpgrade.Count}, Remove={p.ToRemove.Count}, Purge={p.ToPurge.Count}, KeptBack={p.KeptBack.Count}");
        }

        return res.Value.Succeeded ? 0 : 1;
    }
}

static async Task<int> HandlePackagesCleanupSummaryAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for packages cleanup-summary.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<PackageCleanupSummaryDto> res = await packageService.GetCleanupSummaryAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to get cleanup summary.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            PackageCleanupSummaryDto c = res.Value;
            Console.WriteLine($"Autoremove={c.AutoremovePackages.Count} | CacheDebs={c.CacheDebCount} ({c.CacheBytes} bytes) | ResidualConfigs={c.ResidualConfigPackages.Count}");
        }

        return 0;
    }
}

static async Task<int> HandlePackagesReposAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for packages repos.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<IReadOnlyList<AptRepositoryDto>> res = await packageService.GetRepositoriesAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to get repositories.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (AptRepositoryDto r in res.Value)
            {
                Console.WriteLine($"[{(r.Enabled ? "ON" : "OFF")}] ({r.Format}) {r.Types} {r.Uris} {r.Suites} [{r.Components}] ({r.EntryId})");
            }
        }

        return 0;
    }
}

static async Task<int> HandlePackagesAutoUpdatesAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for packages auto-updates.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<AutoUpdateSettingsDto> res = await packageService.GetAutoUpdateSettingsAsync(session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to get auto-update settings.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            AutoUpdateSettingsDto a = res.Value;
            Console.WriteLine($"Installed={a.IsUnattendedUpgradesInstalled} | Enabled={a.Enabled} | Mode={a.Mode} | RemoveUnused={a.RemoveUnusedDependencies} | AutoReboot={a.AutomaticReboot} ({a.AutomaticRebootTime}) | TimersActive={a.TimersActive}");
        }

        return 0;
    }
}

static async Task<int> HandlePackagesHistoryAsync(
    string[] args,
    IPackageManagementService packageService,
    ILinuxAuthService authService)
{
    int limit = 50;
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < args.Length; i++)
    {
        if (TryConsumeSessionOption(args, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        if (args[i] == "--limit")
        {
            if (!TryReadOptionValue(args, ref i, out string? limitStr) ||
                !int.TryParse(limitStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out limit) ||
                limit <= 0)
            {
                return WriteUsageError("--limit must be a positive integer.", json);
            }
            continue;
        }

        return WriteUsageError($"Unknown option '{args[i]}' for packages history.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        ModuleResult<IReadOnlyList<AptHistoryEntryDto>> res = await packageService.GetHistoryAsync(limit, session).ConfigureAwait(false);
        if (!res.Succeeded || res.Value is null)
        {
            return WriteModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read APT history.", json);
        }

        if (json)
        {
            CliJson.Write(res.Value);
        }
        else
        {
            foreach (AptHistoryEntryDto h in res.Value)
            {
                Console.WriteLine($"{h.StartDate?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "-"} | {h.Operation} | +{h.Installed.Count} ^{h.Upgraded.Count} -{h.Removed.Count} !{h.Purged.Count} | {h.CommandLine ?? "-"}");
            }
        }

        return 0;
    }
}

static async Task<int> HandleSelfTestPackagesAsync(
    string[] subArgs,
    ILinuxAuthService authService,
    IPackageManagementService packageService,
    IPackageJobCoordinator jobCoordinator)
{
    string? user = null;
    string? passEnv = null;
    bool passStdin = false;
    bool json = false;

    for (int i = 0; i < subArgs.Length; i++)
    {
        if (TryConsumeSessionOption(subArgs, ref i, ref user, ref passEnv, ref passStdin, ref json, out int? earlyExit))
        {
            if (earlyExit.HasValue) return earlyExit.Value;
            continue;
        }

        return WriteUsageError($"Unknown option '{subArgs[i]}' for self-test-packages.", json);
    }

    (UserExecutionSession? session, string? sessionErr, _) =
        await ResolveOptionalUserSessionAsync(user, passEnv, passStdin, authService).ConfigureAwait(false);
    if (session is null)
    {
        return WriteUsageError(sessionErr ?? "Failed to establish session.", json);
    }

    using (session)
    {
        var selfTest = new SelfTestPackagesRunner(packageService, jobCoordinator);
        SelfTestOutput output = await selfTest.RunAsync(session).ConfigureAwait(false);

        if (json)
        {
            CliJson.Write(output);
        }
        else
        {
            foreach (SelfTestCaseOutput c in output.Cases)
            {
                string status = c.Passed ? "PASS" : "FAIL";
                Console.WriteLine($"[{status}] #{c.Id} {c.Name} ({c.DurationMs:F1}ms): {c.Details}");
            }

            Console.WriteLine($"Summary: {output.PassedCases}/{output.TotalCases} passed, {output.FailedCases} failed.");
        }

        return output.AllPassed ? 0 : 1;
    }
}


static bool TryParseUpgradableFilter(string raw, out UpgradableFilter filter)
{
    switch (raw.Trim().ToLowerInvariant())
    {
        case "all":
            filter = UpgradableFilter.All;
            return true;
        case "security":
            filter = UpgradableFilter.Security;
            return true;
        case "system":
        case "systemandkernel":
            filter = UpgradableFilter.SystemAndKernel;
            return true;
        case "held":
            filter = UpgradableFilter.Held;
            return true;
        default:
            filter = UpgradableFilter.All;
            return false;
    }
}

static bool TryParsePackageQueryMode(string raw, out PackageQueryMode mode)
{
    switch (raw.Trim().ToLowerInvariant())
    {
        case "manual":
        case "manualinstalled":
            mode = PackageQueryMode.ManualInstalled;
            return true;
        case "held":
            mode = PackageQueryMode.Held;
            return true;
        case "all":
        case "allinstalled":
            mode = PackageQueryMode.AllInstalled;
            return true;
        case "search":
        case "repositorysearch":
            mode = PackageQueryMode.RepositorySearch;
            return true;
        default:
            mode = PackageQueryMode.ManualInstalled;
            return false;
    }
}

static bool TryParsePreviewAction(string raw, out PackageOperationPreviewAction action)
{
    switch (raw.Trim().ToLowerInvariant())
    {
        case "install":
            action = PackageOperationPreviewAction.Install;
            return true;
        case "upgrade":
            action = PackageOperationPreviewAction.Upgrade;
            return true;
        case "upgrade-all":
        case "upgradeall":
            action = PackageOperationPreviewAction.UpgradeAll;
            return true;
        case "full-upgrade":
        case "fullupgrade":
        case "dist-upgrade":
            action = PackageOperationPreviewAction.FullUpgrade;
            return true;
        case "remove":
            action = PackageOperationPreviewAction.Remove;
            return true;
        case "purge":
            action = PackageOperationPreviewAction.Purge;
            return true;
        case "autoremove":
            action = PackageOperationPreviewAction.Autoremove;
            return true;
        default:
            action = PackageOperationPreviewAction.Install;
            return false;
    }
}

static Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)> ResolveOptionalUserSessionAsync(
    string? user,
    string? passEnv,
    bool passStdin,
    ILinuxAuthService authService)
{
    if (string.IsNullOrWhiteSpace(user))
    {
        if (passEnv is not null || passStdin)
        {
            return Task.FromResult<(UserExecutionSession?, string?, CommandFailureKind)>(
                (null, "--pass-env / --pass-stdin requires --user <name>.", CommandFailureKind.NonZeroExit));
        }

        return Task.FromResult<(UserExecutionSession?, string?, CommandFailureKind)>(
            (UserExecutionSession.CurrentProcess(), null, CommandFailureKind.None));
    }

    return ResolveSessionAsync(CommandPrivilegeMode.RequireSudo, user, passEnv, passStdin, authService);
}

static bool TryParseUserPreset(string raw, out UserFilterPreset preset)
{
    switch (raw.Trim().ToLowerInvariant())
    {
        case "regular":
            preset = UserFilterPreset.Regular;
            return true;
        case "ssh":
        case "sshallowed":
            preset = UserFilterPreset.SshAllowed;
            return true;
        case "admins":
        case "administrators":
            preset = UserFilterPreset.Administrators;
            return true;
        case "system":
            preset = UserFilterPreset.System;
            return true;
        case "locked":
            preset = UserFilterPreset.Locked;
            return true;
        case "online":
            preset = UserFilterPreset.Online;
            return true;
        case "all":
            preset = UserFilterPreset.All;
            return true;
        default:
            preset = UserFilterPreset.Regular;
            return false;
    }
}

static int WriteModuleFailure(ModuleErrorCode errorCode, string message, bool json)
{
    if (json)
    {
        CliJson.Write(new { errorCode, error = message });
    }

    Console.Error.WriteLine($"Error ({errorCode}): {message}");
    return 1;
}

static async Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)> ResolveSessionAsync(
    CommandPrivilegeMode privilegeMode,
    string? user,
    string? passEnv,
    bool passStdin,
    ILinuxAuthService authService)
{
    if (passEnv is not null && passStdin)
    {
        return (null, "Specify at most one of --pass-env <VAR> or --pass-stdin.", CommandFailureKind.NonZeroExit);
    }

    if (privilegeMode == CommandPrivilegeMode.CurrentProcess)
    {
        if (!string.IsNullOrWhiteSpace(user))
        {
            return (null, "--user cannot be combined with --mode current.", CommandFailureKind.NonZeroExit);
        }

        return (UserExecutionSession.CurrentProcess(), null, CommandFailureKind.None);
    }

    if (string.IsNullOrWhiteSpace(user))
    {
        if (privilegeMode == CommandPrivilegeMode.RequireSudo)
        {
            return (UserExecutionSession.CurrentProcess(), null, CommandFailureKind.None);
        }

        return (null, "--user <name> is required when --mode user is used.", CommandFailureKind.NonZeroExit);
    }

    if (passEnv is null && !passStdin)
    {
        var current = UserExecutionSession.CurrentProcess();
        if (string.Equals(current.Username, user, StringComparison.Ordinal))
        {
            return (current, null, CommandFailureKind.None);
        }

        current.Dispose();
        return (null, "--pass-env <VAR> or --pass-stdin is required when executing as another user.", CommandFailureKind.AuthenticationFailed);
    }

    char[]? passwordChars = TryReadPasswordChars(passEnv, passStdin, out string? readErr);
    if (passwordChars is null)
    {
        return (null, readErr ?? "Failed to read password.", CommandFailureKind.AuthenticationFailed);
    }

    try
    {
        AuthResult auth = await authService.AuthenticateAsync(user, passwordChars.AsMemory()).ConfigureAwait(false);
        if (!auth.IsAuthenticated || auth.Session is null)
        {
            auth.Session?.Dispose();
            return (null, auth.ErrorMessage ?? "Authentication failed.", auth.FailureKind);
        }

        return (auth.Session, null, CommandFailureKind.None);
    }
    finally
    {
        Array.Clear(passwordChars);
    }
}

static char[]? TryReadPasswordChars(string? envVarName, bool fromStdin, out string? error)
{
    if (fromStdin)
    {
        string raw = Console.In.ReadToEnd();
        string trimmed = raw.TrimEnd('\r', '\n');
        if (trimmed.Length == 0)
        {
            error = "Password read from stdin was empty.";
            return null;
        }

        error = null;
        return trimmed.ToCharArray();
    }

    if (string.IsNullOrWhiteSpace(envVarName))
    {
        error = "Environment variable name cannot be empty.";
        return null;
    }

    string? value = Environment.GetEnvironmentVariable(envVarName);
    if (string.IsNullOrEmpty(value))
    {
        error = $"Environment variable '{envVarName}' is not set or empty.";
        return null;
    }

    error = null;
    return value.ToCharArray();
}

static bool TryReadOptionValue(string[] args, ref int index, out string value)
{
    if (index + 1 >= args.Length)
    {
        value = string.Empty;
        return false;
    }

    index++;
    value = args[index];
    return true;
}

static bool TryParsePrivilegeMode(string mode, out CommandPrivilegeMode privilegeMode)
{
    switch (mode.ToLowerInvariant())
    {
        case "current":
            privilegeMode = CommandPrivilegeMode.CurrentProcess;
            return true;
        case "user":
            privilegeMode = CommandPrivilegeMode.AsSessionUser;
            return true;
        case "sudo":
            privilegeMode = CommandPrivilegeMode.RequireSudo;
            return true;
        default:
            privilegeMode = CommandPrivilegeMode.CurrentProcess;
            return false;
    }
}

static int WriteUsageError(string message, bool json)
{
    if (json)
    {
        CliJson.Write(new CliErrorOutput(message));
    }

    Console.Error.WriteLine($"Error: {message}");
    return 2;
}

static void PrintUsage()
{
    Console.WriteLine(
        """
        UTools CLI (Stage 1 & Stage 2)
        Commands:
          ping [--json]
          auth --user <name> (--pass-env <VAR> | --pass-stdin) [--json]
          exec [--mode current|user|sudo] [--user <name> (--pass-env <VAR> | --pass-stdin)] [--timeout-ms <N>] [--json] -- <cmd> [args...]
          file-stat --path <p> [--mode current|user|sudo] [--user <name> (--pass-env <VAR> | --pass-stdin)] [--json]
          self-test-runner --regular-user <u1> --regular-pass-env <ENV1> --sudo-user <u2> --sudo-pass-env <ENV2> [--json]
          users list [--preset regular|ssh|admins|system|locked|online|all] [--search <text>] [--user <name> --pass-env <VAR>] [--json]
          users get <username> [--user <name> --pass-env <VAR>] [--json]
          groups list [--user <name> --pass-env <VAR>] [--json]
          self-test-users [--user <sudoUser> --pass-env <VAR>] [--json]
          packages status [--user <name> --pass-env <VAR>] [--json]
          packages updates [--filter all|security|system|held] [--user <name> --pass-env <VAR>] [--json]
          packages list [--mode manual|held|all|search] [--search <text>] [--user <name> --pass-env <VAR>] [--json]
          packages show --name <pkg> [--files] [--user <name> --pass-env <VAR>] [--json]
          packages preview --action install|upgrade|upgrade-all|remove|purge|autoremove [--pkg <name> ...] [--user <name> --pass-env <VAR>] [--json]
          packages cleanup-summary [--user <name> --pass-env <VAR>] [--json]
          packages repos [--user <name> --pass-env <VAR>] [--json]
          packages auto-updates [--user <name> --pass-env <VAR>] [--json]
          packages history [--limit <N>] [--user <name> --pass-env <VAR>] [--json]
          self-test-packages [--user <name> --pass-env <VAR>] [--json]
          network backend [--user <name> --pass-env <VAR>] [--json]
          network interfaces [--name <iface>] [--user <name> --pass-env <VAR>] [--json]
          network bridges [--user <name> --pass-env <VAR>] [--json]
          network vlans [--user <name> --pass-env <VAR>] [--json]
          network bonds [--user <name> --pass-env <VAR>] [--json]
          network routes [--user <name> --pass-env <VAR>] [--json]
          network neighbors [--user <name> --pass-env <VAR>] [--json]
          network hostname [--user <name> --pass-env <VAR>] [--json]
          network hosts [--user <name> --pass-env <VAR>] [--json]
          network ping --target <host> [--count <N>] [--timeout <sec>] [--size <bytes>] [--iface <name>] [--ipv4|--ipv6] [--json]
          network traceroute --target <host> [--max-hops <N>] [--wait <sec>] [--resolve] [--ipv4|--ipv6] [--tracepath] [--json]
          network dns --query <name> [--type <type>] [--server <ip>] [--json]
          network tcp --host <host> --port <N> [--timeout-ms <ms>] [--json]
          self-test-network [--user <name> --pass-env <VAR>] [--json]
          disks capabilities [--user <name> --pass-env <VAR>] [--json]
          disks list [--refresh] [--user <name> --pass-env <VAR>] [--json]
          disks details --device <path> [--refresh] [--user <name> --pass-env <VAR>] [--json]
          disks mounts [--user <name> --pass-env <VAR>] [--json]
          disks raid [--user <name> --pass-env <VAR>] [--json]
          disks health --device <path> [--user <name> --pass-env <VAR>] [--json]
          disks busy --path <mountOrDevice> [--user <name> --pass-env <VAR>] [--json]
          disks mount-network --protocol smb|nfs --server <host> --remote <path> --mount-point <path> [--username <u > --password-env <VAR> --domain <d> | --guest] [--version <v>] [--ro] [--no-user-write] [--persist] [--user <name> --pass-env <VAR>] [--json]
          disks check --device <path> [--fs <fs>] [--repair] [--user <name> --pass-env <VAR>] [--json]
          self-test-disks [--user <name> --pass-env <VAR>] [--json]
          firewall status|rules|ports|apps|logs [--limit <N>] [--user <name> --pass-env <VAR>] [--json]
          firewall add-rule [--action allow|deny|reject|limit] [--dir in|out] [--port <spec> | --app <name>] [--proto tcp|udp] [--ipv4|--ipv6] [--from <cidr>] [--iface <name>] [--comment <text>] [--insert <N>] [--user <name> --pass-env <VAR>] [--json]
          firewall delete-rule --index <N> [--allow-critical] [--user <name> --pass-env <VAR>] [--json]
          firewall enable|disable|reload [--auto-allow] [--user <name> --pass-env <VAR>] [--json]
          self-test-firewall [--user <name> --pass-env <VAR>] [--json]
          backups capabilities|status|scan --target <dir> [--user <name> --pass-env <VAR>] [--json]
          backups create-folder --source <dir> --target <dir> --mode rsync|archive [--compression zstd|gzip|none] [--skip-unchanged] [--exclude <pat> ...] [--title <t>] [--user <name> --pass-env <VAR>] [--json]
          backups restore-folder --id <backupId> [--target <dir>] [--delete-extra] [--user <name> --pass-env <VAR>] [--json]
          backups create-system-snapshot --target <dir> [--source <dir>] [--title <t>] [--user <name> --pass-env <VAR>] [--json]
          backups create-disk-image --target <dir> [--device <dev>] [--compression zstd|gzip] [--title <t>] [--user <name> --pass-env <VAR>] [--json]
          backups repeat|overwrite --id <backupId> [--user <name> --pass-env <VAR>] [--json]
          backups download --id <backupId> --out <localFilePath> [--user <name> --pass-env <VAR>] [--json]
          backups delete --id <backupId> [--keep-files] [--user <name> --pass-env <VAR>] [--json]
          backups schedule-add --title <t> --kind rsync|archive|system|disk-image [--source <dir>] [--device <dev>] --target <dir> [--compression zstd|gzip|none] [--freq daily|weekly|monthly|custom] [--time HH:mm] [--days Mon,Thu] [--day-of-month N] [--calendar <expr>] [--no-skip-unchanged] [--disabled] [--link-backup <backupId>] [--user <name> --pass-env <VAR>] [--json]
          backups schedule-run|schedule-delete --id <scheduleId> [--user <name> --pass-env <VAR>] [--json]
          self-test-backups [--user <name> --pass-env <VAR>] [--json]
          shares status|list|users|connections|allow-firewall [--user <name> --pass-env <VAR>] [--json]
          shares inspect-path --path <dir> [--ro <u1,u2>] [--rw <u1,u2>] [--user <name> --pass-env <VAR>] [--json]
          shares browse [--path <dir>] [--user <name> --pass-env <VAR>] [--json]
          shares add|update --name <share> --path <dir> [--original-name <old>] [--comment <text>] [--ro <u1,u2>] [--rw <u1,u2>] [--disabled] [--hidden] [--create-dir] [--no-acl] [--recursive-acl] [--grant-traverse] [--adopt] [--user <name> --pass-env <VAR>] [--json]
          shares enable|disable|delete --name <share> [--user <name> --pass-env <VAR>] [--json]
          shares set-user-password --target-user <u> --smb-pass-env <VAR> [--user <name> --pass-env <VAR>] [--json]
          shares enable-user|disable-user|remove-user --target-user <u> [--user <name> --pass-env <VAR>] [--json]
          shares service --action start|stop|restart|reload|enable-boot|disable-boot [--user <name> --pass-env <VAR>] [--json]
          shares set-workgroup --workgroup <NAME> [--user <name> --pass-env <VAR>] [--json]
          self-test-shares [--user <name> --pass-env <VAR>] [--json]
          system status [--user <name> --pass-env <VAR>] [--json]
          system ssh [--enable|--disable] [--auth-mode password|key-only] [--root-login no|key-only|yes] [--port <N>] [--force-no-keys] [--open-ufw] [--user <name> --pass-env <VAR>] [--json]
          system locale --lang <LOCALE> [--generate <l1,l2>] [--user <name> --pass-env <VAR>] [--json]
          system time [--timezone <TZ>] [--enable|--disable] [--servers <s1,s2>] [--datetime "YYYY-MM-DD HH:MM:SS"] [--user <name> --pass-env <VAR>] [--json]
          system swap [--mount <dir> --size-mb <N>] [--swappiness <0..100>] [--user <name> --pass-env <VAR>] [--json]
          system utools-config [--bind <ip>] [--port <N>] [--https|--http] [--mode service|manual|oneshot] [--apply] [--user <name> --pass-env <VAR>] [--json]
          system power --action reboot|poweroff|cancel [--user <name> --pass-env <VAR>] [--json]
          self-test-system [--user <name> --pass-env <VAR>] [--json]
          logs status [--user <name> --pass-env <VAR>] [--json]
          logs query [--preset all|errors|kernel|auth|prev-boot] [--priority crit|err|warning|info|debug] [--unit <name>] [--scope boot|prev-boot|15m|1h|24h|7d|all] [--search <text>] [--limit <N>] [--user <name> --pass-env <VAR>] [--json]
          logs coredumps [--user <name> --pass-env <VAR>] [--json]
          logs export --output <path.zip> [--mode list|ai-bundle] [--preset <p>] [--priority <l>] [--unit <name>] [--scope <s>] [--search <text>] [--limit <N>] [--user <name> --pass-env <VAR>] [--json]
          logs settings [--storage auto|persistent|volatile|none] [--level crit|err|warning|notice|info|debug] [--max-mb <N>] [--runtime-max-mb <N>] [--retention-days <N>] [--vacuum] [--user <name> --pass-env <VAR>] [--json]
          logs coredump-settings [--enable|--disable] [--max-mb <N>] [--clear] [--user <name> --pass-env <VAR>] [--json]
          self-test-logs [--user <name> --pass-env <VAR>] [--json]
          about [status] [--refresh] [--user <name> --pass-env <VAR>] [--json]
          self-test-about [--user <name> --pass-env <VAR>] [--json]
          services list [--all-templates] [--sample-cpu] [--user <name> --pass-env <VAR>] [--json]
          services details <unit> [--user <name> --pass-env <VAR>] [--json]
          services logs <unit> [--lines <N>] [--priority all|info|warning|error] [--all-boots] [--search <text>] [--user <name> --pass-env <VAR>] [--json]
          services timers|boot [--user <name> --pass-env <VAR>] [--json]
          services control <unit> <start|stop|restart|reload|enable|enable-now|disable|disable-now|mask|unmask|reset-failed|daemon-reload> [--confirm-critical] [--user <name> --pass-env <VAR>] [--json]
          services override-get <unit> [--user <name> --pass-env <VAR>] [--json]
          services override-clear <unit> [--restart] [--user <name> --pass-env <VAR>] [--json]
          services delete-custom <unit> [--user <name> --pass-env <VAR>] [--json]
          self-test-services [--user <name> --pass-env <VAR>] [--json]
        """);
}
}
