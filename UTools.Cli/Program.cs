using System.Globalization;
using System.Runtime.InteropServices;
using UTools.Cli;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Auth;
using UTools.CommandRunner.Execution;
using UTools.CommandRunner.Files;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Users;

ILinuxCommandRunner commandRunner = new LinuxCommandRunner();
ILinuxAuthService authService = new LinuxAuthService(commandRunner);
ILinuxFileAccessor fileAccessor = new LinuxFileAccessor(commandRunner);
IUserManagementService userService = new LinuxUserManagementService(commandRunner, fileAccessor);
IGroupManagementService groupService = new LinuxGroupManagementService(commandRunner, fileAccessor);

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
        """);
}
