using System.Globalization;
using System.Runtime.InteropServices;
using UTools.Cli;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Auth;
using UTools.CommandRunner.Execution;
using UTools.CommandRunner.Files;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;

ILinuxCommandRunner commandRunner = new LinuxCommandRunner();
ILinuxAuthService authService = new LinuxAuthService(commandRunner);
ILinuxFileAccessor fileAccessor = new LinuxFileAccessor(commandRunner);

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
        UTools CLI (Stage 1 - CommandRunner)
        Commands:
          ping [--json]
          auth --user <name> (--pass-env <VAR> | --pass-stdin) [--json]
          exec [--mode current|user|sudo] [--user <name> (--pass-env <VAR> | --pass-stdin)] [--timeout-ms <N>] [--json] -- <cmd> [args...]
          file-stat --path <p> [--mode current|user|sudo] [--user <name> (--pass-env <VAR> | --pass-stdin)] [--json]
          self-test-runner --regular-user <u1> --regular-pass-env <ENV1> --sudo-user <u2> --sudo-pass-env <ENV2> [--json]
        """);
}
