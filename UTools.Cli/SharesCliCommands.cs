using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Shares;

namespace UTools.Cli;

internal static class SharesCliCommands
{
    public static async Task<int> HandleSharesAsync(
        string[] subArgs,
        IShareManagementService shareService,
        ILinuxAuthService authService,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError,
        Func<ModuleErrorCode, string, bool, int> writeModuleFailure,
        Action printUsage)
    {
        bool jsonRequested = subArgs.Contains("--json");
        if (subArgs.Length == 0 || subArgs[0] is "-h" or "--help")
        {
            printUsage();
            return subArgs.Length == 0 ? 2 : 0;
        }

        string action = subArgs[0];
        string[] actionArgs = subArgs[1..];

        string? user = null;
        string? passEnv = null;
        bool passStdin = false;
        bool json = false;

        string? name = null;
        string? originalName = null;
        string? path = null;
        string? comment = null;
        string? targetUser = null;
        string? smbPassEnv = null;
        string? workgroup = null;
        string? serviceActionStr = null;
        var roUsers = new List<string>();
        var rwUsers = new List<string>();
        bool disabled = false;
        bool hidden = false;
        bool createDir = false;
        bool noAcl = false;
        bool recursiveAcl = false;
        bool grantTraverse = false;
        bool adoptExternal = false;

        for (int i = 0; i < actionArgs.Length; i++)
        {
            string arg = actionArgs[i];
            switch (arg)
            {
                case "--json":
                    json = true;
                    break;
                case "--user":
                    if (!TryNext(actionArgs, ref i, out user)) return writeUsageError("Missing value for --user.", jsonRequested);
                    break;
                case "--pass-env":
                    if (!TryNext(actionArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", jsonRequested);
                    break;
                case "--pass-stdin":
                    passStdin = true;
                    break;
                case "--name":
                    if (!TryNext(actionArgs, ref i, out name)) return writeUsageError("Missing value for --name.", jsonRequested);
                    break;
                case "--original-name":
                    if (!TryNext(actionArgs, ref i, out originalName)) return writeUsageError("Missing value for --original-name.", jsonRequested);
                    break;
                case "--path":
                    if (!TryNext(actionArgs, ref i, out path)) return writeUsageError("Missing value for --path.", jsonRequested);
                    break;
                case "--comment":
                    if (!TryNext(actionArgs, ref i, out comment)) return writeUsageError("Missing value for --comment.", jsonRequested);
                    break;
                case "--ro":
                    if (!TryNext(actionArgs, ref i, out string? roCsv)) return writeUsageError("Missing value for --ro.", jsonRequested);
                    roUsers.AddRange(roCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--rw":
                    if (!TryNext(actionArgs, ref i, out string? rwCsv)) return writeUsageError("Missing value for --rw.", jsonRequested);
                    rwUsers.AddRange(rwCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--target-user":
                    if (!TryNext(actionArgs, ref i, out targetUser)) return writeUsageError("Missing value for --target-user.", jsonRequested);
                    break;
                case "--smb-pass-env":
                    if (!TryNext(actionArgs, ref i, out smbPassEnv)) return writeUsageError("Missing value for --smb-pass-env.", jsonRequested);
                    break;
                case "--workgroup":
                    if (!TryNext(actionArgs, ref i, out workgroup)) return writeUsageError("Missing value for --workgroup.", jsonRequested);
                    break;
                case "--action":
                    if (!TryNext(actionArgs, ref i, out serviceActionStr)) return writeUsageError("Missing value for --action.", jsonRequested);
                    break;
                case "--disabled":
                    disabled = true;
                    break;
                case "--hidden":
                    hidden = true;
                    break;
                case "--create-dir":
                    createDir = true;
                    break;
                case "--no-acl":
                    noAcl = true;
                    break;
                case "--recursive-acl":
                    recursiveAcl = true;
                    break;
                case "--grant-traverse":
                    grantTraverse = true;
                    break;
                case "--adopt":
                    adoptExternal = true;
                    break;
                case "-h":
                case "--help":
                    printUsage();
                    return 0;
                default:
                    return writeUsageError($"Unknown option '{arg}' for shares {action}.", jsonRequested);
            }
        }

        (UserExecutionSession? session, string? sessionErr, _) =
            await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(sessionErr ?? "Failed to establish session.", json);
        }

        using (session)
        {
            switch (action)
            {
                case "status":
                {
                    ModuleResult<SambaServiceStatusInfo> res = await shareService.GetStatusAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read Samba status.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        SambaServiceStatusInfo st = res.Value;
                        Console.WriteLine($"Samba={st.IsSambaInstalled} (v{st.SambaVersion ?? "n/a"}) | ACL={st.IsAclInstalled} | Daemon={st.DaemonState} | Boot={st.IsBootEnabled} | Workgroup={st.Workgroup} | Include={st.IsUToolsIncludeConfigured} | Firewall={st.FirewallState} | IP=[{string.Join(", ", st.LocalIpv4Addresses)}] | CanManage={st.CanManage}");
                        if (!string.IsNullOrWhiteSpace(st.DiagnosticNote)) Console.WriteLine($"Note: {st.DiagnosticNote}");
                    }
                    return 0;
                }

                case "list":
                {
                    ModuleResult<IReadOnlyList<ShareFolderInfo>> res = await shareService.GetSharesAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list shares.", json);
                    if (json) CliJson.Write(res.Value);
                    else if (res.Value.Count == 0) Console.WriteLine("No shared folders found.");
                    else
                    {
                        foreach (ShareFolderInfo s in res.Value)
                        {
                            Console.WriteLine($"{s.Name} -> {s.Path} | Source={s.Source} | Enabled={s.IsEnabled} | Health={s.Health} | RW=[{string.Join(',', s.ReadWriteUsers)}] | RO=[{string.Join(',', s.ReadOnlyUsers)}] | Guest={s.GuestAllowed}");
                        }
                    }
                    return 0;
                }

                case "users":
                {
                    ModuleResult<IReadOnlyList<SmbUserInfo>> res = await shareService.GetSmbUsersAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to list SMB users.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        foreach (SmbUserInfo u in res.Value)
                        {
                            Console.WriteLine($"{u.Username} (UID={u.Uid}, Shell={u.Shell}) | SmbAccount={u.HasSmbAccount} | HasPwd={u.HasSmbPassword} | Enabled={u.IsSmbEnabled} | RW=[{string.Join(',', u.ReadWriteShares)}] | RO=[{string.Join(',', u.ReadOnlyShares)}]");
                        }
                    }
                    return 0;
                }

                case "connections":
                {
                    ModuleResult<ShareWorkspaceSnapshot> res = await shareService.GetWorkspaceSnapshotAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to read Samba connections.", json);
                    if (json) CliJson.Write(new { res.Value.ActiveSessions, res.Value.ActiveConnections, res.Value.LockedFiles });
                    else
                    {
                        Console.WriteLine($"Sessions={res.Value.ActiveSessions.Count} | Connections={res.Value.ActiveConnections.Count} | LockedFiles={res.Value.LockedFiles.Count}");
                        foreach (SmbActiveSessionInfo s in res.Value.ActiveSessions)
                            Console.WriteLine($"  Session PID={s.Pid} User={s.Username} Client={s.ClientMachine} ({s.ClientAddress}) Proto={s.ProtocolVersion}");
                        foreach (SmbOpenShareConnectionInfo c in res.Value.ActiveConnections)
                            Console.WriteLine($"  Share={c.ShareName} PID={c.Pid} User={c.Username ?? "-"} Client={c.ClientMachine}");
                    }
                    return 0;
                }

                case "inspect-path":
                {
                    if (string.IsNullOrWhiteSpace(path)) return writeUsageError("--path is required.", json);
                    var usersToCheck = roUsers.Concat(rwUsers).Distinct(StringComparer.Ordinal).ToList();
                    ModuleResult<SharePathInspectionInfo> res = await shareService.InspectPathAsync(path, usersToCheck, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to inspect path.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        SharePathInspectionInfo info = res.Value;
                        Console.WriteLine($"Path={info.NormalizedPath} | Exists={info.Exists} | Kind={info.Kind} | Perms={info.OctalPermissions ?? "-"} | Owner={info.Owner ?? "-"} | BlockedAncestors={info.BlockedAncestors.Count}");
                        foreach (ShareBlockedAncestorInfo a in info.BlockedAncestors)
                            Console.WriteLine($"  Blocked: {a.AncestorPath} ({a.OctalPermissions}) users=[{string.Join(',', a.BlockedUsers)}]");
                    }
                    return 0;
                }

                case "browse":
                {
                    ModuleResult<ShareBrowserListingInfo> res = await shareService.BrowseDirectoriesAsync(path ?? "/", session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to browse directory.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        Console.WriteLine($"Current={res.Value.CurrentPath} Parent={res.Value.ParentPath ?? "-"} Count={res.Value.Directories.Count}");
                        foreach (ShareDirectoryEntryInfo d in res.Value.Directories)
                            Console.WriteLine($"  {d.Name} ({d.OctalPermissions ?? "-"} {d.Owner ?? "-"})");
                    }
                    return 0;
                }

                case "add":
                case "update":
                {
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(path))
                        return writeUsageError("--name and --path are required.", json);

                    var perms = new List<ShareUserPermissionEntry>();
                    foreach (string u in roUsers) perms.Add(new ShareUserPermissionEntry(u, ShareUserAccessLevel.ReadOnly));
                    foreach (string u in rwUsers) perms.Add(new ShareUserPermissionEntry(u, ShareUserAccessLevel.ReadWrite));

                    var req = new ShareUpsertRequest(
                        Name: name,
                        OriginalName: originalName ?? (action == "update" ? name : null),
                        Path: path,
                        Comment: comment,
                        IsEnabled: !disabled,
                        IsBrowseable: !hidden,
                        UserPermissions: perms,
                        CreateDirectoryIfMissing: createDir,
                        SyncFilesystemPermissions: !noAcl,
                        ApplyPermissionsRecursively: recursiveAcl,
                        GrantParentTraverseAcl: grantTraverse,
                        AdoptExternal: adoptExternal);

                    ModuleResult<ShareMutationResult> res = await shareService.UpsertShareAsync(req, session).ConfigureAwait(false);
                    if (!res.Succeeded || res.Value is null) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to save share.", json);
                    if (json) CliJson.Write(res.Value);
                    else
                    {
                        Console.WriteLine($"Saved share '{res.Value.Share.Name}' -> {res.Value.Share.Path} (Health={res.Value.Share.Health})");
                        foreach (string w in res.Value.Warnings) Console.WriteLine($"Warning: {w}");
                    }
                    return 0;
                }

                case "enable":
                case "disable":
                {
                    if (string.IsNullOrWhiteSpace(name)) return writeUsageError("--name is required.", json);
                    bool enable = action == "enable";
                    ModuleResult res = await shareService.SetShareEnabledAsync(name, enable, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to toggle share.", json);
                    if (json) CliJson.Write(new { Ok = true, Name = name, Enabled = enable });
                    else Console.WriteLine($"Share '{name}' enabled={enable}.");
                    return 0;
                }

                case "delete":
                {
                    if (string.IsNullOrWhiteSpace(name)) return writeUsageError("--name is required.", json);
                    ModuleResult res = await shareService.DeleteShareAsync(name, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to delete share.", json);
                    if (json) CliJson.Write(new { Ok = true, Deleted = name });
                    else Console.WriteLine($"Deleted share configuration '{name}'.");
                    return 0;
                }

                case "set-user-password":
                {
                    if (string.IsNullOrWhiteSpace(targetUser) || string.IsNullOrWhiteSpace(smbPassEnv))
                        return writeUsageError("--target-user and --smb-pass-env are required.", json);
                    string? rawPwd = Environment.GetEnvironmentVariable(smbPassEnv);
                    if (string.IsNullOrEmpty(rawPwd))
                        return writeUsageError($"Environment variable '{smbPassEnv}' is missing or empty.", json);

                    char[] pwdChars = rawPwd.ToCharArray();
                    try
                    {
                        ModuleResult res = await shareService.SetSmbUserPasswordAsync(targetUser, pwdChars.AsMemory(), enableAccount: true, session).ConfigureAwait(false);
                        if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to set SMB password.", json);
                        if (json) CliJson.Write(new { Ok = true, User = targetUser });
                        else Console.WriteLine($"SMB password updated for '{targetUser}'.");
                        return 0;
                    }
                    finally
                    {
                        Array.Clear(pwdChars);
                    }
                }

                case "enable-user":
                case "disable-user":
                {
                    if (string.IsNullOrWhiteSpace(targetUser)) return writeUsageError("--target-user is required.", json);
                    bool enable = action == "enable-user";
                    ModuleResult res = await shareService.SetSmbUserEnabledAsync(targetUser, enable, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to toggle SMB user.", json);
                    if (json) CliJson.Write(new { Ok = true, User = targetUser, Enabled = enable });
                    else Console.WriteLine($"SMB user '{targetUser}' enabled={enable}.");
                    return 0;
                }

                case "remove-user":
                {
                    if (string.IsNullOrWhiteSpace(targetUser)) return writeUsageError("--target-user is required.", json);
                    ModuleResult res = await shareService.RemoveSmbUserAsync(targetUser, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to remove SMB user.", json);
                    if (json) CliJson.Write(new { Ok = true, Removed = targetUser });
                    else Console.WriteLine($"Removed SMB user '{targetUser}'.");
                    return 0;
                }

                case "service":
                {
                    if (string.IsNullOrWhiteSpace(serviceActionStr) || !TryParseServiceAction(serviceActionStr, out SambaServiceAction svcAction))
                        return writeUsageError("--action must be one of: start|stop|restart|reload|enable-boot|disable-boot.", json);
                    ModuleResult res = await shareService.ControlServiceAsync(svcAction, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to control smbd service.", json);
                    if (json) CliJson.Write(new { Ok = true, Action = svcAction });
                    else Console.WriteLine($"Samba service action '{svcAction}' completed.");
                    return 0;
                }

                case "set-workgroup":
                {
                    if (string.IsNullOrWhiteSpace(workgroup)) return writeUsageError("--workgroup is required.", json);
                    ModuleResult res = await shareService.SetWorkgroupAsync(workgroup, session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to set workgroup.", json);
                    if (json) CliJson.Write(new { Ok = true, Workgroup = workgroup.Trim().ToUpperInvariant() });
                    else Console.WriteLine($"Workgroup updated to '{workgroup.Trim().ToUpperInvariant()}'.");
                    return 0;
                }

                case "allow-firewall":
                {
                    ModuleResult res = await shareService.AllowSambaInFirewallAsync(session).ConfigureAwait(false);
                    if (!res.Succeeded) return writeModuleFailure(res.ErrorCode, res.ErrorMessage ?? "Failed to allow Samba in UFW.", json);
                    if (json) CliJson.Write(new { Ok = true });
                    else Console.WriteLine("Samba allowed in UFW.");
                    return 0;
                }

                default:
                    return writeUsageError($"Unknown shares subcommand '{action}'.", json);
            }
        }
    }

    public static async Task<int> HandleSelfTestSharesAsync(
        string[] subArgs,
        ILinuxCommandRunner runner,
        ILinuxFileAccessor fileAccessor,
        ILinuxAuthService authService,
        IShareManagementService shareService,
        Func<string?, string?, bool, ILinuxAuthService, Task<(UserExecutionSession? Session, string? Error, CommandFailureKind FailureKind)>> resolveSession,
        Func<string, bool, int> writeUsageError)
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
                    if (!TryNext(subArgs, ref i, out user)) return writeUsageError("Missing value for --user.", json);
                    break;
                case "--pass-env":
                    if (!TryNext(subArgs, ref i, out passEnv)) return writeUsageError("Missing value for --pass-env.", json);
                    break;
                case "--pass-stdin":
                    passStdin = true;
                    break;
                default:
                    return writeUsageError($"Unknown option '{arg}' for self-test-shares.", json);
            }
        }

        (UserExecutionSession? session, string? sessionErr, _) =
            await resolveSession(user, passEnv, passStdin, authService).ConfigureAwait(false);
        if (session is null)
        {
            return writeUsageError(sessionErr ?? "Failed to establish session.", json);
        }

        using (session)
        {
            var tester = new SelfTestSharesRunner(runner, fileAccessor, shareService);
            SelfTestOutput output = await tester.RunAsync(session).ConfigureAwait(false);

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

    private static bool TryParseServiceAction(string raw, out SambaServiceAction action)
    {
        switch (raw.Trim().ToLowerInvariant())
        {
            case "start":
                action = SambaServiceAction.Start;
                return true;
            case "stop":
                action = SambaServiceAction.Stop;
                return true;
            case "restart":
                action = SambaServiceAction.Restart;
                return true;
            case "reload":
                action = SambaServiceAction.Reload;
                return true;
            case "enable-boot":
                action = SambaServiceAction.EnableBoot;
                return true;
            case "disable-boot":
                action = SambaServiceAction.DisableBoot;
                return true;
            default:
                action = SambaServiceAction.Reload;
                return false;
        }
    }

    private static bool TryNext(string[] args, ref int index, out string value)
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
}
