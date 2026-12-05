using System.Diagnostics;
using System.Globalization;
using System.Text;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Users;

namespace UTools.Cli;

internal sealed class SelfTestUsersRunner
{
    private const string TestUser = "utools_u_t1";
    private const string TestGroup = "utools_g_t1";
    private const string MovedHome = "/home/utools_u_t1_moved";
    private const string SudoersDropInPath = "/etc/sudoers.d/utools-utools_u_t1";

    private readonly ILinuxCommandRunner _commandRunner;
    private readonly ILinuxAuthService _authService;
    private readonly ILinuxFileAccessor _fileAccessor;
    private readonly IUserManagementService _userService;
    private readonly IGroupManagementService _groupService;

    public SelfTestUsersRunner(
        ILinuxCommandRunner commandRunner,
        ILinuxAuthService authService,
        ILinuxFileAccessor fileAccessor,
        IUserManagementService userService,
        IGroupManagementService groupService)
    {
        _commandRunner = commandRunner;
        _authService = authService;
        _fileAccessor = fileAccessor;
        _userService = userService;
        _groupService = groupService;
    }

    public async Task<SelfTestOutput> RunAsync(UserExecutionSession session, CancellationToken ct = default)
    {
        var results = new List<SelfTestCaseOutput>();
        char[] testPasswordChars = $"UTools_T1_{Guid.NewGuid():N}".ToCharArray();
        string testPassword = new(testPasswordChars);
        string testSshKey = BuildSyntheticEd25519PublicKey("utools-selftest@local");
        int? originalPrimaryGid = null;

        await BestEffortCleanupAsync(session).ConfigureAwait(false);

        try
        {
            // Case 1: GetUsersAsync (batch) & CreateUserAsync
            results.Add(await RunCaseAsync(1, "GetUsersAsync batch & CreateUserAsync (utools_u_t1)", async () =>
            {
                ModuleResult<IReadOnlyList<UserSummaryDto>> initialList = await _userService
                    .GetUsersAsync(new UserFilterQuery(UserFilterPreset.Regular), session, ct)
                    .ConfigureAwait(false);

                if (!initialList.Succeeded || initialList.Value is null)
                {
                    return (false, $"Initial GetUsersAsync failed: {initialList.ErrorCode} {initialList.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> created = await _userService.CreateUserAsync(
                    new CreateUserRequest(
                        Username: TestUser,
                        Password: testPassword,
                        DisplayName: "UTools Test 1",
                        Shell: "/bin/bash",
                        CreateHome: true),
                    session,
                    ct).ConfigureAwait(false);

                if (!created.Succeeded || created.Value is null)
                {
                    return (false, $"CreateUserAsync failed: {created.ErrorCode} {created.ErrorMessage}");
                }

                originalPrimaryGid = created.Value.GroupsAndSudo.Groups
                    .FirstOrDefault(g => g.IsPrimary)?.Gid;

                ModuleResult<IReadOnlyList<UserSummaryDto>> searchRes = await _userService
                    .GetUsersAsync(new UserFilterQuery(UserFilterPreset.Regular, TestUser), session, ct)
                    .ConfigureAwait(false);

                if (!searchRes.Succeeded || searchRes.Value is null ||
                    !searchRes.Value.Any(u => u.Username == TestUser))
                {
                    return (false, $"Created user '{TestUser}' was not found in GetUsersAsync Regular+Search.");
                }

                return (true, $"Created '{TestUser}' (Uid={created.Value.Profile.Uid}, InitialUsers={initialList.Value.Count}).");
            }).ConfigureAwait(false));

            // Case 2: GetUserDetailsAsync (all 4 tabs)
            results.Add(await RunCaseAsync(2, "GetUserDetailsAsync (all 4 tabs & privileged details)", async () =>
            {
                ModuleResult<UserDetailsDto> detailsRes = await _userService
                    .GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);

                if (!detailsRes.Succeeded || detailsRes.Value is null)
                {
                    return (false, $"GetUserDetailsAsync failed: {detailsRes.ErrorCode} {detailsRes.ErrorMessage}");
                }

                UserDetailsDto d = detailsRes.Value;
                if (!d.HasPrivilegedDetails)
                {
                    return (false, "Expected HasPrivilegedDetails == true.");
                }

                if (d.Profile.Username != TestUser ||
                    d.Profile.DisplayName != "UTools Test 1" ||
                    !d.Profile.HomeHealth.Exists ||
                    !d.Profile.IsInteractiveShell ||
                    d.Profile.AvailableShells.Count == 0 ||
                    d.Profile.IsAccountLocked)
                {
                    return (false, $"Unexpected Profile tab state: Display='{d.Profile.DisplayName}', HomeExists={d.Profile.HomeHealth.Exists}, Interactive={d.Profile.IsInteractiveShell}, Shells={d.Profile.AvailableShells.Count}, Locked={d.Profile.IsAccountLocked}.");
                }

                if (d.AuthAndSsh.PasswordStatus != PasswordStatus.HasPassword)
                {
                    return (false, $"Expected PasswordStatus.HasPassword, got {d.AuthAndSsh.PasswordStatus}.");
                }

                if (d.GroupsAndSudo.SudoMode != SudoAccessMode.None ||
                    d.GroupsAndSudo.HasCustomSudoersFile ||
                    d.GroupsAndSudo.Groups.Count == 0)
                {
                    return (false, $"Unexpected GroupsAndSudo tab state: Sudo={d.GroupsAndSudo.SudoMode}, CustomFile={d.GroupsAndSudo.HasCustomSudoersFile}, Groups={d.GroupsAndSudo.Groups.Count}.");
                }

                if (!d.ActivityAndMaintenance.CanDelete || !d.ActivityAndMaintenance.CanLockOrRevokeSudo)
                {
                    return (false, $"Unexpected protection on test user: {d.ActivityAndMaintenance.ProtectionReason}");
                }

                return (true, $"All 4 tabs populated (Shells={d.Profile.AvailableShells.Count}, Groups={d.GroupsAndSudo.Groups.Count}, LastLoginSupported={d.ActivityAndMaintenance.IsLastLoginSupported}).");
            }).ConfigureAwait(false));

            // Case 3: UpdateProfileAsync & RepairHomeDirectoryAsync
            results.Add(await RunCaseAsync(3, "UpdateProfileAsync (move home) & RepairHomeDirectoryAsync", async () =>
            {
                ModuleResult<UserDetailsDto> updated = await _userService.UpdateProfileAsync(
                    new UpdateUserProfileRequest(
                        Username: TestUser,
                        DisplayName: "UTools Test Updated",
                        HomePath: MovedHome,
                        MoveHomeIfChanged: true,
                        CreateHomeIfMissing: true),
                    session,
                    ct).ConfigureAwait(false);

                if (!updated.Succeeded || updated.Value is null)
                {
                    return (false, $"UpdateProfileAsync failed: {updated.ErrorCode} {updated.ErrorMessage}");
                }

                if (updated.Value.Profile.DisplayName != "UTools Test Updated" ||
                    updated.Value.Profile.HomePath != MovedHome ||
                    !updated.Value.Profile.HomeHealth.Exists)
                {
                    return (false, $"Profile/home move mismatch: Display='{updated.Value.Profile.DisplayName}', Home='{updated.Value.Profile.HomePath}', Exists={updated.Value.Profile.HomeHealth.Exists}.");
                }

                CommandResult breakChmod = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "chmod",
                        Arguments = ["0777", "--", MovedHome],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!breakChmod.IsSuccess)
                {
                    return (false, $"Failed to break home permissions for test: {breakChmod.StdErr}");
                }

                ModuleResult<UserDetailsDto> unhealthyRes = await _userService
                    .GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);

                if (!unhealthyRes.Succeeded || unhealthyRes.Value is null || unhealthyRes.Value.Profile.HomeHealth.IsHealthy)
                {
                    return (false, "Expected HomeHealth.IsHealthy == false after chmod 0777.");
                }

                ModuleResult repairRes = await _userService.RepairHomeDirectoryAsync(TestUser, session, ct)
                    .ConfigureAwait(false);
                if (!repairRes.Succeeded)
                {
                    return (false, $"RepairHomeDirectoryAsync failed: {repairRes.ErrorCode} {repairRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> healthyRes = await _userService
                    .GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);

                if (!healthyRes.Succeeded || healthyRes.Value is null || !healthyRes.Value.Profile.HomeHealth.IsHealthy)
                {
                    return (false, $"Expected HomeHealth.IsHealthy == true after repair, got issue='{healthyRes.Value?.Profile.HomeHealth.IssueDescription}'.");
                }

                return (true, $"Profile updated, home moved to '{MovedHome}', broken 0777 detected and repaired to {healthyRes.Value.Profile.HomeHealth.OctalPermissions}.");
            }).ConfigureAwait(false));

            // Case 4: SSH keys (add, duplicate, invalid, break & repair permissions, remove)
            results.Add(await RunCaseAsync(4, "SSH keys management & RepairSshPermissionsAsync", async () =>
            {
                ModuleResult<IReadOnlyList<SshPublicKeyDto>> invalidRes = await _userService
                    .AddSshKeyAsync(TestUser, "ssh-ed25519 not-valid-base64!!! bad", session, ct)
                    .ConfigureAwait(false);

                if (invalidRes.Succeeded || invalidRes.ErrorCode != ModuleErrorCode.ValidationError)
                {
                    return (false, $"Expected ValidationError for invalid SSH key, got {invalidRes.ErrorCode}.");
                }

                ModuleResult<IReadOnlyList<SshPublicKeyDto>> addRes = await _userService
                    .AddSshKeyAsync(TestUser, testSshKey, session, ct)
                    .ConfigureAwait(false);

                if (!addRes.Succeeded || addRes.Value is null || addRes.Value.Count != 1)
                {
                    return (false, $"AddSshKeyAsync failed: {addRes.ErrorCode} {addRes.ErrorMessage}");
                }

                ModuleResult<IReadOnlyList<SshPublicKeyDto>> dupRes = await _userService
                    .AddSshKeyAsync(TestUser, testSshKey, session, ct)
                    .ConfigureAwait(false);

                if (dupRes.Succeeded || dupRes.ErrorCode != ModuleErrorCode.AlreadyExists)
                {
                    return (false, $"Expected AlreadyExists for duplicate SSH key, got {dupRes.ErrorCode}.");
                }

                string sshDir = $"{MovedHome}/.ssh";
                string authKeys = $"{sshDir}/authorized_keys";

                await _commandRunner.ExecuteAsync(
                    new CommandRequest { Executable = "chmod", Arguments = ["0755", "--", sshDir], PrivilegeMode = CommandPrivilegeMode.RequireSudo },
                    session,
                    ct).ConfigureAwait(false);
                await _commandRunner.ExecuteAsync(
                    new CommandRequest { Executable = "chmod", Arguments = ["0644", "--", authKeys], PrivilegeMode = CommandPrivilegeMode.RequireSudo },
                    session,
                    ct).ConfigureAwait(false);

                ModuleResult<UserDetailsDto> badSshDetails = await _userService
                    .GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);

                if (!badSshDetails.Succeeded || badSshDetails.Value is null || badSshDetails.Value.AuthAndSsh.SshPermissionsHealth.IsHealthy)
                {
                    return (false, "Expected SshPermissionsHealth.IsHealthy == false after chmod 0755/0644.");
                }

                ModuleResult repairSshRes = await _userService.RepairSshPermissionsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);
                if (!repairSshRes.Succeeded)
                {
                    return (false, $"RepairSshPermissionsAsync failed: {repairSshRes.ErrorCode} {repairSshRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> fixedSshDetails = await _userService
                    .GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);

                if (!fixedSshDetails.Succeeded || fixedSshDetails.Value is null ||
                    !fixedSshDetails.Value.AuthAndSsh.SshPermissionsHealth.IsHealthy ||
                    fixedSshDetails.Value.AuthAndSsh.SshPermissionsHealth.SshDirPermissions != "0700" ||
                    fixedSshDetails.Value.AuthAndSsh.SshPermissionsHealth.AuthorizedKeysPermissions != "0600")
                {
                    return (false, $"Expected healthy 0700/0600 after RepairSshPermissionsAsync, got {fixedSshDetails.Value?.AuthAndSsh.SshPermissionsHealth.SshDirPermissions}/{fixedSshDetails.Value?.AuthAndSsh.SshPermissionsHealth.AuthorizedKeysPermissions}.");
                }

                ModuleResult<IReadOnlyList<SshPublicKeyDto>> removeRes = await _userService
                    .RemoveSshKeyAsync(TestUser, 0, session, ct)
                    .ConfigureAwait(false);

                if (!removeRes.Succeeded || removeRes.Value is null || removeRes.Value.Count != 0)
                {
                    return (false, $"RemoveSshKeyAsync failed: {removeRes.ErrorCode} {removeRes.ErrorMessage}");
                }

                return (true, $"Added key ({addRes.Value[0].FingerprintOrPreview}), rejected invalid/duplicate, repaired 0755/0644 -> 0700/0600, and removed key.");
            }).ConfigureAwait(false));

            // Case 5: Password lock vs Full account lock
            results.Add(await RunCaseAsync(5, "Password lock (passwd -l/-u) vs Account lock (chage -E 0/-1)", async () =>
            {
                ModuleResult lockPassRes = await _userService.SetPasswordLoginAllowedAsync(TestUser, false, session, ct)
                    .ConfigureAwait(false);
                if (!lockPassRes.Succeeded)
                {
                    return (false, $"SetPasswordLoginAllowedAsync(false) failed: {lockPassRes.ErrorCode} {lockPassRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> afterPassLock = await _userService.GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);
                if (!afterPassLock.Succeeded || afterPassLock.Value is null ||
                    afterPassLock.Value.AuthAndSsh.PasswordStatus != PasswordStatus.LockedByPasswd ||
                    afterPassLock.Value.AuthAndSsh.IsPasswordLoginAllowed ||
                    afterPassLock.Value.Profile.IsAccountLocked)
                {
                    return (false, $"Unexpected state after password lock: PassStatus={afterPassLock.Value?.AuthAndSsh.PasswordStatus}, AccountLocked={afterPassLock.Value?.Profile.IsAccountLocked}.");
                }

                ModuleResult unlockPassRes = await _userService.SetPasswordLoginAllowedAsync(TestUser, true, session, ct)
                    .ConfigureAwait(false);
                if (!unlockPassRes.Succeeded)
                {
                    return (false, $"SetPasswordLoginAllowedAsync(true) failed: {unlockPassRes.ErrorCode} {unlockPassRes.ErrorMessage}");
                }

                ModuleResult lockAcctRes = await _userService.SetAccountLockedAsync(TestUser, true, session, ct)
                    .ConfigureAwait(false);
                if (!lockAcctRes.Succeeded)
                {
                    return (false, $"SetAccountLockedAsync(true) failed: {lockAcctRes.ErrorCode} {lockAcctRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> afterAcctLock = await _userService.GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);
                if (!afterAcctLock.Succeeded || afterAcctLock.Value is null ||
                    !afterAcctLock.Value.Profile.IsAccountLocked ||
                    afterAcctLock.Value.AuthAndSsh.EffectiveSshStatus.CanLogin)
                {
                    return (false, $"Expected IsAccountLocked==true and CanLogin==false, got Locked={afterAcctLock.Value?.Profile.IsAccountLocked}, CanLogin={afterAcctLock.Value?.AuthAndSsh.EffectiveSshStatus.CanLogin}.");
                }

                ModuleResult unlockAcctRes = await _userService.SetAccountLockedAsync(TestUser, false, session, ct)
                    .ConfigureAwait(false);
                if (!unlockAcctRes.Succeeded)
                {
                    return (false, $"SetAccountLockedAsync(false) failed: {unlockAcctRes.ErrorCode} {unlockAcctRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> afterAcctUnlock = await _userService.GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);
                if (!afterAcctUnlock.Succeeded || afterAcctUnlock.Value is null ||
                    afterAcctUnlock.Value.Profile.IsAccountLocked ||
                    afterAcctUnlock.Value.AuthAndSsh.PasswordStatus != PasswordStatus.HasPassword)
                {
                    return (false, $"Expected unlocked account with HasPassword, got Locked={afterAcctUnlock.Value?.Profile.IsAccountLocked}, PassStatus={afterAcctUnlock.Value?.AuthAndSsh.PasswordStatus}.");
                }

                return (true, "Verified independent password lock (LockedByPasswd) and full account lock (chage -E 0/-1).");
            }).ConfigureAwait(false));

            // Case 6: Sudo transitions None -> RequirePassword -> NoPassword -> None
            results.Add(await RunCaseAsync(6, "Sudo mode transitions & /etc/sudoers.d/utools-utools_u_t1", async () =>
            {
                // RequirePassword
                ModuleResult reqPassRes = await _userService.UpdateGroupsAndSudoAsync(
                    new UpdateUserGroupsRequest(TestUser, [], SudoAccessMode.RequirePassword),
                    session,
                    ct).ConfigureAwait(false);
                if (!reqPassRes.Succeeded)
                {
                    return (false, $"Switch to RequirePassword failed: {reqPassRes.ErrorCode} {reqPassRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> dReq = await _userService.GetUserDetailsAsync(TestUser, session, ct).ConfigureAwait(false);
                if (!dReq.Succeeded || dReq.Value is null ||
                    dReq.Value.GroupsAndSudo.SudoMode != SudoAccessMode.RequirePassword ||
                    dReq.Value.GroupsAndSudo.HasCustomSudoersFile)
                {
                    return (false, $"Expected RequirePassword without custom sudoers file, got {dReq.Value?.GroupsAndSudo.SudoMode}, Custom={dReq.Value?.GroupsAndSudo.HasCustomSudoersFile}.");
                }

                // NoPassword
                ModuleResult noPassRes = await _userService.UpdateGroupsAndSudoAsync(
                    new UpdateUserGroupsRequest(TestUser, [], SudoAccessMode.NoPassword),
                    session,
                    ct).ConfigureAwait(false);
                if (!noPassRes.Succeeded)
                {
                    return (false, $"Switch to NoPassword failed: {noPassRes.ErrorCode} {noPassRes.ErrorMessage}");
                }

                LinuxPathMetadata dropInMeta = await _fileAccessor
                    .GetPathMetadataAsync(SudoersDropInPath, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (!dropInMeta.Exists || dropInMeta.OctalPermissions != "0440" || dropInMeta.OwnerUid != 0 || dropInMeta.OwnerGid != 0)
                {
                    return (false, $"Unexpected sudoers drop-in metadata: Exists={dropInMeta.Exists}, Perms={dropInMeta.OctalPermissions}, Owner={dropInMeta.OwnerUid}:{dropInMeta.OwnerGid}.");
                }

                ModuleResult<UserDetailsDto> dNoPass = await _userService.GetUserDetailsAsync(TestUser, session, ct).ConfigureAwait(false);
                if (!dNoPass.Succeeded || dNoPass.Value is null ||
                    dNoPass.Value.GroupsAndSudo.SudoMode != SudoAccessMode.NoPassword ||
                    !dNoPass.Value.GroupsAndSudo.HasCustomSudoersFile)
                {
                    return (false, $"Expected NoPassword with HasCustomSudoersFile==true, got {dNoPass.Value?.GroupsAndSudo.SudoMode}, Custom={dNoPass.Value?.GroupsAndSudo.HasCustomSudoersFile}.");
                }

                // None
                ModuleResult noneRes = await _userService.UpdateGroupsAndSudoAsync(
                    new UpdateUserGroupsRequest(TestUser, [], SudoAccessMode.None),
                    session,
                    ct).ConfigureAwait(false);
                if (!noneRes.Succeeded)
                {
                    return (false, $"Switch to None failed: {noneRes.ErrorCode} {noneRes.ErrorMessage}");
                }

                LinuxPathMetadata afterDelMeta = await _fileAccessor
                    .GetPathMetadataAsync(SudoersDropInPath, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (afterDelMeta.Exists)
                {
                    return (false, $"Sudoers drop-in '{SudoersDropInPath}' still exists after switching to None.");
                }

                ModuleResult<UserDetailsDto> dNone = await _userService.GetUserDetailsAsync(TestUser, session, ct).ConfigureAwait(false);
                if (!dNone.Succeeded || dNone.Value is null ||
                    dNone.Value.GroupsAndSudo.SudoMode != SudoAccessMode.None ||
                    dNone.Value.GroupsAndSudo.HasCustomSudoersFile)
                {
                    return (false, $"Expected SudoMode.None after cleanup, got {dNone.Value?.GroupsAndSudo.SudoMode}.");
                }

                return (true, "Verified None -> RequirePassword -> NoPassword (0440 root:root visudo) -> None.");
            }).ConfigureAwait(false));

            // Case 7: Live process (sleep), DeleteUserAsync DependencyConflict, TerminateUserProcessesAsync
            results.Add(await RunCaseAsync(7, "Live process detection, DependencyConflict & TerminateUserProcessesAsync", async () =>
            {
                CommandResult spawnRes = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "/usr/sbin/runuser",
                        Arguments = ["-u", TestUser, "--", "/bin/sh", "-c", "setsid sleep 30 >/dev/null 2>&1 </dev/null &"],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!spawnRes.IsSuccess)
                {
                    return (false, $"Failed to spawn background sleep for '{TestUser}': {spawnRes.FailureKind} {spawnRes.StdErr}");
                }

                // Wait briefly for sleep process to register in procfs.
                bool foundSleep = false;
                for (int i = 0; i < 10; i++)
                {
                    ModuleResult<UserDetailsDto> details = await _userService.GetUserDetailsAsync(TestUser, session, ct).ConfigureAwait(false);
                    if (details.Succeeded && details.Value is not null &&
                        details.Value.ActivityAndMaintenance.ActiveProcesses.Any(p => p.CommandName.Contains("sleep", StringComparison.Ordinal)))
                    {
                        foundSleep = true;
                        break;
                    }

                    await Task.Delay(50, ct).ConfigureAwait(false);
                }

                if (!foundSleep)
                {
                    return (false, "Background 'sleep' process was not observed in ActiveProcesses.");
                }

                ModuleResult delBlocked = await _userService.DeleteUserAsync(
                    new DeleteUserRequest(TestUser, RemoveHomeAndMailSpool: true, ForceKillProcesses: false),
                    session,
                    ct).ConfigureAwait(false);

                if (delBlocked.Succeeded || delBlocked.ErrorCode != ModuleErrorCode.DependencyConflict)
                {
                    return (false, $"Expected DependencyConflict when deleting user with live process, got Succeeded={delBlocked.Succeeded}, Code={delBlocked.ErrorCode}.");
                }

                ModuleResult termRes = await _userService.TerminateUserProcessesAsync(TestUser, force: true, session, ct)
                    .ConfigureAwait(false);
                if (!termRes.Succeeded)
                {
                    return (false, $"TerminateUserProcessesAsync failed: {termRes.ErrorCode} {termRes.ErrorMessage}");
                }

                bool stillRunning = true;
                for (int i = 0; i < 15; i++)
                {
                    ModuleResult<UserDetailsDto> afterKill = await _userService.GetUserDetailsAsync(TestUser, session, ct).ConfigureAwait(false);
                    if (afterKill.Succeeded && afterKill.Value is not null &&
                        afterKill.Value.ActivityAndMaintenance.ActiveProcesses.Count == 0)
                    {
                        stillRunning = false;
                        break;
                    }

                    await Task.Delay(50, ct).ConfigureAwait(false);
                }

                if (stillRunning)
                {
                    return (false, "Background 'sleep' process remained active after TerminateUserProcessesAsync.");
                }

                return (true, "Detected live 'sleep', blocked DeleteUserAsync with DependencyConflict, and terminated process cleanly.");
            }).ConfigureAwait(false));

            // Case 8: Protection barriers (ProtectedResource for root, SelfLockoutPrevented for UserSession)
            results.Add(await RunCaseAsync(8, "Protection barriers (ProtectedResource & SelfLockoutPrevented)", async () =>
            {
                // Root checks (ProtectedResource)
                ModuleResult rootDel = await _userService.DeleteUserAsync(new DeleteUserRequest("root"), session, ct).ConfigureAwait(false);
                ModuleResult rootLock = await _userService.SetAccountLockedAsync("root", true, session, ct).ConfigureAwait(false);
                ModuleResult<UserDetailsDto> rootShell = await _userService.UpdateProfileAsync(
                    new UpdateUserProfileRequest("root", Shell: "/usr/sbin/nologin"), session, ct).ConfigureAwait(false);
                ModuleResult rootSudo = await _userService.UpdateGroupsAndSudoAsync(
                    new UpdateUserGroupsRequest("root", [], SudoAccessMode.None), session, ct).ConfigureAwait(false);

                if (rootDel.ErrorCode != ModuleErrorCode.ProtectedResource ||
                    rootLock.ErrorCode != ModuleErrorCode.ProtectedResource ||
                    rootShell.ErrorCode != ModuleErrorCode.ProtectedResource ||
                    rootSudo.ErrorCode != ModuleErrorCode.ProtectedResource)
                {
                    return (false, $"Expected ProtectedResource for all root ops, got: del={rootDel.ErrorCode}, lock={rootLock.ErrorCode}, shell={rootShell.ErrorCode}, sudo={rootSudo.ErrorCode}.");
                }

                // SelfLockoutPrevented checks on an active UserSession
                UserExecutionSession selfCheckSession = session;
                UserExecutionSession? tempAuthSession = null;
                bool tempPromotedTestUser = false;

                try
                {
                    if (session.Mode != ExecutionContextMode.UserSession)
                    {
                        // Elevate utools_u_t1 temporarily so we can test all SelfLockoutPrevented paths including SetGroupMembersAsync.
                        ModuleResult promoteRes = await _userService.UpdateGroupsAndSudoAsync(
                            new UpdateUserGroupsRequest(TestUser, [], SudoAccessMode.RequirePassword),
                            session,
                            ct).ConfigureAwait(false);
                        if (!promoteRes.Succeeded)
                        {
                            return (false, $"Failed to temporarily grant sudo to '{TestUser}' for SelfLockout test: {promoteRes.ErrorMessage}");
                        }

                        tempPromotedTestUser = true;
                        AuthResult authRes = await _authService.AuthenticateAsync(TestUser, testPasswordChars.AsMemory(), ct).ConfigureAwait(false);
                        if (!authRes.IsAuthenticated || authRes.Session is null)
                        {
                            authRes.Session?.Dispose();
                            return (false, $"Failed to authenticate '{TestUser}' for SelfLockout test: {authRes.FailureKind} {authRes.ErrorMessage}");
                        }

                        tempAuthSession = authRes.Session;
                        selfCheckSession = tempAuthSession;
                    }

                    ModuleResult selfDel = await _userService.DeleteUserAsync(new DeleteUserRequest(selfCheckSession.Username), selfCheckSession, ct).ConfigureAwait(false);
                    ModuleResult selfLock = await _userService.SetAccountLockedAsync(selfCheckSession.Username, true, selfCheckSession, ct).ConfigureAwait(false);
                    ModuleResult<UserDetailsDto> selfShell = await _userService.UpdateProfileAsync(
                        new UpdateUserProfileRequest(selfCheckSession.Username, Shell: "/usr/sbin/nologin"), selfCheckSession, ct).ConfigureAwait(false);
                    ModuleResult selfSudo = await _userService.UpdateGroupsAndSudoAsync(
                        new UpdateUserGroupsRequest(selfCheckSession.Username, [], SudoAccessMode.None), selfCheckSession, ct).ConfigureAwait(false);

                    // Also check SetGroupMembersAsync removing self from admin group
                    ModuleResult<IReadOnlyList<GroupDetailsDto>> groupsRes = await _groupService.GetGroupsAsync(selfCheckSession, ct).ConfigureAwait(false);
                    GroupDetailsDto? adminGroup = groupsRes.Value?.FirstOrDefault(g => g.Name == "sudo")
                        ?? groupsRes.Value?.FirstOrDefault(g => g.Name == "wheel");

                    ModuleResult? selfGroupRemove = null;
                    if (adminGroup is not null && adminGroup.SecondaryMembers.Contains(selfCheckSession.Username, StringComparer.Ordinal))
                    {
                        string[] remaining = adminGroup.SecondaryMembers
                            .Where(m => !string.Equals(m, selfCheckSession.Username, StringComparison.Ordinal))
                            .ToArray();
                        selfGroupRemove = await _groupService.SetGroupMembersAsync(adminGroup.Name, remaining, selfCheckSession, ct).ConfigureAwait(false);
                    }

                    if (selfDel.ErrorCode != ModuleErrorCode.SelfLockoutPrevented ||
                        selfLock.ErrorCode != ModuleErrorCode.SelfLockoutPrevented ||
                        selfShell.ErrorCode != ModuleErrorCode.SelfLockoutPrevented ||
                        selfSudo.ErrorCode != ModuleErrorCode.SelfLockoutPrevented ||
                        (selfGroupRemove is not null && selfGroupRemove.ErrorCode != ModuleErrorCode.SelfLockoutPrevented))
                    {
                        return (false, $"Expected SelfLockoutPrevented for '{selfCheckSession.Username}', got: del={selfDel.ErrorCode}, lock={selfLock.ErrorCode}, shell={selfShell.ErrorCode}, sudo={selfSudo.ErrorCode}, group={selfGroupRemove?.ErrorCode}.");
                    }

                    return (true, $"Verified ProtectedResource (root) and SelfLockoutPrevented ('{selfCheckSession.Username}').");
                }
                finally
                {
                    tempAuthSession?.Dispose();
                    if (tempPromotedTestUser)
                    {
                        await _userService.UpdateGroupsAndSudoAsync(
                            new UpdateUserGroupsRequest(TestUser, [], SudoAccessMode.None),
                            session,
                            CancellationToken.None).ConfigureAwait(false);
                    }
                }
            }).ConfigureAwait(false));

            // Case 9: Group lifecycle (CreateGroupAsync, SetGroupMembersAsync, PrimaryUsers block, DeleteGroupAsync)
            results.Add(await RunCaseAsync(9, "Group lifecycle & PrimaryUsers delete protection (utools_g_t1)", async () =>
            {
                ModuleResult<GroupDetailsDto> createGrp = await _groupService.CreateGroupAsync(
                    new CreateGroupRequest(TestGroup),
                    session,
                    ct).ConfigureAwait(false);

                if (!createGrp.Succeeded || createGrp.Value is null)
                {
                    return (false, $"CreateGroupAsync failed: {createGrp.ErrorCode} {createGrp.ErrorMessage}");
                }

                ModuleResult setMembers = await _groupService.SetGroupMembersAsync(TestGroup, [TestUser], session, ct)
                    .ConfigureAwait(false);
                if (!setMembers.Succeeded)
                {
                    return (false, $"SetGroupMembersAsync failed: {setMembers.ErrorCode} {setMembers.ErrorMessage}");
                }

                ModuleResult<IReadOnlyList<GroupDetailsDto>> listAfterAdd = await _groupService.GetGroupsAsync(session, ct).ConfigureAwait(false);
                GroupDetailsDto? grp = listAfterAdd.Value?.FirstOrDefault(g => g.Name == TestGroup);
                if (grp is null || !grp.SecondaryMembers.Contains(TestUser, StringComparer.Ordinal) || !grp.CanDelete)
                {
                    return (false, $"Expected '{TestUser}' in SecondaryMembers of '{TestGroup}' with CanDelete==true.");
                }

                // Temporarily make utools_g_t1 the primary group of utools_u_t1 to verify PrimaryUsers protection.
                CommandResult setPrimary = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = "/usr/sbin/usermod",
                        Arguments = ["-g", TestGroup, "--", TestUser],
                        PrivilegeMode = CommandPrivilegeMode.RequireSudo
                    },
                    session,
                    ct).ConfigureAwait(false);

                if (!setPrimary.IsSuccess)
                {
                    return (false, $"Failed to assign primary group for test: {setPrimary.StdErr}");
                }

                try
                {
                    ModuleResult<IReadOnlyList<GroupDetailsDto>> listWithPrimary = await _groupService.GetGroupsAsync(session, ct).ConfigureAwait(false);
                    GroupDetailsDto? grpWithPrimary = listWithPrimary.Value?.FirstOrDefault(g => g.Name == TestGroup);
                    if (grpWithPrimary is null ||
                        !grpWithPrimary.PrimaryUsers.Contains(TestUser, StringComparer.Ordinal) ||
                        grpWithPrimary.CanDelete)
                    {
                        return (false, $"Expected '{TestUser}' in PrimaryUsers with CanDelete==false.");
                    }

                    ModuleResult delBlocked = await _groupService.DeleteGroupAsync(TestGroup, session, ct).ConfigureAwait(false);
                    if (delBlocked.Succeeded || delBlocked.ErrorCode != ModuleErrorCode.DependencyConflict)
                    {
                        return (false, $"Expected DependencyConflict when deleting primary group, got {delBlocked.ErrorCode}.");
                    }
                }
                finally
                {
                    string restoreGid = originalPrimaryGid?.ToString(CultureInfo.InvariantCulture) ?? TestUser;
                    await _commandRunner.ExecuteAsync(
                        new CommandRequest
                        {
                            Executable = "/usr/sbin/usermod",
                            Arguments = ["-g", restoreGid, "--", TestUser],
                            PrivilegeMode = CommandPrivilegeMode.RequireSudo
                        },
                        session,
                        CancellationToken.None).ConfigureAwait(false);
                }

                ModuleResult clearMembers = await _groupService.SetGroupMembersAsync(TestGroup, [], session, ct).ConfigureAwait(false);
                if (!clearMembers.Succeeded)
                {
                    return (false, $"Clearing group members failed: {clearMembers.ErrorCode} {clearMembers.ErrorMessage}");
                }

                ModuleResult delGrp = await _groupService.DeleteGroupAsync(TestGroup, session, ct).ConfigureAwait(false);
                if (!delGrp.Succeeded)
                {
                    return (false, $"DeleteGroupAsync failed: {delGrp.ErrorCode} {delGrp.ErrorMessage}");
                }

                return (true, $"Created '{TestGroup}', tested members, verified PrimaryUsers DependencyConflict, and deleted group.");
            }).ConfigureAwait(false));

            // Case 10: DeleteUserAsync with RemoveHomeAndMailSpool
            results.Add(await RunCaseAsync(10, "DeleteUserAsync & cleanup verification (utools_u_t1)", async () =>
            {
                ModuleResult delRes = await _userService.DeleteUserAsync(
                    new DeleteUserRequest(TestUser, RemoveHomeAndMailSpool: true, ForceKillProcesses: true),
                    session,
                    ct).ConfigureAwait(false);

                if (!delRes.Succeeded)
                {
                    return (false, $"DeleteUserAsync failed: {delRes.ErrorCode} {delRes.ErrorMessage}");
                }

                ModuleResult<UserDetailsDto> afterDel = await _userService.GetUserDetailsAsync(TestUser, session, ct)
                    .ConfigureAwait(false);
                if (afterDel.Succeeded || afterDel.ErrorCode != ModuleErrorCode.NotFound)
                {
                    return (false, $"Expected NotFound after deleting '{TestUser}', got Succeeded={afterDel.Succeeded}, Code={afterDel.ErrorCode}.");
                }

                LinuxPathMetadata homeMeta = await _fileAccessor
                    .GetPathMetadataAsync(MovedHome, session, CommandPrivilegeMode.RequireSudo, ct)
                    .ConfigureAwait(false);
                if (homeMeta.Exists)
                {
                    return (false, $"Moved home directory '{MovedHome}' still exists after userdel -r.");
                }

                return (true, $"Deleted '{TestUser}', removed '{MovedHome}', and verified NotFound.");
            }).ConfigureAwait(false));
        }
        finally
        {
            Array.Clear(testPasswordChars);
            await BestEffortCleanupAsync(session).ConfigureAwait(false);
        }

        int passed = results.Count(r => r.Passed);
        int failed = results.Count - passed;
        return new SelfTestOutput(
            AllPassed: failed == 0,
            TotalCases: results.Count,
            PassedCases: passed,
            FailedCases: failed,
            Cases: results);
    }

    private async Task BestEffortCleanupAsync(UserExecutionSession session)
    {
        try
        {
            await _userService.TerminateUserProcessesAsync(TestUser, force: true, session, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }

        try
        {
            await _userService.DeleteUserAsync(
                new DeleteUserRequest(TestUser, RemoveHomeAndMailSpool: true, ForceKillProcesses: true),
                session,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }

        try
        {
            await _fileAccessor.DeleteFileAsync(
                SudoersDropInPath,
                session,
                CommandPrivilegeMode.RequireSudo,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }

        try
        {
            await _groupService.DeleteGroupAsync(TestGroup, session, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static string BuildSyntheticEd25519PublicKey(string comment)
    {
        const string keyType = "ssh-ed25519";
        byte[] typeBytes = Encoding.ASCII.GetBytes(keyType);
        byte[] pubBytes = new byte[32];
        for (int i = 0; i < pubBytes.Length; i++)
        {
            pubBytes[i] = (byte)(i + 17);
        }

        // OpenSSH wire format: [uint32 len][typeBytes][uint32 32][32-byte pubkey]
        byte[] blob = new byte[4 + typeBytes.Length + 4 + pubBytes.Length];
        blob[3] = (byte)typeBytes.Length;
        typeBytes.CopyTo(blob, 4);
        blob[4 + typeBytes.Length + 3] = (byte)pubBytes.Length;
        pubBytes.CopyTo(blob, 8 + typeBytes.Length);

        return $"{keyType} {Convert.ToBase64String(blob)} {comment}";
    }

    private static async Task<SelfTestCaseOutput> RunCaseAsync(
        int id,
        string name,
        Func<Task<(bool Passed, string Details)>> action)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            (bool passed, string details) = await action().ConfigureAwait(false);
            sw.Stop();
            return new SelfTestCaseOutput(id, name, passed, Math.Round(sw.Elapsed.TotalMilliseconds, 2), details);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new SelfTestCaseOutput(
                id,
                name,
                false,
                Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                $"Unhandled exception: {ex.GetType().Name}: {ex.Message}");
        }
    }
}
