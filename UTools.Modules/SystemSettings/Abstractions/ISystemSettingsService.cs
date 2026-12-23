using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.SystemSettings;

/// <summary>
/// Tracks long-running system settings operations so OneShot lifecycle shutdown waits for completion.
/// </summary>
public interface ISystemBackgroundActivityTracker
{
    int ActiveOperationsCount { get; }

    IReadOnlyList<string> GetActiveOperations();
}

/// <summary>
/// Provides user-space inspection and privileged configuration for miscellaneous Linux system settings.
/// </summary>
public interface ISystemSettingsService : ISystemBackgroundActivityTracker
{
    Task<ModuleResult<SystemSettingsSnapshotDto>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetSshServiceEnabledAsync(
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateSshConfigAsync(
        SshConfigUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateLocaleAsync(
        LocaleUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetTimezoneAsync(
        string timezone,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetNtpSettingsAsync(
        TimeNtpUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SyncTimeNowAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetManualDateTimeAsync(
        ManualDateTimeUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ConfigureSwapAsync(
        SwapConfigureRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetSwappinessAsync(
        int swappiness,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateJournaldSettingsAsync(
        JournaldUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> VacuumJournalAsync(
        int? targetMaxMegabytes,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateCoredumpSettingsAsync(
        CoredumpUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ClearCoredumpsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ExecutePowerActionAsync(
        SystemPowerAction action,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<UToolsPanelUpdateResultDto>> UpdateUToolsPanelSettingsAsync(
        UToolsPanelUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);
}
