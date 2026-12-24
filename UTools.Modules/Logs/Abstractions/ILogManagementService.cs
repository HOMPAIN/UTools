using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Logs;

/// <summary>
/// Provides user-space viewing, filtering, AI-friendly ZIP export, and privileged configuration
/// for systemd-journald logs and systemd-coredump crash dumps.
/// </summary>
public interface ILogManagementService
{
    int ActiveOperationsCount { get; }

    IReadOnlyList<string> GetActiveOperations();

    Task<ModuleResult<LogsWorkspaceDto>> GetWorkspaceAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<LogQueryResultDto>> QueryLogsAsync(
        LogQueryRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<LogContextResultDto>> GetEntryContextAsync(
        LogContextRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<CoredumpEntryDto>>> GetCoredumpsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<CoredumpDetailsDto>> GetCoredumpDetailsAsync(
        int pid,
        DateTimeOffset? timestampUtc,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateJournaldSettingsAsync(
        JournaldSettingsUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> VacuumJournalAsync(
        int? targetMaxMegabytes,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateCoredumpSettingsAsync(
        CoredumpSettingsUpdateRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ClearCoredumpsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<LogArchiveMetaDto>> BuildExportArchiveAsync(
        LogArchiveExportRequest request,
        Stream destination,
        UserExecutionSession session,
        CancellationToken ct = default);
}
