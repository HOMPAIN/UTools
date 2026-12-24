using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Services;

/// <summary>
/// Manages systemd services, timers, boot diagnostics, drop-in overrides, and UTools-managed custom services.
/// </summary>
public interface IServiceManagementService
{
    Task<ModuleResult<ServicesWorkspaceSnapshotDto>> GetWorkspaceSnapshotAsync(
        UserExecutionSession session,
        bool includeTemplates = false,
        CancellationToken ct = default);

    Task<ModuleResult<ServiceDetailsDto>> GetServiceDetailsAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<ServiceLogsDto>> GetServiceLogsAsync(
        ServiceLogQueryRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<TimerSummaryDto>>> GetTimersAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<BootAnalysisDto>> GetBootAnalysisAsync(
        UserExecutionSession session,
        bool includeCriticalChain = false,
        CancellationToken ct = default);

    Task<ModuleResult<string>> GetBootCriticalChainAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> ControlServiceAsync(
        ServiceControlRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<ServiceOverrideConfigDto>> GetServiceOverrideAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SaveServiceOverrideAsync(
        SaveServiceOverrideRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> RemoveServiceOverrideAsync(
        string unitName,
        bool restartAfterRemove,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<CustomServiceSpecDto>> GetCustomServiceSpecAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SaveCustomServiceAsync(
        SaveCustomServiceRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> DeleteCustomServiceAsync(
        string unitName,
        UserExecutionSession session,
        CancellationToken ct = default);
}
