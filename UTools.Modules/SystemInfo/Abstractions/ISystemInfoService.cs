using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.SystemInfo;

/// <summary>
/// Read-only service providing system identity, hardware overview, live resource metrics, root filesystem, graphics, and network summary.
/// </summary>
public interface ISystemInfoService
{
    Task<ModuleResult<SystemInfoSnapshotDto>> GetSnapshotAsync(
        UserExecutionSession session,
        bool forceStaticRefresh = false,
        CancellationToken ct = default);
}
