using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Network;

/// <summary>
/// Provides streaming and structured Linux network diagnostic operations without extra third-party packages.
/// </summary>
public interface INetworkDiagnosticService
{
    Task<ModuleResult<DiagnosticCommandSummary>> PingAsync(
        PingRequest request,
        UserExecutionSession session,
        Action<DiagnosticStreamChunk> onChunk,
        CancellationToken ct = default);

    Task<ModuleResult<DiagnosticCommandSummary>> TracerouteAsync(
        TracerouteRequest request,
        UserExecutionSession session,
        Action<DiagnosticStreamChunk> onChunk,
        CancellationToken ct = default);

    Task<ModuleResult<DnsLookupResult>> DnsLookupAsync(
        DnsLookupRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<TcpCheckResult>> CheckTcpPortAsync(
        TcpCheckRequest request,
        CancellationToken ct = default);
}
