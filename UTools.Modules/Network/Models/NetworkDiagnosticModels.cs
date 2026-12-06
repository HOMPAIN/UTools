namespace UTools.Modules.Network;

/// <summary>
/// Request parameters for streaming ICMP ping diagnostics.
/// </summary>
public sealed record PingRequest(
    string Target,
    int Count = 4,
    int TimeoutSeconds = 2,
    int? PacketSizeBytes = null,
    string? SourceInterface = null,
    bool? ForceIpv6 = null);

/// <summary>
/// Request parameters for streaming traceroute / tracepath diagnostics.
/// </summary>
public sealed record TracerouteRequest(
    string Target,
    int MaxHops = 30,
    int WaitSeconds = 2,
    bool ResolveHostnames = false,
    bool? ForceIpv6 = null,
    bool PreferTracepath = false);

/// <summary>
/// Request parameters for DNS record lookup diagnostics.
/// </summary>
public sealed record DnsLookupRequest(
    string Query,
    string RecordType = "A",
    string? DnsServer = null);

/// <summary>
/// Request parameters for measuring TCP port reachability and connection latency.
/// </summary>
public sealed record TcpCheckRequest(
    string Host,
    int Port,
    int TimeoutMs = 3000);

/// <summary>
/// Represents an incremental output chunk emitted during a streaming network diagnostic command.
/// </summary>
public sealed record DiagnosticStreamChunk(
    DiagnosticToolKind Tool,
    string Text,
    bool IsStdErr,
    DateTimeOffset TimestampUtc);

/// <summary>
/// Represents a single parsed DNS answer record.
/// </summary>
public sealed record DnsRecordEntry(
    string Name,
    string RecordType,
    int? TtlSeconds,
    string Value);

/// <summary>
/// Represents the completed result of a DNS lookup query.
/// </summary>
public sealed record DnsLookupResult(
    string Query,
    string RecordType,
    string? DnsServerUsed,
    string ToolUsed,
    double ElapsedMs,
    IReadOnlyList<DnsRecordEntry> Records,
    string RawOutput);

/// <summary>
/// Represents the completed result of an in-process TCP port connectivity check.
/// </summary>
public sealed record TcpCheckResult(
    string Host,
    int Port,
    bool Reachable,
    string? ResolvedAddress,
    double LatencyMs,
    string? ErrorMessage);

/// <summary>
/// Summarizes the completion of a streaming diagnostic command (ping or traceroute/tracepath).
/// </summary>
public sealed record DiagnosticCommandSummary(
    DiagnosticToolKind ToolUsed,
    int ExitCode,
    double ElapsedMs,
    bool Succeeded,
    string? ErrorMessage);
