using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;
using UTools.CommandRunner.Session;
using UTools.Modules.Common;
using UTools.Modules.Network.Internal;

namespace UTools.Modules.Network;

/// <summary>
/// Executes streaming ping/traceroute/tracepath diagnostics, DNS lookups, and in-process TCP port checks without extra packages.
/// </summary>
public sealed class LinuxNetworkDiagnosticService : INetworkDiagnosticService
{
    private readonly ILinuxCommandRunner _commandRunner;

    public LinuxNetworkDiagnosticService(ILinuxCommandRunner commandRunner)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        _commandRunner = commandRunner;
    }

    public async Task<ModuleResult<DiagnosticCommandSummary>> PingAsync(
        PingRequest request,
        UserExecutionSession session,
        Action<DiagnosticStreamChunk> onChunk,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(onChunk);

        if (!NetworkValidators.ValidateDiagnosticTarget(request.Target, out string target, out string? targetError))
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(ModuleErrorCode.ValidationError, targetError!);
        }

        if (request.Count is < 1 or > 20)
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(
                ModuleErrorCode.ValidationError,
                "Количество ICMP-пакетов (Count) должно быть в диапазоне 1..20.");
        }

        if (request.TimeoutSeconds is < 1 or > 10)
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(
                ModuleErrorCode.ValidationError,
                "Таймаут ожидания ответа (TimeoutSeconds) должен быть в диапазоне 1..10 сек.");
        }

        if (request.PacketSizeBytes.HasValue && request.PacketSizeBytes.Value is < 16 or > 1472)
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(
                ModuleErrorCode.ValidationError,
                "Размер пакета (PacketSizeBytes) должен быть в диапазоне 16..1472 байт.");
        }

        string? validatedSourceIf = null;
        if (!string.IsNullOrWhiteSpace(request.SourceInterface))
        {
            if (!NetworkValidators.ValidateInterfaceName(request.SourceInterface, out validatedSourceIf, out string? ifErr))
            {
                return ModuleResult<DiagnosticCommandSummary>.Fail(ModuleErrorCode.ValidationError, ifErr!);
            }
        }

        var args = new List<string>();
        if (request.ForceIpv6 == true)
        {
            args.Add("-6");
        }
        else if (request.ForceIpv6 == false)
        {
            args.Add("-4");
        }

        args.Add("-c");
        args.Add(request.Count.ToString(CultureInfo.InvariantCulture));
        args.Add("-W");
        args.Add(request.TimeoutSeconds.ToString(CultureInfo.InvariantCulture));

        if (request.PacketSizeBytes.HasValue)
        {
            args.Add("-s");
            args.Add(request.PacketSizeBytes.Value.ToString(CultureInfo.InvariantCulture));
        }

        if (!string.IsNullOrEmpty(validatedSourceIf))
        {
            args.Add("-I");
            args.Add(validatedSourceIf);
        }

        args.Add("--");
        args.Add(target);

        string pingExe = NetworkSystemParsers.ResolveSystemBinary("ping", "/usr/bin/ping", "/bin/ping");
        (string execExe, IReadOnlyList<string> execArgs) = WrapWithStdbufIfAvailable(pingExe, args);
        TimeSpan totalTimeout = TimeSpan.FromSeconds(request.Count * request.TimeoutSeconds + 15);

        var sw = Stopwatch.StartNew();
        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = execExe,
                Arguments = execArgs,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = totalTimeout,
                OnOutput = chunk => SafeInvokeChunk(onChunk, DiagnosticToolKind.Ping, chunk)
            },
            session,
            ct).ConfigureAwait(false);
        sw.Stop();

        if (result.FailureKind is CommandFailureKind.TimedOut or CommandFailureKind.Cancelled or CommandFailureKind.CommandNotFound)
        {
            return ModuleResult<DiagnosticCommandSummary>.FromCommandResult(result, "Не удалось выполнить команду ping.");
        }

        string? errorMsg = result.IsSuccess
            ? null
            : ModuleResult.ExtractDiagnostic(result.StdErr, result.StdOut, $"ping завершился с кодом {result.ExitCode}.");

        return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
            DiagnosticToolKind.Ping,
            result.ExitCode,
            Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            result.IsSuccess,
            errorMsg));
    }

    public async Task<ModuleResult<DiagnosticCommandSummary>> TracerouteAsync(
        TracerouteRequest request,
        UserExecutionSession session,
        Action<DiagnosticStreamChunk> onChunk,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(onChunk);

        if (!NetworkValidators.ValidateDiagnosticTarget(request.Target, out string target, out string? targetError))
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(ModuleErrorCode.ValidationError, targetError!);
        }

        if (request.MaxHops is < 1 or > 64)
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(
                ModuleErrorCode.ValidationError,
                "Максимальное число переходов (MaxHops) должно быть в диапазоне 1..64.");
        }

        if (request.WaitSeconds is < 1 or > 10)
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(
                ModuleErrorCode.ValidationError,
                "Время ожидания ответа на хопе (WaitSeconds) должно быть в диапазоне 1..10 сек.");
        }

        TimeSpan timeout = TimeSpan.FromSeconds(Math.Min(120, Math.Max(20, request.MaxHops * request.WaitSeconds + 10)));

        if (!request.PreferTracepath)
        {
            string? traceroutePath = NetworkSystemParsers.FindExistingLinuxBinary(
                "/usr/bin/traceroute",
                "/usr/sbin/traceroute",
                "/bin/traceroute",
                "/sbin/traceroute");

            if (traceroutePath is not null)
            {
                var tracerouteArgs = new List<string>();
                if (request.ForceIpv6 == true)
                {
                    tracerouteArgs.Add("-6");
                }
                else if (request.ForceIpv6 == false)
                {
                    tracerouteArgs.Add("-4");
                }

                if (!request.ResolveHostnames)
                {
                    tracerouteArgs.Add("-n");
                }

                tracerouteArgs.Add("-m");
                tracerouteArgs.Add(request.MaxHops.ToString(CultureInfo.InvariantCulture));
                tracerouteArgs.Add("-w");
                tracerouteArgs.Add(request.WaitSeconds.ToString(CultureInfo.InvariantCulture));
                tracerouteArgs.Add("--");
                tracerouteArgs.Add(target);

                (string trExe, IReadOnlyList<string> trArgs) = WrapWithStdbufIfAvailable(traceroutePath, tracerouteArgs);

                var trSw = Stopwatch.StartNew();
                CommandResult trResult = await _commandRunner.ExecuteAsync(
                    new CommandRequest
                    {
                        Executable = trExe,
                        Arguments = trArgs,
                        PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                        WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                        ForceEnglishLocale = true,
                        Timeout = timeout,
                        OnOutput = chunk => SafeInvokeChunk(onChunk, DiagnosticToolKind.Traceroute, chunk)
                    },
                    session,
                    ct).ConfigureAwait(false);
                trSw.Stop();

                if (trResult.FailureKind != CommandFailureKind.CommandNotFound)
                {
                    if (trResult.FailureKind == CommandFailureKind.TimedOut)
                    {
                        return ModuleResult<DiagnosticCommandSummary>.Fail(
                            ModuleErrorCode.TimedOut,
                            "Превышено время ожидания ответа traceroute.");
                    }

                    if (trResult.FailureKind == CommandFailureKind.Cancelled)
                    {
                        return ModuleResult<DiagnosticCommandSummary>.FromCommandResult(trResult, "Трассировка маршрута отменена.");
                    }

                    string? trErr = trResult.IsSuccess
                        ? null
                        : ModuleResult.ExtractDiagnostic(trResult.StdErr, trResult.StdOut, $"Traceroute завершился с кодом {trResult.ExitCode}.");

                    return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
                        DiagnosticToolKind.Traceroute,
                        trResult.ExitCode,
                        Math.Round(trSw.Elapsed.TotalMilliseconds, 1),
                        trResult.IsSuccess,
                        trErr));
                }
            }

            return await RunIcmpTracerouteAsync(request, target, session, onChunk, ct).ConfigureAwait(false);
        }

        var tracepathArgs = new List<string>();
        if (request.ForceIpv6 == true)
        {
            tracepathArgs.Add("-6");
        }
        else if (request.ForceIpv6 == false)
        {
            tracepathArgs.Add("-4");
        }

        if (!request.ResolveHostnames)
        {
            tracepathArgs.Add("-n");
        }

        tracepathArgs.Add("-m");
        tracepathArgs.Add(request.MaxHops.ToString(CultureInfo.InvariantCulture));
        tracepathArgs.Add("--");
        tracepathArgs.Add(target);

        string tracepathExe = NetworkSystemParsers.ResolveSystemBinary(
            "tracepath",
            "/usr/bin/tracepath",
            "/usr/sbin/tracepath",
            "/bin/tracepath",
            "/sbin/tracepath");
        (string tpExe, IReadOnlyList<string> tpArgs) = WrapWithStdbufIfAvailable(tracepathExe, tracepathArgs);

        var sw = Stopwatch.StartNew();
        CommandResult result = await _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = tpExe,
                Arguments = tpArgs,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = timeout,
                OnOutput = chunk => SafeInvokeChunk(onChunk, DiagnosticToolKind.Tracepath, chunk)
            },
            session,
            ct).ConfigureAwait(false);
        sw.Stop();

        if (result.FailureKind == CommandFailureKind.CommandNotFound)
        {
            return ModuleResult<DiagnosticCommandSummary>.FromCommandResult(
                result,
                "Утилита tracepath недоступна на хосте.");
        }

        if (result.FailureKind == CommandFailureKind.TimedOut)
        {
            return ModuleResult<DiagnosticCommandSummary>.Fail(
                ModuleErrorCode.TimedOut,
                "Превышено время ожидания ответа tracepath (часть промежуточных узлов фильтрует UDP-пробы).");
        }

        if (result.FailureKind == CommandFailureKind.Cancelled)
        {
            return ModuleResult<DiagnosticCommandSummary>.FromCommandResult(
                result,
                "Трассировка маршрута отменена.");
        }

        string? errorMsg = result.IsSuccess
            ? null
            : ModuleResult.ExtractDiagnostic(result.StdErr, result.StdOut, $"Tracepath завершился с кодом {result.ExitCode}.");

        return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
            DiagnosticToolKind.Tracepath,
            result.ExitCode,
            Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            result.IsSuccess,
            errorMsg));
    }

    public async Task<ModuleResult<DnsLookupResult>> DnsLookupAsync(
        DnsLookupRequest request,
        UserExecutionSession session,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(session);

        if (!NetworkValidators.ValidateDiagnosticTarget(request.Query, out string query, out string? queryErr))
        {
            return ModuleResult<DnsLookupResult>.Fail(ModuleErrorCode.ValidationError, queryErr!);
        }

        if (!NetworkValidators.ValidateDnsRecordType(request.RecordType, out string recordType, out string? typeErr))
        {
            return ModuleResult<DnsLookupResult>.Fail(ModuleErrorCode.ValidationError, typeErr!);
        }

        string? dnsServer = null;
        if (!string.IsNullOrWhiteSpace(request.DnsServer))
        {
            if (!NetworkValidators.ValidateIpAddress(request.DnsServer, out IPAddress serverIp, out _, out string? srvErr))
            {
                return ModuleResult<DnsLookupResult>.Fail(ModuleErrorCode.ValidationError, srvErr!);
            }

            dnsServer = serverIp.ToString();
        }

        var sw = Stopwatch.StartNew();

        // 1. Try dig (full record-type and custom DNS server support)
        string digExe = NetworkSystemParsers.ResolveSystemBinary("dig", "/usr/bin/dig", "/bin/dig");
        var digArgs = new List<string>();
        if (dnsServer is not null)
        {
            digArgs.Add("@" + dnsServer);
        }

        digArgs.Add("+noall");
        digArgs.Add("+answer");
        digArgs.Add("+comments");

        if (recordType == "PTR" && NetworkValidators.ValidateIpAddress(query, out _, out _, out _))
        {
            digArgs.Add("-x");
            digArgs.Add(query);
        }
        else
        {
            digArgs.Add("-t");
            digArgs.Add(recordType);
            digArgs.Add("--");
            digArgs.Add(query);
        }

        CommandResult digResult = await RunLookupCommandAsync(digExe, digArgs, session, ct).ConfigureAwait(false);
        if (digResult.FailureKind != CommandFailureKind.CommandNotFound)
        {
            sw.Stop();
            if (!digResult.IsSuccess)
            {
                return ModuleResult<DnsLookupResult>.FromCommandResult(digResult, "Ошибка выполнения DNS-запроса (dig).");
            }

            IReadOnlyList<DnsRecordEntry> parsedDig = NetworkSystemParsers.ParseDigOutput(digResult.StdOut);
            return ModuleResult<DnsLookupResult>.Ok(new DnsLookupResult(
                query,
                recordType,
                dnsServer,
                "dig",
                Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                parsedDig,
                digResult.StdOut.Trim()));
        }

        // 2. Try resolvectl query when no custom DNS server is specified
        if (dnsServer is null)
        {
            string resolvectlExe = NetworkSystemParsers.ResolveSystemBinary("resolvectl", "/usr/bin/resolvectl", "/bin/resolvectl");
            CommandResult resolvectlResult = await RunLookupCommandAsync(
                resolvectlExe,
                ["query", $"--type={recordType}", "--", query],
                session,
                ct).ConfigureAwait(false);

            if (resolvectlResult.IsSuccess)
            {
                sw.Stop();
                IReadOnlyList<DnsRecordEntry> records = NetworkSystemParsers.ParseResolvectlQueryOutput(
                    resolvectlResult.StdOut,
                    query,
                    recordType);
                return ModuleResult<DnsLookupResult>.Ok(new DnsLookupResult(
                    query,
                    recordType,
                    null,
                    "resolvectl",
                    Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    records,
                    resolvectlResult.StdOut.Trim()));
            }
        }

        // 3. Try nslookup
        string nslookupExe = NetworkSystemParsers.ResolveSystemBinary("nslookup", "/usr/bin/nslookup", "/bin/nslookup");
        var nslookupArgs = new List<string> { $"-type={recordType}", query };
        if (dnsServer is not null)
        {
            nslookupArgs.Add(dnsServer);
        }

        CommandResult nslookupResult = await RunLookupCommandAsync(nslookupExe, nslookupArgs, session, ct).ConfigureAwait(false);
        if (nslookupResult.FailureKind != CommandFailureKind.CommandNotFound)
        {
            sw.Stop();
            if (!nslookupResult.IsSuccess)
            {
                return ModuleResult<DnsLookupResult>.FromCommandResult(nslookupResult, "Ошибка выполнения DNS-запроса (nslookup).");
            }

            IReadOnlyList<DnsRecordEntry> records = NetworkSystemParsers.ParseNslookupOutput(nslookupResult.StdOut, query, recordType);
            return ModuleResult<DnsLookupResult>.Ok(new DnsLookupResult(
                query,
                recordType,
                dnsServer,
                "nslookup",
                Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                records,
                nslookupResult.StdOut.Trim()));
        }

        // 4. Built-in getent / .NET resolver fallback for A/AAAA/ANY without custom DNS server
        if (dnsServer is null && recordType is "A" or "AAAA" or "ANY")
        {
            try
            {
                IPAddress[] addresses = await Dns.GetHostAddressesAsync(query, ct).ConfigureAwait(false);
                sw.Stop();

                var entries = new List<DnsRecordEntry>();
                foreach (IPAddress addr in addresses)
                {
                    bool isV6 = addr.AddressFamily == AddressFamily.InterNetworkV6;
                    if ((recordType == "A" && isV6) || (recordType == "AAAA" && !isV6))
                    {
                        continue;
                    }

                    entries.Add(new DnsRecordEntry(query, isV6 ? "AAAA" : "A", null, addr.ToString()));
                }

                string raw = string.Join('\n', entries.Select(e => $"{e.Name} {e.RecordType} {e.Value}"));
                return ModuleResult<DnsLookupResult>.Ok(new DnsLookupResult(
                    query,
                    recordType,
                    null,
                    "dotnet-dns",
                    Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    entries,
                    raw));
            }
            catch (OperationCanceledException)
            {
                return ModuleResult<DnsLookupResult>.Fail(ModuleErrorCode.Cancelled, "DNS-запрос отменён.");
            }
            catch (Exception ex)
            {
                return ModuleResult<DnsLookupResult>.Fail(ModuleErrorCode.CommandFailed, $"Ошибка DNS-разрешения '{query}': {ex.Message}");
            }
        }

        return ModuleResult<DnsLookupResult>.Fail(
            ModuleErrorCode.CommandFailed,
            $"Ни dig, ни nslookup не установлены на хосте для запроса типа {recordType}{(dnsServer is not null ? $" к серверу {dnsServer}" : string.Empty)}.");
    }

    public async Task<ModuleResult<TcpCheckResult>> CheckTcpPortAsync(
        TcpCheckRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!NetworkValidators.ValidateDiagnosticTarget(request.Host, out string host, out string? hostErr))
        {
            return ModuleResult<TcpCheckResult>.Fail(ModuleErrorCode.ValidationError, hostErr!);
        }

        if (!NetworkValidators.ValidateTcpPort(request.Port, out string? portErr))
        {
            return ModuleResult<TcpCheckResult>.Fail(ModuleErrorCode.ValidationError, portErr!);
        }

        if (request.TimeoutMs is < 200 or > 15000)
        {
            return ModuleResult<TcpCheckResult>.Fail(
                ModuleErrorCode.ValidationError,
                "Таймаут TCP-проверки (TimeoutMs) должен быть в диапазоне 200..15000 мс.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(request.TimeoutMs));

        var sw = Stopwatch.StartNew();
        try
        {
            IPAddress[] targets;
            if (IPAddress.TryParse(host, out IPAddress? directIp))
            {
                targets = [directIp];
            }
            else
            {
                targets = await Dns.GetHostAddressesAsync(host, timeoutCts.Token).ConfigureAwait(false);
            }

            if (targets.Length == 0)
            {
                sw.Stop();
                return ModuleResult<TcpCheckResult>.Ok(new TcpCheckResult(
                    host,
                    request.Port,
                    Reachable: false,
                    ResolvedAddress: null,
                    LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    ErrorMessage: $"Не удалось разрешить IP-адрес для '{host}'."));
            }

            string? lastError = null;
            string? resolved = null;
            foreach (IPAddress targetIp in targets)
            {
                resolved = targetIp.ToString();
                using var socket = new Socket(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(targetIp, request.Port, timeoutCts.Token).ConfigureAwait(false);
                    sw.Stop();

                    string remoteAddr = (socket.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? resolved;
                    return ModuleResult<TcpCheckResult>.Ok(new TcpCheckResult(
                        host,
                        request.Port,
                        Reachable: true,
                        ResolvedAddress: remoteAddr,
                        LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                        ErrorMessage: null));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException)
                {
                    sw.Stop();
                    return ModuleResult<TcpCheckResult>.Ok(new TcpCheckResult(
                        host,
                        request.Port,
                        Reachable: false,
                        ResolvedAddress: resolved,
                        LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                        ErrorMessage: $"Превышен таймаут подключения ({request.TimeoutMs} мс)."));
                }
                catch (Exception ex)
                {
                    lastError = ex.Message;
                }
            }

            sw.Stop();
            return ModuleResult<TcpCheckResult>.Ok(new TcpCheckResult(
                host,
                request.Port,
                Reachable: false,
                ResolvedAddress: resolved,
                LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                ErrorMessage: lastError ?? "Соединение отклонено."));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return ModuleResult<TcpCheckResult>.Fail(ModuleErrorCode.Cancelled, "TCP-проверка отменена.");
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return ModuleResult<TcpCheckResult>.Ok(new TcpCheckResult(
                host,
                request.Port,
                Reachable: false,
                ResolvedAddress: null,
                LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                ErrorMessage: $"Превышен таймаут ({request.TimeoutMs} мс)."));
        }
        catch (Exception ex)
        {
            sw.Stop();
            return ModuleResult<TcpCheckResult>.Ok(new TcpCheckResult(
                host,
                request.Port,
                Reachable: false,
                ResolvedAddress: null,
                LatencyMs: Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                ErrorMessage: ex.Message));
        }
    }

    private async Task<ModuleResult<DiagnosticCommandSummary>> RunIcmpTracerouteAsync(
        TracerouteRequest request,
        string target,
        UserExecutionSession session,
        Action<DiagnosticStreamChunk> onChunk,
        CancellationToken ct)
    {
        string pingExe = NetworkSystemParsers.ResolveSystemBinary("ping", "/usr/bin/ping", "/bin/ping");
        string? targetIp = IPAddress.TryParse(target, out IPAddress? directIp) ? directIp.ToString() : null;
        TimeSpan hopTimeout = TimeSpan.FromSeconds(request.WaitSeconds + 8);
        var totalSw = Stopwatch.StartNew();

        SafeInvokeChunk(
            onChunk,
            DiagnosticToolKind.IcmpTraceroute,
            new CommandOutputChunk(
                $"ICMP-трассировка к {target}{(targetIp is null ? string.Empty : $" ({targetIp})")} (макс. {request.MaxHops} переходов, таймаут {request.WaitSeconds} с):\n",
                false));

        for (int ttl = 1; ttl <= request.MaxHops; ttl++)
        {
            if (ct.IsCancellationRequested)
            {
                return ModuleResult<DiagnosticCommandSummary>.Fail(ModuleErrorCode.Cancelled, "Трассировка маршрута отменена.");
            }

            string probeTarget = targetIp ?? target;
            var hopArgs = new List<string>();
            if (request.ForceIpv6 == true)
            {
                hopArgs.Add("-6");
            }
            else if (request.ForceIpv6 == false)
            {
                hopArgs.Add("-4");
            }

            if (!request.ResolveHostnames)
            {
                hopArgs.Add("-n");
            }

            hopArgs.Add("-c");
            hopArgs.Add("1");
            hopArgs.Add("-W");
            hopArgs.Add(request.WaitSeconds.ToString(CultureInfo.InvariantCulture));
            hopArgs.Add("-t");
            hopArgs.Add(ttl.ToString(CultureInfo.InvariantCulture));
            hopArgs.Add("--");
            hopArgs.Add(probeTarget);

            (string execExe, IReadOnlyList<string> execArgs) = WrapWithStdbufIfAvailable(pingExe, hopArgs);

            var hopSw = Stopwatch.StartNew();
            CommandResult hopRes = await _commandRunner.ExecuteAsync(
                new CommandRequest
                {
                    Executable = execExe,
                    Arguments = execArgs,
                    PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                    WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                    ForceEnglishLocale = true,
                    Timeout = hopTimeout
                },
                session,
                ct).ConfigureAwait(false);
            hopSw.Stop();

            if (hopRes.FailureKind == CommandFailureKind.CommandNotFound)
            {
                return ModuleResult<DiagnosticCommandSummary>.FromCommandResult(hopRes, "Утилита ping недоступна на хосте.");
            }

            if (hopRes.FailureKind == CommandFailureKind.Cancelled || ct.IsCancellationRequested)
            {
                return ModuleResult<DiagnosticCommandSummary>.Fail(ModuleErrorCode.Cancelled, "Трассировка маршрута отменена.");
            }

            if (targetIp is null && TryExtractPingTargetIp(hopRes.StdOut, out string? parsedTargetIp))
            {
                targetIp = parsedTargetIp;
                if (!string.Equals(targetIp, target, StringComparison.OrdinalIgnoreCase))
                {
                    SafeInvokeChunk(
                        onChunk,
                        DiagnosticToolKind.IcmpTraceroute,
                        new CommandOutputChunk($"Разрешённый адрес цели: {targetIp}\n", false));
                }
            }

            HopProbeResult probe = ParsePingHopOutcome(hopRes.StdOut, hopRes.StdErr, hopRes.ExitCode, targetIp ?? target, hopSw.Elapsed.TotalMilliseconds);
            switch (probe.Kind)
            {
                case HopProbeKind.Reached:
                    SafeInvokeChunk(
                        onChunk,
                        DiagnosticToolKind.IcmpTraceroute,
                        new CommandOutputChunk($"{ttl,2}  {probe.Node}  {probe.RttText}  [достигнут]\n", false));
                    totalSw.Stop();
                    return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
                        DiagnosticToolKind.IcmpTraceroute,
                        0,
                        Math.Round(totalSw.Elapsed.TotalMilliseconds, 1),
                        Succeeded: true,
                        ErrorMessage: null));

                case HopProbeKind.Intermediate:
                    SafeInvokeChunk(
                        onChunk,
                        DiagnosticToolKind.IcmpTraceroute,
                        new CommandOutputChunk($"{ttl,2}  {probe.Node}  {probe.RttText}\n", false));
                    break;

                case HopProbeKind.Unreachable:
                    SafeInvokeChunk(
                        onChunk,
                        DiagnosticToolKind.IcmpTraceroute,
                        new CommandOutputChunk($"{ttl,2}  {probe.Node}  [недостижим: {probe.Detail}]\n", false));
                    totalSw.Stop();
                    return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
                        DiagnosticToolKind.IcmpTraceroute,
                        hopRes.ExitCode != 0 ? hopRes.ExitCode : 1,
                        Math.Round(totalSw.Elapsed.TotalMilliseconds, 1),
                        Succeeded: false,
                        ErrorMessage: probe.Detail));

                case HopProbeKind.FatalError:
                    SafeInvokeChunk(
                        onChunk,
                        DiagnosticToolKind.IcmpTraceroute,
                        new CommandOutputChunk(probe.Detail + "\n", true));
                    totalSw.Stop();
                    return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
                        DiagnosticToolKind.IcmpTraceroute,
                        hopRes.ExitCode != 0 ? hopRes.ExitCode : 1,
                        Math.Round(totalSw.Elapsed.TotalMilliseconds, 1),
                        Succeeded: false,
                        ErrorMessage: probe.Detail));

                default:
                    SafeInvokeChunk(
                        onChunk,
                        DiagnosticToolKind.IcmpTraceroute,
                        new CommandOutputChunk($"{ttl,2}  *  превышен интервал ожидания\n", false));
                    if (ct.IsCancellationRequested)
                    {
                        return ModuleResult<DiagnosticCommandSummary>.Fail(ModuleErrorCode.Cancelled, "Трассировка маршрута отменена.");
                    }
                    break;
            }
        }

        totalSw.Stop();
        SafeInvokeChunk(
            onChunk,
            DiagnosticToolKind.IcmpTraceroute,
            new CommandOutputChunk($"Трассировка завершена: узел {target} не достигнут за {request.MaxHops} переходов.\n", false));

        return ModuleResult<DiagnosticCommandSummary>.Ok(new DiagnosticCommandSummary(
            DiagnosticToolKind.IcmpTraceroute,
            1,
            Math.Round(totalSw.Elapsed.TotalMilliseconds, 1),
            Succeeded: false,
            ErrorMessage: $"Цель '{target}' не достигнута за {request.MaxHops} переходов."));
    }

    private static (string Executable, IReadOnlyList<string> Arguments) WrapWithStdbufIfAvailable(
        string executable,
        IReadOnlyList<string> arguments)
    {
        string? stdbufExe = NetworkSystemParsers.FindExistingLinuxBinary("/usr/bin/stdbuf", "/bin/stdbuf");
        if (string.IsNullOrEmpty(stdbufExe))
        {
            return (executable, arguments);
        }

        var wrappedArgs = new List<string>(arguments.Count + 3) { "-oL", "-eL", executable };
        wrappedArgs.AddRange(arguments);
        return (stdbufExe, wrappedArgs);
    }

    private static bool TryExtractPingTargetIp(string? stdOut, out string? targetIp)
    {
        targetIp = null;
        if (string.IsNullOrWhiteSpace(stdOut))
        {
            return false;
        }

        foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (!line.StartsWith("PING ", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int bytesIdx = line.IndexOf(" 56", StringComparison.Ordinal);
            if (bytesIdx < 0)
            {
                bytesIdx = line.IndexOf(" data bytes", StringComparison.OrdinalIgnoreCase);
            }

            string header = bytesIdx > 0 ? line[..bytesIdx] : line;
            int closeIdx = header.LastIndexOf(')');
            while (closeIdx > 0)
            {
                int openIdx = header.LastIndexOf('(', closeIdx - 1);
                if (openIdx < 0)
                {
                    break;
                }

                string candidate = header[(openIdx + 1)..closeIdx].Trim();
                int pctIdx = candidate.IndexOf('%');
                string ipOnly = pctIdx > 0 ? candidate[..pctIdx] : candidate;
                if (IPAddress.TryParse(ipOnly, out _))
                {
                    targetIp = candidate;
                    return true;
                }

                closeIdx = header.LastIndexOf(')', closeIdx - 1);
            }
        }

        return false;
    }

    private static HopProbeResult ParsePingHopOutcome(
        string? stdOut,
        string? stdErr,
        int exitCode,
        string fallbackTarget,
        double probeElapsedMs)
    {
        string latencyFallback = $"{probeElapsedMs.ToString("0.1", CultureInfo.InvariantCulture)} ms";

        if (!string.IsNullOrWhiteSpace(stdOut))
        {
            foreach (string rawLine in stdOut.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.Trim();

                int bytesFromIdx = line.IndexOf(" bytes from ", StringComparison.OrdinalIgnoreCase);
                if (bytesFromIdx >= 0)
                {
                    string afterFrom = line[(bytesFromIdx + " bytes from ".Length)..];
                    int sepIdx = afterFrom.IndexOf(": ", StringComparison.Ordinal);
                    if (sepIdx < 0)
                    {
                        sepIdx = afterFrom.IndexOf(" icmp_seq", StringComparison.OrdinalIgnoreCase);
                    }

                    string endpoint = sepIdx > 0 ? afterFrom[..sepIdx].Trim() : fallbackTarget;
                    string rttText = TryExtractPingTimeText(line) ?? latencyFallback;
                    return new HopProbeResult(HopProbeKind.Reached, endpoint, rttText, string.Empty);
                }

                if (line.StartsWith("From ", StringComparison.OrdinalIgnoreCase))
                {
                    string afterFrom = line["From ".Length..].Trim();
                    int icmpSeqIdx = afterFrom.IndexOf(" icmp_seq", StringComparison.OrdinalIgnoreCase);
                    string router = icmpSeqIdx > 0 ? afterFrom[..icmpSeqIdx].Trim() : ExtractRouterPrefix(afterFrom);

                    if (line.Contains("Time to live exceeded", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("Hop limit", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("Time exceeded", StringComparison.OrdinalIgnoreCase))
                    {
                        string rttText = TryExtractPingTimeText(line) ?? latencyFallback;
                        return new HopProbeResult(HopProbeKind.Intermediate, router, rttText, string.Empty);
                    }

                    if (line.Contains("Unreachable", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("Prohibited", StringComparison.OrdinalIgnoreCase))
                    {
                        string detail = ExtractUnreachableDetail(afterFrom, router);
                        return new HopProbeResult(HopProbeKind.Unreachable, router, string.Empty, detail);
                    }
                }
            }
        }

        if (exitCode == 0)
        {
            return new HopProbeResult(HopProbeKind.Reached, fallbackTarget, latencyFallback, string.Empty);
        }

        if (!string.IsNullOrWhiteSpace(stdErr))
        {
            string trimmedErr = stdErr.Trim();
            if (trimmedErr.Contains("unreachable", StringComparison.OrdinalIgnoreCase))
            {
                return new HopProbeResult(HopProbeKind.Unreachable, "*", string.Empty, trimmedErr);
            }

            if (string.IsNullOrWhiteSpace(stdOut))
            {
                return new HopProbeResult(HopProbeKind.FatalError, "*", string.Empty, trimmedErr);
            }
        }

        return new HopProbeResult(HopProbeKind.Timeout, "*", string.Empty, string.Empty);
    }

    private static string? TryExtractPingTimeText(string line)
    {
        int timeIdx = line.IndexOf("time=", StringComparison.OrdinalIgnoreCase);
        bool lessThan = false;
        if (timeIdx < 0)
        {
            timeIdx = line.IndexOf("time<", StringComparison.OrdinalIgnoreCase);
            lessThan = timeIdx >= 0;
        }

        if (timeIdx < 0)
        {
            return null;
        }

        string rest = line[(timeIdx + 5)..].TrimStart();
        int spaceIdx = rest.IndexOf(' ');
        if (spaceIdx <= 0)
        {
            return null;
        }

        string numPart = rest[..spaceIdx];
        string prefix = lessThan ? "<" : string.Empty;
        return $"{prefix}{numPart} ms";
    }

    private static string ExtractRouterPrefix(string afterFrom)
    {
        int spaceIdx = afterFrom.IndexOf(' ');
        return spaceIdx > 0 ? afterFrom[..spaceIdx].Trim() : afterFrom;
    }

    private static string ExtractUnreachableDetail(string afterFrom, string router)
    {
        int seqIdx = afterFrom.IndexOf("icmp_seq=", StringComparison.OrdinalIgnoreCase);
        if (seqIdx >= 0)
        {
            int afterSeqSpace = afterFrom.IndexOf(' ', seqIdx);
            if (afterSeqSpace > 0 && afterSeqSpace + 1 < afterFrom.Length)
            {
                return afterFrom[(afterSeqSpace + 1)..].Trim();
            }
        }

        if (afterFrom.Length > router.Length)
        {
            return afterFrom[router.Length..].Trim();
        }

        return afterFrom;
    }

    private enum HopProbeKind
    {
        Timeout,
        Intermediate,
        Reached,
        Unreachable,
        FatalError
    }

    private readonly record struct HopProbeResult(
        HopProbeKind Kind,
        string Node,
        string RttText,
        string Detail);

    private Task<CommandResult> RunLookupCommandAsync(
        string executable,
        IReadOnlyList<string> args,
        UserExecutionSession session,
        CancellationToken ct)
    {
        return _commandRunner.ExecuteAsync(
            new CommandRequest
            {
                Executable = executable,
                Arguments = args,
                PrivilegeMode = CommandPrivilegeMode.CurrentProcess,
                WorkingDirectory = OperatingSystem.IsLinux() ? "/" : null,
                ForceEnglishLocale = true,
                Timeout = TimeSpan.FromSeconds(15)
            },
            session,
            ct);
    }

    private static void SafeInvokeChunk(
        Action<DiagnosticStreamChunk> onChunk,
        DiagnosticToolKind tool,
        CommandOutputChunk raw)
    {
        if (string.IsNullOrEmpty(raw.Text))
        {
            return;
        }

        try
        {
            onChunk(new DiagnosticStreamChunk(tool, raw.Text, raw.IsStdErr, DateTimeOffset.UtcNow));
        }
        catch
        {
            // Never allow UI stream callback failures to crash background command execution.
        }
    }
}
