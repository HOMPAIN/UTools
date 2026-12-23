using Microsoft.AspNetCore.Components.Server.Circuits;

namespace UTools.Web.Services;

/// <summary>
/// Scoped Blazor Server circuit handler reporting connection and auth state to <see cref="UToolsLifecycleMonitor"/>.
/// </summary>
public sealed class UToolsCircuitHandler : CircuitHandler, IDisposable
{
    private readonly WebSessionState _sessionState;
    private readonly UToolsLifecycleMonitor _lifecycleMonitor;
    private string? _circuitId;
    private bool _isConnected;

    public UToolsCircuitHandler(WebSessionState sessionState, UToolsLifecycleMonitor lifecycleMonitor)
    {
        _sessionState = sessionState;
        _lifecycleMonitor = lifecycleMonitor;
        _sessionState.Changed += OnSessionChanged;
    }

    public override Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        _circuitId = circuit.Id;
        _isConnected = true;
        PushState();
        return Task.CompletedTask;
    }

    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        _circuitId = circuit.Id;
        _isConnected = true;
        PushState();
        return Task.CompletedTask;
    }

    public override Task OnConnectionDownAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        _circuitId = circuit.Id;
        _isConnected = false;
        PushState();
        return Task.CompletedTask;
    }

    public override Task OnCircuitClosedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        _isConnected = false;
        _lifecycleMonitor.RemoveCircuit(circuit.Id);
        return Task.CompletedTask;
    }

    private void OnSessionChanged() => PushState();

    private void PushState()
    {
        if (!string.IsNullOrEmpty(_circuitId))
        {
            _lifecycleMonitor.UpdateCircuitState(_circuitId, _isConnected, _sessionState.IsAuthenticated);
        }
    }

    public void Dispose()
    {
        _sessionState.Changed -= OnSessionChanged;
        if (!string.IsNullOrEmpty(_circuitId))
        {
            _lifecycleMonitor.RemoveCircuit(_circuitId);
        }
    }
}
