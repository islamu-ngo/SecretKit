using SecretKit.Core;

namespace SecretKit.Infisical.Internal.Dynamic;

internal enum DefinitionPermit { Child, Exclusive, Cleanup }

// One parent authority per client/definition UUID. Children retain this state; the
// parent never retains children or material. Permits span operations, not monitor locks.
internal sealed class InfisicalDefinitionLifecycle(DynamicDefinitionName name)
{
    internal Lock Gate { get; } = new();
    private DynamicDefinitionName _currentName = name;
    private int _activeChildPermits;
    private bool _exclusive;
    private InfisicalLeaseLocalState _materialState;

    // Caller holds Gate before consulting this state or a child's lease/material gate.
    internal InfisicalLeaseLocalState MaterialState => _materialState;
    internal bool CanUse => !_exclusive && _materialState == InfisicalLeaseLocalState.Active;

    internal SecretErrorCode? Begin(DynamicDefinitionName? selectedName, DefinitionPermit permit)
    {
        lock (Gate)
        {
            if (selectedName is not null && selectedName != _currentName)
                return SecretErrorCode.Invalid;
            if (_materialState == InfisicalLeaseLocalState.Revoked)
                return SecretErrorCode.Invalid;
            if (_exclusive || (permit == DefinitionPermit.Exclusive && _activeChildPermits != 0))
                return SecretErrorCode.Conflict;
            if (_materialState == InfisicalLeaseLocalState.EffectUnknown && permit != DefinitionPermit.Cleanup)
                return SecretErrorCode.Unknown;
            if (permit == DefinitionPermit.Exclusive) _exclusive = true;
            else _activeChildPermits++;
            return null;
        }
    }

    internal void EndChild()
    {
        lock (Gate) { _activeChildPermits--; }
    }

    internal void EndExclusive(InfisicalDynamicMutationReceipt receipt, DynamicDefinitionName? newName, bool deleted)
    {
        lock (Gate)
        {
            if (receipt.Evidence == DispatchEvidence.PossiblyDispatched)
                _materialState = InfisicalLeaseLocalState.EffectUnknown;
            else if (receipt.Evidence == DispatchEvidence.Applied)
            {
                if (deleted) _materialState = InfisicalLeaseLocalState.Revoked;
                else if (newName is not null) _currentName = newName;
            }
            _exclusive = false;
        }
    }
}
