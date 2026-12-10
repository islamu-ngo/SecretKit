namespace SecretKit.Core;

/// <summary>Describes the possible effect of an operation independently of its transport.</summary>
public enum SecretOperationSemantics
{
    /// <summary>The operation may change provider state and must not be replayed.</summary>
    MayMutate = 0,
    /// <summary>The operation is observational. This alone does not authorize retries.</summary>
    ReadOnly = 1
}
