namespace SecretKit.Infisical.Internal;

internal enum InfisicalNativeOperationKind
{
    Standard,
    RestoreEnvironment,
    ListFolders,
    MoveFolder,
    UpdateFolders,
    ReadImportedSecrets,
    ListValidationRules
}

internal readonly record struct InfisicalNativeOperation
{
    internal required HttpMethod Method { get; init; }
    internal InfisicalNativeOperationKind Kind { get; init; }
    internal bool HardDelete { get; init; }
    internal bool Recursive { get; init; }
    internal DateTimeOffset? LastSecretModified { get; init; }

    public override string ToString() => "[InfisicalNativeOperation]";
}
