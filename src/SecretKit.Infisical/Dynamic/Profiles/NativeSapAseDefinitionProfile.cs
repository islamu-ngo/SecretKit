namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned SAP ASE definition fields for provider-side lifecycle statements.</summary>
public sealed class NativeSapAseDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies explicit connection, credential, creation and revocation inputs.</summary>
    public NativeSapAseDefinitionProfile(string host, int port, string username, string password,
        string database, string creation, string revocation)
        : base(InfisicalDynamicProvider.SapAse, host, port, username, password, database, creation, revocation, null, null) { }
}
