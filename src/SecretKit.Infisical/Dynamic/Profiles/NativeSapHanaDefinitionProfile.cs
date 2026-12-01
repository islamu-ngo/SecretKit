namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned SAP HANA definition fields with optional renewal and CA inputs.</summary>
public sealed class NativeSapHanaDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies connection credentials and native lifecycle statements; no database action occurs locally.</summary>
    public NativeSapHanaDefinitionProfile(string host, int port, string username, string password,
        string creation, string revocation, string? renewal = null, string? ca = null)
        : base(InfisicalDynamicProvider.SapHana, host, port, username, password, null, creation, revocation, renewal, ca) { }
}
