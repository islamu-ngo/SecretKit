namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned native Azure SQL definition inputs, separate from Azure Key Vault or local database access.</summary>
public sealed class NativeAzureSqlDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies database/master creation statements, credentials and explicitly selected TLS/gateway/password options.</summary>
    public NativeAzureSqlDefinitionProfile(string host, int port, string username, string password,
        string database, string creation, string masterCreation, string revocation,
        string? masterDatabase = null, string? renewal = null, string? ca = null,
        NativeGatewayOptions? gateway = null, NativePasswordRequirements? passwordRequirements = null,
        bool? sslEnabled = null)
        : base(InfisicalDynamicProvider.AzureSqlDatabase, host, port, username, password, database, creation, revocation, renewal, ca)
    {
        Text(field: "masterCreationStatement", value: masterCreation, allowEmpty: true); Optional(field: "masterDatabase", value: masterDatabase);
        Options(gateway); PasswordRequirements(passwordRequirements);
        if (sslEnabled is { } enabled) Flag("sslEnabled", enabled);
    }
}
