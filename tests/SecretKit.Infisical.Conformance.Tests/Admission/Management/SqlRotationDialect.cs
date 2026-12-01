using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Conformance.Tests;

// These bindings select SDK operations, not provider credentials or backend witnesses.
internal sealed class SqlRotationDialect
{
    private SqlRotationDialect() { }

    internal required InfisicalRotationProfile Profile { get; init; }
    internal required string NativeType { get; init; }
    internal required string ListSubsetOperation { get; init; }
    internal required string OptionsSubsetOperation { get; init; }
    internal required string NestedUpdatePrefix { get; init; }
    internal required Func<string, SqlSecretRotationCreation, ManagementRequest<SqlSecretRotationSummary>> Create { get; init; }
    internal required Func<string, InfisicalRotationAddress, ManagementRequest<SqlSecretRotationSummary>> Get { get; init; }
    internal required Func<string, string, string, string, string, ManagementRequest<SqlSecretRotationSummary>> GetByName { get; init; }
    internal required Func<string, InfisicalRotationAddress, SqlSecretRotationUpdate, ManagementRequest<SqlSecretRotationSummary>> Update { get; init; }
    internal required Func<string, InfisicalRotationAddress, bool?, bool?, ManagementRequest<SqlSecretRotationSummary>> Delete { get; init; }
    internal required Func<string, InfisicalRotationAddress, SqlSecretRotationMove, ManagementRequest<SqlSecretRotationSummary>> Move { get; init; }
    internal required Func<string, string, ManagementRequest<SqlSecretRotationList>> List { get; init; }
    internal required Func<string, string, ManagementRequest<SqlSecretRotationList>> ListSubset { get; init; }
    internal required Func<string, ManagementRequest<SqlSecretRotationOptions>> OptionsSubset { get; init; }
    internal required Func<string, InfisicalRotationAddress, ManagementRequest<SqlGeneratedCredentials>> GetGeneratedCredentials { get; init; }
    internal required Func<string, InfisicalRotationAddress, ManagementRequest<SqlCredentialCheckAcknowledgement>> CheckCredentials { get; init; }

    internal static SqlRotationDialect Postgres { get; } = new()
    {
        Profile = InfisicalRotationProfile.PostgresCredentials,
        NativeType = "postgres-credentials",
        ListSubsetOperation = nameof(PostgresSecretRotationOperations.ListPostgresSubset),
        OptionsSubsetOperation = nameof(PostgresSecretRotationOperations.PostgresOptionsSubset),
        NestedUpdatePrefix = "PostgresRotation",
        Create = PostgresSecretRotationOperations.Create,
        Get = PostgresSecretRotationOperations.Get,
        GetByName = PostgresSecretRotationOperations.GetByName,
        Update = PostgresSecretRotationOperations.Update,
        Delete = PostgresSecretRotationOperations.Delete,
        Move = PostgresSecretRotationOperations.Move,
        List = PostgresSecretRotationOperations.List,
        ListSubset = PostgresSecretRotationOperations.ListPostgresSubset,
        OptionsSubset = PostgresSecretRotationOperations.PostgresOptionsSubset,
        GetGeneratedCredentials = PostgresSecretRotationOperations.GetGeneratedCredentials,
        CheckCredentials = PostgresSecretRotationOperations.CheckCredentials
    };

    internal static SqlRotationDialect MySql { get; } = new()
    {
        Profile = InfisicalRotationProfile.MysqlCredentials,
        NativeType = "mysql-credentials",
        ListSubsetOperation = nameof(MySqlSecretRotationOperations.ListMySqlSubset),
        OptionsSubsetOperation = nameof(MySqlSecretRotationOperations.MySqlOptionsSubset),
        NestedUpdatePrefix = "MySqlRotation",
        Create = MySqlSecretRotationOperations.Create,
        Get = MySqlSecretRotationOperations.Get,
        GetByName = MySqlSecretRotationOperations.GetByName,
        Update = MySqlSecretRotationOperations.Update,
        Delete = MySqlSecretRotationOperations.Delete,
        Move = MySqlSecretRotationOperations.Move,
        List = MySqlSecretRotationOperations.List,
        ListSubset = MySqlSecretRotationOperations.ListMySqlSubset,
        OptionsSubset = MySqlSecretRotationOperations.MySqlOptionsSubset,
        GetGeneratedCredentials = MySqlSecretRotationOperations.GetGeneratedCredentials,
        CheckCredentials = MySqlSecretRotationOperations.CheckCredentials
    };

    internal static SqlRotationDialect MsSql { get; } = new()
    {
        Profile = InfisicalRotationProfile.MssqlCredentials,
        NativeType = "mssql-credentials",
        ListSubsetOperation = nameof(MsSqlSecretRotationOperations.ListMsSqlSubset),
        OptionsSubsetOperation = nameof(MsSqlSecretRotationOperations.MsSqlOptionsSubset),
        NestedUpdatePrefix = "MsSqlRotation",
        Create = MsSqlSecretRotationOperations.Create,
        Get = MsSqlSecretRotationOperations.Get,
        GetByName = MsSqlSecretRotationOperations.GetByName,
        Update = MsSqlSecretRotationOperations.Update,
        Delete = MsSqlSecretRotationOperations.Delete,
        Move = MsSqlSecretRotationOperations.Move,
        List = MsSqlSecretRotationOperations.List,
        ListSubset = MsSqlSecretRotationOperations.ListMsSqlSubset,
        OptionsSubset = MsSqlSecretRotationOperations.MsSqlOptionsSubset,
        GetGeneratedCredentials = MsSqlSecretRotationOperations.GetGeneratedCredentials,
        CheckCredentials = MsSqlSecretRotationOperations.CheckCredentials
    };
}
