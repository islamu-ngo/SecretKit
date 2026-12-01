using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

// The single implementation behind the three native SQL credential rotation families.
// Dialects differ only by fixed wire constants, so requests, intent binding and strict
// response parsing are identical for PostgreSQL, MySQL and Microsoft SQL Server.
internal sealed class SqlSecretRotationFamily
{
    private const string IdPrefix = "infisical.";

    internal static readonly SqlSecretRotationFamily Postgres =
        new("postgres", "PostgreSQL", InfisicalRotationProfile.PostgresCredentials);
    internal static readonly SqlSecretRotationFamily MySql =
        new("mysql", "MySQL", InfisicalRotationProfile.MysqlCredentials);
    internal static readonly SqlSecretRotationFamily MsSql =
        new("mssql", "Microsoft SQL Server", InfisicalRotationProfile.MssqlCredentials);

    private readonly string _label;
    private readonly string _operationProfile;
    private readonly InfisicalRotationProfile _profile;

    private SqlSecretRotationFamily(string app, string label, InfisicalRotationProfile profile)
    {
        App = app;
        CredentialType = app + "-credentials";
        OptionName = label + " Credentials";
        Path = "/api/v2/secret-rotations/" + CredentialType;
        _label = label;
        _operationProfile = "v2.secret.rotations." + app + ".credentials";
        _profile = profile;
    }

    internal string App { get; }
    internal string CredentialType { get; }
    internal string OptionName { get; }
    internal string Path { get; }

    internal ManagementRequest<SqlSecretRotationList> List<TWire>(Func<string, HttpRequestMessage> build, string organizationId, string projectId) where TWire : class, ISqlRotationEvidence
    {
        ManagementJson.Text(projectId);
        return Request<SqlSecretRotationList, TWire>(IdPrefix + "get." + _operationProfile,
            _ => build(projectId),
            HttpMethod.Get, Path + "?projectId=" + Uri.EscapeDataString(projectId),
            new(organizationId, projectId), null, root => ReadList(root, projectId, false), false);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Get<TWire>(Func<string, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(IdPrefix + "get." + _operationProfile + ".by.rotationId",
            _ => build(address.RotationId),
            HttpMethod.Get, RotationPath(address),
            SelectionTarget(organizationId, address), null,
            root => Read(root, address), false);

    internal ManagementRequest<SqlSecretRotationSummary> GetByName<TWire>(Func<string, string, string, string, HttpRequestMessage> build, string organizationId, string projectId,
        string environment, string secretPath, string rotationName) where TWire : class, ISqlRotationEvidence
    {
        string query = NameQuery(projectId, environment, secretPath);
        return Request<SqlSecretRotationSummary, TWire>(IdPrefix + "get." + _operationProfile + ".rotation.name.by.rotationName",
            _ => build(rotationName, projectId, environment, secretPath),
            HttpMethod.Get,
            Path + "/rotation-name/" + ManagementJson.Escape(rotationName) + query,
            NameTarget(organizationId, projectId, environment, secretPath, rotationName), null,
            root => new(RotationObject(root), this, projectId, name: rotationName,
                environment: environment, secretPath: secretPath), false);
    }

    internal static ManagementTarget NameTarget(string organizationId, string projectId, string environment,
        string secretPath, string rotationName) =>
        new(organizationId, projectId, rotationName, NameQuery(projectId, environment, secretPath));

    internal ManagementRequest<SqlSecretRotationSummary> Create<TWire>(Func<HttpContent, HttpRequestMessage> build, string organizationId, SqlSecretRotationCreation creation) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(creation);
        return Request<SqlSecretRotationSummary, TWire>(IdPrefix + "post." + _operationProfile,
            body => build(body!),
            HttpMethod.Post, Path, CreationTarget(organizationId, creation), creation.Write,
            root => new(RotationObject(root), this, creation.ProjectId, name: creation.Name,
                environment: creation.Environment, secretPath: creation.SecretPath, connectionId: creation.ConnectionId));
    }

    internal ManagementTarget CreationTarget(string organizationId, SqlSecretRotationCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return BodyTarget(organizationId, creation.ProjectId, creation.Name, "", creation.Write);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Update<TWire>(Func<string, HttpContent, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address,
        SqlSecretRotationUpdate update) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(update);
        return Request<SqlSecretRotationSummary, TWire>(IdPrefix + "patch." + _operationProfile + ".by.rotationId",
            body => build(address.RotationId, body!),
            HttpMethod.Patch, RotationPath(address),
            UpdateTarget(organizationId, address, update), update.Write, root => Read(root, address));
    }

    internal ManagementTarget UpdateTarget(string organizationId, InfisicalRotationAddress address,
        SqlSecretRotationUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        RotationPath(address);
        return BodyTarget(organizationId, address.ProjectId, address.RotationId, Coordinates(address), update.Write);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Delete<TWire>(Func<string, string?, string?, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address,
        bool? deleteSecrets, bool? revokeGeneratedCredentials) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(IdPrefix + "delete." + _operationProfile + ".by.rotationId",
            _ => build(address.RotationId, Flag(deleteSecrets), Flag(revokeGeneratedCredentials)),
            HttpMethod.Delete,
            RotationPath(address) + DeleteQuery(deleteSecrets, revokeGeneratedCredentials),
            DeletionTarget(organizationId, address, deleteSecrets, revokeGeneratedCredentials), null,
            root => Read(root, address));

    internal ManagementTarget DeletionTarget(string organizationId, InfisicalRotationAddress address,
        bool? deleteSecrets, bool? revokeGeneratedCredentials)
    {
        RotationPath(address);
        return new(organizationId, address.ProjectId, address.RotationId,
            Coordinates(address) + DeleteQuery(deleteSecrets, revokeGeneratedCredentials));
    }

    internal ManagementRequest<SqlCredentialCheckAcknowledgement> CheckCredentials(string organizationId,
        InfisicalRotationAddress address)
    {
        return _profile switch
        {
            InfisicalRotationProfile.PostgresCredentials =>
                Create<CheckPostgreSQLCredentialsRotationCredentialsResult>(ManagementWire.CheckPostgreSQLCredentialsRotationCredentials),
            InfisicalRotationProfile.MysqlCredentials =>
                Create<CheckMySQLCredentialsRotationCredentialsResult>(ManagementWire.CheckMySQLCredentialsRotationCredentials),
            InfisicalRotationProfile.MssqlCredentials =>
                Create<CheckMicrosoftSQLServerCredentialsRotationCredentialsResult>(ManagementWire.CheckMicrosoftSQLServerCredentialsRotationCredentials),
            _ => throw new InvalidOperationException("Unsupported SQL rotation family.")
        };

        ManagementRequest<SqlCredentialCheckAcknowledgement> Create<TWire>(Func<string, HttpRequestMessage> build)
            where TWire : class, IWireResponse =>
            ManagementRequest<SqlCredentialCheckAcknowledgement>.CreateNoContent<TWire>(
                IdPrefix + "post." + _operationProfile + ".by.rotationId.check.credentials",
                () => build(address.RotationId), HttpMethod.Post,
                RotationPath(address) + "/check-credentials", SelectionTarget(organizationId, address), static () => new());
    }

    internal ManagementRequest<SqlGeneratedCredentials> GetGeneratedCredentials<TWire>(Func<string, HttpRequestMessage> build, string organizationId,
        InfisicalRotationAddress address) where TWire : class, ISqlRotationEvidence =>
        Request<SqlGeneratedCredentials, TWire>(IdPrefix + "get." + _operationProfile + ".by.rotationId.generated.credentials",
            _ => build(address.RotationId),
            HttpMethod.Get,
            RotationPath(address) + "/generated-credentials", SelectionTarget(organizationId, address), null,
            root => new(root, this, address.RotationId), false);

    internal ManagementRequest<SqlSecretRotationSummary> Move<TWire>(Func<string, HttpContent, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address,
        SqlSecretRotationMove move) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(move);
        return Request<SqlSecretRotationSummary, TWire>(IdPrefix + "post." + _operationProfile + ".by.rotationId.move",
            body => build(address.RotationId, body!),
            HttpMethod.Post, RotationPath(address) + "/move",
            MoveTarget(organizationId, address, move), move.Write,
            root => new(RotationObject(root), this, address.ProjectId, address.RotationId,
                environment: move.DestinationEnvironment, secretPath: move.DestinationSecretPath));
    }

    internal ManagementTarget MoveTarget(string organizationId, InfisicalRotationAddress address, SqlSecretRotationMove move)
    {
        ArgumentNullException.ThrowIfNull(move);
        RotationPath(address);
        return BodyTarget(organizationId, address.ProjectId, address.RotationId, Coordinates(address), move.Write);
    }

    internal ManagementTarget SelectionTarget(string organizationId, InfisicalRotationAddress address)
    {
        RotationPath(address);
        return new(organizationId, address.ProjectId, address.RotationId, Coordinates(address));
    }

    internal ManagementRequest<SqlSecretRotationList> ListSubset(string organizationId, string projectId)
    {
        ManagementJson.Text(projectId);
        return Request<SqlSecretRotationList, ListSecretRotationsEvidence>("infisical.get.v2.secret.rotations",
            _ => ManagementWire.ListSecretRotations(projectId),
            HttpMethod.Get,
            "/api/v2/secret-rotations?projectId=" + Uri.EscapeDataString(projectId),
            new(organizationId, projectId, secondaryId: CredentialType + "-subset"), null,
            root => ReadList(root, projectId, true), false, new ListSecretRotationsEvidence.Reader(CredentialType));
    }

    internal ManagementRequest<SqlSecretRotationOptions> OptionsSubset(string organizationId) =>
        Request<SqlSecretRotationOptions, ListSecretRotationOptionsEvidence>("infisical.get.v2.secret.rotations.options",
            static _ => ManagementWire.ListSecretRotationOptions(),
            HttpMethod.Get, "/api/v2/secret-rotations/options",
            new(organizationId, secondaryId: CredentialType + "-subset"), null, root =>
            {
                root.RequireClosed();
                var result = new List<SqlSecretRotationOption>();
                try
                {
                    foreach (var item in root.SecretRotationOptions.Required)
                        if (item.Type.Required == CredentialType) result.Add(new(item, this));
                    return new(_profile, result);
                }
                catch { foreach (var item in result) item.Dispose(); throw; }
            }, false, new ListSecretRotationOptionsEvidence.Reader(CredentialType));

    private SqlSecretRotationList ReadList(SqlRotationWire root, string projectId, bool subset)
    {
        root.RequireClosed();
        var result = new List<SqlSecretRotationSummary>();
        try
        {
            foreach (var item in root.SecretRotations.Required)
                if (!subset || item.Type.Required == CredentialType) result.Add(new(item, this, projectId));
            return new(result, !subset);
        }
        catch { foreach (var item in result) item.Dispose(); throw; }
    }

    private SqlSecretRotationSummary Read(SqlRotationWire root, InfisicalRotationAddress address) =>
        new(RotationObject(root), this, address.ProjectId, address.RotationId,
            environment: address.Environment, secretPath: address.Folder);

    private static SqlRotationWire RotationObject(SqlRotationWire root)
    {
        root.RequireClosed();
        return root.SecretRotation.Required;
    }

    private static ManagementRequest<T> Request<T, TWire>(string id, Func<HttpContent?, HttpRequestMessage> build,
        HttpMethod method, string path, ManagementTarget target, Action<Utf8JsonWriter>? write,
        Func<SqlRotationWire, T> project, bool mutation = true, System.Text.Json.Serialization.JsonConverter<TWire>? reader = null)
        where T : class, IDisposable where TWire : class, ISqlRotationEvidence =>
        ManagementRequest<T>.Create<TWire>(id, build, method, path, target, write, (wire, scope) =>
        {
            T result = project(wire.Body);
            scope.Transfer();
            return result;
        }, mutation, reader: reader);

    private string RotationPath(InfisicalRotationAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Profile != _profile)
            throw new ArgumentException($"A {_label} rotation address is required.");
        return Path + "/" + address.RotationId;
    }

    private static string Coordinates(InfisicalRotationAddress address) =>
        "environment=" + Uri.EscapeDataString(address.Environment!) + "&secretPath=" + Uri.EscapeDataString(address.Folder!);

    private static string NameQuery(string projectId, string environment, string secretPath)
    {
        ManagementJson.Text(projectId);
        ManagementJson.Text(environment);
        ManagementJson.Text(secretPath);
        return "?projectId=" + Uri.EscapeDataString(projectId) + "&environment=" + Uri.EscapeDataString(environment) +
            "&secretPath=" + Uri.EscapeDataString(secretPath);
    }

    private static string? Flag(bool? value) => value is { } selected ? selected ? "true" : "false" : null;

    private static string DeleteQuery(bool? secrets, bool? revoke)
    {
        var parts = new List<string>(2);
        if (Flag(secrets) is { } delete) parts.Add("deleteSecrets=" + delete);
        if (Flag(revoke) is { } credentials) parts.Add("revokeGeneratedCredentials=" + credentials);
        return parts.Count == 0 ? "" : "?" + string.Join("&", parts);
    }

    private ManagementTarget BodyTarget(string organizationId, string projectId, string resourceId,
        string coordinates, Action<Utf8JsonWriter> write) =>
        new(organizationId, projectId, resourceId,
            coordinates + ":" + ManagementJson.IntentFingerprint(write, _label + " rotation"));
}
