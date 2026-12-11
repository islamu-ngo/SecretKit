using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Rotations;

// The single implementation behind the three native SQL credential rotation families.
// Dialects differ only by fixed wire constants, so requests, intent binding and strict
// response parsing are identical for PostgreSQL, MySQL and Microsoft SQL Server.
internal sealed class SqlSecretRotationFamily
{

    internal static readonly SqlSecretRotationFamily Postgres =
        new("postgres", "PostgreSQL", InfisicalRotationProfile.PostgresCredentials);
    internal static readonly SqlSecretRotationFamily MySql =
        new("mysql", "MySQL", InfisicalRotationProfile.MysqlCredentials);
    internal static readonly SqlSecretRotationFamily MsSql =
        new("mssql", "Microsoft SQL Server", InfisicalRotationProfile.MssqlCredentials);

    private readonly string _label;
    private readonly InfisicalRotationProfile _profile;

    private SqlSecretRotationFamily(string app, string label, InfisicalRotationProfile profile)
    {
        App = app;
        CredentialType = app + "-credentials";
        OptionName = label + " Credentials";
        Path = "/api/v2/secret-rotations/" + CredentialType;
        _label = label;
        _profile = profile;
    }

    internal string App { get; }
    internal string CredentialType { get; }
    internal string OptionName { get; }
    internal string Path { get; }

    internal ManagementRequest<SqlSecretRotationList> List<TWire>(ManagementDescriptor<SqlSecretRotationList, TWire> descriptor, Func<string, HttpRequestMessage> build, string organizationId, string projectId) where TWire : class, ISqlRotationEvidence
    {
        ManagementJson.Text(projectId);
        return Request<SqlSecretRotationList, TWire>(descriptor,
            _ => build(projectId),
            Path + "?projectId=" + Uri.EscapeDataString(projectId),
            new(organizationId, projectId), null, root => ReadList(root, projectId, false));
    }

    internal ManagementRequest<SqlSecretRotationSummary> Get<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(descriptor,
            _ => build(address.RotationId),
            RotationPath(address),
            SelectionTarget(organizationId, address), null,
            root => Read(root, address));

    internal ManagementRequest<SqlSecretRotationSummary> GetByName<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, string, string, string, HttpRequestMessage> build, string organizationId, string projectId,
        string environment, string secretPath, string rotationName) where TWire : class, ISqlRotationEvidence
    {
        string query = NameQuery(projectId, environment, secretPath);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            _ => build(rotationName, projectId, environment, secretPath),
            Path + "/rotation-name/" + ManagementJson.Escape(rotationName) + query,
            NameTarget(organizationId, projectId, environment, secretPath, rotationName), null,
            root => new(RotationObject(root), this, projectId, name: rotationName,
                environment: environment, secretPath: secretPath));
    }

    internal static ManagementTarget NameTarget(string organizationId, string projectId, string environment,
        string secretPath, string rotationName) =>
        new(organizationId, projectId, rotationName, NameQuery(projectId, environment, secretPath));

    internal ManagementRequest<SqlSecretRotationSummary> Create<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<HttpContent, HttpRequestMessage> build, string organizationId, SqlSecretRotationCreation creation) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(creation);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            body => build(body!),
            Path, CreationTarget(organizationId, creation), creation.Write,
            root => new(RotationObject(root), this, creation.ProjectId, name: creation.Name,
                environment: creation.Environment, secretPath: creation.SecretPath, connectionId: creation.ConnectionId));
    }

    internal ManagementTarget CreationTarget(string organizationId, SqlSecretRotationCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return BodyTarget(organizationId, creation.ProjectId, creation.Name, "", creation.Write);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Update<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, HttpContent, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address,
        SqlSecretRotationUpdate update) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(update);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            body => build(address.RotationId, body!),
            RotationPath(address),
            UpdateTarget(organizationId, address, update), update.Write, root => Read(root, address));
    }

    internal ManagementTarget UpdateTarget(string organizationId, InfisicalRotationAddress address,
        SqlSecretRotationUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        RotationPath(address);
        return BodyTarget(organizationId, address.ProjectId, address.RotationId, Coordinates(address), update.Write);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Delete<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, string?, string?, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address,
        bool? deleteSecrets, bool? revokeGeneratedCredentials) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(descriptor,
            _ => build(address.RotationId, Flag(deleteSecrets), Flag(revokeGeneratedCredentials)),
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

    internal ManagementRequest<SqlCredentialCheckAcknowledgement> CheckCredentials<TWire>(
        ManagementDescriptor<SqlCredentialCheckAcknowledgement, TWire> descriptor,
        Func<string, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address)
        where TWire : class, IWireResponse =>
        ManagementRequest<SqlCredentialCheckAcknowledgement>.CreateNoContent(descriptor,
            () => build(address.RotationId), RotationPath(address) + "/check-credentials",
            SelectionTarget(organizationId, address), static () => new());

    internal ManagementRequest<SqlGeneratedCredentials> GetGeneratedCredentials<TWire>(ManagementDescriptor<SqlGeneratedCredentials, TWire> descriptor, Func<string, HttpRequestMessage> build, string organizationId,
        InfisicalRotationAddress address) where TWire : class, ISqlRotationEvidence =>
        Request<SqlGeneratedCredentials, TWire>(descriptor,
            _ => build(address.RotationId),
            RotationPath(address) + "/generated-credentials", SelectionTarget(organizationId, address), null,
            root => new(root, this, address.RotationId));

    internal ManagementRequest<SqlSecretRotationSummary> Move<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, HttpContent, HttpRequestMessage> build, string organizationId, InfisicalRotationAddress address,
        SqlSecretRotationMove move) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(move);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            body => build(address.RotationId, body!),
            RotationPath(address) + "/move",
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

    internal ManagementRequest<SqlSecretRotationList> ListSubset(ManagementDescriptor<SqlSecretRotationList, ListSecretRotationsEvidence> descriptor, string organizationId, string projectId)
    {
        ManagementJson.Text(projectId);
        return Request<SqlSecretRotationList, ListSecretRotationsEvidence>(descriptor,
            _ => ManagementWire.ListSecretRotations(projectId),
            "/api/v2/secret-rotations?projectId=" + Uri.EscapeDataString(projectId),
            new(organizationId, projectId, secondaryId: CredentialType + "-subset"), null,
            root => ReadList(root, projectId, true), new ListSecretRotationsEvidence.Reader(CredentialType));
    }

    internal ManagementRequest<SqlSecretRotationOptions> OptionsSubset(ManagementDescriptor<SqlSecretRotationOptions, ListSecretRotationOptionsEvidence> descriptor, string organizationId) =>
        Request<SqlSecretRotationOptions, ListSecretRotationOptionsEvidence>(descriptor,
            static _ => ManagementWire.ListSecretRotationOptions(),
            "/api/v2/secret-rotations/options",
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
            }, new ListSecretRotationOptionsEvidence.Reader(CredentialType));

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

    private static ManagementRequest<T> Request<T, TWire>(ManagementDescriptor<T, TWire> descriptor, Func<HttpContent?, HttpRequestMessage> build,
        string path, ManagementTarget target, Action<Utf8JsonWriter>? write,
        Func<SqlRotationWire, T> project, System.Text.Json.Serialization.JsonConverter<TWire>? reader = null)
        where T : class, IDisposable where TWire : class, ISqlRotationEvidence =>
        ManagementRequest<T>.Create<TWire>(descriptor, build, path, target, write, (wire, scope) =>
        {
            T result = project(wire.Body);
            scope.Transfer();
            return result;
        }, reader: reader);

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
