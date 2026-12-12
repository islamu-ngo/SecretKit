using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Rotations;

internal sealed class RotationLookup
{
    internal RotationLookup(ProjectId project, string environment, string secretPath, string rotationName)
    {
        ManagementJson.Text(environment);
        ManagementJson.Text(secretPath);
        ManagementJson.Text(rotationName);
        Project = project;
        Environment = environment;
        SecretPath = secretPath;
        Name = rotationName;
    }

    internal ProjectId Project { get; }
    internal string Environment { get; }
    internal string SecretPath { get; }
    internal string Name { get; }
    internal string Query => "?projectId=" + Uri.EscapeDataString(Project.Value) +
        "&environment=" + Uri.EscapeDataString(Environment) + "&secretPath=" + Uri.EscapeDataString(SecretPath);
}


// The single implementation behind the three native SQL credential rotation families.
// Dialects differ only by fixed wire constants, so requests, intent binding and strict
// response parsing are identical for PostgreSQL, MySQL and Microsoft SQL Server.
internal sealed class SqlSecretRotationFamily
{

    internal static readonly SqlSecretRotationFamily Postgres =
        new(app: "postgres", label: "PostgreSQL", InfisicalRotationProfile.PostgresCredentials);
    internal static readonly SqlSecretRotationFamily MySql =
        new(app: "mysql", label: "MySQL", InfisicalRotationProfile.MysqlCredentials);
    internal static readonly SqlSecretRotationFamily MsSql =
        new(app: "mssql", label: "Microsoft SQL Server", InfisicalRotationProfile.MssqlCredentials);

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

    internal ManagementRequest<SqlSecretRotationList> List<TWire>(ManagementDescriptor<SqlSecretRotationList, TWire> descriptor, Func<string, HttpRequestMessage> build, OrganizationId organizationId, ProjectId projectId) where TWire : class, ISqlRotationEvidence
    {
        return Request<SqlSecretRotationList, TWire>(descriptor,
            _ => build(projectId.Value),
            Path + "?projectId=" + Uri.EscapeDataString(projectId.Value),
            new(organizationId: organizationId.Value, projectId: projectId.Value), null, root => ReadList(root, projectId, subset: false));
    }

    internal ManagementRequest<SqlSecretRotationSummary> Get<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, HttpRequestMessage> build, OrganizationId organizationId, InfisicalRotationAddress address) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(descriptor,
            _ => build(address.RotationId),
            RotationPath(address),
            SelectionTarget(organizationId, address), null,
            root => Read(root, address));

    internal ManagementRequest<SqlSecretRotationSummary> GetByName<TWire>(
        ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor,
        Func<string, string, string, string, HttpRequestMessage> build,
        OrganizationId organizationId, RotationLookup lookup) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(descriptor,
            _ => build(arg1: lookup.Name, arg2: lookup.Project.Value, arg3: lookup.Environment, arg4: lookup.SecretPath),
            Path + "/rotation-name/" + ManagementJson.Escape(lookup.Name) + lookup.Query,
            NameTarget(organizationId, lookup), null,
            root => new(RotationObject(root), this, projectId: lookup.Project.Value, name: lookup.Name,
                environment: lookup.Environment, secretPath: lookup.SecretPath));

    internal static ManagementTarget NameTarget(OrganizationId organizationId, RotationLookup lookup) =>
        new(organizationId: organizationId.Value, projectId: lookup.Project.Value,
            resourceId: lookup.Name, secondaryId: lookup.Query);

    internal ManagementRequest<SqlSecretRotationSummary> Create<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<HttpContent, HttpRequestMessage> build, OrganizationId organizationId, SqlSecretRotationCreation creation) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(creation);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            body => build(body!),
            Path, CreationTarget(organizationId, creation), creation.Write,
            root => new(RotationObject(root), this, creation.ProjectId, name: creation.Name,
                environment: creation.Environment, secretPath: creation.SecretPath, connectionId: creation.ConnectionId));
    }

    internal ManagementTarget CreationTarget(OrganizationId organizationId, SqlSecretRotationCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return BodyTarget(organizationId, creation.ProjectId, resourceId: creation.Name, coordinates: "", creation.Write);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Update<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, HttpContent, HttpRequestMessage> build, OrganizationId organizationId, InfisicalRotationAddress address,
        SqlSecretRotationUpdate update) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(update);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            body => build(address.RotationId, body!),
            RotationPath(address),
            UpdateTarget(organizationId, address, update), update.Write, root => Read(root, address));
    }

    internal ManagementTarget UpdateTarget(OrganizationId organizationId, InfisicalRotationAddress address,
        SqlSecretRotationUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        RotationPath(address);
        return BodyTarget(organizationId, address.ProjectId, resourceId: address.RotationId, coordinates: Coordinates(address), update.Write);
    }

    internal ManagementRequest<SqlSecretRotationSummary> Delete<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, string?, string?, HttpRequestMessage> build, OrganizationId organizationId, InfisicalRotationAddress address,
        SqlRotationDeletion deletion) where TWire : class, ISqlRotationEvidence =>
        Request<SqlSecretRotationSummary, TWire>(descriptor,
            _ => build(arg1: address.RotationId, arg2: deletion.Secrets, arg3: deletion.Credentials),
            RotationPath(address) + deletion.Query(),
            DeletionTarget(organizationId, address, deletion), null,
            root => Read(root, address));

    internal ManagementTarget DeletionTarget(OrganizationId organizationId, InfisicalRotationAddress address,
        SqlRotationDeletion deletion)
    {
        RotationPath(address);
        return new(organizationId: organizationId.Value, address.ProjectId, resourceId: address.RotationId,
            secondaryId: Coordinates(address) + deletion.Query());
    }

    internal ManagementRequest<SqlCredentialCheckAcknowledgement> CheckCredentials<TWire>(
        ManagementDescriptor<SqlCredentialCheckAcknowledgement, TWire> descriptor,
        Func<string, HttpRequestMessage> build, OrganizationId organizationId, InfisicalRotationAddress address)
        where TWire : class, IWireResponse =>
        ManagementRequest<SqlCredentialCheckAcknowledgement>.CreateNoContent(descriptor,
            () => build(address.RotationId), RotationPath(address) + "/check-credentials",
            SelectionTarget(organizationId, address), static () => new());

    internal ManagementRequest<SqlGeneratedCredentials> GetGeneratedCredentials<TWire>(ManagementDescriptor<SqlGeneratedCredentials, TWire> descriptor, Func<string, HttpRequestMessage> build, OrganizationId organizationId,
        InfisicalRotationAddress address) where TWire : class, ISqlRotationEvidence =>
        Request<SqlGeneratedCredentials, TWire>(descriptor,
            _ => build(address.RotationId),
            RotationPath(address) + "/generated-credentials", SelectionTarget(organizationId, address), null,
            root => new(root, this, address.RotationId));

    internal ManagementRequest<SqlSecretRotationSummary> Move<TWire>(ManagementDescriptor<SqlSecretRotationSummary, TWire> descriptor, Func<string, HttpContent, HttpRequestMessage> build, OrganizationId organizationId, InfisicalRotationAddress address,
        SqlSecretRotationMove move) where TWire : class, ISqlRotationEvidence
    {
        ArgumentNullException.ThrowIfNull(move);
        return Request<SqlSecretRotationSummary, TWire>(descriptor,
            body => build(address.RotationId, body!),
            RotationPath(address) + "/move",
            MoveTarget(organizationId, address, move), move.Write,
            root => new(RotationObject(root), this, address.ProjectId, id: address.RotationId,
                environment: move.DestinationEnvironment, secretPath: move.DestinationSecretPath));
    }

    internal ManagementTarget MoveTarget(OrganizationId organizationId, InfisicalRotationAddress address, SqlSecretRotationMove move)
    {
        ArgumentNullException.ThrowIfNull(move);
        RotationPath(address);
        return BodyTarget(organizationId, address.ProjectId, resourceId: address.RotationId, coordinates: Coordinates(address), move.Write);
    }

    internal ManagementTarget SelectionTarget(OrganizationId organizationId, InfisicalRotationAddress address)
    {
        RotationPath(address);
        return new(organizationId: organizationId.Value, address.ProjectId, resourceId: address.RotationId, secondaryId: Coordinates(address));
    }

    internal ManagementRequest<SqlSecretRotationList> ListSubset(ManagementDescriptor<SqlSecretRotationList, ListSecretRotationsEvidence> descriptor, OrganizationId organizationId, ProjectId projectId)
    {
        return Request<SqlSecretRotationList, ListSecretRotationsEvidence>(descriptor,
            _ => ManagementWire.ListSecretRotations(projectId.Value),
            "/api/v2/secret-rotations?projectId=" + Uri.EscapeDataString(projectId.Value),
            new(organizationId: organizationId.Value, projectId: projectId.Value, secondaryId: CredentialType + "-subset"), null,
            root => ReadList(root, projectId, subset: true), new ListSecretRotationsEvidence.Reader(CredentialType));
    }

    internal ManagementRequest<SqlSecretRotationOptions> OptionsSubset(ManagementDescriptor<SqlSecretRotationOptions, ListSecretRotationOptionsEvidence> descriptor, OrganizationId organizationId) =>
        Request<SqlSecretRotationOptions, ListSecretRotationOptionsEvidence>(descriptor,
            static _ => ManagementWire.ListSecretRotationOptions(),
            "/api/v2/secret-rotations/options",
            new(organizationId: organizationId.Value, secondaryId: CredentialType + "-subset"), null, root =>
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

    private SqlSecretRotationList ReadList(SqlRotationWire root, ProjectId projectId, bool subset)
    {
        root.RequireClosed();
        var result = new List<SqlSecretRotationSummary>();
        try
        {
            foreach (var item in root.SecretRotations.Required)
                if (!subset || item.Type.Required == CredentialType) result.Add(new(item, this, projectId.Value));
            return new(result, !subset);
        }
        catch { foreach (var item in result) item.Dispose(); throw; }
    }

    private SqlSecretRotationSummary Read(SqlRotationWire root, InfisicalRotationAddress address) =>
        new(RotationObject(root), this, address.ProjectId, id: address.RotationId,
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
        }, reader);

    private string RotationPath(InfisicalRotationAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Profile != _profile)
            throw new ArgumentException($"A {_label} rotation address is required.");
        return Path + "/" + address.RotationId;
    }

    private static string Coordinates(InfisicalRotationAddress address) =>
        "environment=" + Uri.EscapeDataString(address.Environment!) + "&secretPath=" + Uri.EscapeDataString(address.Folder!);


    private ManagementTarget BodyTarget(OrganizationId organizationId, string projectId, string resourceId,
        string coordinates, Action<Utf8JsonWriter> write) =>
        new(organizationId: organizationId.Value, projectId, resourceId,
            secondaryId: coordinates + ":" + ManagementJson.IntentFingerprint(write, _label + " rotation"));
}
