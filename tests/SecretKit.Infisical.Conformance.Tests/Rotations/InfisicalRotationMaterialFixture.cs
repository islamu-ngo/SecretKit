using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// An independent executable authoring provider, never native qualification.
// The SDK sees only metadata and mapped secrets. Source/private material, secret
// storage, backend authentication, setup/read windows and terminal inventories
// are separate journals; no returned metadata creates backend state.
internal sealed class InfisicalRotationMaterialFixture : IAsyncDisposable
{
    internal const string Project = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    internal const string Rotation = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    private const string EnvironmentSlug = "testing";
    private const string FolderPath = "/owned-material";
    internal static readonly DateTimeOffset Clock = new(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
    internal static readonly JsonSerializerOptions Json = new(InfisicalLifecycleFamilies.Options)
    { IgnoreReadOnlyProperties = false };
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource shutdown = new();
    private readonly ConcurrentBag<Task> connections = [];
    private readonly Task accept;
    private readonly Dictionary<string, SecretMaterial> materialJournal = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (SecretMaterial Value, int Version)> secretJournal = new(StringComparer.Ordinal);
    private readonly Dictionary<string, SecretMaterial> backendJournal = new(StringComparer.Ordinal);
    private readonly object gate = new();
    private bool setupExists;
    private bool backendExists;
    private long generation = 7;
    private long configurationRevision = 1;
    private long mappingRevision = 1;
    private int metadataSends;
    private int consumerGets;
    internal int MetadataSends => Volatile.Read(ref metadataSends);
    internal int ConsumerGets => Volatile.Read(ref consumerGets);
    internal InfisicalRotationProfile Profile { get; }
    internal RotationMaterialKind MaterialKind { get; }
    internal string Mode { get; }
    internal Uri Origin { get; }
    internal List<string> SetupJournal { get; } = [];
    internal List<string> ReadJournal { get; } = [];
    internal List<(bool Accepted, string Action)> AuthenticationJournal { get; } = [];
    internal List<(string Root, int Secrets, int Resources, bool Borrowed)> TerminalJournal { get; } = [];
    internal bool BorrowedPreserved { get { lock (gate) return borrowedPreserved; } }
    private bool borrowedPreserved = true;
    internal int OwnedSetupCount { get { lock (gate) return setupExists ? 1 : 0; } }
    internal int BackendResourceCount { get { lock (gate) return backendExists ? 1 : 0; } }
    internal int Residual { get { lock (gate) return (setupExists ? 1 : 0) + secretJournal.Count + (backendExists ? 1 : 0); } }
    internal void MarkBorrowedDamaged() { lock (gate) borrowedPreserved = false; }
    internal long Generation { get { lock (gate) return generation; } }
    internal long ConfigurationRevision { get { lock (gate) return configurationRevision; } }
    internal long MappingRevision { get { lock (gate) return mappingRevision; } }
    internal bool PrivateDestroyed { get { lock (gate) return materialJournal.Count == 0; } }
    internal int MappedCount { get { lock (gate) return secretJournal.Count; } }
    internal int MetadataReads { get; private set; }
    internal RotationMaterialFieldInput[] Fields { get; }
    internal InfisicalRotationMaterialFixtureSource Source { get; }
    internal HttpMessageHandler MetadataTransport { get; }

    internal InfisicalRotationMaterialFixture(InfisicalRotationProfile profile, string mode = "good")
    {
        Profile = profile;
        Mode = mode;
        // Independent native fixture schema: do not derive native storage from
        // the packet contract being calibrated.
        string[] nativeFields = profile switch
        {
            InfisicalRotationProfile.Auth0ClientSecret or InfisicalRotationProfile.AzureClientSecret or
                InfisicalRotationProfile.OktaClientSecret or InfisicalRotationProfile.DatabricksServicePrincipalSecret =>
                ["clientId", "clientSecret"],
            InfisicalRotationProfile.AwsIamUserSecret or InfisicalRotationProfile.CloudflareR2AccessKey =>
                ["accessKeyId", "secretAccessKey"],
            InfisicalRotationProfile.CloudflareApiToken => ["tokenId", "apiToken"],
            InfisicalRotationProfile.ConvexAccessKey => ["accessKey"],
            InfisicalRotationProfile.DatadogApiKey => ["apiKeyId", "apiKey"],
            InfisicalRotationProfile.DatadogApplicationKeySecret => ["applicationKeyId", "applicationKey"],
            InfisicalRotationProfile.DbtServiceToken => ["serviceToken"],
            InfisicalRotationProfile.FireworksApiKey or InfisicalRotationProfile.LitellmApiKey or
                InfisicalRotationProfile.OpenRouterApiKey or InfisicalRotationProfile.OpenaiServiceAccount or
                InfisicalRotationProfile.StripeApiKey or InfisicalRotationProfile.SupabaseApiKey => ["apiKey"],
            InfisicalRotationProfile.LdapPassword => ["dn", "password"],
            InfisicalRotationProfile.SalesforceOauthCredentials => ["consumerKey", "consumerSecret"],
            InfisicalRotationProfile.SnowflakeUserKeyPair => ["privateKey", "publicKey"],
            InfisicalRotationProfile.GcpServiceAccountKey => ["serviceAccountKey"],
            InfisicalRotationProfile.HpIloLocalAccount or InfisicalRotationProfile.MongodbCredentials or
                InfisicalRotationProfile.MssqlCredentials or InfisicalRotationProfile.MysqlCredentials or
                InfisicalRotationProfile.OracledbCredentials or InfisicalRotationProfile.PostgresCredentials or
                InfisicalRotationProfile.RedisCredentials or InfisicalRotationProfile.UnixLinuxLocalAccount or
                InfisicalRotationProfile.WindowsLocalAccount => ["username", "password"],
            _ => throw new InvalidOperationException("fixture-profile")
        };
        MaterialKind = nativeFields.FirstOrDefault() switch
        {
            "username" => RotationMaterialKind.AccountPassword,
            "dn" => RotationMaterialKind.DirectoryPassword,
            "clientId" or "consumerKey" => RotationMaterialKind.ClientSecret,
            "accessKeyId" => RotationMaterialKind.AccessKey,
            "tokenId" or "apiKeyId" or "applicationKeyId" => RotationMaterialKind.IdentifiedToken,
            "privateKey" => RotationMaterialKind.PemKey,
            "serviceAccountKey" => RotationMaterialKind.JsonKey,
            _ => RotationMaterialKind.Token
        };
        Fields = nativeFields.Select((field, index) => new RotationMaterialFieldInput(field,
            Destination: "owned-" + field, Version: (index + 11).ToString(System.Globalization.CultureInfo.InvariantCulture),
            Value: field == "serviceAccountKey" ?
                "{\"type\":\"service_account\",\"private_key_id\":\"controlled-key-id\",\"private_key\":\"controlled-key\",\"client_email\":\"owned@example.invalid\"}" :
                profile + "-" + field + "-protected-material")).ToArray();
        // Independent protected/native input journal exists before source Open.
        foreach (var field in Fields) materialJournal.Add(field.Field, SecretMaterial.FromText(field.Value));
        listener.Start();
        Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        MetadataTransport = new MetadataHandler(this);
        Source = new(this);
        accept = AcceptAsync();
    }

    internal RotationMaterialInput Input() => new(DeploymentId: "controlled-rotation", SourceIdentity: "rotation-material-source",
        ClockEpoch: "rotation-clock-epoch", RotationMaterialSource.ControlledFixture, ProjectId: Project, Environment: EnvironmentSlug, Folder: FolderPath,
        RotationId: Rotation, Profile, MaterialKind, 7, Fields, "private-setup-capability",
        AllowedActions: ["read"], DeniedActions: ["write"], MaximumItems: 128, TimeoutSeconds: 15);

    internal void Provision(RotationMaterialRoot root, JsonElement material, string capability)
    {
        lock (gate)
        {
            RotationMaterialTrial.Require(!setupExists && capability == "private-setup-capability");
            RotationMaterialTrial.Require(Exact(material), "effect-mismatch");
            setupExists = true;
            backendExists = true;
            foreach (var field in Fields)
            {
                secretJournal.Add(field.Destination, (materialJournal[field.Field].Copy(), int.Parse(field.Version)));
                backendJournal.Add(field.Field, materialJournal[field.Field].Copy());
            }
            SetupJournal.Add(root.Id); // Owned never-enabled setup settles here.
        }
    }

    internal bool Exact(JsonElement packet)
    {
        if (!packet.TryGetProperty("profile", out var profile) || profile.GetInt32() != (int)Profile ||
            packet.GetProperty("kind").GetInt32() != (int)MaterialKind ||
            packet.GetProperty("generation").GetInt64() != generation) return false;
        var fields = packet.GetProperty("fields").EnumerateArray().ToArray();
        return fields.Length == Fields.Length && fields.Select((field, i) =>
            field.GetProperty("field").GetString() == Fields[i].Field &&
            field.GetProperty("destination").GetString() == Fields[i].Destination &&
            field.GetProperty("version").GetString() == Fields[i].Version &&
            Equal(materialJournal[Fields[i].Field], field.GetProperty("value").GetString()!)).All(v => v);
    }

    internal bool BackendAuthenticate(JsonElement packet, bool wrong, string action = "")
    {
        lock (gate)
        {
            bool accepted = backendExists;
            var fields = packet.GetProperty("fields").EnumerateArray().ToArray();
            accepted &= fields.Length == backendJournal.Count && fields.All(field =>
                backendJournal.TryGetValue(field.GetProperty("field").GetString()!, out var value) &&
                Equal(value, field.GetProperty("value").GetString()!));
            if (Mode == "wrong-accepted" && wrong) accepted = true;
            if (Mode == "valid-outage" && !wrong) accepted = false;
            if (action.Length != 0) accepted &= action == "read" || Mode == "overbroad-grants";
            AuthenticationJournal.Add((accepted, action));
            return accepted;
        }
    }

    internal (bool Setup, bool Secrets, bool Backend, bool Retired) Cleanup(RotationMaterialRoot root)
    {
        lock (gate)
        {
            setupExists = false;
            foreach (var secret in secretJournal.Values) secret.Value.Dispose();
            secretJournal.Clear();
            bool incomplete = Mode == "incomplete-cleanup";
            if (!incomplete)
            {
                foreach (var value in backendJournal.Values) value.Dispose();
                backendJournal.Clear();
                backendExists = false;
            }
            if (Mode == "borrowed-damage") borrowedPreserved = false;
            TerminalJournal.Add((root.Id, secretJournal.Count, backendJournal.Count, borrowedPreserved));
            foreach (var material in materialJournal.Values) material.Dispose();
            materialJournal.Clear();
            return (!setupExists, secretJournal.Count == 0, !backendExists, backendJournal.Count == 0);
        }
    }

    internal InfisicalConnection Consumer(NativeEnvironment environment, NativeIdentityRole role) =>
        new(Origin, environment.Tokens(role), new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });

    private async Task AcceptAsync()
    {
        try
        {
            while (!shutdown.IsCancellationRequested)
                connections.Add(ServeAsync(await listener.AcceptTcpClientAsync(shutdown.Token)));
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    }

    private async Task ServeAsync(TcpClient socket)
    {
        using (socket)
        {
            byte[] responseBytes = [];
            try
            {
                var stream = socket.GetStream();
                var bytes = new List<byte>();
                byte[] one = new byte[1];
                while (bytes.Count < 32768)
                {
                    if (await stream.ReadAsync(one, shutdown.Token) == 0) return;
                    bytes.Add(one[0]);
                    if (bytes.Count >= 4 && bytes.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
                }
                string[] headers = Encoding.ASCII.GetString(bytes.ToArray()).Split("\r\n");
                if (headers[0].StartsWith("GET ", StringComparison.Ordinal))
                    Interlocked.Increment(ref consumerGets);
                string role = headers.FirstOrDefault(h => h.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))?
                    .Split(' ').Last() ?? "";
                string path = new Uri(Origin, headers[0].Split(' ')[1]).AbsolutePath;
                string destination = Uri.UnescapeDataString(path.Split('/').Last());
                int status = 404;
                using var jsonBuffer = new InfisicalLifecycleObservers.OwnedJsonBuffer(static length => new byte[length]);
                lock (gate)
                {
                    if (path.StartsWith("/api/v4/secrets/", StringComparison.Ordinal) &&
                        secretJournal.TryGetValue(destination, out var secret))
                    {
                        ReadJournal.Add(role + "/" + destination);
                        status = role == "denied" && Mode != "denied-material-accepted" ? 403 : 200;
                        int version = secret.Version + (Mode == "mixed-generation" && destination == Fields[^1].Destination ? 1 : 0);
                        using var writer = new Utf8JsonWriter(jsonBuffer);
                        writer.WriteStartObject();
                        writer.WriteStartObject("secret");
                        writer.WriteString(propertyName: "id", value: destination);
                        writer.WriteString(propertyName: "_id", value: destination);
                        writer.WriteString(propertyName: "workspace", value: Project);
                        writer.WriteString(propertyName: "environment", value: EnvironmentSlug);
                        writer.WriteString(propertyName: "type", value: "shared");
                        writer.WriteString(propertyName: "secretPath", value: FolderPath);
                        writer.WriteString(propertyName: "secretKey", value: destination);
                        bool wrongMaterial = Mode == "wrong-material" && role == "runtime";
                        secret.Value.UseUtf8((Writer: writer, Wrong: wrongMaterial), static (utf8, state) =>
                        {
                            if (!state.Wrong)
                            {
                                state.Writer.WriteString("secretValue", utf8);
                                return;
                            }
                            byte[] prefixed = new byte[6 + utf8.Length];
                            try
                            {
                                "wrong-"u8.CopyTo(prefixed);
                                utf8.CopyTo(prefixed.AsSpan(6));
                                state.Writer.WriteString("secretValue", prefixed);
                            }
                            finally { CryptographicOperations.ZeroMemory(prefixed); }
                        });
                        writer.WriteBoolean("secretValueHidden", value: false);
                        writer.WriteString(propertyName: "secretComment", value: "");
                        writer.WriteString("createdAt", Clock);
                        writer.WriteString("updatedAt", Clock);
                        writer.WriteNumber("version", version);
                        writer.WriteEndObject();
                        writer.WriteEndObject();
                        writer.Flush();
                    }
                    else
                    {
                        using var writer = new Utf8JsonWriter(jsonBuffer);
                        writer.WriteStartObject();
                        writer.WriteEndObject();
                        writer.Flush();
                    }
                }
                responseBytes = jsonBuffer.Buffer.AsSpan(start: 0, length: jsonBuffer.WrittenCount).ToArray();
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {responseBytes.Length}\r\nConnection: close\r\n\r\n"),
                    shutdown.Token);
                await stream.WriteAsync(responseBytes, shutdown.Token);
            }
            catch (IOException) { }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            finally { CryptographicOperations.ZeroMemory(responseBytes); }
        }
    }

    private sealed class MetadataHandler(InfisicalRotationMaterialFixture owner) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Interlocked.Increment(ref owner.metadataSends);
            token.ThrowIfCancellationRequested();
            lock (owner.gate)
            {
                RotationMaterialTrial.Require(request.Method == HttpMethod.Get && owner.setupExists);
                owner.MetadataReads++;
                if (owner.Mode == "read-mutation") owner.generation++;
                if (owner.Mode == "configuration-mutation") owner.configurationRevision++;
                if (owner.Mode == "mapping-mutation") owner.mappingRevision++;
                if (request.Headers.Authorization?.Parameter == "denied")
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("{}") });
                object projection = InfisicalRotationResponseProjection.CreateControlled(
                    (Rotation, Project, EnvironmentSlug, FolderPath), "controlled-rotation",
                    (owner.Profile, InfisicalRotationResponseProjection.WireType(owner.Profile)), Clock,
                    owner.Fields.ToDictionary(keySelector: field => field.Field, elementSelector: field => field.Destination), isAutoRotationEnabled: false);
                object payload = request.RequestUri!.AbsolutePath.EndsWith("/" + Rotation, StringComparison.Ordinal) ?
                    new { secretRotation = projection } : new { secretRotations = new[] { projection } };
                var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(payload));
                content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
            }
        }
    }

    private static bool Equal(SecretMaterial material, string value)
    {
        byte[] expected = Encoding.UTF8.GetBytes(value);
        try
        {
            return material.UseUtf8(expected, static (actual, want) =>
                actual.Length == want.Length && CryptographicOperations.FixedTimeEquals(left: actual, right: want));
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    public async ValueTask DisposeAsync()
    {
        await shutdown.CancelAsync();
        listener.Stop();
        await accept;
        await Task.WhenAll(connections);
        foreach (var value in materialJournal.Values) value.Dispose();
        foreach (var value in backendJournal.Values) value.Dispose();
        foreach (var value in secretJournal.Values) value.Value.Dispose();
        Source.Dispose();
        MetadataTransport.Dispose();
        shutdown.Dispose();
    }
}
