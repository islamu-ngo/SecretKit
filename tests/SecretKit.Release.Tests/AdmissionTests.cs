using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class AdmissionTests
{
    private static Assembly[] NativeAssemblies() =>
    [
        typeof(SecretKit.Infisical.InfisicalConnection).Assembly,
        typeof(SecretKit.Infisical.Management.ManagementClient).Assembly,
        typeof(SecretKit.AzureKeyVault.AzureKeyVaultClient).Assembly,
        typeof(SecretKit.AzureKeyVault.Management.VaultAdministration).Assembly
    ];

    internal static string RepositoryRoot()
    {
        DirectoryInfo? root = new(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx")))
            root = root.Parent;
        return root?.FullName ?? throw new InvalidOperationException("Repository root unavailable.");
    }

    private static string InventoryPath(string provider) => Path.Combine(RepositoryRoot(),
        "docs", "internal", "releases", "admission",
        provider == "Infisical" ? "infisical.json" : "azure-key-vault.json");

    private static AdmissionInventory Inventory(string provider) =>
        Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(InventoryPath(provider)));

    private static string[] Members(string provider) => NativeAssemblies()
        .Where(a => a.GetName().Name!.StartsWith("SecretKit." + provider, StringComparison.Ordinal))
        .SelectMany(a => Admission.PublicRemoteMembers(a.Location)).ToArray();

    private static byte[] Overlay() => File.ReadAllBytes(Path.Combine(RepositoryRoot(),
        "docs", "internal", "releases", "admission", ReleaseProfile.OverlayFile));

    [Test]
    public async Task FreeSelectionPreservesOnlyReviewedCasesAndPrerequisites()
    {
        AdmissionInventory inventory = Inventory("Infisical");
        Admission.Validate(inventory, Members("Infisical"));
        AdmissionInventory selected = ReleaseProfile.Select(ReleaseProfile.Preview, inventory, Overlay());
        await Assert.That(selected.Operations.Length).IsEqualTo(14);
        await Assert.That(selected.Operations.Sum(o => o.Variants.Length)).IsEqualTo(33);
        Manifest.ExactSet(actual: selected.Operations.SelectMany(o => o.Prerequisites).Distinct(),
            expected: ["owned-origin-api-revision", "selected-runtime-identity", "separate-observer-identity",
                "approved-sandbox-cleanup", "auth-mechanism-authority", "auth-mechanism-entitlement",
                "intended-token-consumer", "independent-token-lifetime-evidence"], "wrong-prerequisites");
        var observed = new List<string>();
        foreach (AdmissionOperation operation in selected.Operations)
        {
            foreach (string variant in operation.Variants)
            {
                foreach (string required in operation.RequiredCases)
                {
                    string kind = ReleaseProfile.ObservationKind(operation: operation.Id, variant, @case: required);
                    string expected = variant switch
                    {
                        "lifetime.Unknown.recovery-required" or "session.expired" or "session.recovery-required" or
                            "pre-dispatch-recovery" or "dispatched-no-replay" => "local-refusal",
                        _ when required is "cancellation-boundary" or "lost-response-no-replay" or
                            "missing-provenance" => "controlled-fault",
                        _ => "real-provider"
                    };
                    await Assert.That(kind).IsEqualTo(expected);
                    observed.Add(kind);
                }
            }
        }
        await Assert.That(observed.Count).IsEqualTo(152);
        await Assert.That(observed.Count(k => k == "real-provider")).IsEqualTo(77);
        await Assert.That(observed.Count(k => k == "controlled-fault")).IsEqualTo(38);
        await Assert.That(observed.Count(k => k == "local-refusal")).IsEqualTo(37);
        await Assert.That(() => ReleaseProfile.ObservationKind(operation: "i.runtime.InfisicalClient.ReadAsync",
            variant: "latest.Raw.imports", @case: "selected-contract")).Throws<ReleaseException>();
    }

    [Test]
    public async Task FreeSelectionBindsEachStableIdToItsExactCompiledMember()
    {
        AdmissionInventory inventory = Inventory("Infisical");
        string[] members = Members("Infisical");
        Admission.Validate(inventory, members);
        int read = Array.FindIndex(inventory.Operations, o => o.Id == "i.runtime.InfisicalClient.ReadAsync");
        int native = Array.FindIndex(inventory.Operations, o => o.Id == "i.runtime.InfisicalClient.ReadNativeAsync");
        AdmissionOperation first = inventory.Operations[read];
        AdmissionOperation second = inventory.Operations[native];
        inventory.Operations[read] = first with { Member = second.Member };
        inventory.Operations[native] = second with { Member = first.Member };
        Admission.Validate(inventory, members);
        await Assert.That(() => ReleaseProfile.Select(ReleaseProfile.Preview, inventory, Overlay()))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("variant")]
    [Arguments("contract")]
    [Arguments("case")]
    [Arguments("prerequisite")]
    public async Task FreeSelectionRejectsChangedSourceObligations(string change)
    {
        AdmissionInventory inventory = Inventory("Infisical");
        int index = Array.FindIndex(inventory.Operations, o => o.Id == "i.runtime.InfisicalClient.CreateAsync");
        AdmissionOperation operation = inventory.Operations[index];
        inventory.Operations[index] = change switch
        {
            "variant" => operation with { Variants = ["shared.raw.unversioned.SubmittedForApproval"] },
            "contract" => operation with { Contract = "contract-gap" },
            "case" => operation with { RequiredCases = operation.RequiredCases[..^1] },
            "prerequisite" => operation with { Prerequisites = operation.Prerequisites[..^1] },
            _ => throw new InvalidOperationException()
        };
        Admission.Validate(inventory, Members("Infisical"));
        await Assert.That(() => ReleaseProfile.Select(ReleaseProfile.Preview, inventory, Overlay()))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("variant")]
    [Arguments("case")]
    [Arguments("member")]
    [Arguments("extra")]
    [Arguments("missing")]
    public async Task FreeSelectionRejectsRehashedPolicySubstitution(string change)
    {
        JsonNode policy = JsonNode.Parse(Overlay())!;
        JsonNode operation = policy["operations"]![0]!;
        JsonNode group = operation["groups"]![0]!;
        switch (change)
        {
            case "variant": group["variants"]![0] = "latest.Raw.imports"; break;
            case "case": group["cases"]!["selected-contract"] = "controlled-fault"; break;
            case "member": operation["member"] = policy["operations"]![1]!["member"]!.DeepClone(); break;
            case "extra": operation["allowMissing"] = true; break;
            case "missing": policy["operations"]!.AsArray().RemoveAt(0); break;
            default: throw new InvalidOperationException();
        }
        byte[] replacement = JsonSerializer.SerializeToUtf8Bytes(policy);
        await Assert.That(() => ReleaseProfile.Select(ReleaseProfile.Preview, Inventory("Infisical"), replacement))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("eng/openapi/templates/Client.Class.liquid", true)]
    [Arguments("eng/openapi/templates/File.liquid", true)]
    [Arguments("eng/openapi/templates/WireShape.liquid", true)]
    [Arguments("eng/openapi/templates/WireUnion.liquid", true)]
    [Arguments("eng/openapi/templates/Class.liquid", false)]
    [Arguments("eng/openapi/templates/Enum.liquid", false)]
    [Arguments("eng/openapi/templates/Unreviewed.liquid", false)]
    [Arguments("eng/openapi/templates/../WireShape.liquid", false)]
    [Arguments("eng/openapi/DeriveWire.cs", true)]
    [Arguments("global.json", true)]
    [Arguments("src/SecretKit.Infisical.Management/SecretKit.Infisical.Management.csproj", true)]
    [Arguments("docs/internal/providers/infisical-management-descriptors.json", true)]
    [Arguments("eng/openapi/GenerateManagementDescriptors.cs", true)]
    [Arguments("eng/openapi/ManagementDescriptorTemplate.cs", true)]
    [Arguments("eng/openapi/ManagementDescriptors.targets", true)]
    [Arguments("eng/openapi/infisical-management-grants.tsv", true)]
    [Arguments("eng/openapi/ManagementGrantBinding.cs", false)]
    [Arguments("eng/openapi/unknown-grants.tsv", false)]
    [Arguments("eng/openapi/DeriveRuntime.cs", false)]
    [Arguments("eng/openapi/nswag.management.json", true)]
    [Arguments("eng/openapi/infisical-wire-management.openapi.json", true)]
    [Arguments("eng/openapi/InfisicalWire.targets", true)]
    [Arguments("src/SecretKit.Infisical.Management/Generated/ManagementWire.g.cs", false)]
    [Arguments("src/SecretKit.Infisical/Generated/RuntimeWire.g.cs", false)]
    [Arguments("src/Shared/SecretKit.Infisical.Internal/WireJson.cs", true)]
    [Arguments("eng/openapi/nswag.unreviewed.json", false)]
    [Arguments("src/Shared/SecretKit.Unreviewed.Internal/WireJson.cs", false)]
    public async Task SourceSchemaAdmitsOnlyOwnedGeneratorInputs(string path, bool admitted)
    {
        using var schema = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(RepositoryRoot(),
            "docs", "internal", "releases", "admission", "admission.schema.json")));
        string pattern = schema.RootElement.GetProperty("properties").GetProperty("sources")
            .GetProperty("items").GetProperty("properties").GetProperty("file").GetProperty("pattern").GetString()!;

        await Assert.That(Regex.IsMatch(input: path, pattern, RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1))).IsEqualTo(admitted);
    }

    [Test]
    [Arguments("Infisical")]
    [Arguments("AzureKeyVault")]
    public async Task ActualInventoriesCoverCompiledMembersAndOwningSourceBytes(string provider)
    {
        AdmissionInventory inventory = Inventory(provider);
        string[] members = Members(provider);
        Admission.Validate(inventory, members);
        await Assert.That(inventory.Provider).IsEqualTo(provider);
        await Assert.That(inventory.Operations.Length).IsEqualTo(members.Length);

        // The native assembly references, not cases or inventory contents, select
        // both the member denominator and provider roots. The repository-owned
        // shared source root is also bound, independently of inventory claims.
        string root = RepositoryRoot();
        string[] sourceRoots = NativeAssemblies()
            .Where(a => a.GetName().Name!.StartsWith("SecretKit." + provider, StringComparison.Ordinal))
            .Select(a => Path.Combine(root, "src", a.GetName().Name!))
            .Append(Path.Combine(root, "src", "Shared")).ToArray();
        AdmissionSourceCoverage.Verify(root, sourceRoots, inventory.Sources, provider == "AzureKeyVault" ?
            ["eng/ArmContracts/Bindings.txt", "eng/ArmContracts/ArmContractReader.cs", "eng/ArmContracts/Generate.cs",
             "eng/ArmContracts/LockedPackage.fsx", "eng/ArmContracts/ArmContracts.targets",
             "src/SecretKit.AzureKeyVault.Management/packages.lock.json"] : Admission.InfisicalContractInputs);

        using JsonDocument schema = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(root,
            "docs", "internal", "releases", "admission", "admission.schema.json")));
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(InventoryPath(provider)));
        ValidateSchema(value: document.RootElement, schema: schema.RootElement, root: schema.RootElement);
    }

    [Test]
    [Arguments("Infisical", "selected-contract")]
    [Arguments("Infisical", "denied-authority")]
    [Arguments("Infisical", "cancellation-boundary")]
    [Arguments("Infisical", "independent-effect")]
    [Arguments("AzureKeyVault", "selected-contract")]
    [Arguments("AzureKeyVault", "denied-authority")]
    [Arguments("AzureKeyVault", "cancellation-boundary")]
    [Arguments("AzureKeyVault", "independent-effect")]
    public async Task ReplacingOneRequiredCaseCannotPreserveAdmission(string provider, string required)
    {
        var inventory = Inventory(provider);
        var cases = inventory.Operations[^1].RequiredCases;
        cases[Array.IndexOf(cases, required)] = "unrelated-case";

        var failure = await Assert.That(() => Admission.Validate(inventory, Members(provider))).Throws<ReleaseException>();
        await Assert.That(failure!.Message).IsEqualTo("admission-operations");
    }

    [Test]
    [Arguments("Infisical", "omit")]
    [Arguments("AzureKeyVault", "omit")]
    [Arguments("Infisical", "duplicate")]
    [Arguments("AzureKeyVault", "duplicate")]
    [Arguments("Infisical", "foreign")]
    [Arguments("AzureKeyVault", "foreign")]
    public async Task ActualInventoryCannotChangeItsCompiledDenominator(string provider, string fault)
    {
        AdmissionInventory inventory = Inventory(provider);
        AdmissionOperation first = inventory.Operations[0];
        inventory = fault switch
        {
            "omit" => inventory with { Operations = inventory.Operations.Skip(1).ToArray() },
            "duplicate" => inventory with
            {
                Operations = [.. inventory.Operations, first with { Id = first.Id + ".duplicate" }]
            },
            "foreign" => inventory with
            {
                Operations = [first with { Member = "Unexposed.Vendor.Endpoint()" }, .. inventory.Operations.Skip(1)]
            },
            _ => throw new InvalidOperationException()
        };
        await Assert.That(() => Admission.Validate(inventory, Members(provider))).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("unknown-field")]
    [Arguments("placeholder-variant")]
    [Arguments("duplicate-variant")]
    [Arguments("unsafe-source")]
    [Arguments("invalid-hash")]
    [Arguments("empty-cases")]
    [Arguments("long-id")]
    [Arguments("wrong-policy")]
    public async Task ActualSchemaRejectsMalformedInventoryContracts(string fault)
    {
        JsonNode document = JsonNode.Parse(File.ReadAllBytes(InventoryPath("Infisical")))!;
        JsonNode operation = document["operations"]![0]!;
        switch (fault)
        {
            case "unknown-field": operation["passed"] = true; break;
            case "placeholder-variant": operation["variants"] = new JsonArray("native"); break;
            case "duplicate-variant": operation["variants"] = new JsonArray("same", "same"); break;
            case "unsafe-source": document["sources"]![0]!["file"] = "src/../historical.cs"; break;
            case "invalid-hash": document["sources"]![0]!["sha256"] = "not-a-hash"; break;
            case "empty-cases": operation["requiredCases"] = new JsonArray(); break;
            case "long-id": operation["id"] = new string('a', 129); break;
            case "wrong-policy": document["policy"] = "offline-only"; break;
            default: throw new InvalidOperationException();
        }
        using JsonDocument schema = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(RepositoryRoot(),
            "docs", "internal", "releases", "admission", "admission.schema.json")));
        using JsonDocument changed = JsonDocument.Parse(document.ToJsonString());
        await Assert.That(() => ValidateSchema(value: changed.RootElement, schema: schema.RootElement, root: schema.RootElement))
            .Throws<InvalidDataException>();
    }

    [Test]
    public void DeclaredDiscriminatorsRemainIndependentOfPassingCases()
    {
        AdmissionInventory infisical = Inventory("Infisical");
        AdmissionInventory azure = Inventory("AzureKeyVault");
        foreach (string method in new[] { "CreateDefinitionAsync", "UpdateDefinitionAsync",
            "ListDefinitionsAsync", "InspectDefinitionAsync", "DeleteDefinitionAsync",
            "ListLeasesAsync", "InspectLeaseAsync", "RenewLeaseAsync", "RevokeLeaseAsync" })
            RequireVariants(infisical, "InfisicalDynamicClient." + method,
                Enum.GetNames<SecretKit.Infisical.InfisicalDynamicProvider>().Select(v => "profile." + v));
        foreach (string method in new[] { "CreateDefinitionAsync", "UpdateDefinitionAsync",
            "AcquireDatabaseAsync", "RenewAsync", "RevokeAsync" })
            RequireVariants(infisical, "InfisicalDynamicClient." + method,
                Enum.GetNames<SecretKit.Infisical.Dynamic.NativeSqlEngine>().Select(v => "SqlDatabase.engine." + v));
        foreach (string method in new[] { "ListAsync", "GetAsync", "RotateSecretsAsync", "SetAutomaticRotationAsync" })
            RequireVariants(infisical, "InfisicalRotationClient." + method,
                Enum.GetNames<SecretKit.Infisical.InfisicalRotationProfile>().Select(v => "profile." + v));
        foreach (string method in new[] { "CreateOrUpdateNotificationAsync", "UpdateNotificationAsync" })
            RequireVariants(azure, "NotificationAdministration." + method,
                Enum.GetNames<SecretKit.AzureKeyVault.Management.VaultNotificationEvent>().Select(v => "event." + v));
        RequireVariants(azure, "VaultOperations.ChangeAccessPoliciesAsync",
            Enum.GetNames<SecretKit.AzureKeyVault.Management.SecretPermission>().Select(v => "permission." + v));
        RequireVariants(infisical, "ManagementClient.ExecuteAsync", infisical.Operations
            .Where(o => o.Member.StartsWith("SecretKit.Infisical.Management.", StringComparison.Ordinal) &&
                !o.Member.Contains(".ManagementClient.", StringComparison.Ordinal)).Select(o => "factory." + o.Id));
    }

    private static void RequireVariants(AdmissionInventory inventory, string member, IEnumerable<string> variants)
    {
        AdmissionOperation operation = inventory.Operations.Single(o =>
            o.Member.Contains("." + member + "(", StringComparison.Ordinal));
        if (variants.Except(operation.Variants, StringComparer.Ordinal).Any())
            throw new InvalidDataException("Missing declared discriminator: " + operation.Id);
    }

    // Evaluate the deliberately small schema vocabulary used by the admission
    // file. Unsupported validation keywords fail the test rather than silently
    // treating a future schema extension as checked. No schema package needed.
    [Test]
    [Arguments("src/SecretKit.Infisical/Client.cs", true)]
    [Arguments("src/SecretKit.Infisical/Dynamic/Profiles/Profile.cs", true)]
    [Arguments("src/SecretKit.AzureKeyVault.Management/Access/Scopes.cs", true)]
    [Arguments("eng/ArmContracts/Bindings.txt", true)]
    [Arguments("eng/ArmContracts/ArmContractReader.cs", true)]
    [Arguments("eng/ArmContracts/Generate.cs", true)]
    [Arguments("eng/ArmContracts/LockedPackage.fsx", true)]
    [Arguments("eng/ArmContracts/ArmContracts.targets", true)]
    [Arguments("src/SecretKit.AzureKeyVault.Management/packages.lock.json", true)]
    [Arguments("eng/openapi/templates/Client.Class.liquid", true)]
    [Arguments("eng/openapi/templates/Unowned.liquid", false)]
    [Arguments("eng/openapi/raw.json", false)]
    [Arguments("eng/ArmContracts/Unowned.cs", false)]
    [Arguments("eng/ArmContracts/../ArmContracts/Generate.cs", false)]
    [Arguments("src/SecretKit.AzureKeyVault/packages.lock.json", false)]
    [Arguments("src/Shared/SecretKit.Http.Internal/OperationBudget.cs", true)]
    [Arguments("src/Shared/SecretKit.Azure.Internal/AzureFailureClassification.cs", true)]
    [Arguments("src/Shared/SecretKit.Azure.Internal/AzureFailureClassifications.cs", false)]
    [Arguments("src/Shared/SecretKit.Azure.Internal/Nested/AzureFailureClassification.cs", false)]
    [Arguments("src/Shared/SecretKit.Azure.Internal/AzureFailureClassificationXcs", false)]
    [Arguments("src/Shared/SecretKitXAzure.Internal/AzureFailureClassification.cs", false)]
    [Arguments("src/Shared/SecretKit.Telemetry.Internal/SecretKitTelemetry.cs", true)]
    [Arguments("src/Shared/Other/Policy.cs", false)]
    [Arguments("src/Shared/SecretKit.Http.Internal/../Policy.cs", false)]
    [Arguments("src/Shared/SecretKit.Http.Internal/bin/Policy.cs", false)]
    [Arguments("src/Shared/SecretKit.Http.Internal/OBJ/Policy.cs", false)]
    [Arguments("src/Shared/SecretKit.Telemetry.Internal//Policy.cs", false)]
    [Arguments("src/Shared/SecretKit.Telemetry.Internal\\Policy.cs", false)]
    [Arguments("src/SecretKit.Infisical/../Client.cs", false)]
    [Arguments("src/SecretKit.Infisical/Secrets//Client.cs", false)]
    [Arguments("src/SecretKit.Infisical/bin/Client.cs", false)]
    [Arguments("src/SecretKit.Infisical/Dynamic/OBJ/Client.cs", false)]
    [Arguments("src/SecretKit.Infisical/Secrets/bIn/Client.cs", false)]
    [Arguments("src/SecretKit.Infisical/Secrets/obj/Client.cs", false)]
    [Arguments("src/SecretKit.Infisical/Secrets\\Client.cs", false)]
    [Arguments("src/SecretKit.Core/Client.cs", false)]
    [Arguments("/src/SecretKit.Infisical/Client.cs", false)]
    public async Task SourcePathSchemaAdmitsOnlyReviewedHandwrittenRoots(string file, bool valid)
    {
        using JsonDocument schema = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(RepositoryRoot(),
            "docs", "internal", "releases", "admission", "admission.schema.json")));
        using JsonDocument value = JsonDocument.Parse(JsonSerializer.Serialize(file));
        JsonElement fileSchema = schema.RootElement.GetProperty("properties").GetProperty("sources")
            .GetProperty("items").GetProperty("properties").GetProperty("file");
        if (valid)
            ValidateSchema(value: value.RootElement, schema: fileSchema, root: schema.RootElement);
        else
            await Assert.That(() => ValidateSchema(value: value.RootElement, schema: fileSchema, root: schema.RootElement))
                .Throws<InvalidDataException>();
    }

    private static void ValidateSchema(JsonElement value, JsonElement schema, JsonElement root)
    {
        string[] keywords = ["$schema", "title", "$defs", "$ref", "type", "const", "enum", "properties",
            "required", "additionalProperties", "items", "minItems", "maxItems", "uniqueItems",
            "minLength", "maxLength", "pattern"];
        if (schema.EnumerateObject().Any(p => !keywords.Contains(p.Name, StringComparer.Ordinal)))
            throw new InvalidDataException("Unsupported admission schema keyword.");
        if (schema.TryGetProperty("$ref", out JsonElement reference))
        {
            string[] path = reference.GetString()!.Split('/');
            if (path.Length != 3 || path[0] != "#" || path[1] != "$defs")
                throw new InvalidDataException("Unsupported admission schema reference.");
            ValidateSchema(value, schema: root.GetProperty("$defs").GetProperty(path[2]), root);
            return;
        }
        void Require(bool condition)
        {
            if (!condition) throw new InvalidDataException("Admission schema mismatch.");
        }
        if (schema.TryGetProperty("const", out JsonElement constant))
            Require(JsonElement.DeepEquals(element1: value, element2: constant));
        if (schema.TryGetProperty("enum", out JsonElement choices))
            Require(choices.EnumerateArray().Any(choice => JsonElement.DeepEquals(element1: value, element2: choice)));
        if (schema.TryGetProperty("type", out JsonElement type))
            Require(type.GetString() switch
            {
                "object" => value.ValueKind == JsonValueKind.Object,
                "array" => value.ValueKind == JsonValueKind.Array,
                "string" => value.ValueKind == JsonValueKind.String,
                _ => throw new InvalidDataException("Unsupported admission schema type.")
            });
        if (value.ValueKind == JsonValueKind.Object)
        {
            JsonProperty[] properties = value.EnumerateObject().ToArray();
            Require(properties.Select(p => p.Name).Distinct(StringComparer.Ordinal).Count() == properties.Length);
            if (schema.TryGetProperty("required", out JsonElement required))
                foreach (JsonElement name in required.EnumerateArray())
                    Require(value.TryGetProperty(name.GetString()!, out _));
            if (schema.TryGetProperty("properties", out JsonElement expected))
                foreach (JsonProperty property in properties)
                {
                    if (expected.TryGetProperty(property.Name, out JsonElement child))
                        ValidateSchema(property.Value, schema: child, root);
                    else Require(!schema.TryGetProperty("additionalProperties", out JsonElement additional) ||
                        additional.ValueKind != JsonValueKind.False);
                }
        }
        if (value.ValueKind == JsonValueKind.Array)
        {
            JsonElement[] items = value.EnumerateArray().ToArray();
            if (schema.TryGetProperty("minItems", out JsonElement minimum)) Require(items.Length >= minimum.GetInt32());
            if (schema.TryGetProperty("maxItems", out JsonElement maximum)) Require(items.Length <= maximum.GetInt32());
            if (schema.TryGetProperty("uniqueItems", out JsonElement unique) && unique.GetBoolean())
                for (int index = 0; index < items.Length; index++)
                    Require(!items.Take(index).Any(previous => JsonElement.DeepEquals(element1: previous, element2: items[index])));
            if (schema.TryGetProperty("items", out JsonElement itemSchema))
                foreach (JsonElement item in items) ValidateSchema(value: item, schema: itemSchema, root);
        }
        if (value.ValueKind == JsonValueKind.String)
        {
            string text = value.GetString()!;
            if (schema.TryGetProperty("minLength", out JsonElement minimum)) Require(text.Length >= minimum.GetInt32());
            if (schema.TryGetProperty("maxLength", out JsonElement maximum)) Require(text.Length <= maximum.GetInt32());
            if (schema.TryGetProperty("pattern", out JsonElement pattern))
                Require(Regex.IsMatch(text, pattern.GetString()!, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)));
        }
    }

    private static AdmissionInventory Example() => new(1, Kind: "current-admission", Provider: "Infisical",
        Policy: "complete-live", [new(File: "src/SecretKit.Infisical/Secrets/InfisicalSecretClient.cs", Sha256: new string('a', 64)),
            .. Admission.InfisicalContractInputs.Select(p => new FileDigest(File: p, Sha256: new string('a', 64)))],
        [new(Id: "read", Member: "SecretKit.Infisical.InfisicalSecretClient.ReadAsync", ["selected-version"],
            Contract: "implemented-subset", Effect: "Selected-authority owned material, not metadata-only visibility.",
            RequiredCases: ["selected-contract", "denied-authority", "cancellation-boundary", "independent-effect"], Prerequisites: ["owned-environment", "runtime-identity", "observer-identity"])],
        ["Removed third-party connection/sync catalog; no callable compatibility aliases."]);

    [Test]
    [Arguments("global.json")]
    [Arguments("src/SecretKit.Infisical.Management/SecretKit.Infisical.Management.csproj")]
    [Arguments("docs/internal/providers/infisical-management-descriptors.json")]
    [Arguments("eng/openapi/GenerateManagementDescriptors.cs")]
    [Arguments("eng/openapi/ManagementDescriptorTemplate.cs")]
    [Arguments("eng/openapi/ManagementDescriptors.targets")]
    [Arguments("eng/openapi/infisical-management-grants.tsv")]
    public async Task MissingDescriptorProductionInputCannotBeAdmitted(string path)
    {
        AdmissionInventory inventory = Example();
        string[] members = inventory.Operations.Select(operation => operation.Member).ToArray();
        Admission.Validate(inventory, members);
        var missing = inventory with { Sources = inventory.Sources.Where(source => source.File != path).ToArray() };
        var failure = await Assert.That(() => Admission.Validate(missing, members)).Throws<ReleaseException>();
        await Assert.That(failure!.Message).IsEqualTo("admission-runtime-contract-inputs");
    }

    [Test]
    public void CurrentAdmissionIsIndependentOfHistoricalResearchOrPassingCases()
    {
        AdmissionInventory inventory = Example();
        Admission.Validate(inventory, ["SecretKit.Infisical.InfisicalSecretClient.ReadAsync"]);
    }

    [Test]
    [Arguments("historical")]
    [Arguments("omitted")]
    [Arguments("duplicate")]
    [Arguments("variant")]
    [Arguments("depth")]
    [Arguments("source")]
    [Arguments("missing-effect")]
    public async Task CurrentAdmissionRejectsOmissionsAndMisrepresentedContracts(string fault)
    {
        AdmissionInventory inventory = Example();
        string[] members = ["SecretKit.Infisical.InfisicalSecretClient.ReadAsync"];
        inventory = fault switch
        {
            "historical" => inventory with { Kind = "ContractResearchOnly" },
            "omitted" => inventory with { Operations = [] },
            "duplicate" => inventory with { Operations = [inventory.Operations[0], inventory.Operations[0]] },
            "variant" => inventory with { Operations = [inventory.Operations[0] with { Variants = ["same", "same"] }] },
            "depth" => inventory with { Policy = "offline-only" },
            "source" => inventory with { Sources = [new(File: "../historical.json", Sha256: new string('a', 64))] },
            "missing-effect" => inventory with { Operations = [inventory.Operations[0] with { Effect = "" }] },
            _ => throw new InvalidOperationException()
        };
        await Assert.That(() => Admission.Validate(inventory, members)).Throws<ReleaseException>();
        if (fault == "omitted")
        {
            await Assert.That(() => Admission.Validate(Example(), [.. members, "Retained.UncoveredOperation"]))
                .Throws<ReleaseException>();
        }
    }

    [Test]
    public async Task CompiledRemoteMemberDenominatorIsRecordedBeforeEvidence()
    {
        var assemblies = new[]
        {
            typeof(SecretKit.Infisical.InfisicalConnection).Assembly,
            typeof(SecretKit.Infisical.Management.ManagementClient).Assembly,
            typeof(SecretKit.AzureKeyVault.AzureKeyVaultClient).Assembly,
            typeof(SecretKit.AzureKeyVault.Management.VaultAdministration).Assembly
        };
        var inventory = assemblies.ToDictionary(a => a.GetName().Name!,
            a => Admission.PublicRemoteMembers(a.Location), StringComparer.Ordinal);
        foreach (var family in inventory)
        {
            await Assert.That(family.Value.Length > 0).IsTrue();
            await Assert.That(family.Value.Distinct(StringComparer.Ordinal).Count()).IsEqualTo(family.Value.Length);
            await Assert.That(family.Value.SequenceEqual(Admission.PublicRemoteMembers(
                assemblies.Single(a => a.GetName().Name == family.Key).Location))).IsTrue();
        }
        await Assert.That(inventory["SecretKit.Infisical"].Any(m => m.Contains(".AcquireDatabaseAsync(", StringComparison.Ordinal))).IsTrue();
        await Assert.That(inventory["SecretKit.Infisical.Management"].Any(m => m.Contains("Gateway", StringComparison.Ordinal))).IsTrue();
        await Assert.That(inventory["SecretKit.Infisical.Management"].Any(m => m.Contains("SecretRotation", StringComparison.Ordinal))).IsTrue();
        await Assert.That(inventory["SecretKit.AzureKeyVault.Management"].Any(m => m.Contains(".QueryBatchAsync(", StringComparison.Ordinal))).IsTrue();
        DirectoryInfo? root = new(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx")))
            root = root.Parent;
        if (root is null)
            throw new InvalidOperationException("Repository root unavailable.");
        // Derived, build-dependent audit dump. Keep it out of task evidence and
        // tracked docs: artifacts/ is gitignored and is the repo's existing home
        // for generated output (see .gitignore). Generation stays a test side
        // effect only for audit convenience; nothing reads this file back.
        string artifacts = Path.Combine(root.FullName, "artifacts");
        Directory.CreateDirectory(artifacts);
        await File.WriteAllBytesAsync(Path.Combine(artifacts, "compiled-remote-members.json"),
            JsonSerializer.SerializeToUtf8Bytes(inventory, Manifest.JsonOptions));
    }
}

internal static class AdmissionSourceCoverage
{
    internal static void Verify(string root, IEnumerable<string> sourceRoots, IEnumerable<FileDigest> sources,
        IEnumerable<string>? additionalFiles = null)
    {
        FileDigest[] inventory = sources.ToArray();
        string[] files = sourceRoots.SelectMany(HandwrittenFiles)
            .Select(file => Path.GetRelativePath(relativeTo: root, path: file).Replace(oldChar: '\\', newChar: '/')).Concat(additionalFiles ?? []).ToArray();
        Manifest.ExactSet(actual: inventory.Select(source => source.File), expected: files, "admission-source-coverage");
        foreach (FileDigest source in inventory)
            if (source.Sha256 != Manifest.Hash(File.ReadAllBytes(Path.Combine(root, source.File))))
                throw new InvalidDataException("Admission source digest mismatch.");
    }

    private static IEnumerable<string> HandwrittenFiles(string directory)
    {
        foreach (string file in Directory.EnumerateFiles(path: directory, searchPattern: "*.cs"))
            yield return file;
        foreach (string child in Directory.EnumerateDirectories(directory))
        {
            string name = Path.GetFileName(child);
            if (name.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("obj", StringComparison.OrdinalIgnoreCase))
                continue;
            foreach (string file in HandwrittenFiles(child))
                yield return file;
        }
    }
}
