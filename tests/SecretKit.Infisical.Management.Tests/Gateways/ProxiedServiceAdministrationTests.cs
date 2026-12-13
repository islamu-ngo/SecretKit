using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management.Tests;

public sealed class ProxiedServiceAdministrationTests
{
    private const string Org = "org-private";
    private const string Project = "project-private";
    private const string EnvironmentName = "env-private";
    private const string Id = "7b15ac64-78ee-4fa5-a7b4-eb2da9ac5796";
    private const string Name = "service-private";

    [Test]
    public async Task InvalidUnicodePathCannotAliasAnotherProxySelection()
    {
        await Assert.That(() => ProxiedServiceAdministrationOperations.NameTarget(organizationId: Org, projectId: Project,
            environment: EnvironmentName, Name, secretPath: "/\uDC00")).Throws<ArgumentException>();
        await Assert.That(() => ProxiedServiceAdministrationOperations.List(organizationId: Org, projectId: Project,
            environment: EnvironmentName, secretPath: "/\uDC00").Dispose()).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(" " + Id)]
    [Arguments(Id + " ")]
    public async Task PaddedProxiedServiceUuidCannotEnterInventory(string serviceId)
    {
        // Keep the parent and child in agreement so only UUID grammar can reject this row.
        var service = Metadata(credentials: true, access: true);
        service["id"] = serviceId;
        service["credentials"]![0]!["serviceId"] = serviceId;
        var page = new JsonObject { ["projectSlug"] = "slug-private", ["services"] = new JsonArray(service) };
        using var json = JsonDocument.Parse(page.ToJsonString());
        using var request = ProxiedServiceAdministrationOperations.List(
            organizationId: Org, projectId: Project, environment: EnvironmentName);
        await Assert.That(async () =>
        {
            using var inventory = await request.ReadFixtureAsync(json.RootElement);
        }).Throws<ManagementContractException>();
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    [Arguments(4)]
    [Arguments(5)]
    public async Task ActualManagementBindingsReturnEstablishedContracts(int route)
    {
        using var wire = new Wire(Response(route));
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), organizationId: Org, projectId: Project);
        using var credential = new ProxiedServiceCredentialInput(ProxiedServiceCredentialRole.HeaderRewrite);
        using var creation = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private", [credential]);
        using var update = new ProxiedServiceUpdate(isEnabled: false);
        if (route == 0)
        {
            using var request = ProxiedServiceAdministrationOperations.List(organizationId: Org, projectId: Project, environment: EnvironmentName);
            var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(
                "infisical.get.v1.proxied.services", ProxiedServiceAdministrationOperations.ListTarget(organizationId: Org, projectId: Project, environment: EnvironmentName)));
            await Assert.That(result.IsSuccess).IsTrue();
            using var value = result.Value;
            await Assert.That(value.Services.Single().CanProxy).IsTrue();
            await Assert.That(wire.Path).IsEqualTo("/api/v1/proxied-services?projectId=" + Project + "&environment=" + EnvironmentName);
        }
        else
        {
            using var request = Request(route, creation, update);
            var target = Target(route, creation, update);
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt);
            await Assert.That(result.IsSuccess).IsTrue();
            using var value = result.Value;
            await Assert.That(value.Id).IsEqualTo(Id);
            await Assert.That(value.Credentials.IsPresent).IsEqualTo(route != 4);
            if (route == 1)
            {
                await Assert.That(wire.Stored!["projectId"]!.GetValue<string>()).IsEqualTo(Project);
                await Assert.That(wire.Stored["environment"]!.GetValue<string>()).IsEqualTo(EnvironmentName);
                await Assert.That(wire.Stored["credentials"]![0]!["role"]!.GetValue<string>()).IsEqualTo("header-rewrite");
            }
            if (route == 3) await Assert.That(wire.Stored!["isEnabled"]!.GetValue<bool>()).IsFalse();
            if (receipt is not null)
            {
                await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
                await Assert.That((await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
                await Assert.That(wire.Revision).IsEqualTo(1);
            }
        }
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    [Arguments(4)]
    [Arguments(5)]
    public async Task ManagementRoutesKeepNativeQueriesWithoutDispatch(int route)
    {
        using var wire = new Wire("{}");
        var origin = new Uri("https://management.test");
        using var transport = Transport(wire);
        using var credential = new ProxiedServiceCredentialInput(ProxiedServiceCredentialRole.HeaderRewrite);
        using var creation = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private", [credential]);
        using var update = new ProxiedServiceUpdate(isEnabled: false);
        using var body = new StringContent("{}");
        using var message = await (route switch
        {
            0 => Build(ProxiedServiceAdministrationOperations.List(organizationId: Org, projectId: Project, environment: EnvironmentName), null),
            5 => Build(ProxiedServiceAdministrationOperations.GetByName(organizationId: Org, projectId: Project, environment: EnvironmentName, Name, secretPath: ""), null),
            _ => Build(Request(route, creation, update), route is 1 or 3 ? body : null)
        });
        await Assert.That(message.Method).IsEqualTo(route switch { 1 => HttpMethod.Post, 3 => HttpMethod.Patch, 4 => HttpMethod.Delete, _ => HttpMethod.Get });
        await Assert.That(new Uri(origin, message.RequestUri!).PathAndQuery).IsEqualTo(route switch
        {
            0 => "/api/v1/proxied-services?projectId=" + Project + "&environment=" + EnvironmentName,
            1 => "/api/v1/proxied-services",
            5 => "/api/v1/proxied-services/slug/" + Name + "?projectId=" + Project + "&environment=" + EnvironmentName + "&secretPath=",
            _ => "/api/v1/proxied-services/" + Id
        });
        if (route is 1 or 3)
            await Assert.That(await message.Content!.ReadAsStringAsync()).IsEqualTo("{}");
        else
            await Assert.That(message.Content is null).IsTrue();
        await Assert.That(wire.Path).IsNull();

        async Task<HttpRequestMessage> Build<T>(ManagementRequest<T> operation, HttpContent? content) where T : notnull
        {
            using (operation)
                return await transport.BuildAsync(operation, content, CancellationToken.None);
        }
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    [Arguments(4)]
    [Arguments(5)]
    public async Task EachSuccessShapeOwnsProtectedNativeMetadata(int route)
    {
        using var credential = new ProxiedServiceCredentialInput(ProxiedServiceCredentialRole.HeaderRewrite);
        using var creation = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private", [credential]);
        using var update = new ProxiedServiceUpdate();
        using var json = JsonDocument.Parse(Response(route));
        ProxiedServiceList? list = null;
        ProxiedServiceSummary service;
        if (route == 0)
        {
            using var request = ProxiedServiceAdministrationOperations.List(organizationId: Org, projectId: Project, environment: EnvironmentName);
            list = await request.ReadFixtureAsync(json.RootElement);
            service = list.Services.Single();
            await Assert.That(list.ProjectSlug).IsEqualTo("slug-private");
        }
        else
        {
            using var request = Request(route, creation, update);
            service = await request.ReadFixtureAsync(json.RootElement);
        }
        using var owned = service;
        using var ownedList = list;
        json.Dispose();
        await Assert.That(service.Id).IsEqualTo(Id);
        await Assert.That(service.LastUsedAt.IsPresent).IsTrue();
        await Assert.That(service.LastUsedAt.IsNull).IsTrue();
        await Assert.That(service.IsEnabled.IsPresent).IsFalse();
        await Assert.That(service.IsEnabled.IsNull).IsFalse();
        await Assert.That(service.Credentials.IsPresent).IsEqualTo(route != 4);
        await Assert.That(service.CanProxy).IsEqualTo(route is 0 or 2 or 5 ? true : null);
        if (route != 4)
        {
            var metadata = service.Credentials.Value.Single();
            await Assert.That(metadata.Role).IsEqualTo("future-role");
            await Assert.That(metadata.HeaderPurpose.Value).IsEqualTo("future-purpose");
            await Assert.That(metadata.SubstitutionSurfaces.Value.Single()).IsEqualTo("future-surface");
            await Assert.That(metadata.DynamicSecretName.IsPresent).IsTrue();
            await Assert.That(metadata.DynamicSecretName.IsNull).IsTrue();
            await Assert.That(metadata.SecretKey.IsPresent).IsFalse();
            await Assert.That(metadata.PlaceholderValue.Value.Reveal()).IsEqualTo("placeholder-private");
            await Assert.That(metadata.CallerCanLease.IsPresent).IsEqualTo(route is 0 or 2 or 5);
            if (route is 0 or 2 or 5) await Assert.That(metadata.CallerCanLease.Value).IsFalse();
            await Assert.That(JsonSerializer.Serialize(metadata)).IsEqualTo("{}");
            await Assert.That(metadata.ToString().Contains("private", StringComparison.Ordinal)).IsFalse();
            service.Dispose();
            await Assert.That(() => metadata.PlaceholderValue.Value.Reveal()).Throws<ObjectDisposedException>();
        }
        await Assert.That(JsonSerializer.Serialize(service)).IsEqualTo("{}");
        await Assert.That(service.ToString().Contains("private", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    public async Task CredentialAlternativesCopyArraysSecretsAndPreserveOmission(int variant)
    {
        using var placeholder = SecretMaterial.FromText("placeholder-private");
        var surfaces = new[] { ProxiedServiceSubstitutionSurface.Header, ProxiedServiceSubstitutionSurface.Path,
            ProxiedServiceSubstitutionSurface.Query, ProxiedServiceSubstitutionSurface.Body };
        using var credential = Credential(variant, placeholder, surfaces);
        placeholder.Dispose();
        using var creation = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private", [credential], variant == 0 ? null : "", variant == 0 ? null : false);
        using var update = new ProxiedServiceUpdate(Name, hostPattern: "host-private", variant == 0 ? null : false, [credential]);
        credential.Dispose();
        Array.Fill(surfaces, (ProxiedServiceSubstitutionSurface)99);
        using var request = ProxiedServiceAdministrationOperations.Create(Org, creation);
        using var independentValue = SecretMaterial.FromText("placeholder-private");
        using var independent = Credential(variant, independentValue, [ProxiedServiceSubstitutionSurface.Header,
            ProxiedServiceSubstitutionSurface.Path, ProxiedServiceSubstitutionSurface.Query, ProxiedServiceSubstitutionSurface.Body]);
        using var selection = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private", [independent], variant == 0 ? null : "", variant == 0 ? null : false);
        await Assert.That(request.Target.SecondaryId).IsEqualTo(ProxiedServiceAdministrationOperations.CreationTarget(Org, selection).SecondaryId);
        using var patch = ProxiedServiceAdministrationOperations.Update(organizationId: Org, projectId: Project, serviceId: Id, update);
        using var independentlySelectedPatch = new ProxiedServiceUpdate(Name, hostPattern: "host-private", variant == 0 ? null : false, [independent]);
        await Assert.That(patch.Target.SecondaryId).IsEqualTo(ProxiedServiceAdministrationOperations.UpdateTarget(organizationId: Org, projectId: Project, serviceId: Id, independentlySelectedPatch).SecondaryId);
        creation.Dispose();
        update.Dispose();
        byte[] bytes = request.CopyBody()!;
        try
        {
            using var json = JsonDocument.Parse(bytes);
            JsonElement root = json.RootElement, material = root.GetProperty("credentials")[0];
            await Assert.That(root.TryGetProperty("secretPath", out _)).IsEqualTo(variant != 0);
            await Assert.That(root.TryGetProperty("isEnabled", out _)).IsEqualTo(variant != 0);
            await Assert.That(material.GetProperty("role").GetString()).IsEqualTo(variant % 2 == 0 ? "header-rewrite" : "credential-substitution");
            await Assert.That(material.TryGetProperty("placeholderValue", out _)).IsEqualTo(variant >= 2);
            if (variant >= 2)
            {
                await Assert.That(material.GetProperty("placeholderValue").GetString()).IsEqualTo("placeholder-private");
                await Assert.That(material.GetProperty("substitutionSurfaces").GetArrayLength()).IsEqualTo(4);
                await Assert.That(material.GetProperty("headerPrefix").GetString()).IsEqualTo("");
                await Assert.That(material.GetProperty("headerPurpose").GetString()).IsEqualTo(variant == 2 ? "username" : "password");
            }
        }
        finally { Array.Clear(bytes); }
        foreach (object value in new object[] { independent, selection, independentlySelectedPatch, request })
        {
            await Assert.That(JsonSerializer.Serialize(value).Contains("private", StringComparison.Ordinal)).IsFalse();
            await Assert.That(value.ToString()!.Contains("private", StringComparison.Ordinal)).IsFalse();
        }
        await Assert.That(() => ProxiedServiceAdministrationOperations.Create(Org, creation)).Throws<ObjectDisposedException>();
        await Assert.That(() => ProxiedServiceAdministrationOperations.Update(organizationId: Org, projectId: Project, serviceId: Id, update)).Throws<ObjectDisposedException>();
        request.Dispose();
        await Assert.That(() => request.CopyBody()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task ReadSelectionHashesDistinguishEnvironmentPathOmissionEmptyAndName()
    {
        var omitted = ProxiedServiceAdministrationOperations.ListTarget(organizationId: Org, projectId: Project, environment: EnvironmentName);
        var empty = ProxiedServiceAdministrationOperations.ListTarget(organizationId: Org, projectId: Project, environment: EnvironmentName, secretPath: "");
        var root = ProxiedServiceAdministrationOperations.ListTarget(organizationId: Org, projectId: Project, environment: EnvironmentName, secretPath: "/");
        await Assert.That(omitted.SecondaryId == empty.SecondaryId).IsFalse();
        await Assert.That(empty.SecondaryId == root.SecondaryId).IsFalse();
        await Assert.That(root.SecondaryId == ProxiedServiceAdministrationOperations.ListTarget(organizationId: Org, projectId: Project, environment: "another-private", secretPath: "/").SecondaryId).IsFalse();
        var byName = ProxiedServiceAdministrationOperations.NameTarget(organizationId: Org, projectId: Project, environment: EnvironmentName, Name, secretPath: "/");
        await Assert.That(byName.ResourceId).IsEqualTo(Name);
        await Assert.That(byName.SecondaryId).IsEqualTo(root.SecondaryId);
        using var request = ProxiedServiceAdministrationOperations.GetByName(organizationId: Org, projectId: Project, environment: EnvironmentName, name: "name/private", secretPath: "");
        await Assert.That(request.Path).IsEqualTo("/api/v1/proxied-services/slug/name%2Fprivate?projectId=" + Project + "&environment=" + EnvironmentName + "&secretPath=");
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    public async Task OptionalCredentialMetadataKeepsEachNullAndOmission(int variant)
    {
        var service = Metadata(credentials: true, access: true);
        var credential = service["credentials"]![0]!.AsObject();
        string[] fields = ["dynamicSecretField", "dynamicSecretName", "headerName", "headerPrefix", "headerPurpose",
            "placeholderKey", "placeholderValue", "secretKey", "substitutionSurfaces"];
        foreach (string field in fields)
        {
            credential.Remove(field);
            if (variant > 0) credential[field] = variant == 1 ? null :
                field == "substitutionSurfaces" ? new JsonArray() : JsonValue.Create("");
        }
        using var request = ProxiedServiceAdministrationOperations.Get(organizationId: Org, projectId: Project, serviceId: Id);
        using var json = JsonDocument.Parse(new JsonObject { ["service"] = service }.ToJsonString());
        using var result = await request.ReadFixtureAsync(json.RootElement);
        var value = result.Credentials.Value.Single();
        foreach (bool present in new[] { value.DynamicSecretField.IsPresent, value.DynamicSecretName.IsPresent, value.HeaderName.IsPresent,
            value.HeaderPrefix.IsPresent, value.HeaderPurpose.IsPresent, value.PlaceholderKey.IsPresent, value.PlaceholderValue.IsPresent,
            value.SecretKey.IsPresent, value.SubstitutionSurfaces.IsPresent }) await Assert.That(present).IsEqualTo(variant > 0);
        await Assert.That(value.SubstitutionSurfaces.IsNull).IsEqualTo(variant == 1);
        await Assert.That(value.PlaceholderValue.IsNull).IsEqualTo(variant == 1);
        if (variant == 2)
        {
            await Assert.That(value.SubstitutionSurfaces.Value.Count).IsEqualTo(0);
            await Assert.That(value.PlaceholderValue.Value.Reveal()).IsEqualTo("");
        }
    }

    [Test]
    [Arguments(true, SecretErrorCategory.Invalid)]
    [Arguments(false, SecretErrorCategory.Unknown)]
    public async Task CredentialRowsKeepCorrespondenceAndMaterialFailureInResponseOrder(bool foreignFirst, SecretErrorCategory? expected)
    {
        var row = Metadata(credentials: true, access: false);
        var credentials = row["credentials"]!.AsArray();
        var foreign = credentials[0]!.DeepClone();
        foreign["serviceId"] = Guid.Empty.ToString();
        var malformed = credentials[0]!.DeepClone();
        malformed["placeholderValue"] = false;
        credentials.Add(foreignFirst ? foreign : malformed);
        credentials.Add(foreignFirst ? malformed : foreign);
        using var wire = new Wire(new JsonObject { ["service"] = row }.ToJsonString());
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), organizationId: Org, projectId: Project);
        using var update = new ProxiedServiceUpdate();
        using var request = ProxiedServiceAdministrationOperations.Update(organizationId: Org, projectId: Project, serviceId: Id, update);
        var receipt = client.CreateReceipt(request);
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId,
            ProxiedServiceAdministrationOperations.UpdateTarget(organizationId: Org, projectId: Project, serviceId: Id, update)), receipt);
        if (result.IsSuccess) result.Value.Dispose();
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task EmptyPatchNonemptyCredentialAndResponseBudgetsStayIndependent()
    {
        using var update = new ProxiedServiceUpdate();
        using var request = ProxiedServiceAdministrationOperations.Update(organizationId: Org, projectId: Project, serviceId: Id, update);
        byte[] bytes = request.CopyBody()!;
        try { await Assert.That(Encoding.UTF8.GetString(bytes)).IsEqualTo("{}"); }
        finally { Array.Clear(bytes); }
        await Assert.That(() => new ProxiedServiceUpdate(credentials: [])).Throws<ArgumentException>();
        using var input = new ProxiedServiceCredentialInput(ProxiedServiceCredentialRole.CredentialSubstitution,
            dynamicSecretField: new string('x', 255), dynamicSecretName: new string('x', 255), headerName: new string('x', 255),
            headerPrefix: new string('x', 255), placeholderKey: new string('x', 255), secretKey: new string('x', 255));
        await Assert.That(() => new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private",
            Enumerable.Repeat(input, 1001))).Throws<ArgumentException>();
        await Assert.That(() => new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private",
            Enumerable.Repeat(input, 100))).Throws<ArgumentException>();
        var root = new JsonObject
        {
            ["projectSlug"] = "slug-private",
            ["services"] = new JsonArray(
                Enumerable.Range(start: 0, count: 1001).Select(_ => (JsonNode)Metadata(credentials: true, access: true)).ToArray())
        };
        using var list = ProxiedServiceAdministrationOperations.List(organizationId: Org, projectId: Project, environment: EnvironmentName);
        using var json = JsonDocument.Parse(root.ToJsonString());
        await Assert.That(async () => await list.ReadFixtureAsync(json.RootElement)).Throws<ManagementContractException>();
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    [Arguments(4)]
    [Arguments(5)]
    [Arguments(6)]
    [Arguments(7)]
    [Arguments(8)]
    [Arguments(9)]
    [Arguments(10)]
    [Arguments(11)]
    public async Task InvalidPublishedInputsFailBeforeAcquisition(int defect)
    {
        Action action = () =>
        {
            using var value = SecretMaterial.FromText(defect == 6 ? new string('x', 256) : "value-private");
            using var credential = defect switch
            {
                0 => new ProxiedServiceCredentialInput((ProxiedServiceCredentialRole)99),
                1 => new(ProxiedServiceCredentialRole.HeaderRewrite, headerName: ""),
                2 => new(ProxiedServiceCredentialRole.HeaderRewrite, headerPrefix: new string('x', 256)),
                3 => new(ProxiedServiceCredentialRole.HeaderRewrite, headerPurpose: (ProxiedServiceHeaderPurpose)99),
                4 => new(ProxiedServiceCredentialRole.HeaderRewrite, substitutionSurfaces: []),
                5 => new(ProxiedServiceCredentialRole.HeaderRewrite, substitutionSurfaces: [(ProxiedServiceSubstitutionSurface)99]),
                6 => new(ProxiedServiceCredentialRole.HeaderRewrite, placeholderValue: value),
                _ => new(ProxiedServiceCredentialRole.HeaderRewrite)
            };
            using var creation = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName,
                name: defect == 7 ? "" : Name, hostPattern: defect == 8 ? new string('x', 256) : "host-private", defect == 9 ? [] : [credential]);
            if (defect == 10) _ = ProxiedServiceAdministrationOperations.Get(organizationId: Org, projectId: Project, serviceId: "invalid-private");
            if (defect == 11) _ = ProxiedServiceAdministrationOperations.List(organizationId: Org, projectId: Project, environment: "");
        };
        await Assert.That(action).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    [Arguments(4)]
    [Arguments(5)]
    [Arguments(6)]
    [Arguments(7)]
    public async Task IndependentResponseFailuresDoNotWeakenPublishedShapes(int defect)
    {
        var service = Metadata(credentials: true, access: true);
        switch (defect)
        {
            case 0: service.Remove("canProxy"); break;
            case 1: service.Remove("credentials"); break;
            case 2: service["folderId"] = "invalid-private"; break;
            case 3: service["isEnabled"] = null; break;
            case 4: service["lastUsedAt"] = "invalid-private"; break;
            case 5: service["credentials"]![0]!["serviceId"] = "00000000-0000-0000-0000-000000000000"; break;
            case 6: service["credentials"]![0]!["callerCanLease"] = null; break;
            case 7: service["credentials"]![0]!["substitutionSurfaces"] = new JsonArray(1); break;
        }
        using var request = ProxiedServiceAdministrationOperations.Get(organizationId: Org, projectId: Project, serviceId: Id);
        using var json = JsonDocument.Parse(new JsonObject { ["service"] = service }.ToJsonString());
        await Assert.That(async () => await request.ReadFixtureAsync(json.RootElement)).Throws<ManagementContractException>();
    }

    [Test]
    [Arguments(0)]
    [Arguments(1)]
    [Arguments(2)]
    [Arguments(3)]
    [Arguments(4)]
    public async Task IndependentGrantsRejectOriginProjectResourceOperationAndFullBody(int defect)
    {
        using var credential = new ProxiedServiceCredentialInput(ProxiedServiceCredentialRole.HeaderRewrite);
        using var creation = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: "host-private", [credential]);
        using var request = ProxiedServiceAdministrationOperations.Create(Org, creation);
        using var wire = new Wire(Response(1));
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var tokens = new Tokens();
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: Org, projectId: Project);
        using var selected = new ProxiedServiceCreation(projectId: Project, environment: EnvironmentName, Name, hostPattern: defect == 4 ? "other-private" : "host-private", [credential]);
        var target = ProxiedServiceAdministrationOperations.CreationTarget(Org, selected);
        if (defect == 2) target = new(organizationId: Org, projectId: Project, resourceId: "another-private", target.SecondaryId);
        var issuer = defect == 0 ? new ManagementAuthority(new(), tokens, organizationId: Org, projectId: Project) :
            defect == 1 ? new ManagementAuthority(client.Authority, tokens, organizationId: Org, projectId: "another-private") : authority;
        if (defect == 1) target = new(organizationId: Org, projectId: "another-private", resourceId: Name, target.SecondaryId);
        var grant = issuer.IssueGrant(defect == 3 ? "infisical.patch.v1.proxied.services.by.serviceId" : request.OperationId, target);
        await Assert.That((await client.ExecuteAsync(request, authority, grant, client.CreateReceipt(request))).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(tokens.Acquired).IsFalse();
        await Assert.That(wire.Revision).IsEqualTo(0);
    }

    [Test]
    public async Task PreCancellationAndMissingReceiptNeverDispatch()
    {
        using var wire = new Wire(Response(4));
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var tokens = new Tokens();
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: Org, projectId: Project);
        using var request = ProxiedServiceAdministrationOperations.Delete(organizationId: Org, projectId: Project, serviceId: Id);
        var grant = authority.IssueGrant(request.OperationId, new(organizationId: Org, projectId: Project, resourceId: Id));
        var receipt = client.CreateReceipt(request);
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        await Assert.That(async () => await client.ExecuteAsync(request, authority, grant, receipt, cancel.Token)).Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That((await client.ExecuteAsync(request, authority, grant)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(tokens.Acquired).IsFalse();
        await Assert.That(wire.Revision).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CommittedLossAndCancellationNeverReplay(bool cancel)
    {
        using var wire = new Wire(Response(4)) { Lost = !cancel, Hold = cancel };
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), organizationId: Org, projectId: Project);
        using var request = ProxiedServiceAdministrationOperations.Delete(organizationId: Org, projectId: Project, serviceId: Id);
        var grant = authority.IssueGrant(request.OperationId, new(organizationId: Org, projectId: Project, resourceId: Id));
        var receipt = client.CreateReceipt(request);
        using var cancellation = new CancellationTokenSource();
        if (cancel)
        {
            Task committed = wire.Committed.Task;
            Task result = client.ExecuteAsync(request, authority, grant, receipt, cancellation.Token).AsTask();
            await Task.WhenAny(task1: committed, task2: result).WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(committed.IsCompletedSuccessfully).IsTrue();
            await committed.WaitAsync(TimeSpan.FromSeconds(10));
            cancellation.Cancel();
            await Assert.That(async () => await result).Throws<OperationCanceledException>();
        }
        else await Assert.That((await client.ExecuteAsync(request, authority, grant, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That((await client.ExecuteAsync(request, authority, grant, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(wire.Revision).IsEqualTo(1);
    }

    private static ManagementRequest<ProxiedServiceSummary> Request(int route, ProxiedServiceCreation creation, ProxiedServiceUpdate update) => route switch
    {
        1 => ProxiedServiceAdministrationOperations.Create(Org, creation),
        2 => ProxiedServiceAdministrationOperations.Get(organizationId: Org, projectId: Project, serviceId: Id),
        3 => ProxiedServiceAdministrationOperations.Update(organizationId: Org, projectId: Project, serviceId: Id, update),
        4 => ProxiedServiceAdministrationOperations.Delete(organizationId: Org, projectId: Project, serviceId: Id),
        _ => ProxiedServiceAdministrationOperations.GetByName(organizationId: Org, projectId: Project, environment: EnvironmentName, Name)
    };
    private static ManagementTarget Target(int route, ProxiedServiceCreation creation, ProxiedServiceUpdate update) => route switch
    {
        1 => ProxiedServiceAdministrationOperations.CreationTarget(Org, creation),
        3 => ProxiedServiceAdministrationOperations.UpdateTarget(organizationId: Org, projectId: Project, serviceId: Id, update),
        5 => ProxiedServiceAdministrationOperations.NameTarget(organizationId: Org, projectId: Project, environment: EnvironmentName, Name),
        _ => new(organizationId: Org, projectId: Project, resourceId: Id)
    };
    private static ProxiedServiceCredentialInput Credential(int variant, SecretMaterial value, IEnumerable<ProxiedServiceSubstitutionSurface> surfaces) =>
        new(variant % 2 == 0 ? ProxiedServiceCredentialRole.HeaderRewrite : ProxiedServiceCredentialRole.CredentialSubstitution,
            dynamicSecretField: variant >= 2 ? "field-private" : null, dynamicSecretName: variant >= 2 ? "dynamic-private" : null,
            headerName: variant >= 2 ? "header-private" : null, headerPrefix: variant >= 2 ? "" : null,
            variant < 2 ? null : variant == 2 ? ProxiedServiceHeaderPurpose.Username : ProxiedServiceHeaderPurpose.Password,
            variant >= 2 ? "key-private" : null, variant >= 2 ? value : null, variant >= 2 ? "secret-private" : null,
            variant >= 2 ? surfaces : null);

    private static string Response(int route)
    {
        JsonObject service = Metadata(credentials: route != 4, access: route is 0 or 2 or 5);
        return (route == 0 ? new JsonObject { ["projectSlug"] = "slug-private", ["services"] = new JsonArray(service) } :
            new JsonObject { ["service"] = service }).ToJsonString();
    }
    private static JsonObject Metadata(bool credentials, bool access)
    {
        var service = new JsonObject
        {
            ["id"] = Id,
            ["name"] = Name,
            ["folderId"] = Id,
            ["hostPattern"] = "host-private",
            ["createdAt"] = "2026-10-10T00:00:00Z",
            ["updatedAt"] = "2026-10-10T00:00:00Z",
            ["lastUsedAt"] = null
        };
        if (access) service["canProxy"] = true;
        if (credentials)
        {
            var credential = new JsonObject
            {
                ["id"] = Id,
                ["serviceId"] = Id,
                ["role"] = "future-role",
                ["headerPurpose"] = "future-purpose",
                ["dynamicSecretName"] = null,
                ["placeholderValue"] = "placeholder-private",
                ["substitutionSurfaces"] = new JsonArray("future-surface")
            };
            if (access) credential["callerCanLease"] = false;
            service["credentials"] = new JsonArray(credential);
        }
        return service;
    }
    private static ManagementTransport Transport(Wire wire) => new(new("https://management.test"), 65536, null, allowLoopbackDevelopmentHttp: false, wire);
    private sealed class Tokens : IInfisicalTokenSource
    {
        public bool Acquired { get; private set; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            Acquired = true;
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("offline-token"))));
        }
    }
    private sealed class Wire(string response) : HttpMessageHandler
    {
        public string? Path { get; private set; }
        public JsonObject? Stored { get; private set; }
        public int Revision { get; private set; }
        public bool Lost { get; init; }
        public bool Hold { get; init; }
        public TaskCompletionSource Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Path = request.RequestUri!.PathAndQuery;
            if (request.RequestUri.GetLeftPart(UriPartial.Authority) != "https://management.test" ||
                request.Headers.Authorization?.Scheme != "Bearer") return new(HttpStatusCode.Unauthorized);
            if (request.Content is not null) Stored = JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))!.AsObject();
            if (request.Method != HttpMethod.Get) Revision++;
            Committed.TrySetResult();
            if (Hold) await Release.Task.WaitAsync(cancellationToken);
            if (Lost) throw new IOException("Lost response.");
            return new(HttpStatusCode.OK) { Content = new StringContent(response, Encoding.UTF8, "application/json") };
        }
    }
}
