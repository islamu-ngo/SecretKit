using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class ImportWireTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ImportReadEmitsOneCompletedNativeOperation(bool materialRead)
    {
        using var parent = new Activity("import-diagnostic-test").SetIdFormat(ActivityIdFormat.W3C).Start();
        var observations = new ConcurrentQueue<(object? Operation, object? Status)>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "SecretKit.Infisical",
            Sample = (ref ActivityCreationOptions<ActivityContext> options) =>
                options.Parent.TraceId == parent.TraceId ? ActivitySamplingResult.AllData : ActivitySamplingResult.None,
            ActivityStopped = activity =>
            {
                if (activity.TraceId == parent.TraceId)
                    observations.Enqueue((activity.GetTagItem("operation"), activity.GetTagItem("outcome")));
            }
        };
        ActivitySource.AddActivityListener(listener);
        await using var client = Phase5TestSupport.Client(new Response(
            materialRead ? """{"secrets":[]}""" : """{"message":"synthetic","secretImports":[]}"""));

        if (materialRead)
        {
            var outcome = await new InfisicalImportClient(client).ReadImportedSecretsAsync(Target(client));
            using var values = outcome.IsSuccess ? outcome.Value : null;
            await Assert.That(outcome.IsSuccess).IsTrue();
        }
        else
            await Assert.That((await new InfisicalImportClient(client).ListImportsAsync(Target(client))).IsSuccess).IsTrue();

        await Assert.That(observations.Count).IsEqualTo(1);
        await Assert.That(observations.Single().Operation).IsEqualTo("Native");
        await Assert.That(observations.Single().Status).IsEqualTo("Success");
    }

    [Test]
    [Arguments("1.0")]
    [Arguments("1e0")]
    public async Task ImportedRevisionRetainsIntegerWireRepresentation(string version)
    {
        string item = Item("source").Replace(oldValue: "\"version\":1", newValue: "\"version\":" + version, StringComparison.Ordinal);
        string json = $$"""{"secrets":[{{Group(environment: "source", path: "/shared", items: item)}}]}""";
        await using var client = Phase5TestSupport.Client(new Response(json));

        var outcome = await new InfisicalImportClient(client).ReadImportedSecretsAsync(Target(client));
        using var values = outcome.IsSuccess ? outcome.Value : null;

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    [Arguments("\"unmapped\":true,")]
    [Arguments("\"isReplication\":\"false\",")]
    public async Task InvalidDeleteAcknowledgementRetainsUncertaintyAndCannotReplay(string invalidMember)
    {
        string json = $$"""
            {"message":"created","secretImport":{
              {{invalidMember}}
              "id":"{{Phase5TestSupport.OtherId}}","folderId":"{{Phase5TestSupport.Id}}",
              "importPath":"/shared","position":1,"createdAt":"{{Phase5TestSupport.Date}}",
              "updatedAt":"{{Phase5TestSupport.Date}}",
              "importEnv":{"id":"source-id","name":"Source","slug":"source"}
            }
            }
            """;
        // A real delete acknowledgement has no caller-selected source or replication values
        // that would otherwise mask an invalid optional field in the response.
        await using InfisicalConnection client = Phase5TestSupport.Client(new Response(json));
        var target = Target(client, Phase5TestSupport.OtherId);
        var admin = Phase5TestSupport.Admin(client);
        var receipt = client.CreateReceipt(target);

        var outcome = await new InfisicalImportClient(client).DeleteImportAsync(target, admin, receipt);

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That((await new InfisicalImportClient(client).DeleteImportAsync(target, admin, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task ItemCapPublishesOnlyValidatedMaterialInProviderGroupOrder(bool validTail)
    {
        string json = $$"""
            {"secrets":[{{Group(environment: "first", path: "/one", items: Item("first"))}},
                        {{Group(environment: "second", path: "/two", items: Item("second", validTail))}}]}
            """;
        await using InfisicalConnection client = Phase5TestSupport.Client(new Response(json));

        var outcome = await new InfisicalImportClient(client).ReadImportedSecretsAsync(Target(client), maximumItems: 1);

        if (!validTail)
        {
            if (outcome.IsSuccess) outcome.Value.Dispose();
            await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
            return;
        }
        using InfisicalImportedSecrets result = outcome.Value;
        var material = result.Items.Single().Material;
        await Assert.That(result.IsComplete).IsFalse();
        await Assert.That(result.Groups.Count).IsEqualTo(2);
        await Assert.That(result.Groups[0].Path).IsEqualTo("/one");
        await Assert.That(result.Groups[1].Path).IsEqualTo("/two");
        await Assert.That(ReferenceEquals(result.Groups[0].Items.Single(), result.Items.Single())).IsTrue();
        await Assert.That(result.Groups[1].Items.Count).IsEqualTo(0);
        await Assert.That(material.Reveal()).IsEqualTo("first-value");
        result.Dispose();
        await Assert.That(() => material.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task UnderreportedBodyLengthCannotPublishAnImportedPrefix()
    {
        string json = $$"""{"secrets":[{{Group(environment: "first", path: "/one", items: Item("first") + "," + Item(environment: "first", padding: new string('v', 1200)))}}]}""";
        await using InfisicalConnection client = Phase5TestSupport.Client(new Response(json, declaredLength: 1), responseLimit: 1024);

        var outcome = await new InfisicalImportClient(client).ReadImportedSecretsAsync(Target(client), maximumItems: 1);

        if (outcome.IsSuccess) outcome.Value.Dispose();
        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.ResponseTooLarge);
    }

    private static SecretReference Target(InfisicalConnection client, string? id = null) =>
        new(client.Authority, new InfisicalImportAddress(projectId: "project", environment: "dev", folder: "/", folderId: Phase5TestSupport.Id, importId: id));

    private static string Group(string environment, string path, string items) => $$"""
        {"environment":"{{environment}}","secretPath":"{{path}}","folderId":"{{Phase5TestSupport.OtherId}}",
         "environmentInfo":{"id":"source-id","name":"Source","slug":"{{environment}}"},"secrets":[{{items}}]}
        """;

    private static string Item(string environment, bool valid = true, string padding = "") => $$"""
        {"id":"item","_id":"item","secretKey":"key","secretValue":"{{environment}}-value{{padding}}",
         "workspace":"resolved-source-project","environment":"{{environment}}","type":"shared","version":1,
         "secretComment":{{(valid ? "\"\"" : "false")}},
         "createdAt":"{{Phase5TestSupport.Date}}","updatedAt":"{{Phase5TestSupport.Date}}"}
        """;

    private sealed class Response(string body, long? declaredLength = null) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var content = new StringContent(body, Encoding.UTF8, "application/json");
            if (declaredLength is not null) content.Headers.ContentLength = declaredLength;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }
}
