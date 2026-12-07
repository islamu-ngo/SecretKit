using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalAuthTemplatePermissionFixtureSource(InfisicalAuthTemplatePermissionFixture provider) : HttpMessageHandler
{
    private readonly ECDsa coordinator = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    internal InfisicalAuthTemplatePermissionSource CreateClient() => new(new(provider.Input(AuthTemplatePermissionContract.Operations[0], AuthTemplatePermissionAction.Edit).Observer,
        this, length => { var bytes = new byte[length]; provider.Copies.Add(bytes); return bytes; }), "auth-template-coordinator", MemberPermissionSourceKind.ControlledFixture);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (request.Headers.Authorization?.Parameter != "coordinator-token") return new(HttpStatusCode.Forbidden);
        byte[] bytes = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(token);
        provider.Copies.Add(bytes);
        try
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path is not ("/auth-template-permission/step" or "/auth-template-permission/release"))
                return new(HttpStatusCode.NotFound);
            using var document = JsonDocument.Parse(bytes.Length == 0 ? "{}"u8.ToArray() : bytes);
            var body = document.RootElement;
            NativeRunProtocol.RejectDuplicates(body);
            var root = body.GetProperty("root").Deserialize<AuthTemplatePermissionRoot>(AuthTemplatePermissionContract.Options)!;
            AuthTemplatePermissionPacket packet;
            if (path == "/auth-template-permission/release")
            {
                if (!body.TryGetProperty("recoverHead", out var rh) || rh.ValueKind != JsonValueKind.String ||
                    !body.TryGetProperty("censusHash", out var ch) || ch.ValueKind != JsonValueKind.String)
                    return new(HttpStatusCode.Conflict);
                var released = provider.TryRelease(root, rh.GetString()!, ch.GetString()!);
                if (released is null) return new(HttpStatusCode.Conflict);
                packet = released;
            }
            else
            {
                var step = (AuthTemplatePermissionStep)body.GetProperty("step").GetInt32();
                if (step == AuthTemplatePermissionStep.Close) return new(HttpStatusCode.Gone);
                if (step == AuthTemplatePermissionStep.Release) return new(HttpStatusCode.Conflict);
                if (step == AuthTemplatePermissionStep.Recover) await provider.SealAndDrainAsync();
                packet = provider.Step(root, step, body.TryGetProperty("capability", out var cap) ? cap.GetString() : null);
                if (provider.Fault == "interrupted-open" && step == AuthTemplatePermissionStep.Open)
                {
                    provider.OpenEntered.TrySetResult(); await provider.OpenRelease.Task.WaitAsync(token);
                }
                if (step is AuthTemplatePermissionStep.Open or AuthTemplatePermissionStep.ObserveAfter)
                    packet = Tamper(packet, provider.Fault);
            }
            byte[] response = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce = body.GetProperty("nonce").GetString(),
                observerIdentity = "auth-template-coordinator",
                observedAt = DateTimeOffset.UtcNow,
                facts = packet
            }, AuthTemplatePermissionContract.Options);
            provider.Copies.Add(response);
            return new(HttpStatusCode.OK) { Content = new ClearingContent(response) };
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal AuthTemplatePermissionPacket Tamper(AuthTemplatePermissionPacket packet, string fault)
    {
        var journals = packet.Journals.ToArray();
        foreach (var journal in Enum.GetValues<AuthTemplatePermissionJournal>())
        {
            int index = Array.FindIndex(journals, j => j.Content.Journal == journal);
            var signed = journals[index]; var p = signed.Content;
            if (fault == "forge-" + journal)
            {
                byte[] bytes = AuthTemplatePermissionContract.Bytes(p);
                try { signed = signed with { Signature = Convert.ToBase64String(coordinator.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) }; }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            if (fault == "omit-" + journal && p.Events.Length > 1) signed = signed with { Content = p with { Events = p.Events.Where((_, i) => i != 1).ToArray() } };
            if (fault == "duplicate-" + journal) signed = signed with { Content = p with { Events = [.. p.Events, p.Events[0]] } };
            if (fault == "reorder-" + journal) signed = signed with { Content = p with { Events = p.Events.Reverse().ToArray() } };
            if (fault == "substitute-" + journal) signed = signed with { Content = p with { Head = "substituted" } };
            if (fault == "nonterminal-" + journal) signed = signed with { Content = p with { Terminal = false } };
            journals[index] = signed;
        }
        return packet with { Journals = fault == "missing-journal" ? journals.Skip(1).ToArray() : journals };
    }

    protected override void Dispose(bool disposing) { if (disposing) coordinator.Dispose(); base.Dispose(disposing); }

    private sealed class ClearingContent : ByteArrayContent
    {
        private readonly byte[] bytes;
        internal ClearingContent(byte[] bytes) : base(bytes) => this.bytes = bytes;
        protected override void Dispose(bool disposing) { base.Dispose(disposing); if (disposing) CryptographicOperations.ZeroMemory(bytes); }
    }
}
