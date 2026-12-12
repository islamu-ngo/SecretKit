using SecretKit.Core;

namespace SecretKit.Core.Tests;

public sealed class CoreMutationTests
{
    private sealed class Address : SecretAddress;
    private sealed class Scope(SecretAuthority authority) : SecretInventoryScope(authority);

    [Test]
    public async Task InventoryCopiesObservationsAndAcceptsAnInstantButRejectsAReversedWindow()
    {
        var instant = DateTimeOffset.UnixEpoch;
        var reference = new SecretReference(new SecretAuthority(), new Address());
        var observation = new SecretObservation(reference, "version-canary", instant, SecretValidity.Unknown);
        var items = new List<SecretObservation> { observation };
        var inventory = new SecretInventory(items, startedAt: instant, completedAt: instant, complete: false);
        items.Clear();

        await Assert.That(inventory.Items.Single()).IsSameReferenceAs(observation);
        await Assert.That(inventory.IsComplete).IsFalse();
        var missing = await Assert.That(() => new SecretInventory(null!, startedAt: instant, completedAt: instant, complete: true))
            .Throws<ArgumentNullException>();
        await Assert.That(missing!.ParamName).IsEqualTo("items");
        await Assert.That(() => new SecretInventory(items, startedAt: instant, completedAt: instant.AddTicks(-1), complete: true))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task ReferencesAndReadsRequireExplicitAuthorityCoordinatesAndOwnership()
    {
        var authority = new SecretAuthority();
        var address = new Address();
        var reference = new SecretReference(authority, address);
        var observation = new SecretObservation(reference, null, DateTimeOffset.UnixEpoch, SecretValidity.Valid);
        using var material = SecretMaterial.FromText("material-canary");

        await Assert.That(() => new SecretReference(null!, address)).Throws<ArgumentNullException>();
        await Assert.That(() => new SecretReference(authority, null!)).Throws<ArgumentNullException>();
        await Assert.That(() => new Scope(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => new SecretObservation(null!, null, DateTimeOffset.UnixEpoch, SecretValidity.Valid))
            .Throws<ArgumentNullException>();
        await Assert.That(() => new SecretRead(null!, observation)).Throws<ArgumentNullException>();
        await Assert.That(() => new SecretRead(material, null!)).Throws<ArgumentNullException>();
        await Assert.That(material.GetUtf8ByteCount()).IsGreaterThan(0);
    }

    [Test]
    public async Task IncompleteDispatchCannotConsumeOrSettleEvidence()
    {
        var issuer = new MutationReceiptIssuer();
        var target = new SecretReference(new SecretAuthority(), new Address());
        var receipt = issuer.Create(target);

        await Assert.That(() => issuer.Create(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => issuer.Owns(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => issuer.BeginDispatch(null!, target)).Throws<ArgumentNullException>();
        await Assert.That(() => issuer.BeginDispatch(receipt, null!)).Throws<ArgumentNullException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        issuer.BeginDispatch(receipt, target);
        await Assert.That(() => issuer.Record(null!, DispatchEvidence.Applied)).Throws<ArgumentNullException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task MaterialRequiresACallbackBeforeAcquiringASnapshot()
    {
        using var material = SecretMaterial.FromText("material-canary");
        material.Dispose();

        await Assert.That(() => material.Use((SecretSpanAction)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.Use(0, (SecretSpanAction<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.Use<int>(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.Use<int, int>(0, null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.UseUtf8((SecretUtf8SpanAction)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.UseUtf8(0, (SecretUtf8SpanAction<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.UseUtf8<int>(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => material.UseUtf8<int, int>(0, null!)).Throws<ArgumentNullException>();
    }

    [Test]
    public async Task CorrelationAndOutcomeProjectionRejectMissingInputs()
    {
        await Assert.That(() => new SecretCorrelationId(null!)).Throws<ArgumentNullException>();
        await Assert.That(SecretCorrelationId.TryCreate("x", out var id)).IsTrue();
        await Assert.That(id?.Reveal()).IsEqualTo("x");

        var success = SecretOutcome<int>.Success(1);
        var failure = SecretOutcome<int>.Failure(new SecretError(SecretErrorCode.Denied));
        await Assert.That(() => failure.Match(null!, _ => 0)).Throws<ArgumentNullException>();
        await Assert.That(() => success.Match(value => value, null!)).Throws<ArgumentNullException>();
    }

    [Test]
    public async Task DiagnosticsExposeOnlyTheDocumentedMarkersAndCategories()
    {
        var authority = new SecretAuthority();
        var reference = new SecretReference(authority, new Address());
        var observation = new SecretObservation(reference, "version-canary", DateTimeOffset.UnixEpoch, SecretValidity.Disabled);
        using var read = new SecretRead(SecretMaterial.FromText("material-canary"), observation);
        var inventory = new SecretInventory([observation], startedAt: observation.ObservedAt, completedAt: observation.ObservedAt, complete: true);
        var receipt = new MutationReceiptIssuer().Create(reference);
        var correlation = new SecretCorrelationId("correlation-canary");
        var rejection = new SecretError(SecretErrorCode.Denied, correlationId: correlation);

        await Assert.That(authority.ToString()).IsEqualTo("[SecretAuthority]");
        await Assert.That(reference.Address.ToString()).IsEqualTo("[SecretAddress]");
        await Assert.That(reference.ToString()).IsEqualTo("[SecretReference]");
        await Assert.That(new Scope(authority).ToString()).IsEqualTo("[SecretInventoryScope]");
        await Assert.That(inventory.ToString()).IsEqualTo("[SecretInventory]");
        await Assert.That(observation.ToString()).IsEqualTo("[SecretObservation:Disabled]");
        await Assert.That(read.ToString()).IsEqualTo("[SecretRead]");
        await Assert.That(read.Material.ToString()).IsEqualTo("[SecretMaterial]");
        await Assert.That(receipt.ToString()).IsEqualTo("[MutationReceipt:NotDispatched]");
        await Assert.That(correlation.ToString()).IsEqualTo("[SecretCorrelationId]");
        await Assert.That(SecretOutcome<SecretRead>.Success(read).ToString()).IsEqualTo("[SecretOutcome:Success]");
        await Assert.That(SecretOutcome<SecretRead>.Failure(rejection).ToString()).IsEqualTo("[SecretOutcome:Denied]");
    }
}
