using System.Text;
using SecretKit.Core;

namespace SecretKit.Core.Tests;

[NotInParallel]
public sealed class SecretMaterialPinningTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OriginalAndCopyHaveIndependentPublicLifetimes(bool disposeCopy)
    {
        const string text = "owned-material-canary-\u00e9";
        using var original = SecretMaterial.FromText(text);
        using var copy = original.Copy();
        SecretMaterial retired = disposeCopy ? copy : original;
        SecretMaterial survivor = disposeCopy ? original : copy;

        retired.Dispose();
        retired.Dispose();
        await Assert.That(() => retired.Copy()).Throws<ObjectDisposedException>();
        await Assert.That(() => retired.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That(survivor.Reveal()).IsEqualTo(text);
    }

    [Test]
    [Arguments(256, false)]
    [Arguments(257, false)]
    [Arguments(256, true)]
    [Arguments(257, true)]
    public async Task CallbackSnapshotContentsSurviveCompactionAndOwnerDisposal(int length, bool utf8)
    {
        string text = utf8
            ? new string('\u00e9', length / 2) + (length % 2 == 0 ? "" : "a")
            : new string('\u00e9', length);
        using var material = SecretMaterial.FromText(text);
        bool stable = utf8
            ? material.UseUtf8(span =>
            {
                material.Dispose();
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                return Encoding.UTF8.GetString(span) == text;
            })
            : material.Use(span =>
            {
                material.Dispose();
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                return span.SequenceEqual(text);
            });
        await Assert.That(stable).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LargeSnapshotCallbackPropagatesOriginalFailureAfterOwnerDisposal(bool utf8)
    {
        using var material = SecretMaterial.FromText(new string('s', 1024));
        var failure = new InvalidOperationException("callback failure");
        var observed = await Assert.That(() =>
        {
            if (utf8)
                material.UseUtf8(_ => { material.Dispose(); throw failure; });
            else
                material.Use(_ => { material.Dispose(); throw failure; });
        }).Throws<InvalidOperationException>();

        await Assert.That(observed).IsSameReferenceAs(failure);
        await Assert.That(() => material.Reveal()).Throws<ObjectDisposedException>();
    }
}
