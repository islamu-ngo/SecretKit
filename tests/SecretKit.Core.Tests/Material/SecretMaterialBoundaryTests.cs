using System.Text;
using SecretKit.Core;

namespace SecretKit.Core.Tests;

public sealed class SecretMaterialBoundaryTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OneMiBOfUtf8FitsButOneAdditionalByteIsRejected(bool encoded)
    {
        const int limit = 1024 * 1024;
        string text = new string('\u00e9', limit / 2) + "x";
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        using var exact = encoded ? SecretMaterial.FromUtf8(bytes.AsSpan(start: 0, length: limit))
            : SecretMaterial.FromText(text.AsSpan(start: 0, length: text.Length - 1));
        await Assert.That(exact.GetUtf8ByteCount()).IsEqualTo(limit);

        await Assert.That(() =>
        {
            using var oversized = encoded ? SecretMaterial.FromUtf8(bytes) : SecretMaterial.FromText(text);
        }).Throws<ArgumentException>();
    }
}
