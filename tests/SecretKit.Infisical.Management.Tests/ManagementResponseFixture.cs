using System.Net;
using System.Text;
using System.Text.Json;

namespace SecretKit.Infisical.Management.Tests;

internal static class ManagementResponseFixture
{
    internal static async ValueTask<T> ReadFixtureAsync<T>(this ManagementRequest<T> request,
        JsonElement? body, HttpStatusCode status = HttpStatusCode.OK) where T : notnull
    {
        using var response = new HttpResponseMessage(status);
        if (body is { } json)
            response.Content = new StringContent(json.GetRawText(), Encoding.UTF8, "application/json");

        return await request.ReadAsync(response, 1024 * 1024, CancellationToken.None);
    }
}
