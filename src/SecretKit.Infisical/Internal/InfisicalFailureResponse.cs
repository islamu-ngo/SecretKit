using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal;

internal static class InfisicalFailureResponse
{
    internal static ValueTask<SecretOutcome<T>> ReadAsync<T>(HttpResponseMessage response,
        int maximumBytes, TimeProvider time, SecretErrorCode code,
        Action<int>? consumeBytes = null, CancellationToken cancellationToken = default) where T : notnull =>
        HttpFailureResponse.ReadAsync<T>(response, maximumBytes, time, code,
            InfisicalErrorResponse.Project, consumeBytes, cancellationToken);

}
