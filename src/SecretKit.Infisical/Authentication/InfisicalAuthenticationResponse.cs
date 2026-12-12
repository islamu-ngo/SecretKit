using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Authentication;

// Universal and proof exchanges accept the same provider login envelope.
// A reported maximum is metadata and cannot establish the host's lifetime policy.
internal static class InfisicalAuthenticationResponse
{
    internal static bool IsValidLogin(LoginWithUniversalAuthResult dto) =>
        dto.TokenType == "Bearer" &&
        IsValidDuration(seconds: dto.ExpiresIn, minimum: 0.0000001) &&
        IsValidDuration(seconds: dto.AccessTokenMaxTTL, minimum: 0) &&
        dto.AccessToken.Use(static text => text.Length is >= 1 and <= 16384 &&
            !text.ContainsAnyExcept(InfisicalOperationBudget.VisibleAsciiCharacters));

    private static bool IsValidDuration(double seconds, double minimum) =>
        double.IsFinite(seconds) && seconds >= minimum && seconds <= 315360000;

    internal static ValueTask<SecretOutcome<T>> ReadFailureAsync<T>(HttpResponseMessage response,
        int responseLimit, TimeProvider time, Action<DispatchEvidence> record, CancellationToken cancellationToken) where T : notnull
    {
        SecretErrorCode code = HttpStatusClassifier.ClassifyCode(response.StatusCode, HttpFailureProfile.InfisicalAuthentication);
        if ((int)response.StatusCode is >= 400 and < 500 && code != SecretErrorCode.Unknown)
            record(DispatchEvidence.Rejected);
        return InfisicalFailureResponse.ReadAsync<T>(response, responseLimit, time, code, cancellationToken: cancellationToken);
    }
}
