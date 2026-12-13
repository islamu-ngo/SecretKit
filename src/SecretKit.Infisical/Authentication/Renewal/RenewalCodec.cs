using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Authentication.Renewal;

internal static class RenewalCodec
{
    internal static SecretOutcome<byte[]> Serialize(SecretMaterial token, RuntimeWireContext context, int requestLimit)
    {
        var input = new RenewIdentityAccessTokenInput { AccessToken = token };
        try
        {
            var serialized = BoundedJson.Serialize(writer =>
                JsonSerializer.Serialize(writer, input, context.RenewIdentityAccessTokenInput), requestLimit);
            if (serialized.IsSuccess) return serialized;
            return SecretOutcome<byte[]>.Failure(new SecretError(serialized.Error?.Code == SecretErrorCode.RequestTooLarge
                ? SecretErrorCode.UncertainResponse : SecretErrorCode.Invalid));
        }
        catch (ArgumentException)
        {
            return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.CredentialUnavailable));
        }
    }

    internal static bool IsValid(RenewIdentityAccessTokenResult dto, InfisicalTokenLifetimeEvidence lifetime,
        TimeSpan renewBefore)
    {
        double seconds = dto.ExpiresIn, maximumSeconds = dto.AccessTokenMaxTTL;
        if (dto.TokenType != "Bearer" ||
            !double.IsFinite(seconds) || seconds <= renewBefore.TotalSeconds || seconds > 3153600000 ||
            !MatchesMaximumTtl(maximumSeconds, lifetime.ReportedMaximumTtl) ||
            (lifetime.Lifetime == InfisicalTokenLifetime.Periodic && seconds > lifetime.Period!.Value.TotalSeconds))
            return false;
        return dto.AccessToken.Use(static text => text.Length is >= 1 and <= 16384 &&
            !text.ContainsAnyExcept(InfisicalOperationBudget.VisibleAsciiCharacters));
    }

    private static bool MatchesMaximumTtl(double seconds, TimeSpan maximumTtl) => double.IsFinite(seconds) && seconds >= 0 &&
        Math.Abs(seconds - maximumTtl.TotalSeconds) <= 1e-6;
}
