using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Samples.AspNetCore;

internal sealed class RequiredSecret
{
    private readonly InfisicalRuntimeSession _runtime;
    private readonly InfisicalSecretScope _scope;
    private readonly CancellationToken _stopping;
    private readonly string _key;
    private volatile bool _failed;

    private RequiredSecret(WebApplication app, string key)
    {
        _runtime = app.Services.GetRequiredService<InfisicalRuntimeSession>();
        _scope = app.Services.GetRequiredService<InfisicalSecretScope>();
        _stopping = app.Lifetime.ApplicationStopping;
        _key = key;
    }

    private bool Usable => !_failed && !_stopping.IsCancellationRequested && _runtime.IsAuthenticated;

    internal static async Task<RequiredSecret> AdmitAsync(WebApplication app, string key)
    {
        var required = new RequiredSecret(app, key);
        await required.ValidateAsync();
        app.MapGet("/live", () => Results.Ok());
        app.MapGet("/ready", () => required.Usable
            ? Results.Ok() : Results.StatusCode(StatusCodes.Status503ServiceUnavailable));
        return required;
    }

    // Only the host initiates validation. A failed check requires a fresh instance.
    internal async Task ValidateAsync(CancellationToken cancellationToken = default)
    {
        if (_failed) throw new SecretUnavailableException(new SecretError(SecretErrorCode.RecoveryRequired));
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token1: _stopping, token2: cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            _ = (await _runtime.EnsureAuthenticatedAsync(budget.Token)).GetValueOrThrow();
            using SecretRead read = await _scope.GetSecretAsync(_key, budget.Token);
            budget.Token.ThrowIfCancellationRequested();
            if (!Usable) throw new SecretUnavailableException(new SecretError(SecretErrorCode.RecoveryRequired));
            read.Material.Use(static _ => { /* Validate the required value here before serving. */ });
        }
        catch
        {
            _failed = true;
            throw;
        }
    }
}
