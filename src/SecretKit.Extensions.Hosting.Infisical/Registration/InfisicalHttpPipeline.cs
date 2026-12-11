using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

internal sealed class InfisicalHttpPipeline : IDisposable
{
    private readonly InfisicalRuntimeOptions _original;
    private readonly SecretKitHttpPipeline _pipeline;

    internal InfisicalHttpPipeline(string name, InfisicalRuntimeOptions original, bool retry)
    {
        original.ValidateForBootstrap();
        _original = original;
        _pipeline = new(name, () => original.Network.CreateSafePrimaryHandler(original.Origin), retry);
    }

    internal InfisicalRuntimeOptions Bind()
    {
        var handler = _pipeline.BorrowHandler();
        var original = _original;
        return new()
        {
            Origin = original.Origin,
            ClientId = original.ClientId,
            ProjectId = original.ProjectId,
            OrganizationSlug = original.OrganizationSlug,
            Lifetime = original.Lifetime,
            OriginalIssuedAt = original.OriginalIssuedAt,
            Period = original.Period,
            AbsoluteLifetimeLimit = original.AbsoluteLifetimeLimit,
            RenewBefore = original.RenewBefore,
            RequestTimeout = original.RequestTimeout,
            TimeProvider = original.TimeProvider,
            Network = new()
            {
                // Borrow the finished pipeline, never promote an arbitrary host handler to safe mode.
                Transport = InfisicalTransportOptions.HostControlled(handler),
                OperationTimeout = original.Network.OperationTimeout,
                ShutdownTimeout = original.Network.ShutdownTimeout,
                MaximumRequestBytes = original.Network.MaximumRequestBytes,
                MaximumResponseBytes = original.Network.MaximumResponseBytes
            }
        };
    }

    public void Dispose() => _pipeline.Dispose();
}
