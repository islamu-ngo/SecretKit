using SecretKit.Core;
using SecretKit.Infisical.Internal;

namespace SecretKit.Infisical;

/// <summary>Manages native imports and observes delivery through an explicit intended reader.</summary>
/// <remarks>Experimental. This family is outside the Infisical Free preview qualification scope.</remarks>
public sealed partial class InfisicalImportClient
{
    private readonly InfisicalOperationTiming _timing;
    private readonly InfisicalOperationAdmission _admission;
    private readonly Uri _origin;
    private readonly InfisicalDispatch _dispatch;
    private readonly MutationReceiptIssuer _receipts;

    /// <summary>The borrowed connection responsible for transport and shutdown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public InfisicalConnection Connection { get; }

    /// <summary>Borrows a connection without acquiring credentials or starting work.</summary>
    public InfisicalImportClient(InfisicalConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        Connection = connection;
        Authority = connection.Authority;
        _timing = connection.Timing;
        _admission = connection.Admission;
        _origin = connection.Transport.Origin;
        _dispatch = connection.Dispatch;
        _receipts = connection.Receipts;
    }

    /// <summary>The connection's local authority for references; it grants no permissions.</summary>
    public SecretAuthority Authority { get; }
}
