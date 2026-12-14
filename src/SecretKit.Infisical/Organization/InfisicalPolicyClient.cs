using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Organization;

namespace SecretKit.Infisical;

/// <summary>Manages validation policies and organization resources under explicit authority.</summary>
/// <remarks>Experimental. This family is outside the Infisical Free preview qualification scope.</remarks>
public sealed partial class InfisicalPolicyClient
{
    private readonly InfisicalOperationTiming _timing;
    private readonly InfisicalOperationAdmission _admission;
    private readonly InfisicalDispatch _dispatch;
    private readonly ValidationOperations _validation;
    private readonly OrganizationOperations _organization;

    /// <summary>The borrowed connection responsible for transport and shutdown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public InfisicalConnection Connection { get; }

    /// <summary>Borrows a connection without acquiring credentials or starting work.</summary>
    public InfisicalPolicyClient(InfisicalConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        Connection = connection;
        Authority = connection.Authority;
        _timing = connection.Timing;
        _admission = connection.Admission;
        _dispatch = connection.Dispatch;
        _validation = new(connection);
        _organization = new(connection.Admission, connection.Timing, connection.Dispatch);
    }

    /// <summary>The connection's local authority for references; it grants no permissions.</summary>
    public SecretAuthority Authority { get; }
}
