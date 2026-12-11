using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>A supplied nullable collection. A null argument omits; Null emits JSON null.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "This supplied collection state preserves native omission, explicit null and copied values.")]
public sealed class ProjectTemplateCollection<T> where T : class
{
    private ProjectTemplateCollection(T[]? values) => Values = values;
    internal T[]? Values { get; }
    /// <summary>Selects an explicit JSON null collection rather than omission.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1000:Do not declare static members on generic types",
        Justification = "The typed factory selects an explicit null state for this immutable supplied collection.")]
    public static ProjectTemplateCollection<T> Null() => new(null);
    /// <summary>Copies a bounded collection; an empty list remains an explicit empty array.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1000:Do not declare static members on generic types",
        Justification = "The typed factory copies bounded values while keeping explicit values distinct from omission and null.")]
    public static ProjectTemplateCollection<T> FromValues(IReadOnlyList<T> values) =>
        new(ProjectTemplateWire.Copy(values));
    /// <summary>Returns a marker without collection contents.</summary>
    public override string ToString() => "[ProjectTemplateCollection]";
}

/// <summary>Immutable optional native inputs. Defaults are left to the provider.</summary>
public sealed class ProjectTemplateConfiguration
{
    private readonly ProjectTemplateRole[]? _roles;
    private readonly ProjectTemplateCollection<ProjectTemplateEnvironment>? _environments;
    private readonly ProjectTemplateCollection<ProjectTemplateUser>? _users;
    private readonly ProjectTemplateCollection<ProjectTemplateGroup>? _groups;
    private readonly ProjectTemplateCollection<ProjectTemplateIdentity>? _identities;
    private readonly ProjectTemplateCollection<ProjectTemplateManagedIdentity>? _managed;
    /// <summary>Copies optional roles and retains immutable nullable collections; null arguments omit and wrappers can explicitly clear.</summary>
    public ProjectTemplateConfiguration(IReadOnlyList<ProjectTemplateRole>? roles = null,
        ProjectTemplateCollection<ProjectTemplateEnvironment>? environments = null,
        ProjectTemplateCollection<ProjectTemplateUser>? users = null,
        ProjectTemplateCollection<ProjectTemplateGroup>? groups = null,
        ProjectTemplateCollection<ProjectTemplateIdentity>? identities = null,
        ProjectTemplateCollection<ProjectTemplateManagedIdentity>? projectManagedIdentities = null)
    {
        _roles = roles is null ? null : ProjectTemplateWire.Copy(roles);
        _environments = environments;
        _users = users;
        _groups = groups;
        _identities = identities;
        _managed = projectManagedIdentities;
    }
    internal bool HasFields => _roles is not null || _environments is not null || _users is not null ||
        _groups is not null || _identities is not null || _managed is not null;
    internal void ValidateCreate()
    {
        if (_users is { Values: null } || _groups is { Values: null } ||
            _identities is { Values: null } || _managed is { Values: null })
            throw new ArgumentException("Null principal collections are only supported in project template updates.");
    }
    internal void Write(Utf8JsonWriter writer)
    {
        if (_roles is not null) ProjectTemplateWire.Array(writer, "roles", _roles, (w, v) => v.Write(w));
        ProjectTemplateWire.Collection(writer, "environments", _environments, (w, v) => v.Write(w));
        ProjectTemplateWire.Collection(writer, "users", _users, (w, v) => v.Write(w));
        ProjectTemplateWire.Collection(writer, "groups", _groups, (w, v) => v.Write(w));
        ProjectTemplateWire.Collection(writer, "identities", _identities, (w, v) => v.Write(w));
        ProjectTemplateWire.Collection(writer, "projectManagedIdentities", _managed, (w, v) => v.Write(w));
    }
    /// <summary>Returns a marker without template configuration.</summary>
    public override string ToString() => "[ProjectTemplateConfiguration]";
}
