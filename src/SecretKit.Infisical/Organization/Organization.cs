using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical;

/// <summary>Selects the native identifier or slug route, never a caller-supplied endpoint.</summary>
public enum InfisicalOrganizationSelector { /** <summary>Select by native identifier.</summary> */ Id, /** <summary>Select by native slug.</summary> */ Slug }

/// <summary>Protected project-local environment selector.</summary>
public sealed class InfisicalEnvironmentAddress : InfisicalNativeAddress
{
    /// <summary>Selects an environment by explicit identifier or slug within a project.</summary>
    public InfisicalEnvironmentAddress(string projectId, string selector,
        InfisicalOrganizationSelector selection = InfisicalOrganizationSelector.Id) : base(projectId)
    {
        NativeText(selector, selection == InfisicalOrganizationSelector.Slug ? 64 : 1024);
        if (!Enum.IsDefined(selection))
        {
            throw new ArgumentException("Invalid native selector.");
        }
        Selector = selector;
        Selection = selection;
    }
    /// <summary>The protected native identifier or slug.</summary>
    [JsonIgnore]
    public string Selector { get; }
    /// <summary>The route interpretation of Selector.</summary>
    [JsonIgnore]
    public InfisicalOrganizationSelector Selection { get; }
}

/// <summary>Protected project-local tag selector, optionally unselected for listing.</summary>
public sealed class InfisicalTagAddress : InfisicalNativeAddress
{
    /// <summary>Selects a tag by identifier/slug, or no individual tag for a list.</summary>
    public InfisicalTagAddress(string projectId, string? selector = null,
        InfisicalOrganizationSelector selection = InfisicalOrganizationSelector.Id) : base(projectId)
    {
        if (selector is not null)
        {
            NativeText(selector, selection == InfisicalOrganizationSelector.Slug ? 64 : 1024);
        }
        if (!Enum.IsDefined(selection))
        {
            throw new ArgumentException("Invalid native selector.");
        }
        Selector = selector;
        Selection = selection;
    }
    /// <summary>The selected tag identifier/slug, or null for listing.</summary>
    [JsonIgnore]
    public string? Selector { get; }
    /// <summary>The explicit native identifier or slug interpretation.</summary>
    [JsonIgnore]
    public InfisicalOrganizationSelector Selection { get; }
}

/// <summary>Parent folder scope, with the expected environment ID and an optional selected child.</summary>
public sealed class InfisicalFolderAddress : InfisicalNativeAddress
{
    /// <summary>Selects an expected environment UUID, absolute parent path and optional child identity/name.</summary>
    public InfisicalFolderAddress(string projectId, string environment, string environmentId,
        string parentPath, string? id = null, string? name = null) : base(projectId, environment, parentPath)
    {
        if (!Guid.TryParse(environmentId, out _))
        {
            throw new ArgumentException("An environment ID is required.");
        }
        if (id is not null && !Guid.TryParse(id, out _))
        {
            throw new ArgumentException("A folder ID is required.");
        }
        if (name is not null)
        {
            NativeText(name);
            if (name.Contains('/'))
            {
                throw new ArgumentException("A child folder name is required.");
            }
        }
        EnvironmentId = environmentId;
        Id = id;
        Name = name;
    }
    /// <summary>The expected native environment UUID, used for response validation.</summary>
    [JsonIgnore]
    public string EnvironmentId { get; }
    /// <summary>The optional selected child folder UUID.</summary>
    [JsonIgnore]
    public string? Id { get; }
    /// <summary>The optional child name without path separators.</summary>
    [JsonIgnore]
    public string? Name { get; }
}

/// <summary>Validated native environment metadata, not a permission or delivery assertion.</summary>
public sealed class InfisicalEnvironment
{
    internal InfisicalEnvironment(string id, string project, string name, string slug, double position,
        DateTimeOffset? softDeletedAt, DateTimeOffset? deleteAfter)
    {
        Id = id;
        ProjectId = project;
        Name = name;
        Slug = slug;
        Position = position;
        SoftDeletedAt = softDeletedAt;
        DeleteAfter = deleteAfter;
    }
    /// <summary>The observed environment UUID.</summary>
    [JsonIgnore]
    public string Id { get; }
    /// <summary>The validated project identity.</summary>
    [JsonIgnore]
    public string ProjectId { get; }
    /// <summary>The protected display name.</summary>
    [JsonIgnore]
    public string Name { get; }
    /// <summary>The protected native slug.</summary>
    [JsonIgnore]
    public string Slug { get; }
    /// <summary>The provider's ordering position.</summary>
    [JsonIgnore]
    public double Position { get; }
    /// <summary>Reported soft-deletion time, if present.</summary>
    [JsonIgnore]
    public DateTimeOffset? SoftDeletedAt { get; }
    /// <summary>Reported scheduled deletion time, if present; not a local timer.</summary>
    [JsonIgnore]
    public DateTimeOffset? DeleteAfter { get; }
    /// <summary>Returns a fixed label without environment details.</summary>
    public override string ToString() => "[InfisicalEnvironment]";
}

/// <summary>Validated native tag metadata with protected project coordinates.</summary>
public sealed class InfisicalTag
{
    internal InfisicalTag(string id, string project, string slug, string? color, string? name)
    {
        Id = id;
        ProjectId = project;
        Slug = slug;
        Color = color;
        Name = name;
    }
    /// <summary>The observed native tag UUID.</summary>
    [JsonIgnore]
    public string Id { get; }
    /// <summary>The validated project identity.</summary>
    [JsonIgnore]
    public string ProjectId { get; }
    /// <summary>The protected tag slug.</summary>
    [JsonIgnore]
    public string Slug { get; }
    /// <summary>The optional reported color.</summary>
    [JsonIgnore]
    public string? Color { get; }
    /// <summary>The optional protected display name.</summary>
    [JsonIgnore]
    public string? Name { get; }
    /// <summary>Returns a fixed label without tag fields.</summary>
    public override string ToString() => "[InfisicalTag]";
}

/// <summary>Observed native folder metadata correlated to an expected environment identity.</summary>
public sealed class InfisicalFolder
{
    internal InfisicalFolder(string id, string environmentId, string name, string? parentId,
        string? path, string? description)
    {
        Id = id;
        EnvironmentId = environmentId;
        Name = name;
        ParentId = parentId;
        Path = path;
        Description = description;
    }
    /// <summary>The native folder UUID.</summary>
    [JsonIgnore]
    public string Id { get; }
    /// <summary>The validated environment UUID.</summary>
    [JsonIgnore]
    public string EnvironmentId { get; }
    /// <summary>The protected folder name.</summary>
    [JsonIgnore]
    public string Name { get; }
    /// <summary>The parent folder identity when returned.</summary>
    [JsonIgnore]
    public string? ParentId { get; }
    /// <summary>The returned path, if present; no requested path is substituted.</summary>
    [JsonIgnore]
    public string? Path { get; }
    /// <summary>The protected description when returned.</summary>
    [JsonIgnore]
    public string? Description { get; }
    /// <summary>Returns a fixed label without folder details.</summary>
    public override string ToString() => "[InfisicalFolder]";
}

/// <summary>Bounded batch folder update; omission and explicit description clearing remain distinct.</summary>
public sealed class InfisicalFolderUpdate
{
    /// <summary>Selects a folder UUID and child name, with an optional description or explicit clear.</summary>
    public InfisicalFolderUpdate(string id, string name, string? description = null, bool clearDescription = false)
    {
        if (!Guid.TryParse(id, out _))
        {
            throw new ArgumentException("A folder ID is required.");
        }
        InfisicalNativeAddress.NativeText(name);
        if (name.Contains('/') || (clearDescription && description is not null) || description?.Length > 4096)
        {
            throw new ArgumentException("Invalid folder update.");
        }
        Id = id;
        Name = name;
        Description = description;
        ClearDescription = clearDescription;
    }
    /// <summary>The folder UUID selected for update.</summary>
    [JsonIgnore]
    public string Id { get; }
    /// <summary>The new child name without path separators.</summary>
    [JsonIgnore]
    public string Name { get; }
    /// <summary>The optional new protected description.</summary>
    [JsonIgnore]
    public string? Description { get; }
    /// <summary>Whether null must be sent to clear the description.</summary>
    [JsonIgnore]
    public bool ClearDescription { get; }
    /// <summary>Returns a fixed label without update fields.</summary>
    public override string ToString() => "[InfisicalFolderUpdate]";
}

/// <summary>Validated move response, not a transactional view of later folder contents.</summary>
public sealed class InfisicalFolderMove
{
    internal InfisicalFolderMove(string id, string sourceEnvironment, string sourcePath,
        string destinationEnvironment, string destinationPath)
    {
        FolderId = id;
        SourceEnvironment = sourceEnvironment;
        SourcePath = sourcePath;
        DestinationEnvironment = destinationEnvironment;
        DestinationPath = destinationPath;
    }
    /// <summary>The validated moved folder UUID.</summary>
    [JsonIgnore]
    public string FolderId { get; }
    /// <summary>The validated source environment.</summary>
    [JsonIgnore]
    public string SourceEnvironment { get; }
    /// <summary>The source path reported by the provider.</summary>
    [JsonIgnore]
    public string SourcePath { get; }
    /// <summary>The validated requested destination environment.</summary>
    [JsonIgnore]
    public string DestinationEnvironment { get; }
    /// <summary>The validated requested destination path.</summary>
    [JsonIgnore]
    public string DestinationPath { get; }
    /// <summary>Returns a fixed label without move coordinates.</summary>
    public override string ToString() => "[InfisicalFolderMove]";
}
