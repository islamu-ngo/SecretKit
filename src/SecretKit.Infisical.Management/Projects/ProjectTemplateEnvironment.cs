using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native template environment definition preserving numeric position without rounding.</summary>
public sealed class ProjectTemplateEnvironment
{
    /// <summary>Captures environment name/slug and a finite position of at least one.</summary>
    public ProjectTemplateEnvironment(string name, string slug, double position)
    {
        ProjectTemplateWire.Text(name);
        ProjectTemplateWire.Text(slug, 64);
        if (!double.IsFinite(position) || position < 1)
            throw new ArgumentException("Invalid project template environment position.");
        Name = name;
        Slug = slug;
        Position = position;
    }
    /// <summary>Gets the selected or returned environment name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native environment slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets the finite native position without integer truncation.</summary>
    [JsonIgnore] public double Position { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "name", value: Name);
        writer.WriteString(propertyName: "slug", value: Slug);
        writer.WriteNumber("position", Position);
        writer.WriteEndObject();
    }
    internal ProjectTemplateEnvironment(ListProjectTemplatesResultProjectTemplatesItemEnvironmentsItem row)
    {
        Name = ProjectTemplateWire.Returned(row.Name, nonempty: true);
        Slug = ProjectTemplateWire.Returned(row.Slug, 64, nonempty: true);
        Position = row.Position.FiniteDouble();
        if (Position < 1) throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    /// <summary>Returns a marker without environment coordinates.</summary>
    public override string ToString() => "[ProjectTemplateEnvironment]";
}
