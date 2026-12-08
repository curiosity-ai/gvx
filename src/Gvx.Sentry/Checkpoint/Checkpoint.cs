// Port of pkg/sentry/checkpoint/checkpoint.go.

using System.Text.Json.Serialization;

namespace Gvx.Sentry.Checkpoint;

/// <summary>
/// Names a resource that a checkpoint refers to: a path, optionally within a
/// container (Go <c>checkpoint.ResourceID</c>).
/// </summary>
public readonly record struct ResourceID(
    [property: JsonPropertyName("container_name")] string ContainerName,
    [property: JsonPropertyName("path")] string Path)
{
    /// <summary>Reports whether the ID names a resource.</summary>
    public bool Ok() => !string.IsNullOrEmpty(Path);

    /// <summary>Returns "container:path", or the path alone without a container.</summary>
    public override string ToString() => string.IsNullOrEmpty(ContainerName) ? Path ?? "" : $"{ContainerName}:{Path}";
}
