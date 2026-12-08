// Port of pkg/control/api/fs.go.

using System.Text.Json.Serialization;
using Gvx.Urpc;

namespace Gvx.Control.Api;

/// <summary>Options for the Fs.Read RPC (Go: ReadOpts). Files hold the output destination.</summary>
public sealed class ReadOpts : FilePayload
{
    /// <summary>The container whose filesystem is read.</summary>
    [JsonPropertyName("container_id")]
    public string ContainerID { get; set; } = "";

    /// <summary>The path of the file to read.</summary>
    [JsonPropertyName("path")]
    public string Path { get; set; } = "";

    /// <summary>The byte offset to read from.</summary>
    [JsonPropertyName("offset")]
    public long Offset { get; set; }

    /// <summary>The most bytes to read; 0 means no limit.</summary>
    [JsonPropertyName("size")]
    public long Size { get; set; }
}

/// <summary>Source-generated contract for ReadOpts, with Go's decoding rules.</summary>
[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(ReadOpts))]
public sealed partial class ApiJson : JsonSerializerContext;
