// Port of pkg/sentry/control/controlapi/state.go: checkpoint options.

using System.Text.Json;
using System.Text.Json.Serialization;
using Gvx.Sentry.Fscheckpoint;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>Options of a checkpoint (Go: SaveOpts).</summary>
public sealed class SaveOpts : UrpcFilePayload
{
    /// <summary>The default timeout for the save/restore binary: 10 minutes, in nanoseconds.</summary>
    public const long DefaultSaveRestoreExecTimeout = 10L * 60 * 1_000_000_000;

    /// <summary>Enables the state integrity check.</summary>
    [JsonPropertyName("key"), JsonPropertyOrder(1)]
    public byte[]? Key { get; set; }

    /// <summary>Metadata to prepend to the state file.</summary>
    [JsonPropertyName("metadata"), JsonPropertyOrder(2), JsonConverter(typeof(SortedStringMapJsonConverter))]
    public Dictionary<string, string>? Metadata { get; set; }

    /// <summary>pgalloc.SaveOpts.ExcludeCommittedZeroPages for the application memory file.</summary>
    [JsonPropertyName("app_mf_exclude_committed_zero_pages"), JsonPropertyOrder(3)]
    public bool AppMFExcludeCommittedZeroPages { get; set; }

    /// <summary>Whether the pages file and its metadata file are provided.</summary>
    [JsonPropertyName("have_pages_file"), JsonPropertyOrder(4)]
    public bool HavePagesFile { get; set; }

    /// <summary>Whether the sandbox keeps running after the checkpoint.</summary>
    [JsonPropertyOrder(5)]
    public bool Resume { get; set; }

    /// <summary>Options for a binary run during save/restore.</summary>
    [JsonPropertyOrder(6)]
    public SaveRestoreExecOpts ExecOpts { get; set; } = new();

    /// <summary>The only file is a socket to a stateipc.AsyncFileServer.</summary>
    [JsonPropertyName("use_checkpoint_gofer"), JsonPropertyOrder(7)]
    public bool UseCheckpointGofer { get; set; }

    /// <summary>The path to the cuda-checkpoint binary.</summary>
    [JsonPropertyName("cuda_checkpoint_path"), JsonPropertyOrder(8)]
    public string CudaCheckpointPath { get; set; } = "";

    /// <summary>Whether cuda-checkpoint runs sequentially.</summary>
    [JsonPropertyName("cuda_checkpoint_sequential"), JsonPropertyOrder(9)]
    public bool CudaCheckpointSequential { get; set; }

    /// <summary>Filesystem checkpoint bundles saved in separate files.</summary>
    [JsonPropertyName("split_fs_checkpoint_paths"), JsonPropertyOrder(10)]
    public Bundle[]? SplitFSCheckpointPaths { get; set; }

    /// <summary>The runsc binary version.</summary>
    [JsonPropertyName("runsc_version"), JsonPropertyOrder(11)]
    public string RunscVersion { get; set; } = "";

    /// <summary>Whether remote-backed filesystems refresh metadata during save.</summary>
    [JsonPropertyName("validate_metadata"), JsonPropertyOrder(12)]
    public bool ValidateMetadata { get; set; }

    /// <summary>Overrides the process-wide state engine when set.</summary>
    [JsonPropertyName("graph_engine"), JsonPropertyOrder(13), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? GraphEngine { get; set; }
}

/// <summary>Options for a binary run during save/restore (Go: SaveRestoreExecOpts).</summary>
public sealed class SaveRestoreExecOpts
{
    /// <summary>The argv split by spaces; the first element is the binary.</summary>
    public string Argv { get; set; } = "";

    /// <summary>Nanoseconds to wait for the binary.</summary>
    public long Timeout { get; set; }

    /// <summary>The container that the binary executes in.</summary>
    public string ContainerID { get; set; } = "";
}

/// <summary>map[string]string with Go's sorted keys; null for a nil map.</summary>
public sealed class SortedStringMapJsonConverter : JsonConverter<Dictionary<string, string>>
{
    public override bool HandleNull => true;

    public override Dictionary<string, string>? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        GoJsonForms.ReadMap(ref reader);

    public override void Write(Utf8JsonWriter writer, Dictionary<string, string>? value, JsonSerializerOptions options) =>
        GoJsonForms.WriteSortedMap(writer, value);
}
