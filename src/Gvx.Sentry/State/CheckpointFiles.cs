// Port of pkg/sentry/state/checkpointfiles/checkpointfiles.go.

namespace Gvx.Sentry.State;

/// <summary>File names used when sentry state is checkpointed to a directory.</summary>
public static class CheckpointFiles
{
    // Files common to full and filesystem checkpoints.

    /// <summary>MemoryFile metadata in an image-path directory.</summary>
    public const string PagesMetadataFileName = "pages_meta.img";

    /// <summary>MemoryFile page contents in an image-path directory.</summary>
    public const string PagesFileName = "pages.img";

    // Files specific to full checkpoints.

    /// <summary>The sentry object graph in an image-path directory.</summary>
    public const string StateFileName = "checkpoint.img";

    // Files specific to filesystem checkpoints.
    public const string FSCheckpointDir = "fs";
    public const string FSCheckpointManifestFileName = "fscheckpoint.pb";
    public const string FSCheckpointMultiTarFileName = "multitar.img";

    /// <summary>
    /// Returns prefix + name if prefix ends with "/", prefix + "_" + name if
    /// prefix is non-empty, or name if prefix is empty.
    /// </summary>
    public static string PrefixFileName(string prefix, string name)
    {
        if (prefix.Length == 0)
        {
            return name;
        }
        if (prefix.EndsWith('/'))
        {
            return prefix + name;
        }
        return prefix + "_" + name;
    }

    /// <summary>The byte string form of <see cref="PrefixFileName(string, string)"/>.</summary>
    public static ByteString PrefixFileName(ByteString prefix, ByteString name)
    {
        if (prefix.IsEmpty)
        {
            return name;
        }
        ReadOnlySpan<byte> sep = prefix.Span[^1] == (byte)'/' ? [] : "_"u8;
        return ByteString.FromOwned([.. prefix.Span, .. sep, .. name.Span]);
    }
}
