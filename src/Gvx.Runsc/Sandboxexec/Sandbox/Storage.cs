// Port of sandboxexec/sandbox/storage.go: snapshot types and pluggable
// snapshot storage.

using System.Text;
using Gvx.Errors;
using Gvx.Runsc;

namespace Gvx.Sandboxexec.Sandbox;

/// <summary>The kind of a snapshot (Go: SnapshotType).</summary>
public enum SnapshotType
{
    /// <summary>"CheckpointRestore": a full process state checkpoint.</summary>
    CheckpointRestore,

    /// <summary>"FilesystemSnapshot": the container's file systems.</summary>
    FilesystemSnapshot,

    /// <summary>"RootfsTarSnapshot": a tar of the rootfs changes.</summary>
    RootfsTarSnapshot,
}

/// <summary>The metadata of a snapshot (Go: SnapshotMetadata).</summary>
public sealed class SnapshotMetadata
{
    /// <summary>The snapshot type.</summary>
    public SnapshotType Type;

    /// <summary>The creation time, RFC 3339 in UTC.</summary>
    public string CreatedAt = "";

    /// <summary>The name of a type (Go: the SnapshotType string).</summary>
    public static string TypeName(SnapshotType t) => t switch
    {
        SnapshotType.CheckpointRestore => "CheckpointRestore",
        SnapshotType.FilesystemSnapshot => "FilesystemSnapshot",
        _ => "RootfsTarSnapshot",
    };

    /// <summary>The JSON json.Encoder writes, with its newline.</summary>
    public string Encode()
    {
        var sb = new StringBuilder("{\"type\":");
        GoText.AppendJsonString(sb, TypeName(Type));
        sb.Append(",\"created_at\":");
        GoText.AppendJsonString(sb, CreatedAt);
        return sb.Append("}\n").ToString();
    }

    /// <summary>
    /// Decodes the first JSON value of s (Go: json.Decoder.Decode). An
    /// unknown type keeps the zero value, as Go's string type would match
    /// no case. Throws <see cref="RunscException"/> with Go's text.
    /// </summary>
    public static SnapshotMetadata Decode(Stream s)
    {
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        byte[] data = ms.ToArray();
        var meta = new SnapshotMetadata { Type = (SnapshotType)(-1) };
        string type = "";
        GoJsonReader.Object(TrimToFirstValue(data), ["type", "created_at"], (string field, ReadOnlySpan<byte> v) =>
        {
            if (field == "type")
            {
                type = GoJsonReader.String(v, type);
            }
            else if (field == "created_at")
            {
                meta.CreatedAt = GoJsonReader.String(v, meta.CreatedAt);
            }
        });
        meta.Type = type switch
        {
            "CheckpointRestore" => SnapshotType.CheckpointRestore,
            "FilesystemSnapshot" => SnapshotType.FilesystemSnapshot,
            "RootfsTarSnapshot" => SnapshotType.RootfsTarSnapshot,
            _ => (SnapshotType)(-1),
        };
        return meta;
    }

    private static byte[] TrimToFirstValue(byte[] data)
    {
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        if (pos >= data.Length)
        {
            throw new RunscException("EOF");
        }
        if (GoJsonSyntax.Validate(data.AsSpan(pos)) is { } err)
        {
            if (err == "unexpected end of JSON input")
            {
                throw new RunscException("unexpected EOF");
            }
            if (!err.Contains("after top-level value", StringComparison.Ordinal))
            {
                throw new RunscException(err);
            }
        }
        return data[pos..GoJsonSyntax.SkipValue(data, pos)];
    }
}

/// <summary>A snapshot ID with its storage (Go: Snapshot).</summary>
public sealed record Snapshot(string ID, ISnapshotStorage? Storage);

/// <summary>Pluggable snapshot storage (Go: SnapshotStorage). Methods throw <see cref="RunscException"/>.</summary>
public interface ISnapshotStorage
{
    /// <summary>Returns a stream that writes an asset.</summary>
    Stream PutWriter(CancellationToken ctx, string snapshotID, string assetName);

    /// <summary>Returns a stream that reads an asset.</summary>
    Stream GetReader(CancellationToken ctx, string snapshotID, string assetName);

    /// <summary>Deletes every asset of a snapshot.</summary>
    void Delete(CancellationToken ctx, string snapshotID);

    /// <summary>Returns every snapshot ID.</summary>
    List<string> List(CancellationToken ctx);

    /// <summary>Returns the snapshot with the ID; throws <see cref="Storage.ErrSnapshotNotFound"/> if there is none.</summary>
    Snapshot Lookup(CancellationToken ctx, string snapshotID);
}

/// <summary>Asset names and package-level storage values (Go: storage.go).</summary>
public static class Storage
{
    /// <summary>The metadata file.</summary>
    public const string MetadataAsset = "metadata.json";

    /// <summary>The rootfs tarball.</summary>
    public const string RootfsAsset = "rootfs.tar";

    /// <summary>The checkpoint state file.</summary>
    public const string CheckpointAsset = "checkpoint.img";

    /// <summary>The memory pages file.</summary>
    public const string PagesAsset = "pages.img";

    /// <summary>The memory pages metadata file.</summary>
    public const string PagesMetaAsset = "pages_meta.img";

    /// <summary>Go: ErrSnapshotNotFound.</summary>
    public static readonly SandboxException ErrSnapshotNotFound = new("snapshot not found");
}

/// <summary>Snapshot storage in a local directory (Go: FilesystemStorage).</summary>
public sealed class FilesystemStorage : ISnapshotStorage
{
    private readonly string _rootDir;

    private FilesystemStorage(string rootDir) => _rootDir = rootDir;

    /// <summary>Returns storage at an existing directory (Go: NewFilesystemStorage).</summary>
    public static FilesystemStorage New(string rootDir)
    {
        GoFileInfo fi = GoOs.Stat(rootDir);
        if (!fi.IsDir)
        {
            throw new SandboxException($"root directory {GoText.Quote(rootDir)} is not a directory");
        }
        return new FilesystemStorage(rootDir);
    }

    // Go: sanitizeName.
    private static string SanitizeName(string s, string what)
    {
        string b = GoPath.Base(s);
        if (b is "." or ".." or "/" or "\\")
        {
            throw new SandboxException($"invalid {what}: invalid name: {GoText.Quote(s)}");
        }
        return b;
    }

    /// <inheritdoc/>
    public Stream PutWriter(CancellationToken ctx, string snapshotID, string assetName)
    {
        string path = GoPath.Join(_rootDir, SanitizeName(snapshotID, "snapshot ID"), SanitizeName(assetName, "asset name"));
        GoOs.MkdirAll(GoPath.Dir(path), 0x1C0 /* 0700 */);
        return GoOs.OpenFile(path, Gvx.Abi.Linux.O_RDWR | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_TRUNC, 0x1B6 /* 0666 */);
    }

    /// <inheritdoc/>
    public Stream GetReader(CancellationToken ctx, string snapshotID, string assetName)
    {
        string path = GoPath.Join(_rootDir, SanitizeName(snapshotID, "snapshot ID"), SanitizeName(assetName, "asset name"));
        return GoOs.OpenFile(path, Gvx.Abi.Linux.O_RDONLY, 0);
    }

    /// <inheritdoc/>
    public void Delete(CancellationToken ctx, string snapshotID) =>
        Sandbox.RemoveAll(GoPath.Join(_rootDir, SanitizeName(snapshotID, "snapshot ID")));

    /// <inheritdoc/>
    public List<string> List(CancellationToken ctx)
    {
        var ids = new List<string>();
        foreach (string e in Directory.EnumerateFileSystemEntries(_rootDir).Select(GoPath.Base).Order(StringComparer.Ordinal))
        {
            string p = GoPath.Join(_rootDir, e);
            if (GoOs.TryStat(p, out GoFileInfo fi, follow: false) == Errno.NOERRNO && fi.IsDir)
            {
                ids.Add(e);
            }
        }
        return ids;
    }

    /// <inheritdoc/>
    public Snapshot Lookup(CancellationToken ctx, string snapshotID)
    {
        string safeID = SanitizeName(snapshotID, "snapshot ID");
        string dir = GoPath.Join(_rootDir, safeID);
        GoFileInfo fi;
        try
        {
            fi = GoOs.Stat(dir);
        }
        catch (IOException e) when (GoOs.IsNotExist(e))
        {
            throw Storage.ErrSnapshotNotFound;
        }
        if (!fi.IsDir)
        {
            throw new SandboxException($"snapshot path {GoText.Quote(dir)} is not a directory");
        }
        return new Snapshot(safeID, this);
    }
}
