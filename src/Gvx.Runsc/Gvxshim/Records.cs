// Ports the host-independent core of internal/gvxshim: types.go (state
// records), state.go (identity, generation, and record validation; strict
// JSON decoding), the address rules of platform_unix.go and
// platform_windows.go, validComponent of platform_common.go, the private
// frame codec of main.go, and containerd's pkg/identifiers.Validate.
//
// The host parts (pinning, lifecycle, logs, the stop server, and main.go)
// live in Gvx.Shim/Gvxshim.

using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.Internal.Gvxshim;

/// <summary>The shim's sentinel errors.</summary>
public static class ShimErrors
{
    public static readonly RunscException Stopping = new("shim is stopping");
    public static readonly RunscException HandoffExpired = new("shim handoff deadline expired");
    public static readonly RunscException ReplyUnregistered = new("shutdown response has no registered obligation");
    public static readonly RunscException Conflict = new("shim ownership conflict");
    public static readonly RunscException InvalidState = new("invalid shim state");
    public static readonly RunscException UnsupportedOptions = new("runtime options are unsupported");
    public static readonly RunscException UnsafeEntry = new("unsafe filesystem entry");
    public static readonly RunscException InvalidTaskFrame = new("invalid outbound ttRPC response frame");
    public static readonly RunscException LogRecordTooLarge = new("log record exceeds 4096 bytes");
    public static readonly RunscException LogQueueFull = new("log queue contains 64 records");
    public static readonly RunscException PositiveTimeout = new("timeout must be positive");
    public static readonly RunscException OneAction = new("exactly one action is required: start, serve, delete");
    public static readonly RunscException UnsupportedAction = new("unsupported action");
    public static readonly RunscException ExplicitBundle = new("delete requires an explicit bundle");
    public static readonly RunscException LockBusy = new("coordination lock is held");
    public static readonly RunscException PathChanged = new("pinned filesystem identity changed");
    public static readonly RunscException ListenerStuck = new("accept loop did not return after its listener closed");

    /// <summary>os.ErrClosed.</summary>
    public static readonly RunscException Closed = new("file already closed");

    /// <summary>A fresh error that errors.Is matches to the sentinel.</summary>
    public static RunscException Wrap(RunscException sentinel) => new(sentinel.Message, sentinel);

    /// <summary>fmt.Errorf("prefix: %w", err).</summary>
    public static RunscException Wrapf(string prefix, Exception err) => new(prefix + ": " + err.Message, err);

    /// <summary>errors.Join of the non-null errors, or null.</summary>
    public static RunscException? Join(params Exception?[] errs)
    {
        Exception[] list = [.. errs.Where(e => e is not null)!];
        if (list.Length == 0)
        {
            return null;
        }
        return new JoinError(list);
    }
}

/// <summary>An errors.Join value; errors.Is matches any member.</summary>
public sealed class JoinError(Exception[] errs) : RunscException(string.Join("\n", errs.Select(e => e.Message)), errs[0])
{
    public IReadOnlyList<Exception> Errors { get; } = errs;

    /// <summary>errors.Is through joined errors and wrap chains.</summary>
    public static new bool Is(Exception? e, Exception target)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (ReferenceEquals(e, target))
            {
                return true;
            }
            if (e is JoinError j)
            {
                return j.Errors.Any(x => Is(x, target));
            }
        }
        return false;
    }
}

[GoName("gvxshim.instanceIdentity")]
public sealed class InstanceIdentity : GoStruct
{
    [Json("owner")]
    public string Owner = "";

    [Json("containerd_address")]
    public string ContainerdAddress = "";

    [Json("namespace")]
    public string Namespace = "";

    [Json("id")]
    public string ID = "";

    [Json("bundle")]
    public string Bundle = "";
}

[GoName("gvxshim.fileIdentity")]
public sealed class FileIdentity : GoStruct
{
    [Json("volume")]
    public ulong Volume;

    [Json("object")]
    [GoType("[16]uint8")]
    public byte[] Object = new byte[16];

    public bool IsZero => Volume == 0 && Object.AsSpan().IndexOfAnyExcept((byte)0) < 0;
}

/// <summary>Kinds of owned filesystem entries (Go: entryKind).</summary>
public static class EntryKind
{
    public const byte Regular = 1;
    public const byte Directory = 2;
    public const byte Socket = 3;
}

[GoName("gvxshim.ownedEntry")]
public sealed class OwnedEntry : GoStruct
{
    [Json("name")]
    public string Name = "";

    [Json("kind")]
    [GoType("gvxshim.entryKind")]
    public byte Kind;

    [Json("identity")]
    public FileIdentity Identity = new();
}

[GoName("gvxshim.pathSnapshot")]
public sealed class PathSnapshot : GoStruct
{
    [Json("bundle_parent")]
    public FileIdentity BundleParent = new();

    [Json("bundle")]
    public FileIdentity Bundle = new();

    [Json("state")]
    public FileIdentity State = new();

    [Json("command_lock")]
    public FileIdentity CommandLock = new();

    [Json("lease")]
    public FileIdentity Lease = new();

    [Json("unix_endpoint_root", omitEmpty: true)]
    public FileIdentity? UnixEndpointRoot;

    [Json("unix_endpoint_dir", omitEmpty: true)]
    public FileIdentity? UnixEndpointDir;
}

[GoName("gvxshim.endpointRef")]
public sealed class EndpointRef : GoStruct
{
    [Json("address")]
    public string Address = "";

    [Json("socket", omitEmpty: true)]
    public OwnedEntry? Socket;
}

/// <summary>Phases of the state record (Go: recordPhase).</summary>
public static class RecordPhase
{
    public const string Prepared = "prepared";
    public const string Ready = "ready";
}

[GoName("gvxshim.stateRecord")]
public sealed class StateRecord : GoStruct
{
    [Json("version")]
    public uint Version;

    [Json("phase")]
    [GoType("gvxshim.recordPhase")]
    public string Phase = "";

    [Json("identity")]
    public InstanceIdentity Identity = new();

    [Json("generation")]
    public string Generation = "";

    [Json("shim_pid")]
    public uint ShimPID;

    [Json("paths")]
    public PathSnapshot Paths = new();

    [Json("task")]
    public EndpointRef Task = new();

    [Json("stop")]
    public EndpointRef Stop = new();

    [Json("log")]
    public OwnedEntry Log = new();
}

[GoName("gvxshim.startupConfig")]
public sealed class StartupConfig : GoStruct
{
    [Json("prepared")]
    public StateRecord Prepared = new();
}

[GoName("gvxshim.boundReport")]
public sealed class BoundReport : GoStruct
{
    [Json("pid")]
    public uint PID;

    [Json("task")]
    public EndpointRef Task = new();

    [Json("stop")]
    public EndpointRef Stop = new();

    [Json("error", omitEmpty: true)]
    public string Error = "";
}

/// <summary>The pinned paths that validateRecord compares a record against (Go: instancePaths).</summary>
public sealed class InstancePaths
{
    public InstanceIdentity Identity = new();
    public PathSnapshot Snapshot = new();
    public string TaskAddress = "";
    public string StopAddress = "";

    /// <summary>The pinned Unix endpoint root's identity, when pinned.</summary>
    public FileIdentity? UnixEndpointRoot;

    /// <summary>The pinned Unix endpoint directory's identity, when pinned.</summary>
    public FileIdentity? UnixEndpointDir;
}

/// <summary>Package-level functions of internal/gvxshim.</summary>
public static class Gvxshim
{
    /// <summary>maxPrivateFrame bounds bootstrap frames and the state file.</summary>
    public const int MaxPrivateFrame = 64 * 1024;

    private const string IdentifierPattern = "^[A-Za-z0-9]+(?:[._-](?:[A-Za-z0-9]+))*$";

    /// <summary>containerd identifiers.Validate.</summary>
    public static RunscException? ValidateIdentifier(string s)
    {
        if (s.Length == 0)
        {
            return new RunscException("identifier must not be empty: invalid argument");
        }
        if (Encoding.UTF8.GetByteCount(s) > 76)
        {
            return new RunscException($"identifier {GoText.Quote(s)} greater than maximum length (76 characters): invalid argument");
        }
        if (!MatchesIdentifier(s))
        {
            return new RunscException($"identifier {GoText.Quote(s)} must match {IdentifierPattern}: invalid argument");
        }
        return null;
    }

    private static bool MatchesIdentifier(string s)
    {
        bool needAlnum = true;
        foreach (char c in s)
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                needAlnum = false;
            }
            else if (c is '.' or '_' or '-' && !needAlnum)
            {
                needAlnum = true;
            }
            else
            {
                return false;
            }
        }
        return !needAlnum;
    }

    /// <summary>validComponent: one plain path component.</summary>
    public static bool ValidComponent(string name) =>
        name.Length != 0 && name != "." && name != ".." && name.IndexOfAny(['/', '\\', ':', '\0']) < 0 && name.TrimEnd('.', ' ') == name;

    /// <summary>normalizeContainerdAddress for Unix hosts or for Windows.</summary>
    public static string NormalizeContainerdAddress(string address, bool windows)
    {
        if (windows)
        {
            address = address.StartsWith("npipe://", StringComparison.Ordinal) ? address["npipe://".Length..] : address;
            address = address.Replace('/', '\\');
            const string prefix = "\\\\.\\pipe\\";
            if (!address.ToLowerInvariant().StartsWith(prefix, StringComparison.Ordinal) || address.Contains('\0'))
            {
                throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
            }
            string name = address[prefix.Length..];
            if (!ValidComponent(name))
            {
                throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
            }
            return prefix + name;
        }
        string path = address.StartsWith("unix://", StringComparison.Ordinal) ? address["unix://".Length..] : address;
        if (!GoPath.IsAbs(path) || path.Contains('\0') || path.Contains("://", StringComparison.Ordinal))
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        return "unix://" + GoPath.Clean(path);
    }

    /// <summary>platformAddresses: the task and stop endpoint addresses.</summary>
    public static (string Task, string Stop) PlatformAddresses(InstanceIdentity id, string key, bool windows)
    {
        if (windows)
        {
            return ("\\\\.\\pipe\\gvx-shim-" + key + "-task", "\\\\.\\pipe\\gvx-shim-" + key + "-stop");
        }
        string b = GoPath.Join("/tmp", "gvx-shim-" + id.Owner, key);
        string task = GoPath.Join(b, "task"), stop = GoPath.Join(b, "stop");
        if (Encoding.UTF8.GetByteCount(task) >= 104 || Encoding.UTF8.GetByteCount(stop) >= 104)
        {
            throw new RunscException("Unix endpoint exceeds platform path limit");
        }
        return ("unix://" + task, "unix://" + stop);
    }

    /// <summary>The host's address rules: Windows named pipes or Unix sockets.</summary>
    public static bool HostIsWindows => OperatingSystem.IsWindows();

    /// <summary>
    /// validateIdentity. windows selects the address rules; the bundle path
    /// follows the host's filepath rules, as in Go.
    /// </summary>
    public static void ValidateIdentity(InstanceIdentity id, bool windows)
    {
        bool absClean = OperatingSystem.IsWindows()
            ? WindowsIsAbs(id.Bundle) && GoPathWindows.Clean(id.Bundle) == id.Bundle
            : GoPath.IsAbs(id.Bundle) && GoPath.Clean(id.Bundle) == id.Bundle;
        if (id.Owner.Length == 0 || id.ContainerdAddress.Length == 0 || id.Bundle.Length == 0 || !absClean)
        {
            throw ShimErrors.Wrapf("identity", ShimErrors.InvalidState);
        }
        if (ValidateIdentifier(id.Namespace) is { } ne)
        {
            throw ShimErrors.Wrapf("namespace", ne);
        }
        if (ValidateIdentifier(id.ID) is { } ie)
        {
            throw ShimErrors.Wrapf("id", ie);
        }
        string address = NormalizeContainerdAddress(id.ContainerdAddress, windows);
        if (address != id.ContainerdAddress)
        {
            throw ShimErrors.Wrapf("address normalization", ShimErrors.InvalidState);
        }
    }

    /// <summary>filepath.IsAbs on Windows.</summary>
    public static bool WindowsIsAbs(string path)
    {
        int l = GoPathWindows.VolumeNameLen(path);
        if (l == 0)
        {
            return false;
        }
        if (GoPathWindows.IsPathSeparator(path[0]) && GoPathWindows.IsPathSeparator(path[1]))
        {
            return true;
        }
        return path.Length > l && GoPathWindows.IsPathSeparator(path[l]);
    }

    /// <summary>endpointKey: the SHA-256 of the identity's JSON array, in hex.</summary>
    public static string EndpointKey(InstanceIdentity id)
    {
        var w = new ArrayBufferWriter<byte>();
        w.Write("["u8);
        string[] parts = [id.Owner, id.ContainerdAddress, id.Namespace, id.ID, id.Bundle];
        for (int i = 0; i < parts.Length; i++)
        {
            if (i > 0)
            {
                w.Write(","u8);
            }
            GoText.AppendJsonString(w, Encoding.UTF8.GetBytes(parts[i]));
        }
        w.Write("]"u8);
        return Convert.ToHexStringLower(SHA256.HashData(w.WrittenSpan));
    }

    /// <summary>decodeGeneration: 64 lowercase hex digits.</summary>
    public static byte[] DecodeGeneration(string generation)
    {
        byte[] token = DecodeGeneration(generation, out RunscException? err);
        return err is null ? token : throw err;
    }

    /// <summary>decodeGeneration with Go's partly decoded token on error.</summary>
    public static byte[] DecodeGeneration(string generation, out RunscException? err)
    {
        byte[] token = new byte[32];
        err = null;
        if (generation.Length != 64 || generation.ToLowerInvariant() != generation)
        {
            err = ShimErrors.Wrap(ShimErrors.InvalidState);
            return token;
        }
        // hex.Decode writes each pair once both digits are valid.
        for (int i = 0; i < 32; i++)
        {
            int hi = HexValue(generation[2 * i]);
            int lo = HexValue(generation[2 * i + 1]);
            char bad = hi < 0 ? generation[2 * i] : generation[2 * i + 1];
            if (hi < 0 || lo < 0)
            {
                err = ShimErrors.Join(ShimErrors.InvalidState, new RunscException($"encoding/hex: invalid byte: {GoRuneText(bad)}"))!;
                return token;
            }
            token[i] = (byte)(hi << 4 | lo);
        }
        return token;
    }

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    // fmt's %#U: U+0067 'g'.
    private static string GoRuneText(char c) => $"U+{(int)c:X4} {GoText.QuoteRune(c)}";

    private static bool Eq(FileIdentity? a, FileIdentity? b) => a is null ? b is null : a.DeepEquals(b);

    /// <summary>validateRecord.</summary>
    public static void ValidateRecord(InstancePaths paths, StateRecord record, bool windows)
    {
        if (record.Version != 1 || !record.Identity.DeepEquals(paths.Identity))
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        ValidateIdentity(record.Identity, windows);
        DecodeGeneration(record.Generation);
        if (record.Task.Address != paths.TaskAddress || record.Stop.Address != paths.StopAddress)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        PathSnapshot rp = record.Paths, sp = paths.Snapshot;
        if (!Eq(rp.BundleParent, sp.BundleParent) || !Eq(rp.Bundle, sp.Bundle) || !Eq(rp.State, sp.State) || !Eq(rp.CommandLock, sp.CommandLock) || !Eq(rp.Lease, sp.Lease))
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
        if (rp.Bundle.IsZero || rp.State.IsZero || rp.CommandLock.IsZero || rp.Lease.IsZero)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        if (record.Log.Name != "diagnostics.log" || record.Log.Kind != EntryKind.Regular || record.Log.Identity.IsZero)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        bool unix = rp.UnixEndpointRoot is not null;
        if (unix != (rp.UnixEndpointDir is not null))
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        if (unix != paths.TaskAddress.StartsWith("unix://", StringComparison.Ordinal))
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        if (paths.UnixEndpointRoot is not null && (!unix || !Eq(paths.UnixEndpointRoot, rp.UnixEndpointRoot)))
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
        if (paths.UnixEndpointDir is not null && (!unix || !Eq(paths.UnixEndpointDir, rp.UnixEndpointDir)))
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
        switch (record.Phase)
        {
            case RecordPhase.Prepared:
                if (record.ShimPID != 0 || record.Task.Socket is not null || record.Stop.Socket is not null)
                {
                    throw ShimErrors.Wrap(ShimErrors.InvalidState);
                }
                break;
            case RecordPhase.Ready:
                if (record.ShimPID == 0)
                {
                    throw ShimErrors.Wrap(ShimErrors.InvalidState);
                }
                foreach ((string name, EndpointRef r) in new[] { ("task", record.Task), ("stop", record.Stop) })
                {
                    if (unix)
                    {
                        if (r.Socket is null || r.Socket.Name != name || r.Socket.Kind != EntryKind.Socket || r.Socket.Identity.IsZero)
                        {
                            throw ShimErrors.Wrap(ShimErrors.InvalidState);
                        }
                    }
                    else if (r.Socket is not null)
                    {
                        throw ShimErrors.Wrap(ShimErrors.InvalidState);
                    }
                }
                break;
            default:
                throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
    }

    /// <summary>
    /// decodeJSON: one value with DisallowUnknownFields, and nothing after
    /// it but space.
    /// </summary>
    public static void DecodeJson(ReadOnlySpan<byte> data, GoStruct value)
    {
        string? err = SpecJson.DecodeStrict(data, value);
        if (err is not null)
        {
            throw new RunscException(err);
        }
        int end = GoJsonSyntax.SkipValue(data, GoJsonSyntax.SkipSpace(data, 0));
        ReadOnlySpan<byte> rest = data[end..];
        int start = GoJsonSyntax.SkipSpace(rest, 0);
        if (start == rest.Length)
        {
            return;
        }
        string? trailing = GoJsonSyntax.Validate(rest, true, out _);
        if (trailing == GoJsonSyntax.UnexpectedEnd)
        {
            trailing = "unexpected EOF";
        }
        throw ShimErrors.Join(ShimErrors.InvalidState, trailing is null ? null : new RunscException(trailing))!;
    }

    /// <summary>writePrivateFrame: a big-endian length and JSON of at most 64 KiB.</summary>
    public static void WritePrivateFrame(System.IO.Stream output, GoStruct value)
    {
        byte[] data = SpecJson.Marshal(value);
        if (data.Length == 0 || data.Length > MaxPrivateFrame)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        Span<byte> header = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)data.Length);
        output.Write(header);
        output.Write(data);
    }

    /// <summary>readPrivateFrame.</summary>
    public static void ReadPrivateFrame(System.IO.Stream input, GoStruct value)
    {
        Span<byte> header = stackalloc byte[4];
        ReadFull(input, header);
        uint size = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (size == 0 || size > MaxPrivateFrame)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        byte[] data = new byte[size];
        ReadFull(input, data);
        DecodeJson(data, value);
    }

    private static void ReadFull(System.IO.Stream r, Span<byte> b)
    {
        int got = 0;
        while (got < b.Length)
        {
            int n = r.Read(b[got..]);
            if (n <= 0)
            {
                throw new RunscException(got == 0 ? "EOF" : "unexpected EOF");
            }
            got += n;
        }
    }
}
