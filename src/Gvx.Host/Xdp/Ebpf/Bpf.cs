// The subset of github.com/cilium/ebpf's object loading (collection.go,
// map.go, prog.go, internal/sys, link/link.go, link/xdp.go) that
// runsc/sandbox/xdp.go and tools/xdp/cmd use: creating maps, loading
// programs with their map loads pointing at the new maps, updating map
// elements, pinning, loading pinned objects, reading object information,
// and attaching XDP links.
//
// cilium/ebpf probes kernel features before it sets object names and links;
// the port assumes a kernel with both (Linux 5.9 or later for XDP links).
// The syscall attributes are pinned arrays whose pointers the kernel reads
// during the call only.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Xdp.Ebpf;

/// <summary>bpf(2) commands, attribute layouts, and object handles.</summary>
public static class Bpf
{
    private static readonly long SysBpf = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 280 : 321;

    internal const int BPF_MAP_CREATE = 0;
    internal const int BPF_MAP_UPDATE_ELEM = 2;
    internal const int BPF_PROG_LOAD = 5;
    internal const int BPF_OBJ_PIN = 6;
    internal const int BPF_OBJ_GET = 7;
    internal const int BPF_OBJ_GET_INFO_BY_FD = 15;
    internal const int BPF_LINK_CREATE = 28;

    /// <summary>The XDP attach type (ebpf.AttachXDP, BPF_XDP).</summary>
    public const uint AttachXDP = 37;

    /// <summary>The maximum object name length, with the NUL (BPF_OBJ_NAME_LEN).</summary>
    public const int ObjNameLen = 16;

    // The attribute sizes cilium/ebpf passes (unsafe.Sizeof of internal/sys's attrs).
    internal const int MapCreateAttrSize = 72;
    internal const int ProgLoadAttrSize = 144;
    internal const int MapUpdateElemAttrSize = 32;
    internal const int ObjPinAttrSize = 24;
    internal const int ObjGetInfoAttrSize = 16;
    internal const int LinkCreateAttrSize = 64;

    /// <summary>A pinned buffer and its address.</summary>
    internal sealed class Pinned(int size)
    {
        public readonly byte[] Buf = GC.AllocateArray<byte>(Math.Max(size, 1), pinned: true);

        public ulong Addr => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(Buf, 0);
    }

    /// <summary>Calls bpf(cmd, attr, size). Returns the result or the negated errno.</summary>
    internal static long Call(int cmd, Span<byte> attr) => Posix.SyscallPtr2(SysBpf, (ulong)cmd, attr, (ulong)attr.Length);

    /// <summary>A NUL-terminated copy of s, pinned.</summary>
    internal static Pinned CString(string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        var p = new Pinned(b.Length + 1);
        b.CopyTo(p.Buf, 0);
        return p;
    }

    /// <summary>Writes an object name truncated to 15 bytes (sys.NewObjName).</summary>
    internal static void ObjName(Span<byte> dst, string name)
    {
        byte[] b = Encoding.UTF8.GetBytes(name);
        b.AsSpan(0, Math.Min(b.Length, ObjNameLen - 1)).CopyTo(dst);
    }

    internal static string ErrText(long r) => Gvx.Host.HostErrno.FromResult(r).HostMessage();

    /// <summary>Pins fd at path (BPF_OBJ_PIN).</summary>
    internal static void Pin(int fd, string path, string what)
    {
        Pinned name = CString(path);
        Span<byte> attr = stackalloc byte[ObjPinAttrSize];
        attr.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(attr, name.Addr);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[8..], (uint)fd);
        long r = Call(BPF_OBJ_PIN, attr);
        GC.KeepAlive(name);
        if (r < 0)
        {
            throw new EbpfException($"{what}: pin object {path}: {ErrText(r)}", Gvx.Host.HostErrno.FromResult(r));
        }
    }

    /// <summary>Opens a pinned object (BPF_OBJ_GET) and returns its fd.</summary>
    internal static int ObjGet(string path, string what)
    {
        Pinned name = CString(path);
        Span<byte> attr = stackalloc byte[ObjPinAttrSize];
        attr.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(attr, name.Addr);
        long r = Call(BPF_OBJ_GET, attr);
        GC.KeepAlive(name);
        if (r < 0)
        {
            throw new EbpfException($"{what}: {ErrText(r)}", Gvx.Host.HostErrno.FromResult(r));
        }
        return (int)r;
    }

    /// <summary>Reads an object's information (BPF_OBJ_GET_INFO_BY_FD) into a buffer of size bytes.</summary>
    internal static byte[] ObjInfo(int fd, int size, string what)
    {
        var info = new Pinned(size);
        Span<byte> attr = stackalloc byte[ObjGetInfoAttrSize];
        attr.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(attr, (uint)fd);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[4..], (uint)size);
        BinaryPrimitives.WriteUInt64LittleEndian(attr[8..], info.Addr);
        long r = Call(BPF_OBJ_GET_INFO_BY_FD, attr);
        if (r < 0)
        {
            throw new EbpfException($"{what}: {ErrText(r)}", Gvx.Host.HostErrno.FromResult(r));
        }
        return info.Buf[..size];
    }

    /// <summary>Removes a pin (os.Remove of the pin path).</summary>
    internal static void Unpin(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new EbpfException($"remove {path}: {e.Message}");
        }
    }

    internal static string NameOf(ReadOnlySpan<byte> b)
    {
        int n = b.IndexOf((byte)0);
        return Encoding.UTF8.GetString(n < 0 ? b : b[..n]);
    }
}

/// <summary>A bpf object fd that closes on Dispose.</summary>
public abstract class BpfObject : IDisposable
{
    private int _fd;

    private protected BpfObject(int fd) => _fd = fd;

    /// <summary>The object's fd, or -1 once closed.</summary>
    public int FD => _fd;

    /// <summary>The path the object was loaded from, or "".</summary>
    public string PinnedPath { get; private protected set; } = "";

    public void Dispose()
    {
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd >= 0)
        {
            Posix.Close(fd);
        }
        GC.SuppressFinalize(this);
    }

    /// <summary>Removes the pin the object was loaded from or pinned at (Unpin).</summary>
    public void Unpin()
    {
        if (PinnedPath.Length > 0)
        {
            Bpf.Unpin(PinnedPath);
            PinnedPath = "";
        }
    }
}

/// <summary>Information about a map (ebpf.MapInfo).</summary>
public readonly record struct MapInfo(MapType Type, uint Id, uint KeySize, uint ValueSize, uint MaxEntries, uint Flags, string Name);

/// <summary>Information about a program (ebpf.ProgramInfo): its type, id, tag in hex, and name.</summary>
public readonly record struct ProgramInfo(ProgramType Type, uint Id, string Tag, string Name);

/// <summary>A loaded map (ebpf.Map).</summary>
public sealed class EbpfMap : BpfObject
{
    private EbpfMap(int fd)
        : base(fd)
    {
    }

    /// <summary>Creates a map (BPF_MAP_CREATE, newMapWithOptions).</summary>
    public static EbpfMap Create(MapSpec spec)
    {
        if (spec.Extra is { } extra && extra.AsSpan().ContainsAnyExcept((byte)0))
        {
            throw new EbpfException($"map {spec.Name}: extra bytes in the definition are not supported by this loader");
        }
        Span<byte> attr = stackalloc byte[Bpf.MapCreateAttrSize];
        attr.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(attr, (uint)spec.Type);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[4..], spec.KeySize);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[8..], spec.ValueSize);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[12..], spec.MaxEntries);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[16..], spec.Flags);
        Bpf.ObjName(attr.Slice(28, Bpf.ObjNameLen), spec.Name);
        long r = Bpf.Call(Bpf.BPF_MAP_CREATE, attr);
        if (r < 0)
        {
            throw new EbpfException($"map create: {Bpf.ErrText(r)}", Gvx.Host.HostErrno.FromResult(r));
        }
        return new EbpfMap((int)r);
    }

    /// <summary>Opens a pinned map (ebpf.LoadPinnedMap).</summary>
    public static EbpfMap LoadPinned(string path) =>
        new(Bpf.ObjGet(path, "load pinned map")) { PinnedPath = path };

    /// <summary>Sets key to value (BPF_MAP_UPDATE_ELEM); flags 0 is ebpf.UpdateAny.</summary>
    public void Update(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value, ulong flags)
    {
        var k = new Bpf.Pinned(key.Length);
        var v = new Bpf.Pinned(value.Length);
        key.CopyTo(k.Buf);
        value.CopyTo(v.Buf);
        Span<byte> attr = stackalloc byte[Bpf.MapUpdateElemAttrSize];
        attr.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(attr, (uint)FD);
        BinaryPrimitives.WriteUInt64LittleEndian(attr[8..], k.Addr);
        BinaryPrimitives.WriteUInt64LittleEndian(attr[16..], v.Addr);
        BinaryPrimitives.WriteUInt64LittleEndian(attr[24..], flags);
        long r = Bpf.Call(Bpf.BPF_MAP_UPDATE_ELEM, attr);
        GC.KeepAlive(k);
        GC.KeepAlive(v);
        if (r < 0)
        {
            throw new EbpfException($"update: {Bpf.ErrText(r)}", Gvx.Host.HostErrno.FromResult(r));
        }
    }

    /// <summary>Sets a uint32 key to a uint32 value.</summary>
    public void Update(uint key, uint value, ulong flags)
    {
        Span<byte> k = stackalloc byte[4];
        Span<byte> v = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(k, key);
        BinaryPrimitives.WriteUInt32LittleEndian(v, value);
        Update(k, v, flags);
    }

    /// <summary>Pins the map at path (Map.Pin).</summary>
    public void Pin(string path)
    {
        Bpf.Pin(FD, path, "map");
        PinnedPath = path;
    }

    /// <summary>Reads the map's information (Map.Info).</summary>
    public MapInfo Info()
    {
        byte[] b = Bpf.ObjInfo(FD, 88, "map info");
        return new MapInfo((MapType)BinaryPrimitives.ReadUInt32LittleEndian(b), BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(4)),
            BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(8)), BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(12)),
            BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(16)), BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(20)),
            Bpf.NameOf(b.AsSpan(24, Bpf.ObjNameLen)));
    }
}

/// <summary>A loaded program (ebpf.Program).</summary>
public sealed class EbpfProgram : BpfObject
{
    /// <summary>The program type.</summary>
    public ProgramType Type { get; }

    private EbpfProgram(int fd, ProgramType type)
        : base(fd) => Type = type;

    /// <summary>
    /// Loads a program whose map loads point at the given maps (BPF_PROG_LOAD,
    /// newProgramWithOptions). A failed load retries with the verifier log,
    /// as cilium/ebpf does, and reports it.
    /// </summary>
    public static EbpfProgram Load(ProgramSpec spec, IReadOnlyDictionary<string, EbpfMap> maps)
    {
        byte[] code = spec.Marshal(name => maps.TryGetValue(name, out EbpfMap? m)
            ? m.FD
            : throw new EbpfException($"program {spec.Name}: missing map {name}"));
        var insns = new Bpf.Pinned(code.Length);
        code.CopyTo(insns.Buf, 0);
        Bpf.Pinned license = Bpf.CString(spec.License);
        Bpf.Pinned? log = null;
        Span<byte> attr = stackalloc byte[Bpf.ProgLoadAttrSize];
        for (int attempt = 0; ; attempt++)
        {
            attr.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(attr, (uint)spec.Type);
            BinaryPrimitives.WriteUInt32LittleEndian(attr[4..], (uint)(code.Length / 8));
            BinaryPrimitives.WriteUInt64LittleEndian(attr[8..], insns.Addr);
            BinaryPrimitives.WriteUInt64LittleEndian(attr[16..], license.Addr);
            if (log is not null)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(attr[24..], 1);
                BinaryPrimitives.WriteUInt32LittleEndian(attr[28..], (uint)log.Buf.Length);
                BinaryPrimitives.WriteUInt64LittleEndian(attr[32..], log.Addr);
            }
            BinaryPrimitives.WriteUInt32LittleEndian(attr[40..], spec.KernelVersion);
            BinaryPrimitives.WriteUInt32LittleEndian(attr[44..], spec.Flags);
            Bpf.ObjName(attr.Slice(48, Bpf.ObjNameLen), spec.Name);
            BinaryPrimitives.WriteUInt32LittleEndian(attr[68..], spec.AttachType);
            long r = Bpf.Call(Bpf.BPF_PROG_LOAD, attr);
            GC.KeepAlive(insns);
            GC.KeepAlive(license);
            if (r >= 0)
            {
                return new EbpfProgram((int)r, spec.Type);
            }
            if (attempt == 0)
            {
                log = new Bpf.Pinned(64 * 1024);
                continue;
            }
            string text = Bpf.NameOf(log!.Buf).TrimEnd('\n');
            throw new EbpfException($"load program: {Bpf.ErrText(r)}" + (text.Length > 0 ? $": {text}" : ""), Gvx.Host.HostErrno.FromResult(r));
        }
    }

    /// <summary>Opens a pinned program (ebpf.LoadPinnedProgram).</summary>
    public static EbpfProgram LoadPinned(string path)
    {
        int fd = Bpf.ObjGet(path, "load pinned program");
        var p = new EbpfProgram(fd, ProgramType.Unspecified) { PinnedPath = path };
        return new EbpfProgram(fd, p.Info().Type) { PinnedPath = path };
    }

    /// <summary>Pins the program at path (Program.Pin).</summary>
    public void Pin(string path)
    {
        Bpf.Pin(FD, path, "program");
        PinnedPath = path;
    }

    /// <summary>Reads the program's information (Program.Info).</summary>
    public ProgramInfo Info()
    {
        byte[] b = Bpf.ObjInfo(FD, 80, "program info");
        return new ProgramInfo((ProgramType)BinaryPrimitives.ReadUInt32LittleEndian(b), BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(4)),
            Convert.ToHexStringLower(b.AsSpan(8, 8)), Bpf.NameOf(b.AsSpan(64, Bpf.ObjNameLen)));
    }
}

/// <summary>A BPF link (link.RawLink).</summary>
public sealed class EbpfLink : BpfObject
{
    private EbpfLink(int fd)
        : base(fd)
    {
    }

    /// <summary>The flags of link.AttachXDP (link.XDPAttachFlags).</summary>
    public const uint XDPGenericMode = 1 << 1;
    public const uint XDPDriverMode = 1 << 2;
    public const uint XDPOffloadMode = 1 << 3;

    /// <summary>Creates a link (BPF_LINK_CREATE, link.AttachRawLink).</summary>
    public static EbpfLink AttachRaw(EbpfProgram program, int target, uint attachType, uint flags)
    {
        if (target < 0)
        {
            throw new EbpfException("invalid target: use of closed file");
        }
        if (program.FD < 0)
        {
            throw new EbpfException("invalid program: use of closed file");
        }
        Span<byte> attr = stackalloc byte[Bpf.LinkCreateAttrSize];
        attr.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(attr, (uint)program.FD);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[4..], (uint)target);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[8..], attachType);
        BinaryPrimitives.WriteUInt32LittleEndian(attr[12..], flags);
        long r = Bpf.Call(Bpf.BPF_LINK_CREATE, attr);
        if (r < 0)
        {
            throw new EbpfException($"create link: {Bpf.ErrText(r)}", Gvx.Host.HostErrno.FromResult(r));
        }
        return new EbpfLink((int)r);
    }

    /// <summary>Attaches an XDP program to an interface (link.AttachXDP).</summary>
    public static EbpfLink AttachXDP(EbpfProgram program, int ifindex, uint flags)
    {
        if (program.Type != ProgramType.XDP)
        {
            throw new EbpfException($"invalid program type {program.Type}, expected XDP");
        }
        if (ifindex < 1)
        {
            throw new EbpfException($"invalid interface index: {ifindex}");
        }
        try
        {
            return AttachRaw(program, ifindex, Bpf.AttachXDP, flags);
        }
        catch (EbpfException e)
        {
            throw new EbpfException($"failed to attach link: {e.Message}", e.Errno);
        }
    }

    /// <summary>Opens a pinned link (link.LoadPinnedLink).</summary>
    public static EbpfLink LoadPinned(string path) =>
        new(Bpf.ObjGet(path, "load pinned link")) { PinnedPath = path };

    /// <summary>Pins the link at path (Link.Pin).</summary>
    public void Pin(string path)
    {
        Bpf.Pin(FD, path, "link");
        PinnedPath = path;
    }
}

/// <summary>The maps and programs of a loaded object (ebpf.Collection).</summary>
public sealed class Collection : IDisposable
{
    public readonly Dictionary<string, EbpfMap> Maps = new(StringComparer.Ordinal);
    public readonly Dictionary<string, EbpfProgram> Programs = new(StringComparer.Ordinal);

    /// <summary>Creates every map, then loads every program (ebpf.NewCollection).</summary>
    public static Collection New(CollectionSpec spec)
    {
        var c = new Collection();
        try
        {
            foreach ((string name, MapSpec m) in spec.Maps.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                try
                {
                    c.Maps[name] = EbpfMap.Create(m);
                }
                catch (EbpfException e)
                {
                    throw new EbpfException($"map {name}: {e.Message}", e.Errno);
                }
            }
            foreach ((string name, ProgramSpec p) in spec.Programs.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                try
                {
                    c.Programs[name] = EbpfProgram.Load(p, c.Maps);
                }
                catch (EbpfException e)
                {
                    throw new EbpfException($"program {name}: {e.Message}", e.Errno);
                }
            }
            return c;
        }
        catch
        {
            c.Dispose();
            throw;
        }
    }

    /// <summary>Returns the program called name, removing it from the collection so the caller owns it (LoadAndAssign).</summary>
    public EbpfProgram TakeProgram(string name) =>
        Programs.Remove(name, out EbpfProgram? p) ? p : throw new EbpfException($"missing program {GoText.Quote(name)}");

    /// <summary>Returns the map called name, removing it from the collection so the caller owns it (LoadAndAssign).</summary>
    public EbpfMap TakeMap(string name) =>
        Maps.Remove(name, out EbpfMap? m) ? m : throw new EbpfException($"missing map {GoText.Quote(name)}");

    public void Dispose()
    {
        foreach (EbpfProgram p in Programs.Values)
        {
            p.Dispose();
        }
        foreach (EbpfMap m in Maps.Values)
        {
            m.Dispose();
        }
        Programs.Clear();
        Maps.Clear();
    }
}
