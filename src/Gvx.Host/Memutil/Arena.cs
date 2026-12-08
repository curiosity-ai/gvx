// Port of pkg/memutil/arena_registry_xplat.go and the arena and mapping
// functions of memutil_windows.go and memutil_darwin.go: anonymous arenas
// whose pages can be aliased at a second address, and the Windows MapFile,
// which maps file sections instead of calling mmap.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Memutil;

public static partial class Memutil
{
    /// <summary>Go: ErrNotArena.</summary>
    public static readonly GoError ErrNotArena = new("slice is not backed by an anonymous arena");

    /// <summary>Go: ErrNotMapped.</summary>
    public static readonly GoError ErrNotMapped = new("slice is not a mapping created by this package");

    private static readonly GoError s_errUnalignedSize = new("memory size must be a positive multiple of 4096 bytes");

    private const ulong PageSize4K = 4096;

    /// <summary>The Windows allocation granularity: section offsets and view bases are multiples of it.</summary>
    private const ulong AllocGranularity = 65536;

    // Linux mmap values, which the Windows build of internal/xsys/unix keeps.
    private const ulong ProtRead = 0x1, ProtWrite = 0x2, ProtExec = 0x4;
    private const ulong MapShared = 0x1, MapPrivate = 0x2, MapFixed = 0x10, MapAnon = 0x20, MapNoreserve = 0x4000;

    // Win32 page protections and view access rights.
    private const uint PageNoaccess = 0x01, PageReadonly = 0x02, PageReadwrite = 0x04, PageWritecopy = 0x08;
    private const uint PageExecuteRead = 0x20, PageExecuteReadwrite = 0x40, PageExecuteWritecopy = 0x80;
    private const uint FileMapCopy = 0x1, FileMapWrite = 0x2, FileMapRead = 0x4, FileMapExecute = 0x20;
    private const int ErrorInvalidParameter = 87, ErrorNotSupported = 50;

    private sealed class ArenaRecord
    {
        public nint Base;
        public ulong Length; // Mapped bytes, rounded up to the host granularity.
        public nint Section; // The Windows section handle; zero on macOS.
        // A mutable struct: never readonly (CLAUDE.md section 3).
        public Sync.RWMutex Mu;
        public Dictionary<nint, ViewRecord>? Views = [];
    }

    private sealed class ViewRecord(ArenaRecord? arena, nint @base, ulong length)
    {
        public readonly ArenaRecord? Arena = arena;
        public readonly nint Base = @base;
        public readonly ulong Length = length;
    }

    private static readonly Lock s_registryMu = new();
    private static readonly Dictionary<nint, ArenaRecord> s_arenas = [];
    private static readonly Dictionary<nint, ViewRecord> s_views = [];

    private static void RegisterArena(ArenaRecord rec)
    {
        lock (s_registryMu)
        {
            rec.Views = [];
            s_arenas[rec.Base] = rec;
        }
    }

    private static ArenaRecord? FindArena(nint addr, ulong n)
    {
        lock (s_registryMu)
        {
            if (s_arenas.TryGetValue(addr, out ArenaRecord? rec) && n <= rec.Length)
            {
                return rec;
            }
            foreach (ArenaRecord r in s_arenas.Values)
            {
                ulong off = (ulong)(addr - r.Base);
                if (addr >= r.Base && off <= r.Length && n <= r.Length - off)
                {
                    return r;
                }
            }
            return null;
        }
    }

    private static bool RegisterView(ArenaRecord? arena, nint start, ViewRecord view)
    {
        lock (s_registryMu)
        {
            if (arena is not null)
            {
                if (!s_arenas.TryGetValue(arena.Base, out ArenaRecord? cur) || cur != arena)
                {
                    return false;
                }
                arena.Views![start] = view;
            }
            s_views[start] = view;
            return true;
        }
    }

    private static ViewRecord? TakeView(nint start)
    {
        lock (s_registryMu)
        {
            if (!s_views.Remove(start, out ViewRecord? view))
            {
                return null;
            }
            view.Arena?.Views?.Remove(start);
            return view;
        }
    }

    private static (ArenaRecord? Arena, List<ViewRecord> Views) TakeArena(nint start)
    {
        lock (s_registryMu)
        {
            if (!s_arenas.Remove(start, out ArenaRecord? rec))
            {
                return (null, []);
            }
            var views = new List<ViewRecord>(rec.Views!.Count);
            foreach ((nint addr, ViewRecord view) in rec.Views)
            {
                s_views.Remove(addr);
                views.Add(view);
            }
            rec.Views = null;
            return (rec, views);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static MemutilException Fail(string message, GoError? cause = null) => new(message, Errno.NOERRNO) { Cause = cause };

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>
    /// Maps size bytes (a positive multiple of 4096) of shared anonymous
    /// memory whose pages RemapAnonymousView can alias (Go:
    /// AllocateAnonymousArena, macOS and Windows only).
    /// </summary>
    public static HostSlice AllocateAnonymousArena(long size)
    {
        if (size <= 0 || size % (long)PageSize4K != 0)
        {
            throw Fail($"{s_errUnalignedSize.Message}: got {size}", s_errUnalignedSize);
        }
        if (OperatingSystem.IsWindows())
        {
            ulong allocSize = ((ulong)size + AllocGranularity - 1) & ~(AllocGranularity - 1);
            int e = Win32.CreateFileMapping(Win32.InvalidHandle, PageReadwrite, allocSize, out nint section);
            if (e != 0)
            {
                throw Fail($"CreateFileMapping ({allocSize} bytes): {Win32.ErrorText((uint)e)}");
            }
            nint addr;
            try
            {
                addr = MapSection(section, 0, allocSize, ProtectionFor(ProtRead | ProtWrite, false));
            }
            catch
            {
                Win32.Close(section);
                throw;
            }
            RegisterArena(new ArenaRecord { Base = addr, Length = allocSize, Section = section });
            return new HostSlice(addr, (ulong)size);
        }
        if (OperatingSystem.IsMacOS())
        {
            ulong hostPage = (ulong)HostPageSize();
            ulong allocSize = ((ulong)size + hostPage - 1) & ~(hostPage - 1);
            const int darwinMapShared = 0x1, darwinMapAnon = 0x1000;
            long r = Posix.Mmap(0, allocSize, (int)(ProtRead | ProtWrite), darwinMapAnon | darwinMapShared, -1, 0);
            if (r < 0 && r > -4096)
            {
                throw Fail($"mmap anonymous arena ({allocSize} bytes): {HostErrno.FromResult(r).HostMessage()}");
            }
            RegisterArena(new ArenaRecord { Base = (nint)r, Length = allocSize });
            return new HostSlice((nint)r, (ulong)size);
        }
        throw new PlatformNotSupportedException("memutil.AllocateAnonymousArena exists on macOS and Windows only");
    }

    /// <summary>
    /// Maps [offset, offset+size) of an arena at a second address that shares
    /// its pages (Go: RemapAnonymousView). Offset and size are multiples of 4096.
    /// </summary>
    public static HostSlice RemapAnonymousView(HostSlice arena, long offset, long size)
    {
        if (offset < 0 || size <= 0 || offset % (long)PageSize4K != 0 || size % (long)PageSize4K != 0 || (ulong)(offset + size) > arena.Length)
        {
            throw Fail($"{s_errUnalignedSize.Message}: offset={offset} size={size} len={arena.Length}", s_errUnalignedSize);
        }
        if (arena.Length == 0)
        {
            throw Fail($"{ErrNotArena.Message}: empty slice", ErrNotArena);
        }
        nint arenaStart = arena.Address;
        ArenaRecord owner = FindArena(arenaStart, (ulong)(offset + size)) ?? throw Fail($"{ErrNotArena.Message}: {Hex((ulong)arenaStart)}", ErrNotArena);
        if (OperatingSystem.IsWindows())
        {
            // The section handle closes while the arena is unmapped. The read
            // lock keeps the handle valid until the mapping call returns.
            owner.Mu.RLock();
            try
            {
                ulong sectionOffset = (ulong)(arenaStart - owner.Base) + (ulong)offset;
                ulong baseOffset = sectionOffset & ~(AllocGranularity - 1);
                ulong subOffset = sectionOffset - baseOffset;
                ulong remapSize = (subOffset + (ulong)size + PageSize4K - 1) & ~(PageSize4K - 1);
                nint vbase = MapSection(owner.Section, baseOffset, remapSize, ProtectionFor(ProtRead | ProtWrite, false));
                nint viewStart = vbase + (nint)subOffset;
                if (!RegisterView(owner, viewStart, new ViewRecord(owner, vbase, remapSize)))
                {
                    int ue = Win32.UnmapViewOfFile(vbase);
                    if (ue != 0)
                    {
                        throw Fail($"arena unmapped during remap, and releasing the view failed: {Win32.ErrorText((uint)ue)}");
                    }
                    throw Fail($"{ErrNotArena.Message}: arena was unmapped during remap", ErrNotArena);
                }
                return new HostSlice(viewStart, (ulong)size);
            }
            finally
            {
                owner.Mu.RUnlock();
            }
        }
        if (OperatingSystem.IsMacOS())
        {
            return RemapDarwin(owner, arenaStart, offset, size);
        }
        throw new PlatformNotSupportedException("memutil.RemapAnonymousView exists on macOS and Windows only");
    }

    [SupportedOSPlatform("macos")]
    private static HostSlice RemapDarwin(ArenaRecord owner, nint arenaStart, long offset, long size)
    {
        ulong hostPage = (ulong)HostPageSize();
        ulong start = (ulong)arenaStart + (ulong)offset;
        ulong srcAddr = start & ~(hostPage - 1);
        ulong subPageOffset = start - srcAddr;
        ulong remapSize = (subPageOffset + (ulong)size + hostPage - 1) & ~(hostPage - 1);
        uint taskPort = s_selfTaskPort.Value;
        if (taskPort == 0)
        {
            throw Fail("task_self_trap returned MACH_PORT_NULL");
        }
        int rc = Posix.MachVmRemapAlias(taskPort, (nint)srcAddr, remapSize, out ulong target);
        if (rc != 0 || target == 0)
        {
            throw Fail($"mach_vm_remap (src={Hex(srcAddr)} size={remapSize}): kern_return_t={rc}");
        }
        nint vbase = (nint)target;
        nint viewStart = vbase + (nint)subPageOffset;
        if (!RegisterView(owner, viewStart, new ViewRecord(owner, vbase, remapSize)))
        {
            Errno ue = HostErrno.FromResult(Posix.Munmap(vbase, remapSize));
            if (ue != Errno.NOERRNO)
            {
                throw Fail($"arena unmapped during remap, and releasing the alias failed: {ue.HostMessage()}");
            }
            throw Fail($"{ErrNotArena.Message}: arena was unmapped during remap", ErrNotArena);
        }
        return new HostSlice(viewStart, (ulong)size);
    }

    private static readonly Lazy<uint> s_selfTaskPort = new(() => OperatingSystem.IsMacOS() ? Posix.TaskSelfTrap() : 0);

    /// <summary>
    /// Unmaps an arena with every view of it, or one view (Go: UnmapView).
    /// Throws with <see cref="ErrNotMapped"/> as the cause for other memory.
    /// </summary>
    public static void UnmapView(HostSlice view)
    {
        if (view.Length == 0)
        {
            return;
        }
        nint start = view.Address;
        (ArenaRecord? arena, List<ViewRecord> views) = TakeArena(start);
        if (arena is not null)
        {
            var errs = new List<string>();
            if (OperatingSystem.IsWindows())
            {
                // Wait for remaps that already hold the section handle.
                arena.Mu.Lock();
                try
                {
                    foreach (ViewRecord v in views)
                    {
                        int e = Win32.UnmapViewOfFile(v.Base);
                        if (e != 0)
                        {
                            errs.Add($"UnmapViewOfFile (view {Hex((ulong)v.Base)}): {Win32.ErrorText((uint)e)}");
                        }
                    }
                    int ea = Win32.UnmapViewOfFile(arena.Base);
                    if (ea != 0)
                    {
                        errs.Add($"UnmapViewOfFile (arena {Hex((ulong)arena.Base)}): {Win32.ErrorText((uint)ea)}");
                    }
                    int ec = Win32.Close(arena.Section);
                    if (ec != 0)
                    {
                        errs.Add($"CloseHandle (section): {Win32.ErrorText((uint)ec)}");
                    }
                }
                finally
                {
                    arena.Mu.Unlock();
                }
            }
            else
            {
                foreach (ViewRecord v in views)
                {
                    Errno e = HostErrno.FromResult(Posix.Munmap(v.Base, v.Length));
                    if (e != Errno.NOERRNO)
                    {
                        errs.Add($"munmap alias ({v.Length} bytes): {e.HostMessage()}");
                    }
                }
                Errno ea = HostErrno.FromResult(Posix.Munmap(arena.Base, arena.Length));
                if (ea != Errno.NOERRNO)
                {
                    errs.Add($"munmap arena ({arena.Length} bytes): {ea.HostMessage()}");
                }
            }
            if (errs.Count > 0)
            {
                throw Fail(string.Join("\n", errs));
            }
            return;
        }
        ViewRecord? rec = TakeView(start);
        if (rec is not null)
        {
            if (OperatingSystem.IsWindows())
            {
                int e = Win32.UnmapViewOfFile(rec.Base);
                if (e != 0)
                {
                    throw Fail($"UnmapViewOfFile (view {Hex((ulong)rec.Base)}): {Win32.ErrorText((uint)e)}");
                }
                return;
            }
            Errno ue = HostErrno.FromResult(Posix.Munmap(rec.Base, rec.Length));
            if (ue != Errno.NOERRNO)
            {
                throw Fail($"munmap remapped view ({rec.Length} bytes): {ue.HostMessage()}");
            }
            return;
        }
        throw Fail($"{ErrNotMapped.Message}: {Hex((ulong)start)}", ErrNotMapped);
    }

    private static int HostPageSize() => Math.Max(Posix.Getpagesize(), (int)PageSize4K);

    /// <summary>The section and view protections of a Windows mapping (memutil_windows.go mapProtection).</summary>
    internal readonly record struct MapProtection(uint Section, uint View, uint Access, bool None);

    /// <summary>Go: protectionFor (Windows).</summary>
    internal static MapProtection ProtectionFor(ulong prot, bool @private)
    {
        bool write = (prot & ProtWrite) != 0;
        bool exec = (prot & ProtExec) != 0;
        MapProtection p;
        if (write && exec)
        {
            p = new(PageExecuteReadwrite, PageExecuteReadwrite, FileMapWrite | FileMapExecute, false);
        }
        else if (write)
        {
            p = new(PageReadwrite, PageReadwrite, FileMapWrite, false);
        }
        else if (exec)
        {
            p = new(PageExecuteRead, PageExecuteRead, FileMapRead | FileMapExecute, false);
        }
        else if ((prot & ProtRead) != 0)
        {
            p = new(PageReadonly, PageReadonly, FileMapRead, false);
        }
        else
        {
            p = new(PageReadonly, PageReadonly, FileMapRead, true);
        }
        if (@private && write)
        {
            // A private writable view is copy-on-write over the same section.
            p = p with { Access = (p.Access & ~FileMapWrite) | FileMapCopy, View = exec ? PageExecuteWritecopy : PageWritecopy };
        }
        return p;
    }

    [SupportedOSPlatform("windows")]
    private static nint MapSection(nint section, ulong offset, ulong size, MapProtection p)
    {
        nint addr;
        if (Win32.HasMapViewOfFile3)
        {
            int e = Win32.MapViewOfFile3(section, offset, (nuint)size, p.View, out addr);
            if (addr == 0)
            {
                throw Fail($"MapViewOfFile3 ({size} bytes at section offset {Hex(offset)}): {Win32.ErrorText((uint)e)}");
            }
        }
        else
        {
            int e = Win32.MapViewOfFile(section, p.Access, offset, (nuint)size, out addr);
            if (e != 0)
            {
                throw Fail($"MapViewOfFile ({size} bytes at section offset {Hex(offset)}): {Win32.ErrorText((uint)e)}");
            }
        }
        if (p.None)
        {
            int e = Win32.VirtualProtect(addr, (nuint)size, PageNoaccess);
            if (e != 0)
            {
                Win32.UnmapViewOfFile(addr);
                throw Fail($"VirtualProtect(PAGE_NOACCESS): {Win32.ErrorText((uint)e)}");
            }
        }
        return addr;
    }

    /// <summary>Go: MapFile on Windows, which maps a file section view. Throws with Go's text.</summary>
    [SupportedOSPlatform("windows")]
    private static ulong MapFileWindows(ulong addr, ulong size, ulong prot, ulong flags, ulong fd, ulong offset)
    {
        string invalid = Win32.ErrorText(ErrorInvalidParameter);
        string notSupported = Win32.ErrorText(ErrorNotSupported);
        if (size == 0)
        {
            throw Fail("MapFile: " + invalid);
        }
        if ((flags & MapFixed) != 0)
        {
            throw Fail($"MapFile at {Hex(addr)}: MAP_FIXED: {notSupported}");
        }
        const ulong supported = MapShared | MapPrivate | MapAnon | MapNoreserve;
        ulong unsupported = flags & ~supported;
        if (unsupported != 0)
        {
            throw Fail($"MapFile: flags {Hex(unsupported)}: {notSupported}");
        }
        bool @private = (flags & MapPrivate) != 0;
        if (((flags & MapShared) != 0) == @private)
        {
            throw Fail("MapFile: exactly one of MAP_SHARED and MAP_PRIVATE is required: " + invalid);
        }
        MapProtection p = ProtectionFor(prot, @private);
        nint handle = Win32.InvalidHandle;
        if ((flags & MapAnon) == 0 && fd != ulong.MaxValue)
        {
            handle = (nint)fd;
        }
        else if (offset != 0)
        {
            throw Fail($"MapFile: anonymous mapping at offset {Hex(offset)}: {invalid}");
        }
        ulong baseOffset = offset & ~(AllocGranularity - 1);
        ulong delta = offset - baseOffset;
        ulong viewSize = (delta + size + PageSize4K - 1) & ~(PageSize4K - 1);
        // Writable sections cover the whole view so a shorter file grows; read-only
        // sections map the file as it is.
        ulong maxSize = 0;
        if (handle == Win32.InvalidHandle || (p.Section != PageReadonly && p.Section != PageExecuteRead))
        {
            maxSize = baseOffset + viewSize;
        }
        int e = Win32.CreateFileMapping(handle, p.Section, maxSize, out nint section);
        if (e != 0)
        {
            throw Fail($"CreateFileMapping ({size} bytes): {Win32.ErrorText((uint)e)}");
        }
        try
        {
            nint vbase = MapSection(section, baseOffset, viewSize, p);
            nint start = vbase + (nint)delta;
            RegisterView(null, start, new ViewRecord(null, vbase, viewSize));
            return (ulong)start;
        }
        finally
        {
            // The view keeps the section alive.
            Win32.Close(section);
        }
    }
}

/// <summary>The cause of a memutil error, for errors.Is checks.</summary>
public sealed partial class MemutilException
{
    /// <summary>The Go sentinel the error wraps (ErrNotArena, ErrNotMapped), or null.</summary>
    public GoError? Cause { get; init; }
}
