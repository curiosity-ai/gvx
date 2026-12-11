// Port of pkg/sentry/mm/procfs.go. Go writes a bytes.Buffer; the port
// writes UTF-8 text to an ArrayBufferWriter, as the vfs port does.

using System.Buffers;
using System.Globalization;
using System.Text;
using Gvx.Sentry.Memmap;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

public sealed partial class MemoryManager
{
    // The number of bits in the minor part of a device number, Linux's
    // MINORBITS.
    private const int DevMinorBits = 20;

    // The [vsyscall] entry, which Linux shows even though gVisor never maps
    // it. The vsyscall page is not supported.
    private const string VsyscallMapsEntry = "ffffffffff600000-ffffffffff601000 r-xp 00000000 00:00 0                  [vsyscall]\n";

    private static readonly string s_vsyscallSmapsEntry = VsyscallMapsEntry +
        "Size:                  4 kB\n" +
        "Rss:                   0 kB\n" +
        "Pss:                   0 kB\n" +
        "Shared_Clean:          0 kB\n" +
        "Shared_Dirty:          0 kB\n" +
        "Private_Clean:         0 kB\n" +
        "Private_Dirty:         0 kB\n" +
        "Referenced:            0 kB\n" +
        "Anonymous:             0 kB\n" +
        "AnonHugePages:         0 kB\n" +
        "Shared_Hugetlb:        0 kB\n" +
        "Private_Hugetlb:       0 kB\n" +
        "Swap:                  0 kB\n" +
        "SwapPss:               0 kB\n" +
        "KernelPageSize: " + Kb8(HostArch.PageSize / 1024) + " kB\n" +
        "MMUPageSize:    " + Kb8(HostArch.PageSize / 1024) + " kB\n" +
        "Locked:                0 kB\n" +
        "VmFlags: rd ex \n";

    private static string Kb8(ulong v) => v.ToString(CultureInfo.InvariantCulture).PadLeft(8);

    /// <summary>Returns a callback that writes /proc/[pid]/maps lines to buf (Go: MapsCallbackFuncForBuffer).</summary>
    public MapsCallbackFunc MapsCallbackFuncForBuffer(ArrayBufferWriter<byte> buf) =>
        (start, end, permissions, priv, offset, devMajor, devMinor, inode, path) =>
            WriteMapsLine(buf, start, end, permissions, priv, offset, devMajor, devMinor, inode, path);

    /// <summary>Receives one maps entry per mapping (the struct form of MapsCallbackFunc).</summary>
    public interface IMapsSink
    {
        /// <summary>Handles one entry.</summary>
        void Entry(Addr start, Addr end, AccessType permissions, string priv, ulong offset, uint devMajor, uint devMinor, ulong inode, string path);
    }

    private readonly struct CallbackSink(MapsCallbackFunc fn) : IMapsSink
    {
        public void Entry(Addr start, Addr end, AccessType permissions, string priv, ulong offset, uint devMajor, uint devMinor, ulong inode, string path) =>
            fn(start, end, permissions, priv, offset, devMajor, devMinor, inode, path);
    }

    private readonly struct BufferSink(ArrayBufferWriter<byte> buf) : IMapsSink
    {
        public void Entry(Addr start, Addr end, AccessType permissions, string priv, ulong offset, uint devMajor, uint devMinor, ulong inode, string path) =>
            WriteMapsLine(buf, start, end, permissions, priv, offset, devMajor, devMinor, inode, path);
    }

    private readonly struct BuilderSink(StringBuilder sb) : IMapsSink
    {
        public void Entry(Addr start, Addr end, AccessType permissions, string priv, ulong offset, uint devMajor, uint devMinor, ulong inode, string path) =>
            AppendMapsLine(sb, start, end, permissions, priv, offset, devMajor, devMinor, inode, path);
    }

    /// <summary>Formats one maps line as Go's MapsCallbackFuncForBuffer does.</summary>
    private static void AppendMapsLine(StringBuilder sb, Addr start, Addr end, AccessType permissions, string priv, ulong offset, uint devMajor, uint devMinor, ulong inode, string path)
    {
        var buf = new ArrayBufferWriter<byte>();
        WriteMapsLine(buf, start, end, permissions, priv, offset, devMajor, devMinor, inode, path);
        sb.Append(Encoding.UTF8.GetString(buf.WrittenSpan));
    }

    /// <summary>
    /// Writes one maps line as Go's MapsCallbackFuncForBuffer does, without
    /// allocating.
    /// </summary>
    private static void WriteMapsLine(ArrayBufferWriter<byte> buf, Addr start, Addr end, AccessType permissions, string priv, ulong offset, uint devMajor, uint devMinor, ulong inode, string path)
    {
        // The prefix is at most 16+1+16+1+4+1+16+1+8+1+8+1+20+1 = 95 bytes.
        Span<byte> s = buf.GetSpan(128);
        int n = 0;
        n += WriteHex8(s[n..], start.Value);
        s[n++] = (byte)'-';
        n += WriteHex8(s[n..], end.Value);
        s[n++] = (byte)' ';
        s[n++] = permissions.Read ? (byte)'r' : (byte)'-';
        s[n++] = permissions.Write ? (byte)'w' : (byte)'-';
        s[n++] = permissions.Execute ? (byte)'x' : (byte)'-';
        foreach (char c in priv)
        {
            s[n++] = (byte)c;
        }
        s[n++] = (byte)' ';
        n += WriteHex8(s[n..], offset);
        s[n++] = (byte)' ';
        devMajor.TryFormat(s[n..], out int w, "x2", CultureInfo.InvariantCulture);
        n += w;
        s[n++] = (byte)':';
        devMinor.TryFormat(s[n..], out w, "x2", CultureInfo.InvariantCulture);
        n += w;
        s[n++] = (byte)' ';
        inode.TryFormat(s[n..], out w, default, CultureInfo.InvariantCulture);
        n += w;
        s[n++] = (byte)' ';
        if (path.Length != 0)
        {
            // Per linux, we pad until the 74th character.
            int pad = 73 - n;
            if (pad > 0)
            {
                s.Slice(n, pad).Fill((byte)' ');
                n += pad;
            }
        }
        buf.Advance(n);
        if (path.Length != 0)
        {
            int pn = Encoding.UTF8.GetByteCount(path);
            Encoding.UTF8.GetBytes(path, buf.GetSpan(pn + 1));
            buf.Advance(pn);
        }
        buf.GetSpan(1)[0] = (byte)'\n';
        buf.Advance(1);
    }

    private static int WriteHex8(Span<byte> dst, ulong v)
    {
        v.TryFormat(dst, out int n, "x8", CultureInfo.InvariantCulture);
        return n;
    }

    private static void WriteUtf8(ArrayBufferWriter<byte> buf, string s)
    {
        int n = Encoding.UTF8.GetByteCount(s);
        Encoding.UTF8.GetBytes(s, buf.GetSpan(n));
        buf.Advance(n);
    }

    /// <summary>Calls fn for each mapping, then for the [vsyscall] entry.</summary>
    public void ReadMapsDataInto(IContext ctx, MapsCallbackFunc fn)
    {
        var sink = new CallbackSink(fn);
        ReadMapsDataInto(ctx, ref sink);
    }

    /// <summary>Writes the /proc/[pid]/maps text of mm to buf without allocating.</summary>
    public void ReadMapsDataInto(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var sink = new BufferSink(buf);
        ReadMapsDataInto(ctx, ref sink);
    }

    /// <summary>Passes each mapping, then the [vsyscall] entry, to sink.</summary>
    public void ReadMapsDataInto<TSink>(IContext ctx, ref TSink sink)
        where TSink : IMapsSink, allows ref struct
    {
        _mappingMu.RLock();
        try
        {
            for (VmaIterator vseg = _vmas.FirstSegment(); vseg.Ok; vseg = vseg.NextSegment())
            {
                AppendVMAMapsEntryLocked(ctx, vseg, ref sink);
            }
        }
        finally
        {
            _mappingMu.RUnlock();
        }

        // We always emulate vsyscall, so advertise it here. Everything about a
        // vsyscall region is static, so just hard code the maps entry since
        // we don't have a real vma backing it. The vsyscall region is at the
        // end of the virtual address space so nothing should be mapped after
        // it (if something is really mapped in the tiny ~10 MiB segment
        // afterwards, we'll get the sorting on the maps file wrong at worst;
        // but that's not possible because the current mmap code won't use
        // those addresses).
        sink.Entry(0xffffffffff600000UL, 0xffffffffff601000UL, AccessType.ReadExecute, "p", 0, 0, 0, 0, "[vsyscall]");
    }

    /// <summary>Returns the /proc/[pid]/maps text of mm.</summary>
    public string MapsText(IContext ctx)
    {
        var buf = new ArrayBufferWriter<byte>();
        ReadMapsDataInto(ctx, buf);
        return Encoding.UTF8.GetString(buf.WrittenSpan);
    }

    private void AppendVMAMapsEntryLocked(IContext ctx, VmaIterator vseg, StringBuilder sb)
    {
        var sink = new BuilderSink(sb);
        AppendVMAMapsEntryLocked(ctx, vseg, ref sink);
    }

    private void AppendVMAMapsEntryLocked<TSink>(IContext ctx, VmaIterator vseg, ref TSink sink)
        where TSink : IMapsSink, allows ref struct
    {
        ref Vma vma = ref vseg.ValueRef;
        string priv = vma.Private ? "p" : "s";

        ulong dev = 0, ino = 0;
        if (vma.Id is not null)
        {
            dev = vma.Id.DeviceID();
            ino = vma.Id.InodeID();
        }
        uint devMajor = (uint)(dev >> DevMinorBits);
        uint devMinor = (uint)(dev & ((1UL << DevMinorBits) - 1));

        // Figure out our filename or hint.
        string path = "";
        if (vma.Name.Length != 0)
        {
            path = vma.Name;
        }
        else if (vma.Id is not null)
        {
            // FIXME(jamieliu): We are holding mm.mappingMu here, which is
            // consistent with Linux's holding mmap_sem in
            // fs/proc/task_mmu.c:show_map_vma() => fs/seq_file.c:seq_file_path().
            // However, it's not clear that fs.File.MappedName() is actually
            // consistent with this lock order.
            path = vma.Id.MappedName(ctx);
        }
        sink.Entry(vseg.Start, vseg.End, vma.RealPerms, priv, vma.Off, devMajor, devMinor, ino, path);
    }

    /// <summary>Writes the /proc/[pid]/smaps text of mm to buf.</summary>
    public void ReadSmapsDataInto(IContext ctx, ArrayBufferWriter<byte> buf) => WriteUtf8(buf, SmapsText(ctx));

    /// <summary>Returns the /proc/[pid]/smaps text of mm.</summary>
    public string SmapsText(IContext ctx)
    {
        var sb = new StringBuilder();
        _mappingMu.RLock();
        try
        {
            for (VmaIterator vseg = _vmas.FirstSegment(); vseg.Ok; vseg = vseg.NextSegment())
            {
                VmaSmapsEntryIntoLocked(ctx, vseg, sb);
            }
        }
        finally
        {
            _mappingMu.RUnlock();
        }

        // We always emulate vsyscall, so advertise it here. See
        // ReadMapsDataInto for additional commentary.
        sb.Append(s_vsyscallSmapsEntry);
        return sb.ToString();
    }

    private void VmaSmapsEntryIntoLocked(IContext ctx, VmaIterator vseg, StringBuilder b)
    {
        AppendVMAMapsEntryLocked(ctx, vseg, b);
        ref Vma vma = ref vseg.ValueRef;

        // We take mm.activeMu here in each call to vmaSmapsEntryLocked,
        // instead of requiring it to be locked as a precondition, to reduce
        // the latency impact of reading /proc/[pid]/smaps on concurrent
        // performance-sensitive operations requiring activeMu for writing like
        // faults.
        _activeMu.RLock();
        ulong rss = 0;
        ulong anon = 0;
        AddrRange vsegAR = vseg.AddrRange();
        for (PmaIterator pseg = _pmas.LowerBoundSegment(vsegAR.Start.Value); pseg.Ok && pseg.Start < vsegAR.End.Value; pseg = pseg.NextSegment())
        {
            AddrRange psegAR = pseg.AddrRange().Intersect(vsegAR);
            ulong size = psegAR.Length();
            rss += size;
            if (pseg.ValueRef.Private)
            {
                anon += size;
            }
        }
        _activeMu.RUnlock();

        b.Append("Size:           ").Append(Kb8(vsegAR.Length() / 1024)).Append(" kB\n");
        b.Append("Rss:            ").Append(Kb8(rss / 1024)).Append(" kB\n");
        // Currently we report PSS = RSS, i.e. we pretend each page mapped by
        // a pma is only mapped by that pma. This avoids having to query
        // memmap.Mappables for reference count information on each page. As
        // a corollary, all pages are accounted as "private" whether or not
        // the vma is private; compare Linux's fs/proc/task_mmu.c:smaps_account().
        b.Append("Pss:            ").Append(Kb8(rss / 1024)).Append(" kB\n");
        b.Append("Shared_Clean:   ").Append(Kb8(0)).Append(" kB\n");
        b.Append("Shared_Dirty:   ").Append(Kb8(0)).Append(" kB\n");
        // Pretend that all pages are dirty if the vma is writable, and clean
        // otherwise.
        ulong clean = vma.EffectivePerms.Write ? 0 : rss;
        b.Append("Private_Clean:  ").Append(Kb8(clean / 1024)).Append(" kB\n");
        b.Append("Private_Dirty:  ").Append(Kb8((rss - clean) / 1024)).Append(" kB\n");
        // Pretend that all pages are "referenced" (recently touched).
        b.Append("Referenced:     ").Append(Kb8(rss / 1024)).Append(" kB\n");
        b.Append("Anonymous:      ").Append(Kb8(anon / 1024)).Append(" kB\n");
        // Hugepages (hugetlb and THP) are not implemented.
        b.Append("AnonHugePages:  ").Append(Kb8(0)).Append(" kB\n");
        b.Append("Shared_Hugetlb: ").Append(Kb8(0)).Append(" kB\n");
        b.Append("Private_Hugetlb: ").Append(0.ToString(CultureInfo.InvariantCulture).PadLeft(7)).Append(" kB\n");
        // Swap is not implemented.
        b.Append("Swap:           ").Append(Kb8(0)).Append(" kB\n");
        b.Append("SwapPss:        ").Append(Kb8(0)).Append(" kB\n");
        b.Append("KernelPageSize: ").Append(Kb8(HostArch.PageSize / 1024)).Append(" kB\n");
        b.Append("MMUPageSize:    ").Append(Kb8(HostArch.PageSize / 1024)).Append(" kB\n");
        ulong locked = vma.MLockMode == MLockMode.MLockNone ? 0 : rss;
        b.Append("Locked:         ").Append(Kb8(locked / 1024)).Append(" kB\n");

        b.Append("VmFlags: ");
        if (vma.RealPerms.Read)
        {
            b.Append("rd ");
        }
        if (vma.RealPerms.Write)
        {
            b.Append("wr ");
        }
        if (vma.RealPerms.Execute)
        {
            b.Append("ex ");
        }
        if (vma.CanWriteMappableLocked())
        {
            // VM_SHARED
            b.Append("sh ");
        }
        if (vma.MaxPerms.Read)
        {
            b.Append("mr ");
        }
        if (vma.MaxPerms.Write)
        {
            b.Append("mw ");
        }
        if (vma.MaxPerms.Execute)
        {
            b.Append("me ");
        }
        if (!vma.Private)
        {
            // VM_MAYSHARE
            b.Append("ms ");
        }
        if (vma.GrowsDown)
        {
            b.Append("gd ");
        }
        if (vma.MLockMode != MLockMode.MLockNone)
        {
            // VM_LOCKED
            b.Append("lo ");
        }
        if (vma.MLockMode == MLockMode.MLockLazy)
        {
            // VM_LOCKONFAULT has no explicit encoding in
            // fs/proc/task_mmu.c:show_smap_vma_flags().
            b.Append("?? ");
        }
        if (vma.Private && vma.EffectivePerms.Write)
        {
            // VM_ACCOUNT
            b.Append("ac ");
        }
        if (vma.DontDump)
        {
            // VM_DONTDUMP
            b.Append("dd ");
        }
        b.Append('\n');
    }
}
