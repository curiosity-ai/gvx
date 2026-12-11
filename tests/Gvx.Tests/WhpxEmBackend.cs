// The scripted whpx backend and the engine scenarios of
// oracle/whpxshadow/engine.go. Both sides print the same log, which
// WhpxGoldenTests compares.

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Platform.Whpx;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using FpuState = Gvx.Sentry.Arch.Fpu.Amd64.State;
using W = Gvx.Sentry.Platform.Whpx.Whpx;
using static Gvx.Tests.WhpxGoldenTests;
using PlatformContext = Gvx.Sentry.Platform.IContext;

namespace Gvx.Tests;

internal sealed class WhpxEmBackend : IBackend
{
    private sealed record Mem(string Name, nint Base, ulong Size, HostBuffer Keep);

    internal sealed class VP
    {
        public Dictionary<uint, (ulong Lo, ulong Hi)> Regs = [];
        public byte[] Xsave = [];
        public ulong TscOff;
    }

    internal readonly record struct Act(string Kind, ulong A = 0, ulong B = 0, ulong C = 0);

    internal readonly StringBuilder Log = new();
    internal HostFeatures Feats;
    internal Exception? CreateErr;
    internal ulong DropXsave;
    internal uint PaBits;
    internal XsaveLayout Layout;
    internal ulong Xcomp = 0xe4 | (1 << 8) | (1 << 11) | (1 << 12);
    private readonly List<Mem> _mems = [];
    private int _nh, _nx;
    internal readonly Dictionary<uint, VP> VPs = [];
    internal List<Act> Script = [];
    internal ulong Counter = 0x100000;
    internal WhpxPlatform? Plat;
    internal readonly Dictionary<uint, bool> VpErr = [];
    internal readonly Dictionary<uint, ulong> TscOffs = [];
    internal bool SmallOnce;
    internal int Cancels;

    internal WhpxEmBackend(XsaveLayout layout)
    {
        Layout = layout;
        Feats = new HostFeatures(true, false, 0, 0, 48,
            W.XsaveFeatXsave | W.XsaveFeatXsaveopt | W.XsaveFeatAvx | W.XsaveFeatAvx2 | W.XsaveFeatFma |
            W.XsaveFeatAvx512 | W.XsaveFeatAvx512DQ | W.XsaveFeatXsaveComp | W.XsaveFeatXsaveSupervisor | W.XsaveFeatAmxTile, true);
    }

    internal void Pf(string s) => Log.Append(s).Append('\n');

    internal nint Alloc(string prefix, ulong size, ulong align)
    {
        HostBuffer buf = HostBuffer.Allocate(size, align);
        buf.Span(0, (int)size).Clear();
        int n = prefix == "x" ? _nx++ : _nh++;
        _mems.Add(new Mem(prefix + n.ToString(System.Globalization.CultureInfo.InvariantCulture), buf.Address, size, buf));
        return buf.Address;
    }

    internal string Host(nint addr)
    {
        foreach (Mem m in _mems)
        {
            if (addr >= m.Base && (ulong)(addr - m.Base) < m.Size)
            {
                return $"{m.Name}+{X((ulong)(addr - m.Base))}";
            }
        }
        return $"?{X((ulong)addr)}";
    }

    internal void Dispose()
    {
        foreach (Mem m in _mems)
        {
            m.Keep.Dispose();
        }
    }

    public Exception? Features(out HostFeatures f)
    {
        Pf("be features");
        f = Feats;
        return null;
    }

    public Exception? CreatePartition(PartitionConfig cfg, out PartitionInfo info)
    {
        Pf($"be createPartition vp={cfg.VpCount} pa={cfg.PhysicalAddressBits} xs={X(cfg.XsaveFeatures)} clr={X(cfg.ClearProcFeatures)}");
        info = default;
        if (CreateErr is not null)
        {
            return CreateErr;
        }
        info = new PartitionInfo(cfg.VpCount, PaBits != 0 ? PaBits : cfg.PhysicalAddressBits, cfg.XsaveFeatures & ~DropXsave);
        return null;
    }

    public Exception? ClosePartition()
    {
        Pf("be closePartition");
        return null;
    }

    public Exception? AllocHost(ulong size, out nint mem)
    {
        mem = Alloc("h", size, W.PtSlabSize);
        Pf($"be allocHost {X(size)} -> {Host(mem)}");
        return null;
    }

    public Exception? FreeHost(nint mem, ulong size)
    {
        Pf($"be freeHost {Host(mem)} {X(size)}");
        return null;
    }

    public Exception? MapGPA(nint host, ulong gpa, ulong size, uint flags)
    {
        Pf($"be mapGPA {Host(host)} {X(gpa)} {X(size)} {flags}");
        return null;
    }

    public Exception? UnmapGPA(ulong gpa, ulong size)
    {
        Pf($"be unmapGPA {X(gpa)} {X(size)}");
        return null;
    }

    public Exception? CreateVP(uint index)
    {
        Pf($"be createVP {index}");
        if (VpErr.TryGetValue(index, out bool e) && e)
        {
            VpErr[index] = false;
            return new Exception($"fake: create virtual processor {index} refused");
        }
        uint[] offs = new uint[W.XsaveComponents];
        if (Layout.CompactedOffsets(Xcomp, offs, out int end) is { } err)
        {
            return err;
        }
        VP vp = new() { Xsave = new byte[end], TscOff = TscOffs.TryGetValue(index, out ulong o) ? o : 0x7000000 };
        BinaryPrimitives.WriteUInt32LittleEndian(vp.Xsave.AsSpan(W.FxOffMXCSR), 0x1F80);
        BinaryPrimitives.WriteUInt32LittleEndian(vp.Xsave.AsSpan(W.FxOffMXCSRMask), 0xFFFF);
        BinaryPrimitives.WriteUInt64LittleEndian(vp.Xsave.AsSpan(W.XsaveOffXcompBV), Xcomp | W.XcompBVCompacted);
        VPs[index] = vp;
        return null;
    }

    public Exception? DeleteVP(uint index)
    {
        Pf($"be deleteVP {index}");
        VPs.Remove(index);
        return null;
    }

    private static void PutExit(Span<byte> exit, uint reason, ushort cpl, ulong rip)
    {
        exit.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(exit[W.X64ExitOffReason..], reason);
        BinaryPrimitives.WriteUInt16LittleEndian(exit[W.X64ExitOffExecState..], cpl);
        BinaryPrimitives.WriteUInt64LittleEndian(exit[W.X64ExitOffRip..], rip);
    }

    private ulong Reg(VP vp, uint name) => vp.Regs.TryGetValue(name, out (ulong Lo, ulong Hi) v) ? v.Lo : 0;

    public Exception? Run(uint index, Span<byte> exit)
    {
        VP vp = VPs[index];
        CommPage? cp = null;
        if (Plat is not null)
        {
            cp = Plat.Kernel!.CommPageOf((int)index);
            ref CommPageData c = ref cp.D;
            StringBuilder rs = new();
            for (int i = 0; i < 16; i++)
            {
                if (i > 0)
                {
                    rs.Append(',');
                }
                rs.Append(c.Regs[i].ToString("x", System.Globalization.CultureInfo.InvariantCulture));
            }
            Pf($"be run {index} flags={X(cp.Flags)} reason={cp.ExitReason} root={X(c.Root)} pc={X(c.PC)} sp={X(c.SP)} ps={X(c.Pstate)} cs={X(c.CS)} ss={X(c.SS)} tls={X(c.TLS)} gs={X(c.GSBase)} regs={rs} rip={X(Reg(vp, W.X64RegRip))}");
        }
        else
        {
            Pf($"be run {index} rip={X(Reg(vp, W.X64RegRip))}");
        }
        if (Script.Count == 0)
        {
            return new Exception("fake: no script for run");
        }
        Act act = Script[0];
        Script.RemoveAt(0);
        Pf($"be act {act.Kind} {X(act.A)} {X(act.B)} {X(act.C)}");
        ulong rip = Reg(vp, W.X64RegRip);
        ulong code = 0;
        X64Stubs? s = null;
        if (Plat is not null)
        {
            code = Plat.Kernel!.Layout.Code();
            s = Plat.Kernel.X64;
        }
        switch (act.Kind)
        {
            case "hltadv":
                PutExit(exit, W.X64ExitHalt, 0, rip + 1);
                vp.Regs[W.X64RegRip] = (rip + 1, 0);
                break;
            case "hltat":
                PutExit(exit, W.X64ExitHalt, 0, rip);
                vp.Regs[W.X64RegRip] = (rip + 1, 0);
                break;
            case "syscall" or "cancelspill":
            {
                ref CommPageData c = ref cp!.D;
                c.Regs[0] = act.A;
                c.Regs[1] = c.PC + act.B;
                c.Regs[11] = c.Pstate;
                if (act.C != 0)
                {
                    c.Regs[7] = act.C;
                }
                if (Plat!.Fsgsbase)
                {
                    c.TLS = 0x7f0000001000;
                    c.GSBase = 0;
                }
                cp.ExitReason = (uint)ExitReason.ExitSyscall;
                ulong at = code + (ulong)s!.HltSyscall;
                if (act.Kind == "syscall")
                {
                    PutExit(exit, W.X64ExitHalt, 0, Plat.HaltExitAtInsn ? at : at + 1);
                }
                else
                {
                    PutExit(exit, W.X64ExitCanceled, 0, at);
                }
                vp.Regs[W.X64RegRip] = (at + 1, 0);
                break;
            }
            case "exception":
            {
                ref CommPageData c = ref cp!.D;
                c.Vector = act.A;
                c.ESR = act.B;
                c.FaultAddr = act.C;
                cp.ExitReason = (uint)ExitReason.ExitException;
                ulong at = code + (ulong)s!.HltException;
                PutExit(exit, W.X64ExitHalt, 0, at + 1);
                vp.Regs[W.X64RegRip] = (at + 1, 0);
                break;
            }
            case "kfault":
                cp!.D.Vector = act.A;
                cp.ExitReason = (uint)ExitReason.ExitKernelFault;
                PutExit(exit, W.X64ExitHalt, 0, code + (ulong)s!.HltKernel + 1);
                break;
            case "canceluser":
            {
                ref CommPageData c = ref cp!.D;
                uint[] names = [W.X64RegRax, W.X64RegRcx, W.X64RegRdx, W.X64RegRbx];
                for (int i = 0; i < names.Length; i++)
                {
                    vp.Regs[names[i]] = (c.Regs[i] + act.A, 0);
                }
                vp.Regs[W.X64RegRsp] = (c.SP, 0);
                vp.Regs[W.X64RegRip] = (c.PC + act.B, 0);
                vp.Regs[W.X64RegRflags] = (c.Pstate, 0);
                PutExit(exit, W.X64ExitCanceled, 3, c.PC + act.B);
                break;
            }
            case "cancelk":
                PutExit(exit, W.X64ExitCanceled, 0, code + act.A);
                break;
            case "memfault":
            {
                ref CommPageData c = ref cp!.D;
                uint[] names = [W.X64RegRax, W.X64RegRcx, W.X64RegRdx, W.X64RegRbx];
                for (int i = 0; i < names.Length; i++)
                {
                    vp.Regs[names[i]] = (c.Regs[i], 0);
                }
                vp.Regs[W.X64RegRsp] = (c.SP, 0);
                vp.Regs[W.X64RegRip] = (c.PC, 0);
                vp.Regs[W.X64RegRflags] = (c.Pstate, 0);
                PutExit(exit, W.X64ExitMemoryAccess, (ushort)(act.C >> 8), c.PC);
                BinaryPrimitives.WriteUInt32LittleEndian(exit[W.X64ExitOffMemInfo..], (uint)(act.C & 0xff));
                BinaryPrimitives.WriteUInt64LittleEndian(exit[W.X64ExitOffMemGpa..], act.A);
                BinaryPrimitives.WriteUInt64LittleEndian(exit[W.X64ExitOffMemGva..], act.B);
                break;
            }
            case "fatal":
                PutExit(exit, W.X64ExitUnrecoverable, 0, 0x1234);
                break;
            case "a64exc":
            {
                // The arm64 stub spilled an EL0 exception and loaded from the
                // unbacked notification page.
                ref CommPageData c = ref cp!.D;
                c.Vector = act.A;
                c.ESR = act.B;
                c.FaultAddr = act.C;
                cp.ExitReason = (uint)ExitReason.ExitException;
                exit.Clear();
                BinaryPrimitives.WriteUInt32LittleEndian(exit, W.A64ExitUnmappedGpa);
                BinaryPrimitives.WriteUInt64LittleEndian(exit[W.A64ExitOffHdrPc..], code + (ulong)Plat!.Kernel!.A64!.Exit);
                BinaryPrimitives.WriteUInt64LittleEndian(exit[W.A64ExitOffHdrCpsr..], W.A64PstateKernel);
                break;
            }
            case "runerr":
                return new Exception("fake: run failed");
            default:
                throw new InvalidOperationException("unknown action " + act.Kind);
        }
        return null;
    }

    public Exception? Cancel(uint index)
    {
        Pf($"be cancel {index}");
        Cancels++;
        return null;
    }

    public void FlushProcessWriteBuffers() => Pf("be flush");

    private (ulong Lo, ulong Hi) RegValue(uint index, uint name)
    {
        VP vp = VPs[index];
        return name switch
        {
            W.X64RegTsc or W.A64RegCntvct => (Counter + vp.TscOff, 0),
            W.X64RegTscVirtualOffset => (vp.TscOff, 0),
            _ => vp.Regs.TryGetValue(name, out (ulong, ulong) v) ? v : (0, 0),
        };
    }

    public Exception? GetRegs(uint index, RegBatch b)
    {
        ReadOnlySpan<uint> names = b.ViewNames;
        Span<byte> vals = b.ViewValues;
        List<string> ns = [];
        for (int i = 0; i < names.Length; i++)
        {
            (ulong lo, ulong hi) = RegValue(index, names[i]);
            BinaryPrimitives.WriteUInt64LittleEndian(vals[(i * W.RegValueSize)..], lo);
            BinaryPrimitives.WriteUInt64LittleEndian(vals[(i * W.RegValueSize + 8)..], hi);
            ns.Add(X(names[i]));
        }
        Pf($"be getRegs {index} {string.Join(',', ns)}");
        return null;
    }

    public Exception? SetRegs(uint index, RegBatch b)
    {
        ReadOnlySpan<uint> names = b.ViewNames;
        Span<byte> vals = b.ViewValues;
        VP vp = VPs[index];
        List<string> ns = [];
        for (int i = 0; i < names.Length; i++)
        {
            ulong lo = BinaryPrimitives.ReadUInt64LittleEndian(vals[(i * W.RegValueSize)..]);
            ulong hi = BinaryPrimitives.ReadUInt64LittleEndian(vals[(i * W.RegValueSize + 8)..]);
            vp.Regs[names[i]] = (lo, hi);
            ns.Add(hi != 0 ? $"{X(names[i])}={X(lo)}:{X(hi)}" : $"{X(names[i])}={X(lo)}");
        }
        Pf($"be setRegs {index} {string.Join(',', ns)}");
        return null;
    }

    public Exception? GetXsave(uint index, Span<byte> buf, out int n)
    {
        VP vp = VPs[index];
        Pf($"be getXsave {index} {buf.Length}");
        if (SmallOnce || buf.Length < vp.Xsave.Length)
        {
            SmallOnce = false;
            n = vp.Xsave.Length;
            return new WrappedError($"{W.ErrXsaveBufferSmall.Message}: {n} bytes needed", W.ErrXsaveBufferSmall);
        }
        vp.Xsave.CopyTo(buf);
        n = vp.Xsave.Length;
        return null;
    }

    public Exception? SetXsave(uint index, ReadOnlySpan<byte> buf)
    {
        Pf($"be setXsave {index} {buf.Length} {Sha(buf)[..16]}");
        VPs[index].Xsave = buf.ToArray();
        return null;
    }
}

/// <summary>A transient file that names its host blocks (emFile).</summary>
internal sealed class WhpxEmFile(nint mem, ulong split) : IFile, IHostBlockFile
{
    public Exception? HostBlocks(FileRange fr, AccessType at, out HostBlock[] blocks)
    {
        ulong len = fr.End - fr.Start;
        nint s = mem + (nint)fr.Start;
        if (split == 0 || split >= len)
        {
            blocks = [new HostBlock((ulong)s, len, len)];
            return null;
        }
        blocks = [new HostBlock((ulong)s, split, split), new HostBlock((ulong)(s + (nint)split), len - split, len - split)];
        return null;
    }

    public void IncRef(FileRange fr, uint memCgID) => throw new NotSupportedException();

    public void DecRef(FileRange fr) => throw new NotSupportedException();

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => throw new NotSupportedException();

    public MemoryType MemoryType() => throw new NotSupportedException();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotSupportedException();

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotSupportedException();

    public Errno DataFD(FileRange fr, out long fd) => throw new NotSupportedException();

    public long FD() => throw new NotSupportedException();
}

/// <summary>A memory file whose whole host range stays mapped (emChunked).</summary>
internal sealed class WhpxEmChunked(nint mem, ulong size) : IChunkedFile
{
    public ulong TotalSize() => size;

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        bs = BlockSeq.Of(Block.FromSafePointer(mem + (nint)fr.Start, (int)(fr.End - fr.Start)));
        return Errno.NOERRNO;
    }

    public void IncRef(FileRange fr, uint memCgID) => throw new NotSupportedException();

    public void DecRef(FileRange fr) => throw new NotSupportedException();

    public MemoryType MemoryType() => throw new NotSupportedException();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotSupportedException();

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotSupportedException();

    public Errno DataFD(FileRange fr, out long fd) => throw new NotSupportedException();

    public long FD() => throw new NotSupportedException();
}

/// <summary>A memory manager that only names its address space (emMM).</summary>
internal sealed class WhpxEmMM(IAddressSpace? @as) : IMemoryManager
{
    public IAddressSpace? AddressSpace() => @as;

    public Errno CopyOut(Gvx.IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n) => throw new NotSupportedException();

    public Errno CopyIn(Gvx.IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n) => throw new NotSupportedException();

    public Errno ZeroOut(Gvx.IContext ctx, Addr addr, long toZero, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno CopyOutFrom(Gvx.IContext ctx, AddrRangeSeq ars, IReader src, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno CopyInTo(Gvx.IContext ctx, AddrRangeSeq ars, IWriter dst, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno SwapUint32(Gvx.IContext ctx, Addr addr, uint value, IOOpts opts, out uint old) => throw new NotSupportedException();

    public Errno CompareAndSwapUint32(Gvx.IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) => throw new NotSupportedException();

    public Errno LoadUint32(Gvx.IContext ctx, Addr addr, IOOpts opts, out uint value) => throw new NotSupportedException();

    public Errno MMap(Gvx.IContext ctx, MMapOpts opts, out Addr addr) => throw new NotSupportedException();

    public Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset) => throw new NotSupportedException();

    public Errno WithPinnedMappings(Gvx.IContext ctx, Addr addr, long length, Func<BlockSeq, Errno> f) => throw new NotSupportedException();
}

/// <summary>The engine scenarios of oracle/whpxshadow/engine.go.</summary>
internal static class WhpxEmScenarios
{
    internal static XsaveLayout IntelLayout()
    {
        XsaveLayout l = new();
        l[2] = new(256, 576, false, false);
        l[3] = new(64, 960, false, false);
        l[4] = new(64, 1024, false, false);
        l[5] = new(64, 1088, false, false);
        l[6] = new(512, 1152, false, false);
        l[7] = new(1024, 1664, false, false);
        l[8] = new(8, 0, false, true);
        l[9] = new(8, 2688, false, false);
        l[11] = new(16, 0, false, true);
        l[12] = new(24, 0, false, true);
        l[14] = new(8, 0, true, true);
        return l;
    }

    private static WhpxOptions Opts(WhpxEmBackend b, int procs, bool hostFSGS) => new()
    {
        Processors = procs,
        XsaveLayout = b.Layout,
        FpLimit = 2696,
        HostCounter = () =>
        {
            ulong v = b.Counter;
            b.Counter += 2;
            return v;
        },
        CounterCalibWait = () =>
        {
            Thread.Sleep(6);
            b.Counter += 1000;
        },
        Arm64 = false,
        CpuPABits = 46,
        HostFSGSBase = hostFSGS,
    };

    private static Amd64Context NewAC(int n, byte fa, byte fb)
    {
        Amd64Context ac = Amd64Context.New(ArchKind.AMD64);
        byte[] img = new byte[n];
        Fill(img, fa, fb);
        if (n >= W.XsaveHeaderEnd)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(img.AsSpan(W.XsaveOffXstateBV), 0xe7);
            img.AsSpan(W.XsaveOffXcompBV, W.XsaveHeaderEnd - W.XsaveOffXcompBV).Clear();
        }
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(W.FxOffMXCSR), 0x1f80);
        ac.FloatingPointData() = new FpuState(img);
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ac.Regs;
        r.Rip = 0x400000;
        r.Rsp = 0x7ffff000;
        r.Rax = 1;
        r.Rdi = 2;
        r.R11 = 0x246;
        r.Rcx = r.Rip;
        r.Eflags = 0x246;
        return ac;
    }

    private static string FpSha(Amd64Context ac) => Sha(ac.FloatingPointData().Bytes)[..16];

    private static void Switch(WhpxEmBackend b, string label, PlatformContext c, IMemoryManager mm, Amd64Context ac)
    {
        b.Pf($"switch {label}");
        Exception? err = c.Switch(null!, mm, ac, 0, out SignalInfo? sig, out AccessType at);
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ac.Regs;
        string s = sig is { } si ? $"{si.Signo}/{si.Code}/{X(si.Addr())}" : "-";
        b.Pf($"result {Q(err)} {s} {Acc(at)} rip={X(r.Rip)} rax={X(r.Rax)} rcx={X(r.Rcx)} rdi={X(r.Rdi)} r11={X(r.R11)} rsp={X(r.Rsp)} fl={X(r.Eflags)} orig={X(r.Orig_rax)} cs={X(r.Cs)} ss={X(r.Ss)} fs={X(r.Fs_base)} gs={X(r.Gs_base)} fp={FpSha(ac)}");
    }

    private static void Summary(WhpxEmBackend b, WhpxPlatform p)
    {
        (long off, ulong gen, bool ok) = p.GuestCounterState();
        b.Pf($"platform vps={p.VpCount} gpaBits={p.GpaBits} gpaEnd={X(p.GpaEnd)} fsgs={B(p.Fsgsbase)} auto={B(p.HaltAutoResume)} atInsn={B(p.HaltExitAtInsn)} xcr0={X(p.Vec.Xcr0)} xs={X(p.Vec.XsaveFeatures)} clr={X(p.Vec.ClearProcFeatures)} fp={p.FpSize} root={X(p.Kernel!.PT!.Root())} vdso={B(p.SupportsHostVDSO())} off={X((ulong)off)} gen={gen} ok={B(ok)} reason={GoText.Quote(p.CounterCalibReason())} cc={p.ConcurrencyCount()}");
    }

    /// <summary>Runs a scenario until the halt probe's cancel timer did not fire, as the Go driver does.</summary>
    internal static string Run(string name)
    {
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        // The oracle runs in a fresh process; another test may have widened the
        // global page table layout on an LA57 host.
        Gvx.Ring0.Pagetables.Amd64.Pagetables.ResetLayout();
        for (int attempt = 0; ; attempt++)
        {
            WhpxEmBackend b = name switch
            {
                "main" => MainScenario(),
                "share" => Share(),
                _ => Variant(name),
            };
            b.Dispose();
            if (b.Cancels == 0 || attempt == 4)
            {
                return SortUnmaps(b.Log.ToString());
            }
        }
    }

    // Sorts each run of consecutive "be unmapGPA" lines, as the oracle's
    // emSortUnmaps does: Go's RegionMap.Close walks a map.
    internal static string SortUnmaps(string s)
    {
        string[] lines = s.Split('\n');
        for (int i = 0; i < lines.Length;)
        {
            int j = i;
            while (j < lines.Length && lines[j].StartsWith("be unmapGPA ", StringComparison.Ordinal))
            {
                j++;
            }
            if (j > i)
            {
                Array.Sort(lines, i, j - i, StringComparer.Ordinal);
                i = j;
            }
            else
            {
                i++;
            }
        }
        return string.Join('\n', lines);
    }

    private static WhpxEmBackend MainScenario()
    {
        WhpxEmBackend b = new(IntelLayout());
        b.Script = [new("hltadv"), new("hltadv")];
        Exception? err = WhpxPlatform.NewPlatform(b, Opts(b, 2, true), out WhpxPlatform? pl);
        b.Pf($"newPlatform {Q(err)}");
        if (err is not null)
        {
            return b;
        }
        b.Plat = pl;
        Summary(b, pl!);
        Exception? aerr = pl!.NewAddressSpace(default, out IAddressSpace? asi);
        b.Pf($"newAddressSpace {Q(aerr)}");
        var @as = (WhpxAddressSpace)asi!;
        b.Pf($"as id={@as.ID} root={X(@as.RootValue())}");
        nint tmem = b.Alloc("x", 0x10000, 0x1000);
        nint cmem = b.Alloc("x", 0x400000, 0x200000);
        WhpxEmFile tf = new(tmem, 0x3000);
        WhpxEmChunked cf = new(cmem, 0x400000);
        b.Pf($"mapfile {Q(@as.MapFile(new Addr(0x400000), tf, new FileRange(0, 0x8000), new AccessType(true, false, true), false))}");
        b.Pf($"mapfile {Q(@as.MapFile(new Addr(0x7fff0000), cf, new FileRange(0x200000, 0x210000), AccessType.ReadWrite, false))}");
        b.Pf($"mapfile {Q(@as.MapFile(new Addr(0x600000), cf, new FileRange(0, 0x200000), AccessType.ReadWrite, false))}");
        b.Pf($"mapfile {Q(@as.MapFile(new Addr(0x401000), tf, new FileRange(0x8000, 0x9000), AccessType.ReadOnly, false))}");
        b.Pf($"mapfile {Q(@as.MapFile(new Addr(0x401001), tf, new FileRange(0x8000, 0x9000), AccessType.ReadOnly, false))}");
        b.Pf($"mapfile {Q(@as.MapFile(new Addr(0x800000000000), tf, new FileRange(0, 0x1000), AccessType.ReadOnly, false))}");
        b.Pf($"as gen={@as.Gen}");
        WhpxEmMM mm = new(@as);
        PlatformContext c = pl.NewContext(null!);
        Amd64Context ac = NewAC(pl.FpSize, 3, 7);
        b.Script.AddRange([
            new("syscall", 39, 0x12),
            new("syscall", 1, 0x20, 0x99),
            new("exception", 14, 6, 0x7fff0008),
            new("exception", 3),
            new("exception", 6),
            new("cancelk", 0x5),
            new("syscall", 60, 2),
            new("canceluser", 0x10, 4),
            new("memfault", 0x123000, 0x401000, 0x30d),
            new("cancelspill", 7, 2),
        ]);
        Switch(b, "fast", c, mm, ac);
        Switch(b, "auto", c, mm, ac);
        ac.Regs.Rcx = 0;
        Switch(b, "iret-pf", c, mm, ac);
        Switch(b, "brk", c, mm, ac);
        c.FullStateChanged();
        ac.Regs.Fs_base = 0x7f00000a0000;
        Switch(b, "ud-full", c, mm, ac);
        Switch(b, "entry-cancel", c, mm, ac);
        Switch(b, "user-cancel", c, mm, ac);
        Switch(b, "memfault", c, mm, ac);
        ac.Regs.Gs_base = 0x7f00000b0000;
        Switch(b, "spill-cancel", c, mm, ac);
        b.Pf($"pull {Q(c.PullFullState(@as, ac))}");
        b.Pf($"fp {FpSha(ac)}");
        ac.Regs.Rip = 0x800000000000;
        Switch(b, "badrip", c, mm, ac);
        ac.Regs.Rip = 0x400000;
        ac.Regs.Cs = 0x10;
        Switch(b, "badcs", c, mm, ac);
        ac.Regs.Cs = 0x33;
        c.Interrupt();
        Switch(b, "interrupted", c, mm, ac);
        b.Script.Add(new("kfault", 13));
        Switch(b, "kfault", c, mm, ac);
        b.Script.Add(new("fatal"));
        Switch(b, "fatal", c, mm, ac);
        b.Script.Add(new("runerr"));
        Switch(b, "runerr", c, mm, ac);
        b.Script.Add(new("syscall", 0, 2));
        Switch(b, "after-err", c, mm, ac);
        b.VPs[1].TscOff += 500000;
        pl.CheckCounterDrift();
        (long off, ulong gen, bool ok) = pl.GuestCounterState();
        b.Pf($"drift off={X((ulong)off)} gen={gen} ok={B(ok)}");
        b.Pf($"barrier {Q(pl.GlobalMemoryBarrier())}");
        @as.Unmap(new Addr(0x400000), 0x2000);
        b.Pf($"as gen={@as.Gen}");
        @as.Unmap(new Addr(0x600000), 0x1000);
        @as.Unmap(new Addr(0x7fff0000), 0x10000);
        c.Release();
        @as.Release();
        Switch(b, "released", c, mm, ac);
        b.Pf($"close {Q(pl.Close())}");
        b.Pf($"close {Q(pl.Close())}");
        return b;
    }

    private static WhpxEmBackend Share()
    {
        WhpxEmBackend b = new(IntelLayout());
        b.Script = [new("hltat"), new("hltat")];
        Exception? err = WhpxPlatform.NewPlatform(b, Opts(b, 1, false), out WhpxPlatform? pl);
        b.Pf($"newPlatform {Q(err)}");
        if (err is not null)
        {
            return b;
        }
        b.Plat = pl;
        Summary(b, pl!);
        pl!.NewAddressSpace(default, out IAddressSpace? asi);
        WhpxEmMM mm = new(asi);
        PlatformContext ca = pl.NewContext(null!);
        PlatformContext cb = pl.NewContext(null!);
        Amd64Context aa = NewAC(pl.FpSize, 11, 5);
        Amd64Context ab = NewAC(pl.FpSize, 200, 3);
        b.Script.AddRange([new("syscall", 1, 2), new("syscall", 2, 2), new("syscall", 3, 2), new("syscall", 4, 2)]);
        Switch(b, "a1", ca, mm, aa);
        Switch(b, "b1", cb, mm, ab);
        b.Pf($"pullA {Q(ca.PullFullState(asi!, aa))} {FpSha(aa)}");
        Switch(b, "a2", ca, mm, aa);
        Switch(b, "a3", ca, mm, aa);
        b.Pf($"pullB {Q(cb.PullFullState(asi!, ab))} {FpSha(ab)}");
        pl.NewAddressSpace(default, out IAddressSpace? as2);
        b.Script.Add(new("syscall", 5, 2));
        Switch(b, "b-as2", cb, new WhpxEmMM(as2), ab);
        asi!.Release();
        as2!.Release();
        b.Pf($"close {Q(pl.Close())}");
        return b;
    }

    private static WhpxEmBackend Variant(string name)
    {
        WhpxEmBackend b = new(IntelLayout());
        b.Script = [new("hltadv"), new("hltadv")];
        WhpxOptions o = Opts(b, 2, false);
        switch (name)
        {
            case "nohv":
                b.Feats.HypervisorPresent = false;
                break;
            case "noxsave":
                b.Feats.XsaveFeatures = 0;
                break;
            case "createfail":
                b.CreateErr = new Exception("fake: partition refused");
                break;
            case "dropavx":
                b.DropXsave = W.XsaveFeatAvx;
                break;
            case "vpfail":
                b.VpErr[0] = true;
                break;
            case "smallxsave":
                b.SmallOnce = true;
                break;
            case "skew":
                b.TscOffs[1] = 0x9000000;
                break;
            case "noavx":
                o.FpLimit = 576;
                break;
            case "pabits":
                b.PaBits = 37;
                b.Feats.PhysicalAddressBits = 0;
                break;
            case "nocalib":
                o.SkipCounterCalib = true;
                o.SkipHaltProbe = true;
                o.Processors = 3;
                break;
            case "hltstay":
                b.Script = [new("hltat"), new("hltadv")];
                break;
            default:
                throw new InvalidDataException("unknown scenario " + name);
        }
        Exception? err = WhpxPlatform.NewPlatform(b, o, out WhpxPlatform? pl);
        b.Pf($"newPlatform {Q(err)}");
        if (err is null)
        {
            b.Plat = pl;
            Summary(b, pl!);
            b.Pf($"close {Q(pl!.Close())}");
        }
        return b;
    }
}
