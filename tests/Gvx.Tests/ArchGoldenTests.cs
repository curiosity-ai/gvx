// Replays tests/golden/arch, produced by oracle/golden_arch.go and the arm64
// shadow build of oracle/golden_archarm.go.

using System.Buffers.Binary;
using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Limits;
using Gvx.Usermem;
using ArchKind = Gvx.Sentry.Arch.Arch;
using ArmCtx = Gvx.Sentry.Arch.Arm64.Context64;
using ArmFpu = Gvx.Sentry.Arch.Fpu.Arm64.State;
using ArmFs = Gvx.Cpuid.Arm64.FeatureSet;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using X86 = Gvx.Cpuid.Amd64.Cpuid;
using X86Ctx = Gvx.Sentry.Arch.Amd64.Context64;
using X86Fpu = Gvx.Sentry.Arch.Fpu.Amd64.State;
using X86Regs = Gvx.Abi.Amd64.PtraceRegs;

namespace Gvx.Tests;

/// <summary>Tests that swap process-wide state (Rand.Reader, the arm64 address space) run alone.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ArchGlobalsCollection
{
    public const string Name = "ArchGlobals";
}

/// <summary>Shared parsing and formatting for the arch golden tests.</summary>
internal static class ArchGolden
{
    internal static string Err(Errno e) => e switch
    {
        Errno.NOERRNO => "ok",
        GoErr.EOF => "EOF",
        GoErr.UnexpectedEOF => "UnexpectedEOF",
        _ => e.ToString(),
    };

    internal static string B(bool b) => b ? "true" : "false";

    internal static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    internal static byte[] Unhex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    internal static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    internal static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    internal static bool Bool(string s) => s == "true";

    internal static T Read<T>(string hex) where T : unmanaged => MemoryMarshal.Read<T>(Unhex(hex));

    internal static string HexOf<T>(T v) where T : unmanaged => Hex(Marshalling.Marshaller.AsBytes(ref v));

    /// <summary>The nonzero span of memory, as the oracle's memOut writes it.</summary>
    internal static string MemOut(byte[] mem)
    {
        int lo = Array.FindIndex(mem, b => b != 0);
        if (lo < 0)
        {
            return "0 -";
        }
        int hi = Array.FindLastIndex(mem, b => b != 0);
        return $"{lo} {Hex(mem.AsSpan(lo, hi - lo + 1))}";
    }

    /// <summary>Rebuilds memory from a MemOut string.</summary>
    internal static byte[] MemIn(string lo, string hex, int size)
    {
        var mem = new byte[size];
        Unhex(hex).CopyTo(mem, I(lo));
        return mem;
    }

    internal static AccessType Access(string r, string w, string x) => new(Bool(r), Bool(w), Bool(x));

    internal sealed class BufWriter : IWriter
    {
        public readonly MemoryStream Buf = new();

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Buf.Write(p);
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Same as the oracle's chunkReader.</summary>
    internal sealed class ChunkReader(byte[] b, int chunk) : IReader
    {
        private int _off;

        public Errno Read(Span<byte> p, out int n)
        {
            if (_off == b.Length)
            {
                n = 0;
                return GoErr.EOF;
            }
            n = Math.Min(Math.Min(p.Length, chunk), b.Length - _off);
            b.AsSpan(_off, n).CopyTo(p);
            _off += n;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Checks struct layouts the way AbiStructGoldenTests does.</summary>
    internal static void CheckStructs(string file)
    {
        Assembly asm = typeof(ArchKind).Assembly;
        int n = 0;
        foreach (string line in Golden.Lines("arch", file))
        {
            string[] f = line.Split(' ');
            Type t = asm.GetType(f[0]) ?? throw new InvalidOperationException($"missing {f[0]}");
            var buf = new byte[SizeOf(t)];
            Assert.Equal(I(f[1]), buf.Length);
            Fill(t, buf, 0);
            Assert.Equal(f[2], Hex(buf));
            n++;
        }
        Assert.True(n >= 3);
    }

    private static byte Pattern(int off) => (byte)(off * 31 + 7);

    private static void Fill(Type t, byte[] buf, int @base)
    {
        foreach (FieldInfo fi in t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
        {
            if (fi.Name.StartsWith("_pad", StringComparison.Ordinal) || !char.IsUpper(fi.Name[0]))
            {
                continue;
            }
            FillValue(fi.FieldType, buf, @base + fi.GetCustomAttribute<FieldOffsetAttribute>()!.Value);
        }
    }

    private static void FillValue(Type t, byte[] buf, int off)
    {
        if (t.GetCustomAttribute<InlineArrayAttribute>() is { } ia)
        {
            Type elem = t.GetFields(BindingFlags.Instance | BindingFlags.NonPublic)[0].FieldType;
            int es = SizeOf(elem);
            for (int j = 0; j < ia.Length; j++)
            {
                FillValue(elem, buf, off + j * es);
            }
            return;
        }
        if (t.IsExplicitLayout)
        {
            Fill(t, buf, off);
            return;
        }
        // Primitives and single-value wrappers such as SignalSet.
        int size = SizeOf(t);
        for (int k = 0; k < size; k++)
        {
            buf[off + k] = Pattern(off + k);
        }
    }

    private static int SizeOf(Type t) =>
        (int)typeof(Unsafe).GetMethod(nameof(Unsafe.SizeOf))!.MakeGenericMethod(t).Invoke(null, null)!;
}

public sealed class LimitsGoldenTests
{
    private static readonly Regex s_name = new("^name (\\d+) \"(.*)\" \"(.*)\"$");

    [Fact]
    public void LimitsMatchGo()
    {
        var s = new LimitSet();
        LimitSet? copy = null;
        int n = 0;
        foreach (string line in Golden.Lines("arch", "limits.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "name":
                    Match m = s_name.Match(line);
                    var lt = (LimitType)long.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                    Assert.Equal(m.Groups[2].Value, lt.Name());
                    Assert.Equal(m.Groups[3].Value, lt.Unit());
                    break;
                case "conv":
                    Assert.Equal(ArchGolden.U(f[2]), LimitsPkg.FromLinux(ArchGolden.U(f[1])));
                    Assert.Equal(ArchGolden.U(f[3]), LimitsPkg.ToLinux(ArchGolden.U(f[1])));
                    break;
                case "rname":
                    Assert.Equal((LimitType)long.Parse(f[2], CultureInfo.InvariantCulture), LimitsPkg.FromLinuxResourceName[f[1]]);
                    break;
                case "res":
                    Assert.Equal((LimitType)long.Parse(f[2], CultureInfo.InvariantCulture), LimitsPkg.FromLinuxResource[long.Parse(f[1], CultureInfo.InvariantCulture)]);
                    break;
                case "init":
                    Check(LimitsPkg.NewLinuxLimitSet(), f);
                    break;
                case "distro":
                    Check(LimitsPkg.NewLinuxDistroLimitSet(), f);
                    break;
                case "copy":
                    if (copy is null)
                    {
                        copy = s.GetCopy();
                        s.SetUnchecked(_lastType, new Limit(7, 3));
                    }
                    Check(copy, f);
                    if (f[1] == "16")
                    {
                        copy = null;
                    }
                    break;
                case "final":
                    Check(s, f);
                    break;
                case "set":
                {
                    var t = (LimitType)long.Parse(f[1], CultureInfo.InvariantCulture);
                    _lastType = t;
                    Errno err = s.Set(t, new Limit(ArchGolden.U(f[2]), ArchGolden.U(f[3])), ArchGolden.Bool(f[4]), out Limit old);
                    Assert.Equal(f[5], ArchGolden.Err(err));
                    Assert.Equal(new Limit(ArchGolden.U(f[6]), ArchGolden.U(f[7])), old);
                    break;
                }
                case "capped":
                    Assert.Equal(ArchGolden.U(f[3]), s.GetCapped((LimitType)long.Parse(f[1], CultureInfo.InvariantCulture), ArchGolden.U(f[2])));
                    break;
                default:
                    throw new InvalidOperationException(line);
            }
            n++;
        }
        Assert.True(n > 200);
    }

    private LimitType _lastType;

    private static void Check(LimitSet ls, string[] f)
    {
        Limit l = ls.Get((LimitType)long.Parse(f[1], CultureInfo.InvariantCulture));
        Assert.Equal(new Limit(ArchGolden.U(f[2]), ArchGolden.U(f[3])), l);
    }

    [Fact]
    public void ContextLookup()
    {
        Assert.Null(LimitsPkg.FromContext(Context.Background()));
        Assert.Throws<InvalidOperationException>(() => LimitsPkg.FromContextOrDie(Context.Background()));
        var ls = new LimitSet();
        IContext ctx = Context.WithValue(Context.Background(), LimitsPkg.CtxLimits, ls);
        Assert.Same(ls, LimitsPkg.FromContext(ctx));
        Assert.Same(ls, LimitsPkg.FromContextOrDie(ctx));
    }

    [Fact]
    public void GetDoesNotAllocate()
    {
        LimitSet ls = LimitsPkg.NewLinuxLimitSet();
        ulong sink = 0;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                sink += ls.Get(LimitType.Stack).Cur + ls.GetCapped(LimitType.NumberOfFiles, 100);
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0UL, sink);
    }
}

[Collection(ArchGlobalsCollection.Name)]
public sealed class ArchAmd64GoldenTests
{
    private readonly Dictionary<int, Static> _fs = [];

    public ArchAmd64GoldenTests()
    {
        X86.Initialize();
        Sentry.Arch.Fpu.Amd64.Fpu.InitHostState();
    }

    private FeatureSet Fs(string id) => (_fs.TryGetValue(ArchGolden.I(id), out Static? s) ? s : new Static()).ToFeatureSet();

    private static X86Fpu FpOf(string hex)
    {
        byte[] b = ArchGolden.Unhex(hex);
        var buf = new byte[16384];
        b.CopyTo(buf, 0);
        return new X86Fpu(buf, b.Length);
    }

    private static string FpOut(X86Fpu s)
    {
        var c = new X86Fpu(new byte[16384], s.Length);
        c.Reset();
        return c.Bytes.SequenceEqual(s.Bytes) ? "reset" : ArchGolden.Hex(s.Bytes);
    }

    private static X86Ctx NewCtx(string regsHex, X86Fpu fp)
    {
        X86Ctx c = X86Ctx.New(ArchKind.AMD64);
        c.Regs = ArchGolden.Read<X86Regs>(regsHex);
        c.FloatingPointData() = fp;
        return c;
    }

    private static readonly ulong[] s_bases = [0, 0x1234, 0xffffffff, 0x100000000, 0x7ffffffff000 - 1, 0x7ffffffff000, 1UL << 63];

    [Fact]
    public void StructLayoutsMatchGoMarshal() => ArchGolden.CheckStructs("structs_amd64.txt");

    [Fact]
    public void MatchesGo()
    {
        string[] lines = Golden.Lines("arch", "amd64.txt");
        byte[] stream = ArchGolden.Unhex(lines.Single(l => l.StartsWith("stream ", StringComparison.Ordinal))[7..]);
        Stream saved = Rand.Reader;
        Rand.Reader = new MemoryStream(stream);
        try
        {
            Replay(lines);
        }
        finally
        {
            Rand.Reader = saved;
        }
    }

    private void Replay(string[] lines)
    {
        X86Ctx? c = null;
        int acc = 0, sigs = 0;
        string fsID = "0";
        ulong regset = 0;
        int maxlen = 0;
        X86Fpu fpDirect = default;
        byte[] mem = [];
        Stack? st = null;
        FeatureSet sigFs = default;
        var counts = new Dictionary<string, int>();
        for (int li = 0; li < lines.Length; li++)
        {
            string line = lines[li];
            string[] f = line.TrimStart().Split(' ');
            counts[f[0]] = counts.GetValueOrDefault(f[0]) + 1;
            string ctxMsg = $"line {li + 1}: {f[0]}";
            switch (f[0])
            {
                case "fs":
                {
                    int id = ArchGolden.I(f[1]);
                    if (!_fs.TryGetValue(id, out Static? s))
                    {
                        _fs[id] = s = new Static();
                    }
                    s.Set(new In((uint)ArchGolden.U(f[2]), (uint)ArchGolden.U(f[3])),
                        new Out((uint)ArchGolden.U(f[4]), (uint)ArchGolden.U(f[5]), (uint)ArchGolden.U(f[6]), (uint)ArchGolden.U(f[7])));
                    break;
                }
                case "acc":
                    c = NewCtx(f[1], FpOf(new string('0', 516 * 2)));
                    break;
                case "vals":
                    Assert.Equal(string.Join(' ', f[1..]), string.Join(' ',
                        c!.SyscallNo(), c.Return(), c.IP(), c.Stack(), c.FramePointer(), c.TLS(), c.GS(), c.Width(), c.Arch().Value,
                        ArchGolden.B(c.SingleStep()), ArchGolden.B(c.FullRestore())));
                    break;
                case "args":
                {
                    var parts = new List<string>();
                    foreach (SyscallArgument a in c!.SyscallArgs())
                    {
                        parts.Add($"{a.Value} {a.Int()} {a.Uint()} {a.Int64()} {a.SizeT()} {a.ModeT()}");
                    }
                    Assert.Equal(string.Join(' ', f[1..]), string.Join(' ', parts));
                    break;
                }
                case "map":
                {
                    Dictionary<string, ulong> m = c!.RegisterMap();
                    Assert.Equal(string.Join(' ', f[1..]), string.Join(' ', m.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}={kv.Value}")));
                    break;
                }
                case "after":
                {
                    int i = acc++;
                    ulong v = c!.Regs.Rax;
                    bool okTLS = c.SetTLS(s_bases[i % s_bases.Length]);
                    bool okGS = c.SetGS(s_bases[(i + 3) % s_bases.Length]);
                    c.SetOldRSeqInterruptedIP(v);
                    switch (i % 4)
                    {
                        case 0:
                            c.RestartSyscall();
                            break;
                        case 1:
                            c.RestartSyscallWithRestartBlock();
                            break;
                        case 2:
                            c.SetSingleStep();
                            break;
                        case 3:
                            c.ClearSingleStep();
                            break;
                    }
                    c.SetReturn(v ^ 1);
                    c.SetIP(v ^ 2);
                    c.SetStack(v ^ 3);
                    Assert.Equal(string.Join(' ', f[1..]), $"{ArchGolden.B(okTLS)} {ArchGolden.B(okGS)} {ArchGolden.B(c.SingleStep())} {ArchGolden.HexOf(c.Regs)}");
                    break;
                }
                case "fork":
                {
                    X86Ctx k = c!.Fork();
                    bool same = k.FloatingPointData().Bytes[..516].SequenceEqual(c.FloatingPointData().Bytes);
                    Assert.Equal(string.Join(' ', f[1..]), $"{ArchGolden.HexOf(k.Regs)} {ArchGolden.B(same)}");
                    break;
                }
                case "getregs":
                {
                    c = NewCtx(f[1], FpOf(new string('0', 516 * 2)));
                    var w = new ArchGolden.BufWriter();
                    Errno err = c.PtraceGetRegs(w, out int n);
                    Assert.Equal(string.Join(' ', f[2..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.Hex(w.Buf.ToArray())}");
                    break;
                }
                case "setregs":
                {
                    byte[] input = ArchGolden.Unhex(f[1]);
                    Errno err = c!.PtraceSetRegs(new ArchGolden.ChunkReader(input[..ArchGolden.I(f[2])], 50), out int n);
                    Assert.Equal(string.Join(' ', f[3..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.HexOf(c.Regs)}");
                    break;
                }
                case "peekpoke":
                {
                    c = NewCtx(f[1], FpOf(new string('0', 516 * 2)));
                    Errno err = c.PtracePeekUser(ArchGolden.U(f[2]), out ulong val);
                    Errno perr = c.PtracePokeUser(ArchGolden.U(f[2]), ArchGolden.U(f[5]));
                    Assert.Equal(string.Join(' ', f[3..]), $"{ArchGolden.Err(err)} {val} {f[5]} {ArchGolden.Err(perr)} {ArchGolden.HexOf(c.Regs)}");
                    break;
                }
                case "getregset":
                {
                    c = NewCtx(f[1], FpOf(f[2]));
                    fsID = f[3];
                    regset = ArchGolden.U(f[4]);
                    maxlen = ArchGolden.I(f[5]);
                    var w = new ArchGolden.BufWriter();
                    Errno err = c.PtraceGetRegSet(regset, w, maxlen, Fs(fsID), out int n);
                    Assert.Equal(string.Join(' ', f[6..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.Hex(w.Buf.ToArray())}");
                    break;
                }
                case "setregset":
                {
                    Errno err = c!.PtraceSetRegSet(regset, new ArchGolden.ChunkReader(ArchGolden.Unhex(f[1]), 64), maxlen, Fs(fsID), out int n);
                    Assert.True(string.Join(' ', f[3..]) == $"{n} {ArchGolden.Err(err)} {ArchGolden.HexOf(c.Regs)} {ArchGolden.Hex(c.FloatingPointData().Bytes)}", ctxMsg);
                    break;
                }
                case "sanitize":
                {
                    Match m = Regex.Match(line, "^sanitize (\\d+) ([0-9a-f]+) \"(.*)\" ([0-9a-f]+)$");
                    X86Fpu s = FpOf(m.Groups[2].Value);
                    Exception? e = s.SanitizeUser(Fs(m.Groups[1].Value));
                    Assert.Equal(m.Groups[3].Value, e?.Message ?? "ok");
                    Assert.True(m.Groups[4].Value == ArchGolden.Hex(s.Bytes), ctxMsg);
                    break;
                }
                case "getfp":
                {
                    fpDirect = FpOf(f[1]);
                    maxlen = ArchGolden.I(f[2]);
                    var w = new ArchGolden.BufWriter();
                    Errno err = fpDirect.PtraceGetFPRegs(w, maxlen, out int n);
                    Assert.Equal(string.Join(' ', f[3..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.Hex(w.Buf.ToArray())}");
                    break;
                }
                case "setfp":
                {
                    Errno err = fpDirect.PtraceSetFPRegs(new ArchGolden.ChunkReader(ArchGolden.Unhex(f[1]), 100), maxlen, out int n);
                    Assert.Equal(string.Join(' ', f[2..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.Hex(fpDirect.Bytes)}");
                    break;
                }
                case "sig":
                {
                    sigs++;
                    c = NewCtx(f[1], FpOf(f[3]));
                    sigFs = Fs(f[4]);
                    mem = new byte[0x10000];
                    st = new Stack(c, new BytesIO(mem), ArchGolden.U(f[5]));
                    var alt = new SignalStack { Addr = ArchGolden.U(f[6]), Flags = (uint)ArchGolden.U(f[7]), Size = ArchGolden.U(f[8]) };
                    var act = new SigAction { Handler = ArchGolden.U(f[9]), Flags = ArchGolden.U(f[10]), Restorer = ArchGolden.U(f[11]), Mask = ArchGolden.U(f[12]) };
                    SignalInfo info = ArchGolden.Read<SignalInfo>(f[13]);
                    c.SetFaultAccess(ArchGolden.Access(f[15], f[16], f[17]));
                    Errno err = c.SignalSetup(st, in act, ref info, in alt, ArchGolden.U(f[14]), sigFs);
                    string[] want = lines[++li].TrimStart().Split(' ');
                    Assert.True(string.Join(' ', want[1..]) ==
                        $"{ArchGolden.Err(err)} {st.Bottom.Value} {ArchGolden.HexOf(c.Regs)} {ArchGolden.HexOf(info)} {FpOut(c.FloatingPointData())}", ctxMsg);
                    Assert.True(lines[++li] == " mem " + ArchGolden.MemOut(mem), ctxMsg);
                    break;
                }
                case "restore":
                {
                    mem = ArchGolden.MemIn(f[5], f[6], 0x10000);
                    st = new Stack(c!, new BytesIO(mem), ArchGolden.U(f[2]));
                    c!.Regs.Eflags = ArchGolden.U(f[3]);
                    c.FloatingPointData() = FpOf(f[4]);
                    Errno err = c.SignalRestore(st, true, sigFs, out SignalSet set, out SignalStack stack);
                    string[] want = lines[++li].TrimStart().Split(' ');
                    Assert.True(string.Join(' ', want[1..]) ==
                        $"{ArchGolden.Err(err)} {set.Value} {stack.Addr} {stack.Flags} {stack.Size} {st.Bottom.Value} {ArchGolden.HexOf(c.Regs)} {FpOut(c.FloatingPointData())}", ctxMsg);
                    break;
                }
                case "load":
                {
                    int k = 2;
                    var args = new ByteString[ArchGolden.I(f[k - 1 + 1 - 1 + 1])];
                    k = 3;
                    for (int a = 0; a < args.Length; a++)
                    {
                        args[a] = new ByteString(ArchGolden.Unhex(f[k++]));
                    }
                    var env = new ByteString[ArchGolden.I(f[k++])];
                    for (int a = 0; a < env.Length; a++)
                    {
                        env[a] = new ByteString(ArchGolden.Unhex(f[k++]));
                    }
                    var aux = new AuxEntry[ArchGolden.I(f[k])];
                    for (int a = 0; a < aux.Length; a++)
                    {
                        aux[a] = new AuxEntry((ulong)(a * 7 + 3), (ulong)(0x1000 * a + 0x77));
                    }
                    mem = new byte[0x10000];
                    st = new Stack(X86Ctx.New(ArchKind.AMD64), new BytesIO(mem), ArchGolden.U(f[1]));
                    Errno err = st.Load(args, env, aux, out StackLayout l);
                    string[] want = lines[++li].TrimStart().Split(' ');
                    Assert.True(string.Join(' ', want[1..]) ==
                        $"{ArchGolden.Err(err)} {l.ArgvStart.Value} {l.ArgvEnd.Value} {l.EnvvStart.Value} {l.EnvvEnd.Value} {st.Bottom.Value} {ArchGolden.MemOut(mem)}", ctxMsg);
                    break;
                }
                case "mmap":
                {
                    X86Ctx mc = X86Ctx.New(ArchKind.AMD64);
                    var ls = new LimitSet();
                    ls.SetUnchecked(LimitType.Stack, new Limit(ArchGolden.U(f[3]), LimitsPkg.Infinity));
                    Errno err = mc.NewMmapLayout(ArchGolden.U(f[1]), ArchGolden.U(f[2]), ls, out MmapLayout l);
                    ulong pie = err == Errno.NOERRNO ? mc.PIELoadAddress(l).Value : 0;
                    Assert.Equal(string.Join(' ', f[4..]),
                        $"{ArchGolden.Err(err)} {l.MinAddr.Value} {l.MaxAddr.Value} {l.BottomUpBase.Value} {l.TopDownBase.Value} {(long)l.DefaultDirection} {l.MaxStackRand} {pie}");
                    break;
                }
                case "stream":
                    break;
                default:
                    throw new InvalidOperationException(ctxMsg);
            }
        }
        Assert.Equal(24, acc);
        Assert.Equal(64, sigs);
        Assert.Equal(10, counts["mmap"]);
        Assert.Equal(7, counts["load"]);
    }

    [Fact]
    public void ArchNames()
    {
        Assert.Equal("amd64", ArchKind.AMD64.ToString());
        Assert.Equal("aarch64", ArchKind.ARM64.Platform());
        Assert.Equal("Arch(7)", new ArchKind(7).ToString());
        Assert.Equal("unknown", new ArchKind(7).Platform());
        Assert.Throws<InvalidOperationException>(() => X86Ctx.New(ArchKind.ARM64));
        Assert.Throws<InvalidOperationException>(() => ArmCtx.New(ArchKind.AMD64));
    }

    [Fact]
    public void AfterLoadChecksSavedFeatures()
    {
        X86Fpu s = FpOf(new string('0', 836 * 2));
        s.Bytes[24] = 0x80;
        s.Bytes[25] = 0x1f;
        BinaryPrimitives.WriteUInt64LittleEndian(s.Bytes[512..], 0x203);
        X86Fpu loaded = s;
        X86Fpu.AfterLoad(ref loaded);
        Assert.Equal(Sentry.Arch.Fpu.Amd64.Fpu.NewState().Length, loaded.Length);
        Assert.Equal(0x3UL, BinaryPrimitives.ReadUInt64LittleEndian(loaded.Bytes[512..]));

        BinaryPrimitives.WriteUInt64LittleEndian(s.Bytes[512..], 1UL << 40);
        loaded = s;
        var e = Assert.Throws<Sentry.Arch.Fpu.ErrLoadingState>(() => X86Fpu.AfterLoad(ref loaded));
        Assert.StartsWith("floating point state contains unsupported features; supported: 0x", e.Message, StringComparison.Ordinal);
        Assert.EndsWith(" saved: 0x10000000000", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ResetWritesTheInitialFPState()
    {
        X86Fpu s = Sentry.Arch.Fpu.Amd64.Fpu.NewState();
        Span<byte> b = s.Bytes;
        Assert.Equal(0x037f, BinaryPrimitives.ReadUInt16LittleEndian(b));
        Assert.Equal(0x1f80u, s.GetMXCSR());
        uint mask = BinaryPrimitives.ReadUInt32LittleEndian(b[28..]);
        Assert.True(mask is 0xffff or 0x2ffff);
        Assert.True(b[2..24].IndexOfAnyExcept((byte)0) < 0);
        Assert.True(b[32..].IndexOfAnyExcept((byte)0) < 0);
        b.Fill(0xaa);
        s.Reset();
        Assert.Equal(0x1f80u, s.GetMXCSR());
        Assert.True(b[32..].IndexOfAnyExcept((byte)0) < 0);
    }

    [Fact]
    public void SignalRoundTripDoesNotAllocate()
    {
        FeatureSet fs = new Static().ToFeatureSet();
        X86Ctx c = X86Ctx.New(ArchKind.AMD64);
        c.FloatingPointData() = new X86Fpu(new byte[4096], 516);
        c.FloatingPointData().Reset();
        var mem = new byte[0x10000];
        var st = new Stack(c, new BytesIO(mem), 0);
        var act = new SigAction { Handler = 0x1000, Flags = Linux.SA_RESTORER, Restorer = 0x2000 };
        var alt = new SignalStack { Flags = Linux.SS_DISABLE };
        SignalInfo info = default;
        info.Signo = 10;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                st.Bottom = 0xf000;
                c.Regs.Rsp = 0xf000;
                if (c.SignalSetup(st, in act, ref info, in alt, 5, fs) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("setup");
                }
                st.Bottom = c.Regs.Rsp + 8;
                if (c.SignalRestore(st, true, fs, out _, out _) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("restore");
                }
            }
        });
        Assert.Equal(0, bytes);
    }
}

[Collection(ArchGlobalsCollection.Name)]
public sealed class ArchArm64GoldenTests
{
    private static void SetRegs(ArmCtx c, string hex, string tpidr, string orig)
    {
        Gvx.Sentry.Arch.Arm64.Registers r = default;
        r.PtraceRegs = ArchGolden.Read<Gvx.Abi.Arm64.PtraceRegs>(hex);
        r.TPIDR_EL0 = ArchGolden.U(tpidr);
        c.Regs = r;
        c.OrigR0 = ArchGolden.U(orig);
    }

    private static string RegsHex(ArmCtx c) => $"{ArchGolden.HexOf(c.Regs.PtraceRegs)} {c.Regs.TPIDR_EL0} {c.OrigR0}";

    private static ArmFpu FpOf(string hex)
    {
        byte[] b = ArchGolden.Unhex(hex);
        var buf = new byte[4096];
        b.CopyTo(buf, 0);
        return new ArmFpu(buf, b.Length);
    }

    [Fact]
    public void StructLayoutsMatchGoMarshal() => ArchGolden.CheckStructs("structs_arm64.txt");

    [Fact]
    public void MatchesGo()
    {
        string[] lines = Golden.Lines("arch", "arm64.txt");
        byte[] stream = ArchGolden.Unhex(lines.Single(l => l.StartsWith("stream ", StringComparison.Ordinal))[7..]);
        Stream saved = Rand.Reader;
        Rand.Reader = new MemoryStream(stream);
        try
        {
            Replay(lines);
        }
        finally
        {
            Rand.Reader = saved;
            ArmCtx.ConfigureAddressSpace(1UL << 48);
        }
    }

    private static void Replay(string[] lines)
    {
        ArmCtx? c = null;
        int acc = 0, sigs = 0, mmaps = 0;
        byte[] mem = [];
        Stack? st = null;
        bool configOK = false;
        for (int li = 0; li < lines.Length; li++)
        {
            string line = lines[li];
            string[] f = line.TrimStart().Split(' ');
            string ctxMsg = $"line {li + 1}: {f[0]}";
            switch (f[0])
            {
                case "acc":
                    c = ArmCtx.New(ArchKind.ARM64);
                    SetRegs(c, f[1], f[2], f[3]);
                    break;
                case "vals":
                    Assert.Equal(string.Join(' ', f[1..]), string.Join(' ',
                        c!.SyscallNo(), c.Return(), c.IP(), c.Stack(), c.FramePointer(), c.TLS(), c.GS(), c.Width(), c.Arch().Value,
                        ArchGolden.B(c.SingleStep()), ArchGolden.B(c.FullRestore())));
                    c.SyscallSaveOrig();
                    break;
                case "args":
                {
                    var parts = new List<string>();
                    foreach (SyscallArgument a in c!.SyscallArgs())
                    {
                        parts.Add(a.Value.ToString(CultureInfo.InvariantCulture));
                    }
                    Assert.Equal(string.Join(' ', f[1..]), string.Join(' ', parts));
                    break;
                }
                case "map":
                    Assert.Equal(string.Join(' ', f[1..]), string.Join(' ', c!.RegisterMap().OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}={kv.Value}")));
                    break;
                case "after":
                {
                    // The oracle draws v from its generator; recover it from the TLS it set.
                    int i = acc++;
                    ulong v = ArchGolden.U(f[5]);
                    bool okTLS = c!.SetTLS(v);
                    bool okGS = c.SetGS(v);
                    c.SetOldRSeqInterruptedIP(v ^ 4);
                    c.Regs.Regs[0] = v ^ 5;
                    switch (i % 4)
                    {
                        case 0:
                            c.RestartSyscall();
                            break;
                        case 1:
                            c.RestartSyscallWithRestartBlock();
                            break;
                        case 2:
                            c.SetSingleStep();
                            break;
                        case 3:
                            c.ClearSingleStep();
                            break;
                    }
                    c.SetIP(v ^ 2);
                    c.SetStack(v ^ 3);
                    Assert.Equal(string.Join(' ', f[1..]), $"{ArchGolden.B(okTLS)} {ArchGolden.B(okGS)} {ArchGolden.B(c.SingleStep())} {RegsHex(c)}");
                    break;
                }
                case "peek":
                {
                    Errno err = c!.PtracePeekUser(8, out ulong pv);
                    Assert.Equal(string.Join(' ', f[1..]), $"{pv} {ArchGolden.Err(err)} {ArchGolden.Err(c.PtracePokeUser(8, 9))}");
                    break;
                }
                case "fork":
                {
                    ArmCtx k = c!.Fork();
                    Assert.Equal(string.Join(' ', f[1..]),
                        $"{RegsHex(k)} {ArchGolden.B(k.FloatingPointData().Bytes.SequenceEqual(c.FloatingPointData().Bytes))} {k.FloatingPointData().Length}");
                    break;
                }
                case "getregs":
                {
                    c = ArmCtx.New(ArchKind.ARM64);
                    SetRegs(c, f[1], f[2], f[3]);
                    var w = new ArchGolden.BufWriter();
                    Errno err = c.PtraceGetRegs(w, out int n);
                    Assert.Equal(string.Join(' ', f[4..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.Hex(w.Buf.ToArray())}");
                    string next = lines[li + 1];
                    byte[] input;
                    string[] s;
                    Errno serr;
                    int sn;
                    if (next.StartsWith(" regset ", StringComparison.Ordinal))
                    {
                        string[] r = next.TrimStart().Split(' ');
                        s = lines[li + 2].Split(' ');
                        input = ArchGolden.Unhex(s[1])[..ArchGolden.I(s[2])];
                        serr = c.PtraceSetRegSet(ArchGolden.U(r[1]), new ArchGolden.ChunkReader(input, 40), ArchGolden.I(r[2]), default, out sn);
                        li += 2;
                    }
                    else
                    {
                        s = next.Split(' ');
                        input = ArchGolden.Unhex(s[1])[..ArchGolden.I(s[2])];
                        serr = c.PtraceSetRegs(new ArchGolden.ChunkReader(input, 40), out sn);
                        li += 1;
                    }
                    Assert.True(string.Join(' ', s[3..]) == $"{sn} {ArchGolden.Err(serr)} {RegsHex(c)}", ctxMsg);
                    break;
                }
                case "getregset":
                {
                    var w = new ArchGolden.BufWriter();
                    Errno err = c!.PtraceGetRegSet(ArchGolden.U(f[1]), w, ArchGolden.I(f[2]), default, out int n);
                    Assert.Equal(string.Join(' ', f[3..]), $"{n} {ArchGolden.Err(err)} {ArchGolden.Hex(w.Buf.ToArray())}");
                    break;
                }
                case "valid":
                {
                    Gvx.Sentry.Arch.Arm64.Registers r = default;
                    r.Pstate = ArchGolden.U(f[1]);
                    bool ok = r.ValidRegs();
                    Assert.Equal(string.Join(' ', f[2..]), $"{ArchGolden.B(ok)} {r.Pstate} {ArchGolden.B(r.UserMode())}");
                    break;
                }
                case "tasksize":
                    Assert.Equal(ArchGolden.U(f[2]), Gvx.Sentry.Arch.Arm64.AddressSpace.LayoutTaskSize(ArchGolden.U(f[1])));
                    break;
                case "sig":
                {
                    sigs++;
                    c = ArmCtx.New(ArchKind.ARM64);
                    SetRegs(c, f[1], f[2], f[3]);
                    c.FloatingPointData() = FpOf(f[5]);
                    mem = new byte[0x10000];
                    st = new Stack(c, new BytesIO(mem), ArchGolden.U(f[6]));
                    var alt = new SignalStack { Addr = ArchGolden.U(f[7]), Flags = (uint)ArchGolden.U(f[8]), Size = ArchGolden.U(f[9]) };
                    var act = new SigAction { Handler = ArchGolden.U(f[10]), Flags = ArchGolden.U(f[11]), Restorer = ArchGolden.U(f[12]), Mask = ArchGolden.U(f[13]) };
                    SignalInfo info = ArchGolden.Read<SignalInfo>(f[14]);
                    c.SetFaultAccess(ArchGolden.Access(f[16], f[17], f[18]));
                    Errno err = c.SignalSetup(st, in act, ref info, in alt, ArchGolden.U(f[15]), default);
                    string[] want = lines[++li].TrimStart().Split(' ');
                    Assert.True(string.Join(' ', want[1..]) ==
                        $"{ArchGolden.Err(err)} {st.Bottom.Value} {RegsHex(c)} {ArchGolden.HexOf(info)} {c.sigFPState.Count} {ArchGolden.Hex(c.FloatingPointData().Bytes)} {c.FloatingPointData().Length}", ctxMsg);
                    Assert.True(lines[++li] == " mem " + ArchGolden.MemOut(mem), ctxMsg);
                    break;
                }
                case "restore":
                {
                    mem = ArchGolden.MemIn(f[6], f[7], 0x10000);
                    st = new Stack(c!, new BytesIO(mem), ArchGolden.U(f[2]));
                    c!.Regs.Regs[7] = ArchGolden.U(f[3]);
                    if (ArchGolden.I(f[4]) == 0)
                    {
                        c.sigFPState.Clear();
                    }
                    Assert.Equal(ArchGolden.I(f[4]), c.sigFPState.Count);
                    ArchGolden.Unhex(f[5]).CopyTo(c.FloatingPointData().Bytes);
                    Errno err = c.SignalRestore(st, true, default, out SignalSet set, out SignalStack stack);
                    string[] want = lines[++li].TrimStart().Split(' ');
                    Assert.True(string.Join(' ', want[1..]) ==
                        $"{ArchGolden.Err(err)} {set.Value} {stack.Addr} {stack.Flags} {stack.Size} {st.Bottom.Value} {RegsHex(c)} {c.sigFPState.Count} {ArchGolden.Hex(c.FloatingPointData().Bytes)}", ctxMsg);
                    break;
                }
                case "config":
                {
                    ulong ts = ArchGolden.U(f[1]);
                    if (f[2] == "ok")
                    {
                        ArmCtx.ConfigureAddressSpace(ts);
                        configOK = true;
                    }
                    else
                    {
                        var e = Assert.Throws<InvalidOperationException>(() => ArmCtx.ConfigureAddressSpace(ts));
                        Assert.Equal(line[(line.IndexOf('"') + 1)..^1], e.Message);
                    }
                    break;
                }
                case "mmap":
                {
                    Assert.True(configOK);
                    mmaps++;
                    ArmCtx mc = ArmCtx.New(ArchKind.ARM64);
                    var ls = new LimitSet();
                    ls.SetUnchecked(LimitType.Stack, new Limit(ArchGolden.U(f[3]), LimitsPkg.Infinity));
                    Errno err = mc.NewMmapLayout(ArchGolden.U(f[1]), ArchGolden.U(f[2]), ls, out MmapLayout l);
                    ulong pie = err == Errno.NOERRNO ? mc.PIELoadAddress(l).Value : 0;
                    Assert.Equal(string.Join(' ', f[4..]),
                        $"{ArchGolden.Err(err)} {l.MinAddr.Value} {l.MaxAddr.Value} {l.BottomUpBase.Value} {l.TopDownBase.Value} {(long)l.DefaultDirection} {l.MaxStackRand} {pie}");
                    break;
                }
                case "stream":
                    break;
                default:
                    throw new InvalidOperationException(ctxMsg);
            }
        }
        Assert.Equal(16, acc);
        Assert.Equal(48, sigs);
        Assert.True(mmaps > 20);
    }
}
