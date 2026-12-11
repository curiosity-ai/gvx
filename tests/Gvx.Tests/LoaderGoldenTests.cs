// Differential tests for pkg/sentry/loader (oracle/golden_loader.go).
// LdState mirrors ldState.run in the oracle and falls back to TmpfsState.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Loader;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using ArchKind = Gvx.Sentry.Arch.Arch;
using IArchContext = Gvx.Sentry.Arch.IArchContext;
using SysErr = Gvx.Syserr.Error;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

/// <summary>
/// A deterministic byte stream (a 64-bit LCG, top byte out), the twin of
/// loaderRand in the oracle.
/// </summary>
internal sealed class LoaderRand(ulong seed) : Stream
{
    private ulong _s = seed;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            _s = (_s * 6364136223846793005UL) + 1442695040888963407UL;
            buffer[i] = (byte)(_s >> 56);
        }
        return buffer.Length;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>The interpreter of oracle/golden_loader.go (Go ldState).</summary>
internal sealed class LdState(Dictionary<string, byte[]> fixtures) : IDisposable
{
    private readonly TmpfsState _tf = new();
    private Dictionary<string, byte[]> _elfs = [];
    private VDSO? _vdso;
    private MemoryManager? _m;
    private IArchContext? _ac;
    private MmTestLog _log = new();
    private MmTestNames _names = new();
    private int _loads;

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string X(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Err(Errno e) => e == Errno.NOERRNO ? "ok" : Inv($"err={(uint)e}");

    private static ulong Hex(string s) => VtState.Hex(s);

    private static uint Oct(string s) => Convert.ToUInt32(s, 8);

    internal static Dictionary<string, byte[]> LoadFixtures()
    {
        var fix = new Dictionary<string, byte[]>();
        foreach (string line in Golden.Lines("loader", "fixtures.txt"))
        {
            int sp = line.IndexOf(' ', StringComparison.Ordinal);
            fix[line[..sp]] = Convert.FromHexString(line.AsSpan(sp + 1));
        }
        return fix;
    }

    public void Dispose()
    {
        DropMM();
        _vdso?.Release(_tf.Vt.Ctx);
        _vdso = null;
        _tf.Dispose();
    }

    // Applies one edit (Go loaderPatch).
    private static byte[] Patch(byte[] img, string p)
    {
        string[] parts = p.Split(':', 3);
        if (parts[0] == "len")
        {
            int n = (int)Hex(parts[1]);
            var r = new byte[n];
            img.AsSpan(0, Math.Min(n, img.Length)).CopyTo(r);
            return r;
        }
        int off = (int)Hex(parts[0]);
        switch (parts[1])
        {
            case "u8":
                img[off] = (byte)Hex(parts[2]);
                break;
            case "u16":
                BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(off), (ushort)Hex(parts[2]));
                break;
            case "u32":
                BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(off), (uint)Hex(parts[2]));
                break;
            case "u64":
                BinaryPrimitives.WriteUInt64LittleEndian(img.AsSpan(off), Hex(parts[2]));
                break;
            case "str":
                Encoding.UTF8.GetBytes(parts[2]).CopyTo(img.AsSpan(off));
                break;
            default:
                throw new InvalidOperationException("bad patch " + p);
        }
        return img;
    }

    private void DropMM()
    {
        if (_m is not null)
        {
            _m.DecUsers(_tf.Vt.Ctx);
            _m = null;
            _ac = null;
            // Freed pages must be reusable before the next allocation.
            _tf.Idle();
        }
    }

    // Writes data to a new file at path with mode (Go ldState.put).
    private string Put(string path, uint mode, byte[] data)
    {
        DropMM();
        VtState st = _tf.Vt;
        IContext ctx = st.Ctx;
        var pop = st.Pop(VtState.Bytes(path), true, default);
        var opts = new OpenOptions { Flags = (uint)(Linux.O_WRONLY | Linux.O_CREAT | Linux.O_TRUNC), Mode = new FileMode((ushort)mode) };
        Errno err = st.VfsObj.OpenAt(ctx, st.Creds, ref pop, ref opts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            return Err(err);
        }
        try
        {
            if (data.Length > 0)
            {
                err = fd!.PWrite(ctx, IOSequence.OfBytes(data), 0, default, out _);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
            }
            return Err(fd!.SetStat(ctx, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)mode } }));
        }
        finally
        {
            fd!.DecRef(ctx);
        }
    }

    private static ByteString[] List(string s) =>
        s.Length == 0 ? [] : [.. s.Split(',').Select(ByteString.FromString)];

    // Returns the end of the vma that holds addr.
    private Addr VmaEnd(Addr addr)
    {
        for (var v = _m!._vmas.FirstSegment(); v.Ok; v = v.NextSegment())
        {
            if (v.Start <= addr.Value && addr.Value < v.End)
            {
                return new Addr(v.End);
            }
        }
        return addr;
    }

    private string Load(string[] f)
    {
        VtState st = _tf.Vt;
        IContext ctx = st.Ctx;
        DropMM();
        if (MemoryManager.NewMemoryManager(new MmTestPlatform(false, 0, _log, _names), _tf.Mf!, out MemoryManager? m) is { } e)
        {
            throw e;
        }
        _m = m!;
        var trav = new StrongBox<ulong>(7);
        var args = new LoadArgs
        {
            MemoryManager = _m,
            RemainingTraversals = trav,
            ResolveFinal = true,
            Filename = ByteString.FromString(VtState.PathArg(f[1])),
            Root = st.Roots[st.Cur],
            WorkingDir = st.Cwd,
            Argv = [ByteString.FromString(VtState.PathArg(f[1]))],
            Envv = [],
            AllowSUID = true,
        };
        int opened = 0;
        args.AfterOpen = _ => opened++;
        ulong seed = (ulong)_loads;
        ArchKind host = ArchKind.AMD64;
        foreach (string t in f.AsSpan(2))
        {
            int eq = t.IndexOf('=', StringComparison.Ordinal);
            string k = eq < 0 ? t : t[..eq];
            string v = eq < 0 ? "" : t[(eq + 1)..];
            switch (k)
            {
                case "nofinal":
                    args.ResolveFinal = false;
                    break;
                case "cloexec":
                    args.CloseOnExec = true;
                    break;
                case "nnp":
                    args.NoNewPrivs = true;
                    break;
                case "stoppriv":
                    args.StopPrivGain = true;
                    break;
                case "nosuid":
                    args.AllowSUID = false;
                    break;
                case "fd":
                    args.File = st._fds[v];
                    break;
                case "argv":
                    args.Argv = List(v);
                    break;
                case "env":
                    args.Envv = List(v);
                    break;
                case "host":
                    // A C#-only option: the oracle host is always amd64.
                    host = v == "arm64" ? ArchKind.ARM64 : ArchKind.AMD64;
                    break;
                case "seed":
                    seed = Hex(v);
                    break;
                default:
                    throw new InvalidOperationException("bad load option " + t);
            }
        }
        ByteString[] argv = args.Argv;
        _loads++;
        Stream old = Rand.Reader;
        Rand.Reader = new LoaderRand(seed);
        SysErr? serr;
        ImageInfo info;
        Credentials? creds;
        bool secure;
        try
        {
            serr = Loader.Load(ctx, args, null, _vdso!, host, out info, out creds, out secure);
        }
        finally
        {
            Rand.Reader = old;
        }
        _tf.Idle();
        string argv0 = argv.Length > 0 ? argv[0].ToString() : "-";
        string tail = Inv($"opened={opened} trav={trav.Value} argv0={argv0}");
        if (serr is not null)
        {
            return Inv($"err={(uint)serr.ToLinux()} {GoText.Quote(serr.Message)} {tail}");
        }
        _ac = info.Arch;
        string userns = ReferenceEquals(info.UserNamespace, st.Creds.UserNamespace) ? "same" : "other";
        Credentials c = creds!;
        return Inv($"ok name={GoText.Quote(info.Name.Span)} os={(long)info.OS} nd={B(info.NotDumpable)} userns={userns} secure={B(secure)} ip={X(info.Arch!.IP())} sp={X(info.Arch.Stack())} ") +
            Inv($"uid={c.RealKUID.Value}/{c.EffectiveKUID.Value}/{c.SavedKUID.Value} gid={c.RealKGID.Value}/{c.EffectiveKGID.Value}/{c.SavedKGID.Value} ") +
            $"caps={X(c.PermittedCaps.Value)}/{X(c.InheritableCaps.Value)}/{X(c.EffectiveCaps.Value)}/{X(c.AmbientCaps.Value)} {tail}";
    }

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newld")
        {
            DropMM();
            if (_vdso is not null)
            {
                _vdso.Release(_tf.Vt.Ctx);
                _vdso = null;
            }
            _tf.Reset(8UL << 30);
            _tf.Vt.LimitSet.SetUnchecked(LimitType.Stack, new Limit(8 << 20, Limits.Infinity));
            _elfs = [];
            _log = new MmTestLog();
            _names = new MmTestNames { Mf = _tf.Mf! };
            _loads = 0;
            return "ok";
        }
        if (_m is null && f[0] is "vmas" or "maps" or "auxv" or "stack" or "mminfo" or "mem")
        {
            return "nomm";
        }
        VtState st = _tf.Vt;
        IContext ctx = st.Ctx;
        switch (f[0])
        {
            case "rlimit":
            {
                LimitType kind = f[1] switch
                {
                    "stack" => LimitType.Stack,
                    "as" => LimitType.AS,
                    _ => LimitType.Data,
                };
                st.LimitSet.SetUnchecked(kind, new Limit(Hex(f[2]), Limits.Infinity));
                return "ok";
            }
            case "vdso":
            {
                // "vdso arm64" is a C#-only form that prepares the arm64 image.
                Errno err = Vdso.PrepareVDSO(_tf.Mf!, f.Length > 1 && f[1] == "arm64" ? VdsoData.Arm64 : VdsoData.Amd64, out VDSO? v);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _vdso = v!;
                _names.ByObj[v!.ParamPage] = "vvar";
                _names.ByObj[v.Image] = "vdso";
                var fr = v.ParamsFileRange();
                return $"ok params={X(fr.Start)}-{X(fr.End)}";
            }
            case "elf":
            {
                if (!fixtures.TryGetValue(f[2], out byte[]? img) && !_elfs.TryGetValue(f[2], out img))
                {
                    return "nofixture";
                }
                img = (byte[])img.Clone();
                foreach (string p in f.AsSpan(3))
                {
                    img = Patch(img, p);
                }
                _elfs[f[1]] = img;
                return $"ok len={X((ulong)img.Length)}";
            }
            case "put":
                return Put(f[1], Oct(f[3]), _elfs[f[2]]);
            case "putscript":
            {
                string text = string.Join(' ', f.AsSpan(3).ToArray()).Replace("\\n", "\n", StringComparison.Ordinal).Replace("\\t", "\t", StringComparison.Ordinal);
                return Put(f[1], Oct(f[2]), Encoding.UTF8.GetBytes(text));
            }
            case "putlong":
                return Put(f[1], Oct(f[2]), Encoding.UTF8.GetBytes("#!" + f[3] + " " + new string('x', (int)VtState.Int(f[4]))));
            case "load":
                return Load(f);
            case "dropmm":
                DropMM();
                return "ok";
            case "vmas":
                return "ok " + string.Join(" | ", MmGoldenTests.DumpState(_m!, _names));
            case "maps":
            {
                var lines = new List<string>();
                _m!.ReadMapsDataInto(ctx, (start, end, permissions, priv, offset, devMajor, devMinor, inode, path) =>
                    lines.Add(Inv($"{X(start.Value)} {X(end.Value)} {permissions}{priv} {X(offset)} {devMajor}:{devMinor} {inode} {path}")));
                return "ok " + string.Join(" | ", lines);
            }
            case "auxv":
                return "ok " + string.Join(',', _m!.Auxv().Select(e => Inv($"{e.Key}={X(e.Value.Value)}")));
            case "stack":
            {
                var sp = new Addr(_ac!.Stack());
                Addr top = VmaEnd(sp);
                var buf = new byte[top - sp];
                Errno err = _m!.CopyIn(ctx, sp, buf, new IOOpts(IgnorePermissions: true), out int n);
                _tf.Idle();
                return $"{Err(err)} top={X(top.Value)} {Convert.ToHexStringLower(buf.AsSpan(0, n))}";
            }
            case "mem":
            {
                var buf = new byte[Hex(f[2])];
                Errno err = _m!.CopyIn(ctx, new Addr(Hex(f[1])), buf, new IOOpts(IgnorePermissions: true), out int n);
                _tf.Idle();
                return $"{Err(err)} {Convert.ToHexStringLower(buf.AsSpan(0, n))}";
            }
            case "mminfo":
            {
                string exe = "-";
                if (_m!.Executable() is { } fd)
                {
                    exe = fd.MappedName(ctx);
                    fd.DecRef(ctx);
                }
                var l = _m.Layout;
                return $"ok argv={X(_m.ArgvStart().Value)}-{X(_m.ArgvEnd().Value)} envv={X(_m.EnvvStart().Value)}-{X(_m.EnvvEnd().Value)} sigret={X(_m.VDSOSigReturn())} exe={exe} " +
                    $"layout={X(l.MinAddr.Value)}/{X(l.MaxAddr.Value)}/{X(l.BottomUpBase.Value)}/{X(l.TopDownBase.Value)}/{(long)l.DefaultDirection}/{X(l.MaxStackRand)}";
            }
        }
        return _tf.Run(line);
    }
}

/// <summary>Replays the loader golden scripts.</summary>
[Collection(ArchGlobalsCollection.Name)]
public class LoaderGoldenTests
{
    [Fact]
    public void LoaderMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Sentry.Arch.Arch.Host == Sentry.Arch.Arch.AMD64 && HostArch.PageSize == 4096,
            "the oracle loads amd64 images on an amd64 host with 4 KiB pages and a memfd");
        X86.Initialize();
        Dictionary<string, byte[]> fixtures = LdState.LoadFixtures();
        var mismatches = new List<string>();
        LdState? ld = null;
        try
        {
            foreach (string line in Golden.Lines("loader", "scripts.txt"))
            {
                int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
                string cmd = line[..arrow];
                string want = line[(arrow + 4)..];
                ld ??= new LdState(fixtures);
                string got;
                try
                {
                    got = ld.Run(cmd);
                }
                catch (Exception e)
                {
                    got = $"exception {e.GetType().Name}: {e.Message} {e.StackTrace?.Split('\n').FirstOrDefault()}";
                }
                if (got != want)
                {
                    mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
                }
            }
        }
        finally
        {
            ld?.Dispose();
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(20)) + $"\n({mismatches.Count} mismatches)");
    }

    /// <summary>
    /// Loads the arm64 fixtures as an arm64 host would. The amd64 oracle
    /// cannot run this path, so the test checks the layout the loader must
    /// produce: entry points, the AT_PLATFORM string, the vDSO, and the
    /// segment permissions of the shared-page fixture.
    /// </summary>
    [Fact]
    public void LoadsArm64ImagesForArm64Host()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && HostArch.PageSize == 4096, "the test needs a memfd and 4 KiB pages");
        X86.Initialize();
        using var ld = new LdState(LdState.LoadFixtures());
        foreach (string cmd in (string[])["newld", "vdso arm64", "mkdir /t 0755", "tmount /t ''",
            "elf s static_arm64", "put /t/s s 0755", "elf p dyn_arm64", "put /t/p p 0755",
            "elf sh shared_arm64", "put /t/sh sh 0755", "elf x static_amd64", "put /t/x x 0755"])
        {
            Assert.StartsWith("ok", ld.Run(cmd), StringComparison.Ordinal);
        }

        string r = ld.Run("load /t/s host=arm64");
        Assert.Contains("ip=400100 ", r, StringComparison.Ordinal);
        Assert.StartsWith("ok name=\"s\"", r, StringComparison.Ordinal);
        string auxv = ld.Run("auxv");
        // AT_PHDR, AT_PHNUM, AT_ENTRY, and AT_BASE of the static image.
        Assert.StartsWith("ok 3=400040,4=38,5=1,9=400100,7=0,", auxv, StringComparison.Ordinal);
        string platform = auxv.Split(',').Single(e => e.StartsWith("15=", StringComparison.Ordinal))[3..];
        Assert.Equal("ok " + Convert.ToHexStringLower("aarch64\0"u8), ld.Run($"mem {platform} 8"));
        string maps = ld.Run("maps");
        Assert.Contains("400000 401000 r-xp 0 ", maps, StringComparison.Ordinal);
        Assert.Contains("[vvar]", maps, StringComparison.Ordinal);

        r = ld.Run("load /t/p host=arm64");
        Assert.StartsWith("ok name=\"p\"", r, StringComparison.Ordinal);
        Assert.DoesNotContain("ip=100 ", r, StringComparison.Ordinal);

        // The shared-page image maps code RX and data RW in separate 4 KiB pages.
        Assert.StartsWith("ok name=\"sh\"", ld.Run("load /t/sh host=arm64"), StringComparison.Ordinal);
        maps = ld.Run("maps");
        Assert.Contains("400000 402000 r-xp 0 ", maps, StringComparison.Ordinal);
        Assert.Contains("402000 403000 rw-p 2000 ", maps, StringComparison.Ordinal);

        // An amd64 image does not load on an arm64 host, and the arm64
        // vDSO does not fit an amd64 image.
        Assert.StartsWith("err=8 ", ld.Run("load /t/x host=arm64"), StringComparison.Ordinal);
        Assert.StartsWith("err=8 \"error loading VDSO", ld.Run("load /t/x"), StringComparison.Ordinal);
    }

    /// <summary>The vDSO images of both architectures validate and export __kernel_rt_sigreturn.</summary>
    [Fact]
    public void VdsoImagesValidate()
    {
        foreach (byte[] img in new[] { VdsoData.Amd64.ToArray(), VdsoData.Arm64.ToArray() })
        {
            Assert.Equal(Errno.NOERRNO, Vdso.ValidateVDSO(null, new Vdso.ByteFullReader(img), (ulong)img.Length, out _));
            ulong off = Vdso.SigreturnOffsetOf(img);
            // Symbol values are linked at vdsoPrelink.
            Assert.InRange(off - Vdso.VdsoPrelink, 1UL, (ulong)img.Length);
        }
    }
}
