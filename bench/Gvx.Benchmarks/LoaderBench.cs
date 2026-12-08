using System.Runtime.CompilerServices;
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Loader;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Tests;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_loader_test.go. Both sides set up a tmpfs through
// the tmpfs script interpreter's state, write the committed testelf
// fixtures into it, then load an image into a fresh memory manager and drop
// it on each invocation.

[Config(typeof(PortConfig))]
public class LoaderBench
{
    private TmpfsState _tf = null!;
    private VDSO _vdso = null!;
    private readonly ByteString _static = ByteString.FromString("/t/prog");
    private readonly ByteString _pie = ByteString.FromString("/t/pie");
    private readonly ByteString[] _envv = [ByteString.FromString("HOME=/")];

    private static Dictionary<string, byte[]> Fixtures([CallerFilePath] string self = "")
    {
        // bench/Gvx.Benchmarks/LoaderBench.cs -> tests/golden/loader
        string path = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(self)!, "..", "..", "tests", "golden", "loader", "fixtures.txt"));
        var fix = new Dictionary<string, byte[]>();
        foreach (string line in File.ReadAllLines(path))
        {
            int sp = line.IndexOf(' ', StringComparison.Ordinal);
            fix[line[..sp]] = Convert.FromHexString(line.AsSpan(sp + 1));
        }
        return fix;
    }

    private void Put(string path, byte[] data)
    {
        VtState st = _tf.Vt;
        var pop = st.Pop(VtState.Bytes(path), true, default);
        var opts = new OpenOptions { Flags = (uint)(Linux.O_WRONLY | Linux.O_CREAT | Linux.O_TRUNC), Mode = new FileMode(0x1ED) };
        if (st.VfsObj.OpenAt(st.Ctx, st.Creds, ref pop, ref opts, out FileDescription? fd) != Errno.NOERRNO ||
            fd!.PWrite(st.Ctx, IOSequence.OfBytes(data), 0, default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("put " + path);
        }
        fd.DecRef(st.Ctx);
    }

    [GlobalSetup]
    public void Setup()
    {
        X86.Initialize();
        _tf = new TmpfsState();
        foreach (string cmd in (string[])["newtf 8589934592", "mkdir /t 0755", "tmount /t ''"])
        {
            if (!_tf.Run(cmd).StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(cmd);
            }
        }
        _tf.Vt.LimitSet.SetUnchecked(LimitType.Stack, new Limit(8 << 20, Limits.Infinity));
        Dictionary<string, byte[]> fix = Fixtures();
        Put("/t/prog", fix["static_amd64"]);
        Put("/t/pie", fix["dyn_amd64"]);
        if (Vdso.PrepareVDSO(_tf.Mf!, out VDSO? v) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("vdso");
        }
        _vdso = v!;
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _vdso.Release(_tf.Vt.Ctx);
        _tf.Dispose();
    }

    private void LoadOnce(ByteString path)
    {
        VtState st = _tf.Vt;
        if (MemoryManager.NewMemoryManager(new MmBench.NopPlatform(), _tf.Mf!, out MemoryManager? m) is { } e)
        {
            throw e;
        }
        var args = new LoadArgs
        {
            MemoryManager = m!,
            RemainingTraversals = new StrongBox<ulong>(40),
            ResolveFinal = true,
            Filename = path,
            Root = st.Roots[st.Cur],
            WorkingDir = st.Cwd,
            Argv = [path],
            Envv = _envv,
            AllowSUID = true,
        };
        if (Loader.Load(st.Ctx, args, null, _vdso, out _, out _, out _) is { } serr)
        {
            throw new InvalidOperationException(serr.Message);
        }
        m!.DecUsers(st.Ctx);
    }

    [Benchmark(Description = "Loader/LoadStatic")]
    public void LoadStatic() => LoadOnce(_static);

    [Benchmark(Description = "Loader/LoadPIE")]
    public void LoadPIE() => LoadOnce(_pie);
}
