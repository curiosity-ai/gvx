using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Fsutilx;
using Gvx.Sentry.Kernel.Auth;
using FileMode = Gvx.Abi.FileMode;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_fsutilx_test.go.

[Config(typeof(PortConfig))]
public class FsutilxBench
{
    private static readonly FileMode s_mode = new((ushort)(Linux.ModeRegular | 0x1a4));
    private Credentials _creds = null!;
    private ulong _i;

    private struct FixedSize : ISeekSize
    {
        public readonly Errno Size(out long size)
        {
            size = 1 << 20;
            return Errno.NOERRNO;
        }
    }

    [GlobalSetup]
    public void Setup() =>
        _creds = Credentials.NewUserCredentials(new KUID(1000), new KGID(1000), [], null, UserNamespace.NewRootUserNamespace());

    [Benchmark(Description = "Fsutilx/CheckGetXattr")]
    public Errno CheckGetXattr() => FsutilxPkg.CheckGetXattr(_creds, s_mode, new KUID(1000), new KGID(1000), "user.attr");

    [Benchmark(Description = "Fsutilx/SeekRegular")]
    public long SeekRegular()
    {
        var size = default(FixedSize);
        FsutilxPkg.SeekRegular((long)(_i++ & 1023), 100, Linux.SEEK_END, ref size, out long off);
        return off;
    }
}
