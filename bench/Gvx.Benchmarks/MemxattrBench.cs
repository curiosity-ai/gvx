using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sentry.Vfs.Memxattr;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_memxattr_test.go.

[Config(typeof(PortConfig))]
public class MemxattrBench
{
    private static readonly FileMode s_mode = new((ushort)(Linux.ModeRegular | 0x1a4));
    private static readonly byte[] s_value = "value"u8.ToArray();
    private Credentials _creds = null!;
    private SimpleExtendedAttributes _x = null!;

    [GlobalSetup]
    public void Setup()
    {
        _creds = Credentials.NewRootCredentials(UserNamespace.NewRootUserNamespace());
        _x = new SimpleExtendedAttributes();
        for (int i = 0; i < 16; i++)
        {
            var opts = new SetXattrOptions { Name = $"user.attr{i}", Value = s_value };
            if (_x.SetXattr(_creds, s_mode, new KUID(0), new KGID(0), ref opts) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("SetXattr");
            }
        }
    }

    [Benchmark(Description = "Memxattr/GetXattr")]
    public int GetXattr()
    {
        var opts = new GetXattrOptions { Name = "user.attr7" };
        _x.GetXattr(_creds, s_mode, new KUID(0), opts, out ByteString v);
        return v.Length;
    }

    [Benchmark(Description = "Memxattr/SetXattr")]
    public Errno SetXattr()
    {
        var opts = new SetXattrOptions { Name = "user.attr3", Value = s_value };
        return _x.SetXattr(_creds, s_mode, new KUID(0), new KGID(0), ref opts);
    }
}
