using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_auth_test.go.

[Config(typeof(PortConfig))]
public class AuthBench
{
    private static readonly Capability[] s_caps = [Linux.CAP_SYS_ADMIN, Linux.CAP_SETUID, Linux.CAP_CHOWN, Linux.CAP_NET_ADMIN];
    private UserNamespace _root = null!;
    private UserNamespace _child = null!;
    private Credentials _cc = null!;

    [GlobalSetup]
    public void Setup()
    {
        _root = UserNamespace.NewRootUserNamespace();
        Credentials rc = Credentials.NewRootCredentials(_root);
        if (rc.NewChildUserNamespace(out UserNamespace? child) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewChildUserNamespace");
        }
        _child = child!;
        var es = new IDMapEntry[64];
        for (uint i = 0; i < 64; i++)
        {
            es[i] = new IDMapEntry(i * 1000, 100000 + (i * 2000), 500);
        }
        IContext ctx = AuthPkg.ContextWithCredentials(Context.Background(), rc);
        if (_child.SetUIDMap(ctx, es) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("SetUIDMap");
        }
        _cc = rc.ForkIntoUserNamespace(_child);
    }

    [Benchmark(Description = "Auth/IDMapLookup")]
    public ulong IDMapLookup()
    {
        ulong sum = 0;
        for (uint i = 0; i < 64; i++)
        {
            sum += _child.MapToKUID(new UID((i * 1000) + i)).Value;
            sum += _child.MapFromKUID(new KUID(100000 + (i * 2000) + i)).Value;
        }
        return sum;
    }

    [Benchmark(Description = "Auth/CapabilityCheck")]
    public ulong CapabilityCheck()
    {
        ulong sum = 0;
        foreach (Capability cp in s_caps)
        {
            if (_cc.HasCapabilityIn(cp, _child))
            {
                sum++;
            }
            if (_cc.HasCapabilityIn(cp, _root))
            {
                sum++;
            }
        }
        return sum;
    }
}
