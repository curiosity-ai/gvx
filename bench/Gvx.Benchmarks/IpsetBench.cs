// C# twin of oracle/bench_ipset_test.go: packet tests against a hash:net set
// of up to 256 networks with counters, one miss and one hit per operation.
using BenchmarkDotNet.Attributes;
using Gvx.Ipset;
using IpAddr = Gvx.Ipset.Addr;
using IpsetC = Gvx.Ipset.Ipset;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class IpsetBench
{
    private Registry _r = null!;
    private ushort _id;
    private Packet _miss;
    private Packet _hit;
    private KOpt _o;

    private static IpAddr V4(int a, int b, int c, int d) => IpAddr.FromBytes([(byte)a, (byte)b, (byte)c, (byte)d]);

    [GlobalSetup]
    public void Setup()
    {
        _r = Registry.NewRegistry(IpsetC.DefaultMaxSets, () => 1_000_000_000);
        var p = new CreateParams
        {
            Name = "nets", TypeName = "hash:net", Family = IpsetC.FamilyIPv4, Revision = 7,
            Given = CreateGiven.GivenInitVal | CreateGiven.GivenCadtFlags, InitVal = 0x1234, CadtFlags = IpsetC.CadtWithCounters,
        };
        if (_r.Create(p) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
        ReadOnlySpan<byte> cidrs = [8, 16, 24, 32];
        for (int i = 0; i < 256; i++)
        {
            var e = new Element { Has = Present.HasIP | Present.HasCIDR, CIDR = cidrs[i % 4], IP = V4(10 + (i % 7), i, i * 7, i * 13) };
            int ret = _r.Uadt("nets", Adt.AdtAdd, e, IpsetC.FlagExist);
            if (ret != 0)
            {
                throw new InvalidOperationException(ret.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        _r.Lookup("nets", out _id, out _);
        _miss = new Packet { Family = IpsetC.FamilyIPv4, Proto = 6, PortsOK = true, SrcPort = 1234, DstPort = 80, Len = 60, Src = V4(99, 1, 2, 3) };
        _hit = _miss;
        _hit.Src = V4(10, 0, 0, 0);
        _o = new KOpt { Dim = 1, Flags = IpsetC.KDimOneSrc, Timeout = IpsetC.NoTimeout };
        if (_r.Test(_id, _miss, ref _o) != 0 || _r.Test(_id, _hit, ref _o) != 1)
        {
            throw new InvalidOperationException("unexpected result");
        }
    }

    [Benchmark(Description = "IpsetHashNetTest")]
    public int HashNetTest() => _r.Test(_id, _miss, ref _o) + _r.Test(_id, _hit, ref _o);
}
