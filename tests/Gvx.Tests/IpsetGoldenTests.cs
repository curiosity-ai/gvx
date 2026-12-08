// Replays tests/golden/ipset/script.txt, written by oracle/golden_ipset.go from
// the real pkg/ipset: registry management, every set type with its create
// options, user space add, delete, and test, packet matches with counters and
// timeouts, listings that run while the sets change, and random operations.

using System.Globalization;
using Gvx.Ipset;
using static Gvx.Tests.TcpipGolden;
using IpsetAddr = Gvx.Ipset.Addr;
using IpsetC = Gvx.Ipset.Ipset;

namespace Gvx.Tests;

public sealed class IpsetGoldenTests
{
    private Registry _r = null!;
    private long _now;
    private Dump? _dump;

    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static long I(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static IpsetAddr A(string hex) => IpsetAddr.FromBytes(Unhex(hex));

    private static string AH(IpsetAddr a) => Hx(a.ToArray());

    private static string Err(IpsetError? e) => e is null ? "ok" : e.ToString();

    private static Dictionary<string, string> KV(IEnumerable<string> f)
    {
        var m = new Dictionary<string, string>();
        foreach (string kv in f)
        {
            int i = kv.IndexOf('=', StringComparison.Ordinal);
            if (i < 0)
            {
                m[kv] = "";
            }
            else
            {
                m[kv[..i]] = kv[(i + 1)..];
            }
        }
        return m;
    }

    private static Element ParseElem(IEnumerable<string> f)
    {
        var e = new Element { Name = "", NameRef = "", Comment = "" };
        foreach ((string k, string v) in KV(f))
        {
            switch (k)
            {
                case "ip": e.Has |= Present.HasIP; e.IP = A(v); break;
                case "ipto": e.Has |= Present.HasIPTo; e.IPTo = A(v); break;
                case "ip2": e.Has |= Present.HasIP2; e.IP2 = A(v); break;
                case "ip2to": e.Has |= Present.HasIP2To; e.IP2To = A(v); break;
                case "cidr": e.Has |= Present.HasCIDR; e.CIDR = (byte)U(v); break;
                case "cidr2": e.Has |= Present.HasCIDR2; e.CIDR2 = (byte)U(v); break;
                case "port": e.Has |= Present.HasPort; e.Port = (ushort)U(v); break;
                case "portto": e.Has |= Present.HasPortTo; e.PortTo = (ushort)U(v); break;
                case "proto": e.Has |= Present.HasProto; e.Proto = (byte)U(v); break;
                case "name": e.Has |= Present.HasName; e.Name = v; break;
                case "nameref": e.Has |= Present.HasNameRef; e.NameRef = v; break;
                case "cadt": e.Has |= Present.HasCadtFlags; e.CadtFlags = (uint)U(v); break;
                case "timeout": e.Has |= Present.HasTimeout; e.Timeout = (uint)U(v); break;
                case "pkts": e.Has |= Present.HasPackets; e.Packets = U(v); break;
                case "bytes": e.Has |= Present.HasBytes; e.Bytes = U(v); break;
                case "comment": e.Has |= Present.HasComment; e.Comment = v; break;
                case "mark": e.Has |= Present.HasSkbMark; e.SkbMark = U(v); break;
                case "prio": e.Has |= Present.HasSkbPrio; e.SkbPrio = (uint)U(v); break;
                case "queue": e.Has |= Present.HasSkbQueue; e.SkbQueue = (ushort)U(v); break;
            }
        }
        return e;
    }

    private static string FmtElem(in Element e) =>
        $"{{h={((uint)e.Has).ToString("x", CultureInfo.InvariantCulture)} ip={AH(e.IP)} ipto={AH(e.IPTo)} ip2={AH(e.IP2)} ip2to={AH(e.IP2To)} " +
        $"c={e.CIDR} c2={e.CIDR2} p={e.Port} pt={e.PortTo} pr={e.Proto} n=[{e.Name}] nr=[{e.NameRef}] cf={e.CadtFlags} t={e.Timeout} " +
        $"pk={e.Packets} b={e.Bytes} cm=[{e.Comment}] m={e.SkbMark} pri={e.SkbPrio} q={e.SkbQueue}}}";

    private static string FmtHead(in Head h) =>
        $"hash={B(h.HasHash)}/{h.HashSize}/{h.MaxElem}/{AH(h.Bitmask)}/{B(h.HasBitmask)} nm={h.Netmask} bucket={B(h.HasBucket)}/{h.BucketSize}/{h.InitVal} " +
        $"port={B(h.HasPort)}/{h.PortFrom}/{h.PortTo} size={B(h.HasSize)}/{h.Size} refs={h.References} mem={h.MemSize} elems={h.Elements} " +
        $"timeout={B(h.HasTimeout)}/{h.Timeout} cadt={h.CadtFlags}";

    private static string FmtInfo(in SetInfo i) => $"{i.Name}/{i.TypeName}/{i.Family}/{i.Revision}/{i.Index}";

    private static Packet ParsePkt(Dictionary<string, string> m) => new()
    {
        Family = (byte)U(m["fam"]),
        Src = A(m["src"]),
        Dst = A(m["dst"]),
        SrcPort = (ushort)U(m["sp"]),
        DstPort = (ushort)U(m["dp"]),
        Proto = (byte)U(m["proto"]),
        PortsOK = m["ok"] == "1",
        Len = (uint)U(m["len"]),
    };

    private static KOpt ParseOpt(Dictionary<string, string> m)
    {
        ulong N(string k) => m.TryGetValue(k, out string? v) ? U(v) : 0;
        var o = new KOpt { Dim = (byte)N("dim"), Flags = (uint)N("flags"), CmdFlags = (uint)N("cmd"), Timeout = IpsetC.NoTimeout };
        if (m.ContainsKey("timeout"))
        {
            o.Timeout = (uint)N("timeout");
        }
        o.PacketsOp = (byte)N("pop");
        o.PacketsValue = N("pval");
        o.BytesOp = (byte)N("bop");
        o.BytesValue = N("bval");
        return o;
    }

    private string Exec(string[] f)
    {
        switch (f[0])
        {
            case "reg":
                _now = 1_000_000_000;
                _r = Registry.NewRegistry((int)I(f[1]), () => _now);
                return _r.Len().ToString(CultureInfo.InvariantCulture);
            case "adv":
                _now += I(f[1]);
                return "ok";
            case "create":
            {
                var p = new CreateParams { Name = f[1], TypeName = f[2], Family = (byte)U(f[3]), Revision = (byte)U(f[4]), Exist = f[5] == "1" };
                foreach ((string k, string v) in KV(f[6..]))
                {
                    switch (k)
                    {
                        case "hashsize": p.Given |= CreateGiven.GivenHashSize; p.HashSize = (uint)U(v); break;
                        case "maxelem": p.Given |= CreateGiven.GivenMaxElem; p.MaxElem = (uint)U(v); break;
                        case "initval": p.Given |= CreateGiven.GivenInitVal; p.InitVal = (uint)U(v); break;
                        case "bucket": p.Given |= CreateGiven.GivenBucketSize; p.BucketSize = (byte)U(v); break;
                        case "netmask": p.Given |= CreateGiven.GivenNetmask; p.Netmask = (byte)U(v); break;
                        case "bitmask": p.Given |= CreateGiven.GivenBitmask; p.Bitmask = A(v); break;
                        case "timeout": p.Given |= CreateGiven.GivenTimeout; p.Timeout = (uint)U(v); break;
                        case "cadt": p.Given |= CreateGiven.GivenCadtFlags; p.CadtFlags = (uint)U(v); break;
                        case "pfrom": p.Given |= CreateGiven.GivenPortFrom; p.PortFrom = (ushort)U(v); break;
                        case "pto": p.Given |= CreateGiven.GivenPortTo; p.PortTo = (ushort)U(v); break;
                        case "size": p.Given |= CreateGiven.GivenSize; p.Size = (uint)U(v); break;
                    }
                }
                return Err(_r.Create(p));
            }
            case "destroy":
                return Err(_r.Destroy(f[1], f[2] == "1", f[3] == "1"));
            case "flush":
                return Err(_r.Flush(f[1], f[2] == "1"));
            case "rename":
                return Err(_r.Rename(f[1], f[2]));
            case "swap":
                return Err(_r.Swap(f[1], f[2]));
            case "lookup":
            {
                bool ok = _r.Lookup(f[1], out ushort id, out byte fam);
                return $"{id} {fam} {B(ok)}";
            }
            case "family":
            {
                bool ok = _r.Family(f[1], out byte fam);
                return $"{fam} {B(ok)}";
            }
            case "info":
            {
                IpsetError? err = _r.Info(f[1], out SetInfo i);
                return FmtInfo(i) + " " + Err(err);
            }
            case "nameof":
            {
                bool ok = _r.NameByIndex((ushort)U(f[1]), out string n);
                return $"[{n}] {B(ok)}";
            }
            case "len":
                return _r.Len().ToString(CultureInfo.InvariantCulture);
            case "getref":
                return B(_r.GetRef((ushort)U(f[1])));
            case "putref":
                _r.PutRef((ushort)U(f[1]));
                return "ok";
            case "uadt":
            {
                Element el = ParseElem(f[4..]);
                return _r.Uadt(f[1], (Adt)U(f[2]), el, (uint)U(f[3])).ToString(CultureInfo.InvariantCulture);
            }
            case "kt":
            case "ka":
            case "kd":
            {
                int i = Array.IndexOf(f, "|");
                Packet pkt = ParsePkt(KV(f[2..i]));
                KOpt o = ParseOpt(KV(f[(i + 1)..]));
                ushort id = (ushort)U(f[1]);
                int ret = f[0] switch
                {
                    "kt" => _r.Test(id, pkt, ref o),
                    "ka" => _r.Add(id, pkt, ref o),
                    _ => _r.Del(id, pkt, ref o),
                };
                return $"{ret} {o.SkbInfo.Mark}/{o.SkbInfo.MarkMask}/{o.SkbInfo.Prio}/{o.SkbInfo.Queue}";
            }
            case "dump":
            case "head":
            {
                IpsetError? err = _r.NewDump(f[1], f[2] == "1", out Dump? d);
                if (err is not null)
                {
                    return Err(err);
                }
                try
                {
                    var outs = new List<string>();
                    while (true)
                    {
                        err = d!.Next(out SetInfo info, out Head head, out bool ok);
                        if (err is not null)
                        {
                            outs.Add(Err(err));
                            break;
                        }
                        if (!ok)
                        {
                            break;
                        }
                        string line = FmtInfo(info) + " " + FmtHead(head);
                        if (f[0] == "dump")
                        {
                            Cursor c = d.Cursor()!;
                            while (c.Peek(out Element el))
                            {
                                line += " " + FmtElem(el);
                                c.Advance();
                            }
                        }
                        outs.Add(line);
                    }
                    string j = string.Join(" | ", outs);
                    return j.Length == 0 ? "-" : j;
                }
                finally
                {
                    d!.Close();
                }
            }
            case "dopen":
                return Err(_r.NewDump(f[1], f[2] == "1", out _dump));
            case "dnext":
            {
                IpsetError? err = _dump!.Next(out SetInfo info, out Head head, out bool ok);
                return $"{FmtInfo(info)} {FmtHead(head)} {B(ok)} {Err(err)}";
            }
            case "dpeek":
            {
                bool ok = _dump!.Cursor()!.Peek(out Element el);
                return $"{B(ok)} {FmtElem(el)}";
            }
            case "dadv":
                _dump!.Cursor()!.Advance();
                return "ok";
            case "drel":
                _dump!.Release();
                return "ok";
            case "dclose":
                _dump!.Close();
                return "ok";
            case "findtype":
            {
                IpsetError? err = IpsetC.FindType(f[1], (byte)U(f[2]), out byte lo, out byte hi);
                return $"{lo} {hi} {Err(err)}";
            }
            case "module":
            {
                Module m = Module.NewModule();
                m.SetMaxSets((int)I(f[1]));
                Registry r = Registry.ForStack(null, m);
                return $"{m.MaxSets()} {r.Len()}";
            }
        }
        throw new InvalidOperationException("unknown op " + f[0]);
    }

    [Fact]
    public void Script()
    {
        var handlers = new Dictionary<string, Handler>();
        foreach (string op in new[]
        {
            "reg", "adv", "create", "destroy", "flush", "rename", "swap", "lookup", "family", "info", "nameof", "len", "getref", "putref",
            "uadt", "kt", "ka", "kd", "dump", "head", "dopen", "dnext", "dpeek", "dadv", "drel", "dclose", "findtype", "module",
        })
        {
            handlers[op] = Exec;
        }
        Replay("ipset", "script.txt", 5000, handlers);
    }

    [Fact]
    public void PacketTestDoesNotAllocate()
    {
        Registry r = Registry.NewRegistry(IpsetC.DefaultMaxSets, () => 1_000_000_000);
        var p = new CreateParams
        {
            Name = "nets", TypeName = "hash:net", Family = IpsetC.FamilyIPv4, Revision = 7,
            Given = CreateGiven.GivenInitVal | CreateGiven.GivenCadtFlags, InitVal = 7, CadtFlags = IpsetC.CadtWithCounters,
        };
        Assert.Null(r.Create(p));
        ReadOnlySpan<byte> cidrs = [8, 16, 24, 32];
        for (int i = 0; i < 64; i++)
        {
            var e = new Element { Has = Present.HasIP | Present.HasCIDR, CIDR = cidrs[i % 4], IP = IpsetAddr.FromBytes([(byte)(10 + (i % 5)), (byte)i, 1, 2]) };
            Assert.Equal(0, r.Uadt("nets", Adt.AdtAdd, e, IpsetC.FlagExist));
        }
        Assert.True(r.Lookup("nets", out ushort id, out _));
        var miss = new Packet { Family = IpsetC.FamilyIPv4, Proto = 6, PortsOK = true, Len = 60, Src = IpsetAddr.FromBytes([99, 1, 2, 3]) };
        Packet hit = miss;
        hit.Src = IpsetAddr.FromBytes([10, 0, 0, 0]);
        var o = new KOpt { Dim = 1, Flags = IpsetC.KDimOneSrc, Timeout = IpsetC.NoTimeout };
        Assert.Equal(1, r.Test(id, hit, ref o) + r.Test(id, miss, ref o));
        long before = GC.GetAllocatedBytesForCurrentThread();
        int sum = 0;
        for (int i = 0; i < 1000; i++)
        {
            sum += r.Test(id, hit, ref o) + r.Test(id, miss, ref o);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(1000, sum);
        Assert.Equal(0, allocated);
    }
}
