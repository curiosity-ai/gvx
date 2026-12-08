// Replays tests/golden/nftables/script.txt, written by oracle/golden_nftables.go
// from the real pkg/tcpip/nftables: tables, chains, rules from netlink
// expressions and from the rule interpreter, hook evaluation over packets
// built with the Go header package (register state shows in a probe packet),
// sets and their netlink dumps, compat revisions, and deep copies.

using System.Globalization;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Time;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Nftables;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using Table = Gvx.Tcpip.Nftables.Table;
using Chain = Gvx.Tcpip.Nftables.Chain;
using Rule = Gvx.Tcpip.Nftables.Rule;

namespace Gvx.Tests;

/// <summary>The deterministic byte stream of the oracle's nftRandReader.</summary>
internal sealed class NftRandStream(uint n) : Stream
{
    private uint _n = n;

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            _n = (_n * 1103515245) + 12345;
            buffer[i] = (byte)(_n >> 16);
        }
        return buffer.Length;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => 0; set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>A packet description of the script (the oracle's nftPktSpec).</summary>
internal sealed class NftPktSpec
{
    public byte[] Ll = [], Nh = [], Th = [], Pl = [];
    public int Net;
    public uint Tp, Nic, Mark;
    public byte Type;

    public static NftPktSpec Parse(IEnumerable<string> f)
    {
        var p = new NftPktSpec();
        foreach (string kv in f)
        {
            int eq = kv.IndexOf('=');
            string k = kv[..eq], v = kv[(eq + 1)..];
            switch (k)
            {
                case "ll": p.Ll = Unhex(v); break;
                case "nh": p.Nh = Unhex(v); break;
                case "th": p.Th = Unhex(v); break;
                case "pl": p.Pl = Unhex(v); break;
                case "net": p.Net = int.Parse(v, CultureInfo.InvariantCulture); break;
                case "tp": p.Tp = uint.Parse(v, CultureInfo.InvariantCulture); break;
                case "nic": p.Nic = uint.Parse(v, CultureInfo.InvariantCulture); break;
                case "mark": p.Mark = uint.Parse(v, CultureInfo.InvariantCulture); break;
                case "type": p.Type = byte.Parse(v, CultureInfo.InvariantCulture); break;
            }
        }
        return p;
    }

    public PacketBuffer Build()
    {
        byte[] data = [.. Ll, .. Nh, .. Th, .. Pl];
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(data) });
        if (Ll.Length > 0)
        {
            pkt.LinkHeader().Consume(Ll.Length, out _);
        }
        if (Nh.Length > 0)
        {
            pkt.NetworkHeader().Consume(Nh.Length, out _);
        }
        pkt.NetworkProtocolNumber = Net switch
        {
            4 => Header.IPv4ProtocolNumber,
            6 => Header.IPv6ProtocolNumber,
            _ => 0,
        };
        if (Th.Length > 0)
        {
            pkt.TransportHeader().Consume(Th.Length, out _);
        }
        pkt.TransportProtocolNumber = (TransportProtocolNumber)Tp;
        pkt.InputNICID = (NICID)Nic;
        pkt.Mark = Mark;
        pkt.PktType = (PacketType)Type;
        return pkt;
    }

    public static string Bytes(PacketBuffer pkt) =>
        $"{Hx(pkt.LinkHeader().Slice())}/{Hx(pkt.NetworkHeader().Slice())}/{Hx(pkt.TransportHeader().Slice())}/{Hx(pkt.Data().AsRange().ToSlice())}";
}

public sealed class NftablesGoldenTests
{
    private NFTables _nf = null!;
    private ManualClock _clk = null!;

    private static string Err(Syserr.AnnotatedError? e) => e is null ? "ok" : "err " + e;

    private static AddressFamily Fam(string s) => (AddressFamily)L(s);

    private static Dictionary<ushort, BytesView> Attrs(string s)
    {
        Assert.True(NftAttrs.NfParse(new AttrsView(Unhex(s)), out Dictionary<ushort, BytesView> m));
        return m;
    }

    private static string Msgs(MessageSet ms)
    {
        var parts = new List<string>();
        foreach (Message m in ms.Messages)
        {
            parts.Add(Hx(m.Finalize().Span));
        }
        string j = string.Join(",", parts);
        return $"multi={B(ms.Multi)} {(j.Length == 0 ? "-" : j)}";
    }

    private static string VerdictStr(Verdict v)
    {
        string c = ((int)v.Code).ToString(CultureInfo.InvariantCulture);
        return v.Chain is not null ? $"{c}:{v.Chain.GetName()}" : c;
    }

    private void NewState(uint seed)
    {
        _clk = ManualClock.NewManualClock();
        _clk.Advance(new Duration(1_700_000_000_123_456_789));
        NetStack s = NetStack.New(new Options
        {
            NetworkProtocols = [_ => new TnProtocol(Header.IPv4ProtocolNumber), _ => new TnProtocol(Header.IPv6ProtocolNumber)],
            Clock = _clk,
            RandSource = new SplitMixSource(7),
            SecureRNG = new MemoryStream(Enumerable.Repeat((byte)7, 64).ToArray()),
        });
        string[] names = ["lo", "eth0", "veth-with-a-very-long-name"];
        for (int i = 0; i < names.Length; i++)
        {
            var id = (NICID)(i + 1);
            var l = new ChanLink(new LinkAddress([2, 0, 0, 0, 0, (byte)id]), i == 0 ? LinkEndpointCapabilities.CapabilityLoopback : 0);
            Assert.Null(s.CreateNICWithOptions(id, l, new NICOptions { Name = names[i] }));
        }
        (int Nic, byte[] A, int P)[] addrs =
        [
            (1, [127, 0, 0, 1], 8),
            (2, [10, 0, 0, 1], 24),
            (3, [192, 168, 1, 1], 24),
            (1, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128),
            (2, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 64),
        ];
        foreach ((int nic, byte[] a, int p) in addrs)
        {
            NetworkProtocolNumber proto = a.Length == 16 ? Header.IPv6ProtocolNumber : Header.IPv4ProtocolNumber;
            Assert.Null(s.AddProtocolAddress((NICID)nic, new ProtocolAddress { Protocol = proto, AddressWithPrefix = new AddressWithPrefix(Address.AddrFromSlice(a), p) }, default));
        }
        static Subnet Net(byte[] a, int p) => new AddressWithPrefix(Address.AddrFromSlice(a), p).Subnet();
        s.SetRouteTable(
        [
            new TcpipRoute { Destination = Net([127, 0, 0, 0], 8), NIC = (NICID)1 },
            new TcpipRoute { Destination = Net([192, 168, 1, 0], 24), NIC = (NICID)3 },
            new TcpipRoute { Destination = Net([0, 0, 0, 0], 0), Gateway = Address.AddrFromSlice([10, 0, 0, 254]), NIC = (NICID)2 },
            new TcpipRoute { Destination = Net([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64), NIC = (NICID)2 },
        ]);
        _nf = NFTables.NewNFTables(s, _clk, new Rand.RNG(new NftRandStream(seed)));
    }

    private string GetTable(string f, string name, out Table? t)
    {
        Syserr.AnnotatedError? err = _nf.GetTable(Fam(f), name, 0, out t);
        return err is null ? "" : Err(err);
    }

    private string GetChain(string f, string tname, string cname, out Chain? c)
    {
        c = null;
        string res = GetTable(f, tname, out Table? t);
        if (t is null)
        {
            return res;
        }
        Syserr.AnnotatedError? err = t.GetChain(cname, out c);
        return err is null ? "" : Err(err);
    }

    private string Exec(string[] f)
    {
        switch (f[0])
        {
            case "new":
                NewState((uint)U(f[1]));
                return "ok";
            case "advance":
                _clk.Advance(new Duration(L(f[1])));
                return "ok";
            case "table":
            {
                Syserr.AnnotatedError? err = _nf.AddTable(Fam(f[1]), f[2], f[3] == "1", out Table? t);
                return err is not null ? Err(err) : $"ok {t!.GetHandle()}";
            }
            case "tabledel":
            {
                Syserr.AnnotatedError? err = _nf.DeleteTable(Fam(f[1]), f[2], out bool ok);
                return $"{B(ok)} {Err(err)}";
            }
            case "dormant":
            {
                string res = GetTable(f[1], f[2], out Table? t);
                if (t is null)
                {
                    return res;
                }
                t.SetDormant(f[3] == "1");
                Syserr.AnnotatedError? err = t.GetLinuxFlagSet(out uint flags);
                return $"{flags} {Err(err)} {B(t.IsDormant())}";
            }
            case "owner":
            {
                string res = GetTable(f[1], f[2], out Table? t);
                if (t is null)
                {
                    return res;
                }
                Syserr.AnnotatedError? err = t.SetOwner((uint)U(f[3]));
                t.GetLinuxUserFlagSet(out byte uf);
                return $"{Err(err)} {uf} {B(t.HasOwner())} {t.GetOwner()}";
            }
            case "gettable":
            {
                Syserr.AnnotatedError? err = _nf.GetTable(Fam(f[1]), f[2], (uint)U(f[3]), out Table? t);
                return err is not null ? Err(err) : $"ok {t!.GetName()} {t.GetHandle()}";
            }
            case "tablebyhandle":
            {
                Syserr.AnnotatedError? err = _nf.GetTableByHandle(Fam(f[1]), U(f[2]), (uint)U(f[3]), out Table? t);
                return err is not null ? Err(err) : $"ok {t!.GetName()}";
            }
            case "chain":
            {
                string res = GetTable(f[1], f[2], out Table? t);
                if (t is null)
                {
                    return res;
                }
                BaseChainInfo? info = null;
                if (f.Length > 8)
                {
                    var hook = (NFHook)U(f[9]);
                    Priority prio;
                    if (long.TryParse(f[10], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n))
                    {
                        prio = Priority.NewIntPriority(n);
                    }
                    else
                    {
                        Syserr.AnnotatedError? perr = Priority.NewStandardPriority(f[10], Fam(f[1]), hook, out prio);
                        if (perr is not null)
                        {
                            return Err(perr);
                        }
                    }
                    info = BaseChainInfo.NewBaseChainInfo((BaseChainType)L(f[8]), hook, prio, "", false);
                }
                byte[]? udata = f[7] == "-" ? null : Unhex(f[7]);
                Syserr.AnnotatedError? err = _nf.AddChainToTable(t, f[3], info, "", f[4] == "1", (uint)U(f[5]), udata, (byte)U(f[6]), out Chain? c);
                return err is not null ? Err(err) : $"ok {c!.GetHandle()} {B(c.IsBaseChain())} {B(c.HasUserData())}";
            }
            case "chaindel":
            {
                string res = GetTable(f[1], f[2], out Table? t);
                if (t is null)
                {
                    return res;
                }
                Syserr.AnnotatedError? err = _nf.DeleteChainFromTable(t, f[3], out bool ok);
                return $"{B(ok)} {Err(err)} {t.ChainCount()}";
            }
            case "chainrename":
            {
                string res = GetTable(f[1], f[2], out Table? t);
                if (t is null)
                {
                    return res;
                }
                Syserr.AnnotatedError? err = t.GetChain(f[3], out Chain? c);
                return err is not null ? Err(err) : Err(t.RenameChain(c!, f[4]));
            }
            case "chainpolicy":
            {
                string res = GetChain(f[1], f[2], f[3], out Chain? c);
                return c is null ? res : Err(c.SetPolicy((byte)U(f[4])));
            }
            case "chaincounter":
            {
                string res = GetChain(f[1], f[2], f[3], out Chain? c);
                if (c is null)
                {
                    return res;
                }
                Syserr.AnnotatedError? err = NFTables.ParseChainCounter(new BytesView(Unhex(f[4])), out ChainCounter? cnt);
                if (err is not null)
                {
                    return Err(err);
                }
                c.SetCounter(cnt);
                return "ok";
            }
            case "rule":
            case "irule":
            {
                string res = GetChain(f[1], f[2], f[3], out Chain? c);
                if (c is null)
                {
                    return res;
                }
                Rule? r;
                if (f[0] == "irule")
                {
                    Syserr.AnnotatedError? err = NftInterp.InterpretRule(System.Text.Encoding.UTF8.GetString(Unhex(f[5])), out r);
                    if (err is not null)
                    {
                        return Err(err);
                    }
                }
                else
                {
                    Syserr.AnnotatedError? err = NFTables.ParseNestedExprs(new AttrsView(Unhex(f[5])), 128, out List<ExprInfo>? infos);
                    if (err is not null)
                    {
                        return Err(err);
                    }
                    r = new Rule();
                    foreach (ExprInfo info in infos ?? [])
                    {
                        err = r.AddOpFromExprInfo(_nf, c.GetTable()!, info);
                        if (err is not null)
                        {
                            return Err(err);
                        }
                    }
                }
                Syserr.AnnotatedError? rerr = c.RegisterRule(r!, (int)L(f[4]));
                return rerr is not null ? Err(rerr) : $"ok {r!.GetHandle()}";
            }
            case "ruledel":
            {
                var ms = new MessageSet((int)L(f[3]), 1);
                return Err(_nf.DeleteRule(Attrs(f[4]), Fam(f[1]), new NfTableMsgType((ushort)U(f[2])), ms));
            }
            case "rulebyhandle":
            {
                string res = GetChain(f[1], f[2], f[3], out Chain? c);
                if (c is null)
                {
                    return res;
                }
                Syserr.AnnotatedError? err = c.GetRuleByHandle(U(f[4]), out Rule? r);
                if (err is not null)
                {
                    return Err(err);
                }
                err = c.GetRuleIndex(r!, out int idx);
                return $"ok {r!.GetHandle()} {idx} {Err(err)}";
            }
            case "dump":
            {
                string res = GetChain(f[1], f[2], f[3], out Chain? c);
                if (c is null)
                {
                    return res;
                }
                var parts = new List<string>();
                if (c.Counter() is { } cnt)
                {
                    (ulong b, ulong p) = cnt.Value();
                    parts.Add($"counter={b}/{p}");
                }
                parts.Add($"use={c.GetChainUse()}");
                foreach (Rule r in c.GetRules())
                {
                    var ops = new List<string> { $"#{r.GetHandle()}" };
                    foreach (Operation op in r.GetOperations())
                    {
                        Syserr.AnnotatedError? err = op.Dump(out byte[]? d);
                        string s = d is null ? "nil" : Hx(d);
                        if (err is not null)
                        {
                            s = Err(err);
                        }
                        ops.Add(op.GetExprName() + ":" + s);
                    }
                    parts.Add(string.Join(",", ops));
                }
                return string.Join(" ", parts);
            }
            case "eval":
            case "check":
            {
                PacketBuffer pkt = NftPktSpec.Parse(f[4..]).Build();
                try
                {
                    AddressFamily fam = Fam(f[1]);
                    var hook = (NFHook)U(f[2]);
                    var outNic = (NICID)U(f[3]);
                    if (f[0] == "check")
                    {
                        bool ok = hook switch
                        {
                            NFHook.NFPrerouting => _nf.CheckPrerouting(pkt, null, fam),
                            NFHook.NFInput => _nf.CheckInput(pkt, null, fam),
                            NFHook.NFForward => _nf.CheckForward(pkt, null, outNic, fam),
                            NFHook.NFOutput => _nf.CheckOutput(pkt, null, outNic, fam),
                            NFHook.NFPostrouting => _nf.CheckPostrouting(pkt, null, outNic, fam),
                            NFHook.NFIngress => _nf.CheckIngress(pkt, null, fam),
                            NFHook.NFEgress => _nf.CheckEgress(pkt, null, outNic, fam),
                            _ => false,
                        };
                        return $"{B(ok)} {NftPktSpec.Bytes(pkt)}";
                    }
                    Syserr.AnnotatedError? err = _nf.EvaluateHook(fam, hook, pkt, null, outNic, out Verdict v);
                    return err is not null ? Err(err) : $"{VerdictStr(v)} {NftPktSpec.Bytes(pkt)} type={(byte)pkt.PktType}";
                }
                finally
                {
                    pkt.DecRef();
                }
            }
            case "newset":
                return Err(_nf.NewSet(Attrs(f[4]), Fam(f[1]), (ushort)U(f[2]), new MessageSet((int)L(f[3]), 1)));
            case "newelems":
                return Err(_nf.NewSetElements(new AttrsView(Unhex(f[3])), Fam(f[1]), (ushort)U(f[2]), new MessageSet(0, 1)));
            case "delelems":
                return Err(_nf.DeleteSetElements(new AttrsView(Unhex(f[4])), Fam(f[1]), (ushort)U(f[2]), new NfTableMsgType((ushort)U(f[3])), new MessageSet(0, 1)));
            case "getset":
            case "getelems":
            {
                var ms = new MessageSet(0, 1);
                Syserr.AnnotatedError? err = f[0] == "getset"
                    ? _nf.GetSet(Attrs(f[3]), Fam(f[1]), (ushort)U(f[2]), ms)
                    : _nf.GetSetElements(Attrs(f[3]), Fam(f[1]), (ushort)U(f[2]), ms);
                return err is not null ? Err(err) : Msgs(ms);
            }
            case "compat":
            {
                var ms = new MessageSet(0, 1);
                var hdr = new NetlinkMessageHeader { Type = (ushort)U(f[2]), Seq = (uint)U(f[3]) };
                Syserr.AnnotatedError? err = _nf.ProcessCompatMessage(hdr, ms, Attrs(f[4]), Fam(f[1]));
                return err is not null ? Err(err) : Msgs(ms);
            }
            case "copy":
                _nf = _nf.DeepCopy();
                return "ok";
            case "flush":
                return Err(_nf.Flush(Fam(f[1]), Attrs(f[3]), (uint)U(f[2])));
            case "flushaf":
                return Err(_nf.FlushAddressFamily(Fam(f[1])));
            case "prune":
                _nf.PruneUnused();
                return "ok";
            case "commit":
            {
                var chains = new List<Chain>();
                foreach (string name in f[3..])
                {
                    string res = GetChain(f[1], f[2], name, out Chain? c);
                    if (c is null)
                    {
                        return res;
                    }
                    chains.Add(c);
                }
                return Err(_nf.CanCommitChains(chains));
            }
            case "chainid":
            {
                string res = GetTable(f[1], f[2], out Table? t);
                if (t is null)
                {
                    return res;
                }
                Syserr.AnnotatedError? err = t.GetChain(f[3], out Chain? c);
                if (err is not null)
                {
                    return Err(err);
                }
                t.RegisterChainID((uint)U(f[4]), c!);
                return "ok";
            }
            case "stdprio":
            {
                Syserr.AnnotatedError? err = Priority.NewStandardPriority(f[1], Fam(f[2]), (NFHook)U(f[3]), out Priority p);
                return err is not null ? Err(err) : $"{p.GetValue()} {p}";
            }
            case "linuxhook":
            {
                Syserr.AnnotatedError? err = Nft.StackHook(Fam(f[1]), (uint)U(f[3]), out NFHook hk);
                return $"{B(Nft.ValidLinuxHook(Fam(f[1]), (BaseChainType)L(f[2]), (uint)U(f[3])))} {(int)hk} {Err(err)}";
            }
            case "parseexpr":
            {
                Syserr.AnnotatedError? err = NFTables.ParseNestedExprs(new AttrsView(Unhex(f[2])), (int)L(f[1]), out List<ExprInfo>? infos);
                if (err is not null)
                {
                    return Err(err);
                }
                string j = string.Join(",", (infos ?? []).Select(i => i.ExprName + ":" + Hx(i.ExprData.Bytes.Span)));
                return j.Length == 0 ? "-" : j;
            }
            case "genid":
                _nf.SetGenID((uint)U(f[1]));
                return $"{_nf.GetGenID()} {_nf.TableCount()}";
        }
        throw new InvalidOperationException("unknown op " + f[0]);
    }

    [Fact]
    public void Script()
    {
        NftClock.ZoneOverride = TimeZoneInfo.Utc;
        Nft.EnableNFTables();
        var handlers = new Dictionary<string, Handler>();
        foreach (string op in new[]
        {
            "new", "advance", "table", "tabledel", "dormant", "owner", "gettable", "tablebyhandle", "chain", "chaindel", "chainrename",
            "chainpolicy", "chaincounter", "rule", "irule", "ruledel", "rulebyhandle", "dump", "eval", "check", "newset", "newelems",
            "delelems", "getset", "getelems", "compat", "copy", "flush", "flushaf", "prune", "commit", "chainid", "stdprio", "linuxhook",
            "parseexpr", "genid",
        })
        {
            handlers[op] = Exec;
        }
        Replay("nftables", "script.txt", 10000, handlers);
    }
}

/// <summary>Allocation checks for hook evaluation, the hot path of nftables.</summary>
public sealed class NftablesAllocTests
{
    private static void Check(Syserr.AnnotatedError? err) => Assert.True(err is null, err?.ToString());

    private static PacketBuffer TcpSyn(ushort dport)
    {
        byte[] pl = "hello"u8.ToArray();
        var nh = new byte[Header.IPv4MinimumSize];
        new IPv4(nh).Encode(new IPv4Fields
        {
            TotalLength = (ushort)(Header.IPv4MinimumSize + Header.TCPMinimumSize + pl.Length),
            TTL = 64,
            Protocol = 6,
            SrcAddr = Address.AddrFrom4(10, 0, 0, 2),
            DstAddr = Address.AddrFrom4(10, 0, 0, 1),
        });
        var th = new byte[Header.TCPMinimumSize];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(th, 40000);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(th.AsSpan(2), dport);
        th[12] = 5 << 4;
        th[13] = 0x02;
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData([.. nh, .. th, .. pl]) });
        pkt.NetworkHeader().Consume(nh.Length, out _);
        pkt.NetworkProtocolNumber = Header.IPv4ProtocolNumber;
        pkt.TransportHeader().Consume(th.Length, out _);
        pkt.TransportProtocolNumber = Header.TCPProtocolNumber;
        return pkt;
    }

    [Fact]
    public void EvaluateHookDoesNotAllocate()
    {
        var nf = NFTables.NewNFTables(null, ManualClock.NewManualClock(), new Gvx.Rand.RNG(new MemoryStream(new byte[1 << 12])));
        Check(nf.AddTable(AddressFamily.IP, "filter", false, out Table? tab));
        Check(nf.AddChainToTable(tab!, "input",
            BaseChainInfo.NewBaseChainInfo(BaseChainType.BaseChainTypeFilter, NFHook.NFInput, Priority.NewIntPriority(0), "", false),
            "", false, 0, null, Linux.NF_ACCEPT, out Chain? ch));
        // The interpreter reads values as little-endian 32-bit words, as nft --debug prints them.
        string[] rules =
        [
            "[ payload load 1b @ network header + 9 => reg 1 ]\n[ cmp eq reg 1 0x06 ]\n[ payload load 2b @ transport header + 2 => reg 2 ]\n[ cmp eq reg 2 0x1600 ]\n[ immediate reg 0 accept ]",
            "[ payload load 4b @ network header + 12 => reg 1 ]\n[ bitwise reg 1 = ( reg 1 & 0x00ffffff ) ^ 0x00000000 ]\n[ cmp eq reg 1 0x0000000a ]\n[ counter pkts 0 bytes 0 ]",
            "[ meta load len => reg 9 ]\n[ cmp gte reg 9 0x00000001 ]\n[ payload load 2b @ transport header + 2 => reg 10 ]\n[ cmp eq reg 10 0x901f ]\n[ immediate reg 0 drop ]",
        ];
        foreach (string text in rules)
        {
            Check(NftInterp.InterpretRule(text, out Rule? r));
            Check(ch!.RegisterRule(r!, -1));
        }
        PacketBuffer pkt = TcpSyn(8080);
        try
        {
            Check(nf.EvaluateHook(AddressFamily.IP, NFHook.NFInput, pkt, null, 0, out Verdict v));
            Assert.Equal((uint)Linux.NF_DROP, v.Code);
            long before = GC.GetAllocatedBytesForCurrentThread();
            uint code = 0;
            for (int i = 0; i < 1000; i++)
            {
                nf.EvaluateHook(AddressFamily.IP, NFHook.NFInput, pkt, null, 0, out v);
                code |= v.Code;
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.Equal((uint)Linux.NF_DROP, code);
            Assert.Equal(0, allocated);
        }
        finally
        {
            pkt.DecRef();
        }
    }
}
