using System.Text;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Time;
using static Gvx.Tcpip.Header.Header;
using static Gvx.Tests.TcpipGolden;
using SeqSize = Gvx.Tcpip.Seqnum.Size;
using SeqValue = Gvx.Tcpip.Seqnum.Value;

namespace Gvx.Tests;

/// <summary>Replays the pkg/tcpip/header golden files in tests/golden/tcpip.</summary>
public sealed class TcpipHeaderGoldenTests
{
    private sealed class FixedClock(long ms) : IClock
    {
        public DateTime Now() => DateTime.UnixEpoch.AddMilliseconds(ms);

        public MonotonicTime NowMonotonic() => default;

        public Gvx.Tcpip.ITimer AfterFunc(Duration d, Action f) => throw new NotSupportedException();
    }

    private static string AddrClass(Address a)
    {
        var b = new StringBuilder();
        b.Append($"{B(IsV4LinkLocalUnicastAddress(a))} {B(IsV4LinkLocalMulticastAddress(a))} {B(IsV4MulticastAddress(a))} {B(IsV4LoopbackAddress(a))} ");
        b.Append($"{B(IsV6MulticastAddress(a))} {B(IsV6UnicastAddress(a))} {B(IsV4MappedAddress(a))} {B(IsV6LinkLocalUnicastAddress(a))} ");
        b.Append($"{B(IsV6LinkLocalMulticastAddress(a))} {B(IsV6LoopbackAddress(a))}");
        Error? err = ScopeForIPv6Address(a, out IPv6AddressScope scope);
        b.Append(err is not null ? $" scope-err {err}" : $" scope {(long)scope}");
        if (a.Len() == 16)
        {
            b.Append($" {B(IsSolicitedNodeAddr(a))} {SolicitedNodeAddr(a)} {(byte)V6MulticastScope(a)}");
            if (IsV6MulticastAddress(a))
            {
                b.Append($" {EthernetAddressFromMulticastIPv6Address(a)}");
            }
        }
        else if (a.Len() == 4 && IsV4MulticastAddress(a))
        {
            b.Append($" {EthernetAddressFromMulticastIPv4Address(a)}");
        }
        return b.ToString();
    }

    private static IPv4SerializableOption[]? IPv4Spec(string s)
    {
        if (s == "-")
        {
            return null;
        }
        return s.Split(',').Select<string, IPv4SerializableOption>(t => t switch
        {
            "ra" => new IPv4SerializableRouterAlertOption(),
            "nop" => new IPv4SerializableNOPOption(),
            "end" => new IPv4SerializableListEndOption(),
            _ => new IPv4SerializableExperimentOption { Tag = (ushort)L(t[3..]) },
        }).ToArray();
    }

    private static string IPv4OptionItems(byte[] opts)
    {
        var items = new List<string>();
        IPv4OptionIterator it = new IPv4Options(opts).MakeIterator();
        bool ok = true;
        for (int k = 0; k < 64; k++)
        {
            IPv4OptParameterProblem? pp = it.Next(out IPv4Option opt, out bool done);
            if (pp is { } p)
            {
                items.Add($"pp:{p.Pointer}:{B(p.NeedICMP)}@{it.ErrCursor}");
                ok = false;
                break;
            }
            if (done)
            {
                items.Add("done");
                break;
            }
            string s;
            switch (opt.Kind)
            {
                case IPv4OptionKind.Timestamp:
                {
                    IPv4OptionTimestamp o = opt.AsTimestamp();
                    s = $"ts:{o.Size()}:{o.Pointer()}:{(byte)o.Flags()}:{o.Overflow()}:{Hx(o.Contents())}";
                    break;
                }
                case IPv4OptionKind.RecordRoute:
                {
                    IPv4OptionRecordRoute o = opt.AsRecordRoute();
                    s = $"rr:{o.Size()}:{o.Pointer()}:{Hx(o.Contents())}";
                    break;
                }
                case IPv4OptionKind.RouterAlert:
                {
                    IPv4OptionRouterAlert o = opt.AsRouterAlert();
                    s = $"ra:{o.Size()}:{o.Value()}";
                    break;
                }
                case IPv4OptionKind.Experiment:
                {
                    IPv4OptionExperiment o = opt.AsExperiment();
                    s = $"ex:{o.Size()}:{o.Value()}:{Hx(o.Contents())}";
                    break;
                }
                default:
                    s = $"g:{(byte)opt.Type()}:{opt.Size()}:{Hx(opt.Contents())}";
                    break;
            }
            items.Add($"{s}@{it.ErrCursor}");
        }
        if (ok)
        {
            IPv4OptionIterator rb = new IPv4Options(opts).MakeIterator();
            while (true)
            {
                rb.Next(out IPv4Option opt, out bool done);
                if (done)
                {
                    break;
                }
                if (opt.Kind == IPv4OptionKind.Generic && opt.Type() <= IPv4OptionType.IPv4OptionNOPType)
                {
                    rb.PushNOPOrEnd(opt.Type());
                    continue;
                }
                IPv4Options rep = rb.InitReplacement(opt);
                rb.ConsumeBuffer(rep.Length);
            }
            items.Add("rb:" + Hx(rb.Finalize().AsSpan()));
        }
        return Join(" ", items);
    }

    [Fact]
    public void IPv4()
    {
        Replay("ipv4.txt", 2000, new()
        {
            ["cls"] = f => AddrClass(Addr(f[1])),
            ["e4"] = f =>
            {
                var fields = new IPv4Fields
                {
                    TOS = (byte)L(f[1]), TotalLength = (ushort)L(f[2]), ID = (ushort)L(f[3]), Flags = (byte)L(f[4]), FragmentOffset = (ushort)L(f[5]),
                    TTL = (byte)L(f[6]), Protocol = (byte)L(f[7]), Checksum = (ushort)L(f[8]), SrcAddr = Addr(f[9]), DstAddr = Addr(f[10]), Options = IPv4Spec(f[11]),
                };
                byte[] b = new byte[IPv4MaximumHeaderSize];
                new IPv4(b).Encode(fields);
                return $"{fields.Options.Length()} {Hx(b)}";
            },
            ["p4"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var h = new IPv4(b);
                bool valid = h.IsValid(b.Length);
                string s = B(valid);
                if (valid)
                {
                    s += $" {h.HeaderLength()} {h.ID()} {h.Protocol()} {h.Flags()} {B(h.More())} {h.TTL()} {h.FragmentOffset()} {h.TotalLength()} {h.Checksum()}" +
                        $" {h.SourceAddress()} {h.DestinationAddress()} {h.TOS().Tos} {h.PayloadLength()} {h.CalculateChecksum()} {IPVersion(b)} {B(h.IsChecksumValid())}" +
                        $" {Hx(h.Payload())} {Hx(h.Options().AsSpan())} {(uint)h.TransportProtocol()}";
                }
                return s;
            },
            ["o4"] = f => IPv4OptionItems(Unhex(f[1])),
            ["u4"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var h = new IPv4(b);
                h.SetSourceAddressWithChecksumUpdate(Addr(f[2]));
                h.SetDestinationAddressWithChecksumUpdate(Addr(f[3]));
                return $"{Hx(b)} {B(h.IsChecksumValid())}";
            },
            ["ep4"] = f =>
            {
                byte[] b = Unhex(f[1]);
                new IPv4(b).EncodePartial((ushort)L(f[2]), (ushort)L(f[3]));
                return Hx(b);
            },
            ["ts"] = f =>
            {
                byte[] o = Unhex(f[1]);
                var ts = new IPv4OptionTimestamp(o);
                byte ovf = ts.IncOverflow();
                ts.UpdateTimestamp(Addr(f[2]), new FixedClock(L(f[3])));
                return $"{ovf} {Hx(o)}";
            },
            ["rr"] = f =>
            {
                byte[] o = Unhex(f[1]);
                new IPv4OptionRecordRoute(o).StoreAddress(Addr(f[2]));
                return Hx(o);
            },
        });
    }

    private static IPv6SerializableExtHdr[]? IPv6Spec(string s)
    {
        if (s == "-")
        {
            return null;
        }
        var list = new List<IPv6SerializableExtHdr>();
        foreach (string t in s.Split(','))
        {
            string[] p = t.Split(':');
            switch (p[0])
            {
                case "hbh":
                    list.Add(new IPv6SerializableHopByHopExtHdr(p[1].Length == 0
                        ? []
                        : p[1].Split('/').Select(v => (IPv6SerializableHopByHopOption)new IPv6RouterAlertOption { Value = (IPv6RouterAlertValue)L(v) }).ToArray()));
                    break;
                case "exp":
                    list.Add(new IPv6ExperimentExtHdr((ushort)L(p[1])));
                    break;
                default:
                    list.Add(new IPv6SerializableFragmentExtHdr { FragmentOffset = (ushort)L(p[1]), M = Bool(p[2]), Identification = (uint)U(p[3]) });
                    break;
            }
        }
        return [.. list];
    }

    private static string IPv6OptionItems(IPv6OptionsExtHdrOptionsIterator it)
    {
        var items = new List<string>();
        for (int k = 0; k < 64; k++)
        {
            GoError? err = it.Next(out IPv6ExtHdrOption? opt, out bool done);
            if (err is not null)
            {
                items.Add($"oerr={err.Message}@{it.OptionOffset()}");
                break;
            }
            if (done)
            {
                items.Add($"odone@{it.OptionOffset()}");
                break;
            }
            switch (opt)
            {
                case IPv6RouterAlertOption ra:
                    items.Add($"ra={(ushort)ra.Value}/{(long)ra.UnknownAction()}@{it.OptionOffset()}");
                    break;
                case IPv6UnknownExtHdrOption u:
                    items.Add($"unk={(byte)u.Identifier}/{(long)u.UnknownAction()}/{Hx(u.Data.Span)}@{it.OptionOffset()}");
                    break;
            }
        }
        return Join(",", items);
    }

    private static string IPv6PayloadItems(byte next, byte[] payload) =>
        IPv6PayloadItems(MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)next, payload));

    private static string IPv6PayloadItems(IPv6PayloadIterator it)
    {
        var items = new List<string>();
        for (int k = 0; k < 64; k++)
        {
            GoError? err = it.Next(out IPv6PayloadHeader? h, out bool done);
            string pos = $"@{it.HeaderOffset()}/{it.ParseOffset()}/{(byte)it.NextHeaderIdentifier()}";
            if (err is not null)
            {
                items.Add("err:" + err.Message + pos);
                break;
            }
            if (done)
            {
                items.Add("done" + pos);
                break;
            }
            string s = h switch
            {
                IPv6HopByHopOptionsExtHdr x => "hbh:" + IPv6OptionItems(x.Iter()),
                IPv6DestinationOptionsExtHdr x => "dst:" + IPv6OptionItems(x.Iter()),
                IPv6RoutingExtHdr x => $"rt:{x.SegmentsLeft()}:{Hx(x.Buf.Span)}",
                IPv6FragmentExtHdr x => $"frag:{x.FragmentOffset()}:{B(x.More())}:{x.ID()}:{B(x.IsAtomic())}",
                IPv6ExperimentExtHdr x => $"exp:{x.Value}",
                IPv6RawPayloadHeader x => $"raw:{(byte)x.Identifier}:{Hx(x.Buf.Span)}",
                _ => $"unknown {h}",
            };
            items.Add(s + pos);
            h!.Release();
        }
        it.Release();
        return Join(" | ", items);
    }

    /// <summary>
    /// Replays the "it6" lines of ipv6.txt through the buffer.Buffer overload,
    /// with the payload split into one to four views.
    /// </summary>
    [Fact]
    public void IPv6PayloadIteratorOverBuffer()
    {
        var failures = new List<string>();
        int count = 0;
        foreach (string line in Golden.Lines("tcpip", "ipv6.txt"))
        {
            if (!line.StartsWith("it6 ", StringComparison.Ordinal))
            {
                continue;
            }
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = line[..sep].Split(' ');
            byte[] payload = Unhex(f[2]);
            int views = 1 + count % 4;
            Gvx.Buffer buf = default;
            int at = 0;
            for (int v = 0; v < views; v++)
            {
                int end = v == views - 1 ? payload.Length : Math.Min(payload.Length, at + (payload.Length / views));
                if (end > at)
                {
                    buf.Append(View.NewWithData(payload.AsSpan(at, end - at)));
                }
                at = end;
            }
            string got = IPv6PayloadItems(MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)L(f[1]), buf));
            if (got != line[(sep + 4)..] && failures.Count < 5)
            {
                failures.Add($"{line[..sep]} views={views}\n  want: {line[(sep + 4)..]}\n  got:  {got}");
            }
            count++;
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
        Assert.True(count >= 500, $"only {count} it6 lines");
    }

    [Fact]
    public void IPv6()
    {
        Replay("ipv6.txt", 1500, new()
        {
            ["e6"] = f =>
            {
                var fields = new IPv6Fields
                {
                    TrafficClass = (byte)L(f[1]), FlowLabel = (uint)U(f[2]), PayloadLength = (ushort)L(f[3]), TransportProtocol = (TransportProtocolNumber)L(f[4]),
                    HopLimit = (byte)L(f[5]), SrcAddr = Addr(f[6]), DstAddr = Addr(f[7]), ExtensionHeaders = IPv6Spec(f[8]),
                };
                byte[] b = new byte[IPv6MinimumSize + fields.ExtensionHeaders.Length()];
                new IPv6(b).Encode(fields);
                return $"{fields.ExtensionHeaders.Length()} {Hx(b)}";
            },
            ["p6"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var h = new IPv6(b);
                bool valid = h.IsValid(b.Length);
                string s = B(valid);
                if (b.Length >= IPv6MinimumSize)
                {
                    (byte tc, uint fl) = h.TOS();
                    bool ok = h.TryParseTransportProtocol(out TransportProtocolNumber proto);
                    s += $" {h.PayloadLength()} {h.NextHeader()} {h.HopLimit()} {tc} {fl} {h.SourceAddress()} {h.DestinationAddress()} {(uint)h.TransportProtocol()} {(uint)proto} {B(ok)} {h.Checksum()} {IPVersion(b)}";
                    if (valid)
                    {
                        s += $" {Hx(h.Payload())}";
                    }
                }
                return s;
            },
            ["it6"] = f => IPv6PayloadItems((byte)L(f[1]), Unhex(f[2])),
            ["ll"] = f =>
            {
                var mac = new LinkAddress(Unhex(f[1]));
                return $"{LinkLocalAddr(mac)} {Hx(EthernetAddressToModifiedEUI64(mac))}";
            },
            ["opaque"] = f =>
            {
                byte[] name = Unhex(f[1]);
                byte dad = (byte)L(f[2]);
                byte[] key = Unhex(f[3]);
                Subnet sub = new AddressWithPrefix(Addr(f[4]), (int)L(f[5])).Subnet();
                byte[] outb = AppendOpaqueInterfaceIdentifier(Unhex(f[6]), sub, name, dad, key);
                return $"{Hx(outb)} {LinkLocalAddrWithOpaqueIID(name, dad, key)}";
            },
            ["tmp"] = f =>
            {
                byte[] hist = new byte[IIDSize];
                InitialTempIID(hist, Unhex(f[1]), (NICID)L(f[2]));
                string h0 = Hx(hist);
                AddressWithPrefix awp = GenerateTempIPv6SLAACAddr(hist, Addr(f[3]));
                return $"{h0} {awp} {Hx(hist)}";
            },
            ["f6"] = f =>
            {
                var x = new IPv6Fragment(Unhex(f[1]));
                return $"{B(x.IsValid())} {x.NextHeader()} {x.FragmentOffset()} {B(x.More())} {x.ID()} {Hx(x.Payload())} {(uint)x.TransportProtocol()}";
            },
        });
    }

    private static string TcpOptsDump(in TCPOptions o)
    {
        string s = $"ts={B(o.TS)}/{o.TSVal}/{o.TSEcr} sack=";
        if (o.SACKBlocks.IsNil)
        {
            return s + "nil";
        }
        var parts = new List<string>();
        foreach (SACKBlock b in o.SACKBlocks.ToArray()!)
        {
            parts.Add($"{b.Start}-{b.End}");
        }
        return s + "[" + Join(",", parts) + "]";
    }

    private static string SynDump(TCPSynOptions o) => $"mss={o.MSS} ws={o.WS} ts={B(o.TS)}/{o.TSVal}/{o.TSEcr} sackp={B(o.SACKPermitted)}";

    [Fact]
    public void TCP()
    {
        Replay("tcp.txt", 2000, new()
        {
            ["et"] = f =>
            {
                var t = new TCPFields
                {
                    SrcPort = (ushort)L(f[1]), DstPort = (ushort)L(f[2]), SeqNum = (uint)U(f[3]), AckNum = (uint)U(f[4]), DataOffset = (byte)L(f[5]),
                    Flags = new TCPFlags((byte)L(f[6])), WindowSize = (ushort)L(f[7]), Checksum = (ushort)L(f[8]), UrgentPointer = (ushort)L(f[9]),
                };
                byte[] b = new byte[TCPMinimumSize];
                new TCP(b).Encode(t);
                return Hx(b);
            },
            ["pt"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var t = new TCP(b);
                string s = $"{t.SourcePort()} {t.DestinationPort()} {t.SequenceNumber()} {t.AckNumber()} {t.DataOffset()} {t.Flags().Value} {Q(t.Flags().ToString())} {t.WindowSize()} {t.Checksum()} {t.UrgentPointer()}";
                int off = t.DataOffset();
                if (off >= TCPMinimumSize && off <= b.Length)
                {
                    s += $" {Hx(t.Options())} {TcpOptsDump(t.ParsedOptions())} {Hx(t.Payload())} {t.CalculateChecksum(0x1234)}";
                }
                return s;
            },
            ["to"] = f =>
            {
                byte[] o = Unhex(f[1]);
                return $"{TcpOptsDump(ParseTCPOptions(o))} ; {SynDump(ParseSynOptions(o, false))} ; {SynDump(ParseSynOptions(o, true))}";
            },
            ["eo"] = f =>
            {
                int size = (int)L(f[1]);
                uint mss = (uint)U(f[2]);
                long ws = L(f[3]);
                uint tsv = (uint)U(f[4]), tse = (uint)U(f[5]);
                SACKBlock[] blocks = f[6] == "-"
                    ? []
                    : f[6].Split(',').Select(x => x.Split('-')).Select(p => new SACKBlock((SeqValue)(uint)U(p[0]), (SeqValue)(uint)U(p[1]))).ToArray();
                var outs = new List<string>();
                void Run(Func<byte[], int> fn)
                {
                    byte[] b = new byte[size];
                    int n = fn(b);
                    outs.Add($"{n}:{Hx(b)}");
                }
                Run(b => EncodeMSSOption(mss, b));
                Run(b => EncodeWSOption(ws, b));
                Run(b => EncodeTSOption(tsv, tse, b));
                Run(b => EncodeSACKPermittedOption(b));
                Run(b => EncodeSACKBlocks(blocks, b));
                Run(b => EncodeNOP(b));
                byte[] pad = new byte[40];
                int pn = AddTCPOptionPadding(pad, (int)L(f[7]));
                return $"{Join(" ", outs)} {pn}:{Hx(pad)}";
            },
            ["acc"] = f => B(Acceptable((SeqValue)(uint)U(f[1]), (SeqSize)(uint)U(f[2]), (SeqValue)(uint)U(f[3]), (SeqValue)(uint)U(f[4]))),
            ["tv"] = f =>
            {
                byte[] b = Unhex(f[1]);
                ushort pcs = (ushort)L(f[2]);
                (ushort csum, bool valid, bool ok) = TCPValid(new TCP(b), () => pcs, (ushort)L(f[3]), Addr(f[4]), Addr(f[5]), Bool(f[6]));
                return $"{csum} {B(valid)} {B(ok)}";
            },
            ["ut"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var t = new TCP(b);
                t.SetSourcePortWithChecksumUpdate((ushort)L(f[2]));
                t.SetDestinationPortWithChecksumUpdate((ushort)L(f[3]));
                t.UpdateChecksumPseudoHeaderAddress(Addr(f[4]), Addr(f[5]), Bool(f[6]));
                return Hx(b);
            },
            ["ept"] = f =>
            {
                byte[] b = Unhex(f[1]);
                new TCP(b).EncodePartial((ushort)L(f[2]), (ushort)L(f[3]), (uint)U(f[4]), (uint)U(f[5]), new TCPFlags((byte)L(f[6])), (ushort)L(f[7]));
                return Hx(b);
            },
            ["fl"] = f =>
            {
                var fl = new TCPFlags((byte)L(f[1]));
                return $"{Q(fl.ToString())} {B(fl.Intersects(TCPFlagSyn | TCPFlagAck))} {B(fl.Contains(TCPFlagSyn | TCPFlagAck))}";
            },
            ["pc"] = f => PseudoHeaderChecksum((TransportProtocolNumber)L(f[1]), Addr(f[2]), Addr(f[3]), (ushort)L(f[4])).ToString(),
        });
    }

    [Fact]
    public void UDPAndICMP()
    {
        Replay("udp_icmp.txt", 700, new()
        {
            ["eu"] = f =>
            {
                byte[] b = new byte[UDPMinimumSize];
                new UDP(b).Encode(new UDPFields { SrcPort = (ushort)L(f[1]), DstPort = (ushort)L(f[2]), Length = (ushort)L(f[3]), Checksum = (ushort)L(f[4]) });
                return Hx(b);
            },
            ["uv"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var u = new UDP(b);
                ushort pcs = (ushort)L(f[2]);
                (bool lv, bool cv) = UDPValid(u, () => pcs, (ushort)L(f[3]), (NetworkProtocolNumber)L(f[4]), Addr(f[5]), Addr(f[6]), Bool(f[7]));
                return $"{B(lv)} {B(cv)} {u.SourcePort()} {u.DestinationPort()} {u.Length()} {u.Checksum()} {Hx(u.Payload())} {u.CalculateChecksum(0x4321)}";
            },
            ["uu"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var u = new UDP(b);
                u.SetSourcePortWithChecksumUpdate((ushort)L(f[2]));
                u.SetDestinationPortWithChecksumUpdate((ushort)L(f[3]));
                u.UpdateChecksumPseudoHeaderAddress(Addr(f[4]), Addr(f[5]), Bool(f[6]));
                return Hx(b);
            },
            ["i4"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var h = new ICMPv4(b);
                ushort pcs = (ushort)L(f[2]);
                string o = $"{(byte)h.Type()} {(byte)h.Code()} {h.Pointer()} {h.Checksum()} {Hx(h.Payload())} {h.MTU()} {h.Ident()} {h.Sequence()} " +
                    $"{ICMPv4Checksum(b.AsSpan(0, ICMPv4MinimumSize), pcs)} {h.SourcePort()} {h.DestinationPort()}";
                h.SetIdentWithChecksumUpdate((ushort)L(f[3]));
                return $"{o} {Hx(b)}";
            },
            ["i6"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var h = new ICMPv6(b);
                Address src = Addr(f[2]), dst = Addr(f[3]);
                var p = new ICMPv6ChecksumParams { Header = b.AsSpan(0, ICMPv6MinimumSize), Src = src, Dst = dst, PayloadCsum = (ushort)L(f[4]), PayloadLen = L(f[5]) };
                string o = $"{(byte)h.Type()} {(byte)h.Code()} {h.TypeSpecific()} {h.Checksum()} {h.MTU()} {h.Ident()} {h.Sequence()} {Hx(h.MessageBody())} {Hx(h.Payload())} " +
                    $"{B(h.Type().IsErrorType())} {ICMPv6Checksum(p)}";
                h.SetIdentWithChecksumUpdate((ushort)L(f[6]));
                h.UpdateChecksumPseudoHeaderAddress(src, Addr(f[7]));
                return $"{o} {Hx(b)}";
            },
        });
    }

    private static string NdpOptionText(NDPOption opt)
    {
        switch (opt.Kind)
        {
            case NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType:
                return $"{opt.ToString()} eth={opt.AsSourceLinkLayerAddress().EthernetAddress()}";
            case NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType:
                return $"{opt.ToString()} eth={opt.AsTargetLinkLayerAddress().EthernetAddress()}";
            case NDPOptionIdentifier.NdpPrefixInformationType:
            {
                NDPPrefixInformation o = opt.AsPrefixInformation();
                return $"{opt.ToString()} pl={o.PrefixLength()} p={o.Prefix()}";
            }
            case NDPOptionIdentifier.NdpRecursiveDNSServerOptionType:
            {
                NDPRecursiveDNSServer o = opt.AsRecursiveDNSServer();
                GoError? err = o.Addresses(out List<Address>? addrs);
                return $"{opt.ToString()} lt={o.Lifetime()} n={addrs?.Count ?? 0} err={Err(err)}";
            }
            case NDPOptionIdentifier.NdpDNSSearchListOptionType:
            {
                NDPDNSSearchList o = opt.AsDNSSearchList();
                GoError? err = o.DomainNames(out List<string>? names);
                return $"{opt.ToString()} lt={o.Lifetime()} n={names?.Count ?? 0} err={Err(err)}";
            }
            case NDPOptionIdentifier.NdpRouteInformationType:
            {
                NDPRouteInformation o = opt.AsRouteInformation();
                GoError? err = o.Prefix(out Subnet p);
                return $"{opt.ToString()} pl={o.PrefixLength()} pref={o.RoutePreference().String()} lt={o.RouteLifetime()} prefix={p} err={Err(err)}";
            }
            default:
                return opt.ToString();
        }
    }

    private static string NdpIterText(byte[] b)
    {
        var items = new List<string>();
        GoError? check = new NDPOptions(b).Iter(true, out _);
        items.Add($"check={Err(check)}");
        new NDPOptions(b).Iter(false, out NDPOptionIterator it);
        for (int k = 0; k < 64; k++)
        {
            GoError? err = it.Next(out NDPOption opt, out bool done);
            if (err is not null)
            {
                items.Add("err:" + err.Message);
                break;
            }
            if (done)
            {
                items.Add("done");
                break;
            }
            items.Add(NdpOptionText(opt));
        }
        return Join(" | ", items);
    }

    [Fact]
    public void NDP()
    {
        Replay("ndp.txt", 900, new()
        {
            ["no"] = f => NdpIterText(Unhex(f[1])),
            ["ns"] = f =>
            {
                var opts = new List<NDPSerializableOption>();
                var strs = new List<string>();
                if (f[1] != "-")
                {
                    foreach (string t in f[1].Split(','))
                    {
                        string[] p = t.Split(':');
                        var kind = (NDPOptionIdentifier)L(p[0]);
                        byte[] body = Unhex(p[1]);
                        NDPSerializableOption o = kind switch
                        {
                            NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType => NDPSerializableOption.SourceLinkLayerAddress(body),
                            NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType => NDPSerializableOption.TargetLinkLayerAddress(body),
                            NDPOptionIdentifier.NdpPrefixInformationType => NDPSerializableOption.PrefixInformation(body),
                            NDPOptionIdentifier.NdpNonceOptionType => NDPSerializableOption.Nonce(body),
                            NDPOptionIdentifier.NdpRouteInformationType => NDPSerializableOption.RouteInformation(body),
                            NDPOptionIdentifier.NdpRecursiveDNSServerOptionType => NDPSerializableOption.RecursiveDNSServer(body),
                            _ => NDPSerializableOption.DNSSearchList(body),
                        };
                        opts.Add(o);
                        bool printable = (kind != NDPOptionIdentifier.NdpPrefixInformationType || body.Length >= 30) &&
                            (kind is not (NDPOptionIdentifier.NdpRecursiveDNSServerOptionType or NDPOptionIdentifier.NdpDNSSearchListOptionType) || body.Length >= 6);
                        strs.Add(printable ? o.ToString() : "?");
                    }
                }
                NDPOptionsSerializer s = opts.ToArray();
                byte[] buf = new byte[s.Length() + 64];
                int n = new NDPOptions(buf).Serialize(s);
                return $"{s.Length()} {n} {Hx(buf)} {Join(" | ", strs)}";
            },
            ["na"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var na = new NDPNeighborAdvert(b);
                string o = $"{na.TargetAddress()} {B(na.RouterFlag())} {B(na.SolicitedFlag())} {B(na.OverrideFlag())} {Hx(na.Options().AsSpan())}";
                na.SetRouterFlag(Bool(f[2]));
                na.SetSolicitedFlag(Bool(f[3]));
                na.SetOverrideFlag(Bool(f[4]));
                na.SetTargetAddress(Addr(f[5]));
                var ns = new NDPNeighborSolicit(Unhex(f[6]));
                return $"{o} {Hx(b)} {ns.TargetAddress()} {Hx(ns.Options().AsSpan())}";
            },
            ["ra"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var ra = new NDPRouterAdvert(b);
                var rs = new NDPRouterSolicit(b);
                return $"{ra.CurrHopLimit()} {B(ra.ManagedAddrConfFlag())} {B(ra.OtherConfFlag())} {ra.DefaultRouterPreference().String()} " +
                    $"{ra.RouterLifetime()} {ra.ReachableTime()} {ra.RetransTimer()} {Hx(ra.Options().AsSpan())} {Hx(rs.Options().AsSpan())}";
            },
            ["rp"] = f => ((NDPRoutePreference)L(f[1])).String(),
            ["inf"] = _ => NDPInfiniteLifetime.ToString(),
        });
    }

    private static string AddrIterText(bool ok, AddressIterator it)
    {
        if (!ok)
        {
            return "!ok";
        }
        var parts = new List<string>();
        while (it.Next(out Address a))
        {
            parts.Add(a.ToString());
        }
        return "[" + Join(",", parts) + "]";
    }

    private static Address[]? Sources(string s) => s.Length == 0 ? null : s.Split('.').Select(x => TcpipGolden.Addr(x)).ToArray();

    [Fact]
    public void Multicast()
    {
        Replay("mcast.txt", 1000, new()
        {
            ["ig"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var h = new IGMP(b);
                string o = $"{(byte)h.Type()} {h.MaxRespTime()} {h.Checksum()} {h.GroupAddress()} {IGMPCalculateChecksum(h)} {Hx(h.Payload())}";
                h.SetGroupAddress(Addr(f[2]));
                h.SetType((IGMPType)L(f[3]));
                h.SetMaxRespTime((byte)L(f[4]));
                return $"{o} {Hx(b)}";
            },
            ["mrc"] = f =>
            {
                int n = (int)L(f[1]);
                byte[] q = new byte[12];
                q[9] = (byte)n;
                return $"{IGMPv3MaximumResponseDelay((byte)n)} {DecisecondToDuration((ushort)(n * 257))} {new IGMPv3Query(q).QuerierQueryInterval()}";
            },
            ["mld2d"] = f => MLDv2MaximumResponseDelay((ushort)L(f[1])).ToString(),
            ["q3"] = f =>
            {
                var q = new IGMPv3Query(Unhex(f[1]));
                bool ok = q.Sources(out AddressIterator it);
                return $"{q.MaximumResponseCode()} {q.GroupAddress()} {q.QuerierRobustnessVariable()} {q.QuerierQueryInterval()} {AddrIterText(ok, it)}";
            },
            ["r3"] = f =>
            {
                var recs = f[1] == "-"
                    ? []
                    : f[1].Split(',').Select(t => t.Split('/')).Select(p => new IGMPv3ReportGroupAddressRecordSerializer
                    {
                        RecordType = (IGMPv3ReportRecordType)L(p[0]), GroupAddress = Addr(p[1]), Sources = Sources(p[2]),
                    }).ToArray();
                var s = new IGMPv3ReportSerializer { Records = recs };
                byte[] b = new byte[s.Length()];
                s.SerializeInto(b);
                byte[] pb = Unhex(f[2]);
                var items = new List<string>();
                if (pb.Length >= 8)
                {
                    IGMPv3ReportGroupAddressRecordIterator it = new IGMPv3Report(pb).GroupAddressRecords();
                    for (int k = 0; k < 16; k++)
                    {
                        IGMPv3ReportGroupAddressRecordIteratorNextDisposition disp = it.Next(out IGMPv3ReportGroupAddressRecord rr);
                        if (disp != IGMPv3ReportGroupAddressRecordIteratorNextDisposition.IGMPv3ReportGroupAddressRecordIteratorNextOk)
                        {
                            items.Add($"disp={(long)disp}");
                            break;
                        }
                        bool ok = rr.Sources(out AddressIterator sit);
                        items.Add($"{(long)rr.RecordType()}/{rr.AuxDataLen()}/{rr.GroupAddress()}/{AddrIterText(ok, sit)}");
                    }
                }
                return $"{s.Length()} {Hx(b)} {new IGMPv3Report(b).Checksum()} {Join(" ", items)}";
            },
            ["ml"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var m = new MLD(b);
                string o = $"{m.MaximumResponseDelay()} {m.MulticastAddress()}";
                m.SetMaximumResponseDelay((ushort)L(f[2]));
                m.SetMulticastAddress(Addr(f[3]));
                return $"{o} {Hx(b)}";
            },
            ["q6"] = f =>
            {
                var q = new MLDv2Query(Unhex(f[1]));
                bool ok = q.Sources(out AddressIterator it);
                return $"{q.MaximumResponseCode()} {q.MulticastAddress()} {q.QuerierRobustnessVariable()} {q.QuerierQueryInterval()} {AddrIterText(ok, it)}";
            },
            ["r6"] = f =>
            {
                var recs = f[1] == "-"
                    ? []
                    : f[1].Split(',').Select(t => t.Split('/')).Select(p => new MLDv2ReportMulticastAddressRecordSerializer
                    {
                        RecordType = (MLDv2ReportRecordType)L(p[0]), MulticastAddress = Addr(p[1]), Sources = Sources(p[2]),
                    }).ToArray();
                var s = new MLDv2ReportSerializer { Records = recs };
                byte[] b = new byte[s.Length()];
                s.SerializeInto(b);
                var items = new List<string>();
                MLDv2ReportMulticastAddressRecordIterator it = new MLDv2Report(Unhex(f[2])).MulticastAddressRecords();
                for (int k = 0; k < 16; k++)
                {
                    MLDv2ReportMulticastAddressRecordIteratorNextDisposition disp = it.Next(out MLDv2ReportMulticastAddressRecord rr);
                    if (disp != MLDv2ReportMulticastAddressRecordIteratorNextDisposition.MLDv2ReportMulticastAddressRecordIteratorNextOk)
                    {
                        items.Add($"disp={(long)disp}");
                        break;
                    }
                    bool ok = rr.Sources(out AddressIterator sit);
                    items.Add($"{(long)rr.RecordType()}/{rr.AuxDataLen()}/{rr.MulticastAddress()}/{AddrIterText(ok, sit)}");
                }
                return $"{s.Length()} {Hx(b)} {Join(" ", items)}";
            },
        });
    }

    [Fact]
    public void Link()
    {
        Replay("link.txt", 300, new()
        {
            ["eth"] = f =>
            {
                byte[] b = new byte[EthernetMinimumSize];
                var e = new Ethernet(b);
                e.Encode(new EthernetFields { SrcAddr = new LinkAddress(Unhex(f[1])), DstAddr = new LinkAddress(Unhex(f[2])), Type = (NetworkProtocolNumber)U(f[3]) });
                return $"{Hx(b)} {e.SourceAddress()} {e.DestinationAddress()} {(uint)e.Type()}";
            },
            ["mc"] = f =>
            {
                var a = new LinkAddress(Unhex(f[1]));
                return $"{B(IsMulticastEthernetAddress(a))} {B(IsValidUnicastEthernetAddress(a))}";
            },
            ["arp"] = f =>
            {
                byte[] b = Unhex(f[1]);
                var a = new ARP(b);
                string o = $"{(ushort)a.Op()} {B(a.IsValid())} {Hx(a.HardwareAddressSender())} {Hx(a.ProtocolAddressSender())} {Hx(a.HardwareAddressTarget())} {Hx(a.ProtocolAddressTarget())}";
                a.SetOp((ARPOp)L(f[2]));
                return $"{o} {Hx(b)}";
            },
            ["gue"] = f =>
            {
                byte[] b = new byte[GUEMinimumSize];
                var g = new GUE(b);
                g.Encode(new GUEFields { Type = (byte)L(f[1]), Control = Bool(f[2]), HeaderLength = (byte)L(f[3]), Protocol = (byte)L(f[4]) });
                return $"{Hx(b)} {g.TypeAndControl()} {g.HeaderLength()} {g.Protocol()}";
            },
            ["vnet"] = f =>
            {
                byte[] b = new byte[VirtioNetHeaderSize];
                var v = new VirtioNetHeader(b);
                v.Encode(new VirtioNetHeaderFields
                {
                    Flags = (byte)L(f[1]), GSOType = (byte)L(f[2]), HdrLen = (ushort)L(f[3]), GSOSize = (ushort)L(f[4]), CSumStart = (ushort)L(f[5]), CSumOffset = (ushort)L(f[6]),
                });
                return $"{Hx(b)} {v.Flags()} {v.GSOType()} {v.HdrLen()} {v.GSOSize()} {v.CSumStart()} {v.CSumOffset()}";
            },
        });
    }
}
