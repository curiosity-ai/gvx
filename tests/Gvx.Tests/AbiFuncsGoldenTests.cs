using Gvx.Abi;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Tests;

/// <summary>Replays hand-written pkg/abi/linux helpers from tests/golden/abifuncs.</summary>
public sealed class AbiFuncsGoldenTests
{
    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static string B(bool b) => b ? "true" : "false";

    private static readonly FlagSet s_fs = new() { { 1, "A" }, { 2, "B" }, { 6, "BC" }, { 0x100, "D" } };

    private static readonly ValueSet s_vs = new() { { 0, "zero" }, { 7, "seven" }, { 1UL << 63, "top" } };

    [Fact]
    public void MatchesGoVectors()
    {
        int n = 0;
        foreach (string line in Golden.Lines("abifuncs", "vectors.txt"))
        {
            Assert.Equal(line, Replay(line));
            n++;
        }
        Assert.True(n > 900);
    }

    private static string Replay(string line)
    {
        string[] f = line.Split(' ');
        switch (f[0])
        {
            case "tn":
            {
                long v = long.Parse(f[1]);
                var ts = Linux.NsecToTimespec(v);
                var tv = Linux.NsecToTimeval(v);
                var sx = Linux.NsecToStatxTimestamp(v);
                return $"tn {v} {Linux.NsecToTimeT(v).Value} {ts.Sec} {ts.Nsec} {tv.Sec} {tv.Usec} {sx.Sec} {sx.Nsec} {Linux.ClockTFromDuration(v).Value} {Linux.ClockTick}";
            }
            case "ts":
            {
                long s = long.Parse(f[1]), ns = long.Parse(f[2]);
                var ts = new Timespec { Sec = s, Nsec = ns };
                var tv = new Timeval { Sec = s, Usec = ns };
                var sx = new StatxTimestamp { Sec = s, Nsec = (uint)ns };
                var its = new Itimerspec { Interval = ts, Value = new Timespec { Sec = ns, Nsec = s } };
                return $"ts {s} {ns} {ts.ToNsec()} {ts.ToNsecCapped()} {B(ts.Valid())} {tv.ToNsecCapped()} {sx.ToNsec()} {sx.ToNsecCapped()} {B(its.Valid())}";
            }
            case "ws":
            {
                uint v = uint.Parse(f[1]);
                WaitStatus s = v;
                return $"ws {v} {s.WithCoreDump().Value} {B(s.Exited())} {B(s.Signaled())} {B(s.CoreDumped())} {B(s.Stopped())} {B(s.Continued())} {s.ExitStatus()} {s.TerminationSignal().Value} {s.StopSignal().Value} {s.PtraceEvent()} {s}";
            }
            case "wc":
            {
                int i = int.Parse(f[1]);
                return $"wc {i} {Linux.WaitStatusExit(i).Value} {Linux.WaitStatusTerminationSignal(i).Value} {Linux.WaitStatusStopped((uint)i).Value} {Linux.WaitStatusContinued().Value}";
            }
            case "sg":
            {
                Signal s = long.Parse(f[1]);
                string got = $"sg {s.Value} {B(s.IsValid())} {B(s.IsStandard())} {B(s.IsRealtime())} {s.Index()}";
                return s.Value >= 1 ? got + $" {Linux.SignalSetOf(s).Value}" : got;
            }
            case "ss":
            {
                int colon = Array.IndexOf(f, ":");
                var sigs = new Signal[colon - 2];
                for (int i = 0; i < sigs.Length; i++)
                {
                    sigs[i] = long.Parse(f[2 + i]);
                }
                var set = Linux.MakeSignalSet(sigs);
                string got = $"ss {set.Value}";
                foreach (var s in sigs) got += $" {s.Value}";
                got += " :";
                foreach (var s in Linux.ForEachSignal(set)) got += $" {s.Value}";
                return got;
            }
            case "st":
            {
                var st = new SignalStack { Addr = ulong.Parse(f[1]), Flags = uint.Parse(f[2]), Size = ulong.Parse(f[3]) };
                string got = $"st {st.Addr} {st.Flags} {st.Size} {st.Top().Value} {B(st.IsEnabled())}";
                for (int i = 6; i < f.Length; i += 2)
                {
                    ulong p = ulong.Parse(f[i]);
                    got += $" {p} {B(st.Contains(new Addr(p)))}";
                }
                return got;
            }
            case "si":
            {
                // Rebuild from the recorded fields bytes, then check every accessor.
                var si = new SignalInfo { Code = int.Parse(f[1]) };
                Convert.FromHexString(f[3]).CopyTo((Span<byte>)si.Fields);
                int code = si.Code;
                si.FixSignalCodeForUser();
                var probe = new SignalInfo();
                probe.SetPID(si.PID());
                probe.SetUID(si.UID());
                probe.SetSigval(si.Sigval());
                probe.SetArch(si.Arch());
                Assert.True(((ReadOnlySpan<byte>)probe.Fields).SequenceEqual(si.Fields));
                string hex = Convert.ToHexStringLower((ReadOnlySpan<byte>)si.Fields);
                return $"si {code} {si.Code} {hex} {si.PID()} {si.UID()} {si.Sigval()} {si.TimerID().Value} {si.Overrun()} {si.Addr()} {si.Status()} {si.CallAddr()} {si.Syscall()} {si.Arch()} {si.Band()} {si.FD()} 0";
            }
            case "ft":
            {
                byte t = byte.Parse(f[1]);
                return $"ft {t} {Linux.FileTypeToDirentType(t)}";
            }
            case "fm":
            {
                FileMode m = ushort.Parse(f[1]);
                return $"fm {m.Value} {m.Permissions().Value} {m.FileType().Value} {m.ExtraBits().Value} {B(m.IsDir())} {B(m.IsSpecialFile())} {m.DirentType()} {m}";
            }
            case "dt":
            {
                ulong v = ulong.Parse(f[1]);
                return $"dt {v} {Linux.DirentType.Parse(v)}";
            }
            case "cp":
            {
                Capability c = long.Parse(f[1]);
                bool ok = Linux.CapabilityFromString(c.ToString(), out Capability back);
                return $"cp {c.Value} {B(c.Ok())} {back.Value} {B(ok)} {c.TrimmedString()} {c}";
            }
            case "ca":
                return $"ca {Linux.AllCapabilities().Length}";
            case "vc":
            {
                var d = new VfsNsCapData
                {
                    VfsCapData = new VfsCapData
                    {
                        MagicEtc = uint.Parse(f[1]), PermittedLo = uint.Parse(f[2]), InheritableLo = uint.Parse(f[3]),
                        PermittedHi = uint.Parse(f[4]), InheritableHi = uint.Parse(f[5]),
                    },
                    RootID = uint.Parse(f[6]),
                };
                var v = d.VfsCapData;
                string got = $"vc {v.MagicEtc} {v.PermittedLo} {v.InheritableLo} {v.PermittedHi} {v.InheritableHi} {d.RootID} {v.Permitted()} {B(v.IsRevision2())} {Hex(v.ToBytes())} {Hex(d.ToBytes())}";
                uint root = uint.Parse(f[11]);
                var d3 = d;
                d3.ConvertToV3(root);
                var d2 = d;
                d2.ConvertToV2();
                return got + $" {root} {d3.VfsCapData.MagicEtc} {d3.RootID} {d2.VfsCapData.MagicEtc} {Hex(d2.ToBytes())}";
            }
            case "tt":
            {
                var t = new KernelTermios { LocalFlags = uint.Parse(f[1]), InputFlags = uint.Parse(f[2]) };
                Convert.FromHexString(f[3]).CopyTo((Span<byte>)t.ControlCharacters);
                byte c = byte.Parse(f[4]);
                var term = t.ToTermios();
                var t2 = new KernelTermios { InputSpeed = 9 };
                t2.FromTermios(term);
                Assert.True(t2.InputSpeed == 9 && t2.LocalFlags == t.LocalFlags && ((ReadOnlySpan<byte>)t2.ControlCharacters).SequenceEqual(t.ControlCharacters));
                return $"tt {t.LocalFlags} {t.InputFlags} {f[3]} {c} {B(t.IsTerminating([c]))} {B(t.IsTerminating([c, c]))} {B(t.IsEOF(c))} {B(t.LEnabled(Linux.IEXTEN))} {B(t.IEnabled(t.InputFlags & 0xf0))}";
            }
            case "cc":
            {
                byte c = byte.Parse(f[1]);
                return $"cc {c} {Linux.ControlCharacter(c)}";
            }
            case "io":
            {
                uint typ = uint.Parse(f[1]), nr = uint.Parse(f[2]), size = uint.Parse(f[3]);
                uint req = Linux.IOWR(typ, nr, size);
                return $"io {typ} {nr} {size} {Linux.IO(typ, nr)} {Linux.IOR(typ, nr, size)} {Linux.IOW(typ, nr, size)} {req} {Linux.IOC_NR(req)} {Linux.IOC_SIZE(req)} {Linux.TPacketAlign(size)}";
            }
            case "pr":
            {
                long p = long.Parse(f[1]);
                var (cl, data) = Linux.UnwrapIOPrio(p);
                return $"pr {p} {cl} {data}";
            }
            case "sa":
            {
                BPFAction a = uint.Parse(f[1]);
                string wr;
                try
                {
                    wr = a.WithReturnCode(0x77).Value.ToString();
                }
                catch (InvalidOperationException)
                {
                    wr = "panic";
                }
                return $"sa {a.Value} {a.Data()} {wr} {a}";
            }
            case "sd":
            {
                var sd = new SeccompData { Nr = int.Parse(f[1]), Arch = uint.Parse(f[2]), InstructionPointer = ulong.Parse(f[3]) };
                for (int j = 0; j < 6; j++) sd.Args[j] = ulong.Parse(f[4 + j]);
                return $"sd {sd.Nr} {sd.Arch} {sd.InstructionPointer} {sd.Args[0]} {sd.Args[1]} {sd.Args[2]} {sd.Args[3]} {sd.Args[4]} {sd.Args[5]} {sd}";
            }
            case "if":
            {
                string n = string.Join(' ', f[3..]);
                var ifr = new IFReq();
                ((Span<byte>)ifr.IFName).Fill((byte)'x');
                ifr.SetName(System.Text.Encoding.UTF8.GetBytes(n));
                return $"if {Hex(ifr.IFName)} {Hex(ifr.Name())} {n}";
            }
            case "ur":
            {
                var sq = Linux.PreComputedIOSqRingOffsets();
                var cq = Linux.PreComputedIOCqRingOffsets();
                return $"ur {{{{{{}}}} {sq.Head} {sq.Tail} {sq.RingMask} {sq.RingEntries} {sq.Flags} {sq.Dropped} {sq.Array} {sq.Resv1} {sq.Resv2}}} {{{{{{}}}} {cq.Head} {cq.Tail} {cq.RingMask} {cq.RingEntries} {cq.Overflow} {cq.Cqes} {cq.Flags} {cq.Resv1} {cq.Resv2}}}";
            }
            case "acl":
            {
                byte[] src = Convert.FromHexString(f[1]);
                var a = new PosixACLXattr();
                int rest = a.UnmarshalBytes(src).Length;
                byte[] outb = Gvx.Marshalling.MarshallableExtensions.Marshal(a);
                return $"acl {f[1]} {rest} {a.Version} {a.Entries.Count} {Hex(outb)}";
            }
            case "mb":
            {
                byte[] src = Convert.FromHexString(f[1]);
                var b = new MsgBuf(new byte[int.Parse(f[2])]);
                int rest = b.UnmarshalBytes(src).Length;
                byte[] outb = Gvx.Marshalling.MarshallableExtensions.Marshal(b);
                return $"mb {f[1]} {b.Text.Length} {rest} {b.Type} {Hex(outb)}";
            }
            case "nl":
            {
                var h = new NetlinkMessageHeader { Type = ushort.Parse(f[1]) };
                ushort op = ushort.Parse(f[7]);
                uint ma = uint.Parse(f[9]), mi = uint.Parse(f[10]);
                return $"nl {h.Type} {h.RDMANetlinkClient()} {h.RDMANetlinkOp()} {h.NetFilterSubsysID()} {h.NetFilterMsgType().Value} {h.NetFilterMsgType()} {op} {Linux.RDMANetlinkTypeFor(op)} {ma} {mi} {Linux.HugeEncodeDev(ma, mi)}";
            }
            case "nf":
            {
                NfTableMsgType m = ushort.Parse(f[1]);
                return $"nf {m.Value} {m}";
            }
            case "var":
            {
                Assert.SkipUnless(!Arch.IsArm64, "amd64 values");
                var fld = typeof(Linux).GetField(f[1]) ?? throw new MissingFieldException(f[1]);
                return $"var {f[1]} {fld.GetValue(null)}";
            }
            case "vs":
            {
                int k = int.Parse(f[1]);
                return $"vs {k} \"{Linux.VerdictStrings.GetValueOrDefault(k, "")}\"";
            }
            case "rl":
            {
                long k = long.Parse(f[1]);
                bool ok = Linux.InitRLimits.TryGetValue(k, out var l);
                return $"rl {k} {B(ok)} {l.Cur} {l.Max}";
            }
            case "tm":
                return $"tm {Hex(Linux.DefaultControlCharacters)}";
            case "tr":
            {
                var mt = Linux.MasterTermios;
                var rt = Linux.DefaultReplicaTermios;
                return $"tr {Hex(Gvx.Marshalling.Marshaller.Marshal(mt))} {Hex(Gvx.Marshalling.Marshaller.Marshal(rt))}";
            }
            case "os":
            {
                var o = (OS)long.Parse(f[1]);
                return $"os {(long)o} {o.GoString()}";
            }
            case "fs":
            {
                ulong v = ulong.Parse(f[1]);
                return $"fs {v} {s_fs.Parse(v)}";
            }
            case "vh":
            {
                ulong v = ulong.Parse(f[1]);
                return $"vh {v} {s_vs.Parse(v)}";
            }
            case "vd":
            {
                ulong v = ulong.Parse(f[1]);
                return $"vd {v} {s_vs.ParseDecimal(v)}";
            }
            case "vn":
            {
                string name = f.Length > 3 ? f[3] : "";
                bool ok = s_vs.ParseName(name, out ulong v);
                return $"vn {v} {B(ok)} {name}";
            }
            default:
                throw new InvalidDataException(line);
        }
    }
}
