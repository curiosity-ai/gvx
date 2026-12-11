// Replays tests/golden/netgofer/passt.txt, produced by
// oracle/netgofershadow/emit.go from a shadow copy of runsc/gofer/net: the
// passt framing, payload, and egress checks, and the two passt-mode copy
// loops. Every golden line carries its inputs in hex.

using System.Net;
using Gvx.Errors;
using Gvx.Runsc.Gofer.Net;
using EgressFilterT = Gvx.Runsc.Gofer.Net.EgressFilter.Filter;
using EgressOptions = Gvx.Runsc.Gofer.Net.EgressFilter.Options;

namespace Gvx.Tests;

public class NetgoferPasstGoldenTests
{
    private static string Hx(ReadOnlySpan<byte> b) => b.IsEmpty ? "-" : Convert.ToHexStringLower(b);

    private static byte[] Unhex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string ErrText(GoError? err) => err switch
    {
        null => "nil",
        HostErrnoError h => $"errno:{(int)h.Errno}",
        _ => err.Message.Replace(' ', '_'),
    };

    private sealed class BytesReader(byte[] b) : IPasstReader
    {
        private int _off;

        public GoError? Read(Span<byte> dst, out int n)
        {
            n = 0;
            if (dst.Length == 0)
            {
                return null;
            }
            if (_off >= b.Length)
            {
                return GoError.EOF;
            }
            n = Math.Min(dst.Length, b.Length - _off);
            b.AsSpan(_off, n).CopyTo(dst);
            _off += n;
            return null;
        }
    }

    private sealed class PktReader(List<byte[]> pkts) : IPasstReader
    {
        public GoError? Read(Span<byte> b, out int n)
        {
            n = 0;
            if (pkts.Count == 0)
            {
                return GoError.EOF;
            }
            n = Math.Min(b.Length, pkts[0].Length);
            pkts[0].AsSpan(0, n).CopyTo(b);
            pkts.RemoveAt(0);
            return null;
        }
    }

    private sealed class ScriptWriter(int[] errs) : IPasstWriter
    {
        public readonly List<byte[]> Writes = [];

        public GoError? Write(ReadOnlySpan<byte> b, out int n)
        {
            int i = Writes.Count;
            Writes.Add(b.ToArray());
            if (i < errs.Length && errs[i] != 0)
            {
                n = 0;
                return new HostErrnoError((Errno)errs[i], "write uds");
            }
            n = b.Length;
            return null;
        }
    }

    private sealed class BufferWriter : IPasstWriter
    {
        public readonly MemoryStream Out = new();

        public GoError? Write(ReadOnlySpan<byte> b, out int n)
        {
            Out.Write(b);
            n = b.Length;
            return null;
        }
    }

    private static EgressFilterT? MakeFilter(string name) => name == "nil"
        ? null
        : EgressFilterT.New(new EgressOptions { AllowLoopback = name == "loopback", LocalAddrs = [IPAddress.Parse("10.0.0.5"), IPAddress.Parse("fd00::5")] });

    private static GoError? ExitedErr(string token) => token switch
    {
        "nil" => null,
        "EOF" => GoError.EOF,
        "sandbox_socket_closed" => Passt.ErrSentryClosed,
        "unexpected_EOF" => GoError.ErrUnexpectedEOF,
        _ when token.StartsWith("errno:", StringComparison.Ordinal) => new HostErrnoError((Errno)int.Parse(token[6..], System.Globalization.CultureInfo.InvariantCulture), "read uds"),
        _ => throw new InvalidOperationException(token),
    };

    [Fact]
    public void MatchesGo()
    {
        var want = Golden.Lines("netgofer", "passt.txt").ToList();
        var got = new List<string>();
        foreach (string line in want)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "encode":
                {
                    int pktLen = int.Parse(f[2], System.Globalization.CultureInfo.InvariantCulture);
                    byte[] buf = new byte[int.Parse(f[3], System.Globalization.CultureInfo.InvariantCulture)];
                    Unhex(f[4]).CopyTo(buf, 14 + 4);
                    bool ok = Passt.EncodeFrame(buf, pktLen, out Span<byte> frame);
                    bool lenForm = f[1] is "zero" or "negative" or "short-buffer" or "max" or "over-max";
                    got.Add($"encode {f[1]} {f[2]} {f[3]} {f[4]} {(ok ? "true" : "false")} {(lenForm ? frame.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) : Hx(frame))}");
                    break;
                }
                case "payload":
                {
                    byte[] fr = Unhex(f[1]);
                    bool ok = Passt.FramePayload(fr, out Span<byte> payload);
                    got.Add($"payload {f[1]} {(ok ? "true" : "false")} {Hx(payload)}");
                    break;
                }
                case "read":
                {
                    var r = new BytesReader(Unhex(f[2]));
                    byte[] buf = new byte[int.Parse(f[1], System.Globalization.CultureInfo.InvariantCulture)];
                    var parts = new List<string>();
                    while (true)
                    {
                        GoError? err = Passt.ReadFrame(r, buf, out Span<byte> frame);
                        if (err is not null)
                        {
                            parts.Add("err:" + ErrText(err));
                            break;
                        }
                        parts.Add(Hx(frame));
                    }
                    got.Add($"read {f[1]} {f[2]} {string.Join(' ', parts)}");
                    break;
                }
                case "allowed":
                {
                    byte[] pkt = Unhex(f[2]);
                    bool ok = Passt.PacketAllowed(MakeFilter(f[1]), pkt);
                    got.Add($"allowed {f[1]} {f[2]} {(ok ? "true" : "false")} {Passt.PacketDestination(pkt)}");
                    break;
                }
                case "exited":
                {
                    bool from = f[1] == "true";
                    bool exited = new PasstCopyResult(from, ExitedErr(f[2])).SandboxExited();
                    got.Add($"exited {f[1]} {f[2]} {(exited ? "true" : "false")}");
                    break;
                }
                case "s2p":
                {
                    var pkts = f[2].Split(',').Select(Unhex).ToList();
                    var w = new BufferWriter();
                    GoError err = Passt.CopySentryToPasst(w, new PktReader(pkts), MakeFilter(f[1]));
                    got.Add($"s2p {f[1]} {f[2]} {Hx(w.Out.ToArray())} {ErrText(err)}");
                    break;
                }
                case "p2s":
                {
                    int[] errs = f[2] == "-" ? [] : [.. f[2].Split(',').Select(x => int.Parse(x, System.Globalization.CultureInfo.InvariantCulture))];
                    var w = new ScriptWriter(errs);
                    GoError err = Passt.CopyPasstToSentry(w, new BytesReader(Unhex(f[1])));
                    string writes = w.Writes.Count == 0 ? "-" : string.Join(",", w.Writes.Select(x => Hx(x)));
                    got.Add($"p2s {f[1]} {f[2]} {writes} {ErrText(err)} {(err.Is(Passt.ErrSentryClosed) ? "true" : "false")}");
                    break;
                }
                default:
                    throw new InvalidOperationException(line);
            }
        }
        Assert.Equal(want, got);
    }

    /// <summary>The per-packet path of passt mode (egress check and framing) does not allocate.</summary>
    [Fact]
    public void PacketPathDoesNotAllocate()
    {
        EgressFilterT f = MakeFilter("default")!;
        string v4 = Golden.Lines("netgofer", "passt.txt").First().Split(' ')[4];
        byte[] pkt = Unhex(v4);
        byte[] buf = new byte[18 + pkt.Length];
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                pkt.CopyTo(buf, 18);
                if (!Passt.PacketAllowed(f, buf.AsSpan(18)) || !Passt.EncodeFrame(buf, pkt.Length, out _))
                {
                    throw new InvalidOperationException("packet rejected");
                }
            }
        });
        Assert.Equal(0, bytes);
    }

    /// <summary>Splice half-closes each direction at EOF and closes both ends after.</summary>
    [Fact]
    public void SpliceCopiesBothWays()
    {
        var a = new MemConn("ping"u8.ToArray());
        var b = new MemConn("pong"u8.ToArray());
        Netgofer.Splice(a, b);
        Assert.Equal("pong", System.Text.Encoding.ASCII.GetString(a.Written.ToArray()));
        Assert.Equal("ping", System.Text.Encoding.ASCII.GetString(b.Written.ToArray()));
        Assert.True(a.WriteClosed && b.WriteClosed && a.Closed && b.Closed);
    }

    private sealed class MemConn(byte[] input) : Gvx.Netbackend.INetConn
    {
        private int _off;
        public readonly MemoryStream Written = new();
        public bool WriteClosed;
        public bool Closed;

        public EndPoint? RemoteEndPoint => null;

        public GoError? Read(Span<byte> b, out int n)
        {
            lock (this)
            {
                n = Math.Min(b.Length, input.Length - _off);
                if (n == 0)
                {
                    return GoError.EOF;
                }
                input.AsSpan(_off, n).CopyTo(b);
                _off += n;
                return null;
            }
        }

        public GoError? Write(ReadOnlySpan<byte> b, out int n)
        {
            lock (this)
            {
                Written.Write(b);
                n = b.Length;
                return null;
            }
        }

        public GoError? Close()
        {
            Closed = true;
            return null;
        }

        public GoError? CloseWrite()
        {
            WriteClosed = true;
            return null;
        }

        public GoError? SetReadDeadline(DateTime t) => null;

        public GoError? SetWriteDeadline(DateTime t) => null;
    }
}
