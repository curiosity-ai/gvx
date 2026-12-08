// Differential tests for pkg/tcpip/link/tun. They replay
// tests/golden/fdlink/tun.txt from oracle/golden_fdltun.go: tun devices over a
// netstack with IPv4 and ARP that answers ICMP echo requests.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Link.Tun;
using Gvx.Tcpip.Network.Arp;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using TunFlags = Gvx.Tcpip.Link.Tun.Flags;

namespace Gvx.Tests;

public class TunTests
{
    private static string Err(Errno e) => e == Errno.NOERRNO ? "0" : e.Message();

    private static string F(TunFlags f) => $"{B(f.TUN)}.{B(f.TAP)}.{B(f.NoPacketInfo)}.{B(f.Exclusive)}";

    private static NICID[] NicsNamed(StackT s, string name) =>
        [.. s.NICInfo().Where(kv => name != "" && kv.Value.Name == name).Select(kv => kv.Key).Order()];

    [Fact]
    public void TunGolden()
    {
        string[] lines = File.ReadAllLines(Golden.PathOf("fdlink", "tun.txt"));
        int sc = -1;
        StackT? s = null;
        ManualClock? clock = null;
        Device[] devs = [];
        int lineNo = 0;
        foreach (string want in lines)
        {
            lineNo++;
            if (want.StartsWith("tun ", StringComparison.Ordinal))
            {
                s?.Close();
                sc++;
                clock = ManualClock.NewManualClock();
                s = StackT.New(new Gvx.Tcpip.Stack.Options
                {
                    NetworkProtocols = [Ipv4.NewProtocol, Arp.NewProtocol],
                    Clock = clock,
                    RandSource = new SplitMixSource((ulong)sc),
                    SecureRNG = new IpTestReader((ulong)sc + 1000),
                });
                if (want == "tun true")
                {
                    Assert.Null(s.CreateNICWithOptions(s.NextNICID(), ChannelLink.New(4, 1500, default), new NICOptions { Name = "eth0" }));
                }
                devs = [new Device(), new Device()];
                continue;
            }
            int arrow = want.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = want[..arrow].Split(' ');
            int di = int.Parse(f[1]);
            Device d = devs[di];
            string line;
            switch (f[0])
            {
                case "setiff":
                {
                    string name = f[2].Trim('"');
                    string[] fl = f[3].Split('.');
                    var flags = new TunFlags { TUN = fl[0] == "true", TAP = fl[1] == "true", NoPacketInfo = fl[2] == "true", Exclusive = fl[3] == "true" };
                    Errno err = d.SetIff(s!, name, flags);
                    line = $"setiff {di} \"{name}\" {F(flags)} => {Err(err)} \"{d.Name()}\" {F(d.Flags())}";
                    break;
                }
                case "addr":
                {
                    NICID[] ids = NicsNamed(s!, d.Name());
                    string res = "none";
                    if (ids.Length == 1)
                    {
                        Error? err = s!.AddProtocolAddress(ids[0], new ProtocolAddress
                        {
                            Protocol = H.IPv4ProtocolNumber,
                            AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 1), 24),
                        }, default);
                        res = Lnk.Err(err);
                        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom4(10, 0, 0, 0), 24).Subnet(), NIC = ids[0] }]);
                    }
                    line = $"addr {di} => {res}";
                    break;
                }
                case "write":
                {
                    View v = View.NewWithData(Unhex(f[2]));
                    Errno err = d.Write(v, out long n);
                    v.Release();
                    line = $"write {di} {f[2]} => {n} {Err(err)}";
                    break;
                }
                case "read":
                {
                    Errno err = d.Read(out View? v);
                    if (err == Errno.EWOULDBLOCK)
                    {
                        // Go returns linuxerr.ErrWouldBlock ("request would block"); the port
                        // returns Errno.EWOULDBLOCK. See docs/port/divergences.md.
                        line = $"read {di} => request would block";
                    }
                    else if (err != Errno.NOERRNO)
                    {
                        line = $"read {di} => {Err(err)}";
                    }
                    else
                    {
                        line = $"read {di} => {Hx(v!.AsSlice())}";
                        v.Release();
                    }
                    break;
                }
                case "mtu":
                {
                    Errno err = d.MTU(out uint mtu);
                    line = $"mtu {di} => {mtu} {Err(err)} {(ulong)d.Readiness((Gvx.Waiter.EventMask)0xffffffff)}";
                    break;
                }
                case "persist":
                    line = $"persist {di} {f[2]} => {Err(d.SetPersistent(f[2] == "true"))}";
                    break;
                case "release":
                {
                    d.Release();
                    devs[di] = new Device();
                    var nics = s!.NICInfo().Select(kv => $"{(int)kv.Key}:{kv.Value.Name}").Order(StringComparer.Ordinal);
                    line = $"release {di} => [{string.Join(" ", nics)}]";
                    break;
                }
                default:
                    throw new InvalidDataException(want);
            }
            clock!.RunImmediatelyScheduledJobs();
            Assert.True(want == line, $"line {lineNo}: want {want} got {line} nics {string.Join(";", s!.NICInfo().Select(kv => $"{kv.Key}:{kv.Value.Name}:{Hx(kv.Value.LinkAddress.AsSpan())}:{kv.Value.ARPHardwareType}:{string.Join("/", kv.Value.ProtocolAddresses.Select(p => p.AddressWithPrefix.ToString()))}"))} routes {string.Join(";", s.GetRouteTable().Select(r => r.NIC.ToString()))}");
        }
        s?.Close();
        Assert.Equal(39, sc);
    }

    [Fact]
    public void PacketInfoHeaderRoundTrip()
    {
        byte[] b = new byte[Tun.PacketInfoHeaderSize];
        var h = new PacketInfoHeader(b);
        h.Encode(new PacketInfoFields { Flags = 0x1234, Protocol = H.IPv6ProtocolNumber });
        Assert.Equal(new byte[] { 0x12, 0x34, 0x86, 0xdd }, b);
        Assert.Equal(0x1234, h.Flags());
        Assert.Equal(H.IPv6ProtocolNumber, h.Protocol());
    }

    [Fact]
    public void OpenWithoutDevice()
    {
        // The host may lack /dev/net/tun or CAP_NET_ADMIN; either way the call returns an errno
        // and leaves no descriptor behind.
        Errno err = Tun.Open("gvxtest0", out int fd);
        if (err == Errno.NOERRNO)
        {
            Assert.True(fd >= 0);
            Gvx.Interop.Posix.Close(fd);
        }
        else
        {
            Assert.Equal(-1, fd);
        }
    }
}
