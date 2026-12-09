// Behavior tests of the restore entry points of pkg/netbackend
// (src/Gvx.Netbackend/NatRestore.cs), twins of
// nat_restore_config_test.go's TestNATAttachRestoredStackReappliesEth0Config.

using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public sealed class NetbackendRestoreTests
{
    private static Subnet Sub(byte a, byte b, byte c, byte d, int bits)
    {
        byte[] mask = new byte[4];
        for (int i = 0; i < bits; i++)
        {
            mask[i / 8] |= (byte)(0x80 >> (i % 8));
        }
        Assert.Null(Subnet.NewSubnet(Address.AddrFrom4([a, b, c, d]), AddressMask.MaskFromBytes(mask), out Subnet s));
        return s;
    }

    /// <summary>
    /// A stack without NICs, as a restored stack is before the attach,
    /// gets lo and eth0 back with the snapshot's extra address, MTU, and
    /// route, and a closed forwarder refuses the attach.
    /// </summary>
    [Fact]
    public void NatAttachRestoredStackReappliesEth0Config()
    {
        Assert.Null(NatForwarder.NewNATStack(new NATConfig(), out NetStack? orig, out NatForwarder? nf));
        NetStack? restored = null;
        try
        {
            var extra = new ProtocolAddress
            {
                Protocol = Ipv4.ProtocolNumber,
                AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4([10, 0, 2, 77]), 24),
            };
            Assert.Null(orig!.AddProtocolAddress((NICID)Netbackend.Netbackend.Eth0NICID, extra, default));
            Assert.Null(orig.SetNICMTU((NICID)Netbackend.Netbackend.Eth0NICID, 1400));
            var extraRoute = new TcpipRoute { Destination = Sub(198, 51, 100, 0, 24), Gateway = Address.AddrFrom4([10, 0, 2, 2]), NIC = (NICID)Netbackend.Netbackend.Eth0NICID };
            orig.AddRoute(extraRoute);
            Assert.True(NatForwarder.SnapshotEth0Config(orig, out Eth0Config snap));

            Assert.Null(Netbackend.Netbackend.NewLoopbackStack(null, out restored));
            restored!.ResetConfig();
            Assert.Empty(restored.NICInfo());
            Assert.Null(nf!.AttachRestoredStackWithConfig(restored, snap));

            NICInfo info = restored.NICInfo()[(NICID)Netbackend.Netbackend.Eth0NICID];
            var addrs = info.ProtocolAddresses.Select(p => p.AddressWithPrefix.Address).ToList();
            Assert.Contains(Address.AddrFrom4([10, 0, 2, 15]), addrs);
            Assert.Contains(extra.AddressWithPrefix.Address, addrs);
            Assert.Equal(1400u, info.MTU);
            Assert.True(restored.NICInfo().ContainsKey((NICID)Netbackend.Netbackend.LoopbackNICID));
            List<TcpipRoute> routes = restored.GetRouteTable();
            Assert.Contains(routes, r => r.Destination == extraRoute.Destination && r.NIC == (NICID)Netbackend.Netbackend.Eth0NICID);
            Assert.Contains(routes, r => r.Destination == Sub(0, 0, 0, 0, 0) && r.NIC == (NICID)Netbackend.Netbackend.Eth0NICID);

            Assert.Null(nf.Close());
            Assert.Equal("netbackend: NATForwarder is closed", nf.AttachRestoredStack(restored)?.Message);
            Assert.Equal("netbackend: restored stack is nil", nf.AttachRestoredStack(null)?.Message);
        }
        finally
        {
            nf?.Close();
            restored?.Close();
            orig?.Close();
        }
    }
}
