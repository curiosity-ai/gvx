// Replays oracle/kernelgolden/wgnetlink_golden_test.go (tests/golden/wgnetlink):
// guest wireguard links created through NETLINK_ROUTE and configured and
// dumped through the WireGuard generic netlink family.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using Gvx.Usermem;
using Wg = Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.Wireguard;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class WgNetlinkGoldenTests
{
    /// <summary>Replays tests/golden/wgnetlink/netlink.txt.</summary>
    [Fact]
    public void WgNetlinkMatchesGo()
    {
        if (!(OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
            System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096))
        {
            return;
        }
        string[] golden = Golden.Lines("wgnetlink", "netlink.txt");
        Assert.True(golden.Length > 200);
        Gvx.Sentry.Socket.Netlink.Genetlink.Genetlink.Register();
        Wg.Register();
        var f = new SockTestFixture();
        f.Init();
        f.WgFamily = Wg.Family.ID();
        int i = 0;
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.StartsWith("> ", line);
            int start = f.Out.Count;
            if (line.StartsWith("> wgrecv ", StringComparison.Ordinal))
            {
                WgRecv(f, line[2..]);
            }
            else
            {
                f.Op(line[2..]);
            }
            for (int j = start; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
    }

    // wgOp's "wgrecv <fd>": one datagram with the family ID replaced by ffff.
    internal static void WgRecv(SockTestFixture f, string line)
    {
        f.Out.Add("> " + line);
        int fd = int.Parse(line.Split(' ')[1], CultureInfo.InvariantCulture);
        string output = "";
        f.K.Run(1, t =>
        {
            var (file, s) = SockTestFixture.Sock(t, fd);
            if (file is null)
            {
                output = "-9";
                return;
            }
            try
            {
                var buf = new byte[8192];
                var err = s!.RecvMsg(t, IOSequence.OfBytes(buf), Linux.MSG_DONTWAIT, false, default, false, 0,
                    out long m, out _, out _, out _, out var cms);
                cms.Release(t);
                if (err is not null)
                {
                    output = SockTestFixture.Err(err);
                    return;
                }
                output = $"{m} {Convert.ToHexStringLower(Normalize(buf.AsSpan(0, (int)m).ToArray(), f.WgFamily))}";
            }
            finally
            {
                file.DecRef(t);
            }
        });
        f.Out.Add("= " + output);
    }

    // Go: wgNormalize.
    private static byte[] Normalize(byte[] b, ushort fam)
    {
        for (int off = 0; off + 16 <= b.Length;)
        {
            int l = (int)BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(off));
            ushort typ = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(off + 4));
            if (typ == fam)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(off + 4), 0xffff);
            }
            if (typ == Linux.NLMSG_ERROR && off + 24 <= b.Length && BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(off + 24)) == fam)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(off + 24), 0xffff);
            }
            if (l < 16)
            {
                break;
            }
            off += (l + 3) & ~3;
        }
        return b;
    }
}
