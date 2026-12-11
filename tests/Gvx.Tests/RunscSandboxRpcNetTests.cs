// The sandbox network part of RunscSandboxRpcGoldenTests: StartRoot with
// --network=sandbox scrapes a network namespace that the test sets up with
// rtnetlink, as oracle/sandboxrpcshadow does with vishvananda/netlink.

using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Sandbox;
using Gvx.Specs;
using SB = Gvx.Runsc.Sandbox.Sandbox;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Tests;

public sealed partial class RunscSandboxRpcGoldenTests
{
    // Runs fn on a thread that joined the network namespace nsPath.
    private static void InNS(string nsPath, Action fn)
    {
        Exception? failure = null;
        var t = new Thread(() =>
        {
            try
            {
                Func<Exception?> restore = SU.ApplyNS(new LinuxNamespace { Type = SpecsGo.NetworkNamespace, Path = nsPath });
                try
                {
                    fn();
                }
                finally
                {
                    Assert.Null(restore());
                }
            }
            catch (Exception e)
            {
                failure = e;
            }
        });
        t.Start();
        t.Join();
        if (failure is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        }
    }

    private static Errno Request(ushort type, ushort flags, List<byte> body)
    {
        Assert.Equal(Errno.NOERRNO, HostNetlink.Open(out HostNetlink? nl));
        using (nl)
        {
            return nl!.Execute(type, (ushort)(flags | HostNetlink.NLM_F_ACK), body.ToArray(), 0, out _);
        }
    }

    private static List<byte> IfInfo(int index, uint flags, uint change)
    {
        var b = new List<byte>(new byte[16]);
        Span<byte> s = stackalloc byte[16];
        s.Clear();
        BinaryPrimitives.WriteInt32LittleEndian(s[4..], index);
        BinaryPrimitives.WriteUInt32LittleEndian(s[8..], flags);
        BinaryPrimitives.WriteUInt32LittleEndian(s[12..], change);
        b.Clear();
        b.AddRange(s);
        return b;
    }

    private static byte[] U32(uint v)
    {
        byte[] b = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        return b;
    }

    private static void SetUp(int index) =>
        Assert.Equal(Errno.NOERRNO, Request(HostNetlink.RTM_NEWLINK, 0, IfInfo(index, HostNetlink.IFF_UP, HostNetlink.IFF_UP)));

    private static Errno AddAddr(int index, byte[] ip, int prefix)
    {
        var b = new List<byte> { 2, (byte)prefix, 0x02 /* IFA_F_NODAD */, 0 };
        b.AddRange(U32((uint)index));
        HostNetlink.AddAttr(b, HostNetlink.IFA_LOCAL, ip);
        HostNetlink.AddAttr(b, HostNetlink.IFA_ADDRESS, ip);
        // vishvananda adds the broadcast address of subnets of /30 and larger.
        byte[] bcast = (byte[])ip.Clone();
        uint m = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        BinaryPrimitives.WriteUInt32BigEndian(bcast, BinaryPrimitives.ReadUInt32BigEndian(ip) | ~m);
        HostNetlink.AddAttr(b, 4 /* IFA_BROADCAST */, bcast);
        return Request(HostNetlink.RTM_NEWADDR, HostNetlink.NLM_F_CREATE | HostNetlink.NLM_F_EXCL, b);
    }

    private static Errno AddRoute(int index, byte[]? dst, int dstLen, byte[] gw, uint mtu)
    {
        // family, dst_len, src_len, tos, table, protocol (boot), scope, type (unicast), flags.
        var b = new List<byte> { 2, (byte)dstLen, 0, 0, HostNetlink.RT_TABLE_MAIN, 3, 0, 1, 0, 0, 0, 0 };
        if (dst is not null)
        {
            HostNetlink.AddAttr(b, HostNetlink.RTA_DST, dst);
        }
        HostNetlink.AddAttr(b, HostNetlink.RTA_GATEWAY, gw);
        HostNetlink.AddAttr(b, HostNetlink.RTA_OIF, U32((uint)index));
        if (mtu != 0)
        {
            var metrics = new List<byte>();
            HostNetlink.AddAttr(metrics, HostNetlink.RTAX_MTU, U32(mtu));
            HostNetlink.AddAttr(b, HostNetlink.RTA_METRICS, metrics.ToArray());
        }
        return Request(HostNetlink.RTM_NEWROUTE, HostNetlink.NLM_F_CREATE | HostNetlink.NLM_F_EXCL, b);
    }

    private static void AddNeigh(int index, ushort state, byte[] ip, byte[] mac)
    {
        var b = new List<byte> { 2, 0, 0, 0 };
        b.AddRange(U32((uint)index));
        b.AddRange([(byte)state, (byte)(state >> 8), 0, 0]);
        HostNetlink.AddAttr(b, HostNetlink.NDA_DST, ip);
        HostNetlink.AddAttr(b, HostNetlink.NDA_LLADDR, mac);
        Assert.Equal(Errno.NOERRNO, Request(HostNetlink.RTM_NEWNEIGH, HostNetlink.NLM_F_CREATE | HostNetlink.NLM_F_EXCL, b));
    }

    private static readonly byte[] s_gw = [10, 1, 2, 1];
    private static readonly byte[] s_gw2 = [10, 1, 2, 254];
    private static readonly byte[] s_dst = [192, 168, 7, 0];

    private static void SetUpNamespace(string nsPath)
    {
        InNS(nsPath, () =>
        {
            // Keep IPv6 out where the kernel has it.
            foreach (string p in (string[])["/proc/sys/net/ipv6/conf/default/disable_ipv6", "/proc/sys/net/ipv6/conf/lo/disable_ipv6"])
            {
                if (File.Exists(p))
                {
                    File.WriteAllText(p, "1");
                }
            }
            SetUp(HostNet.LinkByName("lo").Index);
            List<byte> link = IfInfo(0, 0, 0);
            HostNetlink.AddAttr(link, HostNetlink.IFLA_IFNAME, "d0\0"u8);
            HostNetlink.AddAttr(link, HostNetlink.IFLA_MTU, U32(1400));
            HostNetlink.AddAttr(link, HostNetlink.IFLA_ADDRESS, [2, 0, 0, 0, 0, 1]);
            var info = new List<byte>();
            HostNetlink.AddAttr(info, HostNetlink.IFLA_INFO_KIND, "ifb"u8);
            HostNetlink.AddAttr(link, HostNetlink.IFLA_LINKINFO, info.ToArray());
            Assert.Equal(Errno.NOERRNO, Request(HostNetlink.RTM_NEWLINK, HostNetlink.NLM_F_CREATE | HostNetlink.NLM_F_EXCL, link));
            int d0 = HostNet.LinkByName("d0").Index;
            SetUp(d0);
            Assert.Equal(Errno.NOERRNO, AddAddr(d0, [10, 1, 2, 3], 24));
            Assert.Equal(Errno.NOERRNO, AddAddr(d0, [10, 9, 0, 1], 16));
            Assert.Equal(Errno.NOERRNO, AddRoute(d0, s_dst, 24, s_gw2, 1300));
            Assert.Equal(Errno.NOERRNO, AddRoute(d0, null, 0, s_gw, 0));
            AddNeigh(d0, HostNetlink.NUD_PERMANENT, [10, 1, 2, 9], [2, 0, 0, 0, 0, 9]);
            AddNeigh(d0, 0x04 /* NUD_STALE */, [10, 1, 2, 10], [2, 0, 0, 0, 0, 10]);
        });
    }

    private static string NSAddrs(string nsPath)
    {
        string o = "";
        InNS(nsPath, () => o = string.Join(' ', HostNet.Addrs(HostNet.LinkByName("d0")).Select(a => a.ToString())));
        return o;
    }

    private static void RestoreAddrs(string nsPath)
    {
        InNS(nsPath, () =>
        {
            int d0 = HostNet.LinkByName("d0").Index;
            AddAddr(d0, [10, 1, 2, 3], 24);
            AddAddr(d0, [10, 9, 0, 1], 16);
            AddRoute(d0, s_dst, 24, s_gw2, 1300);
            AddRoute(d0, null, 0, s_gw, 0);
        });
    }

    private static void CheckNetwork()
    {
        List<JsonElement> golden = [.. Lines().Where(l => Str(l, "op") == "net")];
        Assert.Equal(2, golden.Count);
        using var child = System.Diagnostics.Process.Start(new ProcessStartInfo("unshare", ["-n", "sleep", "600"]))!;
        try
        {
            string nsPath = $"/proc/{child.Id}/ns/net";
            for (int i = 0; ; i++)
            {
                try
                {
                    if (GoOs.Readlink(nsPath) != GoOs.Readlink("/proc/self/ns/net"))
                    {
                        break;
                    }
                }
                catch (IOException)
                {
                }
                Assert.True(i < 1000, "unshare did not start");
                Thread.Sleep(10);
            }
            SetUpNamespace(nsPath);
            (string Name, Action<Config> Conf, string Spec)[] cases =
            [
                ("sandbox", c =>
                {
                    c.HostGSO = true;
                    c.NumNetworkChannels = 2;
                    c.TXChecksumOffload = true;
                    c.PCAP = Path.Combine(Tmp, "pcap");
                }, "{}"),
                ("sandbox-noipv6", c =>
                {
                    c.NumNetworkChannels = 1;
                    c.GVisorGSO = true;
                }, "{\"linux\":{\"sysctl\":{\"net.ipv6.conf.all.disable_ipv6\":\"1\"}}}"),
            ];
            for (int i = 0; i < cases.Length; i++)
            {
                JsonElement g = golden[i];
                Assert.Equal(Str(g, "case"), cases[i].Name);
                string sock = Path.Combine(Tmp, "ctl.sock");
                var srv = new RecordingServer(sock, Tmp, default);
                var s = new SB { ID = "sb", ControlSocketPath = sock, UID = Posix.Getuid(), GID = Posix.Getgid() };
                s.Pid.Store(child.Id);
                Config conf = BaseConf();
                conf.Network = NetworkType.Sandbox;
                cases[i].Conf(conf);
                string err = ErrStr(() => s.StartRoot(conf, MustSpec(cases[i].Spec)));
                List<string> conns = srv.Done();
                string Rel(string x) => x.Replace(Tmp, "$T", StringComparison.Ordinal);
                Assert.Equal(Strings(g.GetProperty("conns")), conns.Select(Rel).ToArray());
                Assert.Equal(Str(g, "out"), NSAddrs(nsPath));
                Assert.Equal(Str(g, "err"), Rel(err));
                RestoreAddrs(nsPath);
            }
        }
        finally
        {
            child.Kill();
            child.WaitForExit();
        }
    }
}
