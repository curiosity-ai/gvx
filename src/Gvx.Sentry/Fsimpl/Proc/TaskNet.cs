// Port of pkg/sentry/fsimpl/proc/task_net.go and task_net_xplat.go.
//
// The socket tables are in TaskNetSockets.cs. Inet.IStack.Statistics
// receives a StrongBox of the statistics struct to fill.

using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel.Auth;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>The /proc/[pid]/net directory (Go filesystem.newTaskNetDir).</summary>
internal static class TaskNet
{
    private const string NetfilterTableNames = "filter\nnat\nmangle\nraw\n";

    public static KInode NewTaskNetDir(IContext ctx, ProcFilesystem fs, KTask task)
    {
        Credentials root = Credentials.NewRootCredentials(task.PIDNamespace().UserNamespace());

        Dictionary<string, KInode>? contents = null;
        IStack? stack = task.NetworkNamespace()?.Stack();
        if (stack is not null)
        {
            const string arp = "IP address       HW type     Flags       HW address            Mask     Device\n";
            const string netlink = "sk       Eth Pid    Groups   Rmem     Wmem     Dump     Locks     Drops     Inode\n";
            const string packet = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n";
            const string protocols = "protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re sp bi br ha uh gp em\n";
            const string ptype = "Type Device      Function\n";
            const string upd6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
            // nsec per usec, psched tick in ns, 1000000, high res timer ticks
            // per sec (ClockGetres returns 1ns resolution).
            const string psched = "000003e8 00000040 000f4240 3b9aca00\n";

            // TODO(gvisor.dev/issue/1833): Make sure file contents reflect the
            // task network namespace.
            contents = new Dictionary<string, KInode>
            {
                ["dev"] = fs.NewInode(ctx, root, 0x124, new NetDevData(stack)),
                ["snmp"] = fs.NewInode(ctx, root, 0x124, new NetSnmpData(stack)),

                // The following files are simple stubs until they are
                // implemented in netstack, if the file contains a header the
                // stub is just the header otherwise it is an empty file.
                ["arp"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(arp)),
                ["netlink"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(netlink)),
                ["netstat"] = fs.NewInode(ctx, root, 0x124, new NetStatData()),
                ["packet"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(packet)),
                ["protocols"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(protocols)),
                ["psched"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(psched)),
                ["ptype"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(ptype)),
                ["route"] = fs.NewInode(ctx, root, 0x124, new NetRouteData(stack)),
                ["tcp"] = fs.NewInode(ctx, root, 0x124, new NetTCPData(task.Kernel(), Linux.AF_INET)),
                ["udp"] = fs.NewInode(ctx, root, 0x124, new NetUDPData(task.Kernel())),
                ["unix"] = fs.NewInode(ctx, root, 0x124, new NetUnixData(task.Kernel())),
            };

            // addNetfilterNameFiles.
            contents["ip_tables_names"] = fs.NewInode(ctx, root, 0x120 /* 0440 */, StaticFile.New(NetfilterTableNames));
            if (stack.SupportsIPv6())
            {
                contents["ip6_tables_names"] = fs.NewInode(ctx, root, 0x120, StaticFile.New(NetfilterTableNames));
            }

            if (stack.SupportsIPv6())
            {
                contents["if_inet6"] = fs.NewInode(ctx, root, 0x124, new IfInet6(stack));
                contents["ipv6_route"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(""));
                contents["tcp6"] = fs.NewInode(ctx, root, 0x124, new NetTCPData(task.Kernel(), Linux.AF_INET6));
                contents["udp6"] = fs.NewInode(ctx, root, 0x124, StaticFile.New(upd6));
            }
        }

        return TaskOwnedInode.NewOwnedDir(ctx, fs, task, fs.NextIno(), 0x16D /* 0555 */, contents);
    }

    // The headers of the socket tables.
    internal const string NetUnixHeader = "Num       RefCount Protocol Flags    Type St Inode Path\n";
    internal const string NetTCPHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode                                                     \n";
    internal const string NetTCP6Header = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    internal const string NetUDPHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops             \n";

    /// <summary>Whether rt belongs to the main routing table (Go isMainTableRoute).</summary>
    internal static bool IsMainTableRoute(Route rt) => rt.Table == 0 || rt.Table == Linux.RT_TABLE_MAIN;
}

/// <summary>/proc/net/if_inet6 (Go ifinet6).</summary>
internal sealed class IfInet6(IStack stack) : DynamicInode, Vfs.IGoLineWrites
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Dictionary<int, Interface> nics = stack.Interfaces();
        Dictionary<int, InterfaceAddr[]> ifAddrs = stack.InterfaceAddrs();
        foreach (int id in stack.InterfaceIDs())
        {
            if (!nics.TryGetValue(id, out Interface nic))
            {
                // NIC was added after NICNames was called. We'll just ignore it.
                continue;
            }
            if (!ifAddrs.TryGetValue(id, out InterfaceAddr[]? naddrs))
            {
                continue;
            }
            foreach (InterfaceAddr a in naddrs)
            {
                // IPv6 only.
                if (a.Family != Linux.AF_INET6)
                {
                    continue;
                }
                // Fields: IPv6 address in 32 hexadecimal chars without colons,
                // netlink device number (interface index) in hexadecimal, prefix
                // length in hexadecimal, scope value (0), interface flags,
                // device name.
                ReadOnlySpan<byte> addr = a.Addr;
                string hex = Convert.ToHexStringLower(addr);
                ProcText.WriteString(buf, hex.PadLeft(32, '0'));
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteHex(buf, (ulong)(uint)id, 2);
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteHex(buf, a.PrefixLen, 2);
                buf.Write(" 00 "u8);
                ProcText.WriteHex(buf, a.Flags, 2);
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WritePadded(buf, System.Text.Encoding.UTF8.GetBytes(nic.Name ?? ""), 8);
                ProcText.WriteByte(buf, (byte)'\n');
            }
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/net/dev (Go netDevData).</summary>
internal sealed class NetDevData(IStack stack) : DynamicInode, Vfs.IGoLineWrites
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Dictionary<int, Interface> interfaces = stack.Interfaces();
        buf.Write("Inter-|   Receive                                                |  Transmit\n"u8);
        buf.Write(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"u8);

        foreach (int idx in stack.InterfaceIDs())
        {
            interfaces.TryGetValue(idx, out Interface i);
            // Implements the same format as
            // net/core/net-procfs.c:dev_seq_printf_stats.
            var stats = new StrongBox<StatDev>();
            Errno err = stack.Statistics(stats, i.Name ?? "");
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"Failed to retrieve interface statistics for {i.Name}: {err}");
                continue;
            }
            ReadOnlySpan<int> widths = [7, 7, 4, 4, 4, 5, 10, 9, 8, 7, 4, 4, 4, 5, 7, 10];
            ProcText.WritePadded(buf, System.Text.Encoding.UTF8.GetBytes(i.Name ?? ""), 6);
            ProcText.WriteByte(buf, (byte)':');
            for (int k = 0; k < 16; k++)
            {
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteUintPadded(buf, stats.Value[k], widths[k]);
            }
            ProcText.WriteByte(buf, (byte)'\n');
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/net/snmp (Go netSnmpData).</summary>
internal sealed class NetSnmpData(IStack stack) : DynamicInode, Vfs.IGoLineWrites
{
    internal IStack SavedStack => stack;

    private static readonly (string Prefix, string Header)[] s_snmp =
    [
        ("Ip", "Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates"),
        ("Icmp", "InMsgs InErrors InCsumErrors InDestUnreachs InTimeExcds InParmProbs InSrcQuenchs InRedirects InEchos InEchoReps InTimestamps InTimestampReps InAddrMasks InAddrMaskReps OutMsgs OutErrors OutDestUnreachs OutTimeExcds OutParmProbs OutSrcQuenchs OutRedirects OutEchos OutEchoReps OutTimestamps OutTimestampReps OutAddrMasks OutAddrMaskReps"),
        ("IcmpMsg", ""),
        ("Tcp", "RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors"),
        ("Udp", "InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti"),
        ("UdpLite", "InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti"),
    ];

    private static void Values(ArrayBufferWriter<byte> buf, ReadOnlySpan<ulong> s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            if (i > 0)
            {
                ProcText.WriteByte(buf, (byte)' ');
            }
            ProcText.WriteUint(buf, s[i]);
        }
    }

    private Errno Fetch(object stat, string prefix)
    {
        Errno err = stack.Statistics(stat, prefix);
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.EOPNOTSUPP)
            {
                Log.Debugf($"Failed to retrieve {prefix} of /proc/net/snmp: {err}");
            }
            else
            {
                Log.Warningf($"Failed to retrieve {prefix} of /proc/net/snmp: {err}");
            }
        }
        return err;
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var ip = new StrongBox<StatSNMPIP>();
        var icmp = new StrongBox<StatSNMPICMP>();
        var tcp = new StrongBox<StatSNMPTCP>();
        var udp = new StrongBox<StatSNMPUDP>();
        var udpLite = new StrongBox<StatSNMPUDPLite>();
        for (int i = 0; i < s_snmp.Length; i++)
        {
            (string prefix, string header) = s_snmp[i];
            if (i == 2)
            {
                // TODO(gvisor.dev/issue/628): Support IcmpMsg stats.
                ProcText.WriteString(buf, prefix + ":\n" + prefix + ":\n");
                continue;
            }
            object stat = i switch
            {
                0 => ip,
                1 => icmp,
                3 => tcp,
                4 => udp,
                _ => udpLite,
            };
            Fetch(stat, prefix);
            ProcText.WriteString(buf, prefix + ": " + header + "\n" + prefix + ": ");
            switch (i)
            {
                case 0:
                    Values(buf, ip.Value);
                    break;
                case 1:
                    Values(buf, icmp.Value);
                    break;
                case 3:
                    // "Tcp" needs special processing because MaxConn is
                    // signed. RFC 2012.
                    ReadOnlySpan<ulong> t = tcp.Value;
                    Values(buf, t[..3]);
                    ProcText.WriteByte(buf, (byte)' ');
                    ProcText.WriteInt(buf, (long)t[3]);
                    ProcText.WriteByte(buf, (byte)' ');
                    Values(buf, t[4..]);
                    break;
                case 4:
                    Values(buf, udp.Value);
                    break;
                default:
                    Values(buf, udpLite.Value);
                    break;
            }
            ProcText.WriteByte(buf, (byte)'\n');
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/net/route (Go netRouteData). See Linux's net/ipv4/fib_trie.c:fib_route_seq_show.</summary>
internal sealed class NetRouteData(IStack stack) : DynamicInode, Vfs.IGoLineWrites
{
    internal IStack SavedStack => stack;

    private static void Padded127(ArrayBufferWriter<byte> buf, string l)
    {
        ProcText.WritePadded(buf, System.Text.Encoding.UTF8.GetBytes(l), 127, left: true);
        ProcText.WriteByte(buf, (byte)'\n');
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Padded127(buf, "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT");

        Dictionary<int, Interface> interfaces = stack.Interfaces();
        foreach (Route rt in stack.RouteTable())
        {
            // /proc/net/route only includes ipv4 routes.
            if (rt.Family != Linux.AF_INET)
            {
                continue;
            }

            // /proc/net/route does not include broadcast or multicast routes.
            if (rt.Type == Linux.RTN_BROADCAST || rt.Type == Linux.RTN_MULTICAST || !TaskNet.IsMainTableRoute(rt))
            {
                continue;
            }

            if (!interfaces.TryGetValue(rt.OutputInterface, out Interface iface) || iface.Name == "lo")
            {
                continue;
            }

            uint gw = 0;
            uint prefix = 0;
            uint flags = Linux.RTF_UP;
            if (rt.GatewayAddr is { Length: 4 } g)
            {
                flags |= Linux.RTF_GATEWAY;
                gw = BinaryPrimitives.ReadUInt32LittleEndian(g);
            }
            if (rt.DstLen == 32)
            {
                flags |= Linux.RTF_HOST;
            }
            if (rt.DstAddr is { Length: 4 } d)
            {
                prefix = BinaryPrimitives.ReadUInt32LittleEndian(d);
            }
            // Go computes uint32(1)<<DstLen - 1; a shift count of 32 or more
            // gives 0 in Go, so the mask is then all ones.
            uint mask = rt.DstLen >= 32 ? uint.MaxValue : (1u << rt.DstLen) - 1;
            var c = System.Globalization.CultureInfo.InvariantCulture;
            string l = string.Create(c, $"{iface.Name}\t{prefix:X8}\t{gw:X8}\t{flags:X4}\t0\t0\t{rt.Priority}\t{mask:X8}\t0\t0\t0");
            Padded127(buf, l);
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/net/netstat (Go netStatData).</summary>
internal sealed class NetStatData : DynamicInode
{
    private const string NetStatTCPExtFields = "SyncookiesSent SyncookiesRecv SyncookiesFailed " +
        "EmbryonicRsts PruneCalled RcvPruned OfoPruned OutOfWindowIcmps " +
        "LockDroppedIcmps ArpFilter TW TWRecycled TWKilled PAWSPassive " +
        "PAWSActive PAWSEstab DelayedACKs DelayedACKLocked DelayedACKLost " +
        "ListenOverflows ListenDrops TCPPrequeued TCPDirectCopyFromBacklog " +
        "TCPDirectCopyFromPrequeue TCPPrequeueDropped TCPHPHits TCPHPHitsToUser " +
        "TCPPureAcks TCPHPAcks TCPRenoRecovery TCPSackRecovery TCPSACKReneging " +
        "TCPFACKReorder TCPSACKReorder TCPRenoReorder TCPTSReorder TCPFullUndo " +
        "TCPPartialUndo TCPDSACKUndo TCPLossUndo TCPLostRetransmit " +
        "TCPRenoFailures TCPSackFailures TCPLossFailures TCPFastRetrans " +
        "TCPForwardRetrans TCPSlowStartRetrans TCPTimeouts TCPLossProbes " +
        "TCPLossProbeRecovery TCPRenoRecoveryFail TCPSackRecoveryFail " +
        "TCPSchedulerFailed TCPRcvCollapsed TCPDSACKOldSent TCPDSACKOfoSent " +
        "TCPDSACKRecv TCPDSACKOfoRecv TCPAbortOnData TCPAbortOnClose " +
        "TCPAbortOnMemory TCPAbortOnTimeout TCPAbortOnLinger TCPAbortFailed " +
        "TCPMemoryPressures TCPSACKDiscard TCPDSACKIgnoredOld " +
        "TCPDSACKIgnoredNoUndo TCPSpuriousRTOs TCPMD5NotFound TCPMD5Unexpected " +
        "TCPMD5Failure TCPSackShifted TCPSackMerged TCPSackShiftFallback " +
        "TCPBacklogDrop TCPMinTTLDrop TCPDeferAcceptDrop IPReversePathFilter " +
        "TCPTimeWaitOverflow TCPReqQFullDoCookies TCPReqQFullDrop TCPRetransFail " +
        "TCPRcvCoalesce TCPOFOQueue TCPOFODrop TCPOFOMerge TCPChallengeACK " +
        "TCPSYNChallenge TCPFastOpenActive TCPFastOpenActiveFail " +
        "TCPFastOpenPassive TCPFastOpenPassiveFail TCPFastOpenListenOverflow " +
        "TCPFastOpenCookieReqd TCPSpuriousRtxHostQueues BusyPollRxPackets " +
        "TCPAutoCorking TCPFromZeroWindowAdv TCPToZeroWindowAdv " +
        "TCPWantZeroWindowAdv TCPSynRetrans TCPOrigDataSent TCPHystartTrainDetect " +
        "TCPHystartTrainCwnd TCPHystartDelayDetect TCPHystartDelayCwnd " +
        "TCPACKSkippedSynRecv TCPACKSkippedPAWS TCPACKSkippedSeq " +
        "TCPACKSkippedFinWait2 TCPACKSkippedTimeWait TCPACKSkippedChallenge " +
        "TCPWinProbe TCPKeepAlive TCPMTUPFail TCPMTUPSuccess";

    private static void WriteNetStatHeaderAndZeros(ArrayBufferWriter<byte> buf, string prefix, string fields)
    {
        ProcText.WriteString(buf, prefix + ": " + fields + "\n" + prefix + ":");
        foreach (string _ in fields.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            buf.Write(" 0"u8);
        }
        ProcText.WriteByte(buf, (byte)'\n');
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        WriteNetStatHeaderAndZeros(buf, "TcpExt", NetStatTCPExtFields);
        return Errno.NOERRNO;
    }
}
