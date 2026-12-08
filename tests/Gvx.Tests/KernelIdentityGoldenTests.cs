// Replays tests/golden/kernel/identity.txt
// (oracle/kernelgolden/kernel_identity_test.go): credentials, restartable
// sequences, pidfds, and namespaces.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

internal sealed partial class KernelTestFixture
{
    /// <summary>Adds credentials and namespaces to Dump.</summary>
    public bool Identity;

    private readonly Dictionary<object, int> _nsIDs = new(ReferenceEqualityComparer.Instance);
    private int _pidfds;

    private int NSID(object ns)
    {
        if (!_nsIDs.TryGetValue(ns, out int id))
        {
            id = _nsIDs.Count + 1;
            _nsIDs[ns] = id;
        }
        return id;
    }

    private static void AddIdentitySyscalls(Action<ulong, string, Func<KTask, SyscallArguments, (ulong, SyscallControl?, Errno)>> add)
    {
        static UID U(SyscallArgument a) => new((uint)a.Value);
        static GID G(SyscallArgument a) => new((uint)a.Value);
        add(105, "setuid", (t, a) => (0, null, t.SetUID(U(a[0]))));
        add(106, "setgid", (t, a) => (0, null, t.SetGID(G(a[0]))));
        add(113, "setreuid", (t, a) => (0, null, t.SetREUID(U(a[0]), U(a[1]))));
        add(114, "setregid", (t, a) => (0, null, t.SetREGID(G(a[0]), G(a[1]))));
        add(117, "setresuid", (t, a) => (0, null, t.SetRESUID(U(a[0]), U(a[1]), U(a[2]))));
        add(119, "setresgid", (t, a) => (0, null, t.SetRESGID(G(a[0]), G(a[1]), G(a[2]))));
        add(122, "setfsuid", (t, a) => (t.SetFSUID(U(a[0])).Value, null, Errno.NOERRNO));
        add(123, "setfsgid", (t, a) => (t.SetFSGID(G(a[0])).Value, null, Errno.NOERRNO));
        add(116, "setgroups", (t, a) =>
        {
            var gids = new GID[Int(a, 0)];
            for (int i = 0; i < gids.Length; i++)
            {
                gids[i] = G(a[1 + i]);
            }
            return (0, null, t.SetExtraGIDs(gids));
        });
        add(126, "capset", (t, a) => (0, null, t.SetCapabilitySets(new CapabilitySet(a[0].Value), new CapabilitySet(a[1].Value), new CapabilitySet(a[2].Value))));
        add(1010, "keepcaps", (t, a) =>
        {
            t.SetKeepCaps(Int(a, 0) != 0);
            return (0, null, Errno.NOERRNO);
        });
        add(1011, "securebits", (t, a) => (0, null, t.SetSecurebits(a[0].Value)));
        add(1012, "capbset_drop", (t, a) => (0, null, t.DropBoundingCapability(new Capability(Int(a, 0)))));
        add(1013, "cap_ambient", (t, a) =>
        {
            var cp = new Capability(Int(a, 1));
            switch (Int(a, 0))
            {
                case Linux.PR_CAP_AMBIENT_IS_SET:
                    {
                        var err = t.AmbientCapability(cp, out bool set);
                        return (set ? 1UL : 0, null, err);
                    }
                case Linux.PR_CAP_AMBIENT_RAISE:
                    return (0, null, t.RaiseAmbientCapability(cp));
                case Linux.PR_CAP_AMBIENT_LOWER:
                    return (0, null, t.LowerAmbientCapability(cp));
                default:
                    t.ClearAmbientCapabilities();
                    return (0, null, Errno.NOERRNO);
            }
        });
        add(334, "rseq", (t, a) =>
        {
            var addr = new Addr(a[0].Value);
            if ((Int(a, 2) & Linux.RSEQ_FLAG_UNREGISTER) != 0)
            {
                return (0, null, t.ClearRSeq(addr, (uint)a[1].Value, (uint)a[3].Value));
            }
            return (0, null, t.SetRSeq(addr, (uint)a[1].Value, (uint)a[3].Value));
        });
        add(1014, "oldrseq_crit", (t, a) => (0, null, t.SetOldRSeqCriticalRegion(new OldRSeqCriticalRegion
        {
            CriticalSection = new AddrRange(new Addr(a[0].Value), new Addr(a[1].Value)),
            Restart = new Addr(a[2].Value),
        })));
        add(1015, "oldrseq_cpu", (t, a) => (0, null, t.SetOldRSeqCPUAddr(new Addr(a[0].Value))));
        add(434, "pidfd_open", (t, a) =>
        {
            var f = s_current!;
            uint flags = (uint)a[1].Value;
            var err = t.PIDFDOpen(new ThreadID(Int(a, 0)), (flags & Linux.PIDFD_THREAD) != 0, (flags & Linux.PIDFD_NONBLOCK) != 0, out var file);
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            try
            {
                f._pidfds++;
                f._names[file!] = $"pidfd{f._pidfds}";
                err = t.NewFDFrom(0, file!, new FDFlags(true), out int fd);
                return ((ulong)(long)fd, null, err);
            }
            finally
            {
                file!.DecRef(t);
            }
        });
        add(424, "pidfd_send_signal", (t, a) =>
        {
            var file = t.GetFile(Int(a, 0));
            if (file is null)
            {
                return (0, null, Errno.EBADF);
            }
            try
            {
                SignalInfo? info = null;
                if (Int(a, 2) is int code && code != 0)
                {
                    info = new SignalInfo { Signo = Int(a, 1), Code = code };
                }
                return (0, null, t.PIDFDSendSignal(file, new Signal(Int(a, 1)), info, (uint)a[3].Value));
            }
            finally
            {
                file.DecRef(t);
            }
        });
        add(438, "pidfd_getfd", (t, a) =>
        {
            var err = t.PIDFDGetFD(Int(a, 0), Int(a, 1), (uint)a[2].Value, out ulong fd);
            return (fd, null, err);
        });
        add(308, "setns", (t, a) =>
        {
            var file = t.GetFile(Int(a, 0));
            if (file is null)
            {
                return (0, null, Errno.EBADF);
            }
            try
            {
                return (0, null, t.Setns(file, Int(a, 1)));
            }
            finally
            {
                file.DecRef(t);
            }
        });
        add(272, "unshare", (t, a) => (0, null, t.Unshare(Int(a, 0))));
        add(1016, "pidfd_info", (t, a) =>
        {
            var f = s_current!;
            var file = t.GetFile(Int(a, 0));
            if (file is null)
            {
                return (0, null, Errno.EBADF);
            }
            try
            {
                var root = f.K.TaskSet()!.Root;
                var parts = new List<string> { $"ready={X((ulong)file.Readiness((Gvx.Waiter.EventMask)0xffffffff))}" };
                var err = KTask.PIDFDTask(file, out var target);
                parts.Add(err == Errno.NOERRNO ? $"task={D(root.IDOfTask(target!).Value)}" : $"task={D(-KTask.ExtractErrno(err))}");
                if (KTask.ObservedTIDsForPIDFD(file, t, out var tids) == Errno.NOERRNO)
                {
                    parts.Add($"tids=[{string.Join(' ', tids!.Select(x => D(x)))}]");
                }
                err = t.ThreadGroupFromPIDFD(Int(a, 0), out var tg, out bool nb);
                parts.Add(err == Errno.NOERRNO
                    ? $"tg={D(root.IDOfThreadGroup(tg!).Value)} nb={(nb ? "true" : "false")}"
                    : $"tg={D(-KTask.ExtractErrno(err))}");
                SetExtra(t, string.Join(' ', parts));
                return (0, null, Errno.NOERRNO);
            }
            finally
            {
                file.DecRef(t);
            }
        });
    }

    // The C# twin of the oracle's kernelAddr.
    private ulong AddrOperand(string s)
    {
        if (s.StartsWith("a+", StringComparison.Ordinal))
        {
            string rest = s[2..];
            ulong v = rest.StartsWith("0x", StringComparison.Ordinal)
                ? ulong.Parse(rest[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                : ulong.Parse(rest, CultureInfo.InvariantCulture);
            return _alt.Value + v;
        }
        bool neg = s.StartsWith('-');
        string t = neg ? s[1..] : s;
        long w = t.StartsWith("0x", StringComparison.Ordinal)
            ? long.Parse(t[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : long.Parse(t, CultureInfo.InvariantCulture);
        return (ulong)(neg ? -w : w);
    }

    private bool IdentityOp(string[] fs, Func<int, ulong> n)
    {
        int tid = fs.Length > 1 ? (int)n(1) : 0;
        ulong A(int i) => AddrOperand(fs[i]);
        switch (fs[0])
        {
            case "setuid":
                Syscall(tid, 105, n(2));
                break;
            case "setgid":
                Syscall(tid, 106, n(2));
                break;
            case "setreuid":
                Syscall(tid, 113, n(2), n(3));
                break;
            case "setregid":
                Syscall(tid, 114, n(2), n(3));
                break;
            case "setresuid":
                Syscall(tid, 117, n(2), n(3), n(4));
                break;
            case "setresgid":
                Syscall(tid, 119, n(2), n(3), n(4));
                break;
            case "setfsuid":
                Syscall(tid, 122, n(2));
                break;
            case "setfsgid":
                Syscall(tid, 123, n(2));
                break;
            case "setgroups":
                {
                    var args = new List<ulong> { (ulong)(fs.Length - 2) };
                    for (int i = 2; i < fs.Length; i++)
                    {
                        args.Add(n(i));
                    }
                    Syscall(tid, 116, [.. args]);
                    break;
                }
            case "capset":
                Syscall(tid, 126, n(2), n(3), n(4));
                break;
            case "keepcaps":
                Syscall(tid, 1010, n(2));
                break;
            case "securebits":
                Syscall(tid, 1011, n(2));
                break;
            case "capbdrop":
                Syscall(tid, 1012, n(2));
                break;
            case "ambient":
                Syscall(tid, 1013, n(2), n(3));
                break;
            case "rseq":
                Syscall(tid, 334, A(2), n(3), n(4), n(5));
                break;
            case "oldcrit":
                Syscall(tid, 1014, A(2), A(3), A(4));
                break;
            case "oldcpu":
                Syscall(tid, 1015, A(2));
                break;
            case "poke":
                {
                    ulong addr = A(2), v = A(3);
                    Run(tid, t =>
                    {
                        Span<byte> b = stackalloc byte[8];
                        BinaryPrimitives.WriteUInt64LittleEndian(b, v);
                        if (t.CopyOutBytes(new Addr(addr), b, out _) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("poke");
                        }
                    });
                    break;
                }
            case "peek":
                {
                    ulong addr = A(2);
                    Run(tid, t =>
                    {
                        var b = new byte[8];
                        if (t.CopyInBytes(new Addr(addr), b, out _) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("peek");
                        }
                        Out.Add($"  peek {X(BinaryPrimitives.ReadUInt32LittleEndian(b))} {X(BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(4)))}");
                    });
                    break;
                }
            case "pidfd":
                Syscall(tid, 434, n(2), n(3));
                break;
            case "pidfdkill":
                Syscall(tid, 424, n(2), n(3), n(4), n(5));
                break;
            case "pidfdgetfd":
                Syscall(tid, 438, n(2), n(3), n(4));
                break;
            case "pidfdinfo":
                Syscall(tid, 1016, n(2));
                break;
            case "setns":
                Syscall(tid, 308, n(2), n(3));
                break;
            case "unshare":
                Syscall(tid, 272, n(2));
                break;
            case "clonepidfd":
                Syscall(tid, 56, n(2), 0, A(3));
                break;
            default:
                return PtraceOp(fs);
        }
        return true;
    }

    // The C# twin of the oracle's dumpIdentity.
    private void DumpIdentity(KTask t, StringBuilder sb)
    {
        var c = t.Credentials();
        string groups = string.Join(' ', c.ExtraKGIDs.Select(g => g.Value.ToString(CultureInfo.InvariantCulture)));
        sb.Append(CultureInfo.InvariantCulture,
            $" uid={c.RealKUID.Value}/{c.EffectiveKUID.Value}/{c.SavedKUID.Value}/{c.FilesystemKUID.Value} gid={c.RealKGID.Value}/{c.EffectiveKGID.Value}/{c.SavedKGID.Value}/{c.FilesystemKGID.Value} groups=[{groups}]");
        sb.Append(CultureInfo.InvariantCulture,
            $" caps={X(c.PermittedCaps.Value)}/{X(c.InheritableCaps.Value)}/{X(c.EffectiveCaps.Value)}/{X(c.BoundingCaps.Value)}/{X(c.AmbientCaps.Value)} kc={(c.KeepCaps ? "true" : "false")} nfx={(c.NoSetUIDFixup ? "true" : "false")}");
        int Ns(object? o) => o is null ? 0 : NSID(o);
        sb.Append(CultureInfo.InvariantCulture,
            $" ns=user:{NSID(c.UserNamespace)},uts:{Ns(t.UTSNamespace())},ipc:{Ns(t.IPCNamespace())},net:{Ns(t.NetworkNamespace())},mnt:{Ns(t.MountNamespace())},pid:{NSID(t.PIDNamespace())}");
        if (t.MemoryManager() is { } mm)
        {
            sb.Append(CultureInfo.InvariantCulture, $" dump={(long)mm.Dumpability()}");
        }
        sb.Append(CultureInfo.InvariantCulture, $" pds={t.ParentDeathSignal().Value}");
    }
}
